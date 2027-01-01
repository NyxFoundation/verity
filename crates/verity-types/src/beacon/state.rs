//! The beacon state: the forty-six fields of Gloas, in the specification's order, of which
//! Heze drops four and to which it adds two.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszBitvector, SszList, SszVector};

use super::builder::{Builder, BuilderPendingPayment, BuilderPendingWithdrawal};
use super::execution::{ExecutionPayloadBid, Withdrawals};
use super::layout::{Izar, forked, layout, offset_at};
use super::misc::{
    AttestingSets, BeaconBlockHeader, Checkpoint, Epoch, Eth1Data, Fork, HistoricalSummary,
    PendingConsolidation, PendingDeposit, PendingPartialWithdrawal, PendingValidatorDeposit,
    SyncCommittee, Validator,
};
use super::preset::{
    BUILDER_PENDING_PAYMENTS_LENGTH, EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR,
    ETH1_DATA_VOTES_LIMIT, HISTORICAL_ROOTS_LIMIT, JUSTIFICATION_BITS_LENGTH,
    PROPOSER_LOOKAHEAD_LENGTH, PTC_SIZE, PTC_SIZE_IZAR, PTC_WINDOW_LENGTH,
    SLOTS_PER_HISTORICAL_ROOT, SYNC_COMMITTEE_SIZE,
};
use super::{BlsPubkey, BuilderIndex, Gwei};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// A registered validator's post-quantum material (Heze, EIP-8483). One whose
/// `target_index` is another validator is a consolidation into it, and its `pq_data` is
/// zero. `slot` is that of the latest write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ValidatorPqRegistration {
    pub validator_index: ValidatorIndex,
    pub pq_data: [u8; 80],
    pub target_index: ValidatorIndex,
    pub sweep_threshold: u16,
    pub slot: Slot,
}

/// A registered builder's post-quantum material (Heze, EIP-8483), keyed by public key
/// because a builder index is reused. `slot` is that of the latest write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: BlsPubkey,
    pub pq_data: [u8; 40],
    pub slot: Slot,
}

/// The beacon state.
///
/// Heze removes `eth1_data`, `eth1_data_votes`, `eth1_deposit_index` and
/// `deposit_requests_start_index` (EIP-8015) — in a Heze state they hold their defaults
/// and are neither serialized nor hashed — and adds the two lists of registrations
/// (EIP-8483), which are `Some` in a Heze state and `None` in a Gloas one: that is what
/// tells the two apart (see [`super::layout`]).
///
/// Izar removes the sync committees (EIP-8390) and the registrations again — an Izar
/// state holds empty registration lists, so that it is still `is_heze` — and adds the
/// attesting sets and the core entry budget (EIP-8558), which are `Some` in an Izar state
/// and `None` before it. Its validators, builders and PTC window are the Izar shapes. It
/// also replaces `pending_deposits`, empty in an Izar state, by
/// `pending_validator_deposits` (EIP-8394), `Some` exactly in one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconState {
    pub genesis_time: u64,
    pub genesis_validators_root: Bytes32,
    pub slot: Slot,
    pub fork: Fork,
    pub latest_block_header: BeaconBlockHeader,
    pub block_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
    pub state_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
    pub historical_roots: SszList<Bytes32, HISTORICAL_ROOTS_LIMIT>,
    pub eth1_data: Eth1Data,
    pub eth1_data_votes: SszList<Eth1Data, ETH1_DATA_VOTES_LIMIT>,
    pub eth1_deposit_index: u64,
    pub validators: ProgressiveList<Validator>,
    pub balances: ProgressiveList<Gwei>,
    pub randao_mixes: SszVector<Bytes32, EPOCHS_PER_HISTORICAL_VECTOR>,
    pub slashings: SszVector<Gwei, EPOCHS_PER_SLASHINGS_VECTOR>,
    pub previous_epoch_participation: ProgressiveList<u8>,
    pub current_epoch_participation: ProgressiveList<u8>,
    pub justification_bits: SszBitvector<JUSTIFICATION_BITS_LENGTH>,
    pub previous_justified_checkpoint: Checkpoint,
    pub current_justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    pub inactivity_scores: ProgressiveList<u64>,
    pub current_sync_committee: SyncCommittee,
    pub next_sync_committee: SyncCommittee,
    pub latest_block_hash: Bytes32,
    pub next_withdrawal_index: u64,
    pub next_withdrawal_validator_index: ValidatorIndex,
    pub historical_summaries: SszList<HistoricalSummary, HISTORICAL_ROOTS_LIMIT>,
    pub deposit_requests_start_index: u64,
    pub deposit_balance_to_consume: Gwei,
    pub exit_balance_to_consume: Gwei,
    pub earliest_exit_epoch: Epoch,
    pub consolidation_balance_to_consume: Gwei,
    pub earliest_consolidation_epoch: Epoch,
    pub pending_deposits: ProgressiveList<PendingDeposit>,
    pub pending_partial_withdrawals: ProgressiveList<PendingPartialWithdrawal>,
    pub pending_consolidations: ProgressiveList<PendingConsolidation>,
    pub proposer_lookahead: SszVector<ValidatorIndex, PROPOSER_LOOKAHEAD_LENGTH>,
    pub builders: ProgressiveList<Builder>,
    pub next_withdrawal_builder_index: BuilderIndex,
    pub execution_payload_availability: SszBitvector<SLOTS_PER_HISTORICAL_ROOT>,
    pub builder_pending_payments: SszVector<BuilderPendingPayment, BUILDER_PENDING_PAYMENTS_LENGTH>,
    pub builder_pending_withdrawals: ProgressiveList<BuilderPendingWithdrawal>,
    pub latest_execution_payload_bid: ExecutionPayloadBid,
    pub payload_expected_withdrawals: Withdrawals,
    pub ptc_window: SszVector<SszVector<ValidatorIndex, PTC_SIZE>, PTC_WINDOW_LENGTH>,
    pub validator_pq_registrations: Option<ProgressiveList<ValidatorPqRegistration>>,
    pub builder_pq_registrations: Option<ProgressiveList<BuilderPqRegistration>>,
    pub attesting_sets: Option<AttestingSets>,
    pub core_entry_balance: Option<Gwei>,
    pub pending_validator_deposits: Option<ProgressiveList<PendingValidatorDeposit>>,
}

impl BeaconState {
    /// Whether this is a state of Heze or a later fork.
    #[must_use]
    pub const fn is_heze(&self) -> bool {
        self.validator_pq_registrations.is_some()
    }

    /// Whether this is an Izar state.
    #[must_use]
    pub const fn is_izar(&self) -> bool {
        self.attesting_sets.is_some()
    }
}

layout! {
    #[ssz(progressive_container)]
    GloasState of BeaconState {
        genesis_time: u64,
        genesis_validators_root: Bytes32,
        slot: Slot,
        fork: Fork,
        latest_block_header: BeaconBlockHeader,
        block_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
        state_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
        historical_roots: SszList<Bytes32, HISTORICAL_ROOTS_LIMIT>,
        eth1_data: Eth1Data,
        eth1_data_votes: SszList<Eth1Data, ETH1_DATA_VOTES_LIMIT>,
        eth1_deposit_index: u64,
        validators: ProgressiveList<Validator>,
        balances: ProgressiveList<Gwei>,
        randao_mixes: SszVector<Bytes32, EPOCHS_PER_HISTORICAL_VECTOR>,
        slashings: SszVector<Gwei, EPOCHS_PER_SLASHINGS_VECTOR>,
        previous_epoch_participation: ProgressiveList<u8>,
        current_epoch_participation: ProgressiveList<u8>,
        justification_bits: SszBitvector<JUSTIFICATION_BITS_LENGTH>,
        previous_justified_checkpoint: Checkpoint,
        current_justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
        inactivity_scores: ProgressiveList<u64>,
        current_sync_committee: SyncCommittee,
        next_sync_committee: SyncCommittee,
        latest_block_hash: Bytes32,
        next_withdrawal_index: u64,
        next_withdrawal_validator_index: ValidatorIndex,
        historical_summaries: SszList<HistoricalSummary, HISTORICAL_ROOTS_LIMIT>,
        deposit_requests_start_index: u64,
        deposit_balance_to_consume: Gwei,
        exit_balance_to_consume: Gwei,
        earliest_exit_epoch: Epoch,
        consolidation_balance_to_consume: Gwei,
        earliest_consolidation_epoch: Epoch,
        pending_deposits: ProgressiveList<PendingDeposit>,
        pending_partial_withdrawals: ProgressiveList<PendingPartialWithdrawal>,
        pending_consolidations: ProgressiveList<PendingConsolidation>,
        proposer_lookahead: SszVector<ValidatorIndex, PROPOSER_LOOKAHEAD_LENGTH>,
        builders: ProgressiveList<Builder>,
        next_withdrawal_builder_index: BuilderIndex,
        execution_payload_availability: SszBitvector<SLOTS_PER_HISTORICAL_ROOT>,
        builder_pending_payments: SszVector<BuilderPendingPayment, BUILDER_PENDING_PAYMENTS_LENGTH>,
        builder_pending_withdrawals: ProgressiveList<BuilderPendingWithdrawal>,
        latest_execution_payload_bid: ExecutionPayloadBid,
        payload_expected_withdrawals: Withdrawals,
        ptc_window: SszVector<SszVector<ValidatorIndex, PTC_SIZE>, PTC_WINDOW_LENGTH>,
    }
    absent {
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        attesting_sets: None,
        core_entry_balance: None,
        pending_validator_deposits: None,
    }
}

layout! {
    #[ssz(
        progressive_container,
        active_fields = [1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    )]
    HezeState of BeaconState {
        genesis_time: u64,
        genesis_validators_root: Bytes32,
        slot: Slot,
        fork: Fork,
        latest_block_header: BeaconBlockHeader,
        block_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
        state_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
        historical_roots: SszList<Bytes32, HISTORICAL_ROOTS_LIMIT>,
        validators: ProgressiveList<Validator>,
        balances: ProgressiveList<Gwei>,
        randao_mixes: SszVector<Bytes32, EPOCHS_PER_HISTORICAL_VECTOR>,
        slashings: SszVector<Gwei, EPOCHS_PER_SLASHINGS_VECTOR>,
        previous_epoch_participation: ProgressiveList<u8>,
        current_epoch_participation: ProgressiveList<u8>,
        justification_bits: SszBitvector<JUSTIFICATION_BITS_LENGTH>,
        previous_justified_checkpoint: Checkpoint,
        current_justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
        inactivity_scores: ProgressiveList<u64>,
        current_sync_committee: SyncCommittee,
        next_sync_committee: SyncCommittee,
        latest_block_hash: Bytes32,
        next_withdrawal_index: u64,
        next_withdrawal_validator_index: ValidatorIndex,
        historical_summaries: SszList<HistoricalSummary, HISTORICAL_ROOTS_LIMIT>,
        deposit_balance_to_consume: Gwei,
        exit_balance_to_consume: Gwei,
        earliest_exit_epoch: Epoch,
        consolidation_balance_to_consume: Gwei,
        earliest_consolidation_epoch: Epoch,
        pending_deposits: ProgressiveList<PendingDeposit>,
        pending_partial_withdrawals: ProgressiveList<PendingPartialWithdrawal>,
        pending_consolidations: ProgressiveList<PendingConsolidation>,
        proposer_lookahead: SszVector<ValidatorIndex, PROPOSER_LOOKAHEAD_LENGTH>,
        builders: ProgressiveList<Builder>,
        next_withdrawal_builder_index: BuilderIndex,
        execution_payload_availability: SszBitvector<SLOTS_PER_HISTORICAL_ROOT>,
        builder_pending_payments: SszVector<BuilderPendingPayment, BUILDER_PENDING_PAYMENTS_LENGTH>,
        builder_pending_withdrawals: ProgressiveList<BuilderPendingWithdrawal>,
        latest_execution_payload_bid: ExecutionPayloadBid,
        payload_expected_withdrawals: Withdrawals,
        ptc_window: SszVector<SszVector<ValidatorIndex, PTC_SIZE>, PTC_WINDOW_LENGTH>,
        validator_pq_registrations: ProgressiveList<ValidatorPqRegistration>,
        builder_pq_registrations: ProgressiveList<BuilderPqRegistration>,
    }
    absent {
        eth1_data: Eth1Data::default(),
        eth1_data_votes: SszList::new(),
        eth1_deposit_index: 0,
        deposit_requests_start_index: 0,
        attesting_sets: None,
        core_entry_balance: None,
        pending_validator_deposits: None,
    }
}

layout! {
    #[ssz(
        progressive_container,
        active_fields = [1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1]
    )]
    IzarState of BeaconState {
        genesis_time: u64,
        genesis_validators_root: Bytes32,
        slot: Slot,
        fork: Fork,
        latest_block_header: BeaconBlockHeader,
        block_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
        state_roots: SszVector<Bytes32, SLOTS_PER_HISTORICAL_ROOT>,
        historical_roots: SszList<Bytes32, HISTORICAL_ROOTS_LIMIT>,
        validators: ProgressiveList<Izar<Validator>>,
        balances: ProgressiveList<Gwei>,
        randao_mixes: SszVector<Bytes32, EPOCHS_PER_HISTORICAL_VECTOR>,
        slashings: SszVector<Gwei, EPOCHS_PER_SLASHINGS_VECTOR>,
        previous_epoch_participation: ProgressiveList<u8>,
        current_epoch_participation: ProgressiveList<u8>,
        justification_bits: SszBitvector<JUSTIFICATION_BITS_LENGTH>,
        previous_justified_checkpoint: Checkpoint,
        current_justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
        inactivity_scores: ProgressiveList<u64>,
        latest_block_hash: Bytes32,
        next_withdrawal_index: u64,
        next_withdrawal_validator_index: ValidatorIndex,
        historical_summaries: SszList<HistoricalSummary, HISTORICAL_ROOTS_LIMIT>,
        deposit_balance_to_consume: Gwei,
        exit_balance_to_consume: Gwei,
        earliest_exit_epoch: Epoch,
        consolidation_balance_to_consume: Gwei,
        earliest_consolidation_epoch: Epoch,
        pending_partial_withdrawals: ProgressiveList<PendingPartialWithdrawal>,
        pending_consolidations: ProgressiveList<PendingConsolidation>,
        proposer_lookahead: SszVector<ValidatorIndex, PROPOSER_LOOKAHEAD_LENGTH>,
        builders: ProgressiveList<Izar<Builder>>,
        next_withdrawal_builder_index: BuilderIndex,
        execution_payload_availability: SszBitvector<SLOTS_PER_HISTORICAL_ROOT>,
        builder_pending_payments: SszVector<BuilderPendingPayment, BUILDER_PENDING_PAYMENTS_LENGTH>,
        builder_pending_withdrawals: ProgressiveList<BuilderPendingWithdrawal>,
        latest_execution_payload_bid: ExecutionPayloadBid,
        payload_expected_withdrawals: Withdrawals,
        ptc_window: SszVector<SszVector<ValidatorIndex, PTC_SIZE_IZAR>, PTC_WINDOW_LENGTH>,
        attesting_sets: AttestingSets,
        core_entry_balance: Gwei,
        pending_validator_deposits: ProgressiveList<PendingValidatorDeposit>,
    }
    absent {
        eth1_data: Eth1Data::default(),
        eth1_data_votes: SszList::new(),
        eth1_deposit_index: 0,
        current_sync_committee: SyncCommittee::empty(),
        next_sync_committee: SyncCommittee::empty(),
        deposit_requests_start_index: 0,
        pending_deposits: ProgressiveList::new(),
        validator_pq_registrations: Some(ProgressiveList::new()),
        builder_pq_registrations: Some(ProgressiveList::new()),
    }
}

/// Where a state's first offset sits — before every field Heze removes or adds, so the
/// same place in both forks — and what it says in Heze: the Gloas fixed part
/// (3,134,845 bytes) without the 92 of the four removed fields and with the two new
/// offsets.
const STATE_OFFSET_POSITION: usize = 524_464;
const HEZE_STATE_FIXED_LENGTH: usize = 3_134_761;
/// What it says in Izar: the Heze fixed part without the two sync committees (24,624
/// bytes each), with a PTC window of `PTC_SIZE_IZAR` members a slot (448 × 8 × 96 bytes
/// fewer), an offset for the attesting sets where the two registration offsets were, and
/// the core entry balance. The offset of the validator deposits stands for the one of the
/// pending deposits (EIP-8394).
const IZAR_STATE_FIXED_LENGTH: usize = HEZE_STATE_FIXED_LENGTH
    - 2 * (SYNC_COMMITTEE_SIZE + 1) * 48
    - (PTC_SIZE - PTC_SIZE_IZAR) * 8 * PTC_WINDOW_LENGTH
    - 4
    + 8;

forked!(BeaconState { is_izar => IzarState, is_heze => HezeState, _ => GloasState }, |bytes| {
    if offset_at(bytes, STATE_OFFSET_POSITION) == Some(IZAR_STATE_FIXED_LENGTH) {
        IzarState::from_ssz_bytes(bytes).map(IzarState::into_container)
    } else if offset_at(bytes, STATE_OFFSET_POSITION) == Some(HEZE_STATE_FIXED_LENGTH) {
        HezeState::from_ssz_bytes(bytes).map(HezeState::into_container)
    } else {
        GloasState::from_ssz_bytes(bytes).map(GloasState::into_container)
    }
});
