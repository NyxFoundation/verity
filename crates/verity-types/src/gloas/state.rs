//! The Gloas beacon state: forty-six fields, in the specification's order.
//!
//! Nothing in Verity advances this state yet. It is decoded for one purpose — a checkpoint
//! anchor: the genesis parameters, the fork, the finalized checkpoint, and the header whose
//! root names the block the node starts from.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszBitvector, SszList, SszVector};

use super::builder::{Builder, BuilderPendingPayment, BuilderPendingWithdrawal};
use super::execution::{ExecutionPayloadBid, Withdrawal};
use super::misc::{
    BeaconBlockHeader, Checkpoint, Epoch, Eth1Data, Fork, HistoricalSummary, PendingConsolidation,
    PendingDeposit, PendingPartialWithdrawal, SyncCommittee, Validator,
};
use super::preset::{
    BUILDER_PENDING_PAYMENTS_LENGTH, EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR,
    ETH1_DATA_VOTES_LIMIT, HISTORICAL_ROOTS_LIMIT, JUSTIFICATION_BITS_LENGTH,
    PROPOSER_LOOKAHEAD_LENGTH, PTC_SIZE, PTC_WINDOW_LENGTH, SLOTS_PER_HISTORICAL_ROOT,
};
use super::{BuilderIndex, Gwei};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// The beacon state.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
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
    pub payload_expected_withdrawals: ProgressiveList<Withdrawal>,
    pub ptc_window: SszVector<SszVector<ValidatorIndex, PTC_SIZE>, PTC_WINDOW_LENGTH>,
}
