//! A state to test with, for this crate and the ones above it.

use libssz_types::{ProgressiveList, SszBitvector, SszList};
use verity_types::beacon::{
    BeaconBlockHeader, BeaconState, Checkpoint, Eth1Data, ExecutionPayloadBid, Fork, SyncCommittee,
    Validator,
};
use verity_types::{Slot, ValidatorIndex};

fn vector<T: Clone, V: TryFrom<Vec<T>>>(value: T, length: usize) -> V {
    V::try_from(vec![value; length])
        .ok()
        .expect("the length is the type's")
}

/// A state with `validators` active validators of 32 ETH and nothing else.
#[must_use]
pub fn state(validators: usize) -> BeaconState {
    let committee = || SyncCommittee {
        pubkeys: vector([0u8; 48], 512),
        aggregate_pubkey: [0u8; 48],
    };
    let validator = Validator {
        pubkey: [0u8; 48],
        withdrawal_credentials: [0u8; 32],
        effective_balance: 32_000_000_000,
        slashed: false,
        activation_eligibility_epoch: 0,
        activation_epoch: 0,
        exit_epoch: u64::MAX,
        withdrawable_epoch: u64::MAX,
        vrf_root: [0u8; 40],
    };
    BeaconState {
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        genesis_time: 0,
        genesis_validators_root: [0u8; 32],
        slot: Slot(0),
        fork: Fork::default(),
        latest_block_header: BeaconBlockHeader::default(),
        block_roots: vector([0u8; 32], 8192),
        state_roots: vector([0u8; 32], 8192),
        historical_roots: SszList::new(),
        eth1_data: Eth1Data::default(),
        eth1_data_votes: SszList::new(),
        eth1_deposit_index: 0,
        validators: ProgressiveList::from(vec![validator; validators]),
        balances: ProgressiveList::from(vec![32_000_000_000; validators]),
        randao_mixes: vector([0u8; 32], 65_536),
        slashings: vector(0u64, 8192),
        previous_epoch_participation: ProgressiveList::from(vec![0u8; validators]),
        current_epoch_participation: ProgressiveList::from(vec![0u8; validators]),
        justification_bits: SszBitvector::new(),
        previous_justified_checkpoint: Checkpoint::default(),
        current_justified_checkpoint: Checkpoint::default(),
        finalized_checkpoint: Checkpoint::default(),
        inactivity_scores: ProgressiveList::from(vec![0u64; validators]),
        current_sync_committee: committee(),
        next_sync_committee: committee(),
        latest_block_hash: [0u8; 32],
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: ValidatorIndex(0),
        historical_summaries: SszList::new(),
        deposit_requests_start_index: 0,
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: 0,
        earliest_exit_epoch: 0,
        consolidation_balance_to_consume: 0,
        earliest_consolidation_epoch: 0,
        pending_deposits: ProgressiveList::new(),
        pending_partial_withdrawals: ProgressiveList::new(),
        pending_consolidations: ProgressiveList::new(),
        proposer_lookahead: vector(ValidatorIndex(0), 64),
        builders: ProgressiveList::new(),
        next_withdrawal_builder_index: 0,
        execution_payload_availability: SszBitvector::new(),
        builder_pending_payments: vector(Default::default(), 64),
        builder_pending_withdrawals: ProgressiveList::new(),
        latest_execution_payload_bid: ExecutionPayloadBid {
            parent_block_hash: [0u8; 32],
            parent_block_root: [0u8; 32],
            block_hash: [0xe0; 32],
            prev_randao: [0u8; 32],
            fee_recipient: [0u8; 20],
            gas_limit: 0,
            builder_index: 0,
            slot: Slot(0),
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: Default::default(),
            execution_requests_root: [0u8; 32],
        },
        payload_expected_withdrawals: Default::default(),
        ptc_window: vector(vector(ValidatorIndex(0), 512), 96),
        validator_preregistrations: None,
        builder_preregistrations: None,
        aggregation_committee_window: None,
    }
}
