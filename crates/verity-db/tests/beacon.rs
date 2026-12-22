//! The beacon node's database: what one finalization writes, what a restart reads back,
//! and what age deletes.

use libssz_types::{ProgressiveList, SszBitvector, SszList};
use verity_db::{
    BeaconRepository, ColumnFamily, FinalizedCommit, MemoryBackend, RocksBackend, StorageError,
};
use verity_types::beacon::{
    BeaconBlock, BeaconBlockBody, BeaconBlockHeader, BeaconState, Checkpoint, DataColumnSidecar,
    Eth1Data, ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests,
    Fork, SignedBeaconBlock, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
    SyncAggregate, SyncCommittee,
};
use verity_types::{Bytes32, Slot, ValidatorIndex};

fn vector<T: Clone, V: TryFrom<Vec<T>>>(value: T, length: usize) -> V {
    V::try_from(vec![value; length])
        .ok()
        .expect("the length is the type's")
}

fn requests() -> ExecutionRequests {
    ExecutionRequests {
        builder_preregistrations: None,
        validator_preregistrations: None,
        voluntary_exits: None,
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        deposits: ProgressiveList::new(),
        withdrawals: Default::default(),
        consolidations: Default::default(),
        builder_deposits: Default::default(),
        builder_exits: Default::default(),
    }
}

fn bid(slot: u64) -> ExecutionPayloadBid {
    ExecutionPayloadBid {
        parent_block_hash: [0; 32],
        parent_block_root: [0; 32],
        block_hash: [0xe0; 32],
        prev_randao: [0; 32],
        fee_recipient: [0; 20],
        gas_limit: 0,
        builder_index: 0,
        slot: Slot(slot),
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: Default::default(),
        execution_requests_root: [0; 32],
    }
}

/// An empty state at `slot`: no validators, nothing pending.
fn state(slot: u64) -> BeaconState {
    let committee = || SyncCommittee {
        pubkeys: vector([0u8; 48], 512),
        aggregate_pubkey: [0u8; 48],
    };
    BeaconState {
        aggregation_committee_window: None,
        builder_preregistrations: None,
        validator_preregistrations: None,
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        genesis_time: 0,
        genesis_validators_root: [0u8; 32],
        slot: Slot(slot),
        fork: Fork::default(),
        latest_block_header: BeaconBlockHeader::default(),
        block_roots: vector([0u8; 32], 8192),
        state_roots: vector([0u8; 32], 8192),
        historical_roots: SszList::new(),
        eth1_data: Eth1Data::default(),
        eth1_data_votes: SszList::new(),
        eth1_deposit_index: 0,
        validators: ProgressiveList::new(),
        balances: ProgressiveList::new(),
        randao_mixes: vector([0u8; 32], 65_536),
        slashings: vector(0u64, 8192),
        previous_epoch_participation: ProgressiveList::new(),
        current_epoch_participation: ProgressiveList::new(),
        justification_bits: SszBitvector::new(),
        previous_justified_checkpoint: Checkpoint::default(),
        current_justified_checkpoint: Checkpoint::default(),
        finalized_checkpoint: Checkpoint::default(),
        inactivity_scores: ProgressiveList::new(),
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
        latest_execution_payload_bid: bid(slot),
        payload_expected_withdrawals: Default::default(),
        ptc_window: vector(vector(ValidatorIndex(0), 512), 96),
    }
}

fn block(slot: u64) -> SignedBeaconBlock {
    SignedBeaconBlock {
        xmss_signature: None,
        message: BeaconBlock {
            slot: Slot(slot),
            proposer_index: ValidatorIndex(0),
            parent_root: [0; 32],
            state_root: [0; 32],
            body: BeaconBlockBody {
                proof: None,
                vrf_reveal: None,
                randao_reveal: [0; 96],
                eth1_data: Eth1Data::default(),
                graffiti: [0; 32],
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                sync_aggregate: SyncAggregate {
                    sync_committee_bits: SszBitvector::new(),
                    sync_committee_signature: [0; 96],
                },
                bls_to_execution_changes: Default::default(),
                signed_execution_payload_bid: SignedExecutionPayloadBid {
                    xmss_signature: None,
                    message: bid(slot),
                    signature: [0; 96],
                },
                payload_attestations: Default::default(),
                parent_execution_requests: requests(),
            },
        },
        signature: [0; 96],
    }
}

fn envelope(root: Bytes32, slot: u64) -> SignedExecutionPayloadEnvelope {
    SignedExecutionPayloadEnvelope {
        xmss_signature: None,
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: [0; 32],
                fee_recipient: [0; 20],
                state_root: [0; 32],
                receipts_root: [0; 32],
                logs_bloom: [0; 256],
                prev_randao: [0; 32],
                block_number: 0,
                gas_limit: 0,
                gas_used: 0,
                timestamp: 0,
                extra_data: SszList::new(),
                base_fee_per_gas: [0; 32],
                block_hash: [0xe0; 32],
                transactions: Default::default(),
                withdrawals: Default::default(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: ProgressiveList::new(),
                slot_number: slot,
            },
            execution_requests: requests(),
            builder_index: 0,
            beacon_block_root: root,
            parent_beacon_block_root: [0; 32],
        },
        signature: [0; 96],
    }
}

fn sidecar(root: Bytes32, slot: u64, index: u64) -> DataColumnSidecar {
    DataColumnSidecar {
        index,
        column: Default::default(),
        kzg_proofs: Default::default(),
        slot: Slot(slot),
        beacon_block_root: root,
    }
}

/// Writes one finalization of the blocks at `slots`, each with its payload and columns 3
/// and 7. A block's root here is its slot repeated: the repository takes roots as given.
fn finalize<B: verity_db::StorageBackend>(
    repository: &mut BeaconRepository<B>,
    slots: &[u64],
    served_from: Option<u64>,
) {
    let roots: Vec<Bytes32> = slots.iter().map(|slot| [*slot as u8; 32]).collect();
    let blocks: Vec<SignedBeaconBlock> = slots.iter().map(|slot| block(*slot)).collect();
    let envelopes: Vec<_> = roots
        .iter()
        .zip(slots)
        .map(|(root, slot)| envelope(*root, *slot))
        .collect();
    let columns: Vec<_> = roots
        .iter()
        .zip(slots)
        .flat_map(|(root, slot)| [sidecar(*root, *slot, 3), sidecar(*root, *slot, 7)])
        .collect();
    let anchor = state(slots.last().copied().unwrap_or_default());
    repository
        .commit_finalized(&FinalizedCommit {
            blocks: &roots.iter().copied().zip(&blocks).collect::<Vec<_>>(),
            envelopes: &roots.iter().copied().zip(&envelopes).collect::<Vec<_>>(),
            columns: &columns.iter().collect::<Vec<_>>(),
            anchor: &anchor,
            served_from: served_from.map(Slot),
        })
        .expect("committed");
}

#[test]
fn should_read_back_what_a_finalization_wrote() {
    let mut repository = BeaconRepository::new(MemoryBackend::new());
    assert_eq!(repository.anchor().expect("read"), None);
    assert_eq!(repository.blocks_from().expect("read"), None);

    finalize(&mut repository, &[5, 6, 8], Some(5));
    finalize(&mut repository, &[9, 12], None);

    assert_eq!(repository.blocks_from().expect("read"), Some(Slot(5)));
    // The anchor is the last finalization's, not the first's.
    assert_eq!(repository.anchor().expect("read"), Some(state(12)));
    assert_eq!(repository.block(&[8; 32]).expect("read"), Some(block(8)));
    assert_eq!(
        repository.envelope(&[9; 32]).expect("read"),
        Some(envelope([9; 32], 9))
    );
    assert_eq!(
        repository.column(&[6; 32], 7).expect("read"),
        Some(sidecar([6; 32], 6, 7))
    );
    assert_eq!(repository.column(&[6; 32], 4).expect("read"), None);
    assert_eq!(repository.block(&[7; 32]).expect("read"), None);

    // By slot, in order, the empty slots absent and the end exclusive.
    let slots = |start, end| -> Vec<u64> {
        repository
            .finalized_roots(Slot(start), Slot(end))
            .expect("read")
            .into_iter()
            .map(|(slot, root)| {
                assert_eq!(root, [slot.0 as u8; 32]);
                slot.0
            })
            .collect()
    };
    assert_eq!(slots(0, 100), [5, 6, 8, 9, 12]);
    assert_eq!(slots(6, 9), [6, 8]);
    assert_eq!(slots(10, 12), [0u64; 0]);
}

#[test]
fn should_delete_columns_sooner_than_blocks_and_only_what_expired() {
    let mut repository = BeaconRepository::new(MemoryBackend::new());
    finalize(&mut repository, &[5, 6, 8, 9, 12], Some(5));

    // Columns below slot 9 expire; blocks below slot 6 do.
    repository.prune(Slot(6), Slot(9)).expect("pruned");
    assert_eq!(repository.blocks_from().expect("read"), Some(Slot(6)));
    assert_eq!(repository.block(&[5; 32]).expect("read"), None);
    assert_eq!(repository.envelope(&[5; 32]).expect("read"), None);
    assert!(repository.block(&[6; 32]).expect("read").is_some());
    assert!(repository.envelope(&[8; 32]).expect("read").is_some());
    for (slot, held) in [(5u8, false), (6, false), (8, false), (9, true), (12, true)] {
        for index in [3, 7] {
            assert_eq!(
                repository
                    .column(&[slot; 32], index)
                    .expect("read")
                    .is_some(),
                held,
                "column {index} of slot {slot}"
            );
        }
    }
    assert_eq!(
        repository
            .finalized_roots(Slot(0), Slot(100))
            .expect("read")
            .len(),
        4
    );

    // A floor that has not moved deletes nothing, and one below it does not move back.
    repository.prune(Slot(6), Slot(9)).expect("pruned");
    repository.prune(Slot(2), Slot(3)).expect("pruned");
    assert_eq!(repository.blocks_from().expect("read"), Some(Slot(6)));
    assert!(repository.column(&[9; 32], 3).expect("read").is_some());

    // The column floor never trails the block floor.
    repository.prune(Slot(10), Slot(0)).expect("pruned");
    assert!(repository.column(&[9; 32], 3).expect("read").is_none());
    assert!(repository.column(&[12; 32], 3).expect("read").is_some());
    assert_eq!(repository.blocks_from().expect("read"), Some(Slot(10)));
}

#[test]
fn should_survive_a_restart_on_rocksdb() {
    let directory = tempfile::tempdir().expect("a directory");
    let open = || {
        BeaconRepository::new(
            RocksBackend::open_tables(directory.path(), &ColumnFamily::BEACON).expect("opened"),
        )
    };
    {
        let mut repository = open();
        finalize(&mut repository, &[5, 6, 8], Some(5));
        repository.prune(Slot(6), Slot(8)).expect("pruned");
    }
    let repository = open();
    assert_eq!(repository.anchor().expect("read"), Some(state(8)));
    assert_eq!(repository.blocks_from().expect("read"), Some(Slot(6)));
    assert_eq!(repository.block(&[6; 32]).expect("read"), Some(block(6)));
    assert!(repository.column(&[6; 32], 3).expect("read").is_none());
    assert!(repository.column(&[8; 32], 3).expect("read").is_some());
    assert_eq!(
        repository
            .finalized_roots(Slot(0), Slot(100))
            .expect("read")
            .len(),
        2
    );
}

#[test]
fn should_not_open_one_node_s_database_as_the_other_s() {
    let beacon = tempfile::tempdir().expect("a directory");
    drop(RocksBackend::open_tables(beacon.path(), &ColumnFamily::BEACON).expect("opened"));
    assert!(matches!(
        RocksBackend::open(beacon.path()),
        Err(StorageError::ColumnFamilySet { .. })
    ));

    let lean = tempfile::tempdir().expect("a directory");
    drop(RocksBackend::open(lean.path()).expect("opened"));
    assert!(matches!(
        RocksBackend::open_tables(lean.path(), &ColumnFamily::BEACON),
        Err(StorageError::ColumnFamilySet { .. })
    ));
}
