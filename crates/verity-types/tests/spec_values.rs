//! The generated values hang together: a container's length is the preset value the
//! specification derives it from, and the invariants the specification states between
//! values hold for both shipped configurations.

use verity_types::{
    BeaconState, Config, PayloadTimelinessCommittee, VRFProof,
    constants::{VRF_TREE_DEPTH, XMSS_SIGNATURE_SIZE},
    preset::{
        self, ATTESTING_SET_EPOCHS, ATTESTING_SET_LIMIT, EPOCHS_PER_HISTORICAL_VECTOR,
        EPOCHS_PER_SLASHINGS_VECTOR, MIN_SEED_LOOKAHEAD, PTC_SIZE_PQ, SLOTS_PER_EPOCH,
        SLOTS_PER_HISTORICAL_ROOT,
    },
    ssz::{ByteVector, encode},
};

#[test]
fn container_lengths_are_the_preset_values() {
    let state = BeaconState::default();
    assert_eq!(
        state.block_roots.as_slice().len() as u64,
        SLOTS_PER_HISTORICAL_ROOT
    );
    assert_eq!(
        state.state_roots.as_slice().len() as u64,
        SLOTS_PER_HISTORICAL_ROOT
    );
    assert_eq!(
        state.randao_mixes.as_slice().len() as u64,
        EPOCHS_PER_HISTORICAL_VECTOR
    );
    assert_eq!(
        state.slashings.as_slice().len() as u64,
        EPOCHS_PER_SLASHINGS_VECTOR
    );
    assert_eq!(
        state.proposer_lookahead.as_slice().len() as u64,
        (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH
    );
    assert_eq!(
        state.execution_payload_availability.len() as u64,
        SLOTS_PER_HISTORICAL_ROOT
    );
    assert_eq!(
        state.builder_pending_payments.as_slice().len() as u64,
        2 * SLOTS_PER_EPOCH
    );
    assert_eq!(
        state.attesting_sets.as_slice().len() as u64,
        ATTESTING_SET_EPOCHS
    );
    assert_eq!(
        PayloadTimelinessCommittee::default().as_slice().len() as u64,
        PTC_SIZE_PQ
    );
    assert_eq!(
        VRFProof::default().as_slice().len() as u64,
        VRF_TREE_DEPTH + 1
    );
    assert_eq!(
        verity_types::XMSSSignature::default().as_bytes().len() as u64,
        XMSS_SIGNATURE_SIZE
    );
    // A default state is a valid value of its type.
    encode(&state).expect("the default BeaconState encodes");
}

#[test]
fn the_build_uses_one_preset() {
    let expected = if cfg!(feature = "minimal") {
        ("minimal", 8)
    } else {
        ("mainnet", 32)
    };
    assert_eq!((preset::PRESET_BASE, SLOTS_PER_EPOCH), expected);
    assert_eq!(preset::mainnet::SLOTS_PER_EPOCH, 32);
    assert_eq!(preset::minimal::SLOTS_PER_EPOCH, 8);
}

#[test]
fn shipped_configurations_meet_the_stated_invariants() {
    let (mainnet, minimal) = (Config::mainnet(), Config::minimal());
    assert_eq!(
        (mainnet.preset_base, minimal.preset_base),
        ("mainnet", "minimal")
    );
    assert_ne!(mainnet, minimal);
    assert_eq!(
        mainnet.pq_fork_version,
        ByteVector([0xef, 0x00, 0x00, 0x00])
    );
    assert_eq!(
        minimal.pq_fork_version,
        ByteVector([0xef, 0x00, 0x00, 0x01])
    );
    assert_eq!(mainnet.blob_schedule.len(), 2);
    assert!(minimal.blob_schedule.is_empty() && minimal.gas_limit_schedule.is_empty());

    for config in [&mainnet, &minimal] {
        // "`CORE_SIZE + ORBIT_SIZE` must not exceed `ATTESTING_SET_LIMIT`."
        assert!(config.core_size + config.orbit_size <= ATTESTING_SET_LIMIT);
        assert!(config.slot_duration_ms > 0);
    }

    // "`MAX_ATTESTATION_SIGNATURES_PER_BLOCK` ... must be at least
    // `2 * (CORE_SIZE + ORBIT_SIZE) // SLOTS_PER_EPOCH` more than"
    // `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`. Stated for the mainnet preset with the
    // mainnet configuration; the minimal preset's customized limits do not claim it.
    let room = preset::mainnet::MAX_ATTESTATION_SIGNATURES_PER_BLOCK
        - preset::mainnet::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK;
    assert!(
        room >= 2 * (mainnet.core_size + mainnet.orbit_size) / preset::mainnet::SLOTS_PER_EPOCH
    );
}

#[test]
fn a_config_file_is_read_over_the_preset() {
    let yaml = "PRESET_BASE: 'PRESET'\n# a comment\nPQ_FORK_EPOCH: 7\nPQ_FORK_VERSION: 0x0a0b0c0d\n\
                TERMINAL_TOTAL_DIFFICULTY: 256\nUNKNOWN_KEY: 1\nGAS_LIMIT_SCHEDULE: []\n\
                BLOB_SCHEDULE:\n  - EPOCH: 3\n    MAX_BLOBS_PER_BLOCK: 15\n  - EPOCH: 9\n    MAX_BLOBS_PER_BLOCK: 21\n\
                DEPOSIT_CONTRACT_ADDRESS: 0x1234567890123456789012345678901234567890\n"
        .replace("PRESET", verity_types::preset::PRESET_BASE);
    let config = Config::preset().with_yaml(&yaml).expect("reads");
    assert_eq!(config.pq_fork_epoch, 7);
    assert_eq!(config.pq_fork_version.0, [0x0a, 0x0b, 0x0c, 0x0d]);
    assert_eq!(config.terminal_total_difficulty.0[..2], [0, 1]);
    assert_eq!(config.blob_schedule.len(), 2);
    assert_eq!(config.blob_schedule[1].max_blobs_per_block, 21);
    assert!(config.gas_limit_schedule.is_empty());
    assert_eq!(config.deposit_contract_address.0[0], 0x12);
    // Everything else is the preset's.
    assert_eq!(config.slot_duration_ms, Config::preset().slot_duration_ms);

    for bad in [
        "PQ_FORK_EPOCH: x",
        "PQ_FORK_VERSION: 0x0a",
        "PQ_FORK_VERSION: 0a0b0c0d",
        "TERMINAL_TOTAL_DIFFICULTY: 1e3",
        "TERMINAL_TOTAL_DIFFICULTY: 999999999999999999999999999999999999999999999999999999999999999999999999999999999",
        "PRESET_BASE: other",
        "no colon here",
        "BLOB_SCHEDULE: 3",
        "BLOB_SCHEDULE:\n  - EPOCH: 3",
        "BLOB_SCHEDULE:\n  - EPOCH: 3\n    OTHER: 1",
    ] {
        let error = Config::preset().with_yaml(bad).expect_err(bad);
        assert!(!error.to_string().is_empty());
    }
}
