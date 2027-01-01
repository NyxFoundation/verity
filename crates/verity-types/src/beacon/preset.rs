//! The mainnet preset values that fix a container's shape.
//!
//! Only lengths and limits that appear in a type are here. Values that steer behaviour —
//! churn limits, reward quotients — arrive with the state transition that reads them.
//! Source: `presets/mainnet/*.yaml` at `v1.7.0`.

/// Slots in an epoch.
pub const SLOTS_PER_EPOCH: usize = 32;
/// Length of the block-root and state-root history vectors.
pub const SLOTS_PER_HISTORICAL_ROOT: usize = 8192;
/// Limit of the frozen `historical_roots` list and of `historical_summaries`.
pub const HISTORICAL_ROOTS_LIMIT: usize = 1 << 24;
/// Limit of `eth1_data_votes`: `EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH`.
pub const ETH1_DATA_VOTES_LIMIT: usize = 64 * SLOTS_PER_EPOCH;
/// Length of the RANDAO mix vector.
pub const EPOCHS_PER_HISTORICAL_VECTOR: usize = 65_536;
/// Length of the slashings vector.
pub const EPOCHS_PER_SLASHINGS_VECTOR: usize = 8192;
/// Bits in `justification_bits`.
pub const JUSTIFICATION_BITS_LENGTH: usize = 4;
/// Members of a sync committee.
pub const SYNC_COMMITTEE_SIZE: usize = 512;
/// Members of one of the four sync subcommittees a contribution covers:
/// `SYNC_COMMITTEE_SIZE // SYNC_COMMITTEE_SUBNET_COUNT`.
pub const SYNC_SUBCOMMITTEE_SIZE: usize = SYNC_COMMITTEE_SIZE / 4;
/// Committees in a slot, which is the width of an attestation's `committee_bits`.
pub const MAX_COMMITTEES_PER_SLOT: usize = 64;
/// Length of a deposit's Merkle proof: `DEPOSIT_CONTRACT_TREE_DEPTH + 1`.
pub const DEPOSIT_PROOF_LENGTH: usize = 33;
/// Bytes of an execution payload's logs bloom.
pub const BYTES_PER_LOGS_BLOOM: usize = 256;
/// Limit of an execution payload's `extra_data`.
pub const MAX_EXTRA_DATA_BYTES: usize = 32;
/// Epochs of proposer seed lookahead.
pub const MIN_SEED_LOOKAHEAD: usize = 1;
/// Length of `proposer_lookahead`: `(MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`.
pub const PROPOSER_LOOKAHEAD_LENGTH: usize = (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH;
/// Members of a payload timeliness committee.
pub const PTC_SIZE: usize = 512;
/// Length of `ptc_window`: `(MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH`.
pub const PTC_WINDOW_LENGTH: usize = (MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH;
/// Length of `builder_pending_payments`: `2 * SLOTS_PER_EPOCH`.
pub const BUILDER_PENDING_PAYMENTS_LENGTH: usize = 2 * SLOTS_PER_EPOCH;

/// `MAX_VALIDATORS_PER_COMMITTEE`.
pub const MAX_VALIDATORS_PER_COMMITTEE: usize = 2048;
/// The `LIMIT` of `AggregationBits` and `AttestingIndices`: every committee of a slot.
pub const MAX_ATTESTERS_PER_SLOT: usize = MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT;
/// `MAX_PROPOSER_SLASHINGS`.
pub const MAX_PROPOSER_SLASHINGS: usize = 16;
/// `MAX_ATTESTER_SLASHINGS_ELECTRA`.
pub const MAX_ATTESTER_SLASHINGS_ELECTRA: usize = 1;
/// `MAX_ATTESTATIONS_ELECTRA`.
pub const MAX_ATTESTATIONS_ELECTRA: usize = 8;
/// The `LIMIT` of `Deposits`: a Gloas block carries none.
pub const MAX_DEPOSITS_GLOAS: usize = 0;
/// `MAX_VOLUNTARY_EXITS`.
pub const MAX_VOLUNTARY_EXITS: usize = 16;
/// `MAX_BLS_TO_EXECUTION_CHANGES`.
pub const MAX_BLS_TO_EXECUTION_CHANGES: usize = 16;
/// `MAX_PAYLOAD_ATTESTATIONS`.
pub const MAX_PAYLOAD_ATTESTATIONS: usize = 4;
/// `MAX_WITHDRAWALS_PER_PAYLOAD`.
pub const MAX_WITHDRAWALS_PER_PAYLOAD: usize = 16;
/// `MAX_TRANSACTIONS_PER_PAYLOAD`.
pub const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1 << 20;
/// `MAX_BLOB_COMMITMENTS_PER_BLOCK`.
pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;
/// `MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD`.
pub const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;
/// `MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD`.
pub const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;
/// `MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD`.
pub const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
/// `MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD`.
pub const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: usize = 16;

/// `MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD` (Heze).
pub const MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: usize = 1024;
/// `MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD` (Heze).
pub const MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: usize = 1024;

// --- Izar (`presets/mainnet/izar.yaml` at `v1.7.5`) -------------------------------------------

/// `PTC_SIZE_IZAR`.
pub const PTC_SIZE_IZAR: usize = 64;
/// `ATTESTING_SET_EPOCHS`.
pub const ATTESTING_SET_EPOCHS: usize = 3;
/// `ATTESTING_SET_LIMIT`: 2**14 at `v1.7.5`, and 2**15 in the Orbit measurements commit
/// on top of it (`3da78e0f`), whose largest core does not fit the smaller one. It bounds a
/// progressive list, so it is what the decoder accepts and no part of a root: the larger
/// value reads every state the smaller one does.
pub const ATTESTING_SET_LIMIT: usize = 1 << 15;
/// `MAX_ATTESTATIONS_IZAR`.
pub const MAX_ATTESTATIONS_IZAR: usize = 16;
/// `MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD` (EIP-8394).
pub const MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
/// `MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD` (EIP-8394).
pub const MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
