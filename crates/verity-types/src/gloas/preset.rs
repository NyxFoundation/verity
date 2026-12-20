//! The mainnet preset values that fix a container's shape.
//!
//! Only lengths and limits that appear in a type are here. Values that steer behaviour —
//! churn limits, reward quotients — arrive with the state transition that reads them.
//! Source: `presets/mainnet/*.yaml` at `v1.7.0-beta.5`.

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
