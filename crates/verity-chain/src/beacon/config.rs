//! The configuration values the Gloas transition reads: the part of `config.yaml` that
//! steers behaviour rather than naming the network on the wire.
//!
//! Presets (mainnet, compile-time) are constants in [`super::helpers`]; these are the
//! per-network values a devnet may change. Defaults are `configs/mainnet.yaml` at
//! `v1.7.0`.

use verity_types::beacon::{BeaconState, BlobParameters, Epoch, Version};

use super::validator::ATTESTATION_SUBNET_COUNT;

/// Per-network configuration of the state transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainConfig {
    /// `GENESIS_FORK_VERSION`: the deposit domains are computed from it.
    pub genesis_fork_version: Version,
    /// `CAPELLA_FORK_VERSION`: voluntary exits are signed over it for good (EIP-7044).
    pub capella_fork_version: Version,
    /// `GLOAS_FORK_EPOCH`.
    pub gloas_fork_epoch: Epoch,
    /// `HEZE_FORK_VERSION`: what the state's fork becomes at the upgrade.
    pub heze_fork_version: Version,
    /// `HEZE_FORK_EPOCH`: where a Gloas state is upgraded. `u64::MAX` is never.
    pub heze_fork_epoch: Epoch,
    /// `PQ_FORK_VERSION`: what the state's fork becomes at the upgrade.
    pub pq_fork_version: Version,
    /// `PQ_FORK_EPOCH`: where a Heze state is upgraded. `u64::MAX` is never.
    pub pq_fork_epoch: Epoch,
    /// `X_MAX_COMMITTEE_COUNT_PER_SLOT`: PQ's cap on the committees of a slot.
    pub x_max_committee_count_per_slot: u64,
    /// `X_COMMITTEE_COUNTS`: when not empty, the committees per slot of PQ, each entry
    /// held for eight epochs in turn.
    pub x_committee_counts: Vec<u64>,
    /// `ATTESTATION_SUBNET_COUNT_PQ`: the attestation subnets of PQ, 1 to
    /// [`ATTESTATION_SUBNET_COUNT`].
    pub attestation_subnet_count_pq: u64,
    /// `SUBNETS_PER_NODE_PQ`: how many of them a node stays on, no more than there are.
    pub subnets_per_node_pq: u64,
    /// `SLOT_DURATION_MS`.
    pub slot_duration_ms: u64,
    /// `SHARD_COMMITTEE_PERIOD`.
    pub shard_committee_period: u64,
    /// `MIN_VALIDATOR_WITHDRAWABILITY_DELAY`.
    pub min_validator_withdrawability_delay: u64,
    /// `MIN_BUILDER_WITHDRAWABILITY_DELAY`.
    pub min_builder_withdrawability_delay: u64,
    /// `EJECTION_BALANCE`.
    pub ejection_balance: u64,
    /// `INACTIVITY_SCORE_BIAS`.
    pub inactivity_score_bias: u64,
    /// `INACTIVITY_SCORE_RECOVERY_RATE`.
    pub inactivity_score_recovery_rate: u64,
    /// `MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA`.
    pub min_per_epoch_churn_limit_electra: u64,
    /// `CHURN_LIMIT_QUOTIENT_GLOAS`.
    pub churn_limit_quotient_gloas: u64,
    /// `CONSOLIDATION_CHURN_LIMIT_QUOTIENT`.
    pub consolidation_churn_limit_quotient: u64,
    /// `MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS`.
    pub max_per_epoch_activation_churn_limit_gloas: u64,
    /// `BLOB_SCHEDULE`, in any order.
    pub blob_schedule: Vec<BlobParameters>,
    /// `MAX_BLOBS_PER_BLOCK_ELECTRA`: the limit before the first schedule entry.
    pub max_blobs_per_block_electra: u64,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            genesis_fork_version: [0, 0, 0, 0],
            capella_fork_version: [3, 0, 0, 0],
            gloas_fork_epoch: u64::MAX,
            heze_fork_version: [8, 0, 0, 0],
            heze_fork_epoch: u64::MAX,
            pq_fork_version: [0xe0, 0, 0, 0],
            pq_fork_epoch: u64::MAX,
            x_max_committee_count_per_slot: 16,
            x_committee_counts: Vec::new(),
            attestation_subnet_count_pq: 16,
            subnets_per_node_pq: 1,
            slot_duration_ms: 12_000,
            shard_committee_period: 256,
            min_validator_withdrawability_delay: 256,
            min_builder_withdrawability_delay: 64,
            ejection_balance: 16_000_000_000,
            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            churn_limit_quotient_gloas: 32_768,
            consolidation_churn_limit_quotient: 65_536,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,
            blob_schedule: Vec::new(),
            max_blobs_per_block_electra: 9,
        }
    }
}

impl ChainConfig {
    /// How many attestation subnets there are before PQ, or in it.
    #[must_use]
    pub const fn attestation_subnets(&self, pq: bool) -> u64 {
        if pq {
            self.attestation_subnet_count_pq
        } else {
            ATTESTATION_SUBNET_COUNT
        }
    }

    /// `compute_fork_version(epoch)` from Heze on: the version of the latest of Heze and
    /// PQ whose epoch has come. `None` before either, where the node knows one fork only
    /// and the state's own version is the answer.
    #[must_use]
    pub const fn scheduled_fork_version(&self, epoch: Epoch) -> Option<Version> {
        if epoch >= self.pq_fork_epoch {
            Some(self.pq_fork_version)
        } else if epoch >= self.heze_fork_epoch {
            Some(self.heze_fork_version)
        } else {
            None
        }
    }

    /// Whether empty slots take `state` through the upgrade to a fork by `epoch`. Short of
    /// one they change neither the signing domain nor anybody's key.
    #[must_use]
    pub fn upgrades_by(&self, state: &BeaconState, epoch: Epoch) -> bool {
        self.scheduled_fork_version(epoch)
            .is_some_and(|version| version != state.fork.current_version)
    }

    /// `get_blob_parameters(epoch).max_blobs_per_block`.
    #[must_use]
    pub fn max_blobs_per_block(&self, epoch: Epoch) -> u64 {
        self.blob_schedule
            .iter()
            .filter(|entry| entry.epoch <= epoch)
            .max_by_key(|entry| entry.epoch)
            .map_or(self.max_blobs_per_block_electra, |entry| {
                entry.max_blobs_per_block
            })
    }
}
