//! The configuration values the Gloas transition reads: the part of `config.yaml` that
//! steers behaviour rather than naming the network on the wire.
//!
//! Presets (mainnet, compile-time) are constants in [`super::helpers`]; these are the
//! per-network values a devnet may change. Defaults are `configs/mainnet.yaml` at
//! `v1.7.0`, and at `v1.7.5` for what Izar adds.

use verity_types::beacon::{BlobParameters, Epoch, Version};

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
    /// `IZAR_FORK_VERSION`.
    pub izar_fork_version: Version,
    /// `IZAR_FORK_EPOCH`. `u64::MAX` is never.
    pub izar_fork_epoch: Epoch,
    /// `CORE_SIZE` (Izar, EIP-8558).
    pub core_size: u64,
    /// `ORBIT_SIZE` (Izar, EIP-8558).
    pub orbit_size: u64,
    /// `CORE_ENTRY_CHURN_LIMIT_QUOTIENT` (Izar, EIP-8558).
    pub core_entry_churn_limit_quotient: u64,
    /// `ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR` (Izar, EIP-8558).
    pub activation_churn_limit_quotient_izar: u64,
    /// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` (Izar, EIP-8558). A preset, and here
    /// because the measurements networks run another value than the specification's.
    pub max_attestation_signatures_per_block: u64,
    /// `ATTESTER_SLASHINGS_DISABLED_EPOCH` (EIP-8560): from it on an Izar block carries
    /// no attester slashing.
    pub attester_slashings_disabled_epoch: Epoch,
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
            izar_fork_version: [9, 0, 0, 0],
            izar_fork_epoch: u64::MAX,
            core_size: 5120,
            orbit_size: 1024,
            core_entry_churn_limit_quotient: 32_768,
            activation_churn_limit_quotient_izar: 2048,
            max_attestation_signatures_per_block: 576,
            attester_slashings_disabled_epoch: 501_248,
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
