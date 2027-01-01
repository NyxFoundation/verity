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
    /// `CORE_SIZE_MAX`: the largest core of a sweep. Read only when
    /// `core_size_cycle_epochs` is above one.
    pub core_size_max: u64,
    /// `CORE_SIZE_CYCLE_EPOCHS`: the size levels of a sweep of the core, which the Orbit
    /// measurements commit on top of `v1.7.5` adds (`3da78e0f`). One is the
    /// specification's core of a fixed size, entered through churn.
    pub core_size_cycle_epochs: u64,
    /// `CORE_SIZE_HOLD_EPOCHS`: the epochs a sweep keeps one core.
    pub core_size_hold_epochs: u64,
    /// `CORE_ENTRY_CHURN_LIMIT_QUOTIENT` (Izar, EIP-8558).
    pub core_entry_churn_limit_quotient: u64,
    /// `ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR` (Izar, EIP-8558).
    pub activation_churn_limit_quotient_izar: u64,
    /// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` (Izar, EIP-8558). A preset, and here
    /// because a sweep of the core needs a larger one than the specification's: the
    /// measurements commit sets 1,600.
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

/// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` in the Orbit measurements commit (`3da78e0f`,
/// `presets/mainnet/izar.yaml`): two slots of the sweep's largest attesting set, 640
/// attesters a slot, and a quarter of a slot more. `v1.7.5` under it has 576.
pub const SWEEP_MAX_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 1600;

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
            core_size_max: 5120,
            core_size_cycle_epochs: 1,
            core_size_hold_epochs: 2,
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
    /// `compute_core_size`: the size of the core of `epoch`. Fixed unless the network
    /// sweeps it, and then `core_size` at the first level of a cycle, `core_size_max` at
    /// the last, in equal steps of whole attesters a slot between them.
    ///
    /// [`Self::core_sweep_is_valid`] is what the specification asserts here; a network
    /// configuration that fails it is refused when it is read.
    #[must_use]
    pub const fn core_size_at(&self, epoch: Epoch) -> u64 {
        if self.core_size_cycle_epochs <= 1 || !self.core_sweep_is_valid() {
            return self.core_size;
        }
        let slots = super::helpers::SLOTS_PER_EPOCH;
        let phase = (epoch / self.core_size_hold_epochs) % self.core_size_cycle_epochs;
        let span_per_slot = (self.core_size_max - self.core_size) / slots;
        let extra_per_slot = span_per_slot * phase / (self.core_size_cycle_epochs - 1);
        self.core_size + extra_per_slot * slots
    }

    /// What `compute_core_size` asserts of a sweep: at least one epoch a level, a peak no
    /// smaller than the base, and both whole multiples of `SLOTS_PER_EPOCH`.
    #[must_use]
    pub const fn core_sweep_is_valid(&self) -> bool {
        let slots = super::helpers::SLOTS_PER_EPOCH;
        self.core_size_cycle_epochs >= 1
            && self.core_size_hold_epochs >= 1
            && (self.core_size_cycle_epochs == 1
                || (self.core_size <= self.core_size_max
                    && self.core_size.is_multiple_of(slots)
                    && self.core_size_max.is_multiple_of(slots)))
    }

    /// Whether the core is swept rather than entered through churn.
    #[must_use]
    pub const fn sweeps_core(&self) -> bool {
        self.core_size_cycle_epochs > 1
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The Orbit measurements configuration (`configs/mainnet.yaml` at `3da78e0f`).
    fn sweep() -> ChainConfig {
        ChainConfig {
            core_size: 4096,
            core_size_max: 19_456,
            core_size_cycle_epochs: 16,
            core_size_hold_epochs: 2,
            ..ChainConfig::default()
        }
    }

    #[test]
    fn should_keep_one_core_size_without_a_sweep() {
        let config = ChainConfig::default();
        assert!(!config.sweeps_core());
        for epoch in [0, 1, 31, 32, 1_000_000] {
            assert_eq!(config.core_size_at(epoch), config.core_size);
        }
    }

    /// What the commit states: 160 to 640 attesters a slot in steps of 32 with the
    /// 1,024-seat orbit, two epochs a level, and epoch 32 restarts the cycle.
    #[test]
    fn should_sweep_the_core_from_the_base_to_the_peak_and_restart() {
        let config = sweep();
        assert!(config.sweeps_core() && config.core_sweep_is_valid());
        for level in 0..16 {
            let size = 4096 + 1024 * level;
            assert_eq!(config.core_size_at(2 * level), size);
            assert_eq!(config.core_size_at(2 * level + 1), size);
            assert_eq!((size + config.orbit_size) / 32, 160 + 32 * level);
        }
        assert_eq!(config.core_size_at(12), 10_240);
        assert_eq!(config.core_size_at(30), 19_456);
        assert_eq!(config.core_size_at(31), 19_456);
        assert_eq!(config.core_size_at(32), 4096);
        assert_eq!(config.core_size_at(64 + 7), 4096 + 3 * 1024);
    }

    #[test]
    fn should_refuse_a_sweep_the_specification_asserts_against() {
        let peak_below_base = ChainConfig {
            core_size_max: 2048,
            ..sweep()
        };
        let ragged = ChainConfig {
            core_size: 4097,
            ..sweep()
        };
        let no_hold = ChainConfig {
            core_size_hold_epochs: 0,
            ..sweep()
        };
        assert!(!peak_below_base.core_sweep_is_valid());
        assert!(!ragged.core_sweep_is_valid());
        assert!(!no_hold.core_sweep_is_valid());
        // A fixed core is not held to the sweep's rules.
        assert!(
            ChainConfig {
                core_size: 4097,
                ..ChainConfig::default()
            }
            .core_sweep_is_valid()
        );
    }
}
