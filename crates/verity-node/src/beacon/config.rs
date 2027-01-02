//! The network configuration a beacon node is started with: `config.yaml`.
//!
//! The file is the one every beacon client reads (`--testnet-dir` in Lighthouse, the
//! `network-configs` directory a devnet generator writes). It holds well over a hundred
//! keys; this reader takes the ones that decide *which network this is on the wire* and the
//! ones the Gloas state transition reads ([`ChainConfig`]), and ignores the rest.

use std::path::Path;

use serde::Deserialize;
use verity_chain::beacon::{ChainConfig, SWEEP_MAX_ATTESTATION_SIGNATURES_PER_BLOCK};
use verity_types::beacon::preset::{ATTESTING_SET_LIMIT, SLOTS_PER_EPOCH};
use verity_types::beacon::{BlobParameters, Epoch, ForkDigest, Version, compute_fork_digest};
use verity_types::{Bytes32, Slot};

use crate::error::ConfigError;

/// What `config.yaml` says about the network, as far as the wire needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSpec {
    /// `GLOAS_FORK_VERSION`.
    pub gloas_fork_version: Version,
    /// `GLOAS_FORK_EPOCH`.
    pub gloas_fork_epoch: Epoch,
    /// The version of the first fork after Gloas (`HEZE_FORK_VERSION`), when the file
    /// names one.
    pub next_fork_version: Option<Version>,
    /// The epoch of the first fork after Gloas (`HEZE_FORK_EPOCH`), or `u64::MAX` when
    /// none is scheduled.
    pub next_fork_epoch: Epoch,
    /// `IZAR_FORK_VERSION`, when the file names one: the fork after that.
    pub izar_fork_version: Option<Version>,
    /// `IZAR_FORK_EPOCH`, or `u64::MAX` when none is scheduled.
    pub izar_fork_epoch: Epoch,
    /// `BLOB_SCHEDULE`, in file order.
    pub blob_schedule: Vec<BlobParameters>,
    /// What applies before the first schedule entry: `ELECTRA_FORK_EPOCH` and
    /// `MAX_BLOBS_PER_BLOCK_ELECTRA`.
    pub electra_blob_parameters: BlobParameters,
    /// `SLOT_DURATION_MS`.
    pub slot_duration_ms: u64,
    /// `DEPOSIT_CHAIN_ID`, when the file names it: the network a validator's keystore must
    /// be of (`keystore`, ERC-8519).
    pub deposit_chain_id: Option<u64>,
    /// What the state transition reads. A key the file leaves out keeps its mainnet value.
    pub chain: ChainConfig,
}

impl NetworkSpec {
    /// Reads and parses `path`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Unreadable`] or whatever [`Self::parse`] returns.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|error| ConfigError::Unreadable {
            path: path.to_path_buf(),
            reason: error.to_string(),
        })?;
        Self::parse(&text).map_err(|error| match error {
            ConfigError::Malformed { reason, .. } => ConfigError::Malformed {
                path: path.to_path_buf(),
                reason,
            },
            other => other,
        })
    }

    /// Parses the text of a `config.yaml`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Malformed`] for a missing or ill-typed key, and
    /// [`ConfigError::UnsupportedSetting`] for a preset other than mainnet — the container
    /// shapes are compiled for that one (`verity_types::beacon`).
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = serde_norway::from_str(text).map_err(malformed)?;

        if raw.preset_base != "mainnet" {
            return Err(ConfigError::UnsupportedSetting {
                setting: "PRESET_BASE",
                reason: format!(
                    "this build holds the mainnet preset only, the file says {:?}",
                    raw.preset_base
                ),
            });
        }

        let slot_duration_ms = match (&raw.slot_duration_ms, &raw.seconds_per_slot) {
            (Some(ms), _) => ms.uint("SLOT_DURATION_MS")?,
            (None, Some(seconds)) => seconds.uint("SECONDS_PER_SLOT")?.saturating_mul(1000),
            (None, None) => {
                return Err(malformed(
                    "neither SLOT_DURATION_MS nor SECONDS_PER_SLOT is present",
                ));
            }
        };
        if slot_duration_ms == 0 {
            return Err(malformed("the slot duration is zero"));
        }

        let mut blob_schedule = Vec::new();
        for entry in raw.blob_schedule.unwrap_or_default() {
            blob_schedule.push(BlobParameters {
                epoch: entry.epoch.uint("BLOB_SCHEDULE.EPOCH")?,
                max_blobs_per_block: entry
                    .max_blobs_per_block
                    .uint("BLOB_SCHEDULE.MAX_BLOBS_PER_BLOCK")?,
            });
        }

        let gloas_fork_epoch = raw.gloas_fork_epoch.uint("GLOAS_FORK_EPOCH")?;
        let max_blobs_per_block_electra = raw
            .max_blobs_per_block_electra
            .uint("MAX_BLOBS_PER_BLOCK_ELECTRA")?;
        let mut chain = ChainConfig {
            gloas_fork_epoch,
            slot_duration_ms,
            blob_schedule: blob_schedule.clone(),
            max_blobs_per_block_electra,
            ..ChainConfig::default()
        };
        if let Some(version) = &raw.genesis_fork_version {
            chain.genesis_fork_version = version.version("GENESIS_FORK_VERSION")?;
        }
        if let Some(version) = &raw.capella_fork_version {
            chain.capella_fork_version = version.version("CAPELLA_FORK_VERSION")?;
        }
        for (key, value, field) in [
            (
                "SHARD_COMMITTEE_PERIOD",
                &raw.shard_committee_period,
                &mut chain.shard_committee_period,
            ),
            (
                "MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
                &raw.min_validator_withdrawability_delay,
                &mut chain.min_validator_withdrawability_delay,
            ),
            (
                "MIN_BUILDER_WITHDRAWABILITY_DELAY",
                &raw.min_builder_withdrawability_delay,
                &mut chain.min_builder_withdrawability_delay,
            ),
            (
                "EJECTION_BALANCE",
                &raw.ejection_balance,
                &mut chain.ejection_balance,
            ),
            (
                "INACTIVITY_SCORE_BIAS",
                &raw.inactivity_score_bias,
                &mut chain.inactivity_score_bias,
            ),
            (
                "INACTIVITY_SCORE_RECOVERY_RATE",
                &raw.inactivity_score_recovery_rate,
                &mut chain.inactivity_score_recovery_rate,
            ),
            (
                "MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA",
                &raw.min_per_epoch_churn_limit_electra,
                &mut chain.min_per_epoch_churn_limit_electra,
            ),
            (
                "CHURN_LIMIT_QUOTIENT_GLOAS",
                &raw.churn_limit_quotient_gloas,
                &mut chain.churn_limit_quotient_gloas,
            ),
            (
                "CONSOLIDATION_CHURN_LIMIT_QUOTIENT",
                &raw.consolidation_churn_limit_quotient,
                &mut chain.consolidation_churn_limit_quotient,
            ),
            (
                "MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS",
                &raw.max_per_epoch_activation_churn_limit_gloas,
                &mut chain.max_per_epoch_activation_churn_limit_gloas,
            ),
        ] {
            if let Some(value) = value {
                *field = value.uint(key)?;
            }
        }
        // Both are divisors in the transition.
        if chain.churn_limit_quotient_gloas == 0 || chain.consolidation_churn_limit_quotient == 0 {
            return Err(malformed("a churn limit quotient is zero"));
        }

        let next_fork_version = match &raw.heze_fork_version {
            Some(version) => Some(version.version("HEZE_FORK_VERSION")?),
            None => None,
        };
        let next_fork_epoch = match &raw.heze_fork_epoch {
            Some(epoch) => epoch.uint("HEZE_FORK_EPOCH")?,
            None => u64::MAX,
        };
        // The transition upgrades the state at this epoch; without a version there is
        // nothing to upgrade it to.
        if let Some(version) = next_fork_version {
            chain.heze_fork_version = version;
            chain.heze_fork_epoch = next_fork_epoch;
        } else if next_fork_epoch != u64::MAX {
            return Err(malformed(
                "HEZE_FORK_EPOCH is set and HEZE_FORK_VERSION is not",
            ));
        }

        let izar_fork_version = match &raw.izar_fork_version {
            Some(version) => Some(version.version("IZAR_FORK_VERSION")?),
            None => None,
        };
        let izar_fork_epoch = match &raw.izar_fork_epoch {
            Some(epoch) => epoch.uint("IZAR_FORK_EPOCH")?,
            None => u64::MAX,
        };
        if let Some(version) = izar_fork_version {
            chain.izar_fork_version = version;
            chain.izar_fork_epoch = izar_fork_epoch;
        } else if izar_fork_epoch != u64::MAX {
            return Err(malformed(
                "IZAR_FORK_EPOCH is set and IZAR_FORK_VERSION is not",
            ));
        }
        for (key, value, field) in [
            ("CORE_SIZE", &raw.core_size, &mut chain.core_size),
            ("ORBIT_SIZE", &raw.orbit_size, &mut chain.orbit_size),
            (
                "CORE_SIZE_CYCLE_EPOCHS",
                &raw.core_size_cycle_epochs,
                &mut chain.core_size_cycle_epochs,
            ),
            (
                "CORE_SIZE_HOLD_EPOCHS",
                &raw.core_size_hold_epochs,
                &mut chain.core_size_hold_epochs,
            ),
            (
                "CORE_ENTRY_CHURN_LIMIT_QUOTIENT",
                &raw.core_entry_churn_limit_quotient,
                &mut chain.core_entry_churn_limit_quotient,
            ),
            (
                "ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR",
                &raw.activation_churn_limit_quotient_izar,
                &mut chain.activation_churn_limit_quotient_izar,
            ),
            (
                "ATTESTER_SLASHINGS_DISABLED_EPOCH",
                &raw.attester_slashings_disabled_epoch,
                &mut chain.attester_slashings_disabled_epoch,
            ),
        ] {
            if let Some(value) = value {
                *field = value.uint(key)?;
            }
        }
        // A fixed core has no peak of its own.
        chain.core_size_max = match &raw.core_size_max {
            Some(value) => value.uint("CORE_SIZE_MAX")?,
            None => chain.core_size,
        };
        // Both are divisors in the transition.
        if chain.core_entry_churn_limit_quotient == 0
            || chain.activation_churn_limit_quotient_izar == 0
        {
            return Err(malformed("a churn limit quotient is zero"));
        }
        // What `compute_core_size` asserts, and what the containers were compiled to hold.
        if !chain.core_sweep_is_valid() {
            return Err(malformed(
                "CORE_SIZE, CORE_SIZE_MAX, CORE_SIZE_CYCLE_EPOCHS and CORE_SIZE_HOLD_EPOCHS \
                 describe no sweep of the core",
            ));
        }
        if chain.core_size.max(chain.core_size_max) > ATTESTING_SET_LIMIT as u64
            || chain.orbit_size > ATTESTING_SET_LIMIT as u64
        {
            return Err(malformed(
                "the attesting set is larger than ATTESTING_SET_LIMIT",
            ));
        }
        // A preset, which a network's configuration does not carry. The Orbit
        // measurements commit changes it together with the sweep it adds, so a network
        // that sweeps its core is taken to run that commit's value.
        chain.max_attestation_signatures_per_block = match &raw.max_attestation_signatures_per_block
        {
            Some(value) => value.uint("MAX_ATTESTATION_SIGNATURES_PER_BLOCK")?,
            None if chain.sweeps_core() => SWEEP_MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
            None => chain.max_attestation_signatures_per_block,
        };

        Ok(Self {
            gloas_fork_version: raw.gloas_fork_version.version("GLOAS_FORK_VERSION")?,
            gloas_fork_epoch,
            next_fork_version,
            next_fork_epoch,
            izar_fork_version,
            izar_fork_epoch,
            blob_schedule,
            electra_blob_parameters: BlobParameters {
                epoch: raw.electra_fork_epoch.uint("ELECTRA_FORK_EPOCH")?,
                max_blobs_per_block: max_blobs_per_block_electra,
            },
            slot_duration_ms,
            deposit_chain_id: match &raw.deposit_chain_id {
                Some(value) => Some(value.uint("DEPOSIT_CHAIN_ID")?),
                None => None,
            },
            chain,
        })
    }

    /// `get_blob_parameters`: the schedule entry with the greatest epoch not after `epoch`,
    /// or the Electra values before the first one.
    #[must_use]
    pub fn blob_parameters(&self, epoch: Epoch) -> BlobParameters {
        self.blob_schedule
            .iter()
            .filter(|entry| entry.epoch <= epoch)
            .max_by_key(|entry| entry.epoch)
            .copied()
            .unwrap_or(self.electra_blob_parameters)
    }

    /// The forks after Gloas this network schedules, in their order, each with its epoch.
    fn later_forks(&self) -> impl Iterator<Item = (Version, Epoch)> {
        [
            (self.next_fork_version, self.next_fork_epoch),
            (self.izar_fork_version, self.izar_fork_epoch),
        ]
        .into_iter()
        .filter_map(|(version, epoch)| Some((version?, epoch)))
        .filter(|(_, epoch)| *epoch != u64::MAX)
    }

    /// Whether Izar is in force at `epoch`: one attestation subnet, no sync committee,
    /// and leanXMSS signatures on the wire.
    #[must_use]
    pub fn is_izar(&self, epoch: Epoch) -> bool {
        self.izar_fork_version.is_some() && epoch >= self.izar_fork_epoch
    }

    /// The first fork scheduled after `epoch`, and its epoch.
    #[must_use]
    pub fn next_fork(&self, epoch: Epoch) -> Option<(Version, Epoch)> {
        self.later_forks().find(|(_, scheduled)| *scheduled > epoch)
    }

    /// `compute_fork_version`: Gloas, or the last fork after it whose epoch has come —
    /// several may share one, on a network that starts past them.
    #[must_use]
    pub fn fork_version(&self, epoch: Epoch) -> Version {
        self.later_forks()
            .filter(|(_, scheduled)| *scheduled <= epoch)
            .last()
            .map_or(self.gloas_fork_version, |(version, _)| version)
    }

    /// Every digest this network has from Gloas on, each with the epoch it starts at: one
    /// per fork and per blob-parameter change.
    #[must_use]
    pub fn fork_digests(&self, genesis_validators_root: Bytes32) -> ForkDigests {
        let mut epochs: Vec<Epoch> = self
            .blob_schedule
            .iter()
            .map(|entry| entry.epoch)
            .filter(|epoch| *epoch > self.gloas_fork_epoch)
            .chain([self.gloas_fork_epoch])
            .chain(self.later_forks().map(|(_, epoch)| epoch))
            .collect();
        epochs.sort_unstable();
        epochs.dedup();
        ForkDigests::of(
            epochs
                .into_iter()
                .map(|epoch| (epoch, self.fork_digest(genesis_validators_root, epoch))),
        )
    }

    /// The fork digest in force at `epoch` on the chain with this genesis-validators root.
    #[must_use]
    pub fn fork_digest(&self, genesis_validators_root: Bytes32, epoch: Epoch) -> ForkDigest {
        compute_fork_digest(
            self.fork_version(epoch),
            genesis_validators_root,
            self.blob_parameters(epoch),
        )
    }

    /// The digest the next scheduled change brings — a blob-parameter-only fork, or the
    /// fork after Gloas — and all zeros when nothing is scheduled: the record's `nfd`
    /// (`specs/fulu/p2p-interface.md`, "Next fork digest").
    #[must_use]
    pub fn next_fork_digest(&self, genesis_validators_root: Bytes32, epoch: Epoch) -> ForkDigest {
        let next_fork = self.next_fork(epoch);
        let next_schedule = self
            .blob_schedule
            .iter()
            .map(|entry| entry.epoch)
            .filter(|scheduled| {
                *scheduled > epoch && next_fork.is_none_or(|(_, fork)| *scheduled < fork)
            })
            .min();
        match (next_schedule, next_fork) {
            (Some(scheduled), _) => self.fork_digest(genesis_validators_root, scheduled),
            (None, Some((version, fork))) => {
                compute_fork_digest(version, genesis_validators_root, self.blob_parameters(fork))
            }
            (None, None) => [0; 4],
        }
    }

    /// The slot the wall clock is in, `now_ms` being milliseconds since the Unix epoch.
    /// Before genesis this is slot 0.
    #[must_use]
    pub fn slot_at(&self, genesis_time: u64, now_ms: u64) -> Slot {
        let genesis_ms = genesis_time.saturating_mul(1000);
        Slot(now_ms.saturating_sub(genesis_ms) / self.slot_duration_ms)
    }
}

/// The fork digests of one network, each from the epoch it starts at, in order. A
/// response chunk is typed by the digest of its own slot's epoch, which is not the
/// node's current one for a block from before a fork.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkDigests(Vec<(Epoch, ForkDigest)>);

impl ForkDigests {
    /// The digests `schedule` lists, each with the epoch it starts at.
    #[must_use]
    pub fn of(schedule: impl IntoIterator<Item = (Epoch, ForkDigest)>) -> Self {
        let mut schedule: Vec<_> = schedule.into_iter().collect();
        schedule.sort_unstable_by_key(|(epoch, _)| *epoch);
        Self(schedule)
    }

    /// The digest in force at `slot`: the context of a chunk that holds something of it.
    #[must_use]
    pub fn at(&self, slot: Slot) -> ForkDigest {
        let epoch = epoch_of(slot);
        self.0
            .iter()
            .rev()
            .find(|(start, _)| *start <= epoch)
            .or(self.0.first())
            .map_or([0; 4], |(_, digest)| *digest)
    }

    /// Whether `digest` is one of this network's.
    #[must_use]
    pub fn knows(&self, digest: ForkDigest) -> bool {
        self.0.iter().any(|(_, known)| *known == digest)
    }
}

/// `compute_epoch_at_slot`.
#[must_use]
pub const fn epoch_of(slot: Slot) -> Epoch {
    slot.0 / SLOTS_PER_EPOCH as u64
}

fn malformed(reason: impl ToString) -> ConfigError {
    ConfigError::Malformed {
        path: std::path::PathBuf::new(),
        reason: reason.to_string(),
    }
}

/// The keys this reader takes, and no others.
///
/// A typed subset rather than a generic YAML value, and that is forced: generated configs
/// write `DEPOSIT_CONTRACT_ADDRESS` as an unquoted 160-bit hex integer, which no YAML
/// value type holds. Naming the wanted keys lets every other one be skipped unread.
#[derive(Debug, Deserialize)]
struct RawConfig {
    #[serde(rename = "PRESET_BASE")]
    preset_base: String,
    #[serde(rename = "GLOAS_FORK_VERSION")]
    gloas_fork_version: Scalar,
    #[serde(rename = "GLOAS_FORK_EPOCH")]
    gloas_fork_epoch: Scalar,
    #[serde(rename = "HEZE_FORK_VERSION")]
    heze_fork_version: Option<Scalar>,
    #[serde(rename = "HEZE_FORK_EPOCH")]
    heze_fork_epoch: Option<Scalar>,
    #[serde(rename = "ELECTRA_FORK_EPOCH")]
    electra_fork_epoch: Scalar,
    #[serde(rename = "IZAR_FORK_VERSION")]
    izar_fork_version: Option<Scalar>,
    #[serde(rename = "IZAR_FORK_EPOCH")]
    izar_fork_epoch: Option<Scalar>,
    #[serde(rename = "DEPOSIT_CHAIN_ID")]
    deposit_chain_id: Option<Scalar>,
    #[serde(rename = "CORE_SIZE")]
    core_size: Option<Scalar>,
    #[serde(rename = "ORBIT_SIZE")]
    orbit_size: Option<Scalar>,
    #[serde(rename = "CORE_SIZE_MAX")]
    core_size_max: Option<Scalar>,
    #[serde(rename = "CORE_SIZE_CYCLE_EPOCHS")]
    core_size_cycle_epochs: Option<Scalar>,
    #[serde(rename = "CORE_SIZE_HOLD_EPOCHS")]
    core_size_hold_epochs: Option<Scalar>,
    #[serde(rename = "CORE_ENTRY_CHURN_LIMIT_QUOTIENT")]
    core_entry_churn_limit_quotient: Option<Scalar>,
    #[serde(rename = "ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR")]
    activation_churn_limit_quotient_izar: Option<Scalar>,
    #[serde(rename = "ATTESTER_SLASHINGS_DISABLED_EPOCH")]
    attester_slashings_disabled_epoch: Option<Scalar>,
    #[serde(rename = "MAX_ATTESTATION_SIGNATURES_PER_BLOCK")]
    max_attestation_signatures_per_block: Option<Scalar>,
    #[serde(rename = "MAX_BLOBS_PER_BLOCK_ELECTRA")]
    max_blobs_per_block_electra: Scalar,
    #[serde(rename = "SLOT_DURATION_MS")]
    slot_duration_ms: Option<Scalar>,
    #[serde(rename = "SECONDS_PER_SLOT")]
    seconds_per_slot: Option<Scalar>,
    #[serde(rename = "BLOB_SCHEDULE")]
    blob_schedule: Option<Vec<RawBlobEntry>>,
    #[serde(rename = "GENESIS_FORK_VERSION")]
    genesis_fork_version: Option<Scalar>,
    #[serde(rename = "CAPELLA_FORK_VERSION")]
    capella_fork_version: Option<Scalar>,
    #[serde(rename = "SHARD_COMMITTEE_PERIOD")]
    shard_committee_period: Option<Scalar>,
    #[serde(rename = "MIN_VALIDATOR_WITHDRAWABILITY_DELAY")]
    min_validator_withdrawability_delay: Option<Scalar>,
    #[serde(rename = "MIN_BUILDER_WITHDRAWABILITY_DELAY")]
    min_builder_withdrawability_delay: Option<Scalar>,
    #[serde(rename = "EJECTION_BALANCE")]
    ejection_balance: Option<Scalar>,
    #[serde(rename = "INACTIVITY_SCORE_BIAS")]
    inactivity_score_bias: Option<Scalar>,
    #[serde(rename = "INACTIVITY_SCORE_RECOVERY_RATE")]
    inactivity_score_recovery_rate: Option<Scalar>,
    #[serde(rename = "MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA")]
    min_per_epoch_churn_limit_electra: Option<Scalar>,
    #[serde(rename = "CHURN_LIMIT_QUOTIENT_GLOAS")]
    churn_limit_quotient_gloas: Option<Scalar>,
    #[serde(rename = "CONSOLIDATION_CHURN_LIMIT_QUOTIENT")]
    consolidation_churn_limit_quotient: Option<Scalar>,
    #[serde(rename = "MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS")]
    max_per_epoch_activation_churn_limit_gloas: Option<Scalar>,
}

#[derive(Debug, Deserialize)]
struct RawBlobEntry {
    #[serde(rename = "EPOCH")]
    epoch: Scalar,
    #[serde(rename = "MAX_BLOBS_PER_BLOCK")]
    max_blobs_per_block: Scalar,
}

/// A number, written bare or quoted. Generators disagree on the quoting.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Scalar {
    Number(u64),
    Text(String),
}

impl Scalar {
    fn uint(&self, key: &str) -> Result<u64, ConfigError> {
        match self {
            Self::Number(number) => Some(*number),
            Self::Text(text) => text.trim().parse().ok(),
        }
        .ok_or_else(|| malformed(format!("{key} is not an unsigned integer")))
    }

    /// A four-byte version. `0x80000038` unquoted is a YAML integer and quoted is a
    /// string; both spellings occur in the wild and both mean the same big-endian bytes.
    fn version(&self, key: &str) -> Result<Version, ConfigError> {
        match self {
            Self::Number(number) => Some(*number),
            Self::Text(text) => text
                .trim()
                .strip_prefix("0x")
                .filter(|digits| digits.len() == 8)
                .and_then(|digits| u64::from_str_radix(digits, 16).ok()),
        }
        .and_then(|number| u32::try_from(number).ok())
        .map(u32::to_be_bytes)
        .ok_or_else(|| malformed(format!("{key} is not a four-byte version")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVNET: &str = "
PRESET_BASE: 'mainnet'
DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa
ELECTRA_FORK_VERSION: 0x60000038
ELECTRA_FORK_EPOCH: 0
GLOAS_FORK_VERSION: 0x80000038
GLOAS_FORK_EPOCH: 0
HEZE_FORK_VERSION: 0x90000038
HEZE_FORK_EPOCH: 18446744073709551615
SLOT_DURATION_MS: 6000
MAX_BLOBS_PER_BLOCK_ELECTRA: 9
BLOB_SCHEDULE:
  - EPOCH: 0
    MAX_BLOBS_PER_BLOCK: 21
";

    #[test]
    fn should_be_on_the_last_fork_when_several_start_at_genesis() {
        let text = format!(
            "{}IZAR_FORK_VERSION: 0xa0000038\nIZAR_FORK_EPOCH: 0\nCORE_SIZE: 64\nORBIT_SIZE: 8\n",
            DEVNET.replace("18446744073709551615", "0")
        );
        let spec = NetworkSpec::parse(&text).expect("a devnet config");
        assert!(spec.is_izar(0));
        assert_eq!(spec.fork_version(0), [0xa0, 0x00, 0x00, 0x38]);
        assert_eq!(spec.next_fork(0), None);
        assert_eq!(spec.chain.izar_fork_epoch, 0);
        assert_eq!((spec.chain.core_size, spec.chain.orbit_size), (64, 8));
        // One digest from genesis on: the three forks share their epoch.
        assert_eq!(
            spec.fork_digests([7; 32]),
            ForkDigests::of([(0, spec.fork_digest([7; 32], 0))])
        );
    }

    #[test]
    fn should_move_to_the_next_fork_at_its_epoch() {
        let spec = NetworkSpec::parse(&DEVNET.replace("18446744073709551615", "4"))
            .expect("a devnet config");
        assert_eq!(spec.chain.heze_fork_epoch, 4);
        assert_eq!(spec.chain.heze_fork_version, [0x90, 0x00, 0x00, 0x38]);
        assert_eq!(spec.fork_version(3), [0x80, 0x00, 0x00, 0x38]);
        assert_eq!(spec.fork_version(4), [0x90, 0x00, 0x00, 0x38]);
        assert_eq!(spec.next_fork(3), Some(([0x90, 0x00, 0x00, 0x38], 4)));
        assert_eq!(spec.next_fork(4), None);

        let root = [7; 32];
        let (before, after) = (spec.fork_digest(root, 3), spec.fork_digest(root, 4));
        assert_ne!(before, after);
        // Until the fork the next digest is the fork's; after it there is none.
        assert_eq!(spec.next_fork_digest(root, 3), after);
        assert_eq!(spec.next_fork_digest(root, 4), [0; 4]);
        // A chunk is typed by its own slot's fork, whichever the node is on.
        let digests = spec.fork_digests(root);
        assert_eq!(digests.at(Slot(4 * 32 - 1)), before);
        assert_eq!(digests.at(Slot(4 * 32)), after);
        assert!(digests.knows(before) && digests.knows(after));
        assert!(!digests.knows([0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn should_schedule_no_upgrade_when_the_next_fork_is_never() {
        let spec = NetworkSpec::parse(DEVNET).expect("a devnet config");
        assert_eq!(spec.chain.heze_fork_epoch, u64::MAX);
        assert_eq!(
            spec.fork_digests([7; 32]),
            ForkDigests::of([(0, spec.fork_digest([7; 32], 0))])
        );
    }

    #[test]
    fn should_read_the_keys_the_wire_needs_from_a_generated_config() {
        let spec = NetworkSpec::parse(DEVNET).expect("a devnet config");
        assert_eq!(spec.gloas_fork_version, [0x80, 0x00, 0x00, 0x38]);
        assert_eq!(spec.gloas_fork_epoch, 0);
        assert_eq!(spec.next_fork_version, Some([0x90, 0x00, 0x00, 0x38]));
        assert_eq!(spec.next_fork_epoch, u64::MAX);
        assert_eq!(spec.slot_duration_ms, 6000);
        assert_eq!(spec.blob_parameters(5).max_blobs_per_block, 21);
    }

    #[test]
    fn should_keep_mainnet_values_for_transition_keys_the_file_leaves_out() {
        let spec = NetworkSpec::parse(DEVNET).expect("a devnet config");
        assert_eq!(spec.chain.slot_duration_ms, 6000);
        assert_eq!(spec.chain.max_blobs_per_block(5), 21);
        assert_eq!(spec.chain.shard_committee_period, 256);

        let text =
            format!("{DEVNET}SHARD_COMMITTEE_PERIOD: 64\nGENESIS_FORK_VERSION: 0x10000038\n");
        let spec = NetworkSpec::parse(&text).expect("a devnet config");
        assert_eq!(spec.chain.shard_committee_period, 64);
        assert_eq!(spec.chain.genesis_fork_version, [0x10, 0x00, 0x00, 0x38]);
    }

    /// The Izar keys of the Orbit measurements network (`ethpandaops/ethereum-devnets`,
    /// `network-configs/devnet-2/metadata/config.yaml`).
    const SWEEP: &str = "IZAR_FORK_VERSION: 0xa0335060
IZAR_FORK_EPOCH: 0
ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR: 2048
CORE_SIZE: 4096
CORE_SIZE_MAX: 19456
CORE_SIZE_CYCLE_EPOCHS: 16
CORE_SIZE_HOLD_EPOCHS: 2
ORBIT_SIZE: 1024
CORE_ENTRY_CHURN_LIMIT_QUOTIENT: 32768
ATTESTER_SLASHINGS_DISABLED_EPOCH: 0
";

    #[test]
    fn should_read_a_sweep_of_the_core_and_take_its_signature_limit() {
        let spec = NetworkSpec::parse(&format!("{DEVNET}{SWEEP}")).expect("a devnet config");
        let chain = &spec.chain;
        assert!(chain.sweeps_core());
        assert_eq!(chain.core_size_at(0), 4096);
        assert_eq!(chain.core_size_at(30), 19_456);
        assert_eq!(chain.core_size_at(32), 4096);
        assert_eq!(chain.attester_slashings_disabled_epoch, 0);
        assert_eq!(chain.max_attestation_signatures_per_block, 1600);

        // The key, where a configuration does carry it, is what counts.
        let text = format!("{DEVNET}{SWEEP}MAX_ATTESTATION_SIGNATURES_PER_BLOCK: 700\n");
        let spec = NetworkSpec::parse(&text).expect("a devnet config");
        assert_eq!(spec.chain.max_attestation_signatures_per_block, 700);
    }

    #[test]
    fn should_keep_a_fixed_core_when_the_file_names_no_sweep() {
        let text = format!("{DEVNET}IZAR_FORK_VERSION: 0xa0000038\nCORE_SIZE: 7168\n");
        let chain = NetworkSpec::parse(&text).expect("a devnet config").chain;
        assert!(!chain.sweeps_core());
        assert_eq!(chain.core_size_at(12), 7168);
        assert_eq!(chain.core_size_max, 7168);
        assert_eq!(chain.max_attestation_signatures_per_block, 576);
        assert_eq!(chain.attester_slashings_disabled_epoch, 501_248);
        assert_eq!(chain.core_entry_churn_limit_quotient, 32_768);
    }

    #[test]
    fn should_refuse_a_sweep_the_specification_asserts_against() {
        for (from, to) in [
            ("CORE_SIZE_MAX: 19456", "CORE_SIZE_MAX: 2048"),
            ("CORE_SIZE: 4096", "CORE_SIZE: 4100"),
            ("CORE_SIZE_HOLD_EPOCHS: 2", "CORE_SIZE_HOLD_EPOCHS: 0"),
            ("CORE_SIZE_MAX: 19456", "CORE_SIZE_MAX: 65536"),
            (
                "CORE_ENTRY_CHURN_LIMIT_QUOTIENT: 32768",
                "CORE_ENTRY_CHURN_LIMIT_QUOTIENT: 0",
            ),
        ] {
            let text = format!("{DEVNET}{}", SWEEP.replace(from, to));
            assert!(NetworkSpec::parse(&text).is_err(), "{to}");
        }
    }

    #[test]
    fn should_accept_a_quoted_version_and_seconds_per_slot() {
        let text = DEVNET
            .replace("0x80000038", "\"0x80000038\"")
            .replace("SLOT_DURATION_MS: 6000", "SECONDS_PER_SLOT: 12");
        let spec = NetworkSpec::parse(&text).expect("the other spelling");
        assert_eq!(spec.gloas_fork_version, [0x80, 0x00, 0x00, 0x38]);
        assert_eq!(spec.slot_duration_ms, 12_000);
    }

    #[test]
    fn should_pick_the_latest_schedule_entry_not_after_the_epoch() {
        let mut spec = NetworkSpec::parse(DEVNET).expect("a devnet config");
        spec.blob_schedule = vec![
            BlobParameters {
                epoch: 20,
                max_blobs_per_block: 48,
            },
            BlobParameters {
                epoch: 10,
                max_blobs_per_block: 24,
            },
        ];
        assert_eq!(spec.blob_parameters(9), spec.electra_blob_parameters);
        assert_eq!(spec.blob_parameters(10).max_blobs_per_block, 24);
        assert_eq!(spec.blob_parameters(19).max_blobs_per_block, 24);
        assert_eq!(spec.blob_parameters(20).max_blobs_per_block, 48);
    }

    #[test]
    fn should_refuse_a_preset_the_containers_were_not_compiled_for() {
        let text = DEVNET.replace("'mainnet'", "'minimal'");
        assert!(matches!(
            NetworkSpec::parse(&text),
            Err(ConfigError::UnsupportedSetting {
                setting: "PRESET_BASE",
                ..
            })
        ));
    }

    #[test]
    fn should_name_the_key_when_one_is_missing() {
        let text = DEVNET.replace("GLOAS_FORK_EPOCH: 0", "");
        let Err(ConfigError::Malformed { reason, .. }) = NetworkSpec::parse(&text) else {
            panic!("a config without the Gloas epoch was accepted");
        };
        assert!(reason.contains("GLOAS_FORK_EPOCH"), "{reason}");
    }

    #[test]
    fn should_place_the_wall_clock_in_a_slot() {
        let spec = NetworkSpec::parse(DEVNET).expect("a devnet config");
        assert_eq!(spec.slot_at(100, 99_000), Slot(0));
        assert_eq!(spec.slot_at(100, 100_000), Slot(0));
        assert_eq!(spec.slot_at(100, 106_000), Slot(1));
        assert_eq!(epoch_of(Slot(63)), 1);
        assert_eq!(epoch_of(Slot(64)), 2);
    }
}
