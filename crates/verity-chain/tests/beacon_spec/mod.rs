//! What every consensus-spec vector harness shares: where the vectors are, how a case is
//! read, and the capabilities the transition asks for.
//!
//! The vectors are `ethereum/consensus-specs` release `v1.7.0`, asset
//! `mainnet.tar.gz` — the revision `verity_chain::beacon` transcribes, at the one preset
//! `verity_types::beacon` has. They are not checked in. Set `VERITY_CONSENSUS_SPEC_TESTS`
//! to the directory the archive was extracted into (the one holding `tests/`); without it
//! every harness passes vacuously, as the leanSpec fixture tests do.
//!
//! A case is a directory. `*.ssz_snappy` is raw-snappy SSZ, `meta.yaml` and `config.yaml`
//! are optional, and an absent `post.ssz_snappy` means the input must be refused.

#![allow(dead_code, reason = "each harness uses its own part of this module")]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use libssz::SszDecode;
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use serde_norway::Value;
use verity_chain::beacon::{Bls, ChainConfig};
use verity_types::beacon::{
    BeaconState, BlobParameters, BlsPubkey, BlsSignature, XmssPubkey, XmssSignature,
};

/// The fork whose vectors are run: `VERITY_CONSENSUS_SPEC_FORK`, `gloas` when unset. The
/// containers and the transition tell a Heze value from a Gloas one by themselves, so the
/// same harnesses run both; what only one fork has is named where it is run.
pub fn fork() -> String {
    std::env::var("VERITY_CONSENSUS_SPEC_FORK").unwrap_or_else(|_| "gloas".to_string())
}

/// Whether the Heze vectors are the ones run.
pub fn is_heze() -> bool {
    fork() == "heze"
}

/// Whether the Izar vectors are the ones run.
pub fn is_izar() -> bool {
    fork() == "izar"
}

/// `tests/mainnet/<fork>` under the directory `VERITY_CONSENSUS_SPEC_TESTS` names.
pub fn vectors() -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("VERITY_CONSENSUS_SPEC_TESTS")?);
    let fork = root.join("tests/mainnet").join(fork());
    assert!(fork.is_dir(), "{} is not a directory", fork.display());
    Some(fork)
}

fn subdirectories(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.is_dir())
        .collect();
    found.sort();
    found
}

/// The handlers the vectors hold for `runner`, by name.
pub fn handlers(root: &Path, runner: &str) -> Vec<String> {
    subdirectories(&root.join(runner))
        .iter()
        .map(|path| name(path))
        .collect()
}

/// A path's last component.
pub fn name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .expect("a UTF-8 name")
        .to_string()
}

/// Every case of `runner/handler`, across its suites. A handler with no case is a renamed
/// or dropped suite, and fails here rather than passing with nothing checked.
pub fn cases(root: &Path, runner: &str, handler: &str) -> Vec<PathBuf> {
    let found: Vec<PathBuf> = subdirectories(&root.join(runner).join(handler))
        .iter()
        .flat_map(|suite| subdirectories(suite))
        .collect();
    assert!(!found.is_empty(), "{runner}/{handler}: no case");
    found
}

/// Raw bytes of `<name>.ssz_snappy`, or `None` when the case has no such file.
pub fn bytes(case: &Path, name: &str) -> Option<Vec<u8>> {
    let path = case.join(format!("{name}.ssz_snappy"));
    let compressed = std::fs::read(&path).ok()?;
    Some(
        snap::raw::Decoder::new()
            .decompress_vec(&compressed)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display())),
    )
}

/// `<name>.ssz_snappy` decoded, or `None` when the case has no such file.
pub fn ssz<T: SszDecode>(case: &Path, name: &str) -> Option<T> {
    let bytes = bytes(case, name)?;
    Some(
        T::from_ssz_bytes(&bytes)
            .unwrap_or_else(|error| panic!("{}/{name}: {error:?}", case.display())),
    )
}

/// `<name>.ssz_snappy`, which the case must have.
pub fn required<T: SszDecode>(case: &Path, name: &str) -> T {
    ssz(case, name).unwrap_or_else(|| panic!("{}: no {name}", case.display()))
}

/// `<name>.yaml` parsed, or `Value::Null` when the case has no such file.
pub fn yaml(case: &Path, name: &str) -> Value {
    std::fs::read_to_string(case.join(format!("{name}.yaml"))).map_or(Value::Null, |text| {
        serde_norway::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", case.display()))
    })
}

/// A `0x`-prefixed hex string as bytes.
pub fn unhex(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).expect("hex"))
        .collect()
}

/// A `0x`-prefixed hex string as 32 bytes.
pub fn unhex32(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

/// Bytes as a `0x`-prefixed hex string.
pub fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{digits}")
}

/// A YAML scalar as an integer: the vectors write large ones as strings and fork versions
/// as hex.
pub fn uint(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// The case's `config.yaml` as the transition reads it. A case without one ran under the
/// mainnet configuration with every fork at genesis.
pub fn config(case: &Path) -> ChainConfig {
    // Read line by line rather than as YAML: the file holds integers wider than any YAML
    // number (the terminal total difficulty, the deposit contract's address), and all
    // that is wanted of it is flat `KEY: scalar` pairs and the blob schedule.
    let text = std::fs::read_to_string(case.join("config.yaml")).unwrap_or_default();
    let mut raw = std::collections::BTreeMap::new();
    let mut schedule: Option<Vec<BlobParameters>> = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim().trim_matches('\''));
        match key {
            "BLOB_SCHEDULE" => schedule = Some(Vec::new()),
            "- EPOCH" => schedule
                .as_mut()
                .expect("BLOB_SCHEDULE")
                .push(BlobParameters {
                    epoch: value.parse().expect("EPOCH"),
                    max_blobs_per_block: 0,
                }),
            "MAX_BLOBS_PER_BLOCK" => {
                let entry = schedule.as_mut().and_then(|entries| entries.last_mut());
                entry.expect("an entry").max_blobs_per_block = value.parse().expect("a limit");
            }
            _ => {
                raw.insert(key.to_string(), value.to_string());
            }
        }
    }
    let mut config = ChainConfig {
        gloas_fork_epoch: 0,
        heze_fork_epoch: if is_heze() || is_izar() { 0 } else { u64::MAX },
        izar_fork_epoch: if is_izar() { 0 } else { u64::MAX },
        ..ChainConfig::default()
    };
    let version = |key: &str| -> Option<[u8; 4]> { unhex(raw.get(key)?).try_into().ok() };
    if let Some(found) = version("GENESIS_FORK_VERSION") {
        config.genesis_fork_version = found;
    }
    if let Some(found) = version("CAPELLA_FORK_VERSION") {
        config.capella_fork_version = found;
    }
    if let Some(found) = version("HEZE_FORK_VERSION") {
        config.heze_fork_version = found;
    }
    if let Some(found) = version("IZAR_FORK_VERSION") {
        config.izar_fork_version = found;
    }
    for (key, field) in [
        ("GLOAS_FORK_EPOCH", &mut config.gloas_fork_epoch),
        ("HEZE_FORK_EPOCH", &mut config.heze_fork_epoch),
        ("IZAR_FORK_EPOCH", &mut config.izar_fork_epoch),
        ("CORE_SIZE", &mut config.core_size),
        ("ORBIT_SIZE", &mut config.orbit_size),
        ("CORE_SIZE_MAX", &mut config.core_size_max),
        ("CORE_SIZE_CYCLE_EPOCHS", &mut config.core_size_cycle_epochs),
        ("CORE_SIZE_HOLD_EPOCHS", &mut config.core_size_hold_epochs),
        (
            "CORE_ENTRY_CHURN_LIMIT_QUOTIENT",
            &mut config.core_entry_churn_limit_quotient,
        ),
        (
            "ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR",
            &mut config.activation_churn_limit_quotient_izar,
        ),
        (
            "ATTESTER_SLASHINGS_DISABLED_EPOCH",
            &mut config.attester_slashings_disabled_epoch,
        ),
        ("SLOT_DURATION_MS", &mut config.slot_duration_ms),
        ("SHARD_COMMITTEE_PERIOD", &mut config.shard_committee_period),
        (
            "MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
            &mut config.min_validator_withdrawability_delay,
        ),
        (
            "MIN_BUILDER_WITHDRAWABILITY_DELAY",
            &mut config.min_builder_withdrawability_delay,
        ),
        ("EJECTION_BALANCE", &mut config.ejection_balance),
        ("INACTIVITY_SCORE_BIAS", &mut config.inactivity_score_bias),
        (
            "INACTIVITY_SCORE_RECOVERY_RATE",
            &mut config.inactivity_score_recovery_rate,
        ),
        (
            "MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA",
            &mut config.min_per_epoch_churn_limit_electra,
        ),
        (
            "CHURN_LIMIT_QUOTIENT_GLOAS",
            &mut config.churn_limit_quotient_gloas,
        ),
        (
            "CONSOLIDATION_CHURN_LIMIT_QUOTIENT",
            &mut config.consolidation_churn_limit_quotient,
        ),
        (
            "MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS",
            &mut config.max_per_epoch_activation_churn_limit_gloas,
        ),
        (
            "MAX_BLOBS_PER_BLOCK_ELECTRA",
            &mut config.max_blobs_per_block_electra,
        ),
    ] {
        if let Some(found) = raw.get(key).and_then(|value| value.parse().ok()) {
            *field = found;
        }
    }
    // `configs/mainnet.yaml`, which a case without a `config.yaml` ran under.
    config.blob_schedule = schedule.unwrap_or_else(|| {
        vec![
            BlobParameters {
                epoch: 412_672,
                max_blobs_per_block: 15,
            },
            BlobParameters {
                epoch: 419_072,
                max_blobs_per_block: 21,
            },
        ]
    });
    config
}

/// `verity-crypto`'s BLS, or — when the case says signatures were not generated
/// (`bls_setting: 2`) — one that accepts everything.
#[derive(Debug, Clone, Copy)]
pub struct Blst {
    pub verifies: bool,
}

impl Blst {
    /// The verifier the case's `meta.yaml` asks for.
    pub fn of(case: &Path) -> Self {
        let setting = yaml(case, "meta").get("bls_setting").and_then(uint);
        Self {
            verifies: setting != Some(2),
        }
    }
}

impl Bls for Blst {
    fn xmss_verify(
        &self,
        pubkey: &XmssPubkey,
        message: &[u8; 40],
        signature: &XmssSignature,
    ) -> bool {
        !self.verifies || verity_crypto::xmss::verify(pubkey, message, signature.as_bytes())
    }

    fn verify(&self, pubkey: &BlsPubkey, message: &[u8; 32], signature: &BlsSignature) -> bool {
        !self.verifies || verity_crypto::bls::verify(pubkey, message, signature)
    }

    fn fast_aggregate_verify(
        &self,
        pubkeys: &[BlsPubkey],
        message: &[u8; 32],
        signature: &BlsSignature,
    ) -> bool {
        !self.verifies || verity_crypto::bls::fast_aggregate_verify(pubkeys, message, signature)
    }

    fn aggregate_pubkeys(&self, pubkeys: &[BlsPubkey]) -> Option<BlsPubkey> {
        verity_crypto::bls::aggregate_pubkeys(pubkeys)
    }

    fn aggregate_signatures(&self, signatures: &[BlsSignature]) -> Option<BlsSignature> {
        verity_crypto::bls::aggregate_signatures(signatures)
    }
}

/// `hash_tree_root`.
pub fn root(value: &impl HashTreeRoot) -> [u8; 32] {
    value.hash_tree_root(&Sha2Hasher)
}

/// Compares what a transition left with the case's `post` state: equal roots when the
/// case has one, a refusal when it has none.
pub fn expect_post(case: &Path, outcome: Result<BeaconState, String>) -> Result<(), String> {
    match (outcome, ssz::<BeaconState>(case, "post")) {
        (Ok(state), Some(post)) => {
            if root(&state) == root(&post) {
                Ok(())
            } else {
                Err(format!("post-state differs: {}", difference(&state, &post)))
            }
        }
        (Err(_), None) => Ok(()),
        (Ok(_), None) => Err("accepted, and the specification refuses it".to_string()),
        (Err(reason), Some(_)) => Err(format!(
            "refused, and the specification accepts it: {reason}"
        )),
    }
}

/// The first few fields two states disagree on, by `Debug` rendering: enough to say where
/// to look.
fn difference(ours: &BeaconState, theirs: &BeaconState) -> String {
    let (ours, theirs) = (format!("{ours:#?}"), format!("{theirs:#?}"));
    let mut lines = Vec::new();
    for (index, (left, right)) in ours.lines().zip(theirs.lines()).enumerate() {
        if left != right {
            lines.push(format!(
                "line {index}: ours `{}` theirs `{}`",
                left.trim(),
                right.trim()
            ));
            if lines.len() == 4 {
                break;
            }
        }
    }
    lines.join("; ")
}

/// Runs `check` over every case of `runner/handler` and returns those that did not pass,
/// by case name, with why. A panic inside the code under test is a failure of that case,
/// not of the run: the specification refuses bad input, it does not crash on it.
pub fn failures(
    root: &Path,
    runner: &str,
    handler: &str,
    check: impl Fn(&Path) -> Result<(), String>,
) -> Vec<(String, String)> {
    cases(root, runner, handler)
        .iter()
        .filter_map(|case| {
            catch_unwind(AssertUnwindSafe(|| check(case)))
                .unwrap_or_else(|_| Err("panicked".to_string()))
                .err()
                .map(|reason| (name(case), reason))
        })
        .collect()
}

/// Runs `check` over every case of `runner/handler` and fails with the list of those that
/// did not pass.
pub fn run(runner: &str, handler: &str, check: impl Fn(&Path) -> Result<(), String>) {
    let Some(root) = vectors() else { return };
    let failed: Vec<String> = failures(&root, runner, handler, check)
        .iter()
        .map(|(case, reason)| format!("  {case}: {reason}"))
        .collect();
    assert!(
        failed.is_empty(),
        "{runner}/{handler}: {} cases failed\n{}",
        failed.len(),
        failed.join("\n")
    );
}
