//! consensus-specs' `ssz_static` reference tests for the PQ fork.
//!
//! Set `VERITY_PQ_REFTESTS` to a reference test tree — the directory that holds
//! `<preset>/pq/ssz_static/` — to run them; without it the test passes without checking
//! anything, as `cargo test` must on a machine that has no vectors. The preset is the one
//! this build was compiled with (`--features minimal` for `minimal`).
//!
//! For every case of every type: the encoding decodes, the decoded value has the expected
//! `hash_tree_root`, and it encodes back to the same bytes. A case whose `meta.yaml` says
//! `valid: false` (the over-limit cases of the `ssz_limit` suite) must be refused instead. A type directory this file does
//! not know fails the run, so a type added upstream cannot go untested.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use verity_types::{
    preset::PRESET_BASE,
    ssz::{Ssz, decode, decoded_value_bytes, encode, hash_tree_root, value_bytes},
    *,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn check<T: Ssz + PartialEq + core::fmt::Debug>(case: &Path) -> Result<(), String> {
    let compressed = fs::read(case.join("serialized.ssz_snappy")).map_err(|e| e.to_string())?;
    let bytes = snap::raw::Decoder::new()
        .decompress_vec(&compressed)
        .map_err(|e| format!("snappy: {e}"))?;
    // An over-limit case of the `ssz_limit` suite: the encoding must be refused.
    let invalid =
        fs::read_to_string(case.join("meta.yaml")).is_ok_and(|meta| meta.contains("valid: false"));
    if invalid {
        return match decode::<T>(&bytes) {
            Ok(_) => Err("an encoding marked `valid: false` decoded".into()),
            Err(_) => Ok(()),
        };
    }
    let roots = fs::read_to_string(case.join("roots.yaml")).map_err(|e| e.to_string())?;
    let expected = roots
        .split("0x")
        .nth(1)
        .map(|rest| {
            rest.trim_end_matches(['\'', '"', '\n', ' ', '}'])
                .to_owned()
        })
        .ok_or("roots.yaml holds no root")?;

    let value: T = decode(&bytes).map_err(|e| format!("decode: {e}"))?;
    let root = hash_tree_root(&value).map_err(|e| format!("hash_tree_root: {e}"))?;
    if hex(&root) != expected {
        return Err(format!("root {} != expected {expected}", hex(&root)));
    }
    if encode(&value).map_err(|e| format!("encode: {e}"))? != bytes {
        return Err("the value does not encode back to the case's bytes".into());
    }
    // The Rust layout is the value asm-ssz itself builds from these bytes.
    if value_bytes(&value).map_err(|e| e.to_string())?
        != decoded_value_bytes::<T>(&bytes).map_err(|e| e.to_string())?
    {
        return Err("the Rust value layout differs from asm-ssz's".into());
    }
    Ok(())
}

macro_rules! dispatch {
    ($($ty:ident),* $(,)?) => {
        const KNOWN: &[&str] = &[$(stringify!($ty)),*];

        fn run(name: &str, case: &Path) -> Option<Result<(), String>> {
            match name {
                $(stringify!($ty) => Some(check::<$ty>(case)),)*
                _ => None,
            }
        }
    };
}

dispatch!(
    AggregationBits,
    Attestation,
    AttestationData,
    Attestations,
    AttesterSlashing,
    AttesterSlashings,
    AttestingIndices,
    AttestingSet,
    AttestingSetIndices,
    BeaconBlock,
    BeaconBlockBody,
    BeaconBlockHeader,
    BeaconState,
    BlobKZGCommitments,
    Builder,
    BuilderDepositRequest,
    BuilderDepositRequests,
    BuilderExitRequest,
    BuilderExitRequests,
    BuilderPQRegistrationRequest,
    BuilderPQRegistrationRequests,
    BuilderPendingPayment,
    BuilderPendingWithdrawal,
    BuilderPreregistration,
    BuilderPreregistrationRequest,
    BuilderPreregistrationRequests,
    CellsBitList,
    Checkpoint,
    ConsolidationRequest,
    ConsolidationRequests,
    DataColumn,
    DataColumnSidecar,
    DataColumnsByRootIdentifier,
    Deposit,
    DepositData,
    DepositMessage,
    DepositRequest,
    Deposits,
    Eth1Block,
    Eth1Data,
    ExecutionPayload,
    ExecutionPayloadBid,
    ExecutionPayloadEnvelope,
    ExecutionRequests,
    Fork,
    ForkData,
    HistoricalSummary,
    IndexedAttestation,
    KZGProofs,
    MatrixEntry,
    NewPayloadRequest,
    PartialDataColumnGroupID,
    PartialDataColumnPartsMetadata,
    PartialDataColumnSidecar,
    PayloadAttestationData,
    PayloadAttestationMessage,
    PendingConsolidation,
    PendingDeposit,
    PendingPartialWithdrawal,
    PowBlock,
    ProposerPreferences,
    ProposerSlashing,
    ProposerSlashings,
    SignedBeaconBlock,
    SignedBeaconBlockHeader,
    SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope,
    SignedProposerPreferences,
    SigningData,
    SingleAttestation,
    Transactions,
    Validator,
    ValidatorPQRegistrationRequest,
    ValidatorPQRegistrationRequests,
    ValidatorPreregistration,
    ValidatorPreregistrationRequest,
    ValidatorPreregistrationRequests,
    VoluntaryExitRequest,
    VoluntaryExitRequests,
    Withdrawal,
    WithdrawalRequest,
    WithdrawalRequests,
    Withdrawals,
    XMSSSignatures,
);

/// Types the specification's generator writes no vectors for under a preset. At the mainnet
/// preset an `XMSSSignatures` at its limit is 131,072 signatures of 1,894 bytes, and the
/// generator leaves the type out.
const ABSENT: &[(&str, &str)] = &[("mainnet", "XMSSSignatures")];

fn dirs(path: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    found.sort();
    found
}

#[test]
fn ssz_static() {
    let Some(root) = env::var_os("VERITY_PQ_REFTESTS") else {
        eprintln!("VERITY_PQ_REFTESTS is not set: ssz_static reference tests skipped");
        return;
    };
    let suite = PathBuf::from(root).join(PRESET_BASE).join("pq/ssz_static");
    let mut failures = Vec::new();
    let (mut cases, mut seen) = (0usize, Vec::new());
    for type_dir in dirs(&suite) {
        let name = type_dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 name")
            .to_owned();
        for handler in dirs(&type_dir) {
            for case in dirs(&handler) {
                match run(&name, &case) {
                    Some(Ok(())) => cases += 1,
                    Some(Err(why)) => failures.push(format!("{}: {why}", case.display())),
                    None => failures.push(format!("{name}: a type this test does not know")),
                }
            }
        }
        seen.push(name);
    }
    for known in KNOWN {
        let absent = ABSENT.contains(&(PRESET_BASE, known));
        if !absent && !seen.iter().any(|name| name == known) {
            failures.push(format!("{known}: no vectors in {}", suite.display()));
        }
    }
    failures.dedup();
    assert!(
        failures.is_empty(),
        "{} failure(s) in {cases} passing case(s):\n{}",
        failures.len(),
        failures
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(cases > 0, "no ssz_static case under {}", suite.display());
    eprintln!(
        "ssz_static ({PRESET_BASE}): {cases} cases across {} types",
        seen.len()
    );
}
