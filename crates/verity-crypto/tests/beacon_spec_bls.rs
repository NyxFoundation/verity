//! `verity_crypto::bls` against the consensus-spec BLS vectors.
//!
//! The two functions the specification defines on top of the IETF ones, with the edge
//! cases a library call alone does not settle: no keys, the identity key, a key that is
//! not a point.
//!
//! Source: `ethereum/consensus-specs` release `v1.7.0-beta.5`, `general.tar.gz`
//! (`tests/general/altair/bls`, format in `consensus-specs/tests/formats/bls/`). Set
//! `VERITY_CONSENSUS_SPEC_TESTS` to the directory the archive was extracted into; without
//! it the tests pass vacuously, as the leanSpec fixture tests do.

use std::path::PathBuf;

use serde_norway::Value;
use verity_crypto::bls;

fn unhex<const N: usize>(value: &Value) -> Option<[u8; N]> {
    let digits = value.as_str()?.strip_prefix("0x")?;
    let bytes: Option<Vec<u8>> = (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok())
        .collect();
    bytes?.try_into().ok()
}

/// Every case of `handler` as `(name, data.yaml)`. A handler with no case fails.
fn cases(handler: &str) -> Vec<(String, Value)> {
    let Some(root) = std::env::var_os("VERITY_CONSENSUS_SPEC_TESTS") else {
        return Vec::new();
    };
    let dir = PathBuf::from(root)
        .join("tests/general/altair/bls")
        .join(handler)
        .join("bls");
    let found: Vec<(String, Value)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.is_dir())
        .map(|path| {
            let text = std::fs::read_to_string(path.join("data.yaml")).expect("data.yaml");
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (name, serde_norway::from_str(&text).expect("YAML"))
        })
        .collect();
    assert!(!found.is_empty(), "{handler}: no case");
    found
}

/// A list of keys; `None` when one of them is not 48 bytes, which no function accepts.
fn pubkeys(value: &Value) -> Option<Vec<[u8; 48]>> {
    value.as_sequence()?.iter().map(unhex::<48>).collect()
}

#[test]
fn should_match_the_spec_when_public_keys_are_aggregated() {
    for (name, data) in cases("eth_aggregate_pubkeys") {
        let ours = pubkeys(&data["input"]).and_then(|keys| bls::aggregate_pubkeys(&keys));
        assert_eq!(ours, unhex::<48>(&data["output"]), "{name}");
    }
}

#[test]
fn should_match_the_spec_when_an_aggregate_is_verified() {
    for (name, data) in cases("eth_fast_aggregate_verify") {
        let input = &data["input"];
        let ours = match (
            pubkeys(&input["pubkeys"]),
            unhex::<32>(&input["message"]),
            unhex::<96>(&input["signature"]),
        ) {
            // `eth_fast_aggregate_verify` is `FastAggregateVerify` plus one rule — nobody
            // signing is valid with the point at infinity — and that rule is written
            // where it is used, in `process_sync_aggregate`. It is repeated here so the
            // vectors exercise the half this crate owns.
            (Some(keys), Some(_), Some(signature)) if keys.is_empty() => {
                signature == bls::G2_POINT_AT_INFINITY
            }
            (Some(keys), Some(message), Some(signature)) => {
                bls::fast_aggregate_verify(&keys, &message, &signature)
            }
            _ => false,
        };
        assert_eq!(Some(ours), data["output"].as_bool(), "{name}");
    }
}
