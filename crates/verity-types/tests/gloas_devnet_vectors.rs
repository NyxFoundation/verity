//! Gloas containers against bytes a real client produced.
//!
//! A round trip proves a codec agrees with itself. These tests prove it agrees with
//! Lighthouse: each one decodes SSZ taken from a running Gloas devnet's Beacon API and
//! compares the recomputed `hash_tree_root` with the root that node reported for the same
//! object. A transposed field, a wrong vector length, or a container hashed as a plain
//! `Container` where the specification says `ProgressiveContainer` all surface here and
//! nowhere earlier.
//!
//! The vectors are not checked in — a beacon state is megabytes and belongs to one
//! throwaway network. Set `VERITY_GLOAS_VECTORS` to a directory holding:
//!
//! - `state.ssz`, `state.root` — `/eth/v2/debug/beacon/states/{slot}` and that slot's
//!   header `state_root`;
//! - `block_<slot>.ssz`, `block_<slot>.root` — `/eth/v2/beacon/blocks/{slot}` and
//!   `"<block root> <state root>"` from `/eth/v1/beacon/headers/{slot}`;
//! - `envelope_<slot>.ssz` — `/eth/v1/beacon/execution_payload_envelopes/{slot}`.
//!
//! Without the variable the tests pass vacuously, as the leanSpec fixture tests do.

use std::path::PathBuf;

use libssz::{SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use verity_types::beacon::{BeaconState, SignedBeaconBlock, SignedExecutionPayloadEnvelope};

fn vectors() -> Option<PathBuf> {
    std::env::var_os("VERITY_GLOAS_VECTORS").map(PathBuf::from)
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

/// Every `<prefix>_<slot>.ssz` in the directory, with the slot.
fn numbered(dir: &PathBuf, prefix: &str) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("vector directory") {
        let path = entry.expect("entry").path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(slot) = name
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(".ssz"))
        {
            found.push((slot.to_string(), std::fs::read(&path).expect("vector")));
        }
    }
    found
}

#[test]
fn should_match_lighthouse_state_root_when_a_devnet_state_is_decoded() {
    let Some(dir) = vectors() else { return };
    let bytes = std::fs::read(dir.join("state.ssz")).expect("state.ssz");
    let expected = std::fs::read_to_string(dir.join("state.root")).expect("state.root");

    let state = BeaconState::from_ssz_bytes(&bytes).expect("a Gloas mainnet-preset state");

    assert_eq!(state.to_ssz(), bytes, "re-encoding must be byte-identical");
    assert_eq!(hex(&state.hash_tree_root(&Sha2Hasher)), expected.trim());
}

#[test]
fn should_match_lighthouse_block_roots_when_devnet_blocks_are_decoded() {
    let Some(dir) = vectors() else { return };
    let blocks = numbered(&dir, "block_");
    assert!(!blocks.is_empty(), "no block vectors in the directory");
    for (slot, bytes) in blocks {
        let roots = std::fs::read_to_string(dir.join(format!("block_{slot}.root"))).expect("root");
        let mut roots = roots.split_whitespace();
        let (block_root, state_root) = (roots.next().expect("block"), roots.next().expect("state"));

        let signed = SignedBeaconBlock::from_ssz_bytes(&bytes).expect("a Gloas block");

        assert_eq!(signed.to_ssz(), bytes, "slot {slot}: re-encoding differs");
        assert_eq!(signed.message.slot.0.to_string(), slot);
        assert_eq!(hex(&signed.message.state_root), state_root);
        assert_eq!(
            hex(&signed.message.hash_tree_root(&Sha2Hasher)),
            block_root,
            "slot {slot}: block root"
        );
    }
}

#[test]
fn should_name_its_block_when_a_devnet_envelope_is_decoded() {
    let Some(dir) = vectors() else { return };
    for (slot, bytes) in numbered(&dir, "envelope_") {
        let roots = std::fs::read_to_string(dir.join(format!("block_{slot}.root"))).expect("root");
        let block_root = roots.split_whitespace().next().expect("block root");
        let block = std::fs::read(dir.join(format!("block_{slot}.ssz"))).expect("block");
        let block = SignedBeaconBlock::from_ssz_bytes(&block).expect("a Gloas block");

        let signed = SignedExecutionPayloadEnvelope::from_ssz_bytes(&bytes).expect("an envelope");

        assert_eq!(signed.to_ssz(), bytes, "slot {slot}: re-encoding differs");
        assert_eq!(hex(&signed.message.beacon_block_root), block_root);
        // The block committed to this payload through its bid: same execution block hash.
        assert_eq!(
            signed.message.payload.block_hash,
            block
                .message
                .body
                .signed_execution_payload_bid
                .message
                .block_hash,
            "slot {slot}: the envelope is not the payload the bid committed to"
        );
    }
}
