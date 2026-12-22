//! The beacon state transition against blocks a real client produced.
//!
//! `verity-types`' `gloas_devnet_vectors` proves the containers decode and hash as another
//! client's do. This replays them: starting from a state of a running devnet, every block
//! that follows is put through `state_transition` with the node's own verifier — real
//! signatures, real VRF reveals, real aggregate proofs — and must arrive at the state root
//! its proposer wrote into it. Each block's envelope is then checked against the state its
//! block left.
//!
//! The vectors are not checked in. Set `VERITY_GLOAS_VECTORS` to the directory that test
//! reads (`state.ssz`, `block_<slot>.ssz`, `envelope_<slot>.ssz`), with the network's
//! `config.yaml` beside them. The blocks must follow the state without a gap; slots with no
//! block are skipped. Without the variable the test passes vacuously.

use std::path::PathBuf;

use libssz::SszDecode;
use verity_chain::beacon::{block, state_transition};
use verity_node::beacon::NetworkSpec;
use verity_node::beacon::chain::BlstVerifier;
use verity_types::beacon::{BeaconState, SignedBeaconBlock, SignedExecutionPayloadEnvelope};

#[test]
fn should_reach_each_blocks_state_root_when_a_devnet_chain_is_replayed() {
    let Some(dir) = std::env::var_os("VERITY_GLOAS_VECTORS").map(PathBuf::from) else {
        return;
    };
    let read = |name: String| std::fs::read(dir.join(name)).ok();
    let spec = NetworkSpec::read(&dir.join("config.yaml")).expect("config.yaml");
    let state = read("state.ssz".to_string()).expect("state.ssz");
    let mut state = BeaconState::from_ssz_bytes(&state).expect("a beacon state");

    let mut slots: Vec<u64> = std::fs::read_dir(&dir)
        .expect("vector directory")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.strip_prefix("block_")?
                .strip_suffix(".ssz")?
                .parse()
                .ok()
        })
        .filter(|slot| *slot > state.slot.0)
        .collect();
    slots.sort_unstable();
    assert!(!slots.is_empty(), "no block after the state");

    for slot in slots {
        let bytes = read(format!("block_{slot}.ssz")).expect("a block");
        let signed = SignedBeaconBlock::from_ssz_bytes(&bytes).expect("a block");
        state_transition(&spec.chain, &BlstVerifier, &mut state, &signed)
            .unwrap_or_else(|reason| panic!("slot {slot}: {reason:?}"));

        if let Some(bytes) = read(format!("envelope_{slot}.ssz")) {
            let envelope =
                SignedExecutionPayloadEnvelope::from_ssz_bytes(&bytes).expect("an envelope");
            block::verify_execution_payload_envelope(&spec.chain, &BlstVerifier, &state, &envelope)
                .unwrap_or_else(|reason| panic!("slot {slot}: envelope: {reason:?}"));
        }
    }
}
