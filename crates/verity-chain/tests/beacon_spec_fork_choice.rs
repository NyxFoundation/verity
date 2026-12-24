//! Conformance of Gloas fork choice against the consensus-spec `fork_choice` vectors.
//!
//! A case is an anchor and a script: ticks, blocks, attestations, payload envelopes, PTC
//! votes and slashings fed to the store in order, with `checks` between them on the head,
//! the checkpoints, the proposer boost and the PTC's votes
//! (`consensus-specs/tests/formats/fork_choice/README.md`).
//!
//! The specification's store keeps time in milliseconds; Verity's keeps the slot and is
//! told how far into it an event arrived. This harness is the clock in between: it holds
//! the script's time and hands each handler the slot and the offset.
//!
//! Source: `ethereum/consensus-specs` release `v1.7.0`, `mainnet.tar.gz`.

mod beacon_spec;

use std::path::Path;

use beacon_spec::{Blst, config, hex, required, run, uint, unhex32, yaml};
use serde_norway::Value;
use verity_chain::beacon::fork_choice::PAYLOAD_DUE_BPS;
use verity_chain::beacon::{ExecutionEngine, PayloadVerdict, Store};
use verity_types::beacon::{
    Attestation, AttesterSlashing, BeaconState, ExecutionPayloadEnvelope,
    PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

/// The vectors' execution engine: every payload executes.
struct ValidEngine;

impl ExecutionEngine for ValidEngine {
    fn new_payload(&self, _: &ExecutionPayloadEnvelope, _: &[Bytes32]) -> PayloadVerdict {
        PayloadVerdict::Valid
    }
}

/// Whether a step's outcome is the one its `valid` field (default `true`) asks for.
fn expect<T>(step: &Value, kind: &str, outcome: Result<T, impl ToString>) -> Result<(), String> {
    let valid = step.get("valid").and_then(Value::as_bool).unwrap_or(true);
    match (valid, outcome) {
        (true, Ok(_)) | (false, Err(_)) => Ok(()),
        (true, Err(reason)) => Err(format!("{kind} refused: {}", reason.to_string())),
        (false, Ok(_)) => Err(format!("{kind} accepted, and the specification refuses it")),
    }
}

fn checkpoint(value: &Value) -> (u64, String) {
    (
        value.get("epoch").and_then(uint).expect("epoch"),
        value
            .get("root")
            .and_then(Value::as_str)
            .expect("root")
            .to_string(),
    )
}

fn check(store: &Store, time: u64, genesis_time: u64, checks: &Value) -> Result<(), String> {
    let Value::Mapping(checks) = checks else {
        return Err("checks is not a mapping".to_string());
    };
    for (key, expected) in checks {
        let key = key.as_str().expect("a check's name");
        let matches = match key {
            "time" => uint(expected) == Some(time),
            "genesis_time" => uint(expected) == Some(genesis_time),
            "head" => {
                let head = store.head();
                expected.get("slot").and_then(uint) == Some(head.slot.0)
                    && expected.get("root").and_then(Value::as_str) == Some(&hex(&head.root))
                    && expected.get("payload_status").and_then(uint)
                        == Some(head.payload_status as u64)
            }
            "justified_checkpoint" => {
                let ours = store.justified();
                checkpoint(expected) == (ours.epoch, hex(&ours.root))
            }
            "finalized_checkpoint" => {
                let ours = store.finalized();
                checkpoint(expected) == (ours.epoch, hex(&ours.root))
            }
            "proposer_boost_root" => expected.as_str() == Some(&hex(&store.proposer_boost_root())),
            "payload_timeliness_vote" | "payload_data_availability_vote" => {
                let root = expected
                    .get("block_root")
                    .and_then(Value::as_str)
                    .expect("root");
                let votes = store.ptc_votes(&unhex32(root)).ok_or("unknown block")?;
                let ours: Vec<Option<bool>> = votes
                    .iter()
                    .map(|vote| {
                        vote.map(|(present, available)| {
                            if key == "payload_timeliness_vote" {
                                present
                            } else {
                                available
                            }
                        })
                    })
                    .collect();
                let Some(Value::Sequence(theirs)) = expected.get("votes") else {
                    return Err("votes is not a list".to_string());
                };
                let theirs: Vec<Option<bool>> = theirs.iter().map(Value::as_bool).collect();
                ours == theirs
            }
            _ => return Err(format!("unknown check `{key}`")),
        };
        if !matches {
            let head = store.head();
            return Err(format!(
                "check `{key}` differs: expected {expected:?}; head is {} at slot {} ({:?}), boost {}",
                hex(&head.root),
                head.slot.0,
                head.payload_status,
                hex(&store.proposer_boost_root()),
            ));
        }
    }
    Ok(())
}

fn replay(case: &Path) -> Result<(), String> {
    let config = config(case);
    let bls = Blst::of(case);
    let anchor: BeaconState = required(case, "anchor_state");
    let genesis_time = anchor.genesis_time;
    let mut store = Store::new(anchor);
    // The store's `time_ms`, in milliseconds since genesis.
    let mut elapsed_ms = store.current_slot().0 * config.slot_duration_ms;
    let into_slot = |elapsed_ms: u64| elapsed_ms % config.slot_duration_ms;

    let Value::Sequence(steps) = yaml(case, "steps") else {
        return Err("steps is not a list".to_string());
    };
    for (number, step) in steps.iter().enumerate() {
        let file = |key: &str| step.get(key).and_then(Value::as_str);
        let outcome = if let Some(tick) = step.get("tick").and_then(uint) {
            elapsed_ms = (tick - genesis_time) * 1000;
            store.on_tick(Slot(elapsed_ms / config.slot_duration_ms));
            Ok(())
        } else if let Some(name) = file("block") {
            let block: SignedBeaconBlock = required(case, name);
            let outcome = store.on_block(&config, &bls, &block, into_slot(elapsed_ms));
            expect(step, "block", outcome)
        } else if let Some(name) = file("attestation") {
            let attestation: Attestation = required(case, name);
            expect(
                step,
                "attestation",
                store.on_attestation(&config, &bls, &attestation),
            )
        } else if let Some(name) = file("execution_payload") {
            let envelope: SignedExecutionPayloadEnvelope = required(case, name);
            // `record_payload_timeliness`: in its block's slot, before the payload is due.
            let timely = store.slot_of(&envelope.message.beacon_block_root)
                == Some(store.current_slot())
                && into_slot(elapsed_ms) < config.slot_duration_ms * PAYLOAD_DUE_BPS / 10_000;
            let outcome =
                store.on_execution_payload_envelope(&config, &bls, &ValidEngine, &envelope, timely);
            expect(step, "envelope", outcome)
        } else if let Some(name) = file("payload_attestation_message") {
            let message: PayloadAttestationMessage = required(case, name);
            let outcome = store.on_payload_attestation_message(
                &bls,
                message.validator_index.0,
                &message.data,
                &message.signature,
                message.xmss_signature.as_ref(),
            );
            expect(step, "payload attestation", outcome)
        } else if let Some(name) = file("attester_slashing") {
            let slashing: AttesterSlashing = required(case, name);
            expect(
                step,
                "attester slashing",
                store.on_attester_slashing(&bls, &slashing),
            )
        } else if let Some(checks) = step.get("checks") {
            check(
                &store,
                genesis_time + elapsed_ms / 1000,
                genesis_time,
                checks,
            )
        } else {
            Err("an unknown kind of step".to_string())
        };
        outcome.map_err(|reason| format!("step {number}: {reason}"))?;
    }
    Ok(())
}

/// One test per handler; `HANDLERS` is the list of them.
macro_rules! handlers {
    ($($test:ident = $name:literal,)*) => {
        const HANDLERS: &[&str] = &[$($name),*];
        $(
            #[test]
            fn $test() {
                run("fork_choice", $name, replay);
            }
        )*
    };
}

handlers! {
    should_match_the_spec_for_ex_ante = "ex_ante",
    should_match_the_spec_for_get_head = "get_head",
    should_match_the_spec_for_get_parent_payload_status = "get_parent_payload_status",
    should_match_the_spec_for_on_attestation = "on_attestation",
    should_match_the_spec_for_on_block = "on_block",
    should_match_the_spec_for_on_execution_payload_envelope = "on_execution_payload_envelope",
    should_match_the_spec_for_on_payload_attestation_message = "on_payload_attestation_message",
    should_match_the_spec_for_payload_data_availability = "payload_data_availability",
    should_match_the_spec_for_payload_timeliness = "payload_timeliness",
}

/// The handler only the Izar vectors have: the margin a PTC view needs to overrule a
/// proposer (`has_payload_vote_margin`, EIP-8558).
const IZAR_HANDLER: &str = "payload_boost";

#[test]
fn should_match_the_spec_for_payload_boost() {
    if beacon_spec::is_izar() {
        run("fork_choice", IZAR_HANDLER, replay);
    }
}

#[test]
fn should_name_every_handler_the_vectors_hold() {
    let Some(vectors) = beacon_spec::vectors() else {
        return;
    };
    let mut handlers = HANDLERS.to_vec();
    if beacon_spec::is_izar() {
        handlers.push(IZAR_HANDLER);
        handlers.sort_unstable();
    }
    assert_eq!(beacon_spec::handlers(&vectors, "fork_choice"), handlers);
}
