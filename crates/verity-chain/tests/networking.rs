//! consensus-specs' `networking` reference tests for the PQ fork: gossip validation and the
//! custody helpers.
//!
//! See `common` for how the vectors are found. The data column topics are not run: their
//! validation is not implemented (and a node therefore does not forward them).

mod common;

use std::{collections::BTreeMap, sync::Arc};

use common::{Case, SKIP, run};
use verity_chain::{Context, fork_choice::store::*, gossip::*};
use verity_types::{
    Checkpoint, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    constants::*,
    ssz::{ByteVector, hash_tree_root},
};

/// A flow mapping (`{a: 1, b: x}`), possibly wrapped over lines, as key and value text. A
/// `reason` is free text and always last.
fn flow(text: &str) -> BTreeMap<String, String> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = text
        .trim()
        .trim_start_matches("- ")
        .trim_start_matches('{')
        .trim_end_matches('}');
    let (pairs, reason) = match text.split_once(", reason:") {
        Some((pairs, reason)) => (pairs, Some(reason)),
        None => (text, None),
    };
    let mut out: BTreeMap<String, String> = pairs
        .split(',')
        .filter_map(|pair| pair.split_once(':'))
        .map(|(key, value)| {
            (
                key.trim().to_owned(),
                value.trim().trim_matches('\'').to_owned(),
            )
        })
        .collect();
    if let Some(reason) = reason {
        out.insert("reason".into(), reason.trim().to_owned());
    }
    out
}

/// `meta.yaml` as its top-level keys, each with the text under it.
fn sections(text: &str) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut current = String::new();
    for line in text.lines() {
        let top = !line.starts_with([' ', '-']) && line.contains(':');
        if top {
            let (key, rest) = line.split_once(':').unwrap_or((line, ""));
            current = key.to_owned();
            out.insert(current.clone(), format!("{}\n", rest.trim()));
        } else if let Some(body) = out.get_mut(&current) {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}

/// The items of a block sequence of flow mappings.
fn items(body: &str) -> Vec<BTreeMap<String, String>> {
    let mut chunks: Vec<String> = Vec::new();
    for line in body.lines() {
        if line.starts_with("- ") {
            chunks.push(line.to_owned());
        } else if let Some(chunk) = chunks.last_mut() {
            chunk.push(' ');
            chunk.push_str(line);
        }
    }
    chunks.iter().map(|chunk| flow(chunk)).collect()
}

fn root_from_hex(text: &str) -> Result<Root, String> {
    let text = text.trim().trim_matches('\'').trim_start_matches("0x");
    if text.len() != 64 {
        return Err(format!("`{text}` is not a root"));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(ByteVector(out))
}

fn outcome(result: GossipResult) -> (&'static str, &'static str) {
    match result {
        Ok(()) => ("valid", ""),
        Err(GossipError::Ignore(reason)) => ("ignore", reason),
        Err(GossipError::Reject(reason)) => ("reject", reason),
    }
}

fn gossip(case: &Case) -> Result<(), String> {
    let config = case.config()?;
    let xmss = case.xmss();
    let ctx = Context::new(&config, xmss);
    let text = std::fs::read_to_string(case.path.join("meta.yaml")).map_err(|e| e.to_string())?;
    let meta = sections(&text);
    let topic = meta
        .get("topic")
        .map(|t| t.trim().to_owned())
        .unwrap_or_default();
    if topic.contains("data_column") {
        return Err(format!("{SKIP}data column validation is not implemented"));
    }

    // The store: the anchor, then the blocks in order.
    let blocks = items(meta.get("blocks").ok_or("meta has no blocks")?);
    let anchor: SignedBeaconBlock = case.ssz(
        blocks
            .first()
            .and_then(|b| b.get("block"))
            .ok_or("no anchor block")?,
    )?;
    let anchor_state = case.ssz("state")?;
    let mut store =
        get_forkchoice_store(ctx, &anchor_state, &anchor.message).map_err(|e| e.to_string())?;
    let mut statuses: BTreeMap<Root, u8> = BTreeMap::new();
    let mut roots: BTreeMap<String, Root> = BTreeMap::new();
    for (i, entry) in blocks.iter().enumerate() {
        let name = entry.get("block").ok_or("a block entry has no block")?;
        let signed: SignedBeaconBlock = case.ssz(name)?;
        let root = hash_tree_root(&signed.message).map_err(|e| e.to_string())?;
        let root = ByteVector(root);
        roots.insert(name.clone(), root);
        let flag = |key: &str| entry.get(key).is_some_and(|value| value == "true");
        if flag("failed") || flag("pending") {
            // Seen, with no post-state.
            store.blocks.insert(root, signed.message.clone().into());
        } else if i > 0 {
            // As the specification's own harness records a block: the state transition on
            // the parent's post-state, with no tick. The store's time stays at the anchor.
            let mut state = verity_types::BeaconState::clone(
                store
                    .block_states
                    .get(&signed.message.parent_root)
                    .and_then(|state| state.pq())
                    .ok_or("unknown parent")?,
            );
            verity_chain::state_transition::state_transition(ctx, &mut state, &signed, true)
                .map_err(|e| format!("import of {name}: {e}"))?;
            store.blocks.insert(root, signed.message.clone().into());
            store.block_states.insert(root, state.into());
            store.block_timeliness.insert(root, [true, true]);
            let size = verity_types::preset::PTC_SIZE_PQ as usize;
            store.payload_timeliness_vote.insert(root, vec![None; size]);
            store
                .payload_data_availability_vote
                .insert(root, vec![None; size]);
        }
        if flag("late") {
            store.block_timeliness.insert(root, [false, false]);
        }
        if let Some(payload) = entry.get("payload") {
            let envelope: SignedExecutionPayloadEnvelope = case.ssz(payload)?;
            store.payloads.insert(root, envelope.message.into());
        }
        match entry.get("payload_status").map(String::as_str) {
            Some("VALID") => drop(statuses.insert(root, PAYLOAD_STATUS_VALID)),
            Some("INVALIDATED") => drop(statuses.insert(root, PAYLOAD_STATUS_INVALIDATED)),
            Some("NOT_VALIDATED") => drop(statuses.insert(root, PAYLOAD_STATUS_NOT_VALIDATED)),
            Some(other) => return Err(format!("unknown payload_status `{other}`")),
            None => {}
        }
    }
    if let Some(body) = meta.get("finalized_checkpoint") {
        let fields = if body.contains('{') {
            flow(body)
        } else {
            flow(&body.trim().replace('\n', ","))
        };
        let epoch: u64 = fields
            .get("epoch")
            .and_then(|e| e.parse().ok())
            .ok_or("no epoch")?;
        let root = match (fields.get("root"), fields.get("block")) {
            (Some(root), _) => root_from_hex(root)?,
            (None, Some(block)) => *roots.get(block).ok_or("finalized block is not in blocks")?,
            (None, None) => return Err("finalized_checkpoint names no root".into()),
        };
        // In place of the store's finalized checkpoint and of the states' view of it. A state
        // no later than the checkpoint's epoch keeps its own: it could not be processed
        // further with a finalized epoch ahead of it.
        let checkpoint = Checkpoint { epoch, root };
        store.finalized_checkpoint = checkpoint.clone();
        for state in store.block_states.values_mut() {
            if state.slot() / verity_types::preset::SLOTS_PER_EPOCH > epoch
                && let verity_chain::forks::AnyState::Pq(state) = state
            {
                Arc::make_mut(state).finalized_checkpoint = checkpoint.clone();
            }
        }
    }

    let mut seen = Seen::default();
    let messages = items(meta.get("messages").ok_or("meta has no messages")?);
    if messages.is_empty() {
        return Err("the case holds no messages".into());
    }
    for (i, message) in messages.iter().enumerate() {
        let name = message
            .get("message")
            .ok_or("a message entry has no message")?;
        let time: u64 = message
            .get("current_time_ms")
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let subnet_id: u64 = message
            .get("subnet_id")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let seen = &mut seen;
        let store = &mut store;
        let result = if name.starts_with("block_") {
            validate_beacon_block_gossip(ctx, seen, store, &case.ssz(name)?, time)
        } else if name.starts_with("single_attestation_") {
            validate_beacon_attestation_gossip(
                ctx,
                seen,
                store,
                &case.ssz(name)?,
                time,
                subnet_id,
                &statuses,
            )
        } else if name.starts_with("attester_slashing_") {
            validate_attester_slashing_gossip(ctx, seen, store, &case.ssz(name)?)
        } else if name.starts_with("proposer_slashing_") {
            validate_proposer_slashing_gossip(ctx, seen, store, &case.ssz(name)?)
        } else if name.starts_with("execution_payload_envelope_") {
            validate_execution_payload_envelope_gossip(ctx, seen, store, &case.ssz(name)?)
        } else if name.starts_with("execution_payload_bid_") {
            validate_execution_payload_bid_gossip(ctx, seen, store, &case.ssz(name)?, time)
        } else if name.starts_with("payload_attestation_message_") {
            validate_payload_attestation_message_gossip(ctx, seen, store, &case.ssz(name)?, time)
        } else if name.starts_with("proposer_preferences_") {
            validate_proposer_preferences_gossip(ctx, seen, store, &case.ssz(name)?, time)
        } else {
            return Err(format!("unknown message file `{name}`"));
        };
        let (got, reason) = outcome(result);
        let expected = message.get("expected").map(String::as_str).unwrap_or("");
        if got != expected {
            return Err(format!(
                "message {i} ({name}): {got} ({reason}), expected {expected} ({})",
                message.get("reason").map(String::as_str).unwrap_or("")
            ));
        }
    }
    Ok(())
}

/// A decimal `uint256` as 32 big-endian bytes.
fn uint256(text: &str) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    for digit in text.chars().filter(|c| !c.is_whitespace()) {
        let mut carry = digit
            .to_digit(10)
            .ok_or(format!("`{text}` is not a number"))?;
        for byte in out.iter_mut().rev() {
            let value = u32::from(*byte) * 10 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return Err("the number does not fit 256 bits".into());
        }
    }
    Ok(out)
}

fn list(text: &str) -> Vec<u64> {
    text.replace(['[', ']', '\n'], " ")
        .split(',')
        .filter_map(|n| n.trim().parse().ok())
        .collect()
}

#[test]
fn networking() {
    run("networking", |case| {
        if case.handler.starts_with("gossip_") {
            return gossip(case);
        }
        let config = case.config()?;
        let ctx = Context::new(&config, case.xmss());
        let text =
            std::fs::read_to_string(case.path.join("meta.yaml")).map_err(|e| e.to_string())?;
        let meta = sections(&text);
        let field = |key: &str| meta.get(key).cloned().ok_or(format!("meta has no {key}"));
        let expected = list(&field("result")?);
        let got = match case.handler.as_str() {
            "get_custody_groups" => {
                let count = field("custody_group_count")?
                    .trim()
                    .parse()
                    .map_err(|_| "count")?;
                get_custody_groups(ctx, &uint256(&field("node_id")?)?, count)
            }
            "compute_columns_for_custody_group" => {
                let group = field("custody_group")?
                    .trim()
                    .parse()
                    .map_err(|_| "group")?;
                compute_columns_for_custody_group(ctx, group)
            }
            other => return Err(format!("unknown handler `{other}`")),
        }
        .map_err(|e| e.to_string())?;
        if got == expected {
            Ok(())
        } else {
            Err(format!("got {got:?}, expected {expected:?}"))
        }
    });
}
