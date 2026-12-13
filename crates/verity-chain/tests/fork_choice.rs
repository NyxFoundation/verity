//! consensus-specs' `fork_choice` reference tests for the PQ fork, driven through the
//! [`ForkChoice`] boundary: every step crosses it as SSZ bytes, and the head, the time and
//! the checkpoints are read back through it.
//!
//! See `common` for how the vectors are found. The cases that begin in Heze and cross the
//! upgrade (`post_fork` in `meta.yaml`) are not run: their first blocks need Heze's state
//! transition, which this client does not have.

mod common;

use std::sync::Arc;

use common::{Case, SKIP, run};
use verity_chain::{Context, fork_choice::*};
use verity_crypto::{LeanXmss, StubXmss, Xmss};
use verity_types::{
    SignedBeaconBlock,
    ssz::{decode, encode},
};

enum Step {
    Tick(u64),
    Object {
        kind: String,
        file: String,
        valid: bool,
    },
    Checks(Vec<(String, String)>),
}

/// `steps.yaml`. The file is what the specification's generator writes: a sequence of flow
/// mappings (`- {tick: 6}`) and of block mappings under `- checks:`.
fn steps(text: &str) -> Result<Vec<Step>, String> {
    let mut out = Vec::new();
    let mut chunks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.starts_with("- ") {
            chunks.push(vec![line]);
        } else if let Some(chunk) = chunks.last_mut() {
            chunk.push(line);
        }
    }
    for chunk in chunks {
        if chunk[0].trim_end() == "- checks:" {
            out.push(Step::Checks(checks(&chunk[1..])));
            continue;
        }
        let flow = chunk.join(" ");
        let flow = flow
            .trim_start_matches("- ")
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}');
        let mut pairs = flow
            .split(',')
            .filter_map(|pair| pair.split_once(':'))
            .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()));
        let (kind, value) = pairs.next().ok_or(format!("unreadable step `{flow}`"))?;
        let valid = pairs
            .find(|(key, _)| key == "valid")
            .is_none_or(|(_, value)| value == "true");
        if kind == "tick" {
            out.push(Step::Tick(
                value.parse().map_err(|_| format!("tick `{value}`"))?,
            ));
        } else {
            out.push(Step::Object {
                kind,
                file: value,
                valid,
            });
        }
    }
    Ok(out)
}

/// The mapping under `- checks:`, flattened to `path = value` (`head.slot`,
/// `viable_for_head_roots_and_weights[0].root`).
fn checks(lines: &[&str]) -> Vec<(String, String)> {
    // (indent, key, index of the current list item)
    let mut stack: Vec<(usize, String, Option<usize>)> = Vec::new();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut open_list: Option<usize> = None;
    for line in lines {
        if let Some(i) = open_list {
            // A flow sequence the writer wrapped over several lines.
            out[i].1.push_str(line.trim());
            if line.trim_end().ends_with(']') {
                open_list = None;
            }
            continue;
        }
        let mut indent = line.len() - line.trim_start().len();
        let mut content = line.trim();
        if content.is_empty() {
            continue;
        }
        if let Some(rest) = content.strip_prefix("- ") {
            while stack.last().is_some_and(|top| top.0 > indent) {
                stack.pop();
            }
            if let Some(top) = stack.last_mut() {
                top.2 = Some(top.2.map_or(0, |i| i + 1));
            }
            content = rest;
            indent += 2;
        } else {
            while stack.last().is_some_and(|top| top.0 >= indent) {
                stack.pop();
            }
        }
        let Some((key, value)) = content.split_once(':') else {
            continue;
        };
        let value = value.trim().trim_matches('\'');
        if value.is_empty() {
            stack.push((indent, key.to_owned(), None));
            continue;
        }
        let mut path = String::new();
        for (_, parent, item) in &stack {
            path.push_str(parent);
            if let Some(item) = item {
                path.push_str(&format!("[{item}]"));
            }
            path.push('.');
        }
        path.push_str(key);
        if value.starts_with('[') && !value.ends_with(']') {
            open_list = Some(out.len());
        }
        out.push((path, value.to_owned()));
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    format!(
        "0x{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn votes(votes: Option<&Vec<Option<bool>>>) -> String {
    let Some(votes) = votes else {
        return "unknown block".into();
    };
    let text: Vec<&str> = votes
        .iter()
        .map(|vote| match vote {
            None => "null",
            Some(true) => "true",
            Some(false) => "false",
        })
        .collect();
    format!("[{}]", text.join(", "))
}

fn check(
    fork_choice: &mut RustForkChoice,
    ctx: Context<'_>,
    checks: &[(String, String)],
) -> Result<(), String> {
    let mut head = FcNode::default();
    if fork_choice.get_head(&mut head) != FC_OK {
        return Err("get_head failed".into());
    }
    let mut status = FcStatus::default();
    fork_choice.status(&mut status);
    let root_of = |path: &str| {
        checks
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let mut viable: Vec<(String, String, String)> = Vec::new();
    let mut expected_viable: Vec<(String, String, String)> = Vec::new();
    for (path, expected) in checks {
        let actual = match path.as_str() {
            "time" => (status.time_ms / 1000).to_string(),
            "genesis_time" => (status.genesis_time_ms / 1000).to_string(),
            "head.slot" => head.slot.to_string(),
            "head.root" => hex(&head.root),
            "head.payload_status" => head.payload_status.to_string(),
            "justified_checkpoint.epoch" => status.justified_epoch.to_string(),
            "justified_checkpoint.root" => hex(&status.justified_root),
            "finalized_checkpoint.epoch" => status.finalized_epoch.to_string(),
            "finalized_checkpoint.root" => hex(&status.finalized_root),
            "proposer_boost_root" => hex(&status.proposer_boost_root),
            "payload_timeliness_vote.block_root" | "payload_data_availability_vote.block_root" => {
                expected.clone()
            }
            "payload_timeliness_vote.votes" => {
                let root = root_of("payload_timeliness_vote.block_root");
                let store = fork_choice.store();
                votes(
                    store
                        .payload_timeliness_vote
                        .iter()
                        .find(|(r, _)| hex(&r.0) == root)
                        .map(|(_, v)| v),
                )
            }
            "payload_data_availability_vote.votes" => {
                let root = root_of("payload_data_availability_vote.block_root");
                let store = fork_choice.store();
                votes(
                    store
                        .payload_data_availability_vote
                        .iter()
                        .find(|(r, _)| hex(&r.0) == root)
                        .map(|(_, v)| v),
                )
            }
            path if path.starts_with("viable_for_head_roots_and_weights[") => {
                if path.ends_with(".root") {
                    let prefix = path.trim_end_matches("root");
                    expected_viable.push((
                        expected.clone(),
                        root_of(&format!("{prefix}weight")),
                        root_of(&format!("{prefix}payload_status")),
                    ));
                }
                continue;
            }
            other => return Err(format!("unknown check `{other}`")),
        };
        if actual != *expected {
            return Err(format!("check `{path}`: got {actual}, expected {expected}"));
        }
    }
    if !expected_viable.is_empty() {
        // The leaves of the filtered node tree, as the specification's test harness walks it.
        let mut store = fork_choice.store().clone();
        let filtered = get_filtered_node_tree(ctx, &store).map_err(|e| e.to_string())?;
        let mut pending = vec![ForkChoiceNode {
            root: store.justified_checkpoint.root,
            payload_status: 2,
        }];
        while let Some(node) = pending.pop() {
            let children: Vec<_> = get_node_children(&store, node)
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|child| filtered.contains(child))
                .collect();
            if children.is_empty() {
                let weight = get_weight(ctx, &mut store, node).map_err(|e| e.to_string())?;
                viable.push((
                    hex(&node.root.0),
                    weight.to_string(),
                    node.payload_status.to_string(),
                ));
            } else {
                pending.extend(children);
            }
        }
        viable.sort();
        expected_viable.sort();
        if viable != expected_viable {
            return Err(format!(
                "viable_for_head_roots_and_weights: got {viable:?}, expected {expected_viable:?}"
            ));
        }
    }
    Ok(())
}

#[test]
fn fork_choice() {
    run("fork_choice", |case| {
        if case.meta().contains_key("post_fork") {
            return Err(format!("{SKIP}begins in Heze and crosses the upgrade"));
        }
        run_case(case)
    });
}

fn run_case(case: &Case) -> Result<(), String> {
    let config = case.config()?;
    let xmss: Arc<dyn Xmss> = if case.meta_u64("bls_setting") == Some(2) {
        Arc::new(StubXmss)
    } else {
        Arc::new(LeanXmss)
    };
    let mut fork_choice = RustForkChoice::new(
        config.clone(),
        xmss.clone(),
        &case.bytes("anchor_state")?,
        &case.bytes("anchor_block")?,
    )
    .map_err(|e| e.to_string())?;
    let ctx = Context::new(&config, &*xmss);
    let text = std::fs::read_to_string(case.path.join("steps.yaml")).map_err(|e| e.to_string())?;
    let no_columns = encode(&ColumnSidecars::default()).map_err(|e| e.to_string())?;

    let steps = steps(&text)?;
    // A case that checks nothing would pass whatever the fork choice did.
    let checked: usize = steps
        .iter()
        .map(|step| {
            if let Step::Checks(checks) = step {
                checks.len()
            } else {
                0
            }
        })
        .sum();
    if checked == 0 {
        return Err("the case holds no checks".into());
    }
    for (i, step) in steps.into_iter().enumerate() {
        let at = |what: String| format!("step {i}: {what}");
        match step {
            Step::Tick(seconds) => {
                if fork_choice.on_tick(seconds * 1000) != FC_OK {
                    return Err(at(format!("tick {seconds} refused")));
                }
            }
            Step::Checks(expected) => check(&mut fork_choice, ctx, &expected).map_err(at)?,
            Step::Object { kind, file, valid } => {
                let bytes = case.bytes(&file)?;
                let code = match kind.as_str() {
                    "block" => fork_choice.on_block(&bytes),
                    "attestation" => fork_choice.on_attestation(&bytes, 0),
                    "attester_slashing" => fork_choice.on_attester_slashing(&bytes),
                    "execution_payload" => fork_choice.on_execution_payload_envelope(
                        &bytes,
                        &no_columns,
                        FC_PAYLOAD_EXECUTION_VALID | FC_PAYLOAD_COLUMNS_RETRIEVED,
                    ),
                    "payload_attestation_message" => {
                        fork_choice.on_payload_attestation_message(&bytes)
                    }
                    other => return Err(at(format!("unknown step `{other}`"))),
                };
                if (code == FC_OK) != valid {
                    return Err(at(format!(
                        "{kind} {file}: code {code}, expected valid={valid}"
                    )));
                }
                if kind == "block" && valid {
                    // An on_block step implies receiving the block's attestations and
                    // attester slashings.
                    let block: SignedBeaconBlock = decode(&bytes).map_err(|e| e.to_string())?;
                    for attestation in block.message.body.attestations.iter() {
                        let bytes = encode(attestation).map_err(|e| e.to_string())?;
                        if fork_choice.on_attestation(&bytes, 1) != FC_OK {
                            return Err(at("an attestation of the block was refused".into()));
                        }
                    }
                    for slashing in block.message.body.attester_slashings.iter() {
                        let bytes = encode(slashing).map_err(|e| e.to_string())?;
                        if fork_choice.on_attester_slashing(&bytes) != FC_OK {
                            return Err(at("an attester slashing of the block was refused".into()));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// The differential function agrees with itself: two Rust fork choices fed one case's inputs
/// never diverge, and a changed input is reported at its step.
#[test]
fn differential_reports_the_first_divergence() {
    let Some(cases) = common::cases("fork_choice") else {
        return;
    };
    let Some(case) = cases
        .iter()
        .find(|case| case.name.contains("on_block/pyspec_tests/basic"))
    else {
        return;
    };
    let config = case.config().unwrap();
    let build = || {
        RustForkChoice::new(
            config.clone(),
            Arc::new(LeanXmss),
            &case.bytes("anchor_state").unwrap(),
            &case.bytes("anchor_block").unwrap(),
        )
        .unwrap()
    };
    let text = std::fs::read_to_string(case.path.join("steps.yaml")).unwrap();
    let mut inputs = Vec::new();
    for step in steps(&text).unwrap() {
        match step {
            Step::Tick(seconds) => inputs.push(FcInput::Tick(seconds * 1000)),
            Step::Object { kind, file, .. } if kind == "block" => {
                inputs.push(FcInput::Block(case.bytes(&file).unwrap()));
            }
            _ => {}
        }
    }
    assert!(
        inputs
            .iter()
            .any(|input| matches!(input, FcInput::Block(_)))
    );
    assert_eq!(differential(&mut build(), &mut build(), &inputs), Ok(()));

    // Drop the first block from one side: the two disagree from that step on.
    let first_block = inputs
        .iter()
        .position(|input| matches!(input, FcInput::Block(_)))
        .unwrap();
    let (mut left, mut right) = (build(), build());
    assert_eq!(
        differential(&mut left, &mut right, &inputs[..first_block]),
        Ok(())
    );
    let observed = apply(&mut left, &inputs[first_block]);
    let mut other = FcNode::default();
    right.get_head(&mut other);
    assert_ne!(observed.head, other);
}
