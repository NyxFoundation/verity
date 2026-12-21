//! Conformance of the Gloas state transition against the consensus-spec vectors.
//!
//! Six runners of `tests/mainnet/gloas`, each in the format its `README` under
//! `consensus-specs/tests/formats/` describes:
//!
//! - `operations` — one block operation applied to a pre-state;
//! - `epoch_processing` — one step of `process_epoch`;
//! - `rewards` — the four delta pairs `process_rewards_and_penalties` sums;
//! - `sanity/slots`, `sanity/blocks`, `finality`, `random` — `process_slots` and
//!   `state_transition` over empty slots and whole signed blocks.
//!
//! Every handler the vectors hold must be named here: a handler nobody runs fails
//! [`should_name_every_handler_the_vectors_hold`] instead of going unnoticed.
//!
//! Source: `ethereum/consensus-specs` release `v1.7.0-beta.5`, `mainnet.tar.gz`. See
//! `beacon_spec/mod.rs` for how the vectors are found.

mod beacon_spec;

use std::path::Path;

use beacon_spec::{Blst, config, expect_post, required, run, ssz, uint, yaml};
use libssz::SszDecode;
use verity_chain::beacon::{Invalid, block, epoch, process_slots, state_transition};
use verity_types::Slot;
use verity_types::beacon::{BeaconBlock, BeaconState, SignedBeaconBlock};

/// Applies `apply` to the case's `pre` state and compares with its `post`.
fn transition(
    case: &Path,
    apply: impl FnOnce(&mut BeaconState) -> Result<(), Invalid>,
) -> Result<(), String> {
    let mut state: BeaconState = required(case, "pre");
    let outcome = apply(&mut state)
        .map(|()| state)
        .map_err(|invalid| invalid.to_string());
    expect_post(case, outcome)
}

/// One operation of type `T`, read from `<input>.ssz_snappy`.
fn operation<T: SszDecode>(
    handler: &str,
    input: &str,
    apply: impl Fn(&Path, &mut BeaconState, &T) -> Result<(), Invalid>,
) {
    run("operations", handler, |case| {
        let operation: T = required(case, input);
        transition(case, |state| apply(case, state, &operation))
    });
}

const OPERATIONS: &[&str] = &[
    "attestation",
    "attester_slashing",
    "block_header",
    "bls_to_execution_change",
    "builder_deposit_request",
    "builder_exit_request",
    "consolidation_request",
    "deposit_request",
    "execution_payload_bid",
    "parent_execution_payload",
    "payload_attestation",
    "proposer_slashing",
    "sync_aggregate",
    "voluntary_exit",
    "voluntary_exit_churn",
    "withdrawal_request",
    "withdrawals",
];

#[test]
fn should_match_the_spec_when_an_attestation_is_processed() {
    operation("attestation", "attestation", |case, state, attestation| {
        // The slot of the block's parent, which `process_block` reads before the header
        // is replaced; the vectors carry it because the operation runs alone here.
        let parent_slot = yaml(case, "meta")
            .get("parent_slot")
            .and_then(uint)
            .expect("parent_slot");
        block::process_attestation(
            &Blst::of(case),
            state,
            attestation,
            Slot(parent_slot),
            &mut Vec::new(),
        )
    });
}

#[test]
fn should_match_the_spec_when_an_attester_slashing_is_processed() {
    operation(
        "attester_slashing",
        "attester_slashing",
        |case, state, slashing| {
            block::process_attester_slashing(&config(case), &Blst::of(case), state, slashing)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_block_header_is_processed() {
    operation("block_header", "block", |_, state, block: &BeaconBlock| {
        block::process_block_header(state, block)
    });
}

#[test]
fn should_match_the_spec_when_a_bls_to_execution_change_is_processed() {
    operation(
        "bls_to_execution_change",
        "address_change",
        |case, state, change| {
            block::process_bls_to_execution_change(&config(case), &Blst::of(case), state, change)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_builder_deposit_request_is_processed() {
    operation(
        "builder_deposit_request",
        "builder_deposit_request",
        |case, state, request| {
            block::process_builder_deposit_request(&config(case), &Blst::of(case), state, request)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_builder_exit_request_is_processed() {
    operation(
        "builder_exit_request",
        "builder_exit_request",
        |case, state, request| block::process_builder_exit_request(&config(case), state, request),
    );
}

#[test]
fn should_match_the_spec_when_a_consolidation_request_is_processed() {
    operation(
        "consolidation_request",
        "consolidation_request",
        |case, state, request| block::process_consolidation_request(&config(case), state, request),
    );
}

#[test]
fn should_match_the_spec_when_a_deposit_request_is_processed() {
    operation("deposit_request", "deposit_request", |_, state, request| {
        block::process_deposit_request(state, request);
        Ok(())
    });
}

#[test]
fn should_match_the_spec_when_an_execution_payload_bid_is_processed() {
    operation(
        "execution_payload_bid",
        "execution_payload_bid",
        |case, state, bid| {
            block::process_execution_payload_bid(&config(case), &Blst::of(case), state, bid)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_parent_execution_payload_is_processed() {
    operation(
        "parent_execution_payload",
        "block",
        |case, state, block: &BeaconBlock| {
            block::process_parent_execution_payload(&config(case), &Blst::of(case), state, block)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_payload_attestation_is_processed() {
    operation(
        "payload_attestation",
        "payload_attestation",
        |case, state, attestation| {
            block::process_payload_attestation(&Blst::of(case), state, attestation)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_proposer_slashing_is_processed() {
    operation(
        "proposer_slashing",
        "proposer_slashing",
        |case, state, slashing| {
            block::process_proposer_slashing(&config(case), &Blst::of(case), state, slashing)
        },
    );
}

#[test]
fn should_match_the_spec_when_a_sync_aggregate_is_processed() {
    operation(
        "sync_aggregate",
        "sync_aggregate",
        |case, state, aggregate| block::process_sync_aggregate(&Blst::of(case), state, aggregate),
    );
}

#[test]
fn should_match_the_spec_when_a_voluntary_exit_is_processed() {
    for handler in ["voluntary_exit", "voluntary_exit_churn"] {
        operation(handler, "voluntary_exit", |case, state, exit| {
            block::process_voluntary_exit(&config(case), &Blst::of(case), state, exit)
        });
    }
}

#[test]
fn should_match_the_spec_when_a_withdrawal_request_is_processed() {
    operation(
        "withdrawal_request",
        "withdrawal_request",
        |case, state, request| block::process_withdrawal_request(&config(case), state, request),
    );
}

#[test]
fn should_match_the_spec_when_withdrawals_are_processed() {
    run("operations", "withdrawals", |case| {
        transition(case, block::process_withdrawals)
    });
}

/// One step of `process_epoch`, by the handler name the vectors file it under.
type EpochStep = fn(&Path, &mut BeaconState) -> Result<(), Invalid>;

const EPOCH_STEPS: &[(&str, EpochStep)] = &[
    ("builder_pending_payments", |_, state| {
        epoch::process_builder_pending_payments(state);
        Ok(())
    }),
    ("effective_balance_updates", |_, state| {
        epoch::process_effective_balance_updates(state);
        Ok(())
    }),
    ("eth1_data_reset", |_, state| {
        epoch::process_eth1_data_reset(state);
        Ok(())
    }),
    ("historical_summaries_update", |_, state| {
        epoch::process_historical_summaries_update(state)
    }),
    ("inactivity_updates", |case, state| {
        epoch::process_inactivity_updates(&config(case), state);
        Ok(())
    }),
    ("justification_and_finalization", |_, state| {
        epoch::process_justification_and_finalization(state)
    }),
    ("participation_flag_updates", |_, state| {
        epoch::process_participation_flag_updates(state);
        Ok(())
    }),
    ("pending_consolidations", |_, state| {
        epoch::process_pending_consolidations(state)
    }),
    ("pending_deposits", |case, state| {
        epoch::process_pending_deposits(&config(case), &Blst::of(case), state)
    }),
    ("pending_deposits_churn", |case, state| {
        epoch::process_pending_deposits(&config(case), &Blst::of(case), state)
    }),
    ("proposer_lookahead", |_, state| {
        epoch::process_proposer_lookahead(state)
    }),
    ("ptc_window", |_, state| epoch::process_ptc_window(state)),
    ("randao_mixes_reset", |_, state| {
        epoch::process_randao_mixes_reset(state);
        Ok(())
    }),
    ("registry_updates", |case, state| {
        epoch::process_registry_updates(&config(case), state)
    }),
    ("rewards_and_penalties", |case, state| {
        epoch::process_rewards_and_penalties(&config(case), state)
    }),
    ("slashings", |_, state| epoch::process_slashings(state)),
    ("slashings_reset", |_, state| {
        epoch::process_slashings_reset(state);
        Ok(())
    }),
];

#[test]
fn should_match_the_spec_when_one_epoch_step_is_processed() {
    for (handler, step) in EPOCH_STEPS {
        run("epoch_processing", handler, |case| {
            transition(case, |state| step(case, state))
        });
    }
}

/// Where a case carries the states around the whole epoch transition, that too.
#[test]
fn should_match_the_spec_when_the_whole_epoch_is_processed() {
    for (handler, _) in EPOCH_STEPS {
        run("epoch_processing", handler, |case| {
            let (Some(mut state), Some(post)) = (
                ssz::<BeaconState>(case, "pre_epoch"),
                ssz::<BeaconState>(case, "post_epoch"),
            ) else {
                return Ok(());
            };
            epoch::process_epoch(&config(case), &Blst::of(case), &mut state)
                .map_err(|invalid| invalid.to_string())?;
            if beacon_spec::root(&state) == beacon_spec::root(&post) {
                Ok(())
            } else {
                Err("the post-epoch state differs".to_string())
            }
        });
    }
}

const REWARDS: &[&str] = &["basic", "inactivity_scores", "leak", "random"];

/// A `Deltas` container: two `List[uint64, VALIDATOR_REGISTRY_LIMIT]`, rewards then
/// penalties.
fn deltas(case: &Path, name: &str) -> (Vec<u64>, Vec<u64>) {
    let bytes = beacon_spec::bytes(case, name).expect("a deltas file");
    let offset = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4")) as usize;
    let list = |range: &[u8]| -> Vec<u64> {
        range
            .chunks_exact(8)
            .map(|chunk| u64::from_le_bytes(chunk.try_into().expect("8")))
            .collect()
    };
    (
        list(&bytes[offset(0)..offset(4)]),
        list(&bytes[offset(4)..]),
    )
}

#[test]
fn should_match_the_spec_when_rewards_and_penalties_are_computed() {
    for handler in REWARDS {
        run("rewards", handler, |case| {
            let state: BeaconState = required(case, "pre");
            let ours = epoch::rewards_and_penalties(&config(case), &state)
                .map_err(|invalid| invalid.to_string())?;
            let names = [
                "source_deltas",
                "target_deltas",
                "head_deltas",
                "inactivity_penalty_deltas",
            ];
            for (name, ours) in names.iter().zip(&ours) {
                if *ours != deltas(case, name) {
                    return Err(format!("{name} differ"));
                }
            }
            Ok(())
        });
    }
}

#[test]
fn should_match_the_spec_when_empty_slots_are_processed() {
    run("sanity", "slots", |case| {
        let slots = uint(&yaml(case, "slots")).expect("a slot count");
        transition(case, |state| {
            let target = Slot(state.slot.0 + slots);
            process_slots(&config(case), &Blst::of(case), state, target)
        })
    });
}

/// `blocks_0 … blocks_{n-1}` applied in order with `state_transition`.
fn blocks(runner: &str, handler: &str) {
    run(runner, handler, |case| {
        let count = yaml(case, "meta")
            .get("blocks_count")
            .and_then(uint)
            .expect("blocks_count");
        transition(case, |state| {
            for index in 0..count {
                let block: SignedBeaconBlock = required(case, &format!("blocks_{index}"));
                state_transition(&config(case), &Blst::of(case), state, &block)?;
            }
            Ok(())
        })
    });
}

#[test]
fn should_match_the_spec_when_sanity_blocks_are_applied() {
    blocks("sanity", "blocks");
}

#[test]
fn should_match_the_spec_when_finality_blocks_are_applied() {
    blocks("finality", "finality");
}

#[test]
fn should_match_the_spec_when_random_blocks_are_applied() {
    blocks("random", "random");
}

/// Runners the vectors hold and no harness replays, each for a reason that is a decision
/// rather than a gap:
///
/// - `fork` and `transition` start from a Fulu state and cross into Gloas. Verity joins
///   from a Gloas checkpoint and has no pre-Gloas container (`gloas-interop.md`,
///   decision 1), so it can neither decode their inputs nor run `upgrade_to_gloas`;
/// - `light_client` is Merkle proofs for the light-client protocol, which Verity does
///   not serve.
const NOT_REPLAYED: &[&str] = &["fork", "light_client", "transition"];

/// The runners replayed, here and in the sibling `beacon_spec_*` harnesses.
const REPLAYED: &[&str] = &[
    "epoch_processing",
    "finality",
    "fork_choice",
    "networking",
    "operations",
    "random",
    "rewards",
    "sanity",
    "ssz_static",
];

#[test]
fn should_account_for_every_runner_the_vectors_hold() {
    let Some(root) = beacon_spec::vectors() else {
        return;
    };
    let mut accounted: Vec<&str> = REPLAYED.iter().chain(NOT_REPLAYED).copied().collect();
    accounted.sort_unstable();
    let held: Vec<String> = std::fs::read_dir(&root)
        .expect("the vectors")
        .map(|entry| beacon_spec::name(&entry.expect("entry").path()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(held, accounted);
}

#[test]
fn should_name_every_handler_the_vectors_hold() {
    let Some(root) = beacon_spec::vectors() else {
        return;
    };
    let epoch_steps: Vec<&str> = EPOCH_STEPS.iter().map(|(handler, _)| *handler).collect();
    for (runner, named) in [
        ("operations", OPERATIONS),
        ("epoch_processing", epoch_steps.as_slice()),
        ("rewards", REWARDS),
        ("sanity", &["blocks", "slots"]),
        ("finality", &["finality"]),
        ("random", &["random"]),
    ] {
        let held = beacon_spec::handlers(&root, runner);
        assert_eq!(held, named, "{runner}: the vectors and this file disagree");
    }
}
