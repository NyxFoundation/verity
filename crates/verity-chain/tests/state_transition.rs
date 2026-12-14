//! consensus-specs' reference tests of the PQ state transition: `operations`,
//! `epoch_processing`, `rewards`, `sanity`, `finality`, `fork` and `transition`.
//!
//! See `common` for how the vectors are found. A handler directory a runner does not know
//! fails the run, so an operation added upstream cannot go untested.

mod common;

use common::{Case, run};
use verity_chain::{
    Context, Error,
    forks::{self, AnySignedBlock, AnyState, ForkName},
    state_transition::*,
};
use verity_types::{
    BeaconState, SignedBeaconBlock, heze,
    ssz::{List, container},
};

container! {
    /// `Deltas` of the rewards tests: one reward and one penalty for each validator.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Deltas {
        pub rewards: List<u64, 1099511627776>,
        pub penalties: List<u64, 1099511627776>,
    }
}

/// Compare the outcome of a transition with the case's `post` state: equal when there is one,
/// refused when there is none.
fn expect_post(
    case: &Case,
    state: BeaconState,
    outcome: Result<(), Error>,
    post: &str,
) -> Result<(), String> {
    match (case.ssz_opt::<BeaconState>(post)?, outcome) {
        (Some(expected), Ok(())) => {
            if state == expected {
                Ok(())
            } else {
                Err(first_difference(&state, &expected))
            }
        }
        (Some(_), Err(error)) => Err(format!("a valid input was refused: {error}")),
        (None, Ok(())) => Err("an invalid input was accepted".into()),
        (None, Err(_)) => Ok(()),
    }
}

/// The name of the first field in which two states differ.
fn first_difference(a: &BeaconState, b: &BeaconState) -> String {
    macro_rules! fields {
        ($($field:ident),* $(,)?) => {
            $(if a.$field != b.$field {
                return format!(
                    "post state differs in `{}`:\n  got      {:?}\n  expected {:?}",
                    stringify!($field),
                    clip(&a.$field),
                    clip(&b.$field)
                );
            })*
        };
    }
    fn clip<T: core::fmt::Debug>(value: &T) -> String {
        let text = format!("{value:?}");
        if text.len() > 600 {
            format!("{}…", &text[..600])
        } else {
            text
        }
    }
    fields!(
        genesis_time,
        genesis_validators_root,
        slot,
        fork,
        latest_block_header,
        block_roots,
        state_roots,
        historical_roots,
        validators,
        balances,
        randao_mixes,
        slashings,
        previous_epoch_participation,
        current_epoch_participation,
        justification_bits,
        previous_justified_checkpoint,
        current_justified_checkpoint,
        finalized_checkpoint,
        inactivity_scores,
        latest_block_hash,
        next_withdrawal_index,
        next_withdrawal_validator_index,
        historical_summaries,
        deposit_balance_to_consume,
        exit_balance_to_consume,
        earliest_exit_epoch,
        consolidation_balance_to_consume,
        earliest_consolidation_epoch,
        pending_deposits,
        pending_partial_withdrawals,
        pending_consolidations,
        proposer_lookahead,
        builders,
        next_withdrawal_builder_index,
        execution_payload_availability,
        builder_pending_payments,
        builder_pending_withdrawals,
        latest_execution_payload_bid,
        payload_expected_withdrawals,
        ptc_window,
        validator_preregistrations,
        builder_preregistrations,
        attesting_sets,
        core_entry_balance,
    );
    "post state differs".into()
}

#[test]
fn operations() {
    run("operations", |case| {
        let config = case.config()?;
        let ctx = Context::new(&config, case.xmss());
        let mut state: BeaconState = case.ssz("pre")?;
        let s = &mut state;
        let outcome = match case.handler.as_str() {
            "attestation" => {
                let parent_slot = case
                    .meta_u64("parent_slot")
                    .ok_or("meta has no parent_slot")?;
                process_attestation(ctx, s, &case.ssz("attestation")?, parent_slot)
            }
            "attester_slashing" => {
                process_attester_slashing(ctx, s, &case.ssz("attester_slashing")?)
            }
            "block_header" => process_block_header(s, &case.ssz("block")?),
            "builder_deposit_request" => {
                process_builder_deposit_request(ctx, s, &case.ssz("builder_deposit_request")?)
            }
            "builder_exit_request" => {
                process_builder_exit_request(ctx, s, &case.ssz("builder_exit_request")?)
            }
            "builder_preregistration_request" => process_builder_preregistration_request(
                s,
                &case.ssz("builder_preregistration_request")?,
            ),
            "consolidation_request" => {
                process_consolidation_request(ctx, s, &case.ssz("consolidation_request")?)
            }
            "deposit_request" => process_deposit_request(s, &case.ssz("deposit_request")?),
            "execution_payload_bid" => {
                process_execution_payload_bid(ctx, s, &case.ssz("execution_payload_bid")?)
            }
            "parent_execution_payload" => {
                process_parent_execution_payload(ctx, s, &case.ssz("block")?)
            }
            "proposer_slashing" => {
                process_proposer_slashing(ctx, s, &case.ssz("proposer_slashing")?)
            }
            "randao" => process_randao(s, &case.ssz("body")?),
            "validator_preregistration_request" => process_validator_preregistration_request(
                s,
                &case.ssz("validator_preregistration_request")?,
            ),
            "voluntary_exit_request" => {
                process_voluntary_exit_request(ctx, s, &case.ssz("voluntary_exit_request")?)
            }
            "withdrawal_request" => {
                process_withdrawal_request(ctx, s, &case.ssz("withdrawal_request")?)
            }
            "withdrawals" => process_withdrawals(s),
            other => return Err(format!("unknown operation `{other}`")),
        };
        expect_post(case, state, outcome, "post")
    });
}

#[test]
fn epoch_processing() {
    run("epoch_processing", |case| {
        let config = case.config()?;
        let ctx = Context::new(&config, case.xmss());
        let mut state: BeaconState = case.ssz("pre")?;
        let s = &mut state;
        let outcome = match case.handler.as_str() {
            "attesting_set_update" => process_attesting_set_update(ctx, s),
            "builder_pending_payments" => process_builder_pending_payments(s),
            "effective_balance_updates" => process_effective_balance_updates(s),
            "historical_summaries_update" => process_historical_summaries_update(s),
            "inactivity_updates" => process_inactivity_updates(ctx, s),
            "justification_and_finalization" => process_justification_and_finalization(s),
            "participation_flag_updates" => {
                process_participation_flag_updates(s);
                Ok(())
            }
            "pending_consolidations" => process_pending_consolidations(s),
            "pending_deposits" | "pending_deposits_churn" => process_pending_deposits(ctx, s),
            "preregistration_expiry" => {
                process_preregistration_expiry(s);
                Ok(())
            }
            "proposer_lookahead" => process_proposer_lookahead(s),
            "ptc_window" => process_ptc_window(s),
            "randao_mixes_reset" => process_randao_mixes_reset(s),
            "registry_updates" => process_registry_updates(ctx, s),
            "rewards_and_penalties" => process_rewards_and_penalties(ctx, s),
            "slashings" => process_slashings(s),
            "slashings_reset" => process_slashings_reset(s),
            other => return Err(format!("unknown sub-transition `{other}`")),
        };
        expect_post(case, state, outcome, "post")?;

        // The alternative condition: the whole of `process_epoch`.
        if let Some(mut state) = case.ssz_opt::<BeaconState>("pre_epoch")? {
            let outcome = process_epoch(ctx, &mut state);
            expect_post(case, state, outcome, "post_epoch")
                .map_err(|error| format!("process_epoch: {error}"))?;
        }
        Ok(())
    });
}

#[test]
fn rewards() {
    run("rewards", |case| {
        let config = case.config()?;
        let ctx = Context::new(&config, case.xmss());
        let state: BeaconState = case.ssz("pre")?;
        let flags = [
            (0, "source_deltas"),
            (1, "target_deltas"),
            (2, "head_deltas"),
        ];
        for (flag_index, file) in flags {
            let expected: Deltas = case.ssz(file)?;
            let (rewards, penalties) =
                get_flag_index_deltas(&state, flag_index).map_err(|e| format!("{file}: {e}"))?;
            if rewards != expected.rewards.0 || penalties != expected.penalties.0 {
                return Err(format!("{file} differ"));
            }
        }
        let expected: Deltas = case.ssz("inactivity_penalty_deltas")?;
        let (rewards, penalties) =
            get_inactivity_penalty_deltas(ctx, &state).map_err(|e| e.to_string())?;
        if rewards != expected.rewards.0 || penalties != expected.penalties.0 {
            return Err("inactivity_penalty_deltas differ".into());
        }
        Ok(())
    });
}

/// `blocks_<i>`, applied in order with `state_transition`.
fn blocks(case: &Case) -> Result<(), String> {
    let config = case.config()?;
    let ctx = Context::new(&config, case.xmss());
    let mut state: BeaconState = case.ssz("pre")?;
    let count = case
        .meta_u64("blocks_count")
        .ok_or("meta has no blocks_count")?;
    let mut outcome = Ok(());
    for i in 0..count {
        let block: SignedBeaconBlock = case.ssz(&format!("blocks_{i}"))?;
        outcome = state_transition(ctx, &mut state, &block, true);
        if outcome.is_err() {
            break;
        }
    }
    expect_post(case, state, outcome, "post")
}

#[test]
fn sanity() {
    run("sanity", |case| match case.handler.as_str() {
        "blocks" => blocks(case),
        "slots" => {
            let config = case.config()?;
            let ctx = Context::new(&config, case.xmss());
            let mut state: BeaconState = case.ssz("pre")?;
            let slots: u64 = std::fs::read_to_string(case.path.join("slots.yaml"))
                .map_err(|e| e.to_string())?
                .lines()
                .find_map(|line| line.trim().parse().ok())
                .ok_or("slots.yaml holds no number")?;
            let target = state.slot + slots;
            let outcome = process_slots(ctx, &mut state, target);
            expect_post(case, state, outcome, "post")
        }
        other => Err(format!("unknown sanity handler `{other}`")),
    });
}

#[test]
fn finality() {
    run("finality", blocks);
}

#[test]
fn fork() {
    run("fork", |case| {
        let config = case.config()?;
        let ctx = Context::new(&config, case.xmss());
        let pre: heze::BeaconState = case.ssz("pre")?;
        let expected: BeaconState = case.ssz("post")?;
        let post = upgrade_to_pq(ctx, pre).map_err(|e| format!("upgrade refused: {e}"))?;
        if post == expected {
            Ok(())
        } else {
            Err(first_difference(&post, &expected))
        }
    });
}

/// Blocks across the fork: Heze up to `fork_block`, PQ after it, over a Heze `pre`.
#[test]
fn transition() {
    run("transition", |case| {
        let meta = case.meta();
        if meta.get("post_fork").map(String::as_str) != Some("pq") {
            return Err(format!("post_fork is {:?}", meta.get("post_fork")));
        }
        // The specification's transition tests run with every earlier fork at genesis and
        // the fork under test at `fork_epoch`.
        let mut config = case.config()?;
        config.altair_fork_epoch = 0;
        config.bellatrix_fork_epoch = 0;
        config.capella_fork_epoch = 0;
        config.deneb_fork_epoch = 0;
        config.electra_fork_epoch = 0;
        config.fulu_fork_epoch = 0;
        config.gloas_fork_epoch = 0;
        config.heze_fork_epoch = 0;
        config.pq_fork_epoch = case
            .meta_u64("fork_epoch")
            .ok_or("meta has no fork_epoch")?;
        let ctx = Context::new(&config, case.xmss()).with_bls(case.bls());
        let count = case
            .meta_u64("blocks_count")
            .ok_or("meta has no blocks_count")?;
        let fork_block = case.meta_u64("fork_block");
        let mut state = AnyState::Heze(std::sync::Arc::new(case.ssz("pre")?));
        let mut outcome = Ok(());
        for i in 0..count {
            let fork = if fork_block.is_some_and(|fork_block| i <= fork_block) {
                ForkName::Heze
            } else {
                ForkName::Pq
            };
            let block = AnySignedBlock::decode(fork, &case.bytes(&format!("blocks_{i}"))?)
                .map_err(|e| format!("blocks_{i}: {e}"))?;
            outcome = forks::state_transition(ctx, &mut state, &block, true);
            if outcome.is_err() {
                break;
            }
        }
        match (case.ssz_opt::<BeaconState>("post")?, outcome) {
            (Some(expected), Ok(())) => match state {
                AnyState::Pq(state) if *state == expected => Ok(()),
                AnyState::Pq(state) => Err(first_difference(&state, &expected)),
                AnyState::Heze(_) => Err("the state was not upgraded".into()),
            },
            (Some(_), Err(error)) => Err(format!("a valid input was refused: {error}")),
            (None, Ok(())) => Err("an invalid input was accepted".into()),
            (None, Err(_)) => Ok(()),
        }
    });
}
