//! consensus-specs' reference tests of the Heze state transition, the chain before the PQ
//! fork: `operations`, `epoch_processing`, `rewards`, `sanity`, `finality` and `random`.
//!
//! The vectors are the `heze` directory of the tree `VERITY_PQ_REFTESTS` names
//! (`make test reftests=true fork=heze preset=minimal` in consensus-specs); see `common`.
//! Heze's own `fork` and `transition` runners start in Gloas, which is not implemented: a
//! Heze chain is followed from a Heze genesis or checkpoint.

mod common;

use common::{Case, run_of};
use verity_chain::{Context, Error, heze::*};
use verity_types::{
    heze::{BeaconState, SignedBeaconBlock},
    ssz::{List, container},
};

/// The context of a case: its configuration, and `bls` as the case was generated.
macro_rules! context {
    ($case:expr, $config:ident) => {
        Context::new(&$config, $case.xmss()).with_bls($case.bls())
    };
}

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
        current_sync_committee,
        next_sync_committee,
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
        validator_pq_registrations,
        builder_pq_registrations,
    );
    "post state differs".into()
}

#[test]
fn operations() {
    run_of("heze", "operations", |case| {
        let config = case.config()?;
        let ctx = context!(case, config);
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
            "bls_to_execution_change" => {
                process_bls_to_execution_change(ctx, s, &case.ssz("address_change")?)
            }
            "builder_pq_registration_request" => process_builder_pq_registration_request(
                s,
                &case.ssz("builder_pq_registration_request")?,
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
            "payload_attestation" => {
                process_payload_attestation(ctx, s, &case.ssz("payload_attestation")?)
            }
            "sync_aggregate" => process_sync_aggregate(ctx, s, &case.ssz("sync_aggregate")?),
            "validator_pq_registration_request" => process_validator_pq_registration_request(
                s,
                &case.ssz("validator_pq_registration_request")?,
            ),
            "voluntary_exit" | "voluntary_exit_churn" => {
                process_voluntary_exit(ctx, s, &case.ssz("voluntary_exit")?)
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
    run_of("heze", "epoch_processing", |case| {
        let config = case.config()?;
        let ctx = context!(case, config);
        let mut state: BeaconState = case.ssz("pre")?;
        let s = &mut state;
        let outcome = match case.handler.as_str() {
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
            "proposer_lookahead" => process_proposer_lookahead(s),
            "ptc_window" => process_ptc_window(s),
            "randao_mixes_reset" => process_randao_mixes_reset(s),
            "registry_updates" => process_registry_updates(ctx, s),
            "rewards_and_penalties" => process_rewards_and_penalties(ctx, s),
            "slashings" => process_slashings(s),
            "slashings_reset" => process_slashings_reset(s),
            "sync_committee_updates" => process_sync_committee_updates(s),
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
    run_of("heze", "rewards", |case| {
        let config = case.config()?;
        let ctx = context!(case, config);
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
    let ctx = context!(case, config);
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
    run_of("heze", "sanity", |case| match case.handler.as_str() {
        "blocks" => blocks(case),
        "slots" => {
            let config = case.config()?;
            let ctx = context!(case, config);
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
    run_of("heze", "finality", blocks);
}

#[test]
fn random() {
    run_of("heze", "random", blocks);
}
