//! Epoch processing that PQ left as it is in Heze.
//!
//! Every function here reads the same in Heze and in PQ: PQ did not modify it. The file is
//! compiled once under each fork (`heze::` and `state_transition::`), against that fork's
//! containers and that fork's versions of the functions PQ did modify.
// A value one fork copies is one the other must clone.
#![allow(unused_imports, clippy::clone_on_copy)]

use std::collections::BTreeSet;

use verity_types::{
    preset::*,
    ssz::{self, ByteVector, Ssz},
};

use super::{constants::*, types::*, *};
use crate::error::{Error, Result, ensure};

pub fn weigh_justification_and_finalization(
    state: &mut BeaconState,
    total_active_balance: Gwei,
    previous_epoch_target_balance: Gwei,
    current_epoch_target_balance: Gwei,
) -> Result<()> {
    let previous_epoch = get_previous_epoch(state);
    let current_epoch = get_current_epoch(state);
    let old_previous_justified_checkpoint = state.previous_justified_checkpoint.clone();
    let old_current_justified_checkpoint = state.current_justified_checkpoint.clone();

    // Process justifications
    state.previous_justified_checkpoint = state.current_justified_checkpoint.clone();
    for i in (1..JUSTIFICATION_BITS_LENGTH as usize).rev() {
        let bit = state.justification_bits.get(i - 1);
        state.justification_bits.set(i, bit);
    }
    state.justification_bits.set(0, false);
    if mul(previous_epoch_target_balance, 3)? >= mul(total_active_balance, 2)? {
        state.current_justified_checkpoint = Checkpoint {
            epoch: previous_epoch,
            root: get_block_root(state, previous_epoch)?,
        };
        state.justification_bits.set(1, true);
    }
    if mul(current_epoch_target_balance, 3)? >= mul(total_active_balance, 2)? {
        state.current_justified_checkpoint = Checkpoint {
            epoch: current_epoch,
            root: get_block_root(state, current_epoch)?,
        };
        state.justification_bits.set(0, true);
    }

    // Process finalizations
    let bits = &state.justification_bits;
    let all = |from: usize, to: usize| (from..to).all(|i| bits.get(i));
    // The 2nd/3rd/4th most recent epochs are justified, the 2nd using the 4th as source
    if all(1, 4) && old_previous_justified_checkpoint.epoch + 3 == current_epoch {
        state.finalized_checkpoint = old_previous_justified_checkpoint.clone();
    }
    // The 2nd/3rd most recent epochs are justified, the 2nd using the 3rd as source
    if all(1, 3) && old_previous_justified_checkpoint.epoch + 2 == current_epoch {
        state.finalized_checkpoint = old_previous_justified_checkpoint;
    }
    // The 1st/2nd/3rd most recent epochs are justified, the 1st using the 3rd as source
    if all(0, 3) && old_current_justified_checkpoint.epoch + 2 == current_epoch {
        state.finalized_checkpoint = old_current_justified_checkpoint.clone();
    }
    // The 1st/2nd most recent epochs are justified, the 1st using the 2nd as source
    if all(0, 2) && old_current_justified_checkpoint.epoch + 1 == current_epoch {
        state.finalized_checkpoint = old_current_justified_checkpoint;
    }
    Ok(())
}

pub fn process_inactivity_updates(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    // Skip the genesis epoch as score updates are based on the previous epoch participation
    if get_current_epoch(state) == GENESIS_EPOCH {
        return Ok(());
    }
    let participating = get_unslashed_participating_indices(
        state,
        TIMELY_TARGET_FLAG_INDEX,
        get_previous_epoch(state),
    )?;
    let in_leak = is_in_inactivity_leak(state)?;
    for index in get_eligible_validator_indices(state)? {
        let score = at_mut(&mut state.inactivity_scores, index)?;
        // Increase the inactivity score of inactive validators
        if participating.contains(&index) {
            *score = saturating_sub(*score, 1);
        } else {
            *score = add(*score, ctx.config.inactivity_score_bias)?;
        }
        // Decrease the inactivity score of all eligible validators during a leak-free epoch
        if !in_leak {
            *score = saturating_sub(*score, ctx.config.inactivity_score_recovery_rate);
        }
    }
    Ok(())
}

pub fn get_inactivity_penalty_deltas(
    ctx: Context<'_>,
    state: &BeaconState,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let rewards = vec![0u64; state.validators.len()];
    let mut penalties = vec![0u64; state.validators.len()];
    let previous_epoch = get_previous_epoch(state);
    let matching_target_indices =
        get_unslashed_participating_indices(state, TIMELY_TARGET_FLAG_INDEX, previous_epoch)?;
    for index in get_eligible_validator_indices(state)? {
        if !matching_target_indices.contains(&index) {
            let penalty_numerator = mul(
                at(&state.validators, index)?.effective_balance,
                *at(&state.inactivity_scores, index)?,
            )?;
            let penalty_denominator = mul(
                ctx.config.inactivity_score_bias,
                INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
            )?;
            let penalty = at_mut(&mut penalties, index)?;
            *penalty = add(*penalty, div(penalty_numerator, penalty_denominator)?)?;
        }
    }
    Ok((rewards, penalties))
}

pub fn process_rewards_and_penalties(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    // No rewards are applied at the end of `GENESIS_EPOCH` because rewards are for work done in the previous epoch
    if get_current_epoch(state) == GENESIS_EPOCH {
        return Ok(());
    }
    let mut deltas = Vec::new();
    for flag_index in 0..PARTICIPATION_FLAG_WEIGHTS.len() as u64 {
        deltas.push(get_flag_index_deltas(state, flag_index)?);
    }
    deltas.push(get_inactivity_penalty_deltas(ctx, state)?);
    for (rewards, penalties) in deltas {
        for index in 0..state.validators.len() {
            increase_balance(state, index as u64, rewards[index])?;
            decrease_balance(state, index as u64, penalties[index])?;
        }
    }
    Ok(())
}

pub fn process_registry_updates(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    let current_epoch = get_current_epoch(state);
    let activation_epoch = compute_activation_exit_epoch(current_epoch)?;

    // Process activation eligibility, ejections, and activations
    for index in 0..state.validators.len() {
        let validator = &state.validators[index];
        if is_eligible_for_activation_queue(validator) {
            state.validators[index].activation_eligibility_epoch = add(current_epoch, 1)?;
        } else if is_active_validator(validator, current_epoch)
            && validator.effective_balance <= ctx.config.ejection_balance
        {
            initiate_validator_exit(ctx, state, index as u64)?;
        } else if is_eligible_for_activation(state, validator) {
            state.validators[index].activation_epoch = activation_epoch;
        }
    }
    Ok(())
}

pub fn process_slashings(state: &mut BeaconState) -> Result<()> {
    let epoch = get_current_epoch(state);
    let total_balance = get_total_active_balance(state)?;
    let adjusted_total_slashing_balance = mul(
        sum(state.slashings.iter().copied())?,
        PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,
    )?
    .min(total_balance);
    // Factored out from total balance to avoid uint64 overflow
    let increment = EFFECTIVE_BALANCE_INCREMENT;
    let penalty_per_effective_balance_increment =
        div(adjusted_total_slashing_balance, total_balance / increment)?;
    for index in 0..state.validators.len() {
        let validator = &state.validators[index];
        if validator.slashed
            && add(epoch, EPOCHS_PER_SLASHINGS_VECTOR / 2)? == validator.withdrawable_epoch
        {
            let effective_balance_increments = validator.effective_balance / increment;
            let penalty = mul(
                penalty_per_effective_balance_increment,
                effective_balance_increments,
            )?;
            decrease_balance(state, index as u64, penalty)?;
        }
    }
    Ok(())
}

pub fn get_index_for_new_validator(state: &BeaconState) -> ValidatorIndex {
    state.validators.len() as u64
}

pub fn process_pending_consolidations(state: &mut BeaconState) -> Result<()> {
    let next_epoch = add(get_current_epoch(state), 1)?;
    let mut next_pending_consolidation = 0usize;
    let pending_consolidations = state.pending_consolidations.0.clone();
    for pending_consolidation in &pending_consolidations {
        let source_validator = at(&state.validators, pending_consolidation.source_index)?;
        if source_validator.slashed {
            next_pending_consolidation += 1;
            continue;
        }
        if source_validator.withdrawable_epoch > next_epoch {
            break;
        }
        // Calculate the consolidated balance
        let source_effective_balance = (*at(&state.balances, pending_consolidation.source_index)?)
            .min(source_validator.effective_balance);
        // Move active balance to target. Excess balance is withdrawable.
        decrease_balance(
            state,
            pending_consolidation.source_index,
            source_effective_balance,
        )?;
        increase_balance(
            state,
            pending_consolidation.target_index,
            source_effective_balance,
        )?;
        next_pending_consolidation += 1;
    }
    state
        .pending_consolidations
        .drain(..next_pending_consolidation);
    Ok(())
}

pub fn process_builder_pending_payments(state: &mut BeaconState) -> Result<()> {
    let quorum = get_builder_payment_quorum_threshold(state)?;
    let per_epoch = SLOTS_PER_EPOCH as usize;
    let payments = state.builder_pending_payments.as_mut_slice();
    for payment in &payments[..per_epoch] {
        if payment.weight >= quorum {
            state
                .builder_pending_withdrawals
                .push(payment.withdrawal.clone());
        }
    }
    payments.rotate_left(per_epoch);
    for payment in &mut payments[per_epoch..] {
        *payment = BuilderPendingPayment::default();
    }
    Ok(())
}

pub fn process_effective_balance_updates(state: &mut BeaconState) -> Result<()> {
    // Update effective balances with hysteresis
    let hysteresis_increment = EFFECTIVE_BALANCE_INCREMENT / HYSTERESIS_QUOTIENT;
    let downward_threshold = hysteresis_increment * HYSTERESIS_DOWNWARD_MULTIPLIER;
    let upward_threshold = hysteresis_increment * HYSTERESIS_UPWARD_MULTIPLIER;
    for index in 0..state.validators.len() {
        let balance = *at(&state.balances, index as u64)?;
        let validator = &mut state.validators[index];
        let max_effective_balance = get_max_effective_balance(validator);
        if add(balance, downward_threshold)? < validator.effective_balance
            || add(validator.effective_balance, upward_threshold)? < balance
        {
            validator.effective_balance =
                (balance - balance % EFFECTIVE_BALANCE_INCREMENT).min(max_effective_balance);
        }
    }
    Ok(())
}

pub fn process_slashings_reset(state: &mut BeaconState) -> Result<()> {
    let next_epoch = add(get_current_epoch(state), 1)?;
    // Reset slashings
    *at_mut(
        state.slashings.as_mut_slice(),
        next_epoch % EPOCHS_PER_SLASHINGS_VECTOR,
    )? = 0;
    Ok(())
}

pub fn process_randao_mixes_reset(state: &mut BeaconState) -> Result<()> {
    let current_epoch = get_current_epoch(state);
    let next_epoch = add(current_epoch, 1)?;
    // Set randao mix
    let mix = get_randao_mix(state, current_epoch)?;
    *at_mut(
        state.randao_mixes.as_mut_slice(),
        next_epoch % EPOCHS_PER_HISTORICAL_VECTOR,
    )? = mix;
    Ok(())
}

pub fn process_historical_summaries_update(state: &mut BeaconState) -> Result<()> {
    // Set historical block root accumulator.
    let next_epoch = add(get_current_epoch(state), 1)?;
    if next_epoch % (SLOTS_PER_HISTORICAL_ROOT / SLOTS_PER_EPOCH) == 0 {
        let historical_summary = HistoricalSummary {
            block_summary_root: hash_tree_root(&state.block_roots)?,
            state_summary_root: hash_tree_root(&state.state_roots)?,
        };
        state.historical_summaries.push(historical_summary);
    }
    Ok(())
}

pub fn process_participation_flag_updates(state: &mut BeaconState) {
    state.previous_epoch_participation = core::mem::take(&mut state.current_epoch_participation);
    state.current_epoch_participation = vec![0u8; state.validators.len()].into();
}

pub fn process_proposer_lookahead(state: &mut BeaconState) -> Result<()> {
    let per_epoch = SLOTS_PER_EPOCH as usize;
    // Fill in the last epoch with new proposer indices
    let last_epoch_proposers = get_beacon_proposer_indices(
        state,
        add(add(get_current_epoch(state), MIN_SEED_LOOKAHEAD)?, 1)?,
    )?;
    let lookahead = state.proposer_lookahead.as_mut_slice();
    let last_epoch_start = lookahead.len() - per_epoch;
    // Shift out proposers in the first epoch
    lookahead.rotate_left(per_epoch);
    lookahead[last_epoch_start..].copy_from_slice(last_epoch_proposers.as_slice());
    Ok(())
}

pub fn process_ptc_window(state: &mut BeaconState) -> Result<()> {
    let per_epoch = SLOTS_PER_EPOCH as usize;
    // Fill in the last epoch
    let next_epoch = add(add(get_current_epoch(state), MIN_SEED_LOOKAHEAD)?, 1)?;
    let start_slot = compute_start_slot_at_epoch(next_epoch)?;
    let mut last_epoch = Vec::with_capacity(per_epoch);
    for slot in start_slot..add(start_slot, SLOTS_PER_EPOCH)? {
        last_epoch.push(compute_ptc(state, slot)?);
    }
    // Shift all epochs forward by one
    let window = state.ptc_window.as_mut_slice();
    let last_epoch_start = window.len() - per_epoch;
    window.rotate_left(per_epoch);
    for (entry, ptc) in window[last_epoch_start..].iter_mut().zip(last_epoch) {
        *entry = ptc;
    }
    Ok(())
}
