//! Epoch processing.

use std::collections::BTreeSet;

use verity_types::{
    AttestingSet, BeaconState, Bytes32, Epoch, Gwei, PendingDeposit, VRFRoot, Validator,
    ValidatorIndex, XMSSPubkey, constants::*, preset::*,
};

#[allow(unused_imports)]
use super::*;
use super::{Context, helpers::*};
use crate::error::Result;

pub fn process_epoch(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    process_justification_and_finalization(state)?;
    process_inactivity_updates(ctx, state)?;
    process_rewards_and_penalties(ctx, state)?;
    process_registry_updates(ctx, state)?;
    process_slashings(state)?;
    process_pending_deposits(ctx, state)?;
    process_pending_consolidations(state)?;
    process_builder_pending_payments(state)?;
    process_effective_balance_updates(state)?;
    process_slashings_reset(state)?;
    process_randao_mixes_reset(state)?;
    process_historical_summaries_update(state)?;
    process_participation_flag_updates(state);
    process_proposer_lookahead(state)?;
    process_attesting_set_update(ctx, state)?;
    process_ptc_window(state)?;
    process_preregistration_expiry(state);
    Ok(())
}

pub fn process_justification_and_finalization(state: &mut BeaconState) -> Result<()> {
    // Initial FFG checkpoint values have a `0x00` stub for `root`.
    // Skip FFG updates in the first two epochs to avoid corner cases that might result in modifying this stub.
    if get_current_epoch(state) <= GENESIS_EPOCH + 1 {
        return Ok(());
    }
    let total_core_balance = get_total_core_balance(state)?;
    let previous_target_balance = get_core_target_balance(state, get_previous_epoch(state))?;
    let current_target_balance = get_core_target_balance(state, get_current_epoch(state))?;
    weigh_justification_and_finalization(
        state,
        total_core_balance,
        previous_target_balance,
        current_target_balance,
    )
}

/// The deltas of the participation flag `flag_index`: `(rewards, penalties)`, one of each
/// for every validator.
pub fn get_flag_index_deltas(
    state: &BeaconState,
    flag_index: u64,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let mut rewards = vec![0u64; state.validators.len()];
    let mut penalties = vec![0u64; state.validators.len()];
    let previous_epoch = get_previous_epoch(state);
    let unslashed_participating_indices =
        get_unslashed_participating_indices(state, flag_index, previous_epoch)?;
    let weight = *at(&PARTICIPATION_FLAG_WEIGHTS, flag_index)?;
    let unslashed_participating_balance =
        get_total_balance(state, &unslashed_participating_indices)?;
    let unslashed_participating_increments =
        unslashed_participating_balance / EFFECTIVE_BALANCE_INCREMENT;
    let previous_attesting_balance = get_total_balance(
        state,
        &get_active_validator_indices(state, previous_epoch)?
            .into_iter()
            .collect(),
    )?;
    let active_increments = previous_attesting_balance / EFFECTIVE_BALANCE_INCREMENT;
    let in_leak = is_in_inactivity_leak(state)?;
    let base_reward_per_increment = get_base_reward_per_increment(state)?;
    for index in get_eligible_validator_indices(state)? {
        // `get_base_reward(state, index)`
        let increments =
            at(&state.validators, index)?.effective_balance / EFFECTIVE_BALANCE_INCREMENT;
        let base_reward = mul(increments, base_reward_per_increment)?;
        if unslashed_participating_indices.contains(&index) {
            if !in_leak {
                let reward_numerator = mul(
                    mul(base_reward, weight)?,
                    unslashed_participating_increments,
                )?;
                let reward = at_mut(&mut rewards, index)?;
                *reward = add(
                    *reward,
                    div(
                        reward_numerator,
                        mul(active_increments, WEIGHT_DENOMINATOR)?,
                    )?,
                )?;
            }
        } else if flag_index != TIMELY_HEAD_FLAG_INDEX {
            let penalty = at_mut(&mut penalties, index)?;
            *penalty = add(*penalty, mul(base_reward, weight)? / WEIGHT_DENOMINATOR)?;
        }
    }
    // An orbit validator stands for the orbit candidates that were not chosen
    let attesting_set = get_attesting_set(state, previous_epoch)?;
    let count = attesting_set.orbit_candidate_count;
    let orbit_len = attesting_set.orbit.len() as u64;
    for index in attesting_set.orbit.iter() {
        let reward = at_mut(&mut rewards, *index)?;
        *reward = div(mul(*reward, count)?, orbit_len)?;
        let penalty = at_mut(&mut penalties, *index)?;
        *penalty = div(mul(*penalty, count)?, orbit_len)?;
    }
    Ok((rewards, penalties))
}

pub fn get_validator_from_deposit(
    pubkey: XMSSPubkey,
    vrf_root: VRFRoot,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Validator {
    let mut validator = Validator {
        pubkey,
        vrf_root,
        withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };
    // [Modified in Electra:EIP7251]
    let max_effective_balance = get_max_effective_balance(&validator);
    validator.effective_balance =
        (amount - amount % EFFECTIVE_BALANCE_INCREMENT).min(max_effective_balance);
    validator
}

pub fn add_validator_to_registry(
    state: &mut BeaconState,
    pubkey: XMSSPubkey,
    vrf_root: VRFRoot,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Result<()> {
    let index = get_index_for_new_validator(state);
    let validator = get_validator_from_deposit(pubkey, vrf_root, withdrawal_credentials, amount);
    set_or_append_list(&mut state.validators, index, validator)?;
    set_or_append_list(&mut state.balances, index, amount)?;
    set_or_append_list(&mut state.previous_epoch_participation, index, 0)?;
    set_or_append_list(&mut state.current_epoch_participation, index, 0)?;
    set_or_append_list(&mut state.inactivity_scores, index, 0)
}

pub fn apply_pending_deposit(
    ctx: Context<'_>,
    state: &mut BeaconState,
    deposit: &PendingDeposit,
) -> Result<()> {
    let pubkey = compute_deposit_pubkey(&deposit.pubkey);
    match validator_index_of(state, &pubkey) {
        None => {
            // Do not create validators with BLS withdrawal credentials
            if deposit.withdrawal_credentials.0[..1] == BLS_WITHDRAWAL_PREFIX.0 {
                return Ok(());
            }
            let index = get_index_for_new_validator(state);
            add_validator_to_registry(
                state,
                pubkey,
                compute_deposit_vrf_root(deposit),
                deposit.withdrawal_credentials,
                deposit.amount,
            )?;
            // A validator created from a BLS key holds no key that can sign: it is exited
            if is_legacy_pubkey(&deposit.pubkey) {
                let epoch = get_current_epoch(state);
                let validator = at_mut(&mut state.validators, index)?;
                validator.exit_epoch = epoch;
                validator.withdrawable_epoch =
                    add(epoch, ctx.config.min_validator_withdrawability_delay)?;
            }
            Ok(())
        }
        Some(validator_index) => increase_balance(state, validator_index, deposit.amount),
    }
}

pub fn process_pending_deposits(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    let next_epoch = add(get_current_epoch(state), 1)?;
    let available_for_processing = add(
        state.deposit_balance_to_consume,
        get_activation_churn_limit(ctx, state)?,
    )?;
    let mut processed_amount = 0u64;
    let mut next_deposit_index = 0usize;
    let mut deposits_to_postpone = Vec::new();
    let mut is_churn_limit_reached = false;
    let finalized_slot = compute_start_slot_at_epoch(state.finalized_checkpoint.epoch)?;

    let pending_deposits = state.pending_deposits.0.clone();
    for deposit in &pending_deposits {
        // Check if deposit has been finalized, otherwise, stop processing.
        if deposit.slot > finalized_slot {
            break;
        }
        // Check if number of processed deposits has not reached the limit, otherwise, stop processing.
        if next_deposit_index as u64 >= MAX_PENDING_DEPOSITS_PER_EPOCH {
            break;
        }

        // Read validator state
        let mut is_validator_exited = false;
        let mut is_validator_withdrawn = false;
        let pubkey = compute_deposit_pubkey(&deposit.pubkey);
        if let Some(index) = validator_index_of(state, &pubkey) {
            let validator = at(&state.validators, index)?;
            is_validator_exited = validator.exit_epoch < FAR_FUTURE_EPOCH;
            is_validator_withdrawn = validator.withdrawable_epoch < next_epoch;
        }

        if is_validator_withdrawn {
            // Deposited balance will never become active. Increase balance but do not consume churn
            apply_pending_deposit(ctx, state, deposit)?;
        } else if is_validator_exited {
            // Validator is exiting, postpone the deposit until after withdrawable epoch
            deposits_to_postpone.push(deposit.clone());
        } else {
            // Check if deposit fits in the churn, otherwise, do no more deposit processing in this epoch.
            is_churn_limit_reached =
                add(processed_amount, deposit.amount)? > available_for_processing;
            if is_churn_limit_reached {
                break;
            }
            // Consume churn and apply deposit.
            processed_amount += deposit.amount;
            apply_pending_deposit(ctx, state, deposit)?;
        }

        // Regardless of how the deposit was handled, we move on in the queue.
        next_deposit_index += 1;
    }

    state.pending_deposits.drain(..next_deposit_index);
    state.pending_deposits.extend(deposits_to_postpone);

    // Accumulate churn only if the churn limit has been hit.
    state.deposit_balance_to_consume = if is_churn_limit_reached {
        available_for_processing - processed_amount
    } else {
        0
    };
    Ok(())
}

/// The core of `epoch`, in rank order, updating the balance that may still enter it.
pub fn compute_core_indices_and_update_churn(
    ctx: Context<'_>,
    state: &mut BeaconState,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let candidates = get_attesting_candidates(state, epoch);
    let candidate_set: BTreeSet<_> = candidates.iter().copied().collect();
    let previous_core = get_attesting_set(state, sub(epoch, 1)?)?.core.0.clone();
    // Core validators that are no longer candidates leave
    let core: BTreeSet<_> = previous_core
        .iter()
        .copied()
        .filter(|index| candidate_set.contains(index))
        .collect();
    let mut departed_balance = 0u64;
    for index in previous_core.iter().filter(|index| !core.contains(index)) {
        departed_balance = add(
            departed_balance,
            at(&state.validators, *index)?.effective_balance,
        )?;
    }
    // During an inactivity leak no validator enters a non-empty core
    if is_in_inactivity_leak(state)? && !core.is_empty() {
        state.core_entry_balance =
            add(state.core_entry_balance, departed_balance)?.min(MAX_EFFECTIVE_BALANCE_PQ);
        return Ok(previous_core
            .into_iter()
            .filter(|index| core.contains(index))
            .collect());
    }
    let mut budget = add(
        add(
            state.core_entry_balance,
            get_core_entry_churn_limit(ctx, state)?,
        )?,
        departed_balance,
    )?;
    // The target core is the top of the core and the non-exiting candidates
    let seed = get_seed(state, epoch, DOMAIN_ORBIT)?;
    let ranked = |state: &BeaconState, indices: BTreeSet<ValidatorIndex>| -> Result<Vec<_>> {
        let mut ranks = indices
            .into_iter()
            .map(|index| core_rank(state, &seed, index))
            .collect::<Result<Vec<_>>>()?;
        ranks.sort_unstable();
        ranks.truncate(ctx.config.core_size as usize);
        Ok(ranks.into_iter().map(|(_, _, index)| index).collect())
    };
    let mut eligible = core.clone();
    for index in &candidates {
        if at(&state.validators, *index)?.exit_epoch == FAR_FUTURE_EPOCH {
            eligible.insert(*index);
        }
    }
    let target = ranked(state, eligible)?;
    // Target validators outside the core enter in rank order while the budget lasts
    let entrants: Vec<_> = target
        .into_iter()
        .filter(|index| !core.contains(index))
        .collect();
    let mut admitted = Vec::new();
    for index in &entrants {
        let balance = at(&state.validators, *index)?.effective_balance;
        if balance > budget {
            break;
        }
        admitted.push(*index);
        budget -= balance;
    }
    // The leftover budget is kept only while an entrant waits
    state.core_entry_balance = if admitted.len() < entrants.len() {
        budget
    } else {
        0
    };
    // Each entrant takes a free seat or displaces the lowest-ranked core validator
    let mut seated = core;
    seated.extend(admitted);
    ranked(state, seated)
}

/// The orbit of `epoch`: `ORBIT_SIZE` of `orbit_candidates`, in ascending order.
pub fn compute_orbit_indices(
    ctx: Context<'_>,
    state: &BeaconState,
    epoch: Epoch,
    orbit_candidates: &[ValidatorIndex],
) -> Result<Vec<ValidatorIndex>> {
    let seed = get_seed(state, epoch, DOMAIN_ORBIT)?;
    let total = orbit_candidates.len() as u64;
    let size = ctx.config.orbit_size.min(total);
    if size == 0 {
        return Ok(Vec::new());
    }
    let permutation = compute_shuffled_permutation(total, &seed)?;
    let mut orbit: Vec<_> = (0..size as usize)
        .map(|i| orbit_candidates[permutation[i] as usize])
        .collect();
    orbit.sort_unstable();
    Ok(orbit)
}

pub fn process_attesting_set_update(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    let epoch = add(add(get_current_epoch(state), MIN_SEED_LOOKAHEAD)?, 1)?;
    let core = compute_core_indices_and_update_churn(ctx, state, epoch)?;
    let core_indices: BTreeSet<_> = core.iter().copied().collect();
    let orbit_candidates: Vec<_> = get_attesting_candidates(state, epoch)
        .into_iter()
        .filter(|index| !core_indices.contains(index))
        .collect();
    let attesting_set = AttestingSet {
        epoch,
        core: core.into(),
        orbit: compute_orbit_indices(ctx, state, epoch, &orbit_candidates)?.into(),
        orbit_candidate_count: orbit_candidates.len() as u64,
    };
    *at_mut(
        state.attesting_sets.as_mut_slice(),
        epoch % ATTESTING_SET_EPOCHS,
    )? = attesting_set;
    Ok(())
}

/// Preregistrations expire by the epoch of the latest execution payload, which is the clock
/// the execution layer sees.
pub fn process_preregistration_expiry(state: &mut BeaconState) {
    let latest_payload_epoch = compute_epoch_at_slot(state.latest_execution_payload_bid.slot);
    state
        .validator_preregistrations
        .retain(|preregistration| latest_payload_epoch < preregistration.expiry_epoch);
    state
        .builder_preregistrations
        .retain(|preregistration| latest_payload_epoch < preregistration.expiry_epoch);
}
