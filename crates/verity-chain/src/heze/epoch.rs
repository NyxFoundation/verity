//! Epoch processing as Heze has it, where PQ modified or removed it.

use verity_types::preset::*;

use super::{constants::*, types::*, *};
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
    process_sync_committee_updates(state)?;
    process_proposer_lookahead(state)?;
    process_ptc_window(state)?;
    Ok(())
}

pub fn process_justification_and_finalization(state: &mut BeaconState) -> Result<()> {
    // Initial FFG checkpoint values have a `0x00` stub for `root`.
    // Skip FFG updates in the first two epochs to avoid corner cases that might result in modifying this stub.
    if get_current_epoch(state) <= GENESIS_EPOCH + 1 {
        return Ok(());
    }
    let previous_indices = get_unslashed_participating_indices(
        state,
        TIMELY_TARGET_FLAG_INDEX,
        get_previous_epoch(state),
    )?;
    let current_indices = get_unslashed_participating_indices(
        state,
        TIMELY_TARGET_FLAG_INDEX,
        get_current_epoch(state),
    )?;
    let total_active_balance = get_total_active_balance(state)?;
    let previous_target_balance = get_total_balance(state, &previous_indices)?;
    let current_target_balance = get_total_balance(state, &current_indices)?;
    weigh_justification_and_finalization(
        state,
        total_active_balance,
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
    let active_increments = get_total_active_balance(state)? / EFFECTIVE_BALANCE_INCREMENT;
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
    Ok((rewards, penalties))
}

pub fn get_validator_from_deposit(
    pubkey: BLSPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Validator {
    let mut validator = Validator {
        pubkey,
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
    pubkey: BLSPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Result<()> {
    let index = get_index_for_new_validator(state);
    let validator = get_validator_from_deposit(pubkey, withdrawal_credentials, amount);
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
    match validator_index_of(state, &deposit.pubkey) {
        None => {
            // Do not create validators with BLS withdrawal credentials
            if deposit.withdrawal_credentials.0[..1] == BLS_WITHDRAWAL_PREFIX.0 {
                return Ok(());
            }
            // Verify the deposit signature (proof of possession) which is not checked by the deposit contract
            if is_valid_deposit_signature(
                ctx,
                &deposit.pubkey,
                &deposit.withdrawal_credentials,
                deposit.amount,
                &deposit.signature,
            )? {
                add_validator_to_registry(
                    state,
                    deposit.pubkey,
                    deposit.withdrawal_credentials,
                    deposit.amount,
                )?;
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
        if let Some(index) = validator_index_of(state, &deposit.pubkey) {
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

/// Rotate the sync committees at the end of a sync committee period.
pub fn process_sync_committee_updates(state: &mut BeaconState) -> Result<()> {
    let next_epoch = add(get_current_epoch(state), 1)?;
    if next_epoch % EPOCHS_PER_SYNC_COMMITTEE_PERIOD == 0 {
        state.current_sync_committee = state.next_sync_committee.clone();
        state.next_sync_committee = get_next_sync_committee(state)?;
    }
    Ok(())
}
