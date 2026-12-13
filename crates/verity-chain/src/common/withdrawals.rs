//! Withdrawals: PQ changed none of it.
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

/// `ExpectedWithdrawals`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedWithdrawals {
    pub withdrawals: Vec<Withdrawal>,
    pub processed_builder_withdrawals_count: u64,
    pub processed_partial_withdrawals_count: u64,
    pub processed_builders_sweep_count: u64,
    pub processed_validators_sweep_count: u64,
}

pub(crate) fn withdrawal_address(credentials: &verity_types::Bytes32) -> ExecutionAddress {
    let mut address = [0u8; 20];
    address.copy_from_slice(&credentials.0[12..]);
    ByteVector(address)
}

pub(crate) fn withdrawn(
    withdrawals: &[&[Withdrawal]],
    validator_index: ValidatorIndex,
) -> Result<Gwei> {
    sum(withdrawals
        .iter()
        .flat_map(|part| part.iter())
        .filter(|withdrawal| withdrawal.validator_index == validator_index)
        .map(|withdrawal| withdrawal.amount))
}

/// `get_balance_after_withdrawals`, over `prior_withdrawals + withdrawals`.
pub fn get_balance_after_withdrawals(
    state: &BeaconState,
    validator_index: ValidatorIndex,
    withdrawals: &[&[Withdrawal]],
) -> Result<Gwei> {
    sub(
        *at(&state.balances, validator_index)?,
        withdrawn(withdrawals, validator_index)?,
    )
}

/// `get_builder_balance_after_withdrawals`, over `prior_withdrawals + withdrawals`.
pub fn get_builder_balance_after_withdrawals(
    state: &BeaconState,
    builder_index: u64,
    withdrawals: &[&[Withdrawal]],
) -> Result<Gwei> {
    let validator_index = convert_builder_index_to_validator_index(builder_index);
    Ok(saturating_sub(
        at(&state.builders, builder_index)?.balance,
        withdrawn(withdrawals, validator_index)?,
    ))
}

pub fn get_builder_withdrawals(
    state: &BeaconState,
    mut withdrawal_index: WithdrawalIndex,
    prior_withdrawals: &[Withdrawal],
) -> Result<(Vec<Withdrawal>, WithdrawalIndex, u64)> {
    let withdrawals_limit = (MAX_WITHDRAWALS_PER_PAYLOAD - 1) as usize;
    ensure!(prior_withdrawals.len() <= withdrawals_limit);
    let mut processed_count = 0u64;
    let mut withdrawals = Vec::new();
    for withdrawal in state.builder_pending_withdrawals.iter() {
        let has_reached_limit = prior_withdrawals.len() + withdrawals.len() >= withdrawals_limit;
        if has_reached_limit {
            break;
        }
        withdrawals.push(Withdrawal {
            index: withdrawal_index,
            validator_index: convert_builder_index_to_validator_index(withdrawal.builder_index),
            address: withdrawal.fee_recipient,
            amount: withdrawal.amount,
        });
        withdrawal_index = add(withdrawal_index, 1)?;
        processed_count += 1;
    }
    Ok((withdrawals, withdrawal_index, processed_count))
}

pub fn get_pending_partial_withdrawals(
    state: &BeaconState,
    mut withdrawal_index: WithdrawalIndex,
    prior_withdrawals: &[Withdrawal],
) -> Result<(Vec<Withdrawal>, WithdrawalIndex, u64)> {
    let epoch = get_current_epoch(state);
    let withdrawals_limit = (prior_withdrawals.len()
        + MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP as usize)
        .min((MAX_WITHDRAWALS_PER_PAYLOAD - 1) as usize);
    ensure!(prior_withdrawals.len() <= withdrawals_limit);
    let mut processed_count = 0u64;
    let mut withdrawals: Vec<Withdrawal> = Vec::new();
    for withdrawal in state.pending_partial_withdrawals.iter() {
        let is_withdrawable = withdrawal.withdrawable_epoch <= epoch;
        let has_reached_limit = prior_withdrawals.len() + withdrawals.len() >= withdrawals_limit;
        if !is_withdrawable || has_reached_limit {
            break;
        }
        let validator_index = withdrawal.validator_index;
        let validator = at(&state.validators, validator_index)?;
        let balance = get_balance_after_withdrawals(
            state,
            validator_index,
            &[prior_withdrawals, &withdrawals],
        )?;
        if is_eligible_for_partial_withdrawals(validator, balance) {
            let withdrawal_amount = (balance - MIN_ACTIVATION_BALANCE).min(withdrawal.amount);
            withdrawals.push(Withdrawal {
                index: withdrawal_index,
                validator_index,
                address: withdrawal_address(&validator.withdrawal_credentials),
                amount: withdrawal_amount,
            });
            withdrawal_index = add(withdrawal_index, 1)?;
        }
        processed_count += 1;
    }
    Ok((withdrawals, withdrawal_index, processed_count))
}

pub fn get_builders_sweep_withdrawals(
    state: &BeaconState,
    mut withdrawal_index: WithdrawalIndex,
    prior_withdrawals: &[Withdrawal],
) -> Result<(Vec<Withdrawal>, WithdrawalIndex, u64)> {
    let epoch = get_current_epoch(state);
    let builders_limit = (state.builders.len() as u64).min(MAX_BUILDERS_PER_WITHDRAWALS_SWEEP);
    let withdrawals_limit = (MAX_WITHDRAWALS_PER_PAYLOAD - 1) as usize;
    ensure!(prior_withdrawals.len() <= withdrawals_limit);
    let mut processed_count = 0u64;
    let mut withdrawals: Vec<Withdrawal> = Vec::new();
    let mut builder_index = state.next_withdrawal_builder_index;
    for _ in 0..builders_limit {
        let has_reached_limit = prior_withdrawals.len() + withdrawals.len() >= withdrawals_limit;
        if has_reached_limit {
            break;
        }
        let builder = at(&state.builders, builder_index)?;
        let balance = get_builder_balance_after_withdrawals(
            state,
            builder_index,
            &[prior_withdrawals, &withdrawals],
        )?;
        if builder.withdrawable_epoch <= epoch && balance > 0 {
            withdrawals.push(Withdrawal {
                index: withdrawal_index,
                validator_index: convert_builder_index_to_validator_index(builder_index),
                address: builder.execution_address,
                amount: balance,
            });
            withdrawal_index = add(withdrawal_index, 1)?;
        }
        builder_index = add(builder_index, 1)? % state.builders.len() as u64;
        processed_count += 1;
    }
    Ok((withdrawals, withdrawal_index, processed_count))
}

pub fn get_validators_sweep_withdrawals(
    state: &BeaconState,
    mut withdrawal_index: WithdrawalIndex,
    prior_withdrawals: &[Withdrawal],
) -> Result<(Vec<Withdrawal>, WithdrawalIndex, u64)> {
    let epoch = get_current_epoch(state);
    let validators_limit =
        (state.validators.len() as u64).min(MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP);
    let withdrawals_limit = MAX_WITHDRAWALS_PER_PAYLOAD as usize;
    // There must be at least one space reserved for validator sweep withdrawals
    ensure!(prior_withdrawals.len() < withdrawals_limit);
    let mut processed_count = 0u64;
    let mut withdrawals: Vec<Withdrawal> = Vec::new();
    let mut validator_index = state.next_withdrawal_validator_index;
    for _ in 0..validators_limit {
        let has_reached_limit = prior_withdrawals.len() + withdrawals.len() >= withdrawals_limit;
        if has_reached_limit {
            break;
        }
        let validator = at(&state.validators, validator_index)?;
        let balance = get_balance_after_withdrawals(
            state,
            validator_index,
            &[prior_withdrawals, &withdrawals],
        )?;
        if is_fully_withdrawable_validator(validator, balance, epoch) {
            withdrawals.push(Withdrawal {
                index: withdrawal_index,
                validator_index,
                address: withdrawal_address(&validator.withdrawal_credentials),
                amount: balance,
            });
            withdrawal_index = add(withdrawal_index, 1)?;
        } else if is_partially_withdrawable_validator(validator, balance) {
            withdrawals.push(Withdrawal {
                index: withdrawal_index,
                validator_index,
                address: withdrawal_address(&validator.withdrawal_credentials),
                amount: balance - get_max_effective_balance(validator),
            });
            withdrawal_index = add(withdrawal_index, 1)?;
        }
        validator_index = add(validator_index, 1)? % state.validators.len() as u64;
        processed_count += 1;
    }
    Ok((withdrawals, withdrawal_index, processed_count))
}

pub fn get_expected_withdrawals(state: &BeaconState) -> Result<ExpectedWithdrawals> {
    let withdrawal_index = state.next_withdrawal_index;
    let mut withdrawals: Vec<Withdrawal> = Vec::new();

    // Get builder withdrawals
    let (builder_withdrawals, withdrawal_index, processed_builder_withdrawals_count) =
        get_builder_withdrawals(state, withdrawal_index, &withdrawals)?;
    withdrawals.extend(builder_withdrawals);

    // Get partial withdrawals
    let (partial_withdrawals, withdrawal_index, processed_partial_withdrawals_count) =
        get_pending_partial_withdrawals(state, withdrawal_index, &withdrawals)?;
    withdrawals.extend(partial_withdrawals);

    // Get builders sweep withdrawals
    let (builders_sweep_withdrawals, withdrawal_index, processed_builders_sweep_count) =
        get_builders_sweep_withdrawals(state, withdrawal_index, &withdrawals)?;
    withdrawals.extend(builders_sweep_withdrawals);

    // Get validators sweep withdrawals
    let (validators_sweep_withdrawals, _, processed_validators_sweep_count) =
        get_validators_sweep_withdrawals(state, withdrawal_index, &withdrawals)?;
    withdrawals.extend(validators_sweep_withdrawals);

    Ok(ExpectedWithdrawals {
        withdrawals,
        processed_builder_withdrawals_count,
        processed_partial_withdrawals_count,
        processed_builders_sweep_count,
        processed_validators_sweep_count,
    })
}

pub fn apply_withdrawals(state: &mut BeaconState, withdrawals: &[Withdrawal]) -> Result<()> {
    for withdrawal in withdrawals {
        if is_builder_index(withdrawal.validator_index) {
            let builder_index =
                convert_validator_index_to_builder_index(withdrawal.validator_index);
            let builder = at_mut(&mut state.builders, builder_index)?;
            builder.balance = saturating_sub(builder.balance, withdrawal.amount);
        } else {
            decrease_balance(state, withdrawal.validator_index, withdrawal.amount)?;
        }
    }
    Ok(())
}

pub fn update_next_withdrawal_index(
    state: &mut BeaconState,
    withdrawals: &[Withdrawal],
) -> Result<()> {
    // Update the next withdrawal index if this block contained withdrawals
    if let Some(latest_withdrawal) = withdrawals.last() {
        state.next_withdrawal_index = add(latest_withdrawal.index, 1)?;
    }
    Ok(())
}

pub fn update_payload_expected_withdrawals(state: &mut BeaconState, withdrawals: &[Withdrawal]) {
    state.payload_expected_withdrawals = withdrawals.to_vec().into();
}

pub fn update_builder_pending_withdrawals(
    state: &mut BeaconState,
    processed_builder_withdrawals_count: u64,
) {
    let count =
        (processed_builder_withdrawals_count as usize).min(state.builder_pending_withdrawals.len());
    state.builder_pending_withdrawals.drain(..count);
}

pub fn update_pending_partial_withdrawals(
    state: &mut BeaconState,
    processed_partial_withdrawals_count: u64,
) {
    let count =
        (processed_partial_withdrawals_count as usize).min(state.pending_partial_withdrawals.len());
    state.pending_partial_withdrawals.drain(..count);
}

pub fn update_next_withdrawal_builder_index(
    state: &mut BeaconState,
    processed_builders_sweep_count: u64,
) -> Result<()> {
    if !state.builders.is_empty() {
        // Update the next builder index to start the next withdrawal sweep
        let next_index = add(
            state.next_withdrawal_builder_index,
            processed_builders_sweep_count,
        )?;
        state.next_withdrawal_builder_index = next_index % state.builders.len() as u64;
    }
    Ok(())
}

pub fn update_next_withdrawal_validator_index(
    state: &mut BeaconState,
    withdrawals: &[Withdrawal],
) -> Result<()> {
    let validator_count = state.validators.len() as u64;
    // Update the next validator index to start the next withdrawal sweep
    if withdrawals.len() as u64 == MAX_WITHDRAWALS_PER_PAYLOAD {
        // Next sweep starts after the latest withdrawal's validator index
        let latest = withdrawals.last().ok_or(crate::Error::Index)?;
        state.next_withdrawal_validator_index =
            rem(add(latest.validator_index, 1)?, validator_count)?;
    } else {
        // Advance sweep by the max length of the sweep if there was not a full set of withdrawals
        let next_index = add(
            state.next_withdrawal_validator_index,
            MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP,
        )?;
        state.next_withdrawal_validator_index = rem(next_index, validator_count)?;
    }
    Ok(())
}

pub fn process_withdrawals(state: &mut BeaconState) -> Result<()> {
    // Return early if the parent block is empty
    if state.latest_block_hash != state.latest_execution_payload_bid.block_hash {
        return Ok(());
    }

    // Get expected withdrawals
    let expected = get_expected_withdrawals(state)?;

    // Apply expected withdrawals
    apply_withdrawals(state, &expected.withdrawals)?;

    // Update withdrawals fields in the state
    update_next_withdrawal_index(state, &expected.withdrawals)?;
    update_payload_expected_withdrawals(state, &expected.withdrawals);
    update_builder_pending_withdrawals(state, expected.processed_builder_withdrawals_count);
    update_pending_partial_withdrawals(state, expected.processed_partial_withdrawals_count);
    update_next_withdrawal_builder_index(state, expected.processed_builders_sweep_count)?;
    update_next_withdrawal_validator_index(state, &expected.withdrawals)
}
