//! Execution requests and operations that PQ left as they are in Heze.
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

pub fn settle_builder_payment(state: &mut BeaconState, payment_index: u64) -> Result<()> {
    ensure!(payment_index < state.builder_pending_payments.as_slice().len() as u64);
    let payment = at_mut(state.builder_pending_payments.as_mut_slice(), payment_index)?;
    let payment = core::mem::take(payment);
    if payment.withdrawal.amount > 0 {
        state.builder_pending_withdrawals.push(payment.withdrawal);
    }
    Ok(())
}

pub fn switch_to_compounding_validator(
    state: &mut BeaconState,
    index: ValidatorIndex,
) -> Result<()> {
    let validator = at_mut(&mut state.validators, index)?;
    validator.withdrawal_credentials.0[0] = COMPOUNDING_WITHDRAWAL_PREFIX.0[0];
    queue_excess_active_balance(state, index)
}

pub fn get_index_for_new_builder(state: &BeaconState) -> u64 {
    let epoch = get_current_epoch(state);
    state
        .builders
        .iter()
        .position(|builder| builder.withdrawable_epoch <= epoch && builder.balance == 0)
        .unwrap_or(state.builders.len()) as u64
}

/// `BuilderPendingPayment.empty()`.
pub fn empty_builder_pending_payment() -> BuilderPendingPayment {
    BuilderPendingPayment::default()
}
