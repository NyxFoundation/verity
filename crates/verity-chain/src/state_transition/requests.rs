//! The parent's execution payload: its builder payment and its execution requests.

use verity_types::{
    BeaconBlock, BeaconState, Builder, BuilderDepositRequest, BuilderExitRequest,
    BuilderPendingPayment, BuilderPendingWithdrawal, BuilderPreregistration,
    BuilderPreregistrationRequest, ConsolidationRequest, DepositRequest, ExecutionAddress,
    ExecutionRequests, Gwei, PendingConsolidation, PendingDeposit, PendingPartialWithdrawal, Root,
    Slot, VRFRoot, ValidatorIndex, ValidatorPreregistration, ValidatorPreregistrationRequest,
    VoluntaryExitRequest, WithdrawalRequest, XMSSPubkey, constants::*, heze, preset::*,
    ssz::ByteVector,
};

use super::{Context, helpers::*};
use crate::error::{Result, ensure};

pub fn process_parent_execution_payload(
    ctx: Context<'_>,
    state: &mut BeaconState,
    block: &BeaconBlock,
) -> Result<()> {
    let bid = &block.body.signed_execution_payload_bid.message;
    let parent_bid = &state.latest_execution_payload_bid;
    let requests = &block.body.parent_execution_requests;

    if bid.parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY -- no execution requests expected
        ensure!(*requests == ExecutionRequests::default());
        return Ok(());
    }

    let requests_root = if compute_epoch_at_slot(parent_bid.slot) < ctx.config.pq_fork_epoch {
        // Parent was FULL before the upgrade -- its bid commits to the Heze type
        ensure!(requests.validator_preregistrations.is_empty());
        ensure!(requests.builder_preregistrations.is_empty());
        ensure!(requests.voluntary_exits.is_empty());
        compute_pre_fork_execution_requests_root(requests)?
    } else {
        hash_tree_root(requests)?
    };
    // Parent was FULL -- verify the bid commitment and apply the payload
    ensure!(requests_root == parent_bid.execution_requests_root);
    apply_parent_execution_payload(ctx, state, requests)
}

/// The root of `requests` as the Heze `ExecutionRequests`.
pub fn compute_pre_fork_execution_requests_root(requests: &ExecutionRequests) -> Result<Root> {
    hash_tree_root(&heze::ExecutionRequests {
        deposits: requests.deposits.clone(),
        withdrawals: requests.withdrawals.clone(),
        consolidations: requests.consolidations.clone(),
        builder_deposits: requests.builder_deposits.clone(),
        builder_exits: requests.builder_exits.clone(),
        validator_pq_registrations: requests.validator_pq_registrations.clone(),
        builder_pq_registrations: requests.builder_pq_registrations.clone(),
    })
}

pub fn settle_builder_payment(state: &mut BeaconState, payment_index: u64) -> Result<()> {
    ensure!(payment_index < state.builder_pending_payments.as_slice().len() as u64);
    let payment = at_mut(state.builder_pending_payments.as_mut_slice(), payment_index)?;
    let payment = core::mem::take(payment);
    if payment.withdrawal.amount > 0 {
        state.builder_pending_withdrawals.push(payment.withdrawal);
    }
    Ok(())
}

pub fn apply_parent_execution_payload(
    ctx: Context<'_>,
    state: &mut BeaconState,
    requests: &ExecutionRequests,
) -> Result<()> {
    let parent_bid = state.latest_execution_payload_bid.clone();
    let parent_slot = state.latest_block_header.slot;
    let parent_epoch = compute_epoch_at_slot(parent_slot);

    // Settle the builder payment before the requests so that a builder exit
    // request is rejected while the payment is pending
    if parent_epoch == get_current_epoch(state) {
        let payment_index = SLOTS_PER_EPOCH + parent_slot % SLOTS_PER_EPOCH;
        settle_builder_payment(state, payment_index)?;
    } else if parent_epoch == get_previous_epoch(state) {
        let payment_index = parent_slot % SLOTS_PER_EPOCH;
        settle_builder_payment(state, payment_index)?;
    } else if parent_bid.value > 0 {
        // Parent is older than the previous epoch, its payment entry has been
        // evicted from builder_pending_payments. Append the withdrawal directly.
        state
            .builder_pending_withdrawals
            .push(BuilderPendingWithdrawal {
                fee_recipient: parent_bid.fee_recipient,
                amount: parent_bid.value,
                builder_index: parent_bid.builder_index,
            });
    }

    // Process execution requests from parent's payload. The execution
    // requests are processed at state.slot (child's slot), not the parent's slot.
    for operation in requests.deposits.iter() {
        process_deposit_request(state, operation)?;
    }
    for operation in requests.withdrawals.iter() {
        process_withdrawal_request(ctx, state, operation)?;
    }
    for operation in requests.consolidations.iter() {
        process_consolidation_request(ctx, state, operation)?;
    }
    for operation in requests.builder_deposits.iter() {
        process_builder_deposit_request(ctx, state, operation)?;
    }
    for operation in requests.builder_exits.iter() {
        process_builder_exit_request(ctx, state, operation)?;
    }
    for operation in requests.validator_preregistrations.iter() {
        process_validator_preregistration_request(state, operation)?;
    }
    for operation in requests.builder_preregistrations.iter() {
        process_builder_preregistration_request(state, operation)?;
    }
    for operation in requests.voluntary_exits.iter() {
        process_voluntary_exit_request(ctx, state, operation)?;
    }

    // Update parent payload availability and latest block hash
    state
        .execution_payload_availability
        .set((parent_slot % SLOTS_PER_HISTORICAL_ROOT) as usize, true);
    state.latest_block_hash = parent_bid.block_hash;
    Ok(())
}

// ------------------------------------------------------------------------- preregistrations

pub fn get_validator_preregistration<'a>(
    state: &'a BeaconState,
    pubkey: &XMSSPubkey,
) -> Option<&'a ValidatorPreregistration> {
    state
        .validator_preregistrations
        .iter()
        .find(|preregistration| preregistration.pubkey == *pubkey)
}

pub fn get_builder_preregistration<'a>(
    state: &'a BeaconState,
    pubkey: &XMSSPubkey,
) -> Option<&'a BuilderPreregistration> {
    state
        .builder_preregistrations
        .iter()
        .find(|preregistration| preregistration.pubkey == *pubkey)
}

pub fn remove_validator_preregistration(state: &mut BeaconState, pubkey: &XMSSPubkey) {
    state
        .validator_preregistrations
        .retain(|preregistration| preregistration.pubkey != *pubkey);
}

pub fn remove_builder_preregistration(state: &mut BeaconState, pubkey: &XMSSPubkey) {
    state
        .builder_preregistrations
        .retain(|preregistration| preregistration.pubkey != *pubkey);
}

// --------------------------------------------------------------------------------- requests

pub fn process_deposit_request(
    state: &mut BeaconState,
    deposit_request: &DepositRequest,
) -> Result<()> {
    let pubkey = compute_deposit_pubkey(&deposit_request.pubkey);
    if let Some(preregistration) = get_validator_preregistration(state, &pubkey) {
        if deposit_request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return Ok(());
        }
        let mut vrf_root = [0u8; 36];
        vrf_root.copy_from_slice(&deposit_request.signature.0[..36]);
        if VRFRoot::from(vrf_root) != preregistration.vrf_root {
            return Ok(());
        }
        remove_validator_preregistration(state, &pubkey);
    }
    let slot = state.slot;
    state.pending_deposits.push(PendingDeposit {
        pubkey: deposit_request.pubkey,
        withdrawal_credentials: deposit_request.withdrawal_credentials,
        amount: deposit_request.amount,
        signature: deposit_request.signature,
        slot,
    });
    Ok(())
}

pub fn process_withdrawal_request(
    ctx: Context<'_>,
    state: &mut BeaconState,
    withdrawal_request: &WithdrawalRequest,
) -> Result<()> {
    if is_legacy_pubkey(&withdrawal_request.validator_pubkey) {
        return Ok(());
    }
    let amount = withdrawal_request.amount;
    let is_full_exit_request = amount == FULL_EXIT_REQUEST_AMOUNT;
    if state.pending_partial_withdrawals.len() as u64 == PENDING_PARTIAL_WITHDRAWALS_LIMIT
        && !is_full_exit_request
    {
        return Ok(());
    }
    let request_pubkey = xmss_pubkey_of(&withdrawal_request.validator_pubkey);
    let Some(index) = validator_index_of(state, &request_pubkey) else {
        return Ok(());
    };
    let validator = at(&state.validators, index)?.clone();
    let has_correct_credential = has_execution_withdrawal_credential(&validator);
    let is_correct_source_address =
        validator.withdrawal_credentials.0[12..] == withdrawal_request.source_address.0;
    if !(has_correct_credential && is_correct_source_address) {
        return Ok(());
    }
    if !is_active_validator(&validator, get_current_epoch(state)) {
        return Ok(());
    }
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if get_current_epoch(state)
        < add(
            validator.activation_epoch,
            ctx.config.shard_committee_period,
        )?
    {
        return Ok(());
    }
    let pending_balance_to_withdraw = get_pending_balance_to_withdraw(state, index)?;
    if is_full_exit_request {
        if pending_balance_to_withdraw == 0 {
            initiate_validator_exit(ctx, state, index)?;
        }
        return Ok(());
    }
    let has_sufficient_effective_balance = validator.effective_balance >= MIN_ACTIVATION_BALANCE;
    let balance = *at(&state.balances, index)?;
    let has_excess_balance = balance > add(MIN_ACTIVATION_BALANCE, pending_balance_to_withdraw)?;
    if has_compounding_withdrawal_credential(&validator)
        && has_sufficient_effective_balance
        && has_excess_balance
    {
        let to_withdraw =
            (balance - MIN_ACTIVATION_BALANCE - pending_balance_to_withdraw).min(amount);
        let exit_queue_epoch = compute_exit_epoch_and_update_churn(ctx, state, to_withdraw)?;
        let withdrawable_epoch = add(
            exit_queue_epoch,
            ctx.config.min_validator_withdrawability_delay,
        )?;
        state
            .pending_partial_withdrawals
            .push(PendingPartialWithdrawal {
                validator_index: index,
                amount: to_withdraw,
                withdrawable_epoch,
            });
    }
    Ok(())
}

pub fn is_valid_switch_to_compounding_request(
    state: &BeaconState,
    consolidation_request: &ConsolidationRequest,
) -> Result<bool> {
    if consolidation_request.source_pubkey != consolidation_request.target_pubkey {
        return Ok(false);
    }
    let source_pubkey = xmss_pubkey_of(&consolidation_request.source_pubkey);
    let Some(index) = validator_index_of(state, &source_pubkey) else {
        return Ok(false);
    };
    let source_validator = at(&state.validators, index)?;
    if source_validator.withdrawal_credentials.0[12..] != consolidation_request.source_address.0 {
        return Ok(false);
    }
    if !has_eth1_withdrawal_credential(source_validator) {
        return Ok(false);
    }
    let current_epoch = get_current_epoch(state);
    if !is_active_validator(source_validator, current_epoch) {
        return Ok(false);
    }
    if source_validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(false);
    }
    Ok(true)
}

pub fn queue_excess_active_balance(state: &mut BeaconState, index: ValidatorIndex) -> Result<()> {
    let balance = *at(&state.balances, index)?;
    if balance > MIN_ACTIVATION_BALANCE {
        let excess_balance = balance - MIN_ACTIVATION_BALANCE;
        *at_mut(&mut state.balances, index)? = MIN_ACTIVATION_BALANCE;
        let validator = at(&state.validators, index)?;
        let deposit = PendingDeposit {
            pubkey: deposit_pubkey_of(&validator.pubkey),
            withdrawal_credentials: validator.withdrawal_credentials,
            amount: excess_balance,
            signature: ByteVector::ZERO,
            slot: GENESIS_SLOT,
        };
        state.pending_deposits.push(deposit);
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

pub fn initiate_validator_consolidation(
    ctx: Context<'_>,
    state: &mut BeaconState,
    source_index: ValidatorIndex,
    target_index: ValidatorIndex,
) -> Result<()> {
    let effective_balance = at(&state.validators, source_index)?.effective_balance;
    let exit_epoch = compute_consolidation_epoch_and_update_churn(ctx, state, effective_balance)?;
    let source_validator = at_mut(&mut state.validators, source_index)?;
    source_validator.exit_epoch = exit_epoch;
    source_validator.withdrawable_epoch =
        add(exit_epoch, ctx.config.min_validator_withdrawability_delay)?;
    state.pending_consolidations.push(PendingConsolidation {
        source_index,
        target_index,
    });
    Ok(())
}

pub fn process_consolidation_request(
    ctx: Context<'_>,
    state: &mut BeaconState,
    consolidation_request: &ConsolidationRequest,
) -> Result<()> {
    if is_legacy_pubkey(&consolidation_request.source_pubkey) {
        return Ok(());
    }
    if is_legacy_pubkey(&consolidation_request.target_pubkey) {
        return Ok(());
    }
    let request_source_pubkey = xmss_pubkey_of(&consolidation_request.source_pubkey);
    let request_target_pubkey = xmss_pubkey_of(&consolidation_request.target_pubkey);
    if is_valid_switch_to_compounding_request(state, consolidation_request)? {
        let source_index =
            validator_index_of(state, &request_source_pubkey).ok_or(crate::Error::Index)?;
        return switch_to_compounding_validator(state, source_index);
    }
    // Verify that source != target, so a consolidation cannot be used as an exit
    if consolidation_request.source_pubkey == consolidation_request.target_pubkey {
        return Ok(());
    }
    // If the pending consolidations queue is full, consolidation requests are ignored
    if state.pending_consolidations.len() as u64 == PENDING_CONSOLIDATIONS_LIMIT {
        return Ok(());
    }
    // If there is too little available consolidation churn limit, consolidation requests are ignored
    if get_consolidation_churn_limit(ctx, state)? <= MIN_ACTIVATION_BALANCE {
        return Ok(());
    }
    let Some(source_index) = validator_index_of(state, &request_source_pubkey) else {
        return Ok(());
    };
    let Some(target_index) = validator_index_of(state, &request_target_pubkey) else {
        return Ok(());
    };
    let source_validator = at(&state.validators, source_index)?;
    let target_validator = at(&state.validators, target_index)?;
    let has_correct_credential = has_execution_withdrawal_credential(source_validator);
    let is_correct_source_address =
        source_validator.withdrawal_credentials.0[12..] == consolidation_request.source_address.0;
    if !(has_correct_credential && is_correct_source_address) {
        return Ok(());
    }
    if !has_compounding_withdrawal_credential(target_validator) {
        return Ok(());
    }
    let current_epoch = get_current_epoch(state);
    if !is_active_validator(source_validator, current_epoch) {
        return Ok(());
    }
    if !is_active_validator(target_validator, current_epoch) {
        return Ok(());
    }
    if source_validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if target_validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if current_epoch
        < add(
            source_validator.activation_epoch,
            ctx.config.shard_committee_period,
        )?
    {
        return Ok(());
    }
    if get_pending_balance_to_withdraw(state, source_index)? > 0 {
        return Ok(());
    }
    initiate_validator_consolidation(ctx, state, source_index, target_index)
}

pub fn get_index_for_new_builder(state: &BeaconState) -> u64 {
    let epoch = get_current_epoch(state);
    state
        .builders
        .iter()
        .position(|builder| builder.withdrawable_epoch <= epoch && builder.balance == 0)
        .unwrap_or(state.builders.len()) as u64
}

pub fn add_builder_to_registry(
    state: &mut BeaconState,
    pubkey: XMSSPubkey,
    version: u8,
    execution_address: ExecutionAddress,
    amount: Gwei,
    slot: Slot,
) -> Result<()> {
    let index = get_index_for_new_builder(state);
    set_or_append_list(
        &mut state.builders,
        index,
        Builder {
            pubkey,
            version,
            execution_address,
            balance: amount,
            deposit_epoch: compute_epoch_at_slot(slot),
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        },
    )
}

pub fn initiate_builder_exit(
    ctx: Context<'_>,
    state: &mut BeaconState,
    builder_index: u64,
) -> Result<()> {
    let withdrawable_epoch = add(
        get_current_epoch(state),
        ctx.config.min_builder_withdrawability_delay,
    )?;
    at_mut(&mut state.builders, builder_index)?.withdrawable_epoch = withdrawable_epoch;
    Ok(())
}

pub fn process_builder_deposit_request(
    ctx: Context<'_>,
    state: &mut BeaconState,
    request: &BuilderDepositRequest,
) -> Result<()> {
    if !is_builder_withdrawal_credential(&request.withdrawal_credentials) {
        return Ok(());
    }
    let pubkey = compute_deposit_pubkey(&request.pubkey);
    if let Some(preregistration) = get_builder_preregistration(state, &pubkey) {
        if request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return Ok(());
        }
        remove_builder_preregistration(state, &pubkey);
    }
    match builder_index_of(state, &pubkey) {
        None => {
            let builder_index = get_index_for_new_builder(state);
            let mut execution_address = [0u8; 20];
            execution_address.copy_from_slice(&request.withdrawal_credentials.0[12..]);
            let slot = state.slot;
            add_builder_to_registry(
                state,
                pubkey,
                PAYLOAD_BUILDER_VERSION,
                ByteVector(execution_address),
                request.amount,
                slot,
            )?;
            if is_legacy_pubkey(&request.pubkey) {
                initiate_builder_exit(ctx, state, builder_index)?;
            }
        }
        Some(builder_index) => {
            let epoch = get_current_epoch(state);
            let builder = at_mut(&mut state.builders, builder_index)?;
            if builder.withdrawable_epoch != FAR_FUTURE_EPOCH && builder.balance == 0 {
                builder.withdrawable_epoch =
                    add(epoch, ctx.config.min_builder_withdrawability_delay)?;
            }
            builder.balance = add(builder.balance, request.amount)?;
        }
    }
    Ok(())
}

pub fn process_builder_exit_request(
    ctx: Context<'_>,
    state: &mut BeaconState,
    request: &BuilderExitRequest,
) -> Result<()> {
    let pubkey = xmss_pubkey_of(&request.pubkey);
    let Some(builder_index) = builder_index_of(state, &pubkey) else {
        return Ok(());
    };
    if !is_active_builder(state, builder_index)? {
        return Ok(());
    }
    if at(&state.builders, builder_index)?.execution_address != request.source_address {
        return Ok(());
    }
    if get_pending_balance_to_withdraw_for_builder(state, builder_index)? != 0 {
        return Ok(());
    }
    initiate_builder_exit(ctx, state, builder_index)
}

pub fn process_validator_preregistration_request(
    state: &mut BeaconState,
    request: &ValidatorPreregistrationRequest,
) -> Result<()> {
    if state.validator_preregistrations.len() as u64 >= PREREGISTRATIONS_LIMIT {
        return Ok(());
    }
    if get_validator_preregistration(state, &request.pubkey).is_some() {
        return Ok(());
    }
    if validator_index_of(state, &request.pubkey).is_some() {
        return Ok(());
    }
    if is_pending_validator(&state.pending_deposits, &request.pubkey) {
        return Ok(());
    }
    let expiry_epoch = add(get_current_epoch(state), PREREGISTRATION_EXPIRY_EPOCHS)?;
    state
        .validator_preregistrations
        .push(ValidatorPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            vrf_root: request.vrf_root,
            expiry_epoch,
        });
    Ok(())
}

pub fn process_builder_preregistration_request(
    state: &mut BeaconState,
    request: &BuilderPreregistrationRequest,
) -> Result<()> {
    if state.builder_preregistrations.len() as u64 >= PREREGISTRATIONS_LIMIT {
        return Ok(());
    }
    if get_builder_preregistration(state, &request.pubkey).is_some() {
        return Ok(());
    }
    if builder_index_of(state, &request.pubkey).is_some() {
        return Ok(());
    }
    let expiry_epoch = add(get_current_epoch(state), PREREGISTRATION_EXPIRY_EPOCHS)?;
    state.builder_preregistrations.push(BuilderPreregistration {
        pubkey: request.pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        expiry_epoch,
    });
    Ok(())
}

pub fn process_voluntary_exit_request(
    ctx: Context<'_>,
    state: &mut BeaconState,
    request: &VoluntaryExitRequest,
) -> Result<()> {
    let Some(index) = validator_index_of(state, &request.pubkey) else {
        return Ok(());
    };
    let validator = at(&state.validators, index)?;
    if !is_active_validator(validator, get_current_epoch(state)) {
        return Ok(());
    }
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if get_current_epoch(state)
        < add(
            validator.activation_epoch,
            ctx.config.shard_committee_period,
        )?
    {
        return Ok(());
    }
    if get_pending_balance_to_withdraw(state, index)? != 0 {
        return Ok(());
    }
    initiate_validator_exit(ctx, state, index)
}

/// `BuilderPendingPayment.empty()`.
pub fn empty_builder_pending_payment() -> BuilderPendingPayment {
    BuilderPendingPayment::default()
}
