//! The parent's execution payload, its requests and the registries, as Heze has them where
//! PQ modified or removed them.

use verity_crypto::bls;
use verity_types::{preset::*, ssz::ByteVector};

use super::{constants::*, types::*, *};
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

    let requests_root = if compute_epoch_at_slot(parent_bid.slot) < ctx.config.heze_fork_epoch {
        // Parent was FULL before the upgrade -- its bid commits to the Gloas type
        ensure!(requests.validator_pq_registrations.is_empty());
        ensure!(requests.builder_pq_registrations.is_empty());
        hash_tree_root(&GloasExecutionRequests {
            deposits: requests.deposits.clone(),
            withdrawals: requests.withdrawals.clone(),
            consolidations: requests.consolidations.clone(),
            builder_deposits: requests.builder_deposits.clone(),
            builder_exits: requests.builder_exits.clone(),
        })?
    } else {
        hash_tree_root(requests)?
    };
    // Parent was FULL -- verify the bid commitment and apply the payload
    ensure!(requests_root == parent_bid.execution_requests_root);
    apply_parent_execution_payload(ctx, state, requests)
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
    for operation in requests.validator_pq_registrations.iter() {
        process_validator_pq_registration_request(state, operation)?;
    }
    for operation in requests.builder_pq_registrations.iter() {
        process_builder_pq_registration_request(state, operation)?;
    }

    // Update parent payload availability and latest block hash
    state
        .execution_payload_availability
        .set((parent_slot % SLOTS_PER_HISTORICAL_ROOT) as usize, true);
    state.latest_block_hash = parent_bid.block_hash;
    Ok(())
}

// --------------------------------------------------------------------------------- requests

pub fn process_deposit_request(
    state: &mut BeaconState,
    deposit_request: &DepositRequest,
) -> Result<()> {
    // Create pending deposit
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
    let amount = withdrawal_request.amount;
    let is_full_exit_request = amount == FULL_EXIT_REQUEST_AMOUNT;
    if state.pending_partial_withdrawals.len() as u64 == PENDING_PARTIAL_WITHDRAWALS_LIMIT
        && !is_full_exit_request
    {
        return Ok(());
    }
    let Some(index) = validator_index_of(state, &withdrawal_request.validator_pubkey) else {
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
    let Some(index) = validator_index_of(state, &consolidation_request.source_pubkey) else {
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
            pubkey: validator.pubkey,
            withdrawal_credentials: validator.withdrawal_credentials,
            amount: excess_balance,
            signature: ByteVector(bls::G2_POINT_AT_INFINITY),
            slot: GENESIS_SLOT,
        };
        state.pending_deposits.push(deposit);
    }
    Ok(())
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
    // A consolidating validator loses its PQ registration
    remove_validator_pq_registration(state, source_index);
    Ok(())
}

pub fn process_consolidation_request(
    ctx: Context<'_>,
    state: &mut BeaconState,
    consolidation_request: &ConsolidationRequest,
) -> Result<()> {
    let request_source_pubkey = consolidation_request.source_pubkey;
    let request_target_pubkey = consolidation_request.target_pubkey;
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

pub fn add_builder_to_registry(
    state: &mut BeaconState,
    pubkey: BLSPubkey,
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
    let builder = at_mut(&mut state.builders, builder_index)?;
    builder.withdrawable_epoch = withdrawable_epoch;
    let pubkey = builder.pubkey;
    // An exiting builder loses its PQ registration
    remove_builder_pq_registration(state, &pubkey);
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
    match builder_index_of(state, &request.pubkey) {
        None => {
            // Verify the deposit signature (proof of possession) which is not checked by the deposit contract
            if is_valid_builder_deposit_signature(ctx, request)? {
                let mut execution_address = [0u8; 20];
                execution_address.copy_from_slice(&request.withdrawal_credentials.0[12..]);
                let slot = state.slot;
                add_builder_to_registry(
                    state,
                    request.pubkey,
                    PAYLOAD_BUILDER_VERSION,
                    ByteVector(execution_address),
                    request.amount,
                    slot,
                )?;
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
    let Some(builder_index) = builder_index_of(state, &request.pubkey) else {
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

/// Whether the builder deposit's proof of possession is valid.
pub fn is_valid_builder_deposit_signature(
    ctx: Context<'_>,
    request: &BuilderDepositRequest,
) -> Result<bool> {
    let deposit_message = DepositMessage {
        pubkey: request.pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        amount: request.amount,
    };
    let domain = compute_domain(
        DOMAIN_BUILDER_DEPOSIT,
        ctx.config.genesis_fork_version,
        Root::ZERO,
    )?;
    let signing_root = compute_signing_root(&deposit_message, domain)?;
    Ok(bls_verify(
        ctx,
        &request.pubkey,
        &signing_root,
        &request.signature,
    ))
}

pub fn process_validator_pq_registration_request(
    state: &mut BeaconState,
    request: &ValidatorPQRegistrationRequest,
) -> Result<()> {
    // Verify the validator exists
    let Some(validator_index) = validator_index_of(state, &request.validator_pubkey) else {
        return Ok(());
    };
    let validator = at(&state.validators, validator_index)?;
    // Verify the validator has not initiated an exit
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the request comes from the withdrawal address
    if !has_execution_withdrawal_credential(validator) {
        return Ok(());
    }
    if validator.withdrawal_credentials.0[12..] != request.source_address.0 {
        return Ok(());
    }
    if request.pq_data.0[..24] == PQ_CONSOLIDATION_PREFIX.0 {
        // Consolidation: verify the target holds a key registration
        let mut registered = false;
        for registration in state.validator_pq_registrations.iter() {
            if registration.pq_data.0[..24] != PQ_CONSOLIDATION_PREFIX.0
                && at(&state.validators, registration.validator_index)?
                    .pubkey
                    .0
                    == request.pq_data.0[24..]
            {
                registered = true;
                break;
            }
        }
        if !registered {
            return Ok(());
        }
    } else {
        // Key registration: verify no other validator registered the XMSS key
        for registration in state.validator_pq_registrations.iter() {
            if registration.validator_index == validator_index {
                continue;
            }
            if registration.pq_data.0[..36] == request.pq_data.0[..36] {
                return Ok(());
            }
        }
    }
    // Overwrite the registration of the validator if it has one
    let slot = state.slot;
    for registration in state.validator_pq_registrations.iter_mut() {
        if registration.validator_index == validator_index {
            registration.pq_data = request.pq_data;
            registration.slot = slot;
            return Ok(());
        }
    }
    state
        .validator_pq_registrations
        .push(ValidatorPQRegistration {
            validator_index,
            pq_data: request.pq_data,
            slot,
        });
    Ok(())
}

pub fn process_builder_pq_registration_request(
    state: &mut BeaconState,
    request: &BuilderPQRegistrationRequest,
) -> Result<()> {
    // Verify the builder exists
    let Some(builder_index) = builder_index_of(state, &request.builder_pubkey) else {
        return Ok(());
    };
    let builder = at(&state.builders, builder_index)?;
    // Verify the builder has not initiated an exit
    if builder.withdrawable_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the request comes from the execution address
    if builder.execution_address != request.source_address {
        return Ok(());
    }
    // Verify the XMSS key is not registered
    for registration in state.builder_pq_registrations.iter() {
        if registration.pq_data == request.pq_data {
            return Ok(());
        }
    }
    // Overwrite the registration of the builder if it has one
    for registration in state.builder_pq_registrations.iter_mut() {
        if registration.builder_pubkey == request.builder_pubkey {
            registration.pq_data = request.pq_data;
            return Ok(());
        }
    }
    state.builder_pq_registrations.push(BuilderPQRegistration {
        builder_pubkey: request.builder_pubkey,
        pq_data: request.pq_data,
    });
    Ok(())
}
