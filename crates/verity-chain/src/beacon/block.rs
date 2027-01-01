//! `process_block` and `verify_execution_payload_envelope`.
//!
//! In Gloas a block carries a builder's bid, not a payload. The payload arrives separately
//! in an envelope, and its effects on the beacon state — the builder's payment and the
//! execution requests — are applied by the *next* block, through
//! `process_parent_execution_payload`.

use libssz_types::ProgressiveList;
use verity_types::beacon::xmss::{deposit_pubkey, xmss_pubkey};
use verity_types::beacon::{
    Attestation, AttestationData, AttesterSlashing, BeaconBlock, BeaconBlockBody,
    BeaconBlockHeader, BeaconState, Builder, BuilderDepositRequest, BuilderExitRequest,
    BuilderPendingPayment, BuilderPendingWithdrawal, ConsolidationRequest, DepositRequest,
    ExecutionRequests, IndexedAttestation, PayloadAttestation, PendingConsolidation,
    PendingDeposit, PendingPartialWithdrawal, ProposerSlashing, SignedBlsToExecutionChange,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedVoluntaryExit, SyncAggregate,
    VoluntaryExitRequest, Withdrawal, WithdrawalRequest,
};
use verity_types::{Slot, ValidatorIndex, ZERO_HASH};

use super::epoch::is_valid_deposit_signature;
use super::helpers::{
    self, BUILDER_INDEX_FLAG, BUILDER_INDEX_SELF_BUILD, Committees, EFFECTIVE_BALANCE_INCREMENT,
    Edit, FAR_FUTURE_EPOCH, MAX_WITHDRAWALS_PER_PAYLOAD, MIN_ACTIVATION_BALANCE, PROPOSER_WEIGHT,
    SLOTS_PER_EPOCH, SLOTS_PER_HISTORICAL_ROOT, WEIGHT_DENOMINATOR, at,
};
use super::pq_registration::{
    process_builder_pq_registration_request, process_validator_pq_registration_request,
    remove_builder_pq_registration, remove_validator_pq_registration,
};
use super::{Bls, ChainConfig, Invalid, ensure, preregistration, vrf, xmss};

/// `process_block`.
pub fn process_block(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    block: &BeaconBlock,
) -> Result<(), Invalid> {
    // A block is of the fork its slot is in. The containers tell the two apart by
    // themselves, so this is also what keeps a Gloas-shaped body out of a Heze state.
    ensure!(
        block.body.is_heze() == state.is_heze() && block.body.is_pq() == state.is_pq(),
        "the block is not of its slot's fork"
    );
    let parent_slot = state.latest_block_header.slot;
    process_parent_execution_payload(config, bls, state, block)?;
    process_block_header(state, block)?;
    process_withdrawals(state)?;
    process_execution_payload_bid(config, bls, state, &block.body.signed_execution_payload_bid)?;
    process_randao(bls, state, &block.body)?;
    // [Modified in Heze:EIP8015] `process_eth1_data` is removed.
    if !state.is_heze() {
        process_eth1_data(state, &block.body)?;
    }
    process_operations(config, bls, state, &block.body, parent_slot)?;
    // [Modified in PQ:EIP8390] `process_sync_aggregate` is removed.
    if state.is_pq() {
        return Ok(());
    }
    process_sync_aggregate(bls, state, &block.body.sync_aggregate)
}

// --- Parent execution payload --------------------------------------------------------------

/// `process_parent_execution_payload`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_parent_execution_payload(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    block: &BeaconBlock,
) -> Result<(), Invalid> {
    let bid = &block.body.signed_execution_payload_bid.message;
    let requests = &block.body.parent_execution_requests;
    if bid.parent_block_hash != state.latest_execution_payload_bid.block_hash {
        // The parent was EMPTY: no execution requests are expected.
        let empty = if requests.is_pq() {
            ExecutionRequests::empty_pq()
        } else {
            ExecutionRequests::empty(requests.is_heze())
        };
        ensure!(
            *requests == empty,
            "execution requests accompany an empty parent payload"
        );
        return Ok(());
    }
    // [New in Heze:EIP8483] A full parent from before the fork: its bid committed to
    // the Gloas container, which holds no registration request.
    let parent_bid = &state.latest_execution_payload_bid;
    // [Modified in PQ:EIP8205:EIP8530:EIP8531] Likewise across the PQ fork: the bid
    // committed to the Heze container, which holds none of the requests PQ adds
    // (`compute_pre_fork_execution_requests_root`).
    let requests_root = if requests.is_pq() {
        if helpers::epoch_at(parent_bid.slot) < config.pq_fork_epoch {
            ensure!(
                *requests == requests.as_heze().into_pq(),
                "preregistrations or exits accompany a parent payload from before PQ"
            );
            helpers::root(&requests.as_heze())
        } else {
            helpers::root(requests)
        }
    } else if requests.is_heze() && helpers::epoch_at(parent_bid.slot) < config.heze_fork_epoch {
        ensure!(
            *requests == requests.as_gloas().into_heze(),
            "registration requests accompany a parent payload from before Heze"
        );
        helpers::root(&requests.as_gloas())
    } else {
        helpers::root(requests)
    };
    // The parent was FULL: the requests must be the ones its bid committed to.
    ensure!(
        requests_root == parent_bid.execution_requests_root,
        "the parent execution requests are not the ones the parent's bid committed to"
    );
    apply_parent_execution_payload(config, bls, state, requests)
}

/// `apply_parent_execution_payload`.
fn apply_parent_execution_payload(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    requests: &ExecutionRequests,
) -> Result<(), Invalid> {
    let parent_slot = state.latest_block_header.slot;
    let parent_epoch = helpers::epoch_at(parent_slot);

    // The builder's payment is settled before the requests, so that a builder exit request
    // is rejected while the payment is still pending.
    if parent_epoch == helpers::current_epoch(state) {
        settle_builder_payment(state, at(SLOTS_PER_EPOCH + parent_slot.0 % SLOTS_PER_EPOCH));
    } else if parent_epoch == helpers::previous_epoch(state) {
        settle_builder_payment(state, at(parent_slot.0 % SLOTS_PER_EPOCH));
    } else if state.latest_execution_payload_bid.value > 0 {
        let parent_bid = &state.latest_execution_payload_bid;
        let withdrawal = BuilderPendingWithdrawal {
            fee_recipient: parent_bid.fee_recipient,
            amount: parent_bid.value,
            builder_index: parent_bid.builder_index,
        };
        state.builder_pending_withdrawals.push(withdrawal);
    }

    for request in &requests.deposits {
        process_deposit_request(state, request);
    }
    for request in &requests.withdrawals {
        process_withdrawal_request(config, state, request)?;
    }
    for request in &requests.consolidations {
        process_consolidation_request(config, state, request)?;
    }
    for request in &requests.builder_deposits {
        process_builder_deposit_request(config, bls, state, request)?;
    }
    for request in &requests.builder_exits {
        process_builder_exit_request(config, state, request)?;
    }
    if state.is_pq() {
        // [Modified in PQ:EIP8530] The registration requests are no longer processed.
        // [New in PQ:EIP8205]
        for request in requests.validator_preregistrations.iter().flatten() {
            preregistration::process_validator_preregistration_request(state, request);
        }
        for request in requests.builder_preregistrations.iter().flatten() {
            preregistration::process_builder_preregistration_request(state, request);
        }
        // [New in PQ:EIP8531]
        for request in requests.voluntary_exits.iter().flatten() {
            process_voluntary_exit_request(config, state, request)?;
        }
    } else {
        // [New in Heze:EIP8483]
        for request in requests.validator_pq_registrations.iter().flatten() {
            process_validator_pq_registration_request(state, request);
        }
        for request in requests.builder_pq_registrations.iter().flatten() {
            process_builder_pq_registration_request(state, request);
        }
    }

    let _ = state
        .execution_payload_availability
        .set(at(parent_slot.0 % SLOTS_PER_HISTORICAL_ROOT), true);
    state.latest_block_hash = state.latest_execution_payload_bid.block_hash;
    Ok(())
}

/// `process_deposit_request` (Fulu form).
pub fn process_deposit_request(state: &mut BeaconState, request: &DepositRequest) {
    // [New in PQ:EIP8205] A deposit for a preregistered key must name the credentials
    // and the VRF root it was preregistered with, and uses the preregistration up.
    if state.is_pq() {
        let pubkey = xmss_pubkey(&xmss::deposit_key(state, &request.pubkey));
        if let Some(preregistration) =
            preregistration::validator_preregistration(state, &pubkey, false)
        {
            if request.withdrawal_credentials != preregistration.withdrawal_credentials
                || request.signature[..40] != preregistration.vrf_root
            {
                return;
            }
            preregistration::validator_preregistration(state, &pubkey, true);
        }
    }
    state.pending_deposits.push(PendingDeposit {
        pubkey: request.pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        amount: request.amount,
        signature: request.signature,
        slot: state.slot,
    });
}

/// `settle_builder_payment`.
fn settle_builder_payment(state: &mut BeaconState, payment_index: usize) {
    let payment = state.builder_pending_payments[payment_index];
    if payment.withdrawal.amount > 0 {
        state.builder_pending_withdrawals.push(payment.withdrawal);
    }
    state
        .builder_pending_payments
        .edit(|payments| payments[payment_index] = BuilderPendingPayment::default());
}

/// `process_withdrawal_request`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_withdrawal_request(
    config: &ChainConfig,
    state: &mut BeaconState,
    request: &WithdrawalRequest,
) -> Result<(), Invalid> {
    let amount = request.amount;
    let is_full_exit = amount == 0;
    if state.pending_partial_withdrawals.len() == helpers::PENDING_PARTIAL_WITHDRAWALS_LIMIT
        && !is_full_exit
    {
        return Ok(());
    }
    let Some(index) = helpers::validator_index(state, &request.validator_pubkey) else {
        return Ok(());
    };
    let validator = helpers::validator(state, index)?;
    let current_epoch = helpers::current_epoch(state);
    if !(helpers::has_execution_credential(validator)
        && helpers::credential_address(&validator.withdrawal_credentials) == request.source_address)
        || !helpers::is_active(validator, current_epoch)
        || validator.exit_epoch != FAR_FUTURE_EPOCH
        || current_epoch < validator.activation_epoch + config.shard_committee_period
    {
        return Ok(());
    }

    let pending = helpers::pending_balance_to_withdraw(state, index);
    if is_full_exit {
        if pending == 0 {
            helpers::initiate_validator_exit(config, state, index)?;
        }
        return Ok(());
    }

    let balance = state.balances[at(index)];
    if helpers::has_compounding_credential(validator)
        && validator.effective_balance >= MIN_ACTIVATION_BALANCE
        && balance > MIN_ACTIVATION_BALANCE + pending
    {
        let to_withdraw = (balance - MIN_ACTIVATION_BALANCE - pending).min(amount);
        let exit_epoch = helpers::compute_exit_epoch_and_update_churn(config, state, to_withdraw)?;
        state
            .pending_partial_withdrawals
            .push(PendingPartialWithdrawal {
                validator_index: ValidatorIndex(index),
                amount: to_withdraw,
                withdrawable_epoch: exit_epoch + config.min_validator_withdrawability_delay,
            });
    }
    Ok(())
}

/// `process_consolidation_request`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_consolidation_request(
    config: &ChainConfig,
    state: &mut BeaconState,
    request: &ConsolidationRequest,
) -> Result<(), Invalid> {
    let current_epoch = helpers::current_epoch(state);
    let source_index = helpers::validator_index(state, &request.source_pubkey);

    // `is_valid_switch_to_compounding_request`.
    if request.source_pubkey == request.target_pubkey {
        if let Some(index) = source_index {
            let source = helpers::validator(state, index)?;
            if helpers::credential_address(&source.withdrawal_credentials) == request.source_address
                && helpers::has_eth1_credential(source)
                && helpers::is_active(source, current_epoch)
                && source.exit_epoch == FAR_FUTURE_EPOCH
            {
                // `switch_to_compounding_validator`.
                state.validators.edit(|validators| {
                    validators[at(index)].withdrawal_credentials[0] =
                        helpers::COMPOUNDING_WITHDRAWAL_PREFIX;
                });
                helpers::queue_excess_active_balance(state, index)?;
            }
        }
        return Ok(());
    }

    if state.pending_consolidations.len() == helpers::PENDING_CONSOLIDATIONS_LIMIT
        || helpers::consolidation_churn_limit(config, state) <= MIN_ACTIVATION_BALANCE
    {
        return Ok(());
    }
    let (Some(source_index), Some(target_index)) = (
        source_index,
        helpers::validator_index(state, &request.target_pubkey),
    ) else {
        return Ok(());
    };
    let source = helpers::validator(state, source_index)?;
    let target = helpers::validator(state, target_index)?;
    if !(helpers::has_execution_credential(source)
        && helpers::credential_address(&source.withdrawal_credentials) == request.source_address)
        || !helpers::has_compounding_credential(target)
        || !helpers::is_active(source, current_epoch)
        || !helpers::is_active(target, current_epoch)
        || source.exit_epoch != FAR_FUTURE_EPOCH
        || target.exit_epoch != FAR_FUTURE_EPOCH
        || current_epoch < source.activation_epoch + config.shard_committee_period
        || helpers::pending_balance_to_withdraw(state, source_index) > 0
    {
        return Ok(());
    }

    // `initiate_validator_consolidation`.
    let effective_balance = source.effective_balance;
    let exit_epoch =
        helpers::compute_consolidation_epoch_and_update_churn(config, state, effective_balance)?;
    state.validators.edit(|validators| {
        validators[at(source_index)].exit_epoch = exit_epoch;
        validators[at(source_index)].withdrawable_epoch =
            exit_epoch + config.min_validator_withdrawability_delay;
    });
    state.pending_consolidations.push(PendingConsolidation {
        source_index: ValidatorIndex(source_index),
        target_index: ValidatorIndex(target_index),
    });
    // [New in Heze:EIP8483]
    remove_validator_pq_registration(state, source_index);
    Ok(())
}

fn builder_index(state: &BeaconState, pubkey: &[u8; 48]) -> Option<usize> {
    state
        .builders
        .iter()
        .position(|builder| &builder.pubkey == pubkey)
}

/// `process_builder_deposit_request`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_builder_deposit_request(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    request: &BuilderDepositRequest,
) -> Result<(), Invalid> {
    if request.withdrawal_credentials[0] != helpers::BUILDER_WITHDRAWAL_PREFIX {
        return Ok(());
    }
    let current_epoch = helpers::current_epoch(state);
    // [New in PQ:EIP8530] The key the deposit is for, and [New in PQ:EIP8205] the
    // preregistration it must agree with and uses up.
    let pubkey = xmss::deposit_key(state, &request.pubkey);
    if state.is_pq() {
        let key = xmss_pubkey(&pubkey);
        if let Some(preregistration) = preregistration::builder_preregistration(state, &key, false)
        {
            if request.withdrawal_credentials != preregistration.withdrawal_credentials {
                return Ok(());
            }
            preregistration::builder_preregistration(state, &key, true);
        }
    }
    if let Some(index) = builder_index(state, &pubkey) {
        return state.builders.edit(|builders| {
            let builder = &mut builders[index];
            // An exited and swept builder that is topped up waits out the delay again.
            if builder.withdrawable_epoch != FAR_FUTURE_EPOCH && builder.balance == 0 {
                builder.withdrawable_epoch =
                    current_epoch + config.min_builder_withdrawability_delay;
            }
            builder.balance = builder
                .balance
                .checked_add(request.amount)
                .ok_or(Invalid("a builder balance overflowed"))?;
            Ok(())
        });
    }
    // [Modified in PQ:EIP8530] A deposit carries no signature, so none is verified.
    if !state.is_pq()
        && !is_valid_deposit_signature(
            config,
            bls,
            helpers::DOMAIN_BUILDER_DEPOSIT,
            &request.pubkey,
            &request.withdrawal_credentials,
            request.amount,
            &request.signature,
        )
    {
        return Ok(());
    }
    // `add_builder_to_registry`: reuse the first exited and swept slot, else append.
    let builder = Builder {
        pubkey,
        version: helpers::PAYLOAD_BUILDER_VERSION,
        execution_address: helpers::credential_address(&request.withdrawal_credentials),
        balance: request.amount,
        deposit_epoch: current_epoch,
        // [New in PQ:EIP8530] Nobody can sign for the key derived from a BLS key: its
        // builder is exited at once (`initiate_builder_exit`).
        withdrawable_epoch: if pubkey == request.pubkey {
            FAR_FUTURE_EPOCH
        } else {
            current_epoch + config.min_builder_withdrawability_delay
        },
    };
    state.builders.edit(|builders| {
        let reusable = builders.iter().position(|existing| {
            existing.withdrawable_epoch <= current_epoch && existing.balance == 0
        });
        match reusable {
            Some(index) => builders[index] = builder,
            None => builders.push(builder),
        }
    });
    Ok(())
}

/// `process_builder_exit_request`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_builder_exit_request(
    config: &ChainConfig,
    state: &mut BeaconState,
    request: &BuilderExitRequest,
) -> Result<(), Invalid> {
    // [Modified in PQ:EIP8530] The builder is named by the last 40 bytes of the key.
    let pubkey = if state.is_pq() {
        deposit_pubkey(&xmss_pubkey(&request.pubkey))
    } else {
        request.pubkey
    };
    let Some(index) = builder_index(state, &pubkey) else {
        return Ok(());
    };
    if !helpers::is_active_builder(state, index as u64)?
        || state.builders[index].execution_address != request.source_address
        || helpers::pending_balance_to_withdraw_for_builder(state, index as u64) != 0
    {
        return Ok(());
    }
    // `initiate_builder_exit`.
    let withdrawable_epoch =
        helpers::current_epoch(state) + config.min_builder_withdrawability_delay;
    state
        .builders
        .edit(|builders| builders[index].withdrawable_epoch = withdrawable_epoch);
    // [New in Heze:EIP8483]
    remove_builder_pq_registration(state, &request.pubkey);
    Ok(())
}

// --- Header, randao, eth1 ------------------------------------------------------------------

/// `process_block_header`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_block_header(state: &mut BeaconState, block: &BeaconBlock) -> Result<(), Invalid> {
    ensure!(
        block.slot == state.slot,
        "the block is not for the state's slot"
    );
    ensure!(
        block.slot > state.latest_block_header.slot,
        "the block is not newer than the latest block"
    );
    ensure!(
        block.proposer_index.0 == helpers::beacon_proposer_index(state),
        "the block's proposer is not the slot's proposer"
    );
    ensure!(
        block.parent_root == helpers::root(&state.latest_block_header),
        "the block's parent is not the latest block"
    );
    state.latest_block_header = BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: ZERO_HASH,
        body_root: helpers::root(&block.body),
    };
    ensure!(
        !helpers::validator(state, block.proposer_index.0)?.slashed,
        "the proposer is slashed"
    );
    Ok(())
}

fn process_randao(
    bls: &impl Bls,
    state: &mut BeaconState,
    body: &BeaconBlockBody,
) -> Result<(), Invalid> {
    let epoch = helpers::current_epoch(state);
    // [Modified in PQ:EIP8530] The reveal is the proposer's VRF proof for the slot, and
    // the secret it reveals replaces the mix together with the previous one.
    if state.is_pq() {
        let reveal = body
            .vrf_reveal
            .as_ref()
            .ok_or(Invalid("the block has no VRF reveal"))?;
        ensure!(
            vrf::is_valid_vrf_proof(
                state,
                helpers::beacon_proposer_index(state),
                state.slot,
                reveal
            ),
            "the RANDAO reveal is invalid"
        );
        let mut domain = [0u8; 4];
        domain[0] = helpers::DOMAIN_RANDAO;
        let mix = helpers::sha256(&[&helpers::randao_mix(state, epoch), &reveal[0], &domain]);
        state.randao_mixes.edit(|mixes| {
            mixes[at(epoch % helpers::EPOCHS_PER_HISTORICAL_VECTOR)] = mix;
        });
        return Ok(());
    }
    let proposer = helpers::validator(state, helpers::beacon_proposer_index(state))?;
    let domain = helpers::domain(state, helpers::DOMAIN_RANDAO, epoch);
    ensure!(
        bls.verify(
            &proposer.pubkey,
            &helpers::signing_root(&epoch, domain),
            &body.randao_reveal
        ),
        "the RANDAO reveal is invalid"
    );
    let reveal_hash = helpers::sha256(&[&body.randao_reveal]);
    let mut mix = helpers::randao_mix(state, epoch);
    for (byte, reveal_byte) in mix.iter_mut().zip(reveal_hash) {
        *byte ^= reveal_byte;
    }
    state.randao_mixes.edit(|mixes| {
        mixes[at(epoch % helpers::EPOCHS_PER_HISTORICAL_VECTOR)] = mix;
    });
    Ok(())
}

fn process_eth1_data(state: &mut BeaconState, body: &BeaconBlockBody) -> Result<(), Invalid> {
    state
        .eth1_data_votes
        .push(body.eth1_data)
        .map_err(|_| Invalid("the eth1 data votes list is full"))?;
    let votes = state
        .eth1_data_votes
        .iter()
        .filter(|vote| **vote == body.eth1_data)
        .count() as u64;
    if votes * 2 > helpers::EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH {
        state.eth1_data = body.eth1_data;
    }
    Ok(())
}

// --- Withdrawals ---------------------------------------------------------------------------

/// What `get_expected_withdrawals` returns.
struct ExpectedWithdrawals {
    withdrawals: Vec<Withdrawal>,
    processed_builder_withdrawals: usize,
    processed_partial_withdrawals: usize,
    processed_builders_sweep: usize,
}

/// The sum already withdrawn from `validator_index` by `withdrawals`.
fn withdrawn(withdrawals: &[Withdrawal], validator_index: u64) -> u64 {
    withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.validator_index.0 == validator_index)
        .map(|withdrawal| withdrawal.amount)
        .sum()
}

/// `get_expected_withdrawals`: builder payments, pending partials, the builders sweep, then
/// the validators sweep.
fn expected_withdrawals(state: &BeaconState) -> Result<ExpectedWithdrawals, Invalid> {
    let epoch = helpers::current_epoch(state);
    let mut index = state.next_withdrawal_index;
    let mut withdrawals: Vec<Withdrawal> = Vec::new();
    let reserved_limit = MAX_WITHDRAWALS_PER_PAYLOAD - 1;
    let mut push = |withdrawals: &mut Vec<Withdrawal>, validator_index, address, amount| {
        withdrawals.push(Withdrawal {
            index,
            validator_index: ValidatorIndex(validator_index),
            address,
            amount,
        });
        index += 1;
    };

    // `get_builder_withdrawals`.
    let mut processed_builder_withdrawals = 0;
    for withdrawal in &state.builder_pending_withdrawals {
        if withdrawals.len() >= reserved_limit {
            break;
        }
        push(
            &mut withdrawals,
            withdrawal.builder_index | BUILDER_INDEX_FLAG,
            withdrawal.fee_recipient,
            withdrawal.amount,
        );
        processed_builder_withdrawals += 1;
    }

    // `get_pending_partial_withdrawals`.
    let partials_limit = (withdrawals.len() + helpers::MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP)
        .min(reserved_limit);
    let mut processed_partial_withdrawals = 0;
    for withdrawal in &state.pending_partial_withdrawals {
        if withdrawal.withdrawable_epoch > epoch || withdrawals.len() >= partials_limit {
            break;
        }
        let validator_index = withdrawal.validator_index.0;
        let validator = helpers::validator(state, validator_index)?;
        let balance = state.balances[at(validator_index)]
            .checked_sub(withdrawn(&withdrawals, validator_index))
            .ok_or(Invalid("withdrawals exceed a validator's balance"))?;
        if validator.exit_epoch == FAR_FUTURE_EPOCH
            && validator.effective_balance >= MIN_ACTIVATION_BALANCE
            && balance > MIN_ACTIVATION_BALANCE
        {
            push(
                &mut withdrawals,
                validator_index,
                helpers::credential_address(&validator.withdrawal_credentials),
                (balance - MIN_ACTIVATION_BALANCE).min(withdrawal.amount),
            );
        }
        processed_partial_withdrawals += 1;
    }

    // `get_builders_sweep_withdrawals`.
    let mut processed_builders_sweep = 0;
    let builders = state.builders.len();
    let mut builder_index = at(state.next_withdrawal_builder_index);
    for _ in 0..builders.min(helpers::MAX_BUILDERS_PER_WITHDRAWALS_SWEEP) {
        if withdrawals.len() >= reserved_limit {
            break;
        }
        let builder = state
            .builders
            .get(builder_index)
            .ok_or(Invalid("the builders sweep index is out of range"))?;
        let as_validator = builder_index as u64 | BUILDER_INDEX_FLAG;
        let balance = builder
            .balance
            .saturating_sub(withdrawn(&withdrawals, as_validator));
        if builder.withdrawable_epoch <= epoch && balance > 0 {
            push(
                &mut withdrawals,
                as_validator,
                builder.execution_address,
                balance,
            );
        }
        builder_index = (builder_index + 1) % builders;
        processed_builders_sweep += 1;
    }

    // `get_validators_sweep_withdrawals`.
    let validators = state.validators.len() as u64;
    let mut validator_index = state.next_withdrawal_validator_index.0;
    for _ in 0..validators.min(helpers::MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP) {
        if withdrawals.len() >= MAX_WITHDRAWALS_PER_PAYLOAD {
            break;
        }
        let validator = helpers::validator(state, validator_index)?;
        let balance = state.balances[at(validator_index)]
            .checked_sub(withdrawn(&withdrawals, validator_index))
            .ok_or(Invalid("withdrawals exceed a validator's balance"))?;
        let address = helpers::credential_address(&validator.withdrawal_credentials);
        let max_effective_balance = helpers::max_effective_balance(validator);
        if helpers::has_execution_credential(validator)
            && validator.withdrawable_epoch <= epoch
            && balance > 0
        {
            push(&mut withdrawals, validator_index, address, balance);
        } else if helpers::has_execution_credential(validator)
            && validator.effective_balance == max_effective_balance
            && balance > max_effective_balance
        {
            push(
                &mut withdrawals,
                validator_index,
                address,
                balance - max_effective_balance,
            );
        }
        validator_index = (validator_index + 1) % validators;
    }

    Ok(ExpectedWithdrawals {
        withdrawals,
        processed_builder_withdrawals,
        processed_partial_withdrawals,
        processed_builders_sweep,
    })
}

/// The withdrawals the payload of the block being built on `state` must pay out:
/// `prepare_execution_payload`'s choice between the withdrawals a full parent leaves due
/// and the ones an empty parent left unpaid. `state` has been advanced to the block's slot;
/// `parent_requests` is given when the block builds on its parent's payload.
pub(super) fn payload_withdrawals(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &BeaconState,
    parent_requests: Option<&ExecutionRequests>,
) -> Result<Vec<Withdrawal>, Invalid> {
    let Some(requests) = parent_requests else {
        return Ok(state.payload_expected_withdrawals.to_vec());
    };
    let mut state = state.clone();
    apply_parent_execution_payload(config, bls, &mut state, requests)?;
    Ok(expected_withdrawals(&state)?.withdrawals)
}

/// `process_withdrawals`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_withdrawals(state: &mut BeaconState) -> Result<(), Invalid> {
    // Nothing is withdrawn on top of an empty parent: its payload, which would have paid
    // the previous set out, never happened.
    if state.latest_block_hash != state.latest_execution_payload_bid.block_hash {
        return Ok(());
    }
    let expected = expected_withdrawals(state)?;
    let withdrawals = &expected.withdrawals;

    // `apply_withdrawals`.
    for withdrawal in withdrawals {
        let index = withdrawal.validator_index.0;
        if index & BUILDER_INDEX_FLAG != 0 {
            let builder_index = at(index & !BUILDER_INDEX_FLAG);
            ensure!(
                builder_index < state.builders.len(),
                "a withdrawal names a builder out of range"
            );
            state.builders.edit(|builders| {
                let builder = &mut builders[builder_index];
                builder.balance = builder.balance.saturating_sub(withdrawal.amount);
            });
        } else {
            helpers::decrease_balance(state, index, withdrawal.amount)?;
        }
    }

    if let Some(latest) = withdrawals.last() {
        state.next_withdrawal_index = latest.index + 1;
    }
    state.builder_pending_withdrawals = ProgressiveList::from(
        state.builder_pending_withdrawals[expected.processed_builder_withdrawals..].to_vec(),
    );
    state.pending_partial_withdrawals = ProgressiveList::from(
        state.pending_partial_withdrawals[expected.processed_partial_withdrawals..].to_vec(),
    );
    if !state.builders.is_empty() {
        state.next_withdrawal_builder_index = (state.next_withdrawal_builder_index
            + expected.processed_builders_sweep as u64)
            % state.builders.len() as u64;
    }
    let validators = state.validators.len() as u64;
    let next_validator_index = match withdrawals.last() {
        // A full set: the next sweep starts after the last validator withdrawn from.
        Some(latest) if withdrawals.len() == MAX_WITHDRAWALS_PER_PAYLOAD => {
            (latest.validator_index.0 + 1) % validators
        }
        _ => {
            (state.next_withdrawal_validator_index.0
                + helpers::MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP)
                % validators
        }
    };
    state.next_withdrawal_validator_index = ValidatorIndex(next_validator_index);
    state.payload_expected_withdrawals = expected.withdrawals.into();
    Ok(())
}

// --- Execution payload bid -----------------------------------------------------------------

/// `process_execution_payload_bid`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_execution_payload_bid(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    signed_bid: &SignedExecutionPayloadBid,
) -> Result<(), Invalid> {
    let bid = &signed_bid.message;
    let builder_index = bid.builder_index;
    let amount = bid.value;

    if builder_index == BUILDER_INDEX_SELF_BUILD {
        ensure!(amount == 0, "a self-built bid carries a value");
        // [Modified in PQ:EIP8530] `XMSSSignature()` where the point at infinity was.
        ensure!(
            if state.is_pq() {
                signed_bid.xmss_signature == Some(Default::default())
            } else {
                signed_bid.signature == helpers::G2_POINT_AT_INFINITY
                    && signed_bid.xmss_signature.is_none()
            },
            "a self-built bid carries a signature"
        );
    } else {
        ensure!(
            helpers::is_active_builder(state, builder_index)?,
            "the bid's builder is not active"
        );
        let builder = &state.builders[at(builder_index)];
        ensure!(
            builder.version == helpers::PAYLOAD_BUILDER_VERSION,
            "the bid's builder is not a payload builder"
        );
        // `can_builder_cover_bid`.
        let min_balance = helpers::MIN_DEPOSIT_AMOUNT
            + helpers::pending_balance_to_withdraw_for_builder(state, builder_index);
        ensure!(
            builder.balance >= min_balance && builder.balance - min_balance >= amount,
            "the builder cannot cover its bid"
        );
        let domain = helpers::domain(
            state,
            helpers::DOMAIN_BEACON_BUILDER,
            helpers::current_epoch(state),
        );
        ensure!(
            xmss::verify(
                bls,
                state,
                &builder.pubkey,
                &helpers::signing_root(bid, domain),
                &signed_bid.signature,
                signed_bid.xmss_signature.as_ref()
            ),
            "the bid's signature is invalid"
        );
    }

    let epoch = helpers::current_epoch(state);
    ensure!(
        bid.blob_kzg_commitments.len() as u64 <= config.max_blobs_per_block(epoch),
        "the bid commits to too many blobs"
    );
    ensure!(
        bid.slot == state.slot && state.slot.0 > 0,
        "the bid is not for this slot"
    );
    ensure!(
        bid.parent_block_hash == state.latest_block_hash,
        "the bid does not build on the latest execution block"
    );
    ensure!(
        bid.block_hash != bid.parent_block_hash,
        "the bid's block hash is its parent's"
    );
    ensure!(
        bid.parent_block_root == helpers::block_root_at_slot(state, Slot(state.slot.0 - 1))?,
        "the bid does not build on the parent beacon block"
    );
    ensure!(
        bid.prev_randao == helpers::randao_mix(state, epoch),
        "the bid's randao is not the state's"
    );

    if amount > 0 {
        let payment = BuilderPendingPayment {
            weight: 0,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient: bid.fee_recipient,
                amount,
                builder_index,
            },
            proposer_index: ValidatorIndex(helpers::beacon_proposer_index(state)),
        };
        let index = at(SLOTS_PER_EPOCH + bid.slot.0 % SLOTS_PER_EPOCH);
        state
            .builder_pending_payments
            .edit(|payments| payments[index] = payment);
    }
    state.latest_execution_payload_bid = bid.clone();
    Ok(())
}

// --- Operations ----------------------------------------------------------------------------

fn process_operations(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    body: &BeaconBlockBody,
    parent_slot: Slot,
) -> Result<(), Invalid> {
    // How many of each operation a block may carry — no deposit at all — is the `LIMIT`
    // of its list's type (`verity_types::beacon::limit`): a body that arrived was held
    // to it when it was decoded.

    for slashing in &body.proposer_slashings {
        process_proposer_slashing(config, bls, state, slashing)?;
    }
    for slashing in &body.attester_slashings {
        process_attester_slashing(config, bls, state, slashing)?;
    }
    // The committees of an epoch do not change within a block: a slashing moves exit epochs
    // only into the future, and seeds read mixes the block cannot touch.
    let mut committees: Vec<Committees> = Vec::with_capacity(2);
    for attestation in &body.attestations {
        process_attestation(
            config,
            bls,
            state,
            attestation,
            parent_slot,
            &mut committees,
        )?;
    }
    // [Modified in PQ:EIP8530:EIP8531] One proof for the signatures of every attestation
    // (`process_stark`), and no exit, credential change or payload attestation: the
    // body has none.
    if state.is_pq() {
        ensure!(
            body.attestations.len() <= verity_types::beacon::preset::MAX_ATTESTATIONS_PQ,
            "the block carries too many attestations"
        );
        let proof = body
            .proof
            .as_ref()
            .ok_or(Invalid("the block has no proof"))?;
        // A STARK cannot prove an empty set of claims.
        if body.attestations.is_empty() {
            ensure!(proof.is_empty(), "a proof accompanies no attestation");
            return Ok(());
        }
        let mut statements = Vec::new();
        for attestation in &body.attestations {
            let committees = committees_of(
                &mut committees,
                config,
                state,
                attestation.data.target.epoch,
            );
            statements.extend(xmss::attestation_statements(state, committees, attestation));
        }
        ensure!(
            bls.stark_verify_aggregates(&statements, proof),
            "the block's proof of its attestations is invalid"
        );
        return Ok(());
    }
    for exit in &body.voluntary_exits {
        process_voluntary_exit(config, bls, state, exit)?;
    }
    for change in &body.bls_to_execution_changes {
        process_bls_to_execution_change(config, bls, state, change)?;
    }
    for attestation in &body.payload_attestations {
        process_payload_attestation(bls, state, attestation)?;
    }
    Ok(())
}

/// `process_proposer_slashing`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_proposer_slashing(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    slashing: &ProposerSlashing,
) -> Result<(), Invalid> {
    let header_1 = &slashing.signed_header_1.message;
    let header_2 = &slashing.signed_header_2.message;
    ensure!(
        header_1.slot == header_2.slot
            && header_1.proposer_index == header_2.proposer_index
            && header_1 != header_2,
        "the proposer slashing's headers do not conflict"
    );
    let proposer = helpers::validator(state, header_1.proposer_index.0)?;
    ensure!(
        helpers::is_slashable(proposer, helpers::current_epoch(state)),
        "the proposer is not slashable"
    );
    for signed in [&slashing.signed_header_1, &slashing.signed_header_2] {
        let domain = helpers::domain(
            state,
            helpers::DOMAIN_BEACON_PROPOSER,
            helpers::epoch_at(signed.message.slot),
        );
        ensure!(
            xmss::verify(
                bls,
                state,
                &proposer.pubkey,
                &helpers::signing_root(&signed.message, domain),
                &signed.signature,
                signed.xmss_signature.as_ref()
            ),
            "a proposer slashing's header signature is invalid"
        );
    }
    helpers::slash_validator(config, state, header_1.proposer_index.0)
}

/// `is_valid_indexed_attestation`.
pub(super) fn is_valid_indexed_attestation(
    bls: &impl Bls,
    state: &BeaconState,
    indices: &[u64],
    data: &AttestationData,
    signature: &[u8; 96],
    proof: Option<&[u8]>,
) -> bool {
    // [Modified in PQ:EIP8530] `AttestingIndices.LIMIT` counts PQ's committees.
    let committees = if state.is_pq() {
        verity_types::beacon::preset::MAX_COMMITTEES_PER_SLOT_PQ as u64
    } else {
        helpers::MAX_COMMITTEES_PER_SLOT
    };
    if indices.is_empty()
        || indices.len() as u64 > helpers::MAX_VALIDATORS_PER_COMMITTEE * committees
        || !indices.windows(2).all(|pair| pair[0] < pair[1])
    {
        return false;
    }
    let Some(pubkeys) = indices
        .iter()
        .map(|index| {
            state
                .validators
                .get(at(*index))
                .map(|validator| validator.pubkey)
        })
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let domain = helpers::domain(state, helpers::DOMAIN_BEACON_ATTESTER, data.target.epoch);
    let signing_root = helpers::signing_root(data, domain);
    // [Modified in PQ:EIP8530] A STARK proof of the attesters' signatures.
    match (state.is_pq(), proof) {
        (true, Some(proof)) => bls.stark_verify_aggregates(
            &[xmss::XmssAggregateStatement {
                pubkeys: pubkeys.iter().map(xmss_pubkey).collect(),
                message: xmss::message(&signing_root),
            }],
            proof,
        ),
        (false, None) => bls.fast_aggregate_verify(&pubkeys, &signing_root, signature),
        _ => false,
    }
}

fn indexed(attestation: &IndexedAttestation) -> Vec<u64> {
    attestation
        .attesting_indices
        .iter()
        .map(|index| index.0)
        .collect()
}

/// `process_attester_slashing`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_attester_slashing(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    slashing: &AttesterSlashing,
) -> Result<(), Invalid> {
    let data_1 = &slashing.attestation_1.data;
    let data_2 = &slashing.attestation_2.data;
    ensure!(
        (data_1 != data_2 && data_1.target.epoch == data_2.target.epoch)
            || (data_1.source.epoch < data_2.source.epoch
                && data_2.target.epoch < data_1.target.epoch),
        "the attester slashing's attestations are not slashable"
    );
    let indices_1 = indexed(&slashing.attestation_1);
    let indices_2 = indexed(&slashing.attestation_2);
    ensure!(
        is_valid_indexed_attestation(
            bls,
            state,
            &indices_1,
            data_1,
            &slashing.attestation_1.signature,
            slashing.attestation_1.proof.as_deref()
        ) && is_valid_indexed_attestation(
            bls,
            state,
            &indices_2,
            data_2,
            &slashing.attestation_2.signature,
            slashing.attestation_2.proof.as_deref()
        ),
        "an attester slashing's attestation is invalid"
    );
    let mut slashed_any = false;
    // Both lists are sorted, so the intersection comes out sorted too.
    for index in indices_1
        .iter()
        .filter(|index| indices_2.binary_search(index).is_ok())
    {
        if helpers::is_slashable(
            helpers::validator(state, *index)?,
            helpers::current_epoch(state),
        ) {
            helpers::slash_validator(config, state, *index)?;
            slashed_any = true;
        }
    }
    ensure!(slashed_any, "the attester slashing slashes nobody");
    Ok(())
}

/// The committees of `epoch`, computed on first use.
fn committees_of<'a>(
    cache: &'a mut Vec<Committees>,
    config: &ChainConfig,
    state: &BeaconState,
    epoch: u64,
) -> &'a Committees {
    let position = match cache
        .iter()
        .position(|committees| committees.epoch == epoch)
    {
        Some(position) => position,
        None => {
            cache.push(Committees::new(config, state, epoch));
            cache.len() - 1
        }
    };
    &cache[position]
}

/// `get_attesting_indices`, with the shape checks `process_attestation` makes on the way:
/// every named committee exists and contributes at least one attester, and the bitfield is
/// exactly as long as the committees together. Sorted and unique.
pub fn attesting_indices(
    committees: &Committees,
    attestation: &Attestation,
) -> Result<Vec<u64>, Invalid> {
    let slot = attestation.data.slot;
    let mut attesters = Vec::new();
    let mut offset = 0usize;
    for committee_index in 0..helpers::MAX_COMMITTEES_PER_SLOT {
        if attestation.committee_bits.get(at(committee_index)) != Some(true) {
            continue;
        }
        ensure!(
            committee_index < committees.per_slot,
            "the attestation names a committee that does not exist"
        );
        let committee = committees.committee(slot, committee_index);
        let before = attesters.len();
        for (position, validator_index) in committee.iter().enumerate() {
            if attestation.aggregation_bits.get(offset + position) == Some(true) {
                attesters.push(*validator_index);
            }
        }
        ensure!(
            attesters.len() > before,
            "a committee contributes no attester"
        );
        offset += committee.len();
    }
    ensure!(
        attestation.aggregation_bits.len() == offset,
        "the aggregation bits do not match the committees' size"
    );
    attesters.sort_unstable();
    attesters.dedup();
    Ok(attesters)
}

/// `is_attestation_same_slot`.
fn is_attestation_same_slot(state: &BeaconState, data: &AttestationData) -> Result<bool, Invalid> {
    if data.slot.0 == 0 {
        return Ok(true);
    }
    let slot_root = helpers::block_root_at_slot(state, data.slot)?;
    let previous_root = helpers::block_root_at_slot(state, Slot(data.slot.0 - 1))?;
    Ok(data.beacon_block_root == slot_root && data.beacon_block_root != previous_root)
}

/// `process_attestation`. Every check precedes the first write, so a refused attestation
/// leaves `state` as it was — which is what lets a proposer try candidates one by one.
/// Returns whether it set a participation flag that was not set: an attestation that sets
/// none changes nothing, whoever carries it.
pub fn process_attestation(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    attestation: &Attestation,
    parent_slot: Slot,
    cache: &mut Vec<Committees>,
) -> Result<bool, Invalid> {
    let data = &attestation.data;
    let current_epoch = helpers::current_epoch(state);
    let is_current = data.target.epoch == current_epoch;
    ensure!(
        is_current || data.target.epoch == helpers::previous_epoch(state),
        "the attestation's target is neither the current nor the previous epoch"
    );
    ensure!(
        data.target.epoch == helpers::epoch_at(data.slot),
        "the attestation's target epoch is not its slot's"
    );
    // [Modified in PQ:EIP8530] `MIN_ATTESTATION_INCLUSION_DELAY_PQ`: aggregation takes a
    // slot of its own.
    let min_inclusion_delay = if state.is_pq() {
        MIN_ATTESTATION_INCLUSION_DELAY_PQ
    } else {
        helpers::MIN_ATTESTATION_INCLUSION_DELAY
    };
    ensure!(
        data.slot.0 + min_inclusion_delay <= state.slot.0,
        "the attestation is included too early"
    );
    ensure!(
        data.index < 2,
        "the attestation's payload index is not 0 or 1"
    );

    let attesters = attesting_indices(
        committees_of(cache, config, state, data.target.epoch),
        attestation,
    )?;

    // `get_attestation_participation_flag_indices`.
    let justified = if is_current {
        state.current_justified_checkpoint
    } else {
        state.previous_justified_checkpoint
    };
    ensure!(
        data.source == justified,
        "the attestation's source is not justified"
    );
    let matching_target = data.target.root == helpers::block_root(state, data.target.epoch)?;
    let same_slot = is_attestation_same_slot(state, data)?;
    let payload_matches = if same_slot {
        ensure!(data.index == 0, "a same-slot attestation signals a payload");
        true
    } else {
        // [Modified in PQ:EIP8530] With a delay of two slots the block voted for may be
        // the grandparent: its payload's availability is looked up at its own slot.
        let block_slot = if state.is_pq() {
            latest_block_slot(state, data.slot, parent_slot)?
        } else {
            parent_slot
        };
        let available = state
            .execution_payload_availability
            .get(at(block_slot.0 % SLOTS_PER_HISTORICAL_ROOT))
            .unwrap_or(false);
        data.index == u64::from(available)
    };
    let matching_head = matching_target
        && data.beacon_block_root == helpers::block_root_at_slot(state, data.slot)?
        && payload_matches;
    let inclusion_delay = state.slot.0 - data.slot.0;
    let flags = [
        inclusion_delay <= SLOTS_PER_EPOCH.isqrt(),
        matching_target,
        matching_head && inclusion_delay == min_inclusion_delay,
    ];

    // [Modified in PQ:EIP8530] An attestation carries no signature: the block's proof
    // covers them all (`process_operations`).
    ensure!(
        state.is_pq()
            || is_valid_indexed_attestation(
                bls,
                state,
                &attesters,
                data,
                &attestation.signature,
                None
            ),
        "the attestation's signature is invalid"
    );

    let payment_index = if is_current {
        at(SLOTS_PER_EPOCH + data.slot.0 % SLOTS_PER_EPOCH)
    } else {
        at(data.slot.0 % SLOTS_PER_EPOCH)
    };
    let mut payment = state.builder_pending_payments[payment_index];
    let per_increment = helpers::base_reward_per_increment(helpers::total_active_balance(state));
    let mut proposer_reward_numerator = 0u64;
    let mut set_any = false;
    let mut participation = if is_current {
        core::mem::take(&mut state.current_epoch_participation)
    } else {
        core::mem::take(&mut state.previous_epoch_participation)
    }
    .into_inner();
    for index in &attesters {
        let effective_balance = state.validators[at(*index)].effective_balance;
        let base_reward = effective_balance / EFFECTIVE_BALANCE_INCREMENT * per_increment;
        let entry = &mut participation[at(*index)];
        let had_no_participation = *entry == 0;
        let mut will_set_new_flag = false;
        for (flag_index, weight) in helpers::PARTICIPATION_FLAG_WEIGHTS.iter().enumerate() {
            if flags[flag_index] && *entry & (1 << flag_index) == 0 {
                *entry |= 1 << flag_index;
                proposer_reward_numerator += base_reward * weight;
                will_set_new_flag = true;
            }
        }
        set_any |= will_set_new_flag;
        if will_set_new_flag && had_no_participation && same_slot && payment.withdrawal.amount > 0 {
            payment.weight += effective_balance;
        }
    }
    if is_current {
        state.current_epoch_participation = ProgressiveList::from(participation);
    } else {
        state.previous_epoch_participation = ProgressiveList::from(participation);
    }

    let denominator = (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
    helpers::increase_balance(
        state,
        helpers::beacon_proposer_index(state),
        proposer_reward_numerator / denominator,
    )?;
    state
        .builder_pending_payments
        .edit(|payments| payments[payment_index] = payment);
    Ok(set_any)
}

/// `process_voluntary_exit`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_voluntary_exit(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    signed_exit: &SignedVoluntaryExit,
) -> Result<(), Invalid> {
    let exit = &signed_exit.message;
    let index = exit.validator_index.0;
    let validator = helpers::validator(state, index)?;
    let current_epoch = helpers::current_epoch(state);
    ensure!(
        helpers::is_active(validator, current_epoch)
            && validator.exit_epoch == FAR_FUTURE_EPOCH
            && current_epoch >= exit.epoch
            && current_epoch >= validator.activation_epoch + config.shard_committee_period
            && helpers::pending_balance_to_withdraw(state, index) == 0,
        "the validator may not exit"
    );
    let domain = helpers::compute_domain(
        helpers::DOMAIN_VOLUNTARY_EXIT,
        config.capella_fork_version,
        state.genesis_validators_root,
    );
    ensure!(
        bls.verify(
            &validator.pubkey,
            &helpers::signing_root(exit, domain),
            &signed_exit.signature
        ),
        "the voluntary exit's signature is invalid"
    );
    helpers::initiate_validator_exit(config, state, index)
}

/// `process_bls_to_execution_change`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_bls_to_execution_change(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    signed_change: &SignedBlsToExecutionChange,
) -> Result<(), Invalid> {
    let change = &signed_change.message;
    let index = change.validator_index.0;
    let validator = helpers::validator(state, index)?;
    let key_hash = helpers::sha256(&[&change.from_bls_pubkey]);
    ensure!(
        validator.withdrawal_credentials[0] == helpers::BLS_WITHDRAWAL_PREFIX
            && validator.withdrawal_credentials[1..] == key_hash[1..],
        "the credential change does not match the validator's BLS credentials"
    );
    let domain = helpers::compute_domain(
        helpers::DOMAIN_BLS_TO_EXECUTION_CHANGE,
        config.genesis_fork_version,
        state.genesis_validators_root,
    );
    ensure!(
        bls.verify(
            &change.from_bls_pubkey,
            &helpers::signing_root(change, domain),
            &signed_change.signature
        ),
        "the credential change's signature is invalid"
    );
    let mut credentials = [0u8; 32];
    credentials[0] = helpers::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
    credentials[12..].copy_from_slice(&change.to_execution_address);
    state
        .validators
        .edit(|validators| validators[at(index)].withdrawal_credentials = credentials);
    Ok(())
}

/// `get_indexed_payload_attestation(...).attesting_indices`: the PTC members whose bit is
/// set, sorted. Duplicates stay, as a member can sit in the committee more than once.
pub fn payload_attesting_indices(
    state: &BeaconState,
    attestation: &PayloadAttestation,
) -> Result<Vec<u64>, Invalid> {
    let ptc = helpers::ptc(state, attestation.data.slot)?;
    let mut indices: Vec<u64> = ptc
        .iter()
        .enumerate()
        .filter(|(position, _)| attestation.aggregation_bits.get(*position) == Some(true))
        .map(|(_, validator_index)| validator_index.0)
        .collect();
    indices.sort_unstable();
    Ok(indices)
}

/// `process_payload_attestation`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_payload_attestation(
    bls: &impl Bls,
    state: &BeaconState,
    attestation: &PayloadAttestation,
) -> Result<(), Invalid> {
    let data = &attestation.data;
    ensure!(
        data.beacon_block_root == state.latest_block_header.parent_root,
        "the payload attestation is not for the parent block"
    );
    ensure!(
        data.slot.0 + 1 == state.slot.0,
        "the payload attestation is not for the previous slot"
    );
    // `is_valid_indexed_payload_attestation`.
    let indices = payload_attesting_indices(state, attestation)?;
    ensure!(
        !indices.is_empty(),
        "the payload attestation has no attester"
    );
    let pubkeys = indices
        .iter()
        .map(|index| helpers::validator(state, *index).map(|validator| validator.pubkey))
        .collect::<Result<Vec<_>, _>>()?;
    let domain = helpers::domain(
        state,
        helpers::DOMAIN_PTC_ATTESTER,
        helpers::epoch_at(data.slot),
    );
    ensure!(
        bls.fast_aggregate_verify(
            &pubkeys,
            &helpers::signing_root(data, domain),
            &attestation.signature
        ),
        "the payload attestation's signature is invalid"
    );
    Ok(())
}

/// `process_sync_aggregate`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_sync_aggregate(
    bls: &impl Bls,
    state: &mut BeaconState,
    aggregate: &SyncAggregate,
) -> Result<(), Invalid> {
    let committee = state.current_sync_committee.pubkeys.to_vec();
    let participates = |position: usize| aggregate.sync_committee_bits.get(position) == Some(true);
    // The specification subtracts the absent keys from the committee's aggregate when most
    // participate; summing the present ones gives the same key.
    let participants: Vec<[u8; 48]> = committee
        .iter()
        .enumerate()
        .filter(|(position, _)| participates(*position))
        .map(|(_, pubkey)| *pubkey)
        .collect();

    let previous_slot = Slot(state.slot.0.saturating_sub(1));
    let domain = helpers::domain(
        state,
        helpers::DOMAIN_SYNC_COMMITTEE,
        helpers::epoch_at(previous_slot),
    );
    let block_root = helpers::block_root_at_slot(state, previous_slot)?;
    let signing_root = helpers::signing_root(&block_root, domain);
    // `eth_fast_aggregate_verify`: nobody signing is valid with the point at infinity.
    let valid = if participants.is_empty() {
        aggregate.sync_committee_signature == helpers::G2_POINT_AT_INFINITY
    } else {
        bls.fast_aggregate_verify(
            &participants,
            &signing_root,
            &aggregate.sync_committee_signature,
        )
    };
    ensure!(valid, "the sync aggregate's signature is invalid");

    let total_active_balance = helpers::total_active_balance(state);
    let total_base_rewards = helpers::base_reward_per_increment(total_active_balance)
        * (total_active_balance / EFFECTIVE_BALANCE_INCREMENT);
    let max_participant_rewards =
        total_base_rewards * helpers::SYNC_REWARD_WEIGHT / WEIGHT_DENOMINATOR / SLOTS_PER_EPOCH;
    let participant_reward = max_participant_rewards / helpers::SYNC_COMMITTEE_SIZE;
    let proposer_reward =
        participant_reward * PROPOSER_WEIGHT / (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT);
    let proposer_index = helpers::beacon_proposer_index(state);

    for (position, pubkey) in committee.iter().enumerate() {
        let member = helpers::validator_index(state, pubkey)
            .ok_or(Invalid("a sync committee member is not a validator"))?;
        if participates(position) {
            helpers::increase_balance(state, member, participant_reward)?;
            helpers::increase_balance(state, proposer_index, proposer_reward)?;
        } else {
            helpers::decrease_balance(state, member, participant_reward)?;
        }
    }
    Ok(())
}

// --- Execution payload envelope ------------------------------------------------------------

/// `verify_execution_payload_envelope`, up to the execution engine.
///
/// `state` is the post-state of the block the envelope belongs to. Everything a consensus
/// client can establish alone is checked: the builder's signature, that this is the payload
/// the block's bid committed to, and that it pays out the withdrawals the state expects.
/// Whether the payload *executes* is the engine's answer, which this function does not ask
/// for — the caller is told the envelope is consistent, not that it is valid.
///
/// # Errors
///
/// [`Invalid`] naming the first check that failed.
pub fn verify_execution_payload_envelope(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &BeaconState,
    signed_envelope: &SignedExecutionPayloadEnvelope,
) -> Result<(), Invalid> {
    let envelope = &signed_envelope.message;
    let payload = &envelope.payload;

    // `verify_execution_payload_envelope_signature`.
    let pubkey = if envelope.builder_index == BUILDER_INDEX_SELF_BUILD {
        helpers::validator(state, state.latest_block_header.proposer_index.0)?.pubkey
    } else {
        state
            .builders
            .get(at(envelope.builder_index))
            .ok_or(Invalid("the envelope's builder is out of range"))?
            .pubkey
    };
    let domain = helpers::domain(
        state,
        helpers::DOMAIN_BEACON_BUILDER,
        helpers::current_epoch(state),
    );
    ensure!(
        xmss::verify(
            bls,
            state,
            &pubkey,
            &helpers::signing_root(envelope, domain),
            &signed_envelope.signature,
            signed_envelope.xmss_signature.as_ref()
        ),
        "the envelope's signature is invalid"
    );

    let mut header = state.latest_block_header;
    if header.state_root == ZERO_HASH {
        header.state_root = helpers::root(state);
    }
    ensure!(
        envelope.beacon_block_root == helpers::root(&header),
        "the envelope is not for this block"
    );
    ensure!(
        envelope.parent_beacon_block_root == state.latest_block_header.parent_root,
        "the envelope names the wrong parent block"
    );

    // The envelope is of its slot's fork: its requests are the container that fork has.
    // A client with one type per fork cannot decode the other's; this is that refusal.
    ensure!(
        envelope.execution_requests.is_heze() == state.is_heze()
            && envelope.execution_requests.is_pq() == state.is_pq(),
        "the envelope is not of its slot's fork"
    );
    let bid = &state.latest_execution_payload_bid;
    ensure!(
        envelope.builder_index == bid.builder_index
            && payload.prev_randao == bid.prev_randao
            && payload.gas_limit == bid.gas_limit
            && payload.block_hash == bid.block_hash
            && helpers::root(&envelope.execution_requests) == bid.execution_requests_root,
        "the envelope is not the payload the bid committed to"
    );
    ensure!(
        payload.slot_number == state.slot.0 && payload.parent_hash == state.latest_block_hash,
        "the payload does not extend the state's execution chain at its slot"
    );
    ensure!(
        payload.timestamp == state.genesis_time + state.slot.0 * config.slot_duration_ms / 1000,
        "the payload's timestamp is not its slot's"
    );
    ensure!(
        helpers::root(&payload.withdrawals) == helpers::root(&state.payload_expected_withdrawals),
        "the payload's withdrawals are not the ones the state expects"
    );
    Ok(())
}

/// `MIN_ATTESTATION_INCLUSION_DELAY_PQ`.
pub const MIN_ATTESTATION_INCLUSION_DELAY_PQ: u64 = 2;

/// `get_latest_block_slot`: the slot of the latest block at or before `slot`, where
/// `parent_slot` is the slot of the parent of the block being processed.
pub fn latest_block_slot(
    state: &BeaconState,
    mut slot: Slot,
    parent_slot: Slot,
) -> Result<Slot, Invalid> {
    if parent_slot <= slot {
        return Ok(parent_slot);
    }
    let block_root = helpers::block_root_at_slot(state, slot)?;
    while slot.0 > 0
        && slot.0 + SLOTS_PER_HISTORICAL_ROOT > state.slot.0
        && helpers::block_root_at_slot(state, Slot(slot.0 - 1))? == block_root
    {
        slot = Slot(slot.0 - 1);
    }
    Ok(slot)
}

/// `process_voluntary_exit_request`: the exit of the validator with the request's key, if
/// it can exit. The execution layer's system contract has checked the signature.
pub fn process_voluntary_exit_request(
    config: &ChainConfig,
    state: &mut BeaconState,
    request: &VoluntaryExitRequest,
) -> Result<(), Invalid> {
    let Some(index) = helpers::validator_index(state, &deposit_pubkey(&request.pubkey)) else {
        return Ok(());
    };
    let validator = helpers::validator(state, index)?;
    let current_epoch = helpers::current_epoch(state);
    if !helpers::is_active(validator, current_epoch)
        || validator.exit_epoch != FAR_FUTURE_EPOCH
        || current_epoch < validator.activation_epoch + config.shard_committee_period
        || helpers::pending_balance_to_withdraw(state, index) != 0
    {
        return Ok(());
    }
    helpers::initiate_validator_exit(config, state, index)
}
