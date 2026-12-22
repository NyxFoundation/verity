//! `process_slot` and `process_epoch`, in the specification's order.
//!
//! Gloas's own steps are `process_builder_pending_payments` and `process_ptc_window`, and
//! the churn it reshapes (EIP-8061); the rest is inherited from Altair through Fulu.

use libssz_types::{ProgressiveList, SszBitvector, SszList, SszVector};
use verity_types::beacon::{
    BeaconState, BuilderPendingPayment, Checkpoint, HistoricalSummary, PendingDeposit,
    SyncCommittee, Validator,
};
use verity_types::{Slot, ValidatorIndex, ZERO_HASH};

use super::helpers::{
    self, Committees, EFFECTIVE_BALANCE_INCREMENT, Edit, FAR_FUTURE_EPOCH, MIN_ACTIVATION_BALANCE,
    SLOTS_PER_EPOCH, SLOTS_PER_HISTORICAL_ROOT, TIMELY_HEAD_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
    WEIGHT_DENOMINATOR, at,
};
use super::{Bls, ChainConfig, Invalid, aggregation, ensure, preregistration, vrf, xmss};

/// `process_slot`.
pub fn process_slot(state: &mut BeaconState) {
    let slot_index = at(state.slot.0 % SLOTS_PER_HISTORICAL_ROOT);
    let previous_state_root = helpers::root(state);
    state
        .state_roots
        .edit(|roots| roots[slot_index] = previous_state_root);
    if state.latest_block_header.state_root == ZERO_HASH {
        state.latest_block_header.state_root = previous_state_root;
    }
    let previous_block_root = helpers::root(&state.latest_block_header);
    state
        .block_roots
        .edit(|roots| roots[slot_index] = previous_block_root);
    // Unset the next slot's payload availability.
    let next_slot_index = at((state.slot.0 + 1) % SLOTS_PER_HISTORICAL_ROOT);
    let _ = state
        .execution_payload_availability
        .set(next_slot_index, false);
}

/// `process_epoch`.
pub fn process_epoch(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    process_justification_and_finalization(state)?;
    process_inactivity_updates(config, state);
    process_rewards_and_penalties(config, state)?;
    process_registry_updates(config, state)?;
    process_slashings(state)?;
    // [Modified in Heze:EIP8015] `process_eth1_data_reset` is removed.
    if !state.is_heze() {
        process_eth1_data_reset(state);
    }
    process_pending_deposits(config, bls, state)?;
    process_pending_consolidations(state)?;
    process_builder_pending_payments(state);
    process_effective_balance_updates(state);
    process_slashings_reset(state);
    process_randao_mixes_reset(state);
    process_historical_summaries_update(state)?;
    process_participation_flag_updates(state);
    // [Modified in PQ:EIP8390] `process_sync_committee_updates` is removed.
    if !state.is_pq() {
        process_sync_committee_updates(bls, state)?;
    }
    process_proposer_lookahead(state)?;
    process_ptc_window(config, state)?;
    // [New in PQ:EIP8530]
    aggregation::process_aggregation_committee_window(config, state)?;
    // [New in PQ:EIP8205]
    preregistration::process_preregistration_expiry(state);
    Ok(())
}

/// Which validators `get_unslashed_participating_indices` holds, as a membership table.
fn unslashed_participating(state: &BeaconState, flag_index: u8, previous: bool) -> Vec<bool> {
    let (epoch, participation) = if previous {
        (
            helpers::previous_epoch(state),
            &state.previous_epoch_participation,
        )
    } else {
        (
            helpers::current_epoch(state),
            &state.current_epoch_participation,
        )
    };
    state
        .validators
        .iter()
        .zip(participation.iter())
        .map(|(validator, flags)| {
            helpers::is_active(validator, epoch)
                && !validator.slashed
                && flags & (1 << flag_index) != 0
        })
        .collect()
}

/// `get_total_balance` over a membership table.
fn balance_of(state: &BeaconState, members: &[bool]) -> u64 {
    let indices = (0u64..)
        .zip(members)
        .filter(|(_, member)| **member)
        .map(|(index, _)| index);
    helpers::total_balance(state, indices)
}

/// `process_justification_and_finalization`. Public because fork choice can ask what a
/// state would justify before its epoch ends.
pub fn process_justification_and_finalization(state: &mut BeaconState) -> Result<(), Invalid> {
    let current_epoch = helpers::current_epoch(state);
    if current_epoch <= 1 {
        return Ok(());
    }
    let previous_epoch = helpers::previous_epoch(state);
    let total_active_balance = helpers::total_active_balance(state);
    let previous_target = balance_of(
        state,
        &unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, true),
    );
    let current_target = balance_of(
        state,
        &unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, false),
    );

    // `weigh_justification_and_finalization`.
    let old_previous_justified = state.previous_justified_checkpoint;
    let old_current_justified = state.current_justified_checkpoint;
    let old_bits: Vec<bool> = (0..4)
        .map(|index| state.justification_bits.get(index).unwrap_or(false))
        .collect();

    state.previous_justified_checkpoint = state.current_justified_checkpoint;
    let mut bits = [false, old_bits[0], old_bits[1], old_bits[2]];
    if u128::from(previous_target) * 3 >= u128::from(total_active_balance) * 2 {
        state.current_justified_checkpoint = Checkpoint {
            epoch: previous_epoch,
            root: helpers::block_root(state, previous_epoch)?,
        };
        bits[1] = true;
    }
    if u128::from(current_target) * 3 >= u128::from(total_active_balance) * 2 {
        state.current_justified_checkpoint = Checkpoint {
            epoch: current_epoch,
            root: helpers::block_root(state, current_epoch)?,
        };
        bits[0] = true;
    }
    let mut justification_bits = SszBitvector::new();
    for (index, bit) in bits.iter().enumerate() {
        let _ = justification_bits.set(index, *bit);
    }
    state.justification_bits = justification_bits;

    if bits[1] && bits[2] && bits[3] && old_previous_justified.epoch + 3 == current_epoch {
        state.finalized_checkpoint = old_previous_justified;
    }
    if bits[1] && bits[2] && old_previous_justified.epoch + 2 == current_epoch {
        state.finalized_checkpoint = old_previous_justified;
    }
    if bits[0] && bits[1] && bits[2] && old_current_justified.epoch + 2 == current_epoch {
        state.finalized_checkpoint = old_current_justified;
    }
    if bits[0] && bits[1] && old_current_justified.epoch + 1 == current_epoch {
        state.finalized_checkpoint = old_current_justified;
    }
    Ok(())
}

/// `is_in_inactivity_leak`.
fn is_in_inactivity_leak(state: &BeaconState) -> bool {
    helpers::previous_epoch(state).saturating_sub(state.finalized_checkpoint.epoch)
        > helpers::MIN_EPOCHS_TO_INACTIVITY_PENALTY
}

/// `get_eligible_validator_indices`, as a predicate.
fn is_eligible(validator: &Validator, previous_epoch: u64) -> bool {
    helpers::is_active(validator, previous_epoch)
        || (validator.slashed && previous_epoch + 1 < validator.withdrawable_epoch)
}

/// `process_inactivity_updates`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_inactivity_updates(config: &ChainConfig, state: &mut BeaconState) {
    if helpers::current_epoch(state) == 0 {
        return;
    }
    let previous_epoch = helpers::previous_epoch(state);
    let target = unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, true);
    let leaking = is_in_inactivity_leak(state);
    let eligible: Vec<bool> = state
        .validators
        .iter()
        .map(|validator| is_eligible(validator, previous_epoch))
        .collect();
    state.inactivity_scores.edit(|scores| {
        for (index, score) in scores.iter_mut().enumerate() {
            if !eligible[index] {
                continue;
            }
            if target[index] {
                *score = score.saturating_sub(1);
            } else {
                *score = score.saturating_add(config.inactivity_score_bias);
            }
            if !leaking {
                *score = score.saturating_sub(config.inactivity_score_recovery_rate);
            }
        }
    });
}

/// `process_rewards_and_penalties`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_rewards_and_penalties(
    config: &ChainConfig,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    if helpers::current_epoch(state) == 0 {
        return Ok(());
    }
    let deltas = rewards_and_penalties(config, state)?;
    state.balances.edit(|balances| {
        for (rewards, penalties) in &deltas {
            for (index, balance) in balances.iter_mut().enumerate() {
                *balance = balance
                    .checked_add(rewards[index])
                    .ok_or(Invalid("a balance overflowed"))?
                    .saturating_sub(penalties[index]);
            }
        }
        Ok(())
    })
}

/// One `(rewards, penalties)` pair, a value per validator: the specification's `Deltas`.
pub type Deltas = (Vec<u64>, Vec<u64>);

/// `get_flag_index_deltas` for the source, target and head flags, then
/// `get_inactivity_penalty_deltas`: one `(rewards, penalties)` pair each, in the order
/// `process_rewards_and_penalties` applies them.
///
/// # Errors
///
/// [`Invalid`] when a reward or a penalty does not fit a `u64`.
pub fn rewards_and_penalties(
    config: &ChainConfig,
    state: &BeaconState,
) -> Result<Vec<Deltas>, Invalid> {
    let previous_epoch = helpers::previous_epoch(state);
    let total_active_balance = helpers::total_active_balance(state);
    let active_increments = total_active_balance / EFFECTIVE_BALANCE_INCREMENT;
    let per_increment = helpers::base_reward_per_increment(total_active_balance);
    let leaking = is_in_inactivity_leak(state);
    let count = state.validators.len();

    // One (rewards, penalties) pair per flag, then the inactivity penalties, applied in
    // that order: a penalty saturates at zero, so the order is observable.
    let mut deltas: Vec<Deltas> = Vec::with_capacity(4);
    for (flag_index, weight) in (0u8..).zip(helpers::PARTICIPATION_FLAG_WEIGHTS) {
        let participating = unslashed_participating(state, flag_index, true);
        let participating_increments =
            balance_of(state, &participating) / EFFECTIVE_BALANCE_INCREMENT;
        let mut rewards = vec![0u64; count];
        let mut penalties = vec![0u64; count];
        for (index, validator) in state.validators.iter().enumerate() {
            if !is_eligible(validator, previous_epoch) {
                continue;
            }
            let base_reward =
                validator.effective_balance / EFFECTIVE_BALANCE_INCREMENT * per_increment;
            if participating[index] {
                if !leaking {
                    let numerator = u128::from(base_reward)
                        * u128::from(weight)
                        * u128::from(participating_increments);
                    let denominator =
                        u128::from(active_increments) * u128::from(WEIGHT_DENOMINATOR);
                    rewards[index] = u64::try_from(numerator / denominator)
                        .map_err(|_| Invalid("a reward overflowed"))?;
                }
            } else if flag_index != TIMELY_HEAD_FLAG_INDEX {
                penalties[index] = base_reward * weight / WEIGHT_DENOMINATOR;
            }
        }
        deltas.push((rewards, penalties));
    }

    let target = unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, true);
    let mut inactivity_penalties = vec![0u64; count];
    let denominator = u128::from(config.inactivity_score_bias)
        * u128::from(helpers::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX);
    for (index, validator) in state.validators.iter().enumerate() {
        if is_eligible(validator, previous_epoch) && !target[index] {
            let numerator = u128::from(validator.effective_balance)
                * u128::from(state.inactivity_scores[index]);
            inactivity_penalties[index] = u64::try_from(numerator / denominator)
                .map_err(|_| Invalid("an inactivity penalty overflowed"))?;
        }
    }
    deltas.push((vec![0u64; count], inactivity_penalties));
    Ok(deltas)
}

/// `process_registry_updates`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_registry_updates(
    config: &ChainConfig,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    let current_epoch = helpers::current_epoch(state);
    let activation_epoch = helpers::activation_exit_epoch(current_epoch);
    let finalized_epoch = state.finalized_checkpoint.epoch;
    for index in 0..state.validators.len() {
        let validator = &state.validators[index];
        if validator.activation_eligibility_epoch == FAR_FUTURE_EPOCH
            && validator.effective_balance >= MIN_ACTIVATION_BALANCE
        {
            state.validators.edit(|validators| {
                validators[index].activation_eligibility_epoch = current_epoch + 1
            });
        } else if helpers::is_active(validator, current_epoch)
            && validator.effective_balance <= config.ejection_balance
        {
            helpers::initiate_validator_exit(config, state, index as u64)?;
        } else if validator.activation_eligibility_epoch <= finalized_epoch
            && validator.activation_epoch == FAR_FUTURE_EPOCH
        {
            state
                .validators
                .edit(|validators| validators[index].activation_epoch = activation_epoch);
        }
    }
    Ok(())
}

/// `process_slashings`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_slashings(state: &mut BeaconState) -> Result<(), Invalid> {
    let epoch = helpers::current_epoch(state);
    let total_balance = helpers::total_active_balance(state);
    let slashed_sum: u64 = state.slashings.iter().sum();
    let adjusted = slashed_sum
        .saturating_mul(helpers::PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX)
        .min(total_balance);
    let penalty_per_increment = adjusted / (total_balance / EFFECTIVE_BALANCE_INCREMENT);
    let penalties: Vec<(u64, u64)> = (0u64..)
        .zip(state.validators.iter())
        .filter(|(_, validator)| {
            validator.slashed
                && epoch + helpers::EPOCHS_PER_SLASHINGS_VECTOR / 2 == validator.withdrawable_epoch
        })
        .map(|(index, validator)| {
            let increments = validator.effective_balance / EFFECTIVE_BALANCE_INCREMENT;
            (index, penalty_per_increment * increments)
        })
        .collect();
    for (index, penalty) in penalties {
        helpers::decrease_balance(state, index, penalty)?;
    }
    Ok(())
}

/// `process_eth1_data_reset`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_eth1_data_reset(state: &mut BeaconState) {
    let next_epoch = helpers::current_epoch(state) + 1;
    if next_epoch.is_multiple_of(helpers::EPOCHS_PER_ETH1_VOTING_PERIOD) {
        state.eth1_data_votes = SszList::new();
    }
}

/// `is_valid_deposit_signature`.
pub(crate) fn is_valid_deposit_signature(
    config: &ChainConfig,
    bls: &impl Bls,
    domain_type: u8,
    pubkey: &[u8; 48],
    withdrawal_credentials: &[u8; 32],
    amount: u64,
    signature: &[u8; 96],
) -> bool {
    // `DepositMessage { pubkey, withdrawal_credentials, amount }`: three fields, so a
    // four-leaf tree whose last leaf is zero.
    let pubkey_root = helpers::root(pubkey);
    let mut amount_leaf = [0u8; 32];
    amount_leaf[..8].copy_from_slice(&amount.to_le_bytes());
    let left = helpers::sha256(&[&pubkey_root, withdrawal_credentials]);
    let right = helpers::sha256(&[&amount_leaf, &ZERO_HASH]);
    let message_root = helpers::sha256(&[&left, &right]);

    let domain = helpers::compute_domain(domain_type, config.genesis_fork_version, ZERO_HASH);
    let signing_root = helpers::sha256(&[&message_root, &domain]);
    bls.verify(pubkey, &signing_root, signature)
}

/// `apply_pending_deposit`.
fn apply_pending_deposit(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    deposit: &PendingDeposit,
) -> Result<(), Invalid> {
    // [Modified in PQ:EIP8530] The key the deposit is for: a BLS key names the XMSS key
    // derived from it.
    let pubkey = xmss::deposit_key(state, &deposit.pubkey);
    if let Some(index) = helpers::validator_index(state, &pubkey) {
        return helpers::increase_balance(state, index, deposit.amount);
    }
    // [New in Heze:EIP8365] No new validator with BLS withdrawal credentials: the deposit
    // is skipped, without a refund.
    if state.is_heze() && deposit.withdrawal_credentials[0] == helpers::BLS_WITHDRAWAL_PREFIX {
        return Ok(());
    }
    // [Modified in PQ:EIP8530] A deposit carries no signature, so none is verified.
    if !state.is_pq()
        && !is_valid_deposit_signature(
            config,
            bls,
            helpers::DOMAIN_DEPOSIT,
            &deposit.pubkey,
            &deposit.withdrawal_credentials,
            deposit.amount,
            &deposit.signature,
        )
    {
        return Ok(());
    }
    // `add_validator_to_registry` with `get_validator_from_deposit`.
    let mut validator = Validator {
        pubkey,
        vrf_root: if state.is_pq() {
            vrf::deposit_vrf_root(deposit)
        } else {
            [0; 40]
        },
        withdrawal_credentials: deposit.withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };
    validator.effective_balance = (deposit.amount - deposit.amount % EFFECTIVE_BALANCE_INCREMENT)
        .min(helpers::max_effective_balance(&validator));
    // [New in PQ:EIP8530] Nobody can sign for the key derived from a BLS key: its
    // validator is exited at once, without consuming churn, and the deposit refunded.
    if state.is_pq() && pubkey != deposit.pubkey {
        let epoch = helpers::current_epoch(state);
        validator.exit_epoch = epoch;
        validator.withdrawable_epoch = epoch + config.min_validator_withdrawability_delay;
    }
    state.validators.push(validator);
    state.balances.push(deposit.amount);
    state.previous_epoch_participation.push(0);
    state.current_epoch_participation.push(0);
    state.inactivity_scores.push(0);
    Ok(())
}

/// `process_pending_deposits`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_pending_deposits(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    let next_epoch = helpers::current_epoch(state) + 1;
    let available = state
        .deposit_balance_to_consume
        .saturating_add(helpers::activation_churn_limit(config, state));
    let finalized_slot = helpers::start_slot(state.finalized_checkpoint.epoch);
    let mut processed_amount = 0u64;
    let mut next_deposit_index = 0usize;
    let mut postponed = Vec::new();
    let mut churn_limit_reached = false;

    let pending = core::mem::take(&mut state.pending_deposits).into_inner();
    for deposit in &pending {
        if deposit.slot > finalized_slot
            || next_deposit_index >= helpers::MAX_PENDING_DEPOSITS_PER_EPOCH
        {
            break;
        }
        let (exited, withdrawn) =
            helpers::validator_index(state, &xmss::deposit_key(state, &deposit.pubkey))
                .and_then(|index| state.validators.get(at(index)))
                .map_or((false, false), |validator| {
                    (
                        validator.exit_epoch < FAR_FUTURE_EPOCH,
                        validator.withdrawable_epoch < next_epoch,
                    )
                });
        if withdrawn {
            apply_pending_deposit(config, bls, state, deposit)?;
        } else if exited {
            postponed.push(deposit.clone());
        } else {
            churn_limit_reached = processed_amount.saturating_add(deposit.amount) > available;
            if churn_limit_reached {
                break;
            }
            processed_amount += deposit.amount;
            apply_pending_deposit(config, bls, state, deposit)?;
        }
        next_deposit_index += 1;
    }

    // Deposits queued while this ran (there are none today) would sit in
    // `state.pending_deposits`; keep the specification's order: remainder, then postponed.
    let mut remaining: Vec<PendingDeposit> = pending[next_deposit_index..].to_vec();
    remaining.extend(postponed);
    state.pending_deposits = ProgressiveList::from(remaining);
    state.deposit_balance_to_consume = if churn_limit_reached {
        available - processed_amount
    } else {
        0
    };
    Ok(())
}

/// `process_pending_consolidations`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_pending_consolidations(state: &mut BeaconState) -> Result<(), Invalid> {
    let next_epoch = helpers::current_epoch(state) + 1;
    let pending = state.pending_consolidations.to_vec();
    let mut processed = 0usize;
    for consolidation in &pending {
        let source_index = consolidation.source_index.0;
        let source = helpers::validator(state, source_index)?;
        if source.slashed {
            processed += 1;
            continue;
        }
        if source.withdrawable_epoch > next_epoch {
            break;
        }
        let balance = *state
            .balances
            .get(at(source_index))
            .ok_or(Invalid("a balance index is out of range"))?;
        let moved = balance.min(source.effective_balance);
        helpers::decrease_balance(state, source_index, moved)?;
        helpers::increase_balance(state, consolidation.target_index.0, moved)?;
        processed += 1;
    }
    state.pending_consolidations = ProgressiveList::from(pending[processed..].to_vec());
    Ok(())
}

/// `get_builder_payment_quorum_threshold`.
pub(super) fn builder_payment_quorum_threshold(state: &BeaconState) -> u64 {
    let per_slot_balance = helpers::total_active_balance(state) / SLOTS_PER_EPOCH;
    per_slot_balance * helpers::BUILDER_PAYMENT_THRESHOLD_NUMERATOR
        / helpers::BUILDER_PAYMENT_THRESHOLD_DENOMINATOR
}

/// `process_builder_pending_payments`.
pub fn process_builder_pending_payments(state: &mut BeaconState) {
    let quorum = builder_payment_quorum_threshold(state);
    let epoch_length = at(SLOTS_PER_EPOCH);
    let mut payments = state.builder_pending_payments.to_vec();
    for payment in &payments[..epoch_length] {
        if payment.weight >= quorum {
            state.builder_pending_withdrawals.push(payment.withdrawal);
        }
    }
    payments.rotate_left(epoch_length);
    for payment in &mut payments[epoch_length..] {
        *payment = BuilderPendingPayment::default();
    }
    if let Ok(payments) = SszVector::try_from(payments) {
        state.builder_pending_payments = payments;
    }
}

/// `process_effective_balance_updates`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_effective_balance_updates(state: &mut BeaconState) {
    let hysteresis_increment = EFFECTIVE_BALANCE_INCREMENT / helpers::HYSTERESIS_QUOTIENT;
    let downward = hysteresis_increment * helpers::HYSTERESIS_DOWNWARD_MULTIPLIER;
    let upward = hysteresis_increment * helpers::HYSTERESIS_UPWARD_MULTIPLIER;
    let balances = &state.balances;
    state.validators.edit(|validators| {
        for (validator, balance) in validators.iter_mut().zip(balances.iter()) {
            if balance + downward < validator.effective_balance
                || validator.effective_balance + upward < *balance
            {
                validator.effective_balance = (balance - balance % EFFECTIVE_BALANCE_INCREMENT)
                    .min(helpers::max_effective_balance(validator));
            }
        }
    });
}

/// `process_slashings_reset`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_slashings_reset(state: &mut BeaconState) {
    let next_epoch = helpers::current_epoch(state) + 1;
    state.slashings.edit(|slashings| {
        slashings[at(next_epoch % helpers::EPOCHS_PER_SLASHINGS_VECTOR)] = 0;
    });
}

/// `process_randao_mixes_reset`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_randao_mixes_reset(state: &mut BeaconState) {
    let current_epoch = helpers::current_epoch(state);
    let mix = helpers::randao_mix(state, current_epoch);
    state.randao_mixes.edit(|mixes| {
        mixes[at((current_epoch + 1) % helpers::EPOCHS_PER_HISTORICAL_VECTOR)] = mix;
    });
}

/// `process_historical_summaries_update`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_historical_summaries_update(state: &mut BeaconState) -> Result<(), Invalid> {
    let next_epoch = helpers::current_epoch(state) + 1;
    if next_epoch.is_multiple_of(SLOTS_PER_HISTORICAL_ROOT / SLOTS_PER_EPOCH) {
        let summary = HistoricalSummary {
            block_summary_root: helpers::root(&state.block_roots),
            state_summary_root: helpers::root(&state.state_roots),
        };
        state
            .historical_summaries
            .push(summary)
            .map_err(|_| Invalid("the historical summaries list is full"))?;
    }
    Ok(())
}

/// `process_participation_flag_updates`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_participation_flag_updates(state: &mut BeaconState) {
    state.previous_epoch_participation = core::mem::take(&mut state.current_epoch_participation);
    state.current_epoch_participation = ProgressiveList::from(vec![0u8; state.validators.len()]);
}

fn process_sync_committee_updates(bls: &impl Bls, state: &mut BeaconState) -> Result<(), Invalid> {
    let next_epoch = helpers::current_epoch(state) + 1;
    if !next_epoch.is_multiple_of(helpers::EPOCHS_PER_SYNC_COMMITTEE_PERIOD) {
        return Ok(());
    }
    // `get_next_sync_committee`.
    let indices = helpers::active_indices(state, next_epoch);
    let seed = helpers::seed(state, next_epoch, helpers::DOMAIN_SYNC_COMMITTEE);
    let members = helpers::balance_weighted_selection(
        state,
        &indices,
        &seed,
        at(helpers::SYNC_COMMITTEE_SIZE),
        true,
    )?;
    let pubkeys: Vec<[u8; 48]> = members
        .iter()
        .map(|index| state.validators[at(*index)].pubkey)
        .collect();
    let aggregate_pubkey = bls
        .aggregate_pubkeys(&pubkeys)
        .ok_or(Invalid("the next sync committee's keys do not aggregate"))?;
    let next = SyncCommittee {
        pubkeys: SszVector::try_from(pubkeys)
            .map_err(|_| Invalid("the next sync committee has the wrong size"))?,
        aggregate_pubkey,
    };
    state.current_sync_committee = core::mem::replace(&mut state.next_sync_committee, next);
    Ok(())
}

/// `process_proposer_lookahead`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_proposer_lookahead(state: &mut BeaconState) -> Result<(), Invalid> {
    let epoch = helpers::current_epoch(state) + helpers::MIN_SEED_LOOKAHEAD + 1;
    let proposers = helpers::beacon_proposer_indices(state, epoch)?;
    let mut lookahead = state.proposer_lookahead.to_vec();
    lookahead.drain(..at(SLOTS_PER_EPOCH));
    lookahead.extend(proposers.into_iter().map(ValidatorIndex));
    state.proposer_lookahead = SszVector::try_from(lookahead)
        .map_err(|_| Invalid("the proposer lookahead has the wrong size"))?;
    Ok(())
}

/// `process_ptc_window`.
pub fn process_ptc_window(config: &ChainConfig, state: &mut BeaconState) -> Result<(), Invalid> {
    let next_epoch = helpers::current_epoch(state) + helpers::MIN_SEED_LOOKAHEAD + 1;
    let committees = Committees::new(config, state, next_epoch);
    let first_slot = helpers::start_slot(next_epoch).0;
    let mut window = state.ptc_window.to_vec();
    window.drain(..at(SLOTS_PER_EPOCH));
    for slot in first_slot..first_slot + SLOTS_PER_EPOCH {
        let ptc = helpers::compute_ptc(state, Slot(slot), &committees)?;
        window.push(SszVector::try_from(ptc).map_err(|_| Invalid("a PTC has the wrong size"))?);
    }
    ensure!(
        window.len() == state.ptc_window.len(),
        "the PTC window has the wrong size"
    );
    if let Ok(window) = SszVector::try_from(window) {
        state.ptc_window = window;
    }
    Ok(())
}
