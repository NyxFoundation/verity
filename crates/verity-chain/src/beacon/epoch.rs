//! `process_slot` and `process_epoch`, in the specification's order.
//!
//! Gloas's own steps are `process_builder_pending_payments` and `process_ptc_window`, and
//! the churn it reshapes (EIP-8061); the rest is inherited from Altair through Fulu.

use libssz_types::{ProgressiveList, SszBitvector, SszList, SszVector};
use verity_types::beacon::{
    AttestingSet, BeaconState, BlsPubkey, BuilderPendingPayment, Checkpoint, HistoricalSummary,
    PendingDeposit, PendingValidatorDeposit, SyncCommittee, Validator, xmss,
};
use verity_types::{Bytes32, Slot, ValidatorIndex, ZERO_HASH};

use super::helpers::{
    self, Committees, EFFECTIVE_BALANCE_INCREMENT, Edit, FAR_FUTURE_EPOCH, MIN_ACTIVATION_BALANCE,
    SLOTS_PER_EPOCH, SLOTS_PER_HISTORICAL_ROOT, TIMELY_HEAD_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
    WEIGHT_DENOMINATOR, at,
};
use super::{Bls, ChainConfig, Invalid, ensure};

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
    // [Modified in Izar:EIP8390] `process_sync_committee_updates` is removed.
    if !state.is_izar() {
        process_sync_committee_updates(bls, state)?;
    }
    process_proposer_lookahead(state)?;
    // [New in Izar:EIP8558]
    if state.is_izar() {
        process_attesting_set_update(config, state)?;
    }
    process_ptc_window(state)
}

/// Which validators `get_active_validator_indices(state, epoch)` holds, as a membership
/// table: the active ones, and in Izar the attesting set of `epoch`.
fn active_members(state: &BeaconState, epoch: u64) -> Vec<bool> {
    if state.is_izar() {
        let mut members = vec![false; state.validators.len()];
        for index in helpers::active_indices(state, epoch) {
            if let Some(member) = members.get_mut(at(index)) {
                *member = true;
            }
        }
        return members;
    }
    state
        .validators
        .iter()
        .map(|validator| helpers::is_active(validator, epoch))
        .collect()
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
    let active = active_members(state, epoch);
    state
        .validators
        .iter()
        .zip(participation.iter())
        .zip(active)
        .map(|((validator, flags), active)| {
            active && !validator.slashed && flags & (1 << flag_index) != 0
        })
        .collect()
}

/// `get_core_target_balance` (`[New in Izar:EIP8558]`): the balance of the core of the
/// previous or the current epoch that voted for the target.
fn core_target_balance(state: &BeaconState, previous: bool) -> Result<u64, Invalid> {
    let epoch = if previous {
        helpers::previous_epoch(state)
    } else {
        helpers::current_epoch(state)
    };
    let participants = unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, previous);
    let set = helpers::attesting_set(state, epoch)
        .ok_or(Invalid("the state holds no attesting set of the epoch"))?;
    let core = set
        .core
        .iter()
        .map(|index| index.0)
        .filter(|index| participants.get(at(*index)) == Some(&true));
    Ok(helpers::total_balance(state, core))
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
    let (total_active_balance, previous_target, current_target) = if state.is_izar() {
        // [Modified in Izar:EIP8558] Only target votes of the core count, against the
        // stake of the current epoch's core.
        let core = helpers::attesting_set(state, current_epoch)
            .ok_or(Invalid("the state holds no attesting set of the epoch"))?
            .core
            .iter()
            .map(|index| index.0);
        (
            helpers::total_balance(state, core),
            core_target_balance(state, true)?,
            core_target_balance(state, false)?,
        )
    } else {
        (
            helpers::total_active_balance(state),
            balance_of(
                state,
                &unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, true),
            ),
            balance_of(
                state,
                &unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, false),
            ),
        )
    };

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

/// `get_eligible_validator_indices`, as a membership table.
fn eligible(state: &BeaconState) -> Vec<bool> {
    let previous_epoch = helpers::previous_epoch(state);
    state
        .validators
        .iter()
        .zip(active_members(state, previous_epoch))
        .map(|(validator, active)| {
            active || (validator.slashed && previous_epoch + 1 < validator.withdrawable_epoch)
        })
        .collect()
}

/// `process_inactivity_updates`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_inactivity_updates(config: &ChainConfig, state: &mut BeaconState) {
    if helpers::current_epoch(state) == 0 {
        return;
    }
    let target = unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, true);
    let leaking = is_in_inactivity_leak(state);
    let eligible = eligible(state);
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
    // [Modified in Izar:EIP8558] Participation in the previous epoch is weighed against
    // the stake of that epoch's attesting set.
    let total_active_balance = if state.is_izar() {
        helpers::total_balance(state, helpers::active_indices(state, previous_epoch))
    } else {
        helpers::total_active_balance(state)
    };
    let active_increments = total_active_balance / EFFECTIVE_BALANCE_INCREMENT;
    let per_increment = helpers::base_reward_per_increment(helpers::base_reward_balance(state));
    let leaking = is_in_inactivity_leak(state);
    let count = state.validators.len();
    let eligible = eligible(state);
    // [Modified in Izar:EIP8390]
    let weights = if state.is_izar() {
        helpers::PARTICIPATION_FLAG_WEIGHTS_IZAR
    } else {
        helpers::PARTICIPATION_FLAG_WEIGHTS
    };

    // One (rewards, penalties) pair per flag, then the inactivity penalties, applied in
    // that order: a penalty saturates at zero, so the order is observable.
    let mut deltas: Vec<Deltas> = Vec::with_capacity(4);
    for (flag_index, weight) in (0u8..).zip(weights) {
        let participating = unslashed_participating(state, flag_index, true);
        let participating_increments =
            balance_of(state, &participating) / EFFECTIVE_BALANCE_INCREMENT;
        let mut rewards = vec![0u64; count];
        let mut penalties = vec![0u64; count];
        for (index, validator) in state.validators.iter().enumerate() {
            if !eligible[index] {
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
        // [New in Izar:EIP8558] An unslashed orbit validator's rewards and penalties are
        // multiplied by the number of candidates its orbit was drawn from, over the
        // orbit's size.
        if let Some(set) = helpers::attesting_set(state, previous_epoch) {
            let (candidates, size) = (u128::from(set.orbit_candidate_count), set.orbit.len());
            for index in set.orbit.iter().map(|index| at(index.0)) {
                if index >= count || state.validators[index].slashed {
                    continue;
                }
                for value in [&mut rewards[index], &mut penalties[index]] {
                    *value = u64::try_from(u128::from(*value) * candidates / size as u128)
                        .map_err(|_| Invalid("a reward overflowed"))?;
                }
            }
        }
        deltas.push((rewards, penalties));
    }

    let target = unslashed_participating(state, TIMELY_TARGET_FLAG_INDEX, true);
    let mut inactivity_penalties = vec![0u64; count];
    let denominator = u128::from(config.inactivity_score_bias)
        * u128::from(helpers::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX);
    for (index, validator) in state.validators.iter().enumerate() {
        if eligible[index] && !target[index] {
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

/// `apply_pending_deposit`, before Izar.
fn apply_pending_deposit(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    deposit: &PendingDeposit,
) -> Result<(), Invalid> {
    if let Some(index) = helpers::validator_index(state, &deposit.pubkey) {
        return helpers::increase_balance(state, index, deposit.amount);
    }
    // [New in Heze:EIP8365] No new validator with BLS withdrawal credentials: the deposit
    // is skipped, without a refund.
    if state.is_heze() && deposit.withdrawal_credentials[0] == helpers::BLS_WITHDRAWAL_PREFIX {
        return Ok(());
    }
    if !is_valid_deposit_signature(
        config,
        bls,
        helpers::DOMAIN_DEPOSIT,
        &deposit.pubkey,
        &deposit.withdrawal_credentials,
        deposit.amount,
        &deposit.signature,
    ) {
        return Ok(());
    }
    // `add_validator_to_registry` with `get_validator_from_deposit`.
    let mut validator = Validator {
        pubkey: deposit.pubkey,
        withdrawal_credentials: deposit.withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
        version: 0,
        vrf_root: [0; 40],
        execution_address: [0; 20],
        max_effective_balance: 0,
    };
    validator.effective_balance = (deposit.amount - deposit.amount % EFFECTIVE_BALANCE_INCREMENT)
        .min(helpers::max_effective_balance(false, &validator));
    state.validators.push(validator);
    state.balances.push(deposit.amount);
    state.previous_epoch_participation.push(0);
    state.current_epoch_participation.push(0);
    state.inactivity_scores.push(0);
    Ok(())
}

/// Where a deposit's validator stands: whether it has an exit epoch, and whether it is
/// withdrawable by `next_epoch`. Neither for a key the registry does not hold.
fn deposit_standing(state: &BeaconState, pubkey: &BlsPubkey, next_epoch: u64) -> (bool, bool) {
    helpers::validator_index(state, pubkey)
        .and_then(|index| state.validators.get(at(index)))
        .map_or((false, false), |validator| {
            (
                validator.exit_epoch < FAR_FUTURE_EPOCH,
                validator.withdrawable_epoch < next_epoch,
            )
        })
}

/// `process_pending_deposits`: one step of the transition, public so that the consensus-spec
/// vectors can run it alone.
pub fn process_pending_deposits(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    // [Modified in Izar:EIP8394] The queue is `pending_validator_deposits`.
    if state.is_izar() {
        return process_pending_validator_deposits(config, state);
    }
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
        let (exited, withdrawn) = deposit_standing(state, &deposit.pubkey, next_epoch);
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

/// `apply_pending_deposit` (`[Modified in Izar:EIP8394]`): a deposit through the new
/// contract tops up the validator with its key, or creates it. It carries no signature.
fn apply_pending_validator_deposit(
    state: &mut BeaconState,
    deposit: &PendingValidatorDeposit,
) -> Result<(), Invalid> {
    let pubkey = xmss::deposit_pubkey(&deposit.pubkey);
    if let Some(index) = helpers::validator_index(state, &pubkey) {
        return helpers::increase_balance(state, index, deposit.amount);
    }
    // `get_validator_from_deposit` [Modified in Izar:EIP8148:EIP8394:EIP8530:EIP8561]:
    // the deposit names its own sweep threshold, in whole increments within the bounds.
    let requested = deposit.max_effective_balance;
    let max_effective_balance =
        if (MIN_ACTIVATION_BALANCE..=helpers::MAX_EFFECTIVE_BALANCE_IZAR).contains(&requested) {
            requested - requested % EFFECTIVE_BALANCE_INCREMENT
        } else {
            helpers::MAX_EFFECTIVE_BALANCE_IZAR
        };
    // `add_validator_to_registry`.
    state.validators.push(Validator {
        pubkey,
        withdrawal_credentials: [0; 32],
        effective_balance: (deposit.amount - deposit.amount % EFFECTIVE_BALANCE_INCREMENT)
            .min(max_effective_balance),
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
        version: helpers::PQ_VALIDATOR_VERSION,
        vrf_root: deposit.vrf_root,
        execution_address: deposit.execution_address,
        max_effective_balance,
    });
    state.balances.push(deposit.amount);
    state.previous_epoch_participation.push(0);
    state.current_epoch_participation.push(0);
    state.inactivity_scores.push(0);
    Ok(())
}

/// `process_pending_deposits` in Izar (`[Modified in Izar:EIP8394:EIP8558]`): the same
/// walk over the queue of the new contract's deposits, up to
/// `MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR` of them.
fn process_pending_validator_deposits(
    config: &ChainConfig,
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

    let pending = state
        .pending_validator_deposits
        .take()
        .unwrap_or_default()
        .into_inner();
    for deposit in &pending {
        if deposit.slot > finalized_slot
            || next_deposit_index >= helpers::MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR
        {
            break;
        }
        let pubkey = xmss::deposit_pubkey(&deposit.pubkey);
        let (exited, withdrawn) = deposit_standing(state, &pubkey, next_epoch);
        if withdrawn {
            apply_pending_validator_deposit(state, deposit)?;
        } else if exited {
            postponed.push(*deposit);
        } else {
            churn_limit_reached = processed_amount.saturating_add(deposit.amount) > available;
            if churn_limit_reached {
                break;
            }
            processed_amount += deposit.amount;
            apply_pending_validator_deposit(state, deposit)?;
        }
        next_deposit_index += 1;
    }

    let mut remaining: Vec<PendingValidatorDeposit> = pending[next_deposit_index..].to_vec();
    remaining.extend(postponed);
    state.pending_validator_deposits = Some(ProgressiveList::from(remaining));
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

/// `process_builder_pending_payments`.
pub fn process_builder_pending_payments(state: &mut BeaconState) {
    let per_slot_balance = helpers::total_active_balance(state) / SLOTS_PER_EPOCH;
    let quorum = per_slot_balance * helpers::BUILDER_PAYMENT_THRESHOLD_NUMERATOR
        / helpers::BUILDER_PAYMENT_THRESHOLD_DENOMINATOR;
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
    let izar = state.is_izar();
    state.validators.edit(|validators| {
        for (validator, balance) in validators.iter_mut().zip(balances.iter()) {
            if balance + downward < validator.effective_balance
                || validator.effective_balance + upward < *balance
            {
                validator.effective_balance = (balance - balance % EFFECTIVE_BALANCE_INCREMENT)
                    .min(helpers::max_effective_balance(izar, validator));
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
pub fn process_ptc_window(state: &mut BeaconState) -> Result<(), Invalid> {
    let next_epoch = helpers::current_epoch(state) + helpers::MIN_SEED_LOOKAHEAD + 1;
    let committees = Committees::new(state, next_epoch);
    let first_slot = helpers::start_slot(next_epoch).0;
    let mut window = state.ptc_window.to_vec();
    window.drain(..at(SLOTS_PER_EPOCH));
    for slot in first_slot..first_slot + SLOTS_PER_EPOCH {
        let mut ptc = helpers::compute_ptc(state, Slot(slot), &committees)?;
        // An Izar committee is `PTC_SIZE_IZAR` long, held at the start of its row.
        ptc.resize(at(helpers::PTC_SIZE), ValidatorIndex(0));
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

// --- The attesting set (Izar, EIP-8558) ----------------------------------------------------

/// `get_core_rank`: lowest first. Ties in effective balance are broken by a per-epoch
/// hash, so tied validators rotate through the core.
fn core_rank(state: &BeaconState, seed: &Bytes32, index: u64) -> (u64, u64, u64) {
    let hash = helpers::sha256(&[seed, &index.to_le_bytes()]);
    let mut tie = [0u8; 8];
    tie.copy_from_slice(&hash[..8]);
    (
        helpers::MAX_EFFECTIVE_BALANCE_IZAR
            .saturating_sub(state.validators[at(index)].effective_balance),
        u64::from_le_bytes(tie),
        index,
    )
}

/// `compute_ranked_core`: the highest-ranked candidates that are not exiting, as many as
/// the core of `epoch` has seats, with no entry budget. What a sweep of the core selects
/// at the first epoch of a size level.
fn compute_ranked_core(config: &ChainConfig, state: &BeaconState, epoch: u64) -> Vec<u64> {
    let seed = helpers::seed(state, epoch, helpers::DOMAIN_ORBIT);
    let mut ranked: Vec<u64> = helpers::attesting_candidates(state, epoch)
        .into_iter()
        .filter(|index| state.validators[at(*index)].exit_epoch == FAR_FUTURE_EPOCH)
        .collect();
    ranked.sort_unstable_by_key(|index| core_rank(state, &seed, *index));
    ranked.truncate(at(config.core_size_at(epoch)));
    ranked.sort_unstable();
    ranked
}

/// `compute_core_indices_and_update_churn`: updates `state.core_entry_balance` and
/// returns the core of `epoch`, sorted by validator index.
///
/// Core validators stay while active. An entrant takes a free seat or displaces the
/// lowest-ranked core validator, which costs twice that validator's effective balance on
/// top of the entrant's own: a leaving validator moves the quorum twice as much as an
/// entering one.
fn compute_core_indices_and_update_churn(
    config: &ChainConfig,
    state: &mut BeaconState,
    epoch: u64,
) -> Result<Vec<u64>, Invalid> {
    let previous_core: Vec<u64> = helpers::attesting_set(state, epoch - 1)
        .ok_or(Invalid("the state holds no attesting set of the epoch"))?
        .core
        .iter()
        .map(|index| index.0)
        .collect();
    for index in &previous_core {
        helpers::validator(state, *index)?;
    }
    let mut in_core = vec![false; state.validators.len()];
    let core: Vec<u64> = previous_core
        .into_iter()
        .filter(|index| helpers::is_active(&state.validators[at(*index)], epoch))
        .collect();
    for index in &core {
        in_core[at(*index)] = true;
    }
    // During an inactivity leak no validator enters a non-empty core.
    if is_in_inactivity_leak(state) && !core.is_empty() {
        let mut core = core;
        core.sort_unstable();
        return Ok(core);
    }
    let seed = helpers::seed(state, epoch, helpers::DOMAIN_ORBIT);
    let rank = |index: &u64| core_rank(state, &seed, *index);
    let mut budget = state
        .core_entry_balance
        .unwrap_or_default()
        .saturating_add(helpers::core_entry_churn_limit(config, state));
    // The target core is the top of the core and the candidates that are not exiting.
    let mut target: Vec<u64> = helpers::attesting_candidates(state, epoch)
        .into_iter()
        .filter(|index| {
            !in_core[at(*index)] && state.validators[at(*index)].exit_epoch == FAR_FUTURE_EPOCH
        })
        .chain(core.iter().copied())
        .collect();
    target.sort_unstable_by_key(rank);
    target.truncate(at(config.core_size));
    let entrants: Vec<u64> = target
        .into_iter()
        .filter(|index| !in_core[at(*index)])
        .collect();
    let mut staying = core;
    staying.sort_unstable_by_key(rank);
    let mut admitted: Vec<u64> = Vec::new();
    for index in &entrants {
        let mut cost = state.validators[at(*index)].effective_balance;
        let displaced = (staying.len() + admitted.len() >= at(config.core_size))
            .then(|| staying.last().copied())
            .flatten();
        if let Some(displaced) = displaced {
            cost = cost.saturating_add(2 * state.validators[at(displaced)].effective_balance);
        } else if staying.len() + admitted.len() >= at(config.core_size) {
            // Nobody is left to displace: the core is all entrants.
            break;
        }
        if cost > budget {
            break;
        }
        if displaced.is_some() {
            staying.pop();
        }
        admitted.push(*index);
        budget -= cost;
    }
    // The leftover budget is kept only while an entrant waits.
    let waiting = admitted.len() < entrants.len();
    staying.extend(admitted);
    staying.sort_unstable();
    state.core_entry_balance = Some(if waiting { budget } else { 0 });
    Ok(staying)
}

/// `process_attesting_set_update`: fixes the attesting set of the epoch after next. One
/// step of the transition, public so that the consensus-spec vectors can run it alone.
pub fn process_attesting_set_update(
    config: &ChainConfig,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    let epoch = helpers::current_epoch(state) + helpers::MIN_SEED_LOOKAHEAD + 1;
    let core = if !config.sweeps_core() {
        compute_core_indices_and_update_churn(config, state, epoch)?
    } else if epoch.is_multiple_of(config.core_size_hold_epochs) {
        // A sweep of the core: the first epoch of a size level ranks a new core, with no
        // churn budget, and the level's other epochs copy its membership.
        compute_ranked_core(config, state, epoch)
    } else {
        helpers::attesting_set(state, epoch - 1)
            .ok_or(Invalid("the state holds no attesting set of the epoch"))?
            .core
            .iter()
            .map(|index| index.0)
            .collect()
    };
    let mut in_core = vec![false; state.validators.len()];
    for index in &core {
        in_core[at(*index)] = true;
    }
    let orbit_candidates: Vec<u64> = helpers::attesting_candidates(state, epoch)
        .into_iter()
        .filter(|index| !in_core[at(*index)])
        .collect();
    // `compute_orbit_indices`: drawn uniformly without replacement, in index order.
    let seed = helpers::seed(state, epoch, helpers::DOMAIN_ORBIT);
    let shuffled = helpers::shuffled_indices(orbit_candidates.len(), &seed);
    let mut orbit: Vec<u64> = shuffled
        .iter()
        .take(at(config.orbit_size))
        .map(|position| orbit_candidates[*position])
        .collect();
    orbit.sort_unstable();
    let indices = |indices: Vec<u64>| -> Vec<ValidatorIndex> {
        indices.into_iter().map(ValidatorIndex).collect()
    };
    let set = AttestingSet {
        epoch,
        core: indices(core).into(),
        orbit: indices(orbit).into(),
        orbit_candidate_count: orbit_candidates.len() as u64,
    };
    if let Some(sets) = &mut state.attesting_sets {
        sets.edit(|sets| sets[at(epoch % helpers::ATTESTING_SET_EPOCHS)] = set);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use verity_types::beacon::AttestingSets;

    use super::super::fork_choice::tests::state;
    use super::*;

    /// A state of `validators` active validators holding Izar's lists, empty: the sets
    /// of epochs 0 and 1 have nobody in them.
    fn izar_state(validators: usize) -> BeaconState {
        let mut state = state(validators);
        let sets = (0..3)
            .map(|epoch| AttestingSet {
                epoch: epoch % 2,
                ..AttestingSet::default()
            })
            .collect::<Vec<_>>();
        state.attesting_sets = Some(AttestingSets::try_from(sets).expect("three sets"));
        state.core_entry_balance = Some(0);
        state.pending_validator_deposits = Some(ProgressiveList::new());
        assert!(state.is_izar());
        state
    }

    /// Three size levels of two epochs each: 32, 64 and 96 seats.
    fn sweep() -> ChainConfig {
        ChainConfig {
            core_size: 32,
            core_size_max: 96,
            core_size_cycle_epochs: 3,
            core_size_hold_epochs: 2,
            orbit_size: 16,
            ..ChainConfig::default()
        }
    }

    fn set_of(state: &BeaconState, epoch: u64) -> AttestingSet {
        helpers::attesting_set(state, epoch)
            .expect("the set of the epoch")
            .clone()
    }

    fn indices(indices: &[ValidatorIndex]) -> Vec<u64> {
        indices.iter().map(|index| index.0).collect()
    }

    /// The Orbit measurements commit (`3da78e0f`): the first epoch of a size level takes
    /// the best-ranked candidates with no entry budget, and the level's other epochs
    /// keep that membership.
    #[test]
    fn should_rank_a_core_of_the_level_s_size_and_hold_it_for_the_level() {
        let config = sweep();
        let mut state = izar_state(200);
        // An exiting validator is no candidate for a ranked core.
        state
            .validators
            .edit(|validators| validators[7].exit_epoch = 1_000);

        // In epoch 0 the set of epoch 2 is fixed: the second level, 64 seats.
        process_attesting_set_update(&config, &mut state).expect("an update");
        let second = set_of(&state, 2);
        let core = indices(&second.core);
        assert_eq!(core.len(), 64);
        assert!(core.is_sorted() && !core.contains(&7));
        assert_eq!(state.core_entry_balance, Some(0));
        // The orbit is drawn from everyone else, the exiting validator included.
        assert_eq!(second.orbit.len(), 16);
        assert_eq!(second.orbit_candidate_count, 200 - 64);
        assert!(second.orbit.iter().all(|index| !core.contains(&index.0)));
        // What it took is the 64 best of the ranking.
        let seed = helpers::seed(&state, 2, helpers::DOMAIN_ORBIT);
        let mut ranked: Vec<u64> = (0..200).filter(|index| *index != 7).collect();
        ranked.sort_unstable_by_key(|index| core_rank(&state, &seed, *index));
        ranked.truncate(64);
        ranked.sort_unstable();
        assert_eq!(core, ranked);

        // In epoch 1 the set of epoch 3 copies that core, and draws an orbit of its own.
        state.slot = helpers::start_slot(1);
        process_attesting_set_update(&config, &mut state).expect("an update");
        let held = set_of(&state, 3);
        assert_eq!(held.core, second.core);
        assert_eq!(held.orbit_candidate_count, 200 - 64);

        // In epoch 2 the set of epoch 4 is the third level's: 96 seats, ranked anew.
        state.slot = helpers::start_slot(2);
        process_attesting_set_update(&config, &mut state).expect("an update");
        assert_eq!(set_of(&state, 4).core.len(), 96);

        // And the cycle restarts: the set of epoch 6 has the first level's 32.
        state.slot = helpers::start_slot(4);
        process_attesting_set_update(&config, &mut state).expect("an update");
        assert_eq!(set_of(&state, 6).core.len(), 32);
    }

    /// Without a sweep the core is the specification's: entered through the churn
    /// budget, which the update keeps in the state.
    #[test]
    fn should_enter_the_core_through_churn_when_it_is_not_swept() {
        let config = ChainConfig {
            core_size: 32,
            orbit_size: 16,
            ..ChainConfig::default()
        };
        let mut state = izar_state(200);
        process_attesting_set_update(&config, &mut state).expect("an update");
        let core = indices(&set_of(&state, 2).core);
        // `MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA` admits four validators of 32 ETH an epoch.
        assert_eq!(core.len(), 4);
        assert!(core.is_sorted());
    }

    /// `get_validator_from_deposit`: the deposit's own threshold within the bounds,
    /// rounded down to an increment, and the largest one otherwise.
    #[test]
    fn should_create_a_validator_from_a_deposit_of_the_new_contract() {
        let mut state = izar_state(4);
        let deposit = |pubkey: u8, max_effective_balance: u64| PendingValidatorDeposit {
            pubkey: [pubkey; 40],
            vrf_root: [9; 40],
            execution_address: [8; 20],
            max_effective_balance,
            amount: 40_500_000_000,
            slot: Slot(0),
        };
        apply_pending_validator_deposit(&mut state, &deposit(1, 64_700_000_000)).expect("new");
        apply_pending_validator_deposit(&mut state, &deposit(2, 1)).expect("new");
        let created = &state.validators[4];
        assert_eq!(created.pubkey, xmss::deposit_pubkey(&[1; 40]));
        assert_eq!(created.version, helpers::PQ_VALIDATOR_VERSION);
        assert_eq!(created.vrf_root, [9; 40]);
        assert_eq!(created.execution_address, [8; 20]);
        assert_eq!(created.max_effective_balance, 64_000_000_000);
        assert_eq!(created.effective_balance, 40_000_000_000);
        assert_eq!(state.balances[4], 40_500_000_000);
        // Below the minimum: the largest threshold.
        assert_eq!(
            state.validators[5].max_effective_balance,
            helpers::MAX_EFFECTIVE_BALANCE_IZAR
        );
        // A second deposit for the same key tops it up.
        apply_pending_validator_deposit(&mut state, &deposit(1, 0)).expect("a top-up");
        assert_eq!(state.validators.len(), 6);
        assert_eq!(state.balances[4], 81_000_000_000);
    }
}
