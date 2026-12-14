//! The upgrade from Heze (`fork.md`).

use std::collections::{BTreeMap, BTreeSet};

use verity_types::{
    AttestingSet, BLSPubkey, BeaconState, Builder, BuilderPendingPayment, BuilderPendingPayments,
    BuilderPendingWithdrawals, Builders, Epoch, Fork, Gwei, PayloadTimelinessCommittee,
    PayloadTimelinessCommitteeWindow, PendingDeposit, PendingDeposits, ProposerLookahead, VRFRoot,
    Validator, ValidatorIndex, Validators, XMSSPubkey, constants::*, heze, preset::*,
    ssz::ByteVector,
};

#[allow(unused_imports)]
use super::*;
use super::{Context, epoch::compute_orbit_indices, helpers::*};
use crate::error::Result;

// ------------------------------------------------------------------- Heze's own functions
//
// `upgrade_to_pq` calls these on the Heze state, where they are Heze's (`heze.<name>`).

fn heze_get_current_epoch(pre: &heze::BeaconState) -> Epoch {
    compute_epoch_at_slot(pre.slot)
}

fn heze_is_active_validator(validator: &heze::Validator, epoch: Epoch) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

fn heze_has_compounding_withdrawal_credential(validator: &heze::Validator) -> bool {
    is_compounding_withdrawal_credential(&validator.withdrawal_credentials)
}

fn heze_get_total_active_balance(pre: &heze::BeaconState) -> Result<Gwei> {
    let epoch = heze_get_current_epoch(pre);
    let total = sum(pre
        .validators
        .iter()
        .filter(|validator| heze_is_active_validator(validator, epoch))
        .map(|validator| validator.effective_balance))?;
    Ok(EFFECTIVE_BALANCE_INCREMENT.max(total))
}

fn heze_get_builder_payment_quorum_threshold(pre: &heze::BeaconState) -> Result<Gwei> {
    let per_slot_balance = heze_get_total_active_balance(pre)? / SLOTS_PER_EPOCH;
    let quorum = mul(per_slot_balance, BUILDER_PAYMENT_THRESHOLD_NUMERATOR)?;
    Ok(quorum / BUILDER_PAYMENT_THRESHOLD_DENOMINATOR)
}

// ------------------------------------------------------------------------------- the upgrade

/// Write `max_effective_balance` into the compounding withdrawal credentials of `validator`.
pub fn set_max_effective_balance(validator: &mut heze::Validator, max_effective_balance: Gwei) {
    let increments = (max_effective_balance / EFFECTIVE_BALANCE_INCREMENT) as u16;
    validator.withdrawal_credentials.0[1..3].copy_from_slice(&increments.to_le_bytes());
}

/// The validator each consolidating validator merges into, in the order the entries name
/// their sources.
pub fn get_consolidation_targets(
    pre: &heze::BeaconState,
    key_holders: &BTreeSet<ValidatorIndex>,
    consolidation_entries: &[heze::ValidatorPQRegistration],
) -> Result<Vec<(ValidatorIndex, ValidatorIndex)>> {
    let validator_indices: BTreeMap<BLSPubkey, ValidatorIndex> = pre
        .validators
        .iter()
        .enumerate()
        .map(|(index, validator)| (validator.pubkey, index as u64))
        .collect();
    let mut target_of: Vec<(ValidatorIndex, ValidatorIndex)> = Vec::new();
    for entry in consolidation_entries {
        let mut target_pubkey = [0u8; 48];
        target_pubkey.copy_from_slice(&entry.pq_data.0[24..]);
        let Some(&target) = validator_indices.get(&ByteVector(target_pubkey)) else {
            continue;
        };
        if !key_holders.contains(&target) {
            continue;
        }
        let source = entry.validator_index;
        let target_validator = at(&pre.validators, target)?;
        let source_validator = at(&pre.validators, source)?;
        if !heze_has_compounding_withdrawal_credential(target_validator) {
            continue;
        }
        if target_validator.withdrawal_credentials.0[12..]
            != source_validator.withdrawal_credentials.0[12..]
        {
            continue;
        }
        // `target_of[source] = target`: a later entry replaces the target, not the position
        match target_of.iter_mut().find(|(s, _)| *s == source) {
            Some(entry) => entry.1 = target,
            None => target_of.push((source, target)),
        }
    }
    Ok(target_of)
}

pub fn apply_upgrade_consolidation(
    pre: &mut heze::BeaconState,
    source: ValidatorIndex,
    target: ValidatorIndex,
) -> Result<()> {
    let epoch = heze_get_current_epoch(pre);
    let source_balance = *at(&pre.balances, source)?;
    let target_balance = at_mut(&mut pre.balances, target)?;
    *target_balance = add(*target_balance, source_balance)?;
    *at_mut(&mut pre.balances, source)? = 0;
    let source_validator = at_mut(&mut pre.validators, source)?;
    source_validator.effective_balance = 0;
    source_validator.exit_epoch = epoch;
    source_validator.withdrawable_epoch = epoch;
    Ok(())
}

pub fn settle_consolidation_target(
    pre: &mut heze::BeaconState,
    target: ValidatorIndex,
) -> Result<()> {
    let balance = *at(&pre.balances, target)?;
    let target_validator = at_mut(&mut pre.validators, target)?;
    target_validator.effective_balance =
        (balance - balance % EFFECTIVE_BALANCE_INCREMENT).min(MAX_EFFECTIVE_BALANCE_PQ);
    if target_validator.effective_balance > MAX_EFFECTIVE_BALANCE_ELECTRA {
        set_max_effective_balance(target_validator, MAX_EFFECTIVE_BALANCE_PQ);
    }
    Ok(())
}

pub fn retarget_pending_operations(
    pre: &mut heze::BeaconState,
    target_of: &[(ValidatorIndex, ValidatorIndex)],
) {
    let lookup = |index: ValidatorIndex| {
        target_of
            .iter()
            .find(|(source, _)| *source == index)
            .map(|(_, target)| *target)
    };
    for consolidation in pre.pending_consolidations.iter_mut() {
        if let Some(target) = lookup(consolidation.target_index) {
            consolidation.target_index = target;
        }
    }
    for withdrawal in pre.pending_partial_withdrawals.iter_mut() {
        if let Some(target) = lookup(withdrawal.validator_index) {
            withdrawal.validator_index = target;
        }
    }
}

/// Drop the registrations that the finalized chain does not hold.
pub fn remove_unfinalized_registrations(pre: &mut heze::BeaconState) -> Result<()> {
    let finalized_slot = compute_start_slot_at_epoch(pre.finalized_checkpoint.epoch)?;
    pre.validator_pq_registrations
        .retain(|registration| registration.slot <= finalized_slot);
    Ok(())
}

/// Apply the consolidation entries among the registrations, and leave the key registrations.
pub fn merge_consolidation_registrations(pre: &mut heze::BeaconState) -> Result<()> {
    let mut key_registrations = Vec::new();
    let mut key_holders = BTreeSet::new();
    let mut consolidation_entries = Vec::new();
    for registration in pre.validator_pq_registrations.iter() {
        if registration.pq_data.0[..24] == PQ_CONSOLIDATION_PREFIX.0 {
            consolidation_entries.push(registration.clone());
        } else {
            key_registrations.push(registration.clone());
            key_holders.insert(registration.validator_index);
        }
    }
    let target_of = get_consolidation_targets(pre, &key_holders, &consolidation_entries)?;
    let mut targets = BTreeSet::new();
    for (source, target) in &target_of {
        apply_upgrade_consolidation(pre, *source, *target)?;
        targets.insert(*target);
    }
    for target in targets {
        settle_consolidation_target(pre, target)?;
    }
    pre.validator_pq_registrations = key_registrations.into();
    retarget_pending_operations(pre, &target_of);
    Ok(())
}

fn pq_pubkey(pq_data: &[u8]) -> XMSSPubkey {
    let mut out = [0u8; 36];
    out.copy_from_slice(&pq_data[..36]);
    ByteVector(out)
}

/// The validator registrations that name a key no validator's BLS key derives.
pub fn get_validator_pq_registrations(
    pre: &heze::BeaconState,
) -> Vec<heze::ValidatorPQRegistration> {
    let legacy_pubkeys: BTreeSet<XMSSPubkey> = pre
        .validators
        .iter()
        .map(|validator| compute_legacy_xmss_pubkey(&validator.pubkey))
        .collect();
    pre.validator_pq_registrations
        .iter()
        .filter(|registration| !legacy_pubkeys.contains(&pq_pubkey(&registration.pq_data.0)))
        .cloned()
        .collect()
}

/// The builder registrations that name a key no builder's BLS key derives.
pub fn get_builder_pq_registrations(pre: &heze::BeaconState) -> Vec<heze::BuilderPQRegistration> {
    let legacy_pubkeys: BTreeSet<XMSSPubkey> = pre
        .builders
        .iter()
        .map(|builder| compute_legacy_xmss_pubkey(&builder.pubkey))
        .collect();
    pre.builder_pq_registrations
        .iter()
        .filter(|registration| !legacy_pubkeys.contains(&registration.pq_data))
        .cloned()
        .collect()
}

pub fn compute_validators(ctx: Context<'_>, pre: &heze::BeaconState) -> Result<Validators> {
    let epoch = heze_get_current_epoch(pre);
    let registered: BTreeMap<ValidatorIndex, _> = get_validator_pq_registrations(pre)
        .into_iter()
        .map(|registration| (registration.validator_index, registration.pq_data))
        .collect();
    let mut validators = Vec::with_capacity(pre.validators.len());
    for (index, validator) in pre.validators.iter().enumerate() {
        let (pubkey, vrf_root, exit_epoch, withdrawable_epoch) =
            if let Some(pq_data) = registered.get(&(index as u64)) {
                let mut vrf_root = [0u8; 36];
                vrf_root.copy_from_slice(&pq_data.0[36..]);
                (
                    pq_pubkey(&pq_data.0),
                    VRFRoot::from(vrf_root),
                    validator.exit_epoch,
                    validator.withdrawable_epoch,
                )
            } else {
                let withdrawable_epoch = if validator.slashed {
                    validator.withdrawable_epoch
                } else {
                    validator.withdrawable_epoch.min(add(
                        epoch,
                        ctx.config.unregistered_validator_withdrawability_delay,
                    )?)
                };
                (
                    compute_legacy_xmss_pubkey(&validator.pubkey),
                    compute_legacy_vrf_root(&validator.pubkey),
                    validator.exit_epoch.min(epoch),
                    withdrawable_epoch,
                )
            };
        validators.push(Validator {
            pubkey,
            vrf_root,
            withdrawal_credentials: validator.withdrawal_credentials,
            effective_balance: validator.effective_balance,
            slashed: validator.slashed,
            activation_eligibility_epoch: validator.activation_eligibility_epoch,
            activation_epoch: validator.activation_epoch,
            exit_epoch,
            withdrawable_epoch,
        });
    }
    Ok(validators.into())
}

pub fn compute_builders(pre: &heze::BeaconState) -> Builders {
    let epoch = heze_get_current_epoch(pre);
    let registered: BTreeMap<BLSPubkey, XMSSPubkey> = get_builder_pq_registrations(pre)
        .into_iter()
        .map(|registration| (registration.builder_pubkey, registration.pq_data))
        .collect();
    pre.builders
        .iter()
        .map(|builder| {
            let (pubkey, withdrawable_epoch) = match registered.get(&builder.pubkey) {
                Some(pq_data) => (*pq_data, builder.withdrawable_epoch),
                None => (
                    compute_legacy_xmss_pubkey(&builder.pubkey),
                    builder.withdrawable_epoch.min(epoch),
                ),
            };
            Builder {
                pubkey,
                version: builder.version,
                execution_address: builder.execution_address,
                balance: builder.balance,
                deposit_epoch: builder.deposit_epoch,
                withdrawable_epoch,
            }
        })
        .collect::<Vec<_>>()
        .into()
}

pub fn compute_pending_deposits(
    pre: &heze::BeaconState,
    validators: &Validators,
) -> PendingDeposits {
    pre.pending_deposits
        .iter()
        .map(|deposit| {
            let pubkey = match pre
                .validators
                .iter()
                .position(|v| v.pubkey == deposit.pubkey)
            {
                Some(index) => deposit_pubkey_of(&validators[index].pubkey),
                None => deposit.pubkey,
            };
            PendingDeposit {
                pubkey,
                withdrawal_credentials: deposit.withdrawal_credentials,
                amount: deposit.amount,
                signature: deposit.signature,
                slot: deposit.slot,
            }
        })
        .collect::<Vec<_>>()
        .into()
}

pub fn compute_builder_pending_withdrawals(
    pre: &heze::BeaconState,
) -> Result<BuilderPendingWithdrawals> {
    let builder_pubkeys: BTreeSet<BLSPubkey> = get_builder_pq_registrations(pre)
        .into_iter()
        .map(|registration| registration.builder_pubkey)
        .collect();
    let quorum = heze_get_builder_payment_quorum_threshold(pre)?;
    let mut withdrawals = pre.builder_pending_withdrawals.0.clone();
    for payment in pre.builder_pending_payments.iter() {
        if payment.withdrawal.amount == 0 {
            continue;
        }
        let builder = at(&pre.builders, payment.withdrawal.builder_index)?;
        if !builder_pubkeys.contains(&builder.pubkey) && payment.weight >= quorum {
            withdrawals.push(payment.withdrawal.clone());
        }
    }
    Ok(withdrawals.into())
}

pub fn compute_builder_pending_payments(pre: &heze::BeaconState) -> Result<BuilderPendingPayments> {
    let builder_pubkeys: BTreeSet<BLSPubkey> = get_builder_pq_registrations(pre)
        .into_iter()
        .map(|registration| registration.builder_pubkey)
        .collect();
    let mut payments = Vec::new();
    for payment in pre.builder_pending_payments.iter() {
        if payment.withdrawal.amount == 0 {
            payments.push(payment.clone());
            continue;
        }
        let builder = at(&pre.builders, payment.withdrawal.builder_index)?;
        if builder_pubkeys.contains(&builder.pubkey) {
            payments.push(payment.clone());
        } else {
            payments.push(BuilderPendingPayment::default());
        }
    }
    Ok(BuilderPendingPayments::try_from(payments)?)
}

/// Set the attesting sets of the upgrade epoch and the one after it: one core for both, and
/// an empty set for the epoch before, which has no attesting set to answer to.
pub fn initialize_attesting_sets(ctx: Context<'_>, state: &mut BeaconState) -> Result<()> {
    let epoch = get_current_epoch(state);
    if epoch > GENESIS_EPOCH {
        let previous_epoch = epoch - 1;
        *at_mut(
            state.attesting_sets.as_mut_slice(),
            previous_epoch % ATTESTING_SET_EPOCHS,
        )? = AttestingSet {
            epoch: previous_epoch,
            ..AttestingSet::default()
        };
    }
    let seed = get_seed(state, epoch, DOMAIN_ORBIT)?;
    let mut ranked = Vec::new();
    for index in get_attesting_candidates(state, epoch) {
        if at(&state.validators, index)?.exit_epoch == FAR_FUTURE_EPOCH {
            ranked.push(core_rank(state, &seed, index)?);
        }
    }
    ranked.sort_unstable();
    ranked.truncate(ctx.config.core_size as usize);
    let upgrade_core: Vec<_> = ranked.into_iter().map(|(_, _, index)| index).collect();
    let core_indices: BTreeSet<_> = upgrade_core.iter().copied().collect();
    for next_epoch in [epoch, add(epoch, 1)?] {
        let orbit_candidates: Vec<_> = get_attesting_candidates(state, next_epoch)
            .into_iter()
            .filter(|index| !core_indices.contains(index))
            .collect();
        let attesting_set = AttestingSet {
            epoch: next_epoch,
            core: upgrade_core.clone().into(),
            orbit: compute_orbit_indices(ctx, state, next_epoch, &orbit_candidates)?.into(),
            orbit_candidate_count: orbit_candidates.len() as u64,
        };
        *at_mut(
            state.attesting_sets.as_mut_slice(),
            next_epoch % ATTESTING_SET_EPOCHS,
        )? = attesting_set;
    }
    Ok(())
}

pub fn upgrade_to_pq(ctx: Context<'_>, mut pre: heze::BeaconState) -> Result<BeaconState> {
    let epoch = heze_get_current_epoch(&pre);

    remove_unfinalized_registrations(&mut pre)?;
    merge_consolidation_registrations(&mut pre)?;
    let validators = compute_validators(ctx, &pre)?;

    let ptc_window = pre
        .ptc_window
        .iter()
        .map(|ptc| {
            Ok(PayloadTimelinessCommittee::try_from(
                ptc.as_slice()[..PTC_SIZE_PQ as usize].to_vec(),
            )?)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut post = BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: ctx.config.pq_fork_version,
            epoch,
        },
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        pending_deposits: compute_pending_deposits(&pre, &validators),
        validators,
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint.clone(),
        current_justified_checkpoint: pre.current_justified_checkpoint.clone(),
        finalized_checkpoint: pre.finalized_checkpoint.clone(),
        inactivity_scores: pre.inactivity_scores.clone(),
        latest_block_hash: pre.latest_block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_partial_withdrawals: pre.pending_partial_withdrawals.clone(),
        pending_consolidations: pre.pending_consolidations.clone(),
        proposer_lookahead: ProposerLookahead::default(),
        builders: compute_builders(&pre),
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: compute_builder_pending_payments(&pre)?,
        builder_pending_withdrawals: compute_builder_pending_withdrawals(&pre)?,
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        payload_expected_withdrawals: pre.payload_expected_withdrawals.clone(),
        ptc_window: PayloadTimelinessCommitteeWindow::try_from(ptc_window)?,
        validator_preregistrations: Vec::new().into(),
        builder_preregistrations: Vec::new().into(),
        attesting_sets: Default::default(),
        core_entry_balance: 0,
    };

    initialize_attesting_sets(ctx, &mut post)?;

    let mut lookahead = Vec::new();
    for i in 0..=MIN_SEED_LOOKAHEAD {
        lookahead.extend(
            get_beacon_proposer_indices(&post, add(epoch, i)?)?
                .iter()
                .copied(),
        );
    }
    post.proposer_lookahead = ProposerLookahead::try_from(lookahead)?;
    Ok(post)
}
