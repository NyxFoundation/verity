//! Helper functions as Heze has them, where PQ modified or removed them.

use verity_crypto::bls;
use verity_types::{
    preset::*,
    ssz::{ByteVector, Ssz},
};

use super::{constants::*, types::*, *};
use crate::error::{Error, Result, ensure};

/// Whether `signature` is `pubkey`'s over `signing_root`: `bls.Verify`.
pub fn bls_verify(
    ctx: Context<'_>,
    pubkey: &BLSPubkey,
    signing_root: &Root,
    signature: &BLSSignature,
) -> bool {
    ctx.bls.verify(&pubkey.0, &signing_root.0, &signature.0)
}

/// `bls.FastAggregateVerify`.
pub fn bls_fast_aggregate_verify(
    ctx: Context<'_>,
    pubkeys: &[[u8; 48]],
    signing_root: &Root,
    signature: &BLSSignature,
) -> bool {
    ctx.bls
        .fast_aggregate_verify(pubkeys, &signing_root.0, &signature.0)
}

/// The exclusive-or of two 32-byte values.
pub fn xor(bytes_1: &Bytes32, bytes_2: &Bytes32) -> Bytes32 {
    let mut out = [0u8; 32];
    for (out, (byte_1, byte_2)) in out.iter_mut().zip(bytes_1.0.iter().zip(bytes_2.0.iter())) {
        *out = byte_1 ^ byte_2;
    }
    ByteVector(out)
}

/// Check if `indexed_attestation` is not empty, has sorted and unique indices and has a valid
/// aggregate signature.
pub fn is_valid_indexed_attestation(
    ctx: Context<'_>,
    state: &BeaconState,
    indexed_attestation: &IndexedAttestation,
) -> Result<bool> {
    // Verify indices are sorted and unique
    let indices = &indexed_attestation.attesting_indices;
    if indices.is_empty() || !indices.windows(2).all(|pair| pair[0] < pair[1]) {
        return Ok(false);
    }
    // Verify aggregate signature
    let pubkeys = indices
        .iter()
        .map(|index| Ok(at(&state.validators, *index)?.pubkey.0))
        .collect::<Result<Vec<_>>>()?;
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_ATTESTER,
        Some(indexed_attestation.data.target.epoch),
    )?;
    let signing_root = compute_signing_root(&indexed_attestation.data, domain)?;
    Ok(bls_fast_aggregate_verify(
        ctx,
        &pubkeys,
        &signing_root,
        &indexed_attestation.signature,
    ))
}

pub fn get_max_effective_balance(validator: &Validator) -> Gwei {
    if has_compounding_withdrawal_credential(validator) {
        MAX_EFFECTIVE_BALANCE_ELECTRA
    } else {
        MIN_ACTIVATION_BALANCE
    }
}

/// The signing root for the corresponding signing data.
pub fn compute_signing_root<T: Ssz>(ssz_object: &T, domain: Domain) -> Result<Root> {
    hash_tree_root(&SigningData {
        object_root: hash_tree_root(ssz_object)?,
        domain,
    })
}

/// Select `size` of `indices` by effective balance, each draw accepted with probability
/// `effective_balance / MAX_EFFECTIVE_BALANCE_ELECTRA`.
pub fn compute_balance_weighted_selection(
    state: &BeaconState,
    indices: &[ValidatorIndex],
    seed: &Bytes32,
    size: u64,
    shuffle_indices: bool,
) -> Result<Vec<ValidatorIndex>> {
    const MAX_RANDOM_VALUE: u64 = (1 << 16) - 1;
    let total = indices.len() as u64;
    ensure!(total > 0);
    let effective_balances = indices
        .iter()
        .map(|index| Ok(at(&state.validators, *index)?.effective_balance))
        .collect::<Result<Vec<_>>>()?;
    let permutation = if shuffle_indices {
        Some(compute_shuffled_permutation(total, seed)?)
    } else {
        None
    };
    let mut selected = Vec::new();
    let mut i = 0u64;
    let mut random_bytes = Bytes32::ZERO;
    while (selected.len() as u64) < size {
        let offset = (i % 16 * 2) as usize;
        if offset == 0 {
            random_bytes = sha256(&concat(&[&seed.0, &uint_to_bytes(i / 16)]));
        }
        let mut next_index = (i % total) as usize;
        if let Some(permutation) = &permutation {
            next_index = permutation[next_index] as usize;
        }
        let weight = mul(effective_balances[next_index], MAX_RANDOM_VALUE)?;
        let random_value = bytes_to_uint64(&random_bytes.0[offset..offset + 2]);
        let threshold = mul(MAX_EFFECTIVE_BALANCE_ELECTRA, random_value)?;
        if weight >= threshold {
            selected.push(indices[next_index]);
        }
        i = add(i, 1)?;
    }
    Ok(selected)
}

/// The payload timeliness committee of `slot`.
pub fn compute_ptc(state: &BeaconState, slot: Slot) -> Result<PayloadTimelinessCommittee> {
    let epoch = compute_epoch_at_slot(slot);
    let seed = sha256(&concat(&[
        &get_seed(state, epoch, DOMAIN_PTC_ATTESTER)?.0,
        &uint_to_bytes(slot),
    ]));
    // Concatenate all committees for this slot in order
    let mut indices = Vec::new();
    let committees_per_slot = get_committee_count_per_slot(state, epoch)?;
    for i in 0..committees_per_slot {
        indices.extend(get_beacon_committee(state, slot, i)?);
    }
    let selected = compute_balance_weighted_selection(state, &indices, &seed, PTC_SIZE, false)?;
    Ok(PayloadTimelinessCommittee::try_from(selected)?)
}

/// The payload timeliness committee of `slot`, read from the window the state keeps.
pub fn get_ptc(
    ctx: Context<'_>,
    state: &BeaconState,
    slot: Slot,
) -> Result<PayloadTimelinessCommittee> {
    let epoch = compute_epoch_at_slot(slot);
    ensure!(epoch >= ctx.config.gloas_fork_epoch);
    let state_epoch = get_current_epoch(state);
    if epoch < state_epoch {
        ensure!(add(epoch, 1)? == state_epoch);
        return Ok(at(state.ptc_window.as_slice(), slot % SLOTS_PER_EPOCH)?.clone());
    }
    ensure!(epoch <= add(state_epoch, MIN_SEED_LOOKAHEAD)?);
    let offset = mul(add(sub(epoch, state_epoch)?, 1)?, SLOTS_PER_EPOCH)?;
    Ok(at(
        state.ptc_window.as_slice(),
        add(offset, slot % SLOTS_PER_EPOCH)?,
    )?
    .clone())
}

/// The active validator indices at `epoch`.
pub fn get_active_validator_indices(
    state: &BeaconState,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    Ok(state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, validator)| is_active_validator(validator, epoch))
        .map(|(index, _)| index as u64)
        .collect())
}

/// The proposers of `epoch`, chosen among its active validators that are not slashed.
pub fn get_beacon_proposer_indices(state: &BeaconState, epoch: Epoch) -> Result<ProposerIndices> {
    let mut indices = Vec::new();
    for index in get_active_validator_indices(state, epoch)? {
        if !at(&state.validators, index)?.slashed {
            indices.push(index);
        }
    }
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)?;
    compute_proposer_indices(state, epoch, &seed, &indices)
}

pub fn get_base_reward_per_increment(state: &BeaconState) -> Result<Gwei> {
    div(
        mul(EFFECTIVE_BALANCE_INCREMENT, BASE_REWARD_FACTOR)?,
        integer_squareroot(get_total_active_balance(state)?),
    )
}

pub fn get_eligible_validator_indices(state: &BeaconState) -> Result<Vec<ValidatorIndex>> {
    let previous_epoch = get_previous_epoch(state);
    Ok(state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, validator)| {
            is_active_validator(validator, previous_epoch)
                || (validator.slashed && previous_epoch + 1 < validator.withdrawable_epoch)
        })
        .map(|(index, _)| index as u64)
        .collect())
}

/// Initiate the exit of the validator with index `index`.
pub fn initiate_validator_exit(
    ctx: Context<'_>,
    state: &mut BeaconState,
    index: ValidatorIndex,
) -> Result<()> {
    // Return if validator already initiated exit
    let validator = at(&state.validators, index)?;
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Compute exit queue epoch
    let effective_balance = validator.effective_balance;
    let exit_queue_epoch = compute_exit_epoch_and_update_churn(ctx, state, effective_balance)?;
    // Set validator exit epoch and withdrawable epoch
    let validator = at_mut(&mut state.validators, index)?;
    validator.exit_epoch = exit_queue_epoch;
    validator.withdrawable_epoch = add(
        validator.exit_epoch,
        ctx.config.min_validator_withdrawability_delay,
    )?;
    // An exiting validator loses its PQ registration
    remove_validator_pq_registration(state, index);
    Ok(())
}

/// Drop the PQ registration of `validator_index`, if it has one.
pub fn remove_validator_pq_registration(state: &mut BeaconState, validator_index: ValidatorIndex) {
    let registrations = &mut state.validator_pq_registrations;
    if let Some(i) = registrations
        .iter()
        .position(|registration| registration.validator_index == validator_index)
    {
        let last = registrations.len() - 1;
        registrations.swap(i, last);
        registrations.pop();
    }
}

/// Drop the PQ registration of the builder with `builder_pubkey`, if it has one.
pub fn remove_builder_pq_registration(state: &mut BeaconState, builder_pubkey: &BLSPubkey) {
    let registrations = &mut state.builder_pq_registrations;
    if let Some(i) = registrations
        .iter()
        .position(|registration| registration.builder_pubkey == *builder_pubkey)
    {
        let last = registrations.len() - 1;
        registrations.swap(i, last);
        registrations.pop();
    }
}

/// `eth_aggregate_pubkeys`: an `Err` where the specification asserts.
pub fn eth_aggregate_pubkeys(pubkeys: &[[u8; 48]]) -> Result<BLSPubkey> {
    bls::eth_aggregate_pubkeys(pubkeys)
        .map(ByteVector)
        .ok_or(Error::Assert("bls.AggregatePKs(pubkeys)"))
}

/// `eth_fast_aggregate_verify`.
pub fn eth_fast_aggregate_verify(
    ctx: Context<'_>,
    pubkeys: &[[u8; 48]],
    message: &Bytes32,
    signature: &BLSSignature,
) -> bool {
    ctx.bls
        .eth_fast_aggregate_verify(pubkeys, &message.0, &signature.0)
}

/// The sync committee indices, with possible duplicates, for the next sync committee.
pub fn get_next_sync_committee_indices(state: &BeaconState) -> Result<Vec<ValidatorIndex>> {
    let epoch = add(get_current_epoch(state), 1)?;
    let seed = get_seed(state, epoch, DOMAIN_SYNC_COMMITTEE)?;
    let indices = get_active_validator_indices(state, epoch)?;
    compute_balance_weighted_selection(state, &indices, &seed, SYNC_COMMITTEE_SIZE, true)
}

/// The next sync committee, with possible pubkey duplicates.
pub fn get_next_sync_committee(state: &BeaconState) -> Result<SyncCommittee> {
    let indices = get_next_sync_committee_indices(state)?;
    let pubkeys = indices
        .iter()
        .map(|index| Ok(at(&state.validators, *index)?.pubkey.0))
        .collect::<Result<Vec<_>>>()?;
    let aggregate_pubkey = eth_aggregate_pubkeys(&pubkeys)?;
    Ok(SyncCommittee {
        pubkeys: SyncCommitteePubkeys::try_from(
            pubkeys.into_iter().map(ByteVector).collect::<Vec<_>>(),
        )?,
        aggregate_pubkey,
    })
}

/// Check if `attestation` is not empty, has sorted indices and has a valid aggregate
/// signature.
pub fn is_valid_indexed_payload_attestation(
    ctx: Context<'_>,
    state: &BeaconState,
    attestation: &IndexedPayloadAttestation,
) -> Result<bool> {
    // Verify indices are non-empty and sorted
    let indices = &attestation.attesting_indices;
    if indices.is_empty() || !indices.windows(2).all(|pair| pair[0] <= pair[1]) {
        return Ok(false);
    }
    // Verify aggregate signature
    let pubkeys = indices
        .iter()
        .map(|index| Ok(at(&state.validators, *index)?.pubkey.0))
        .collect::<Result<Vec<_>>>()?;
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_PTC_ATTESTER,
        Some(compute_epoch_at_slot(attestation.data.slot)),
    )?;
    let signing_root = compute_signing_root(&attestation.data, domain)?;
    Ok(bls_fast_aggregate_verify(
        ctx,
        &pubkeys,
        &signing_root,
        &attestation.signature,
    ))
}

/// The indexed payload attestation corresponding to `payload_attestation`.
pub fn get_indexed_payload_attestation(
    ctx: Context<'_>,
    state: &BeaconState,
    payload_attestation: &PayloadAttestation,
) -> Result<IndexedPayloadAttestation> {
    let slot = payload_attestation.data.slot;
    let ptc = get_ptc(ctx, state, slot)?;
    let bits = &payload_attestation.aggregation_bits;
    let mut attesting_indices: Vec<ValidatorIndex> = ptc
        .iter()
        .enumerate()
        .filter(|(index, _)| bits.get(*index))
        .map(|(_, validator_index)| *validator_index)
        .collect();
    attesting_indices.sort_unstable();
    Ok(IndexedPayloadAttestation {
        attesting_indices: attesting_indices.into(),
        data: payload_attestation.data.clone(),
        signature: payload_attestation.signature,
    })
}

/// Whether the deposit's proof of possession is valid.
pub fn is_valid_deposit_signature(
    ctx: Context<'_>,
    pubkey: &BLSPubkey,
    withdrawal_credentials: &Bytes32,
    amount: Gwei,
    signature: &BLSSignature,
) -> Result<bool> {
    let deposit_message = DepositMessage {
        pubkey: *pubkey,
        withdrawal_credentials: *withdrawal_credentials,
        amount,
    };
    // Fork-agnostic domain since deposits are valid across forks
    let domain = compute_domain(DOMAIN_DEPOSIT, ctx.config.genesis_fork_version, Root::ZERO)?;
    let signing_root = compute_signing_root(&deposit_message, domain)?;
    Ok(bls_verify(ctx, pubkey, &signing_root, signature))
}

/// `len(get_active_validator_indices(state, epoch))`, without building the list.
pub fn active_validator_count(state: &BeaconState, epoch: Epoch) -> Result<u64> {
    Ok(state
        .validators
        .iter()
        .filter(|validator| is_active_validator(validator, epoch))
        .count() as u64)
}
