//! Helper functions: math, crypto, predicates, misc, accessors and mutators.

use std::collections::BTreeSet;

use verity_types::{
    AttestingSet, BeaconState, Bytes32, Bytes36, Bytes48, Domain, Epoch, Gwei, IndexedAttestation,
    PayloadTimelinessCommittee, PendingDeposit, ProposerIndices, SigningData, Slot, VRFProof,
    VRFRoot, Validator, ValidatorIndex, XMSSPubkey, XMSSSignature,
    constants::*,
    preset::*,
    ssz::{ByteVector, Ssz},
};

use super::Context;
#[allow(unused_imports)]
use super::*;
use crate::error::{Result, ensure};

pub fn bytes_to_uint16(data: [u8; 2]) -> u16 {
    u16::from_le_bytes(data)
}

pub fn shake256(data: &[u8]) -> Bytes36 {
    ByteVector(verity_crypto::shake256(data))
}

pub fn xmss_verify(
    ctx: Context<'_>,
    pubkey: &XMSSPubkey,
    message: &Bytes36,
    signature: &XMSSSignature,
) -> bool {
    ctx.xmss.xmss_verify(&pubkey.0, &message.0, &signature.0)
}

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
    // Verify one signature for each index
    if indexed_attestation.signature.len() != indices.len() {
        return Ok(false);
    }
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_ATTESTER,
        Some(indexed_attestation.data.target.epoch),
    )?;
    let signing_root = compute_signing_root(&indexed_attestation.data, domain)?;
    for (index, signature) in indices.iter().zip(indexed_attestation.signature.iter()) {
        if !xmss_verify(
            ctx,
            &at(&state.validators, *index)?.pubkey,
            &signing_root,
            signature,
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Bytes 1 and 2 of compounding withdrawal credentials hold the maximum effective balance in
/// ETH, little-endian. A value outside
/// `[MAX_EFFECTIVE_BALANCE_ELECTRA, MAX_EFFECTIVE_BALANCE_PQ]` means
/// `MAX_EFFECTIVE_BALANCE_ELECTRA`.
pub fn get_max_effective_balance(validator: &Validator) -> Gwei {
    if has_compounding_withdrawal_credential(validator) {
        let credentials = &validator.withdrawal_credentials.0;
        let increments = bytes_to_uint16([credentials[1], credentials[2]]);
        let max_effective_balance = u64::from(increments) * EFFECTIVE_BALANCE_INCREMENT;
        if (MAX_EFFECTIVE_BALANCE_ELECTRA..=MAX_EFFECTIVE_BALANCE_PQ)
            .contains(&max_effective_balance)
        {
            return max_effective_balance;
        }
        MAX_EFFECTIVE_BALANCE_ELECTRA
    } else {
        MIN_ACTIVATION_BALANCE
    }
}

/// Whether `pubkey` is a BLS public key rather than an XMSS public key.
pub fn is_legacy_pubkey(pubkey: &Bytes48) -> bool {
    pubkey.0[..12] != XMSS_DEPOSIT_PREFIX.0
}

/// Whether `proof` reveals the secret that the leaf at index `slot` of the tree under the
/// VRF root of the validator at `validator_index` commits to.
///
/// The walk up the tree is leanVM's (`verity_crypto::vrf::vrf_verify`), the implementation
/// behind the specification's own reference; it is not written a second time here.
pub fn is_valid_vrf_proof(
    state: &BeaconState,
    validator_index: ValidatorIndex,
    slot: Slot,
    proof: &VRFProof,
) -> Result<bool> {
    let mut values = [[0u8; 36]; 33];
    for (value, entry) in values.iter_mut().zip(proof.iter()) {
        *value = entry.0;
    }
    let root = at(&state.validators, validator_index)?.vrf_root;
    Ok(verity_crypto::vrf::vrf_verify(&root.0, slot, &values))
}

pub fn is_pending_validator(pending_deposits: &[PendingDeposit], pubkey: &XMSSPubkey) -> bool {
    pending_deposits
        .iter()
        .any(|pending_deposit| compute_deposit_pubkey(&pending_deposit.pubkey) == *pubkey)
}

/// The signing root for the corresponding signing data: 36 bytes, the 32-byte root and four
/// zero bytes.
pub fn compute_signing_root<T: Ssz>(ssz_object: &T, domain: Domain) -> Result<Bytes36> {
    let signing_root = hash_tree_root(&SigningData {
        object_root: hash_tree_root(ssz_object)?,
        domain,
    })?;
    let mut out = [0u8; 36];
    out[..32].copy_from_slice(&signing_root.0);
    Ok(ByteVector(out))
}

/// The leaf at `index` of a VRF tree, which commits to `secret`.
pub fn compute_vrf_leaf(secret: &Bytes36, index: u64) -> Bytes36 {
    shake256(&concat(&[
        VRF_LEAF_DOMAIN,
        &secret.0,
        &uint_to_bytes(index),
    ]))
}

/// The XMSS public key derived from the BLS public key `pubkey`.
pub fn compute_legacy_xmss_pubkey(pubkey: &Bytes48) -> XMSSPubkey {
    shake256(&concat(&[&pubkey.0, &LEGACY_XMSS_PUBKEY_DOMAIN.0]))
}

/// The VRF root derived from the BLS public key `pubkey`.
pub fn compute_legacy_vrf_root(pubkey: &Bytes48) -> VRFRoot {
    shake256(&concat(&[&pubkey.0, &LEGACY_VRF_ROOT_DOMAIN.0]))
}

/// `XMSSPubkey(pubkey[12:])`.
pub fn xmss_pubkey_of(pubkey: &Bytes48) -> XMSSPubkey {
    let mut out = [0u8; 36];
    out.copy_from_slice(&pubkey.0[12..]);
    ByteVector(out)
}

/// `Bytes48(XMSS_DEPOSIT_PREFIX + pubkey)`.
pub fn deposit_pubkey_of(pubkey: &XMSSPubkey) -> Bytes48 {
    let mut out = [0u8; 48];
    out[..12].copy_from_slice(&XMSS_DEPOSIT_PREFIX.0);
    out[12..].copy_from_slice(&pubkey.0);
    ByteVector(out)
}

/// The XMSS public key that a deposit naming `pubkey` is for.
pub fn compute_deposit_pubkey(pubkey: &Bytes48) -> XMSSPubkey {
    if is_legacy_pubkey(pubkey) {
        return compute_legacy_xmss_pubkey(pubkey);
    }
    xmss_pubkey_of(pubkey)
}

/// The VRF root of the validator that `deposit` creates.
pub fn compute_deposit_vrf_root(deposit: &PendingDeposit) -> VRFRoot {
    if is_legacy_pubkey(&deposit.pubkey) {
        return compute_legacy_vrf_root(&deposit.pubkey);
    }
    let mut out = [0u8; 36];
    out.copy_from_slice(&deposit.signature.0[..36]);
    ByteVector(out)
}

/// Select `size` of `indices` by effective balance, each draw accepted with probability
/// `effective_balance / MAX_EFFECTIVE_BALANCE_PQ`.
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
        let threshold = mul(MAX_EFFECTIVE_BALANCE_PQ, random_value)?;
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
    let selected = compute_balance_weighted_selection(state, &indices, &seed, PTC_SIZE_PQ, false)?;
    Ok(PayloadTimelinessCommittee::try_from(selected)?)
}

/// The attesting set of `epoch`.
pub fn get_attesting_set(state: &BeaconState, epoch: Epoch) -> Result<&AttestingSet> {
    let attesting_set = at(
        state.attesting_sets.as_slice(),
        epoch % ATTESTING_SET_EPOCHS,
    )?;
    ensure!(attesting_set.epoch == epoch);
    Ok(attesting_set)
}

/// The validators that may be chosen to attest at `epoch`.
pub fn get_attesting_candidates(state: &BeaconState, epoch: Epoch) -> Vec<ValidatorIndex> {
    state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, validator)| is_active_validator(validator, epoch) && !validator.slashed)
        .map(|(index, _)| index as u64)
        .collect()
}

/// The validators of the attesting set of `epoch`, in ascending order.
pub fn get_active_validator_indices(
    state: &BeaconState,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let attesting_set = get_attesting_set(state, epoch)?;
    let mut indices: Vec<_> = attesting_set
        .core
        .iter()
        .chain(attesting_set.orbit.iter())
        .copied()
        .collect();
    indices.sort_unstable();
    Ok(indices)
}

/// The proposers of `epoch`, chosen among its attesting candidates.
pub fn get_beacon_proposer_indices(state: &BeaconState, epoch: Epoch) -> Result<ProposerIndices> {
    let indices = get_attesting_candidates(state, epoch);
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)?;
    compute_proposer_indices(state, epoch, &seed, &indices)
}

/// The combined effective balance of every active validator, attesting or not.
pub fn get_total_active_stake(state: &BeaconState) -> Result<Gwei> {
    let epoch = get_current_epoch(state);
    let indices = state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, validator)| is_active_validator(validator, epoch))
        .map(|(index, _)| index as u64)
        .collect();
    get_total_balance(state, &indices)
}

pub fn get_total_core_balance(state: &BeaconState) -> Result<Gwei> {
    let core = &get_attesting_set(state, get_current_epoch(state))?.core;
    get_total_balance(state, &core.iter().copied().collect())
}

pub fn get_core_target_balance(state: &BeaconState, epoch: Epoch) -> Result<Gwei> {
    let participants = get_unslashed_participating_indices(state, TIMELY_TARGET_FLAG_INDEX, epoch)?;
    let core_participants = get_attesting_set(state, epoch)?
        .core
        .iter()
        .copied()
        .filter(|index| participants.contains(index))
        .collect();
    get_total_balance(state, &core_participants)
}

pub fn get_base_reward_per_increment(state: &BeaconState) -> Result<Gwei> {
    div(
        mul(EFFECTIVE_BALANCE_INCREMENT, BASE_REWARD_FACTOR)?,
        integer_squareroot(get_total_active_stake(state)?),
    )
}

/// The base reward of an attester of `epoch`: an orbit validator's is scaled up by the share
/// of orbit candidates that were chosen.
pub fn get_attester_base_reward(
    state: &BeaconState,
    index: ValidatorIndex,
    epoch: Epoch,
) -> Result<Gwei> {
    let base_reward = get_base_reward(state, index)?;
    let attesting_set = get_attesting_set(state, epoch)?;
    if !attesting_set.orbit.contains(&index) {
        return Ok(base_reward);
    }
    div(
        mul(base_reward, attesting_set.orbit_candidate_count)?,
        attesting_set.orbit.len() as u64,
    )
}

pub fn get_eligible_validator_indices(state: &BeaconState) -> Result<Vec<ValidatorIndex>> {
    let previous_epoch = get_previous_epoch(state);
    let attesting_indices: BTreeSet<_> = get_active_validator_indices(state, previous_epoch)?
        .into_iter()
        .collect();
    Ok(state
        .validators
        .iter()
        .enumerate()
        .filter(|(index, validator)| {
            attesting_indices.contains(&(*index as u64))
                || (validator.slashed && previous_epoch + 1 < validator.withdrawable_epoch)
        })
        .map(|(index, _)| index as u64)
        .collect())
}

/// The effective balance that may enter the core in one epoch.
pub fn get_core_entry_churn_limit(ctx: Context<'_>, state: &BeaconState) -> Result<Gwei> {
    Ok(get_consolidation_churn_limit(ctx, state)? / 2)
}

/// The rank of `index` for a core seat at `epoch`: the lower, the better. Larger effective
/// balances come first, ties are broken by a hash of the epoch's seed.
pub fn get_core_rank(
    state: &BeaconState,
    epoch: Epoch,
    index: ValidatorIndex,
) -> Result<(Gwei, u64, ValidatorIndex)> {
    let seed = get_seed(state, epoch, DOMAIN_ORBIT)?;
    core_rank(state, &seed, index)
}

/// [`get_core_rank`], with the epoch's seed already read.
pub(crate) fn core_rank(
    state: &BeaconState,
    seed: &Bytes32,
    index: ValidatorIndex,
) -> Result<(Gwei, u64, ValidatorIndex)> {
    Ok((
        sub(
            MAX_EFFECTIVE_BALANCE_PQ,
            at(&state.validators, index)?.effective_balance,
        )?,
        bytes_to_uint64(&sha256(&concat(&[&seed.0, &uint_to_bytes(index)])).0[..8]),
        index,
    ))
}

pub fn initiate_validator_exit(
    ctx: Context<'_>,
    state: &mut BeaconState,
    index: ValidatorIndex,
) -> Result<()> {
    let validator = at(&state.validators, index)?;
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    let effective_balance = validator.effective_balance;
    let exit_queue_epoch = compute_exit_epoch_and_update_churn(ctx, state, effective_balance)?;
    let validator = at_mut(&mut state.validators, index)?;
    validator.exit_epoch = exit_queue_epoch;
    validator.withdrawable_epoch = add(
        validator.exit_epoch,
        ctx.config.min_validator_withdrawability_delay,
    )?;
    Ok(())
}

/// `len(get_active_validator_indices(state, epoch))`, without building the list.
pub fn active_validator_count(state: &BeaconState, epoch: Epoch) -> Result<u64> {
    let attesting_set = get_attesting_set(state, epoch)?;
    Ok((attesting_set.core.len() + attesting_set.orbit.len()) as u64)
}
