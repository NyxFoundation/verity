//! Helper functions: math, crypto, predicates, misc, accessors and mutators.

use std::collections::BTreeSet;

use verity_types::{
    AttestationData, AttestingSet, BeaconState, BuilderPendingPayment, Bytes32, Bytes36, Bytes48,
    CommitteeBits, Domain, DomainType, Epoch, Fork, ForkData, Gwei, IndexedAttestation,
    PayloadTimelinessCommittee, PendingDeposit, ProposerIndices, Root, SigningData, Slot, VRFProof,
    VRFRoot, Validator, ValidatorIndex, Version, XMSSPubkey, XMSSSignature,
    constants::*,
    preset::*,
    ssz::{self, ByteVector, Ssz},
};

use super::Context;
use crate::error::{Error, Result, ensure};

// ------------------------------------------------------------------------------- arithmetic
//
// The specification's `uint64` raises when a result leaves its range. These are its
// operators.

pub fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Arithmetic)
}

pub fn sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b).ok_or(Error::Arithmetic)
}

pub fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(Error::Arithmetic)
}

pub fn div(a: u64, b: u64) -> Result<u64> {
    a.checked_div(b).ok_or(Error::Arithmetic)
}

pub fn rem(a: u64, b: u64) -> Result<u64> {
    a.checked_rem(b).ok_or(Error::Arithmetic)
}

/// `sum(values)`.
pub fn sum(values: impl IntoIterator<Item = u64>) -> Result<u64> {
    values.into_iter().try_fold(0u64, add)
}

/// `sequence[index]`.
pub fn at<T>(sequence: &[T], index: u64) -> Result<&T> {
    usize::try_from(index)
        .ok()
        .and_then(|index| sequence.get(index))
        .ok_or(Error::Index)
}

/// `sequence[index]`, to assign to.
pub fn at_mut<T>(sequence: &mut [T], index: u64) -> Result<&mut T> {
    usize::try_from(index)
        .ok()
        .and_then(|index| sequence.get_mut(index))
        .ok_or(Error::Index)
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ------------------------------------------------------------------------------------- math

pub fn get_set_bit_count(bits: impl IntoIterator<Item = bool>) -> u64 {
    bits.into_iter().filter(|bit| *bit).count() as u64
}

/// The largest integer `x` such that `x**2 <= n`.
pub fn integer_squareroot(n: u64) -> u64 {
    if n == UINT64_MAX {
        return UINT64_MAX_SQRT;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

pub fn uint_to_bytes(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}

/// `bytes_to_uint64(data)`: `data`, at most 8 bytes, as a little-endian integer.
pub fn bytes_to_uint64(data: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..data.len()].copy_from_slice(data);
    u64::from_le_bytes(bytes)
}

pub fn bytes_to_uint16(data: [u8; 2]) -> u16 {
    u16::from_le_bytes(data)
}

pub fn saturating_sub(a: u64, b: u64) -> u64 {
    a.saturating_sub(b)
}

// ----------------------------------------------------------------------------------- crypto

pub fn sha256(data: &[u8]) -> Bytes32 {
    ByteVector(verity_crypto::hash(data))
}

pub fn shake256(data: &[u8]) -> Bytes36 {
    ByteVector(verity_crypto::shake256(data))
}

pub fn hash_tree_root<T: Ssz>(object: &T) -> Result<Root> {
    Ok(ByteVector(ssz::hash_tree_root(object)?))
}

pub fn xmss_verify(
    ctx: Context<'_>,
    pubkey: &XMSSPubkey,
    message: &Bytes36,
    signature: &XMSSSignature,
) -> bool {
    ctx.xmss.xmss_verify(&pubkey.0, &message.0, &signature.0)
}

// ------------------------------------------------------------------------------- predicates

pub fn is_active_validator(validator: &Validator, epoch: Epoch) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

pub fn is_eligible_for_activation_queue(validator: &Validator) -> bool {
    validator.activation_eligibility_epoch == FAR_FUTURE_EPOCH
        && validator.effective_balance >= MIN_ACTIVATION_BALANCE
}

pub fn is_eligible_for_activation(state: &BeaconState, validator: &Validator) -> bool {
    validator.activation_eligibility_epoch <= state.finalized_checkpoint.epoch
        && validator.activation_epoch == FAR_FUTURE_EPOCH
}

pub fn is_slashable_validator(validator: &Validator, epoch: Epoch) -> bool {
    !validator.slashed
        && validator.activation_epoch <= epoch
        && epoch < validator.withdrawable_epoch
}

pub fn is_slashable_attestation_data(data_1: &AttestationData, data_2: &AttestationData) -> bool {
    // Double vote
    (data_1 != data_2 && data_1.target.epoch == data_2.target.epoch)
        // Surround vote
        || (data_1.source.epoch < data_2.source.epoch && data_2.target.epoch < data_1.target.epoch)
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

pub fn has_eth1_withdrawal_credential(validator: &Validator) -> bool {
    validator.withdrawal_credentials.0[..1] == ETH1_ADDRESS_WITHDRAWAL_PREFIX.0
}

pub fn is_compounding_withdrawal_credential(withdrawal_credentials: &Bytes32) -> bool {
    withdrawal_credentials.0[..1] == COMPOUNDING_WITHDRAWAL_PREFIX.0
}

pub fn has_compounding_withdrawal_credential(validator: &Validator) -> bool {
    is_compounding_withdrawal_credential(&validator.withdrawal_credentials)
}

pub fn has_execution_withdrawal_credential(validator: &Validator) -> bool {
    has_eth1_withdrawal_credential(validator) || has_compounding_withdrawal_credential(validator)
}

pub fn is_builder_withdrawal_credential(withdrawal_credentials: &Bytes32) -> bool {
    withdrawal_credentials.0[..1] == BUILDER_WITHDRAWAL_PREFIX.0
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

pub fn is_fully_withdrawable_validator(validator: &Validator, balance: Gwei, epoch: Epoch) -> bool {
    has_execution_withdrawal_credential(validator)
        && validator.withdrawable_epoch <= epoch
        && balance > 0
}

pub fn is_partially_withdrawable_validator(validator: &Validator, balance: Gwei) -> bool {
    let max_effective_balance = get_max_effective_balance(validator);
    let has_max_effective_balance = validator.effective_balance == max_effective_balance;
    let has_excess_balance = balance > max_effective_balance;
    has_execution_withdrawal_credential(validator)
        && has_max_effective_balance
        && has_excess_balance
}

pub fn is_eligible_for_partial_withdrawals(validator: &Validator, balance: Gwei) -> bool {
    let has_sufficient_effective_balance = validator.effective_balance >= MIN_ACTIVATION_BALANCE;
    let has_excess_balance = balance > MIN_ACTIVATION_BALANCE;
    validator.exit_epoch == FAR_FUTURE_EPOCH
        && has_sufficient_effective_balance
        && has_excess_balance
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

pub fn is_builder_index(validator_index: ValidatorIndex) -> bool {
    validator_index & BUILDER_INDEX_FLAG != 0
}

pub fn is_active_builder(state: &BeaconState, builder_index: u64) -> Result<bool> {
    let builder = at(&state.builders, builder_index)?;
    // Placement in builder list is finalized, and has not initiated exit
    Ok(builder.deposit_epoch < state.finalized_checkpoint.epoch
        && builder.withdrawable_epoch == FAR_FUTURE_EPOCH)
}

pub fn is_attestation_same_slot(state: &BeaconState, data: &AttestationData) -> Result<bool> {
    if data.slot == 0 {
        return Ok(true);
    }
    let blockroot = data.beacon_block_root;
    let slot_blockroot = get_block_root_at_slot(state, data.slot)?;
    let prev_blockroot = get_block_root_at_slot(state, data.slot - 1)?;
    Ok(blockroot == slot_blockroot && blockroot != prev_blockroot)
}

// ------------------------------------------------------------------------------------- misc

/// The whole shuffling of `index_count` positions: entry `i` is `compute_shuffled_index(i)`.
pub fn compute_shuffled_permutation(index_count: u64, seed: &Bytes32) -> Result<Vec<u64>> {
    // Swap or not (https://link.springer.com/content/pdf/10.1007%2F978-3-642-32009-5_1.pdf)
    // See the 'generalized domain' algorithm on page 3
    let count = usize::try_from(index_count).map_err(|_| Error::Index)?;
    let mut indices: Vec<u64> = (0..index_count).collect();
    let mut source_by_bucket: Vec<Option<Bytes32>> = vec![None; count.div_ceil(256)];
    for current_round in 0..SHUFFLE_ROUND_COUNT {
        let round_bytes = [current_round as u8];
        let pivot = rem(
            bytes_to_uint64(&sha256(&concat(&[&seed.0, &round_bytes])).0[..8]),
            index_count,
        )?;
        source_by_bucket.fill(None);
        for index in &mut indices {
            let flip = (pivot + index_count - *index) % index_count;
            let position = (*index).max(flip);
            let position_bucket = position / 256;
            let source = source_by_bucket[position_bucket as usize].get_or_insert_with(|| {
                sha256(&concat(&[
                    &seed.0,
                    &round_bytes,
                    &(position_bucket as u32).to_le_bytes(),
                ]))
            });
            let byte_val = source.0[((position % 256) / 8) as usize];
            let bit = (byte_val >> (position % 8)) % 2;
            if bit == 1 {
                *index = flip;
            }
        }
    }
    Ok(indices)
}

pub fn compute_shuffled_index(index: u64, index_count: u64, seed: &Bytes32) -> Result<u64> {
    ensure!(index < index_count);
    Ok(compute_shuffled_permutation(index_count, seed)?[index as usize])
}

pub fn compute_committee(
    indices: &[ValidatorIndex],
    seed: &Bytes32,
    index: u64,
    count: u64,
) -> Result<Vec<ValidatorIndex>> {
    let len = indices.len() as u64;
    let start = div(mul(len, index)?, count)?;
    let end = div(mul(len, add(index, 1)?)?, count)?;
    if start >= end {
        return Ok(Vec::new());
    }
    ensure!(end <= len);
    let permutation = compute_shuffled_permutation(len, seed)?;
    Ok((start..end)
        .map(|i| indices[permutation[i as usize] as usize])
        .collect())
}

pub fn compute_epoch_at_slot(slot: Slot) -> Epoch {
    slot / SLOTS_PER_EPOCH
}

pub fn compute_start_slot_at_epoch(epoch: Epoch) -> Result<Slot> {
    mul(epoch, SLOTS_PER_EPOCH)
}

pub fn compute_activation_exit_epoch(epoch: Epoch) -> Result<Epoch> {
    add(add(epoch, 1)?, MAX_SEED_LOOKAHEAD)
}

pub fn compute_fork_data_root(
    current_version: Version,
    genesis_validators_root: Root,
) -> Result<Root> {
    hash_tree_root(&ForkData {
        current_version,
        genesis_validators_root,
    })
}

pub fn compute_domain(
    domain_type: DomainType,
    fork_version: Version,
    genesis_validators_root: Root,
) -> Result<Domain> {
    let fork_data_root = compute_fork_data_root(fork_version, genesis_validators_root)?;
    let mut domain = [0u8; 32];
    domain[..4].copy_from_slice(&domain_type.0);
    domain[4..].copy_from_slice(&fork_data_root.0[..28]);
    Ok(ByteVector(domain))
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

pub fn get_committee_indices(committee_bits: &CommitteeBits) -> Vec<u64> {
    committee_bits
        .iter()
        .enumerate()
        .filter(|(_, bit)| *bit)
        .map(|(index, _)| index as u64)
        .collect()
}

pub fn convert_builder_index_to_validator_index(builder_index: u64) -> ValidatorIndex {
    builder_index | BUILDER_INDEX_FLAG
}

pub fn convert_validator_index_to_builder_index(validator_index: ValidatorIndex) -> u64 {
    validator_index & !BUILDER_INDEX_FLAG
}

pub fn add_flag(flags: u8, flag_index: u64) -> u8 {
    flags | (1u8 << flag_index)
}

pub fn has_flag(flags: u8, flag_index: u64) -> bool {
    let flag = 1u8 << flag_index;
    flags & flag == flag
}

/// `BlobParameters`: the epoch a blob limit starts at, and the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobParameters {
    pub epoch: Epoch,
    pub max_blobs_per_block: u64,
}

pub fn get_blob_parameters(ctx: Context<'_>, epoch: Epoch) -> BlobParameters {
    let mut schedule = ctx.config.blob_schedule.clone();
    schedule.sort_by_key(|entry| core::cmp::Reverse(entry.epoch));
    for entry in schedule {
        if epoch >= entry.epoch {
            return BlobParameters {
                epoch: entry.epoch,
                max_blobs_per_block: entry.max_blobs_per_block,
            };
        }
    }
    BlobParameters {
        epoch: ctx.config.electra_fork_epoch,
        max_blobs_per_block: ctx.config.max_blobs_per_block_electra,
    }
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

pub fn compute_proposer_indices(
    state: &BeaconState,
    epoch: Epoch,
    seed: &Bytes32,
    indices: &[ValidatorIndex],
) -> Result<ProposerIndices> {
    let start_slot = compute_start_slot_at_epoch(epoch)?;
    let mut proposers = Vec::with_capacity(SLOTS_PER_EPOCH as usize);
    for index in 0..SLOTS_PER_EPOCH {
        let seed = sha256(&concat(&[&seed.0, &uint_to_bytes(add(start_slot, index)?)]));
        proposers.push(compute_balance_weighted_selection(state, indices, &seed, 1, true)?[0]);
    }
    Ok(ProposerIndices::try_from(proposers)?)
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

// -------------------------------------------------------------------------------- accessors

pub fn get_current_epoch(state: &BeaconState) -> Epoch {
    compute_epoch_at_slot(state.slot)
}

pub fn get_previous_epoch(state: &BeaconState) -> Epoch {
    saturating_sub(get_current_epoch(state), 1)
}

pub fn get_block_root(state: &BeaconState, epoch: Epoch) -> Result<Root> {
    get_block_root_at_slot(state, compute_start_slot_at_epoch(epoch)?)
}

pub fn get_block_root_at_slot(state: &BeaconState, slot: Slot) -> Result<Root> {
    ensure!(slot < state.slot && state.slot <= add(slot, SLOTS_PER_HISTORICAL_ROOT)?);
    Ok(*at(
        state.block_roots.as_slice(),
        slot % SLOTS_PER_HISTORICAL_ROOT,
    )?)
}

pub fn get_randao_mix(state: &BeaconState, epoch: Epoch) -> Result<Bytes32> {
    Ok(*at(
        state.randao_mixes.as_slice(),
        epoch % EPOCHS_PER_HISTORICAL_VECTOR,
    )?)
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

pub fn get_seed(state: &BeaconState, epoch: Epoch, domain_type: DomainType) -> Result<Bytes32> {
    // Avoid underflow
    let mix = get_randao_mix(
        state,
        sub(
            sub(
                add(epoch, EPOCHS_PER_HISTORICAL_VECTOR)?,
                MIN_SEED_LOOKAHEAD,
            )?,
            1,
        )?,
    )?;
    Ok(sha256(&concat(&[
        &domain_type.0,
        &uint_to_bytes(epoch),
        &mix.0,
    ])))
}

pub fn get_committee_count_per_slot(state: &BeaconState, epoch: Epoch) -> Result<u64> {
    let active = get_attesting_set(state, epoch)?;
    let count = (active.core.len() + active.orbit.len()) as u64;
    Ok(1.max(MAX_COMMITTEES_PER_SLOT.min(count / SLOTS_PER_EPOCH / TARGET_COMMITTEE_SIZE)))
}

pub fn get_beacon_committee(
    state: &BeaconState,
    slot: Slot,
    index: u64,
) -> Result<Vec<ValidatorIndex>> {
    let epoch = compute_epoch_at_slot(slot);
    let committees_per_slot = get_committee_count_per_slot(state, epoch)?;
    compute_committee(
        &get_active_validator_indices(state, epoch)?,
        &get_seed(state, epoch, DOMAIN_BEACON_ATTESTER)?,
        add(mul(slot % SLOTS_PER_EPOCH, committees_per_slot)?, index)?,
        mul(committees_per_slot, SLOTS_PER_EPOCH)?,
    )
}

pub fn get_beacon_proposer_index(state: &BeaconState) -> Result<ValidatorIndex> {
    Ok(*at(
        state.proposer_lookahead.as_slice(),
        state.slot % SLOTS_PER_EPOCH,
    )?)
}

/// The proposers of `epoch`, chosen among its attesting candidates.
pub fn get_beacon_proposer_indices(state: &BeaconState, epoch: Epoch) -> Result<ProposerIndices> {
    let indices = get_attesting_candidates(state, epoch);
    let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)?;
    compute_proposer_indices(state, epoch, &seed, &indices)
}

/// The combined effective balance of `indices`, at least `EFFECTIVE_BALANCE_INCREMENT`.
pub fn get_total_balance(state: &BeaconState, indices: &BTreeSet<ValidatorIndex>) -> Result<Gwei> {
    let mut total = 0u64;
    for index in indices {
        total = add(total, at(&state.validators, *index)?.effective_balance)?;
    }
    Ok(EFFECTIVE_BALANCE_INCREMENT.max(total))
}

pub fn get_total_active_balance(state: &BeaconState) -> Result<Gwei> {
    let indices = get_active_validator_indices(state, get_current_epoch(state))?;
    get_total_balance(state, &indices.into_iter().collect())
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

pub fn get_domain(
    ctx: Context<'_>,
    state: &BeaconState,
    domain_type: DomainType,
    epoch: Option<Epoch>,
) -> Result<Domain> {
    let epoch = epoch.unwrap_or_else(|| get_current_epoch(state));
    let Fork {
        previous_version,
        current_version,
        epoch: fork_epoch,
    } = state.fork;
    let fork_version = if epoch < fork_epoch {
        previous_version
    } else {
        current_version
    };
    let _ = ctx;
    compute_domain(domain_type, fork_version, state.genesis_validators_root)
}

pub fn get_indexed_attestation(
    state: &BeaconState,
    attestation: &verity_types::Attestation,
) -> Result<IndexedAttestation> {
    let attesting_indices = get_attesting_indices(state, attestation)?;
    Ok(IndexedAttestation {
        attesting_indices: attesting_indices.into_iter().collect::<Vec<_>>().into(),
        data: attestation.data.clone(),
        signature: attestation.signature.clone(),
    })
}

pub fn get_attesting_indices(
    state: &BeaconState,
    attestation: &verity_types::Attestation,
) -> Result<BTreeSet<ValidatorIndex>> {
    let mut output = BTreeSet::new();
    let committee_indices = get_committee_indices(&attestation.committee_bits);
    let mut committee_offset = 0usize;
    for committee_index in committee_indices {
        let committee = get_beacon_committee(state, attestation.data.slot, committee_index)?;
        for (index, attester_index) in committee.iter().enumerate() {
            ensure!(committee_offset + index < attestation.aggregation_bits.len());
            if attestation.aggregation_bits.get(committee_offset + index) {
                output.insert(*attester_index);
            }
        }
        committee_offset += committee.len();
    }
    Ok(output)
}

pub fn get_base_reward_per_increment(state: &BeaconState) -> Result<Gwei> {
    div(
        mul(EFFECTIVE_BALANCE_INCREMENT, BASE_REWARD_FACTOR)?,
        integer_squareroot(get_total_active_stake(state)?),
    )
}

pub fn get_base_reward(state: &BeaconState, index: ValidatorIndex) -> Result<Gwei> {
    let increments = at(&state.validators, index)?.effective_balance / EFFECTIVE_BALANCE_INCREMENT;
    mul(increments, get_base_reward_per_increment(state)?)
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

pub fn get_unslashed_participating_indices(
    state: &BeaconState,
    flag_index: u64,
    epoch: Epoch,
) -> Result<BTreeSet<ValidatorIndex>> {
    ensure!(epoch == get_previous_epoch(state) || epoch == get_current_epoch(state));
    let epoch_participation = if epoch == get_current_epoch(state) {
        &state.current_epoch_participation
    } else {
        &state.previous_epoch_participation
    };
    let mut participating = BTreeSet::new();
    for index in get_active_validator_indices(state, epoch)? {
        if has_flag(*at(epoch_participation, index)?, flag_index)
            && !at(&state.validators, index)?.slashed
        {
            participating.insert(index);
        }
    }
    Ok(participating)
}

pub fn get_attestation_participation_flag_indices(
    state: &BeaconState,
    data: &AttestationData,
    inclusion_delay: u64,
    parent_slot: Slot,
) -> Result<Vec<u64>> {
    // Matching source
    let justified_checkpoint = if data.target.epoch == get_current_epoch(state) {
        &state.current_justified_checkpoint
    } else {
        &state.previous_justified_checkpoint
    };
    let is_matching_source = data.source == *justified_checkpoint;
    // Matching target
    let target_root = get_block_root(state, data.target.epoch)?;
    let target_root_matches = data.target.root == target_root;
    let is_matching_target = is_matching_source && target_root_matches;
    let payload_matches = if is_attestation_same_slot(state, data)? {
        ensure!(data.index == 0);
        true
    } else {
        let slot_index = (parent_slot % SLOTS_PER_HISTORICAL_ROOT) as usize;
        let payload_index = state.execution_payload_availability.get(slot_index);
        data.index == u64::from(payload_index)
    };
    // Matching head
    let head_root = get_block_root_at_slot(state, data.slot)?;
    let head_root_matches = data.beacon_block_root == head_root;
    let is_matching_head = is_matching_target && head_root_matches && payload_matches;
    ensure!(is_matching_source);
    let mut participation_flag_indices = Vec::new();
    if is_matching_source && inclusion_delay <= integer_squareroot(SLOTS_PER_EPOCH) {
        participation_flag_indices.push(TIMELY_SOURCE_FLAG_INDEX);
    }
    if is_matching_target {
        participation_flag_indices.push(TIMELY_TARGET_FLAG_INDEX);
    }
    if is_matching_head && inclusion_delay == MIN_ATTESTATION_INCLUSION_DELAY {
        participation_flag_indices.push(TIMELY_HEAD_FLAG_INDEX);
    }
    Ok(participation_flag_indices)
}

pub fn get_finality_delay(state: &BeaconState) -> Result<Epoch> {
    sub(get_previous_epoch(state), state.finalized_checkpoint.epoch)
}

pub fn is_in_inactivity_leak(state: &BeaconState) -> Result<bool> {
    Ok(get_finality_delay(state)? > MIN_EPOCHS_TO_INACTIVITY_PENALTY)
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

pub fn get_activation_churn_limit(ctx: Context<'_>, state: &BeaconState) -> Result<Gwei> {
    let churn = ctx.config.min_per_epoch_churn_limit_electra.max(div(
        get_total_active_balance(state)?,
        ctx.config.churn_limit_quotient_gloas,
    )?);
    let churn = churn - churn % EFFECTIVE_BALANCE_INCREMENT;
    Ok(ctx
        .config
        .max_per_epoch_activation_churn_limit_gloas
        .min(churn))
}

pub fn get_exit_churn_limit(ctx: Context<'_>, state: &BeaconState) -> Result<Gwei> {
    let churn = ctx.config.min_per_epoch_churn_limit_electra.max(div(
        get_total_active_balance(state)?,
        ctx.config.churn_limit_quotient_gloas,
    )?);
    Ok(churn - churn % EFFECTIVE_BALANCE_INCREMENT)
}

pub fn get_consolidation_churn_limit(ctx: Context<'_>, state: &BeaconState) -> Result<Gwei> {
    let churn = div(
        get_total_active_balance(state)?,
        ctx.config.consolidation_churn_limit_quotient,
    )?;
    Ok(churn - churn % EFFECTIVE_BALANCE_INCREMENT)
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

pub fn get_pending_balance_to_withdraw(
    state: &BeaconState,
    validator_index: ValidatorIndex,
) -> Result<Gwei> {
    sum(state
        .pending_partial_withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.validator_index == validator_index)
        .map(|withdrawal| withdrawal.amount))
}

pub fn get_pending_balance_to_withdraw_for_builder(
    state: &BeaconState,
    builder_index: u64,
) -> Result<Gwei> {
    let withdrawals = state
        .builder_pending_withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.builder_index == builder_index)
        .map(|withdrawal| withdrawal.amount);
    let payments = state
        .builder_pending_payments
        .iter()
        .filter(|payment| payment.withdrawal.builder_index == builder_index)
        .map(|payment| payment.withdrawal.amount);
    sum(withdrawals.chain(payments))
}

pub fn can_builder_cover_bid(
    state: &BeaconState,
    builder_index: u64,
    bid_amount: Gwei,
) -> Result<bool> {
    let builder_balance = at(&state.builders, builder_index)?.balance;
    let pending_withdrawals_amount =
        get_pending_balance_to_withdraw_for_builder(state, builder_index)?;
    let min_balance = add(MIN_DEPOSIT_AMOUNT, pending_withdrawals_amount)?;
    if builder_balance < min_balance {
        return Ok(false);
    }
    Ok(builder_balance - min_balance >= bid_amount)
}

pub fn get_builder_payment_quorum_threshold(state: &BeaconState) -> Result<Gwei> {
    let per_slot_balance = get_total_active_balance(state)? / SLOTS_PER_EPOCH;
    let quorum = mul(per_slot_balance, BUILDER_PAYMENT_THRESHOLD_NUMERATOR)?;
    Ok(quorum / BUILDER_PAYMENT_THRESHOLD_DENOMINATOR)
}

/// The index of the validator with `pubkey`: `validator_pubkeys.index(pubkey)`.
pub fn validator_index_of(state: &BeaconState, pubkey: &XMSSPubkey) -> Option<ValidatorIndex> {
    state
        .validators
        .iter()
        .position(|validator| validator.pubkey == *pubkey)
        .map(|i| i as u64)
}

/// The index of the builder with `pubkey`: `builder_pubkeys.index(pubkey)`.
pub fn builder_index_of(state: &BeaconState, pubkey: &XMSSPubkey) -> Option<u64> {
    state
        .builders
        .iter()
        .position(|builder| builder.pubkey == *pubkey)
        .map(|i| i as u64)
}

// --------------------------------------------------------------------------------- mutators

pub fn increase_balance(state: &mut BeaconState, index: ValidatorIndex, delta: Gwei) -> Result<()> {
    let balance = at_mut(&mut state.balances, index)?;
    *balance = add(*balance, delta)?;
    Ok(())
}

pub fn decrease_balance(state: &mut BeaconState, index: ValidatorIndex, delta: Gwei) -> Result<()> {
    let balance = at_mut(&mut state.balances, index)?;
    *balance = saturating_sub(*balance, delta);
    Ok(())
}

pub fn compute_exit_epoch_and_update_churn(
    ctx: Context<'_>,
    state: &mut BeaconState,
    exit_balance: Gwei,
) -> Result<Epoch> {
    let mut earliest_exit_epoch = state
        .earliest_exit_epoch
        .max(compute_activation_exit_epoch(get_current_epoch(state))?);
    let per_epoch_churn = get_exit_churn_limit(ctx, state)?;
    // New epoch for exits.
    let mut exit_balance_to_consume = if state.earliest_exit_epoch < earliest_exit_epoch {
        per_epoch_churn
    } else {
        state.exit_balance_to_consume
    };
    // Exit doesn't fit in the current earliest epoch.
    if exit_balance > exit_balance_to_consume {
        let balance_to_process = exit_balance - exit_balance_to_consume;
        let additional_epochs = add(div(balance_to_process - 1, per_epoch_churn)?, 1)?;
        earliest_exit_epoch = add(earliest_exit_epoch, additional_epochs)?;
        exit_balance_to_consume = add(
            exit_balance_to_consume,
            mul(additional_epochs, per_epoch_churn)?,
        )?;
    }
    // Consume the balance and update state variables.
    state.exit_balance_to_consume = sub(exit_balance_to_consume, exit_balance)?;
    state.earliest_exit_epoch = earliest_exit_epoch;
    Ok(state.earliest_exit_epoch)
}

pub fn compute_consolidation_epoch_and_update_churn(
    ctx: Context<'_>,
    state: &mut BeaconState,
    consolidation_balance: Gwei,
) -> Result<Epoch> {
    let mut earliest_consolidation_epoch = state
        .earliest_consolidation_epoch
        .max(compute_activation_exit_epoch(get_current_epoch(state))?);
    let per_epoch_consolidation_churn = get_consolidation_churn_limit(ctx, state)?;
    // New epoch for consolidations.
    let mut consolidation_balance_to_consume =
        if state.earliest_consolidation_epoch < earliest_consolidation_epoch {
            per_epoch_consolidation_churn
        } else {
            state.consolidation_balance_to_consume
        };
    // Consolidation doesn't fit in the current earliest epoch.
    if consolidation_balance > consolidation_balance_to_consume {
        let balance_to_process = consolidation_balance - consolidation_balance_to_consume;
        let additional_epochs = add(
            div(balance_to_process - 1, per_epoch_consolidation_churn)?,
            1,
        )?;
        earliest_consolidation_epoch = add(earliest_consolidation_epoch, additional_epochs)?;
        consolidation_balance_to_consume = add(
            consolidation_balance_to_consume,
            mul(additional_epochs, per_epoch_consolidation_churn)?,
        )?;
    }
    // Consume the balance and update state variables.
    state.consolidation_balance_to_consume =
        sub(consolidation_balance_to_consume, consolidation_balance)?;
    state.earliest_consolidation_epoch = earliest_consolidation_epoch;
    Ok(state.earliest_consolidation_epoch)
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

pub fn slash_validator(
    ctx: Context<'_>,
    state: &mut BeaconState,
    slashed_index: ValidatorIndex,
    whistleblower_index: Option<ValidatorIndex>,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    initiate_validator_exit(ctx, state, slashed_index)?;
    let validator = at_mut(&mut state.validators, slashed_index)?;
    validator.slashed = true;
    validator.withdrawable_epoch = validator
        .withdrawable_epoch
        .max(add(epoch, EPOCHS_PER_SLASHINGS_VECTOR)?);
    let effective_balance = validator.effective_balance;
    let slashings = at_mut(
        state.slashings.as_mut_slice(),
        epoch % EPOCHS_PER_SLASHINGS_VECTOR,
    )?;
    *slashings = add(*slashings, effective_balance)?;
    let slashing_penalty = effective_balance / MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA;
    decrease_balance(state, slashed_index, slashing_penalty)?;

    // Apply proposer and whistleblower rewards
    let proposer_index = get_beacon_proposer_index(state)?;
    let whistleblower_index = whistleblower_index.unwrap_or(proposer_index);
    let whistleblower_reward = effective_balance / WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA;
    let proposer_reward = mul(whistleblower_reward, PROPOSER_WEIGHT)? / WEIGHT_DENOMINATOR;
    increase_balance(state, proposer_index, proposer_reward)?;
    increase_balance(
        state,
        whistleblower_index,
        sub(whistleblower_reward, proposer_reward)?,
    )?;

    // Remove pending builder payments for blocks proposed by the slashed validator
    for payment in state.builder_pending_payments.iter_mut() {
        if payment.proposer_index == slashed_index {
            *payment = BuilderPendingPayment::default();
        }
    }
    Ok(())
}

/// `list[index] = value`, or `list.append(value)` when `index` is the length.
pub fn set_or_append_list<T>(list: &mut Vec<T>, index: u64, value: T) -> Result<()> {
    if index == list.len() as u64 {
        list.push(value);
    } else {
        *at_mut(list, index)? = value;
    }
    Ok(())
}
