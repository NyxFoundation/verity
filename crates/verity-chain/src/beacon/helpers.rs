//! Constants, accessors, predicates and mutators the Gloas transition is built from.
//!
//! Each function is the specification function its doc comment names, at `v1.7.0`.
//! Validator indices are bare `u64`s inside this module and wrapped only where a container
//! field requires the newtype.

use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use libssz_types::{ProgressiveList, SszVector};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, XofReader};
use verity_types::beacon::{
    AttestingSet, BeaconState, BlsPubkey, BlsSignature, BuilderPendingPayment, Epoch,
    PendingDeposit, Validator, Version, XmssSignature, compute_fork_data_root, xmss,
};
use verity_types::{Bytes32, Slot, ValidatorIndex};

use super::{Bls, ChainConfig, Invalid, ensure};

// --- Presets (mainnet) and constants -------------------------------------------------------

pub const SLOTS_PER_EPOCH: u64 = 32;
pub const SLOTS_PER_HISTORICAL_ROOT: u64 = 8192;
pub const EPOCHS_PER_HISTORICAL_VECTOR: u64 = 65_536;
pub const EPOCHS_PER_SLASHINGS_VECTOR: u64 = 8192;
pub const EPOCHS_PER_ETH1_VOTING_PERIOD: u64 = 64;
pub const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 256;
pub const MIN_SEED_LOOKAHEAD: u64 = 1;
pub const MAX_SEED_LOOKAHEAD: u64 = 4;
pub const MIN_EPOCHS_TO_INACTIVITY_PENALTY: u64 = 4;
pub const MIN_ATTESTATION_INCLUSION_DELAY: u64 = 1;
pub const MAX_COMMITTEES_PER_SLOT: u64 = 64;
pub const TARGET_COMMITTEE_SIZE: u64 = 128;
pub const MAX_VALIDATORS_PER_COMMITTEE: u64 = 2048;
pub const SHUFFLE_ROUND_COUNT: u8 = 90;
pub const SYNC_COMMITTEE_SIZE: u64 = 512;
pub const PTC_SIZE: u64 = 512;
/// `[New in Izar]`
pub const PTC_SIZE_IZAR: u64 = 64;
/// `[New in Izar:EIP8558]`
pub const ATTESTING_SET_EPOCHS: u64 = 3;

pub const FAR_FUTURE_EPOCH: Epoch = u64::MAX;
pub const EFFECTIVE_BALANCE_INCREMENT: u64 = 1_000_000_000;
pub const MIN_DEPOSIT_AMOUNT: u64 = 1_000_000_000;
pub const MIN_ACTIVATION_BALANCE: u64 = 32_000_000_000;
pub const MAX_EFFECTIVE_BALANCE_ELECTRA: u64 = 2_048_000_000_000;
/// `[New in Izar:EIP8561]`
pub const MAX_EFFECTIVE_BALANCE_IZAR: u64 = 8_192_000_000_000;
pub const BASE_REWARD_FACTOR: u64 = 64;
pub const HYSTERESIS_QUOTIENT: u64 = 4;
pub const HYSTERESIS_DOWNWARD_MULTIPLIER: u64 = 1;
pub const HYSTERESIS_UPWARD_MULTIPLIER: u64 = 5;
pub const INACTIVITY_PENALTY_QUOTIENT_BELLATRIX: u64 = 1 << 24;
pub const PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX: u64 = 3;
pub const MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA: u64 = 4096;
pub const WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA: u64 = 4096;

pub const MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP: u64 = 16_384;
pub const MAX_BUILDERS_PER_WITHDRAWALS_SWEEP: usize = 16_384;
pub const MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: usize = 8;
pub const MAX_PENDING_DEPOSITS_PER_EPOCH: usize = 16;
/// `[New in Izar:EIP8558]`
pub const MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR: usize = 128;
/// The limits the containers declare, which the transition also counts against.
pub use verity_types::beacon::preset::{
    MAX_ATTESTATIONS_ELECTRA, MAX_ATTESTATIONS_IZAR, MAX_ATTESTER_SLASHINGS_ELECTRA,
    MAX_BLS_TO_EXECUTION_CHANGES, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
    MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
    MAX_PAYLOAD_ATTESTATIONS, MAX_PROPOSER_SLASHINGS, MAX_VOLUNTARY_EXITS,
    MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD, MAX_WITHDRAWALS_PER_PAYLOAD,
};
pub const PENDING_PARTIAL_WITHDRAWALS_LIMIT: usize = 1 << 27;
pub const PENDING_CONSOLIDATIONS_LIMIT: usize = 1 << 18;

pub const TIMELY_SOURCE_FLAG_INDEX: u8 = 0;
pub const TIMELY_TARGET_FLAG_INDEX: u8 = 1;
pub const TIMELY_HEAD_FLAG_INDEX: u8 = 2;
pub const PARTICIPATION_FLAG_WEIGHTS: [u64; 3] = [14, 26, 14];
/// `[New in Izar:EIP8390]` The sync committees' weight moves to the source and head flags.
pub const PARTICIPATION_FLAG_WEIGHTS_IZAR: [u64; 3] = [15, 26, 15];
/// `[New in Izar:EIP8558]` What a block's attestations may carry of the orbit's
/// signatures. `MAX_ATTESTATION_SIGNATURES_PER_BLOCK`, the bound on all of them, is
/// `ChainConfig::max_attestation_signatures_per_block`.
pub const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: usize = 96;
pub const SYNC_REWARD_WEIGHT: u64 = 2;
pub const PROPOSER_WEIGHT: u64 = 8;
pub const WEIGHT_DENOMINATOR: u64 = 64;

pub const DOMAIN_BEACON_PROPOSER: u8 = 0x00;
pub const DOMAIN_BEACON_ATTESTER: u8 = 0x01;
pub const DOMAIN_RANDAO: u8 = 0x02;
pub const DOMAIN_DEPOSIT: u8 = 0x03;
pub const DOMAIN_VOLUNTARY_EXIT: u8 = 0x04;
pub const DOMAIN_SELECTION_PROOF: u8 = 0x05;
pub const DOMAIN_AGGREGATE_AND_PROOF: u8 = 0x06;
pub const DOMAIN_SYNC_COMMITTEE: u8 = 0x07;
pub const DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF: u8 = 0x08;
pub const DOMAIN_CONTRIBUTION_AND_PROOF: u8 = 0x09;
pub const DOMAIN_BLS_TO_EXECUTION_CHANGE: u8 = 0x0A;
pub const DOMAIN_BEACON_BUILDER: u8 = 0x0B;
pub const DOMAIN_PTC_ATTESTER: u8 = 0x0C;
pub const DOMAIN_PROPOSER_PREFERENCES: u8 = 0x0D;
pub const DOMAIN_BUILDER_DEPOSIT: u8 = 0x0E;
/// `[New in Izar:EIP8558]`
pub const DOMAIN_ORBIT: u8 = 0x12;

/// `[New in Izar:EIP8530]`
pub const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
/// `[New in Izar]` `Validator.version`: what kind of validator the record was made as.
/// The first three are given at the upgrade, by the withdrawal credentials it replaces.
pub const BLS_VALIDATOR_VERSION: u8 = 0;
pub const ETH1_VALIDATOR_VERSION: u8 = 1;
pub const COMPOUNDING_VALIDATOR_VERSION: u8 = 2;
pub const PQ_VALIDATOR_VERSION: u8 = 3;

pub const BLS_WITHDRAWAL_PREFIX: u8 = 0x00;
pub const ETH1_ADDRESS_WITHDRAWAL_PREFIX: u8 = 0x01;
pub const COMPOUNDING_WITHDRAWAL_PREFIX: u8 = 0x02;
pub const BUILDER_WITHDRAWAL_PREFIX: u8 = 0xB0;
pub const PAYLOAD_BUILDER_VERSION: u8 = 0;
pub const BUILDER_INDEX_FLAG: u64 = 1 << 40;
pub const BUILDER_INDEX_SELF_BUILD: u64 = u64::MAX;
/// `[New in Izar:EIP8394]` The builder index a refund of a legacy deposit is queued
/// under. It has no registry entry and no balance: the withdrawal is paid and nothing is
/// debited.
pub const BUILDER_INDEX_DEPOSIT_REFUND: u64 = BUILDER_INDEX_FLAG - 1;
pub const BUILDER_PAYMENT_THRESHOLD_NUMERATOR: u64 = 6;
pub const BUILDER_PAYMENT_THRESHOLD_DENOMINATOR: u64 = 10;

/// The compressed G2 point at infinity.
pub const G2_POINT_AT_INFINITY: [u8; 96] = {
    let mut bytes = [0u8; 96];
    bytes[0] = 0xc0;
    bytes
};

// --- Editing libssz collections ------------------------------------------------------------

/// In-place editing for libssz's collections, which expose their elements read-only.
pub trait Edit<T> {
    /// Runs `f` over the elements. A vector's length must be left as it was.
    fn edit<R>(&mut self, f: impl FnOnce(&mut Vec<T>) -> R) -> R;
}

impl<T> Edit<T> for ProgressiveList<T> {
    fn edit<R>(&mut self, f: impl FnOnce(&mut Vec<T>) -> R) -> R {
        let mut elements = core::mem::take(self).into_inner();
        let result = f(&mut elements);
        *self = elements.into();
        result
    }
}

impl<T: Clone, const N: usize> Edit<T> for SszVector<T, N> {
    fn edit<R>(&mut self, f: impl FnOnce(&mut Vec<T>) -> R) -> R {
        // No empty placeholder exists for a fixed-length vector, so this copies. The
        // vectors are fixed-size and the copy is per slot, not per element.
        let mut elements = self.to_vec();
        let result = f(&mut elements);
        if let Ok(vector) = Self::try_from(elements) {
            *self = vector;
        }
        result
    }
}

// --- Hashing and arithmetic ----------------------------------------------------------------

/// `hash`: SHA-256 over the concatenation of `parts`.
#[must_use]
pub fn sha256(parts: &[&[u8]]) -> Bytes32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// `shake256`: the first 40 bytes of SHAKE256 over the concatenation of `parts`
/// (`[New in Izar:EIP8530]`).
#[must_use]
pub fn shake256(parts: &[&[u8]]) -> [u8; 40] {
    let mut hasher = sha3::Shake256::default();
    for part in parts {
        sha3::digest::Update::update(&mut hasher, part);
    }
    let mut output = [0u8; 40];
    hasher.finalize_xof().read(&mut output);
    output
}

/// `keccak256` over the concatenation of `parts`.
#[must_use]
pub fn keccak256(parts: &[&[u8]]) -> Bytes32 {
    let mut hasher = sha3::Keccak256::default();
    for part in parts {
        Digest::update(&mut hasher, part);
    }
    hasher.finalize().into()
}

/// `hash_tree_root`.
#[must_use]
pub fn root(value: &impl HashTreeRoot) -> Bytes32 {
    value.hash_tree_root(&Sha2Hasher)
}

/// A list index from a specification `uint64`.
pub(crate) fn at(index: u64) -> usize {
    usize::try_from(index).unwrap_or(usize::MAX)
}

/// `compute_epoch_at_slot`.
#[must_use]
pub const fn epoch_at(slot: Slot) -> Epoch {
    slot.0 / SLOTS_PER_EPOCH
}

/// `compute_start_slot_at_epoch`.
#[must_use]
pub const fn start_slot(epoch: Epoch) -> Slot {
    Slot(epoch.saturating_mul(SLOTS_PER_EPOCH))
}

/// `get_current_epoch`.
#[must_use]
pub const fn current_epoch(state: &BeaconState) -> Epoch {
    epoch_at(state.slot)
}

/// `get_previous_epoch`.
#[must_use]
pub const fn previous_epoch(state: &BeaconState) -> Epoch {
    current_epoch(state).saturating_sub(1)
}

/// `compute_activation_exit_epoch`.
#[must_use]
pub const fn activation_exit_epoch(epoch: Epoch) -> Epoch {
    epoch + 1 + MAX_SEED_LOOKAHEAD
}

// --- Signing -------------------------------------------------------------------------------

/// `compute_domain`.
#[must_use]
pub fn compute_domain(
    domain_type: u8,
    fork_version: Version,
    genesis_validators_root: Bytes32,
) -> Bytes32 {
    let fork_data_root = compute_fork_data_root(fork_version, genesis_validators_root);
    let mut domain = [0u8; 32];
    domain[0] = domain_type;
    domain[4..].copy_from_slice(&fork_data_root[..28]);
    domain
}

/// `get_domain`.
#[must_use]
pub fn domain(state: &BeaconState, domain_type: u8, epoch: Epoch) -> Bytes32 {
    let version = if epoch < state.fork.epoch {
        state.fork.previous_version
    } else {
        state.fork.current_version
    };
    compute_domain(domain_type, version, state.genesis_validators_root)
}

/// `compute_signing_root`: the root of `SigningData { object_root, domain }`.
#[must_use]
pub fn signing_root(object: &impl HashTreeRoot, domain: Bytes32) -> Bytes32 {
    sha256(&[&root(object), &domain])
}

/// `compute_signing_root` in Izar: the same root, padded with zero bytes to the 40 that
/// leanXMSS signs (`[Modified in Izar:EIP8530]`).
#[must_use]
pub fn xmss_signing_root(object: &impl HashTreeRoot, domain: Bytes32) -> [u8; 40] {
    let mut padded = [0u8; 40];
    padded[..32].copy_from_slice(&signing_root(object, domain));
    padded
}

/// Whether `pubkey` signed `object` under `domain`, by the scheme of `state`'s fork: a
/// leanXMSS signature in Izar (`xmss_verify`, `[Modified in Izar:EIP8530]`), a BLS one
/// before. A signature of the other fork's scheme is invalid.
pub fn is_valid_signature(
    bls: &impl Bls,
    state: &BeaconState,
    pubkey: &BlsPubkey,
    object: &impl HashTreeRoot,
    domain: Bytes32,
    signature: &BlsSignature,
    xmss_signature: Option<&XmssSignature>,
) -> bool {
    match (state.is_izar(), xmss_signature) {
        (true, Some(signature)) => bls.xmss_verify(
            &xmss::xmss_pubkey(pubkey),
            &xmss_signing_root(object, domain),
            signature,
        ),
        (false, None) => bls.verify(pubkey, &signing_root(object, domain), signature),
        _ => false,
    }
}

// --- Validators ----------------------------------------------------------------------------

/// `state.validators[index]`, an out-of-range index being an invalid input.
pub fn validator(state: &BeaconState, index: u64) -> Result<&Validator, Invalid> {
    state
        .validators
        .get(at(index))
        .ok_or(Invalid("a validator index is out of range"))
}

/// The index of the validator with this public key.
#[must_use]
pub fn validator_index(state: &BeaconState, pubkey: &[u8; 48]) -> Option<u64> {
    state
        .validators
        .iter()
        .position(|validator| &validator.pubkey == pubkey)
        .map(|index| index as u64)
}

/// `is_active_validator`.
#[must_use]
pub const fn is_active(validator: &Validator, epoch: Epoch) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

/// `is_slashable_validator`.
#[must_use]
pub const fn is_slashable(validator: &Validator, epoch: Epoch) -> bool {
    !validator.slashed
        && validator.activation_epoch <= epoch
        && epoch < validator.withdrawable_epoch
}

/// `has_compounding_withdrawal_credential`.
#[must_use]
pub const fn has_compounding_credential(validator: &Validator) -> bool {
    validator.withdrawal_credentials[0] == COMPOUNDING_WITHDRAWAL_PREFIX
}

/// `has_eth1_withdrawal_credential`.
#[must_use]
pub const fn has_eth1_credential(validator: &Validator) -> bool {
    validator.withdrawal_credentials[0] == ETH1_ADDRESS_WITHDRAWAL_PREFIX
}

/// `has_execution_withdrawal_credential`.
#[must_use]
pub const fn has_execution_credential(validator: &Validator) -> bool {
    has_eth1_credential(validator) || has_compounding_credential(validator)
}

/// `get_max_effective_balance`; in Izar the validator's own sweep threshold
/// (`[Modified in Izar]`, EIP-8148). `izar` is whether the validator's state is an Izar one.
#[must_use]
pub const fn max_effective_balance(izar: bool, validator: &Validator) -> u64 {
    if izar {
        validator.max_effective_balance
    } else if has_compounding_credential(validator) {
        MAX_EFFECTIVE_BALANCE_ELECTRA
    } else {
        MIN_ACTIVATION_BALANCE
    }
}

/// The execution address a withdrawal credential names: its last twenty bytes.
#[must_use]
pub fn credential_address(credentials: &Bytes32) -> [u8; 20] {
    let mut address = [0u8; 20];
    address.copy_from_slice(&credentials[12..]);
    address
}

/// `get_attesting_set` (`[New in Izar:EIP8558]`). `None` for an epoch the state holds no
/// set of, where the specification asserts.
#[must_use]
pub fn attesting_set(state: &BeaconState, epoch: Epoch) -> Option<&AttestingSet> {
    let set = &state.attesting_sets.as_ref()?[at(epoch % ATTESTING_SET_EPOCHS)];
    (set.epoch == epoch).then_some(set)
}

/// `get_attesting_candidates` (`[New in Izar:EIP8558]`).
#[must_use]
pub fn attesting_candidates(state: &BeaconState, epoch: Epoch) -> Vec<u64> {
    (0u64..)
        .zip(state.validators.iter())
        .filter(|(_, validator)| is_active(validator, epoch) && !validator.slashed)
        .map(|(index, _)| index)
        .collect()
}

/// `get_total_active_stake` (`[New in Izar:EIP8558]`): every active validator's, those
/// outside the attesting set included.
#[must_use]
pub fn total_active_stake(state: &BeaconState) -> u64 {
    let epoch = current_epoch(state);
    let sum: u64 = state
        .validators
        .iter()
        .filter(|validator| is_active(validator, epoch))
        .map(|validator| validator.effective_balance)
        .sum();
    sum.max(EFFECTIVE_BALANCE_INCREMENT)
}

/// The balance `get_base_reward_per_increment` is computed from: the total active
/// balance, and in Izar the total active stake (`[Modified in Izar:EIP8558]`).
#[must_use]
pub fn base_reward_balance(state: &BeaconState) -> u64 {
    if state.is_izar() {
        total_active_stake(state)
    } else {
        total_active_balance(state)
    }
}

/// `get_active_validator_indices`. In Izar the attesting set of `epoch`, core and orbit
/// (`[Modified in Izar:EIP8558]`).
#[must_use]
pub fn active_indices(state: &BeaconState, epoch: Epoch) -> Vec<u64> {
    if state.is_izar() {
        let mut indices: Vec<u64> = attesting_set(state, epoch)
            .map(|set| set.core.iter().chain(set.orbit.iter()))
            .into_iter()
            .flatten()
            .map(|index| index.0)
            .collect();
        indices.sort_unstable();
        return indices;
    }
    (0u64..)
        .zip(state.validators.iter())
        .filter(|(_, validator)| is_active(validator, epoch))
        .map(|(index, _)| index)
        .collect()
}

/// `get_total_balance`: the sum of effective balances, floored at one increment.
#[must_use]
pub fn total_balance(state: &BeaconState, indices: impl IntoIterator<Item = u64>) -> u64 {
    let sum: u64 = indices
        .into_iter()
        .filter_map(|index| state.validators.get(at(index)))
        .map(|validator| validator.effective_balance)
        .sum();
    sum.max(EFFECTIVE_BALANCE_INCREMENT)
}

/// `get_total_active_balance`.
#[must_use]
pub fn total_active_balance(state: &BeaconState) -> u64 {
    total_balance(state, active_indices(state, current_epoch(state)))
}

/// `get_base_reward_per_increment`, from a total active balance already at hand.
#[must_use]
pub const fn base_reward_per_increment(total_active_balance: u64) -> u64 {
    EFFECTIVE_BALANCE_INCREMENT * BASE_REWARD_FACTOR / total_active_balance.isqrt()
}

/// `increase_balance`.
pub fn increase_balance(state: &mut BeaconState, index: u64, delta: u64) -> Result<(), Invalid> {
    state.balances.edit(|balances| {
        let balance = balances
            .get_mut(at(index))
            .ok_or(Invalid("a balance index is out of range"))?;
        *balance = balance
            .checked_add(delta)
            .ok_or(Invalid("a balance overflowed"))?;
        Ok(())
    })
}

/// `decrease_balance`: saturating at zero.
pub fn decrease_balance(state: &mut BeaconState, index: u64, delta: u64) -> Result<(), Invalid> {
    state.balances.edit(|balances| {
        let balance = balances
            .get_mut(at(index))
            .ok_or(Invalid("a balance index is out of range"))?;
        *balance = balance.saturating_sub(delta);
        Ok(())
    })
}

// --- Roots and randomness ------------------------------------------------------------------

/// `get_block_root_at_slot`.
pub fn block_root_at_slot(state: &BeaconState, slot: Slot) -> Result<Bytes32, Invalid> {
    ensure!(
        slot < state.slot && state.slot.0 <= slot.0 + SLOTS_PER_HISTORICAL_ROOT,
        "a block root outside the state's history was asked for"
    );
    Ok(state.block_roots[at(slot.0 % SLOTS_PER_HISTORICAL_ROOT)])
}

/// `get_block_root`.
pub fn block_root(state: &BeaconState, epoch: Epoch) -> Result<Bytes32, Invalid> {
    block_root_at_slot(state, start_slot(epoch))
}

/// `get_randao_mix`.
#[must_use]
pub fn randao_mix(state: &BeaconState, epoch: Epoch) -> Bytes32 {
    state.randao_mixes[at(epoch % EPOCHS_PER_HISTORICAL_VECTOR)]
}

/// `get_seed`.
#[must_use]
pub fn seed(state: &BeaconState, epoch: Epoch, domain_type: u8) -> Bytes32 {
    let mix = randao_mix(
        state,
        epoch + EPOCHS_PER_HISTORICAL_VECTOR - MIN_SEED_LOOKAHEAD - 1,
    );
    sha256(&[&[domain_type, 0, 0, 0], &epoch.to_le_bytes(), &mix])
}

/// `compute_shuffled_index` for every index at once: `result[i]` is where `i` is sent.
///
/// The swap-or-not rounds are independent per index, so running them over the whole range
/// shares each round's pivot and source hashes instead of recomputing them per index.
#[must_use]
pub fn shuffled_indices(count: usize, seed: &Bytes32) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..count).collect();
    if count == 0 {
        return indices;
    }
    for round in 0..SHUFFLE_ROUND_COUNT {
        let pivot_hash = sha256(&[seed, &[round]]);
        let mut pivot_bytes = [0u8; 8];
        pivot_bytes.copy_from_slice(&pivot_hash[..8]);
        let pivot = at(u64::from_le_bytes(pivot_bytes) % count as u64);
        let sources: Vec<Bytes32> = (0..=(count - 1) / 256)
            .map(|bucket| {
                let bucket = u32::try_from(bucket).unwrap_or(u32::MAX);
                sha256(&[seed, &[round], &bucket.to_le_bytes()])
            })
            .collect();
        for index in &mut indices {
            let flip = (pivot + count - *index) % count;
            let position = flip.max(*index);
            let byte = sources[position / 256][(position % 256) / 8];
            if (byte >> (position % 8)) & 1 == 1 {
                *index = flip;
            }
        }
    }
    indices
}

/// The beacon committees of one epoch: `get_beacon_committee` for every slot and index,
/// computed once.
#[derive(Debug, Clone)]
pub struct Committees {
    /// The epoch these are the committees of.
    pub epoch: Epoch,
    /// `get_committee_count_per_slot`.
    pub per_slot: u64,
    /// The active validators in shuffled order; a committee is a contiguous run of it.
    shuffled: Vec<u64>,
}

impl Committees {
    /// Computes the committees of `epoch` from `state`.
    #[must_use]
    pub fn new(state: &BeaconState, epoch: Epoch) -> Self {
        let active = active_indices(state, epoch);
        let seed = seed(state, epoch, DOMAIN_BEACON_ATTESTER);
        let shuffled = shuffled_indices(active.len(), &seed)
            .into_iter()
            .map(|position| active[position])
            .collect();
        let per_slot = (active.len() as u64 / SLOTS_PER_EPOCH / TARGET_COMMITTEE_SIZE)
            .clamp(1, MAX_COMMITTEES_PER_SLOT);
        Self {
            epoch,
            per_slot,
            shuffled,
        }
    }

    /// `get_beacon_committee(state, slot, index)`. Empty for an index out of range.
    #[must_use]
    pub fn committee(&self, slot: Slot, index: u64) -> &[u64] {
        if index >= self.per_slot {
            return &[];
        }
        let count = self.per_slot * SLOTS_PER_EPOCH;
        let position = (slot.0 % SLOTS_PER_EPOCH) * self.per_slot + index;
        let total = self.shuffled.len() as u64;
        let start = at(total * position / count);
        let end = at(total * (position + 1) / count);
        &self.shuffled[start..end]
    }
}

/// `compute_balance_weighted_selection`.
pub fn balance_weighted_selection(
    state: &BeaconState,
    indices: &[u64],
    seed: &Bytes32,
    size: usize,
    shuffle_indices: bool,
) -> Result<Vec<u64>, Invalid> {
    const MAX_RANDOM_VALUE: u64 = (1 << 16) - 1;
    let total = indices.len();
    ensure!(total > 0, "a balance-weighted selection has no candidates");
    let balances = indices
        .iter()
        .map(|index| validator(state, *index).map(|validator| validator.effective_balance))
        .collect::<Result<Vec<_>, _>>()?;
    // No guard for candidates that all have a zero balance: a zero weight still meets a
    // zero random value, so the specification's loop ends there too, only slowly — and
    // the consensus-spec vectors hold such a state (`slashings_with_random_state`).
    let permutation = shuffle_indices.then(|| shuffled_indices(total, seed));
    // [Modified in Izar:EIP8561]
    let max_effective_balance = if state.is_izar() {
        MAX_EFFECTIVE_BALANCE_IZAR
    } else {
        MAX_EFFECTIVE_BALANCE_ELECTRA
    };

    let mut selected = Vec::with_capacity(size);
    let mut random_bytes = [0u8; 32];
    let mut i: u64 = 0;
    while selected.len() < size {
        let offset = at(i % 16 * 2);
        if offset == 0 {
            random_bytes = sha256(&[seed, &(i / 16).to_le_bytes()]);
        }
        let mut next_index = at(i % total as u64);
        if let Some(permutation) = &permutation {
            next_index = permutation[next_index];
        }
        let weight = balances[next_index] * MAX_RANDOM_VALUE;
        let random_value = u64::from(u16::from_le_bytes([
            random_bytes[offset],
            random_bytes[offset + 1],
        ]));
        if weight >= max_effective_balance * random_value {
            selected.push(indices[next_index]);
        }
        i += 1;
    }
    Ok(selected)
}

/// `get_beacon_proposer_indices`: the proposers of every slot of `epoch`.
pub fn beacon_proposer_indices(state: &BeaconState, epoch: Epoch) -> Result<Vec<u64>, Invalid> {
    // [Modified in Izar:EIP8558] Proposers are drawn from every attesting candidate, not
    // only from the attesting set.
    let indices: Vec<u64> = if state.is_izar() {
        attesting_candidates(state, epoch)
    } else {
        active_indices(state, epoch)
            .into_iter()
            .filter(|index| !state.validators[at(*index)].slashed)
            .collect()
    };
    let epoch_seed = seed(state, epoch, DOMAIN_BEACON_PROPOSER);
    let first_slot = start_slot(epoch).0;
    (0..SLOTS_PER_EPOCH)
        .map(|offset| {
            let slot_seed = sha256(&[&epoch_seed, &(first_slot + offset).to_le_bytes()]);
            balance_weighted_selection(state, &indices, &slot_seed, 1, true)
                .map(|selected| selected[0])
        })
        .collect()
}

/// `get_beacon_proposer_index`.
#[must_use]
pub fn beacon_proposer_index(state: &BeaconState) -> u64 {
    state.proposer_lookahead[at(state.slot.0 % SLOTS_PER_EPOCH)].0
}

/// The size of a payload timeliness committee: `PTC_SIZE`, and `PTC_SIZE_IZAR` in Izar
/// (`[Modified in Izar]`). An Izar state's window holds its committees in the first
/// entries of each row.
#[must_use]
pub fn ptc_size(state: &BeaconState) -> usize {
    at(if state.is_izar() {
        PTC_SIZE_IZAR
    } else {
        PTC_SIZE
    })
}

/// `compute_ptc`, given the committees of the slot's epoch.
pub fn compute_ptc(
    state: &BeaconState,
    slot: Slot,
    committees: &Committees,
) -> Result<Vec<ValidatorIndex>, Invalid> {
    let epoch_seed = seed(state, epoch_at(slot), DOMAIN_PTC_ATTESTER);
    let ptc_seed = sha256(&[&epoch_seed, &slot.0.to_le_bytes()]);
    let indices: Vec<u64> = (0..committees.per_slot)
        .flat_map(|index| committees.committee(slot, index).iter().copied())
        .collect();
    let selected = balance_weighted_selection(state, &indices, &ptc_seed, ptc_size(state), false)?;
    Ok(selected.into_iter().map(ValidatorIndex).collect())
}

/// `get_ptc`: the payload timeliness committee of `slot`, read from the state's window.
pub fn ptc(state: &BeaconState, slot: Slot) -> Result<&[ValidatorIndex], Invalid> {
    let epoch = epoch_at(slot);
    let state_epoch = current_epoch(state);
    let index = if epoch < state_epoch {
        ensure!(
            epoch + 1 == state_epoch,
            "a PTC older than the window was asked for"
        );
        slot.0 % SLOTS_PER_EPOCH
    } else {
        ensure!(
            epoch <= state_epoch + MIN_SEED_LOOKAHEAD,
            "a PTC beyond the lookahead was asked for"
        );
        (epoch - state_epoch + 1) * SLOTS_PER_EPOCH + slot.0 % SLOTS_PER_EPOCH
    };
    Ok(&state.ptc_window[at(index)][..ptc_size(state)])
}

// --- Churn and exits -----------------------------------------------------------------------

/// `get_total_core_balance` (`[New in Izar:EIP8558]`): the combined effective balance of
/// the core of the current epoch.
#[must_use]
pub fn total_core_balance(state: &BeaconState) -> u64 {
    let core = attesting_set(state, current_epoch(state))
        .map(|set| set.core.iter().map(|index| index.0))
        .into_iter()
        .flatten();
    total_balance(state, core)
}

/// The balance the churn limits are shares of: the total active balance, and in Izar the
/// stake of the core (`[Modified in Izar:EIP8558]`), on which the weak subjectivity
/// period depends. Stake outside the core does not raise them.
fn churn_balance(state: &BeaconState) -> u64 {
    if state.is_izar() {
        total_core_balance(state)
    } else {
        total_active_balance(state)
    }
}

/// A share of the churn balance, no less than `MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA`,
/// rounded down to `EFFECTIVE_BALANCE_INCREMENT`.
fn floored_churn(config: &ChainConfig, state: &BeaconState, quotient: u64) -> u64 {
    let churn = config
        .min_per_epoch_churn_limit_electra
        .max(churn_balance(state) / quotient);
    churn - churn % EFFECTIVE_BALANCE_INCREMENT
}

/// `get_activation_churn_limit`.
#[must_use]
pub fn activation_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    // [Modified in Izar:EIP8558] A quotient of its own, and no fixed maximum.
    if state.is_izar() {
        return floored_churn(config, state, config.activation_churn_limit_quotient_izar);
    }
    config
        .max_per_epoch_activation_churn_limit_gloas
        .min(floored_churn(
            config,
            state,
            config.churn_limit_quotient_gloas,
        ))
}

/// `get_exit_churn_limit`.
#[must_use]
pub fn exit_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    floored_churn(config, state, config.churn_limit_quotient_gloas)
}

/// `get_consolidation_churn_limit`.
#[must_use]
pub fn consolidation_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    let churn = churn_balance(state) / config.consolidation_churn_limit_quotient;
    churn - churn % EFFECTIVE_BALANCE_INCREMENT
}

/// `get_core_entry_churn_limit` (`[New in Izar:EIP8558]`).
#[must_use]
pub fn core_entry_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    floored_churn(config, state, config.core_entry_churn_limit_quotient)
}

/// The shared body of the two `compute_*_epoch_and_update_churn` functions: returns the
/// new earliest epoch and the balance left to consume in it.
fn consume_churn(
    state_earliest: Epoch,
    state_to_consume: u64,
    floor: Epoch,
    per_epoch_churn: u64,
    balance: u64,
) -> Result<(Epoch, u64), Invalid> {
    ensure!(per_epoch_churn > 0, "the per-epoch churn is zero");
    let mut earliest = state_earliest.max(floor);
    let mut to_consume = if state_earliest < earliest {
        per_epoch_churn
    } else {
        state_to_consume
    };
    if balance > to_consume {
        let additional_epochs = (balance - to_consume - 1) / per_epoch_churn + 1;
        earliest += additional_epochs;
        to_consume += additional_epochs * per_epoch_churn;
    }
    Ok((earliest, to_consume - balance))
}

/// `compute_exit_epoch_and_update_churn`.
pub fn compute_exit_epoch_and_update_churn(
    config: &ChainConfig,
    state: &mut BeaconState,
    exit_balance: u64,
) -> Result<Epoch, Invalid> {
    let (earliest, to_consume) = consume_churn(
        state.earliest_exit_epoch,
        state.exit_balance_to_consume,
        activation_exit_epoch(current_epoch(state)),
        exit_churn_limit(config, state),
        exit_balance,
    )?;
    state.exit_balance_to_consume = to_consume;
    state.earliest_exit_epoch = earliest;
    Ok(earliest)
}

/// `compute_consolidation_epoch_and_update_churn`.
pub fn compute_consolidation_epoch_and_update_churn(
    config: &ChainConfig,
    state: &mut BeaconState,
    consolidation_balance: u64,
) -> Result<Epoch, Invalid> {
    let (earliest, to_consume) = consume_churn(
        state.earliest_consolidation_epoch,
        state.consolidation_balance_to_consume,
        activation_exit_epoch(current_epoch(state)),
        consolidation_churn_limit(config, state),
        consolidation_balance,
    )?;
    state.consolidation_balance_to_consume = to_consume;
    state.earliest_consolidation_epoch = earliest;
    Ok(earliest)
}

/// `initiate_validator_exit`.
pub fn initiate_validator_exit(
    config: &ChainConfig,
    state: &mut BeaconState,
    index: u64,
) -> Result<(), Invalid> {
    let validator = validator(state, index)?;
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }
    let effective_balance = validator.effective_balance;
    let exit_epoch = compute_exit_epoch_and_update_churn(config, state, effective_balance)?;
    let withdrawable_epoch = exit_epoch
        .checked_add(config.min_validator_withdrawability_delay)
        .ok_or(Invalid("the withdrawable epoch overflowed"))?;
    state.validators.edit(|validators| {
        validators[at(index)].exit_epoch = exit_epoch;
        validators[at(index)].withdrawable_epoch = withdrawable_epoch;
    });
    // [New in Heze:EIP8483]
    super::pq_registration::remove_validator_pq_registration(state, index);
    Ok(())
}

/// `slash_validator`, the proposer being the whistleblower.
pub fn slash_validator(
    config: &ChainConfig,
    state: &mut BeaconState,
    slashed_index: u64,
) -> Result<(), Invalid> {
    let epoch = current_epoch(state);
    initiate_validator_exit(config, state, slashed_index)?;
    let effective_balance = state.validators.edit(|validators| {
        let validator = &mut validators[at(slashed_index)];
        validator.slashed = true;
        validator.withdrawable_epoch = validator
            .withdrawable_epoch
            .max(epoch + EPOCHS_PER_SLASHINGS_VECTOR);
        validator.effective_balance
    });
    state.slashings.edit(|slashings| {
        slashings[at(epoch % EPOCHS_PER_SLASHINGS_VECTOR)] += effective_balance;
    });
    decrease_balance(
        state,
        slashed_index,
        effective_balance / MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA,
    )?;

    // With no separate whistleblower, the proposer receives the whole reward.
    let whistleblower_reward = effective_balance / WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA;
    increase_balance(state, beacon_proposer_index(state), whistleblower_reward)?;

    // Pending builder payments for blocks the slashed validator proposed are dropped.
    state.builder_pending_payments.edit(|payments| {
        for payment in payments.iter_mut() {
            if payment.proposer_index.0 == slashed_index {
                *payment = BuilderPendingPayment::default();
            }
        }
    });
    Ok(())
}

/// `queue_excess_active_balance`.
pub fn queue_excess_active_balance(state: &mut BeaconState, index: u64) -> Result<(), Invalid> {
    let balance = *state
        .balances
        .get(at(index))
        .ok_or(Invalid("a balance index is out of range"))?;
    if balance > MIN_ACTIVATION_BALANCE {
        state
            .balances
            .edit(|balances| balances[at(index)] = MIN_ACTIVATION_BALANCE);
        let validator = validator(state, index)?;
        let deposit = PendingDeposit {
            pubkey: validator.pubkey,
            withdrawal_credentials: validator.withdrawal_credentials,
            amount: balance - MIN_ACTIVATION_BALANCE,
            signature: G2_POINT_AT_INFINITY,
            slot: Slot(0),
        };
        state.pending_deposits.push(deposit);
    }
    Ok(())
}

/// `get_pending_balance_to_withdraw`.
#[must_use]
pub fn pending_balance_to_withdraw(state: &BeaconState, index: u64) -> u64 {
    state
        .pending_partial_withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.validator_index.0 == index)
        .map(|withdrawal| withdrawal.amount)
        .sum()
}

/// `get_pending_balance_to_withdraw_for_builder`.
#[must_use]
pub fn pending_balance_to_withdraw_for_builder(state: &BeaconState, builder_index: u64) -> u64 {
    let withdrawals: u64 = state
        .builder_pending_withdrawals
        .iter()
        .filter(|withdrawal| withdrawal.builder_index == builder_index)
        .map(|withdrawal| withdrawal.amount)
        .sum();
    let payments: u64 = state
        .builder_pending_payments
        .iter()
        .filter(|payment| payment.withdrawal.builder_index == builder_index)
        .map(|payment| payment.withdrawal.amount)
        .sum();
    withdrawals + payments
}

/// `is_active_builder`.
pub fn is_active_builder(state: &BeaconState, builder_index: u64) -> Result<bool, Invalid> {
    let builder = state
        .builders
        .get(at(builder_index))
        .ok_or(Invalid("a builder index is out of range"))?;
    Ok(builder.deposit_epoch < state.finalized_checkpoint.epoch
        && builder.withdrawable_epoch == FAR_FUTURE_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `compute_shuffled_index` exactly as the specification writes it, one index at a time.
    fn shuffled_index(mut index: usize, count: usize, seed: &Bytes32) -> usize {
        for round in 0..SHUFFLE_ROUND_COUNT {
            let hash = sha256(&[seed, &[round]]);
            let pivot = at(u64::from_le_bytes(hash[..8].try_into().unwrap()) % count as u64);
            let flip = (pivot + count - index) % count;
            let position = index.max(flip);
            let bucket = u32::try_from(position / 256).unwrap();
            let source = sha256(&[seed, &[round], &bucket.to_le_bytes()]);
            if (source[(position % 256) / 8] >> (position % 8)) & 1 == 1 {
                index = flip;
            }
        }
        index
    }

    #[test]
    fn should_shuffle_every_index_as_the_one_at_a_time_form_does() {
        let seed = sha256(&[b"verity"]);
        for count in [1usize, 2, 31, 257, 600] {
            let all = shuffled_indices(count, &seed);
            let mut seen = vec![false; count];
            for (index, shuffled) in all.iter().enumerate() {
                assert_eq!(*shuffled, shuffled_index(index, count, &seed));
                assert!(!core::mem::replace(&mut seen[*shuffled], true));
            }
        }
    }

    #[test]
    fn should_consume_churn_across_epochs_when_the_balance_exceeds_one() {
        // A fresh epoch offers one epoch of churn; 2.5 epochs of balance spill two further.
        assert_eq!(consume_churn(0, 0, 5, 100, 250), Ok((7, 50)));
        // Within the epoch already being consumed, the remainder shrinks.
        assert_eq!(consume_churn(7, 50, 5, 100, 20), Ok((7, 30)));
        assert!(consume_churn(0, 0, 5, 0, 1).is_err());
    }
}
