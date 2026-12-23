//! Constants, accessors, predicates and mutators the Gloas transition is built from.
//!
//! Each function is the specification function its doc comment names, at `v1.7.0`.
//! Validator indices are bare `u64`s inside this module and wrapped only where a container
//! field requires the newtype.

use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use libssz_types::{ProgressiveList, SszVector};
use sha2::{Digest, Sha256};
use verity_types::beacon::{
    BeaconState, BuilderPendingPayment, Epoch, PendingDeposit, Validator, Version,
    compute_fork_data_root,
};
use verity_types::{Bytes32, Slot, ValidatorIndex};

use super::{ChainConfig, Invalid, ensure};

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

pub const FAR_FUTURE_EPOCH: Epoch = u64::MAX;
pub const EFFECTIVE_BALANCE_INCREMENT: u64 = 1_000_000_000;
pub const MIN_DEPOSIT_AMOUNT: u64 = 1_000_000_000;
pub const MIN_ACTIVATION_BALANCE: u64 = 32_000_000_000;
pub const MAX_EFFECTIVE_BALANCE_ELECTRA: u64 = 2_048_000_000_000;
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
/// The limits the containers declare, which the transition also counts against.
pub use verity_types::beacon::preset::{
    MAX_ATTESTATIONS_ELECTRA, MAX_ATTESTER_SLASHINGS_ELECTRA, MAX_BLS_TO_EXECUTION_CHANGES,
    MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD, MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
    MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD, MAX_PAYLOAD_ATTESTATIONS, MAX_PROPOSER_SLASHINGS,
    MAX_VOLUNTARY_EXITS, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD, MAX_WITHDRAWALS_PER_PAYLOAD,
};
pub const PENDING_PARTIAL_WITHDRAWALS_LIMIT: usize = 1 << 27;
pub const PENDING_CONSOLIDATIONS_LIMIT: usize = 1 << 18;

pub const TIMELY_SOURCE_FLAG_INDEX: u8 = 0;
pub const TIMELY_TARGET_FLAG_INDEX: u8 = 1;
pub const TIMELY_HEAD_FLAG_INDEX: u8 = 2;
pub const PARTICIPATION_FLAG_WEIGHTS: [u64; 3] = [14, 26, 14];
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

pub const BLS_WITHDRAWAL_PREFIX: u8 = 0x00;
pub const ETH1_ADDRESS_WITHDRAWAL_PREFIX: u8 = 0x01;
pub const COMPOUNDING_WITHDRAWAL_PREFIX: u8 = 0x02;
pub const BUILDER_WITHDRAWAL_PREFIX: u8 = 0xB0;
pub const PAYLOAD_BUILDER_VERSION: u8 = 0;
pub const BUILDER_INDEX_FLAG: u64 = 1 << 40;
pub const BUILDER_INDEX_SELF_BUILD: u64 = u64::MAX;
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

/// `get_max_effective_balance`.
#[must_use]
pub const fn max_effective_balance(validator: &Validator) -> u64 {
    if has_compounding_credential(validator) {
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

/// `get_active_validator_indices`.
#[must_use]
pub fn active_indices(state: &BeaconState, epoch: Epoch) -> Vec<u64> {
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
    pub fn new(config: &ChainConfig, state: &BeaconState, epoch: Epoch) -> Self {
        let active = active_indices(state, epoch);
        let seed = seed(state, epoch, DOMAIN_BEACON_ATTESTER);
        let shuffled = shuffled_indices(active.len(), &seed)
            .into_iter()
            .map(|position| active[position])
            .collect();
        // [Modified in PQ:EIP8530] The epoch's rotation stage when one is configured, else
        // the experimental cap. The stage is the queried epoch's, never the state's.
        let stage = config.x_committee_counts.len() as u64;
        let per_slot = if state.is_pq() && stage > 0 {
            config.x_committee_counts[at((epoch / 8) % stage)]
        } else {
            let cap = if state.is_pq() {
                config.x_max_committee_count_per_slot
            } else {
                MAX_COMMITTEES_PER_SLOT
            };
            (active.len() as u64 / SLOTS_PER_EPOCH / TARGET_COMMITTEE_SIZE)
                .min(cap)
                .max(1)
        };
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

/// The members of every committee of `slot` together. How many committees a slot is
/// split into does not change who they are, so this asks for no configuration.
#[must_use]
pub fn slot_attesters(state: &BeaconState, slot: Slot) -> Vec<u64> {
    let epoch = epoch_at(slot);
    let active = active_indices(state, epoch);
    let shuffled = shuffled_indices(active.len(), &seed(state, epoch, DOMAIN_BEACON_ATTESTER));
    let total = active.len() as u64;
    let position = slot.0 % SLOTS_PER_EPOCH;
    let start = at(total * position / SLOTS_PER_EPOCH);
    let end = at(total * (position + 1) / SLOTS_PER_EPOCH);
    shuffled[start..end]
        .iter()
        .map(|position| active[*position])
        .collect()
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
        if weight >= MAX_EFFECTIVE_BALANCE_ELECTRA * random_value {
            selected.push(indices[next_index]);
        }
        i += 1;
    }
    Ok(selected)
}

/// `get_beacon_proposer_indices`: the proposers of every slot of `epoch`.
pub fn beacon_proposer_indices(state: &BeaconState, epoch: Epoch) -> Result<Vec<u64>, Invalid> {
    let indices: Vec<u64> = active_indices(state, epoch)
        .into_iter()
        .filter(|index| !state.validators[at(*index)].slashed)
        .collect();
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
    // [Modified in PQ:EIP8530] `PTC_SIZE_PQ` members. The container's committee stays
    // `PTC_SIZE` long (`verity_types::beacon::layout`): the rest is zero and unused.
    let size = if state.is_pq() {
        verity_types::beacon::preset::PTC_SIZE_PQ
    } else {
        at(PTC_SIZE)
    };
    let selected = balance_weighted_selection(state, &indices, &ptc_seed, size, false)?;
    let mut ptc: Vec<ValidatorIndex> = selected.into_iter().map(ValidatorIndex).collect();
    ptc.resize(at(PTC_SIZE), ValidatorIndex(0));
    Ok(ptc)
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
    let ptc = &state.ptc_window[at(index)];
    Ok(if state.is_pq() {
        &ptc[..verity_types::beacon::preset::PTC_SIZE_PQ]
    } else {
        &ptc[..]
    })
}

// --- Churn and exits -----------------------------------------------------------------------

fn base_churn(config: &ChainConfig, state: &BeaconState) -> u64 {
    let churn = config
        .min_per_epoch_churn_limit_electra
        .max(total_active_balance(state) / config.churn_limit_quotient_gloas);
    churn - churn % EFFECTIVE_BALANCE_INCREMENT
}

/// `get_activation_churn_limit`.
#[must_use]
pub fn activation_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    config
        .max_per_epoch_activation_churn_limit_gloas
        .min(base_churn(config, state))
}

/// `get_exit_churn_limit`.
#[must_use]
pub fn exit_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    base_churn(config, state)
}

/// `get_consolidation_churn_limit`.
#[must_use]
pub fn consolidation_churn_limit(config: &ChainConfig, state: &BeaconState) -> u64 {
    let churn = total_active_balance(state) / config.consolidation_churn_limit_quotient;
    churn - churn % EFFECTIVE_BALANCE_INCREMENT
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
            // [Modified in PQ:EIP8530] `Bytes96()`: a deposit carries no signature.
            signature: if state.is_pq() {
                [0; 96]
            } else {
                G2_POINT_AT_INFINITY
            },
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

/// `compute_shuffled_index` exactly as the specification writes it, one index at a time:
/// where `index` of `count` goes. `count` is not zero and `index` is below it.
#[must_use]
pub fn shuffled_index(mut index: usize, count: usize, seed: &Bytes32) -> usize {
    for round in 0..SHUFFLE_ROUND_COUNT {
        let hash = sha256(&[seed, &[round]]);
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&hash[..8]);
        let pivot = at(u64::from_le_bytes(prefix) % count as u64);
        let flip = (pivot + count - index) % count;
        let position = index.max(flip);
        // Below 2^32 for any list the chain shuffles.
        let bucket = (position / 256) as u32;
        let source = sha256(&[seed, &[round], &bucket.to_le_bytes()]);
        if (source[(position % 256) / 8] >> (position % 8)) & 1 == 1 {
            index = flip;
        }
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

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
