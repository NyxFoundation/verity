//! Gossip validation as Heze has it: the `validate_*_gossip` functions of the chain before
//! the upgrade.
//!
//! The functions PQ left as they are in Heze are in `common/gossip.rs`, compiled here against
//! the Heze containers. Signatures are BLS. The data column topics are not here, as in PQ.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use verity_types::preset::*;

use super::{constants::*, types::*, *};
pub use crate::error::{GossipError, GossipResult};
use crate::{
    Error,
    error::{ignore, reject},
    execution_hash::compute_execution_block_hash_heze as compute_execution_block_hash,
    forks::{self, AnyBlock},
};

#[path = "../common/gossip.rs"]
mod common_gossip;

pub use common_gossip::*;

/// Heze's `SUBNETS_PER_NODE`. PQ's configuration file, which `Config` is generated from, no
/// longer carries it (PQ has `SUBNETS_PER_NODE_PQ`); the value is the one of both presets.
pub const SUBNETS_PER_NODE: u64 = 2;

/// `Seen`: what gossip validation remembers of the messages it accepted.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub proposer_slots: BTreeSet<(Slot, ValidatorIndex)>,
    pub aggregator_epochs: BTreeSet<(Epoch, ValidatorIndex)>,
    pub aggregate_data_roots: BTreeMap<(Root, u64), BTreeSet<Vec<bool>>>,
    pub voluntary_exit_indices: BTreeSet<ValidatorIndex>,
    pub proposer_slashing_indices: BTreeSet<ValidatorIndex>,
    pub attester_slashing_indices: BTreeSet<ValidatorIndex>,
    pub attestation_validator_epochs: BTreeSet<(Epoch, ValidatorIndex)>,
    pub sync_contribution_aggregator_slots: BTreeSet<(Slot, ValidatorIndex, u64)>,
    pub sync_contribution_data: BTreeMap<(Slot, Root, u64), BTreeSet<Vec<bool>>>,
    pub sync_message_validator_slots: BTreeSet<(Slot, ValidatorIndex, u64)>,
    pub bls_to_execution_change_indices: BTreeSet<ValidatorIndex>,
    pub execution_payload_envelopes: BTreeSet<(Root, BuilderIndex)>,
    pub execution_payloads: BTreeMap<Hash32, Arc<ExecutionPayload>>,
    pub payload_attestation_validators: BTreeSet<(Slot, ValidatorIndex)>,
    pub best_execution_payload_bid: BTreeMap<(Slot, Hash32, Root), Gwei>,
    pub execution_payload_bid_counts: BTreeMap<(Slot, Hash32, Root, BuilderIndex), u64>,
    pub proposer_preferences: BTreeMap<(Slot, Root), ProposerPreferences>,
}

impl Seen {
    /// Forget what can no longer matter: entries for slots before `finalized_slot`, and for
    /// blocks the store no longer holds. The specification's `Seen` only grows; this is the
    /// bound a running node puts on it. Every check that reads an entry dropped here refuses
    /// the message earlier, on its slot or epoch being past or its block being unknown.
    pub fn prune(&mut self, store: &Store, finalized_slot: Slot) {
        let finalized_epoch = compute_epoch_at_slot(finalized_slot);
        self.proposer_slots
            .retain(|(slot, _)| *slot >= finalized_slot);
        self.aggregator_epochs
            .retain(|(epoch, _)| *epoch >= finalized_epoch);
        self.aggregate_data_roots.clear();
        self.attestation_validator_epochs
            .retain(|(epoch, _)| *epoch >= finalized_epoch);
        self.sync_contribution_aggregator_slots
            .retain(|(slot, _, _)| *slot >= finalized_slot);
        self.sync_contribution_data
            .retain(|(slot, _, _), _| *slot >= finalized_slot);
        self.sync_message_validator_slots
            .retain(|(slot, _, _)| *slot >= finalized_slot);
        self.execution_payload_envelopes
            .retain(|(root, _)| store.blocks.contains_key(root));
        self.execution_payloads
            .retain(|_, payload| payload.slot_number >= finalized_slot);
        self.payload_attestation_validators
            .retain(|(slot, _)| *slot >= finalized_slot);
        self.best_execution_payload_bid
            .retain(|(slot, _, _), _| *slot >= finalized_slot);
        self.execution_payload_bid_counts
            .retain(|(slot, _, _, _), _| *slot >= finalized_slot);
        self.proposer_preferences
            .retain(|(slot, _), _| *slot >= finalized_slot);
    }
}

/// The state of the head block.
fn head_state(ctx: Context<'_>, store: &mut Store) -> crate::Result<Arc<BeaconState>> {
    let head_root = get_head(ctx, store)?.root;
    own_state(store.block_states.get(&head_root).ok_or(Error::Index)?).cloned()
}

pub fn compute_fork_version(ctx: Context<'_>, epoch: Epoch) -> Version {
    let c = ctx.config;
    let schedule = [
        (c.heze_fork_epoch, c.heze_fork_version),
        (c.gloas_fork_epoch, c.gloas_fork_version),
        (c.fulu_fork_epoch, c.fulu_fork_version),
        (c.electra_fork_epoch, c.electra_fork_version),
        (c.deneb_fork_epoch, c.deneb_fork_version),
        (c.capella_fork_epoch, c.capella_fork_version),
        (c.bellatrix_fork_epoch, c.bellatrix_fork_version),
        (c.altair_fork_epoch, c.altair_fork_version),
    ];
    for (fork_epoch, version) in schedule {
        if epoch >= fork_epoch {
            return version;
        }
    }
    c.genesis_fork_version
}

pub fn compute_attestation_subnet_prefix_bits(ctx: Context<'_>) -> u64 {
    ceillog2(ctx.config.attestation_subnet_count) + ctx.config.attestation_subnet_extra_bits
}

/// `compute_subscribed_subnet`. `node_id` is the 256-bit node id, big-endian.
pub fn compute_subscribed_subnet(
    ctx: Context<'_>,
    node_id: &[u8; 32],
    epoch: Epoch,
    index: u64,
) -> crate::Result<u64> {
    let prefix_bits = compute_attestation_subnet_prefix_bits(ctx);
    // The top `prefix_bits` bits of the node id; at most 64 of them are ever used.
    let mut top = [0u8; 8];
    top.copy_from_slice(&node_id[..8]);
    let node_id_prefix = if prefix_bits == 0 {
        0
    } else {
        u64::from_be_bytes(top) >> (64 - prefix_bits.min(64))
    };
    // `node_id % EPOCHS_PER_SUBNET_SUBSCRIPTION`, over the 256-bit value.
    let modulus = u128::from(ctx.config.epochs_per_subnet_subscription);
    if modulus == 0 {
        return Err(Error::Arithmetic);
    }
    let node_offset = node_id.iter().fold(0u128, |rem, byte| {
        ((rem << 8) | u128::from(*byte)) % modulus
    }) as u64;
    let period = add(epoch, node_offset)? / ctx.config.epochs_per_subnet_subscription;
    let permutation_seed = sha256(&period.to_le_bytes());
    let permutated_prefix =
        compute_shuffled_index(node_id_prefix, 1u64 << prefix_bits, &permutation_seed)?;
    rem(
        add(permutated_prefix, index)?,
        ctx.config.attestation_subnet_count,
    )
}

pub fn compute_subscribed_subnets(
    ctx: Context<'_>,
    node_id: &[u8; 32],
    epoch: Epoch,
) -> crate::Result<Vec<u64>> {
    (0..SUBNETS_PER_NODE)
        .map(|index| compute_subscribed_subnet(ctx, node_id, epoch, index))
        .collect()
}

pub fn compute_subnet_for_attestation(
    ctx: Context<'_>,
    committees_per_slot: u64,
    slot: Slot,
    committee_index: u64,
) -> crate::Result<u64> {
    let slots_since_epoch_start = slot % SLOTS_PER_EPOCH;
    let committees_since_epoch_start = mul(committees_per_slot, slots_since_epoch_start)?;
    rem(
        add(committees_since_epoch_start, committee_index)?,
        ctx.config.attestation_subnet_count,
    )
}

/// Check if the given epoch is in the future (with `MAXIMUM_GOSSIP_CLOCK_DISPARITY`
/// allowance).
pub fn is_future_epoch(
    ctx: Context<'_>,
    store: &Store,
    epoch: Epoch,
    current_time_ms: u64,
) -> crate::Result<bool> {
    let current_time_with_disparity_ms =
        add(current_time_ms, ctx.config.maximum_gossip_clock_disparity)?;
    if current_time_with_disparity_ms < store.genesis_time_ms {
        return Ok(true);
    }
    let current_slot =
        compute_slot_at_time_ms(ctx, store.genesis_time_ms, current_time_with_disparity_ms)?;
    Ok(compute_epoch_at_slot(current_slot) < epoch)
}

/// Whether any prior bitset in `seen_bits_set` is a non-strict superset of `new_bits`.
pub fn is_non_strict_superset(
    seen_bits_set: Option<&BTreeSet<Vec<bool>>>,
    new_bits: &[bool],
) -> bool {
    let Some(seen_bits_set) = seen_bits_set else {
        return false;
    };
    seen_bits_set.iter().any(|prior_bits| {
        // A bitset of a different length cannot be a superset
        prior_bits.len() == new_bits.len()
            && prior_bits
                .iter()
                .zip(new_bits)
                .all(|(prior_bit, new_bit)| !*new_bit || *prior_bit)
    })
}

pub fn is_aggregator(
    state: &BeaconState,
    slot: Slot,
    index: u64,
    slot_signature: &BLSSignature,
) -> crate::Result<bool> {
    let committee = get_beacon_committee(state, slot, index)?;
    let modulo = 1.max(committee.len() as u64 / TARGET_AGGREGATORS_PER_COMMITTEE);
    Ok(bytes_to_uint64(&sha256(&slot_signature.0).0[0..8]).is_multiple_of(modulo))
}

pub fn compute_sync_committee_period(epoch: Epoch) -> u64 {
    epoch / EPOCHS_PER_SYNC_COMMITTEE_PERIOD
}

/// The sync committee that signs for `slot`: the one assigned to `slot + 1`.
fn sync_committee_for_slot(state: &BeaconState, slot: Slot) -> crate::Result<&SyncCommittee> {
    let next_slot_epoch = compute_epoch_at_slot(add(slot, 1)?);
    Ok(
        if compute_sync_committee_period(get_current_epoch(state))
            == compute_sync_committee_period(next_slot_epoch)
        {
            &state.current_sync_committee
        } else {
            &state.next_sync_committee
        },
    )
}

pub fn get_sync_subcommittee_pubkeys(
    state: &BeaconState,
    slot: Slot,
    subcommittee_index: u64,
) -> crate::Result<Vec<BLSPubkey>> {
    // The committee assigned to `slot + 1` signs for `slot`
    let sync_committee = sync_committee_for_slot(state, slot)?;
    // Return pubkeys for the subcommittee index
    let sync_subcommittee_size = SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNET_COUNT;
    let i = mul(subcommittee_index, sync_subcommittee_size)?;
    Ok(sync_committee
        .pubkeys
        .as_slice()
        .iter()
        .skip(i as usize)
        .take(sync_subcommittee_size as usize)
        .copied()
        .collect())
}

// At the minimal preset the quotient is a constant below 1.
#[allow(clippy::unnecessary_min_or_max)]
pub fn is_sync_committee_aggregator(signature: &BLSSignature) -> bool {
    let modulo = 1.max(
        SYNC_COMMITTEE_SIZE
            / SYNC_COMMITTEE_SUBNET_COUNT
            / TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE,
    );
    bytes_to_uint64(&sha256(&signature.0).0[0..8]).is_multiple_of(modulo)
}

pub fn compute_subnets_for_sync_committee(
    state: &BeaconState,
    slot: Slot,
    validator_index: ValidatorIndex,
) -> crate::Result<BTreeSet<u64>> {
    let sync_committee = sync_committee_for_slot(state, slot)?;
    let target_pubkey = at(&state.validators, validator_index)?.pubkey;
    Ok(sync_committee
        .pubkeys
        .as_slice()
        .iter()
        .enumerate()
        .filter(|(_, pubkey)| **pubkey == target_pubkey)
        .map(|(index, _)| index as u64 / (SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNET_COUNT))
        .collect())
}

// ----------------------------------------------------------------------------- beacon_block

pub fn validate_beacon_block_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_beacon_block: &SignedBeaconBlock,
    current_time_ms: u64,
) -> GossipResult {
    let block = &signed_beacon_block.message;
    let bid = &block.body.signed_execution_payload_bid.message;
    // [IGNORE] The block is the first block with valid signature received for the slot and proposer
    let proposer_slot_key = (block.slot, block.proposer_index);
    if seen.proposer_slots.contains(&proposer_slot_key) {
        return ignore("block is not the first valid block for this slot and proposer");
    }
    // [IGNORE] The block is not from a future slot
    if is_future_slot(ctx, store, block.slot, current_time_ms)? {
        return ignore("block is from a future slot");
    }
    // [IGNORE] The block is from a slot greater than the latest finalized slot
    let finalized_slot = compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)?;
    if block.slot <= finalized_slot {
        return ignore("block is not from a slot greater than the latest finalized slot");
    }
    // [IGNORE] The block's parent has been seen (via gossip or non-gossip sources)
    let Some(parent) = store.blocks.get(&block.parent_root).cloned() else {
        return ignore("block's parent has not been seen");
    };
    // [REJECT] The block's parent passes validation
    let Some(parent_state) = store.block_states.get(&block.parent_root).cloned() else {
        return reject("block's parent is invalid");
    };
    let state = head_state(ctx, store)?;
    // [REJECT] The proposer index is a valid validator index
    if block.proposer_index >= state.validators.len() as u64 {
        return reject("proposer index out of range");
    }
    // [REJECT] The proposer signature is valid
    let proposer = at(&state.validators, block.proposer_index)?;
    let domain = get_domain(
        ctx,
        &state,
        DOMAIN_BEACON_PROPOSER,
        Some(compute_epoch_at_slot(block.slot)),
    )?;
    let signing_root = compute_signing_root(block, domain)?;
    if !bls_verify(
        ctx,
        &proposer.pubkey,
        &signing_root,
        &signed_beacon_block.signature,
    ) {
        return reject("invalid proposer signature");
    }
    // [IGNORE] If the parent block is full, the parent payload is valid
    if is_parent_node_full(store, block)? && !is_payload_verified(store, &block.parent_root) {
        return ignore("parent payload is not verified");
    }
    // [REJECT] The block is from a higher slot than its parent
    if block.slot <= parent.slot() {
        return reject("block is not from a higher slot than its parent");
    }
    // [REJECT] The current finalized checkpoint is an ancestor of the block
    let finalized_epoch = store.finalized_checkpoint.epoch;
    let finalized_checkpoint_block =
        get_checkpoint_block(store, block.parent_root, finalized_epoch)?;
    if finalized_checkpoint_block != store.finalized_checkpoint.root {
        return reject("finalized checkpoint is not an ancestor of block");
    }
    // [REJECT] The bid's blob KZG commitment count is within the per-epoch limit
    let max_blobs = get_blob_parameters(ctx, compute_epoch_at_slot(block.slot)).max_blobs_per_block;
    if bid.blob_kzg_commitments.len() as u64 > max_blobs {
        return reject("too many blob kzg commitments");
    }
    // [REJECT] The bid's parent equals the block's parent
    if bid.parent_block_root != block.parent_root {
        return reject("bid's parent does not equal block's parent");
    }
    // [REJECT] The block is proposed by the expected proposer for the slot
    // The parent may be the last block before the upgrade: `process_slots` crosses it
    let mut parent_state = parent_state;
    forks::process_slots(ctx, &mut parent_state, block.slot)?;
    let parent_state = own_state(&parent_state)?.clone();
    let expected_proposer = get_beacon_proposer_index(&parent_state)?;
    if block.proposer_index != expected_proposer {
        return reject("block proposer_index does not match expected proposer");
    }
    // [REJECT] If the parent is not full, the bid builds on the parent's execution head
    if !is_parent_node_full(store, block)?
        && bid.parent_block_hash != parent_state.latest_block_hash
    {
        return reject("bid does not build on the parent's execution head");
    }
    // Mark this block as seen
    seen.proposer_slots.insert(proposer_slot_key);
    Ok(())
}

// ------------------------------------------------------------------------ proposer_slashing

pub fn validate_proposer_slashing_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    proposer_slashing: &ProposerSlashing,
) -> GossipResult {
    let header_1 = &proposer_slashing.signed_header_1.message;
    let header_2 = &proposer_slashing.signed_header_2.message;
    let proposer_index = header_1.proposer_index;
    // [IGNORE] The proposer slashing is the first valid proposer slashing received for this proposer
    if seen.proposer_slashing_indices.contains(&proposer_index) {
        return ignore("already seen proposer slashing for this proposer");
    }
    // [REJECT] The header slots match
    if header_1.slot != header_2.slot {
        return reject("header slots do not match");
    }
    // [REJECT] The header proposer indices match
    if header_1.proposer_index != header_2.proposer_index {
        return reject("header proposer indices do not match");
    }
    // [REJECT] The headers are different
    if header_1 == header_2 {
        return reject("headers are not different");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The proposer index is a valid validator index
    if proposer_index >= state.validators.len() as u64 {
        return reject("proposer index out of range");
    }
    // [REJECT] The proposer is slashable
    let proposer = at(&state.validators, proposer_index)?;
    if !is_slashable_validator(proposer, get_current_epoch(&state)) {
        return reject("proposer is not slashable");
    }
    // [REJECT] The signatures are valid
    for signed_header in [
        &proposer_slashing.signed_header_1,
        &proposer_slashing.signed_header_2,
    ] {
        let domain = get_domain(
            ctx,
            &state,
            DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(signed_header.message.slot)),
        )?;
        let signing_root = compute_signing_root(&signed_header.message, domain)?;
        if !bls_verify(
            ctx,
            &proposer.pubkey,
            &signing_root,
            &signed_header.signature,
        ) {
            return reject("invalid proposer slashing signature");
        }
    }
    // Mark this proposer slashing as seen
    seen.proposer_slashing_indices.insert(proposer_index);
    Ok(())
}

// ------------------------------------------------------------------------ attester_slashing

pub fn validate_attester_slashing_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    attester_slashing: &AttesterSlashing,
) -> GossipResult {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;
    let attesting_indices_1: BTreeSet<_> =
        attestation_1.attesting_indices.iter().copied().collect();
    let attesting_indices_2: BTreeSet<_> =
        attestation_2.attesting_indices.iter().copied().collect();
    let slashable_indices: BTreeSet<_> = attesting_indices_1
        .intersection(&attesting_indices_2)
        .copied()
        .collect();
    // [IGNORE] At least one index in the intersection has not yet been seen
    if slashable_indices
        .iter()
        .all(|index| seen.attester_slashing_indices.contains(index))
    {
        return ignore("all attester slashing indices already seen");
    }
    // [REJECT] The attestation data is slashable (double vote or surround vote)
    if !is_slashable_attestation_data(&attestation_1.data, &attestation_2.data) {
        return reject("attestation data is not slashable");
    }
    let state = head_state(ctx, store)?;
    let validator_count = state.validators.len() as u64;
    // [REJECT] All validator indices in the first indexed attestation are valid
    if attestation_1
        .attesting_indices
        .iter()
        .any(|index| *index >= validator_count)
    {
        return reject("validator index out of range in indexed attestation 1");
    }
    // [REJECT] The first indexed attestation has valid properties
    if !is_valid_indexed_attestation(ctx, &state, attestation_1)? {
        return reject("invalid indexed attestation 1");
    }
    // [REJECT] All validator indices in the second indexed attestation are valid
    if attestation_2
        .attesting_indices
        .iter()
        .any(|index| *index >= validator_count)
    {
        return reject("validator index out of range in indexed attestation 2");
    }
    // [REJECT] The second indexed attestation has valid properties
    if !is_valid_indexed_attestation(ctx, &state, attestation_2)? {
        return reject("invalid indexed attestation 2");
    }
    // [REJECT] At least one validator in the intersection is slashable
    let current_epoch = get_current_epoch(&state);
    let mut slashable_any = false;
    for index in &slashable_indices {
        if is_slashable_validator(at(&state.validators, *index)?, current_epoch) {
            slashable_any = true;
            break;
        }
    }
    if !slashable_any {
        return reject("no slashable validators in intersection");
    }
    // Mark these indices as seen
    seen.attester_slashing_indices.extend(slashable_indices);
    Ok(())
}

// ----------------------------------------------------------------------- beacon_attestation

pub fn validate_beacon_attestation_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    attestation: &SingleAttestation,
    current_time_ms: u64,
    subnet_id: u64,
    block_payload_statuses: &BTreeMap<Root, u8>,
) -> GossipResult {
    let data = &attestation.data;
    let committee_index = attestation.committee_index;
    let attester_index = attestation.attester_index;
    let target_epoch = data.target.epoch;
    // [IGNORE] No other valid attestation seen for this target epoch and validator
    let attestation_epoch_key = (target_epoch, attester_index);
    if seen
        .attestation_validator_epochs
        .contains(&attestation_epoch_key)
    {
        return ignore("already seen attestation for this epoch and validator");
    }
    // [REJECT] The attestation's data index is 0 or 1
    if data.index > 1 {
        return reject("attestation data index must be 0 or 1");
    }
    // [IGNORE] The block being voted for has been seen (via gossip or non-gossip sources)
    let block_root = data.beacon_block_root;
    if !store.blocks.contains_key(&block_root) {
        return ignore("block being voted for has not been seen");
    }
    // [REJECT] The block being voted for passes validation
    if !store.block_states.contains_key(&block_root) {
        return reject("block being voted for failed validation");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The committee index is within the expected range
    let committees_per_slot = get_committee_count_per_slot(&state, target_epoch)?;
    if committee_index >= committees_per_slot {
        return reject("committee index out of range");
    }
    // [REJECT] The attestation is for the correct subnet
    let expected_subnet =
        compute_subnet_for_attestation(ctx, committees_per_slot, data.slot, committee_index)?;
    if expected_subnet != subnet_id {
        return reject("attestation is for wrong subnet");
    }
    // [IGNORE] The attestation's slot is not from a future slot
    if is_future_slot(ctx, store, data.slot, current_time_ms)? {
        return ignore("attestation slot is from a future slot");
    }
    // [IGNORE] The attestation's epoch is either the current or previous epoch
    let attestation_epoch = compute_epoch_at_slot(data.slot);
    if !is_current_or_previous_epoch(ctx, store, attestation_epoch, current_time_ms)? {
        return ignore("attestation epoch is not current or previous epoch");
    }
    // [REJECT] The attestation's epoch matches its target
    if target_epoch != compute_epoch_at_slot(data.slot) {
        return reject("attestation epoch does not match target epoch");
    }
    // [REJECT] The attester is a member of the committee
    let committee = get_beacon_committee(&state, data.slot, committee_index)?;
    if !committee.contains(&attester_index) {
        return reject("attester is not a member of the committee");
    }
    // [REJECT] The attestation signature is valid
    let attester = at(&state.validators, attester_index)?;
    let domain = get_domain(ctx, &state, DOMAIN_BEACON_ATTESTER, Some(target_epoch))?;
    let signing_root = compute_signing_root(data, domain)?;
    if !bls_verify(ctx, &attester.pubkey, &signing_root, &attestation.signature) {
        return reject("invalid attestation signature");
    }
    // [REJECT] The attestation's target block is an ancestor of the LMD vote block
    let target_checkpoint_block = get_checkpoint_block(store, block_root, target_epoch)?;
    if target_checkpoint_block != data.target.root {
        return reject("target block is not an ancestor of LMD vote block");
    }
    // [IGNORE] The current finalized checkpoint is an ancestor of the block
    let finalized_epoch = store.finalized_checkpoint.epoch;
    let finalized_checkpoint_block = get_checkpoint_block(store, block_root, finalized_epoch)?;
    if finalized_checkpoint_block != store.finalized_checkpoint.root {
        return ignore("finalized checkpoint is not an ancestor of block");
    }
    // The attested payload status is consistent with the block's execution payload
    verify_attestation_payload_status(store, data, block_payload_statuses)?;
    // Mark this attestation as seen
    seen.attestation_validator_epochs
        .insert(attestation_epoch_key);
    Ok(())
}

// ---------------------------------------------------------------- beacon_aggregate_and_proof

pub fn validate_beacon_aggregate_and_proof_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_aggregate_and_proof: &SignedAggregateAndProof,
    current_time_ms: u64,
    block_payload_statuses: &BTreeMap<Root, u8>,
) -> GossipResult {
    let aggregate_and_proof = &signed_aggregate_and_proof.message;
    let aggregate = &aggregate_and_proof.aggregate;
    let aggregation_bits = &aggregate.aggregation_bits;
    // [REJECT] The aggregate attestation's data index is 0 or 1
    if aggregate.data.index > 1 {
        return reject("aggregate data index must be 0 or 1");
    }
    // [REJECT] Exactly one committee is specified by the committee bits
    let committee_indices = get_committee_indices(&aggregate.committee_bits);
    if committee_indices.len() != 1 {
        return reject("aggregate committee bits must specify exactly one committee");
    }
    let index = committee_indices[0];
    // [IGNORE] A valid aggregate with a superset of aggregation bits has not already been seen
    let aggregate_data_root = hash_tree_root(&aggregate.data)?;
    let aggregate_cache_key = (aggregate_data_root, index);
    let aggregate_bits: Vec<bool> = aggregation_bits.iter().collect();
    if is_non_strict_superset(
        seen.aggregate_data_roots.get(&aggregate_cache_key),
        &aggregate_bits,
    ) {
        return ignore("already seen aggregate for this data");
    }
    // [IGNORE] This is the first valid aggregate for this epoch and aggregator
    let aggregator_index = aggregate_and_proof.aggregator_index;
    let target_epoch = aggregate.data.target.epoch;
    let aggregator_epoch_key = (target_epoch, aggregator_index);
    if seen.aggregator_epochs.contains(&aggregator_epoch_key) {
        return ignore("already seen aggregate for this epoch and aggregator");
    }
    // [IGNORE] The block being voted for has been seen (via gossip or non-gossip sources)
    let block_root = aggregate.data.beacon_block_root;
    if !store.blocks.contains_key(&block_root) {
        return ignore("block being voted for has not been seen");
    }
    // [REJECT] The block being voted for passes validation
    if !store.block_states.contains_key(&block_root) {
        return reject("block being voted for failed validation");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The committee index is within the expected range
    let committee_count = get_committee_count_per_slot(&state, aggregate.data.target.epoch)?;
    if index >= committee_count {
        return reject("committee index out of range");
    }
    // [IGNORE] The aggregate attestation's slot is not from a future slot
    if is_future_slot(ctx, store, aggregate.data.slot, current_time_ms)? {
        return ignore("aggregate slot is from a future slot");
    }
    // [IGNORE] The aggregate attestation's epoch is either the current or previous epoch
    let attestation_epoch = compute_epoch_at_slot(aggregate.data.slot);
    if !is_current_or_previous_epoch(ctx, store, attestation_epoch, current_time_ms)? {
        return ignore("aggregate epoch is not current or previous epoch");
    }
    // [REJECT] The aggregate attestation's epoch matches its target
    if aggregate.data.target.epoch != compute_epoch_at_slot(aggregate.data.slot) {
        return reject("attestation epoch does not match target epoch");
    }
    // [REJECT] The number of aggregation bits matches the committee size
    let committee = get_beacon_committee(&state, aggregate.data.slot, index)?;
    if aggregation_bits.len() != committee.len() {
        return reject("aggregation bits length does not match committee size");
    }
    // [REJECT] The aggregate attestation has participants
    let attesting_indices = get_attesting_indices(&state, aggregate)?;
    if attesting_indices.is_empty() {
        return reject("aggregate has no participants");
    }
    // [REJECT] The selection proof selects the validator as an aggregator
    if !is_aggregator(
        &state,
        aggregate.data.slot,
        index,
        &aggregate_and_proof.selection_proof,
    )? {
        return reject("validator is not selected as aggregator");
    }
    // [REJECT] The aggregator is a member of the committee
    if !committee.contains(&aggregator_index) {
        return reject("aggregator is not a member of the committee");
    }
    // [REJECT] The selection proof signature is valid
    let aggregator = at(&state.validators, aggregator_index)?;
    let domain = get_domain(ctx, &state, DOMAIN_SELECTION_PROOF, Some(target_epoch))?;
    let signing_root = compute_signing_root(&aggregate.data.slot, domain)?;
    if !bls_verify(
        ctx,
        &aggregator.pubkey,
        &signing_root,
        &aggregate_and_proof.selection_proof,
    ) {
        return reject("invalid selection proof signature");
    }
    // [REJECT] The aggregator signature is valid
    let domain = get_domain(ctx, &state, DOMAIN_AGGREGATE_AND_PROOF, Some(target_epoch))?;
    let signing_root = compute_signing_root(aggregate_and_proof, domain)?;
    if !bls_verify(
        ctx,
        &aggregator.pubkey,
        &signing_root,
        &signed_aggregate_and_proof.signature,
    ) {
        return reject("invalid aggregator signature");
    }
    // [REJECT] The aggregate signature is valid
    if !is_valid_indexed_attestation(ctx, &state, &get_indexed_attestation(&state, aggregate)?)? {
        return reject("invalid aggregate signature");
    }
    // [REJECT] The target block is an ancestor of the LMD vote block
    let checkpoint_block = get_checkpoint_block(store, block_root, aggregate.data.target.epoch)?;
    if checkpoint_block != aggregate.data.target.root {
        return reject("target block is not an ancestor of LMD vote block");
    }
    // [IGNORE] The finalized checkpoint is an ancestor of the block
    let finalized_epoch = store.finalized_checkpoint.epoch;
    let finalized_checkpoint_block = get_checkpoint_block(store, block_root, finalized_epoch)?;
    if finalized_checkpoint_block != store.finalized_checkpoint.root {
        return ignore("finalized checkpoint is not an ancestor of block");
    }
    // The attested payload status is consistent with the block's execution payload
    verify_attestation_payload_status(store, &aggregate.data, block_payload_statuses)?;
    // Mark this aggregate as seen
    seen.aggregator_epochs.insert(aggregator_epoch_key);
    seen.aggregate_data_roots
        .entry(aggregate_cache_key)
        .or_default()
        .insert(aggregate_bits);
    Ok(())
}

// --------------------------------------------------------------------------- voluntary_exit

pub fn validate_voluntary_exit_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_voluntary_exit: &SignedVoluntaryExit,
    current_time_ms: u64,
) -> GossipResult {
    let voluntary_exit = &signed_voluntary_exit.message;
    let validator_index = voluntary_exit.validator_index;
    // [IGNORE] The voluntary exit is the first valid voluntary exit received for the validator
    if seen.voluntary_exit_indices.contains(&validator_index) {
        return ignore("already seen voluntary exit for this validator");
    }
    // [IGNORE] The voluntary exit epoch is not in the future
    if is_future_epoch(ctx, store, voluntary_exit.epoch, current_time_ms)? {
        return ignore("voluntary exit epoch is in the future");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The validator index is valid
    if validator_index >= state.validators.len() as u64 {
        return reject("validator index out of range");
    }
    let validator = at(&state.validators, validator_index)?;
    let current_epoch = get_current_epoch(&state);
    // [IGNORE] The validator has not already initiated exit
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return ignore("validator has already initiated exit");
    }
    // [REJECT] The validator is active
    if !is_active_validator(validator, current_epoch) {
        return reject("validator is not active");
    }
    // [REJECT] The validator has been active long enough
    if current_epoch
        < add(
            validator.activation_epoch,
            ctx.config.shard_committee_period,
        )?
    {
        return reject("validator has not been active long enough");
    }
    // [IGNORE] The validator has no pending partial withdrawals
    if get_pending_balance_to_withdraw(&state, validator_index)? != 0 {
        return ignore("validator has pending partial withdrawals");
    }
    // [REJECT] The signature is valid
    let domain = compute_domain(
        DOMAIN_VOLUNTARY_EXIT,
        ctx.config.capella_fork_version,
        state.genesis_validators_root,
    )?;
    let signing_root = compute_signing_root(voluntary_exit, domain)?;
    if !bls_verify(
        ctx,
        &validator.pubkey,
        &signing_root,
        &signed_voluntary_exit.signature,
    ) {
        return reject("invalid voluntary exit signature");
    }
    // Mark this voluntary exit as seen
    seen.voluntary_exit_indices.insert(validator_index);
    Ok(())
}

// ------------------------------------------------------------------ bls_to_execution_change

pub fn validate_bls_to_execution_change_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_bls_to_execution_change: &SignedBLSToExecutionChange,
    current_time_ms: u64,
) -> GossipResult {
    let bls_to_execution_change = &signed_bls_to_execution_change.message;
    let validator_index = bls_to_execution_change.validator_index;
    // [IGNORE] This is the first valid bls_to_execution_change received for the validator
    if seen
        .bls_to_execution_change_indices
        .contains(&validator_index)
    {
        return ignore("already seen BLS to execution change for this validator");
    }
    // [IGNORE] The current epoch is at or after the Capella fork epoch
    if is_future_epoch(ctx, store, ctx.config.capella_fork_epoch, current_time_ms)? {
        return ignore("current epoch is pre-capella");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The validator index is valid
    if validator_index >= state.validators.len() as u64 {
        return reject("validator index out of range");
    }
    let validator = at(&state.validators, validator_index)?;
    // [REJECT] The validator has BLS withdrawal credentials
    if validator.withdrawal_credentials.0[..1] != BLS_WITHDRAWAL_PREFIX.0 {
        return reject("validator does not have BLS withdrawal credentials");
    }
    // [REJECT] The bls_to_execution_change is for the validator's withdrawal pubkey
    let pubkey = &bls_to_execution_change.from_bls_pubkey;
    if validator.withdrawal_credentials.0[1..] != sha256(&pubkey.0).0[1..] {
        return reject("pubkey does not match validator withdrawal credentials");
    }
    // [REJECT] The signature is valid
    let domain = compute_domain(
        DOMAIN_BLS_TO_EXECUTION_CHANGE,
        ctx.config.genesis_fork_version,
        state.genesis_validators_root,
    )?;
    let signing_root = compute_signing_root(bls_to_execution_change, domain)?;
    if !bls_verify(
        ctx,
        pubkey,
        &signing_root,
        &signed_bls_to_execution_change.signature,
    ) {
        return reject("invalid BLS to execution change signature");
    }
    // Mark this bls_to_execution_change as seen
    seen.bls_to_execution_change_indices.insert(validator_index);
    Ok(())
}

// ----------------------------------------------------- sync_committee_contribution_and_proof

pub fn validate_sync_committee_contribution_and_proof_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_contribution_and_proof: &SignedContributionAndProof,
    current_time_ms: u64,
) -> GossipResult {
    let contribution_and_proof = &signed_contribution_and_proof.message;
    let contribution = &contribution_and_proof.contribution;
    // [IGNORE] A valid sync committee contribution with equal slot, beacon_block_root
    // and subcommittee_index whose aggregation_bits is non-strict superset
    // has not already been seen
    let contribution_key = (
        contribution.slot,
        contribution.beacon_block_root,
        contribution.subcommittee_index,
    );
    let contribution_bits: Vec<bool> = contribution.aggregation_bits.iter().collect();
    if is_non_strict_superset(
        seen.sync_contribution_data.get(&contribution_key),
        &contribution_bits,
    ) {
        return ignore("already seen contribution for this data");
    }
    // [IGNORE] The sync committee contribution is the first valid contribution received
    // for the slot, the aggregator and the subcommittee index
    let aggregator_key = (
        contribution.slot,
        contribution_and_proof.aggregator_index,
        contribution.subcommittee_index,
    );
    if seen
        .sync_contribution_aggregator_slots
        .contains(&aggregator_key)
    {
        return ignore("already seen contribution from this aggregator");
    }
    // [IGNORE] The contribution's slot is for the current slot
    if !is_current_slot(ctx, store, contribution.slot, current_time_ms)? {
        return ignore("contribution is not for the current slot");
    }
    // [REJECT] The subcommittee index is in the allowed range
    if contribution.subcommittee_index >= SYNC_COMMITTEE_SUBNET_COUNT {
        return reject("subcommittee index out of range");
    }
    // [REJECT] The contribution has participants
    if !contribution_bits.iter().any(|bit| *bit) {
        return reject("contribution has no participants");
    }
    // [REJECT] The selection_proof selects the validator as an aggregator for the slot
    if !is_sync_committee_aggregator(&contribution_and_proof.selection_proof) {
        return reject("validator is not selected as aggregator");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The aggregator index is valid
    if contribution_and_proof.aggregator_index >= state.validators.len() as u64 {
        return reject("aggregator index out of range");
    }
    // [REJECT] The aggregator is a member of the committee
    let aggregator_pubkey = at(&state.validators, contribution_and_proof.aggregator_index)?.pubkey;
    let subcommittee_pubkeys =
        get_sync_subcommittee_pubkeys(&state, contribution.slot, contribution.subcommittee_index)?;
    if !subcommittee_pubkeys.contains(&aggregator_pubkey) {
        return reject("aggregator is not a member of the committee");
    }
    // [REJECT] The contribution_and_proof.selection_proof is a valid signature
    // of the SyncAggregatorSelectionData derived from the contribution
    // by the validator with index contribution_and_proof.aggregator_index
    let selection_data = SyncAggregatorSelectionData {
        slot: contribution.slot,
        subcommittee_index: contribution.subcommittee_index,
    };
    let contribution_epoch = compute_epoch_at_slot(contribution.slot);
    let domain = get_domain(
        ctx,
        &state,
        DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
        Some(contribution_epoch),
    )?;
    let signing_root = compute_signing_root(&selection_data, domain)?;
    if !bls_verify(
        ctx,
        &aggregator_pubkey,
        &signing_root,
        &contribution_and_proof.selection_proof,
    ) {
        return reject("invalid selection proof signature");
    }
    // [REJECT] The aggregator signature, signed_contribution_and_proof.signature, is valid
    let domain = get_domain(
        ctx,
        &state,
        DOMAIN_CONTRIBUTION_AND_PROOF,
        Some(contribution_epoch),
    )?;
    let signing_root = compute_signing_root(contribution_and_proof, domain)?;
    if !bls_verify(
        ctx,
        &aggregator_pubkey,
        &signing_root,
        &signed_contribution_and_proof.signature,
    ) {
        return reject("invalid aggregator signature");
    }
    // [REJECT] The aggregate signature is valid for the message beacon_block_root
    // and aggregate pubkey derived from the participation info in aggregation_bits
    // for the subcommittee specified by the contribution.subcommittee_index
    let participant_pubkeys: Vec<[u8; 48]> = subcommittee_pubkeys
        .iter()
        .zip(&contribution_bits)
        .filter(|(_, bit)| **bit)
        .map(|(pubkey, _)| pubkey.0)
        .collect();
    let domain = get_domain(ctx, &state, DOMAIN_SYNC_COMMITTEE, Some(contribution_epoch))?;
    let signing_root = compute_signing_root(&contribution.beacon_block_root, domain)?;
    if !eth_fast_aggregate_verify(
        ctx,
        &participant_pubkeys,
        &signing_root,
        &contribution.signature,
    ) {
        return reject("invalid aggregate signature");
    }
    // Mark this contribution as seen
    seen.sync_contribution_aggregator_slots
        .insert(aggregator_key);
    seen.sync_contribution_data
        .entry(contribution_key)
        .or_default()
        .insert(contribution_bits);
    Ok(())
}

// --------------------------------------------------------------------- sync_committee_message

pub fn validate_sync_committee_message_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    sync_committee_message: &SyncCommitteeMessage,
    current_time_ms: u64,
    subnet_id: u64,
) -> GossipResult {
    // [IGNORE] There has been no other valid sync committee message for the declared slot
    // for the validator referenced by sync_committee_message.validator_index
    // (this validation is per topic so that for a given slot, multiple messages could be
    // forwarded with the same validator_index as long as the subnet_ids are distinct)
    let message_key = (
        sync_committee_message.slot,
        sync_committee_message.validator_index,
        subnet_id,
    );
    if seen.sync_message_validator_slots.contains(&message_key) {
        return ignore("already seen message from this validator for this slot and subnet");
    }
    // [IGNORE] The message's slot is for the current slot
    if !is_current_slot(ctx, store, sync_committee_message.slot, current_time_ms)? {
        return ignore("message is not for the current slot");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The validator index is valid
    if sync_committee_message.validator_index >= state.validators.len() as u64 {
        return reject("validator index out of range");
    }
    // [REJECT] The subnet_id is valid for the given validator
    // (this implies the validator is part of the broader current sync committee
    // along with the correct subcommittee)
    let valid_subnets = compute_subnets_for_sync_committee(
        &state,
        sync_committee_message.slot,
        sync_committee_message.validator_index,
    )?;
    if !valid_subnets.contains(&subnet_id) {
        return reject("subnet_id is not valid for the validator");
    }
    // [REJECT] The signature is valid
    let validator = at(&state.validators, sync_committee_message.validator_index)?;
    let domain = get_domain(
        ctx,
        &state,
        DOMAIN_SYNC_COMMITTEE,
        Some(compute_epoch_at_slot(sync_committee_message.slot)),
    )?;
    let signing_root = compute_signing_root(&sync_committee_message.beacon_block_root, domain)?;
    if !bls_verify(
        ctx,
        &validator.pubkey,
        &signing_root,
        &sync_committee_message.signature,
    ) {
        return reject("invalid sync committee message signature");
    }
    // Mark this message as seen
    seen.sync_message_validator_slots.insert(message_key);
    Ok(())
}

// -------------------------------------------------------------- payload_attestation_message

pub fn validate_payload_attestation_message_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    payload_attestation_message: &PayloadAttestationMessage,
    current_time_ms: u64,
) -> GossipResult {
    let data = &payload_attestation_message.data;
    let validator_index = payload_attestation_message.validator_index;
    // [REJECT] The payload attestation's slot is at or after the Gloas fork
    if compute_epoch_at_slot(data.slot) < ctx.config.gloas_fork_epoch {
        return reject("payload attestation's slot is pre-gloas");
    }
    // [IGNORE] This is the first valid payload attestation from this validator index
    let payload_attestation_key = (data.slot, validator_index);
    if seen
        .payload_attestation_validators
        .contains(&payload_attestation_key)
    {
        return ignore("already seen payload attestation from this validator");
    }
    // [IGNORE] The payload attestation's slot is for the current slot
    if !is_current_slot(ctx, store, data.slot, current_time_ms)? {
        return ignore("payload attestation is not for the current slot");
    }
    // [IGNORE] The payload attestation's block has been seen (via gossip or non-gossip sources)
    let Some(block) = store.blocks.get(&data.beacon_block_root) else {
        return ignore("payload attestation's block has not been seen");
    };
    // [REJECT] The payload attestation's block passes validation
    if !store.block_states.contains_key(&data.beacon_block_root) {
        return reject("payload attestation's block failed validation");
    }
    // [IGNORE] The payload attestation's block is at the assigned slot
    if block.slot() != data.slot {
        return ignore("payload attestation's block is not at the assigned slot");
    }
    let state = head_state(ctx, store)?;
    // [REJECT] The validator index is valid
    if validator_index >= state.validators.len() as u64 {
        return reject("validator index out of range");
    }
    // [REJECT] The validator is a member of the payload timeliness committee
    if !get_ptc(ctx, &state, data.slot)?
        .as_slice()
        .contains(&validator_index)
    {
        return reject("validator is not in the payload timeliness committee");
    }
    // [REJECT] The signature is valid
    let validator = at(&state.validators, validator_index)?;
    let domain = get_domain(
        ctx,
        &state,
        DOMAIN_PTC_ATTESTER,
        Some(compute_epoch_at_slot(data.slot)),
    )?;
    let signing_root = compute_signing_root(data, domain)?;
    if !bls_verify(
        ctx,
        &validator.pubkey,
        &signing_root,
        &payload_attestation_message.signature,
    ) {
        return reject("invalid payload attestation signature");
    }
    // Mark this payload_attestation as seen
    seen.payload_attestation_validators
        .insert(payload_attestation_key);
    Ok(())
}

// -------------------------------------------------------------------- execution_payload_bid

pub fn validate_execution_payload_bid_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_execution_payload_bid: &SignedExecutionPayloadBid,
    current_time_ms: u64,
) -> GossipResult {
    let bid = &signed_execution_payload_bid.message;
    // [IGNORE] This is the highest value bid seen for the slot and parent
    let best_bid_key = (bid.slot, bid.parent_block_hash, bid.parent_block_root);
    if let Some(best) = seen.best_execution_payload_bid.get(&best_bid_key)
        && bid.value <= *best
    {
        return ignore("bid is not the highest value bid seen for this slot and parent");
    }
    // [IGNORE] The bid's slot is the current slot or the next slot
    if !is_current_or_next_slot(ctx, store, bid.slot, current_time_ms)? {
        return ignore("bid's slot is not the current or next slot");
    }
    // [IGNORE] The bid is received after the payload attestation deadline of the previous slot
    let previous_slot_time_ms =
        compute_time_at_slot_ms(ctx, store.genesis_time_ms, sub(bid.slot, 1)?)?;
    let payload_attestation_due_time_ms =
        add(previous_slot_time_ms, get_payload_attestation_due_ms(ctx)?)?;
    if current_time_ms < payload_attestation_due_time_ms {
        return ignore("bid is received before the payload attestation deadline");
    }
    // [REJECT] The bid's execution payment is zero
    if bid.execution_payment != 0 {
        return reject("bid's execution payment must be zero");
    }
    // [REJECT] The bid's block hash is not equal to its parent block hash
    if bid.block_hash == bid.parent_block_hash {
        return reject("bid's block hash equals its parent block hash");
    }
    // [REJECT] The bid's blob KZG commitment count is within the per-epoch limit
    let proposal_epoch = compute_epoch_at_slot(bid.slot);
    let max_blobs = get_blob_parameters(ctx, proposal_epoch).max_blobs_per_block;
    if bid.blob_kzg_commitments.len() as u64 > max_blobs {
        return reject("too many blob kzg commitments");
    }
    // [IGNORE] The bid's parent block root is a known beacon block
    let Some(parent) = store.blocks.get(&bid.parent_block_root) else {
        return ignore("bid's parent block root is not a known beacon block");
    };
    // [REJECT] The bid is for a higher slot than its parent block
    if bid.slot <= parent.slot() {
        return reject("bid's slot is not higher than its parent's slot");
    }
    // [IGNORE] The bid's parent block has been imported
    let Some(state) = store.block_states.get(&bid.parent_block_root).cloned() else {
        return ignore("bid's parent block post-state is unavailable");
    };
    // [IGNORE] The bid's slot is within the parent's proposer lookahead
    if proposal_epoch > add(compute_epoch_at_slot(state.slot()), MIN_SEED_LOOKAHEAD)? {
        return ignore("bid's slot is past the parent's proposer lookahead");
    }
    // [IGNORE] The matching proposer preferences have been seen
    let dependent_root =
        get_shuffling_dependent_root(store, bid.parent_block_root, proposal_epoch)?;
    let prefs_key = (bid.slot, dependent_root);
    let Some(proposer_preferences) = seen.proposer_preferences.get(&prefs_key) else {
        return ignore("matching proposer preferences have not been seen");
    };
    // [IGNORE] The bid's fee recipient matches the proposer's preference
    if bid.fee_recipient != proposer_preferences.fee_recipient {
        return ignore("bid's fee recipient does not match the proposer's preference");
    }
    // [IGNORE] The bid's parent block hash is the hash of a known execution payload
    let Some(parent_payload) = seen.execution_payloads.get(&bid.parent_block_hash) else {
        return ignore("bid's parent block hash is not a known execution payload");
    };
    // [IGNORE] The bid's gas limit is compatible with the proposer's target gas limit
    let parent_gas_limit = parent_payload.gas_limit;
    if !is_gas_limit_target_compatible(
        parent_gas_limit,
        bid.gas_limit,
        proposer_preferences.target_gas_limit,
    )? {
        return ignore("bid's gas limit is not compatible with the proposer's target");
    }
    // [IGNORE] The bid is compatible with the current head branch
    if !is_bid_compatible_with_head(ctx, store, bid)? {
        return ignore("bid is not compatible with the current head branch");
    }
    // [REJECT] The bid's previous randao is correct
    if bid.prev_randao != state.current_randao_mix()? {
        return reject("bid's previous randao is incorrect");
    }
    let mut state = state;
    forks::process_slots(ctx, &mut state, bid.slot)?;
    let state = own_state(&state)?.clone();
    // [REJECT] The builder index is valid
    if bid.builder_index >= state.builders.len() as u64 {
        return reject("builder index out of range");
    }
    let builder = at(&state.builders, bid.builder_index)?;
    // [REJECT] The builder is a payload builder
    if builder.version != PAYLOAD_BUILDER_VERSION {
        return reject("builder is not a payload builder");
    }
    // [REJECT] The builder is active
    if !is_active_builder(&state, bid.builder_index)? {
        return reject("builder is not active");
    }
    // [IGNORE] The builder has not reached its bid limit for this slot and parent
    let bid_key = (
        bid.slot,
        bid.parent_block_hash,
        bid.parent_block_root,
        bid.builder_index,
    );
    let bid_limit = get_builder_bid_limit(&state, bid.builder_index)?;
    if seen
        .execution_payload_bid_counts
        .get(&bid_key)
        .copied()
        .unwrap_or(0)
        >= bid_limit
    {
        return ignore("builder has reached its bid limit for this slot and parent");
    }
    // [IGNORE] The builder can cover the bid
    if !can_builder_cover_bid(&state, bid.builder_index, bid.value)? {
        return ignore("builder cannot cover bid value");
    }
    // [IGNORE] The parent's payload does not try to exit the builder
    if bid.parent_block_hash == state.latest_execution_payload_bid.block_hash {
        let envelope = store
            .payloads
            .get(&bid.parent_block_root)
            .ok_or(Error::Index)?;
        let envelope = own_envelope(envelope)?;
        for request in envelope.execution_requests.builder_exits.iter() {
            if request.pubkey == builder.pubkey
                && request.source_address == builder.execution_address
            {
                return ignore("builder may exit");
            }
        }
    }
    // [REJECT] The bid signature is valid
    if !verify_execution_payload_bid_signature(ctx, &state, signed_execution_payload_bid)? {
        return reject("invalid bid signature");
    }
    *seen
        .execution_payload_bid_counts
        .entry(bid_key)
        .or_insert(0) += 1;
    seen.best_execution_payload_bid
        .insert(best_bid_key, bid.value);
    Ok(())
}

// --------------------------------------------------------------------- proposer_preferences

pub fn validate_proposer_preferences_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &mut Store,
    signed_proposer_preferences: &SignedProposerPreferences,
    current_time_ms: u64,
) -> GossipResult {
    let preferences = &signed_proposer_preferences.message;
    // [IGNORE] These are the first valid preferences seen for this dependent root and slot
    let prefs_key = (preferences.proposal_slot, preferences.dependent_root);
    if seen.proposer_preferences.contains_key(&prefs_key) {
        return ignore("already seen preferences for this dependent root and proposal slot");
    }
    // [IGNORE] The proposal epoch is after the Gloas upgrade
    let proposal_epoch = compute_epoch_at_slot(preferences.proposal_slot);
    if proposal_epoch < ctx.config.gloas_fork_epoch {
        return ignore("proposal epoch is pre-gloas");
    }
    // [IGNORE] The proposal slot has not started yet
    if is_past_slot(ctx, store, preferences.proposal_slot, current_time_ms)? {
        return ignore("proposal slot has already started");
    }
    // [IGNORE] The proposer for the proposal slot is known
    let lookahead_start_slot = compute_shuffling_lookahead_start_slot(proposal_epoch)?;
    if is_future_slot(ctx, store, lookahead_start_slot, current_time_ms)? {
        return ignore("proposer for the proposal slot is not yet known");
    }
    // [IGNORE] The dependent block has been seen (via gossip or non-gossip sources)
    let Some(dependent_block) = store.blocks.get(&preferences.dependent_root).cloned() else {
        return ignore("dependent block has not been seen");
    };
    // [IGNORE] The dependent block passes validation
    let Some(state) = store.block_states.get(&preferences.dependent_root).cloned() else {
        return ignore("dependent block failed validation");
    };
    // [REJECT] The dependent block's slot is not after the shuffling dependent slot
    let dependent_slot = compute_shuffling_dependent_slot(proposal_epoch)?;
    if dependent_block.slot() > dependent_slot {
        return reject("dependent block is after the shuffling dependent slot");
    }
    // [IGNORE] The dependent block is a possible dependent block for the proposer lookahead
    if !is_valid_dependent_root(ctx, store, preferences.dependent_root, dependent_slot)? {
        return ignore("dependent block is not a possible dependent block");
    }
    let mut state = state;
    if state.slot() < lookahead_start_slot {
        forks::process_slots(ctx, &mut state, lookahead_start_slot)?;
    }
    let state = own_state(&state)?.clone();
    // [REJECT] The validator is the proposer for the given slot in the proposer lookahead
    let lookahead_index = sub(preferences.proposal_slot, lookahead_start_slot)?;
    if *at(state.proposer_lookahead.as_slice(), lookahead_index)? != preferences.validator_index {
        return reject("validator is not the proposer for the given slot");
    }
    // [REJECT] The signature is valid
    let validator = at(&state.validators, preferences.validator_index)?;
    let domain = compute_domain(
        DOMAIN_PROPOSER_PREFERENCES,
        compute_fork_version(ctx, proposal_epoch),
        state.genesis_validators_root,
    )?;
    let signing_root = compute_signing_root(preferences, domain)?;
    if !bls_verify(
        ctx,
        &validator.pubkey,
        &signing_root,
        &signed_proposer_preferences.signature,
    ) {
        return reject("invalid proposer preferences signature");
    }
    // Mark these preferences as seen
    seen.proposer_preferences
        .insert(prefs_key, preferences.clone());
    Ok(())
}
