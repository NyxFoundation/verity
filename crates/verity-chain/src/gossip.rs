//! Gossip validation: the specification's `validate_*_gossip` functions.
//!
//! Each returns `Ok(())` for a message to accept and forward, and otherwise says whether the
//! message is to be ignored or rejected. Nothing is forwarded or applied on any other path.
//! The data column topics are not here: until their validation is, a node neither forwards
//! nor uses what arrives on them.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use verity_types::{
    AttestationData, AttesterSlashing, BeaconBlock, BeaconState, BuilderIndex, Checkpoint, Epoch,
    ExecutionPayload, ExecutionPayloadBid, Gwei, Hash32, PayloadAttestationMessage,
    ProposerPreferences, ProposerSlashing, Root, SignedBeaconBlock, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope, SignedProposerPreferences, SingleAttestation, Slot,
    ValidatorIndex, Version, XMSSPubkey, constants::*, preset::*,
};

use crate::{
    Context, Error,
    execution_hash::compute_execution_block_hash,
    fork_choice::store::*,
    forks::{self, AnyBlock},
    state_transition::*,
};

/// Why a gossip message is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipError {
    /// `GossipIgnore`: do not forward, do not penalize.
    Ignore(&'static str),
    /// `GossipReject`: do not forward, and the sender is at fault.
    Reject(&'static str),
}

/// A specification function raised something that is neither `GossipIgnore` nor
/// `GossipReject` (an overflow, a missing entry). The message is not accepted; since the
/// fault may be this node's missing data, the sender is not penalized.
impl From<Error> for GossipError {
    fn from(_: Error) -> Self {
        Self::Ignore("the specification's function raised")
    }
}

pub type GossipResult = Result<(), GossipError>;

fn ignore<T>(reason: &'static str) -> Result<T, GossipError> {
    Err(GossipError::Ignore(reason))
}

fn reject<T>(reason: &'static str) -> Result<T, GossipError> {
    Err(GossipError::Reject(reason))
}

/// `Seen`: what gossip validation remembers of the messages it accepted.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub proposer_slots: BTreeSet<(Slot, ValidatorIndex)>,
    pub proposer_slashing_indices: BTreeSet<ValidatorIndex>,
    pub attester_slashing_indices: BTreeSet<ValidatorIndex>,
    pub attestation_validator_epochs: BTreeSet<(Epoch, ValidatorIndex)>,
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
    /// the message earlier, on its slot being finalized or its block being unknown.
    pub fn prune(&mut self, store: &Store, finalized_slot: Slot) {
        let finalized_epoch = compute_epoch_at_slot(finalized_slot);
        self.proposer_slots
            .retain(|(slot, _)| *slot >= finalized_slot);
        self.attestation_validator_epochs
            .retain(|(epoch, _)| *epoch >= finalized_epoch);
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

// --------------------------------------------------------------------------------- helpers

pub fn ceillog2(x: u64) -> u64 {
    u64::from(64 - (x.max(1) - 1).leading_zeros())
}

pub fn compute_fork_version(ctx: Context<'_>, epoch: Epoch) -> Version {
    let c = ctx.config;
    let schedule = [
        (c.pq_fork_epoch, c.pq_fork_version),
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

pub fn compute_fork_digest(
    ctx: Context<'_>,
    genesis_validators_root: Root,
    epoch: Epoch,
) -> crate::Result<[u8; 4]> {
    let fork_version = compute_fork_version(ctx, epoch);
    let base_digest = compute_fork_data_root(fork_version, genesis_validators_root)?;
    let mut digest = [0u8; 4];
    digest.copy_from_slice(&base_digest.0[..4]);
    if epoch < ctx.config.fulu_fork_epoch {
        return Ok(digest);
    }
    // Bitmask digest with hash of blob parameters
    let blob_parameters = get_blob_parameters(ctx, epoch);
    let mut data = blob_parameters.epoch.to_le_bytes().to_vec();
    data.extend_from_slice(&blob_parameters.max_blobs_per_block.to_le_bytes());
    let mask = sha256(&data);
    for (byte, mask) in digest.iter_mut().zip(mask.0) {
        *byte ^= mask;
    }
    Ok(digest)
}

pub fn compute_attestation_subnet_prefix_bits(ctx: Context<'_>) -> u64 {
    ceillog2(ctx.config.attestation_subnet_count_pq) + ctx.config.attestation_subnet_extra_bits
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
        ctx.config.attestation_subnet_count_pq,
    )
}

pub fn compute_subscribed_subnets(
    ctx: Context<'_>,
    node_id: &[u8; 32],
    epoch: Epoch,
) -> crate::Result<Vec<u64>> {
    (0..ctx.config.subnets_per_node_pq)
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
        ctx.config.attestation_subnet_count_pq,
    )
}

/// `get_custody_groups`. `node_id` is the 256-bit node id, big-endian.
pub fn get_custody_groups(
    ctx: Context<'_>,
    node_id: &[u8; 32],
    custody_group_count: u64,
) -> crate::Result<Vec<u64>> {
    let groups = ctx.config.number_of_custody_groups;
    if custody_group_count > groups {
        return Err(Error::Assert(
            "custody_group_count <= config.NUMBER_OF_CUSTODY_GROUPS",
        ));
    }
    // Skip computation if all groups are custodied
    if custody_group_count == groups {
        return Ok((0..groups).collect());
    }
    // `uint_to_bytes` of a `uint256` is little-endian.
    let mut current_id = *node_id;
    current_id.reverse();
    let mut custody_groups: Vec<u64> = Vec::new();
    while (custody_groups.len() as u64) < custody_group_count {
        let digest = sha256(&current_id);
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest.0[..8]);
        let custody_group = u64::from_le_bytes(first) % groups;
        if !custody_groups.contains(&custody_group) {
            custody_groups.push(custody_group);
        }
        // `current_id += 1`, wrapping to zero at `UINT256_MAX`.
        for byte in &mut current_id {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
    custody_groups.sort_unstable();
    Ok(custody_groups)
}

pub fn compute_columns_for_custody_group(
    ctx: Context<'_>,
    custody_group: u64,
) -> crate::Result<Vec<u64>> {
    let groups = ctx.config.number_of_custody_groups;
    if custody_group >= groups {
        return Err(Error::Assert(
            "custody_group < config.NUMBER_OF_CUSTODY_GROUPS",
        ));
    }
    let columns_per_group = NUMBER_OF_COLUMNS / groups;
    Ok((0..columns_per_group)
        .map(|index| groups * index + custody_group)
        .collect())
}

pub fn get_head_state(ctx: Context<'_>, store: &mut Store) -> crate::Result<Arc<BeaconState>> {
    let head_root = get_head(ctx, store)?.root;
    let state = store.block_states.get(&head_root).ok_or(Error::Index)?;
    let state_epoch = compute_epoch_at_slot(state.slot());
    if state_epoch < ctx.config.pq_fork_epoch {
        return get_checkpoint_state(
            ctx,
            store,
            &Checkpoint {
                epoch: state_epoch,
                root: head_root,
            },
        );
    }
    own_state(state).cloned()
}

pub fn is_within_epoch(
    ctx: Context<'_>,
    store: &Store,
    epoch: Epoch,
    current_time_ms: u64,
) -> crate::Result<bool> {
    is_within_slot_range(
        ctx,
        store,
        compute_start_slot_at_epoch(epoch)?,
        SLOTS_PER_EPOCH - 1,
        current_time_ms,
    )
}

pub fn is_current_or_previous_epoch(
    ctx: Context<'_>,
    store: &Store,
    epoch: Epoch,
    current_time_ms: u64,
) -> crate::Result<bool> {
    let is_current = is_within_epoch(ctx, store, epoch, current_time_ms)?;
    let is_previous = is_within_epoch(ctx, store, add(epoch, 1)?, current_time_ms)?;
    Ok(is_current || is_previous)
}

pub fn is_current_or_next_slot(
    ctx: Context<'_>,
    store: &Store,
    slot: Slot,
    current_time_ms: u64,
) -> crate::Result<bool> {
    let is_current = is_current_slot(ctx, store, slot, current_time_ms)?;
    let is_next = is_current_slot(ctx, store, sub(slot, 1)?, current_time_ms)?;
    Ok(is_current || is_next)
}

pub fn is_past_slot(
    ctx: Context<'_>,
    store: &Store,
    slot: Slot,
    current_time_ms: u64,
) -> crate::Result<bool> {
    if is_future_slot(ctx, store, slot, current_time_ms)? {
        return Ok(false);
    }
    let slot_time_ms = compute_time_at_slot_ms(ctx, store.genesis_time_ms, slot)?;
    Ok(current_time_ms > add(slot_time_ms, ctx.config.maximum_gossip_clock_disparity)?)
}

pub fn should_build_on_full(
    ctx: Context<'_>,
    store: &Store,
    head: ForkChoiceNode,
    slot: Slot,
) -> crate::Result<bool> {
    if head.payload_status == PAYLOAD_STATUS_PENDING {
        return Err(Error::Assert(
            "head.payload_status != PAYLOAD_STATUS_PENDING",
        ));
    }
    let _ = ctx;
    if store.blocks.get(&head.root).ok_or(Error::Index)?.slot() + 1 != slot {
        return Ok(head.payload_status == PAYLOAD_STATUS_FULL);
    }
    if head.payload_status == PAYLOAD_STATUS_EMPTY {
        return Ok(false);
    }
    if payload_timeliness(store, &head.root, false)? {
        return Ok(false);
    }
    if payload_data_availability(store, &head.root, false)? {
        return Ok(false);
    }
    Ok(true)
}

pub fn is_valid_dependent_root(
    ctx: Context<'_>,
    store: &mut Store,
    root: Root,
    dependent_slot: Slot,
) -> crate::Result<bool> {
    if root == get_head(ctx, store)?.root {
        return Ok(true);
    }
    Ok(store
        .blocks
        .values()
        .any(|block| block.parent_root() == root && block.slot() > dependent_slot))
}

pub fn get_builder_bid_limit(
    state: &BeaconState,
    builder_index: BuilderIndex,
) -> crate::Result<u64> {
    let balance = at(&state.builders, builder_index)?.balance;
    let pending_withdrawals_amount =
        get_pending_balance_to_withdraw_for_builder(state, builder_index)?;
    Ok(saturating_sub(balance, pending_withdrawals_amount) / ETH_TO_GWEI)
}

pub fn is_gas_limit_target_compatible(
    parent_gas_limit: u64,
    gas_limit: u64,
    target_gas_limit: u64,
) -> crate::Result<bool> {
    let max_gas_limit_difference = saturating_sub(parent_gas_limit / 1024, 1);
    let min_gas_limit = sub(parent_gas_limit, max_gas_limit_difference)?;
    let max_gas_limit = add(parent_gas_limit, max_gas_limit_difference)?;
    if target_gas_limit < min_gas_limit {
        return Ok(gas_limit == min_gas_limit);
    }
    if target_gas_limit > max_gas_limit {
        return Ok(gas_limit == max_gas_limit);
    }
    Ok(gas_limit == target_gas_limit)
}

pub fn is_bid_compatible_with_head(
    ctx: Context<'_>,
    store: &mut Store,
    bid: &ExecutionPayloadBid,
) -> crate::Result<bool> {
    let head_node = get_head(ctx, store)?;
    let head_block = store
        .blocks
        .get(&head_node.root)
        .cloned()
        .ok_or(Error::Index)?;
    let head_bid = head_block.bid();
    let builds_on_parent_block = bid.parent_block_root == head_block.parent_root();
    let builds_on_parent_payload = bid.parent_block_hash == head_bid.parent_block_hash;
    if builds_on_parent_block && builds_on_parent_payload {
        // A proposer only builds on the head's parent to re-org the head
        let bid_slot_ok = head_block.slot() + 1 == bid.slot;
        let head_late = is_head_late(store, &head_node.root)?;
        let proposer_equivocation = is_proposer_equivocation(store, &head_node.root)?;
        return Ok(bid_slot_ok && (head_late || proposer_equivocation));
    }
    if bid.parent_block_root != head_node.root {
        return Ok(false);
    }
    let builds_on_head_payload = bid.parent_block_hash == head_bid.block_hash;
    if should_build_on_full(ctx, store, head_node, bid.slot)? {
        return Ok(builds_on_head_payload);
    }
    Ok(builds_on_parent_payload)
}

pub fn get_max_payload_gas_limit(store: &Store, block: &BeaconBlock) -> crate::Result<u64> {
    max_payload_gas_limit(
        store,
        block.parent_root,
        &block.body.signed_execution_payload_bid.message,
    )
}

/// `get_max_payload_gas_limit` of a block the store holds, of either fork.
pub fn get_max_payload_gas_limit_of(store: &Store, block: &AnyBlock) -> crate::Result<u64> {
    max_payload_gas_limit(store, block.parent_root(), block.bid())
}

fn max_payload_gas_limit(
    store: &Store,
    mut parent_root: Root,
    bid: &ExecutionPayloadBid,
) -> crate::Result<u64> {
    // `block` of the specification's loop, as its parent root and its bid
    let mut block_bid = bid;
    while let Some(parent) = store.blocks.get(&parent_root) {
        if parent_payload_status(store, &parent_root, block_bid)? == PAYLOAD_STATUS_FULL {
            let parent_gas_limit = store
                .payloads
                .get(&parent_root)
                .ok_or(Error::Index)?
                .gas_limit();
            return add(parent_gas_limit, saturating_sub(parent_gas_limit / 1024, 1));
        }
        block_bid = parent.bid();
        parent_root = parent.parent_root();
    }
    Ok(bid.gas_limit)
}

pub fn verify_attestation_payload_status(
    store: &Store,
    data: &AttestationData,
    block_payload_statuses: &BTreeMap<Root, u8>,
) -> GossipResult {
    let block_root = data.beacon_block_root;
    let block = store.blocks.get(&block_root).ok_or(Error::Index)?;
    // [REJECT] For same-slot attestations, the payload cannot yet be present
    if block.slot() == data.slot && data.index != 0 {
        return reject("same-slot attestation must attest with index 0");
    }
    if data.index != 1 {
        return Ok(());
    }
    // [IGNORE] The corresponding execution payload envelope has been seen and verified
    if !is_payload_verified(store, &block_root) {
        return ignore("execution payload envelope has not been seen");
    }
    // [IGNORE] The attested execution payload is optimistic
    let payload_status = block_payload_statuses
        .get(&block_root)
        .copied()
        .unwrap_or(PAYLOAD_STATUS_NOT_VALIDATED);
    if payload_status == PAYLOAD_STATUS_NOT_VALIDATED {
        return ignore("attested payload is optimistic");
    }
    // [REJECT] The attested execution payload is processed and invalid
    if payload_status == PAYLOAD_STATUS_INVALIDATED {
        return reject("attested payload is invalid");
    }
    Ok(())
}

// ------------------------------------------------------------------------------ beacon_block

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
    // [REJECT] The block's signature counts are within the limits
    if !has_valid_signature_counts(&block.body)? {
        return reject("too many signatures");
    }
    // [IGNORE] The block's parent has been seen (via gossip or non-gossip sources)
    let Some(parent) = store.blocks.get(&block.parent_root).cloned() else {
        return ignore("block's parent has not been seen");
    };
    // [REJECT] The block's parent passes validation
    let Some(parent_state) = store.block_states.get(&block.parent_root).cloned() else {
        return reject("block's parent is invalid");
    };
    let state = get_head_state(ctx, store)?;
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
    if !xmss_verify(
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
    let state = get_head_state(ctx, store)?;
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
        if !xmss_verify(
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
    // [REJECT] The attester slashing carries no more signatures than a block can
    if (attestation_1.attesting_indices.len() + attestation_2.attesting_indices.len()) as u64
        > MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK
    {
        return reject("too many attester slashing signatures");
    }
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
    let state = get_head_state(ctx, store)?;
    let validator_count = state.validators.len() as u64;
    // [REJECT] All validator indices in the first indexed attestation are valid
    if attestation_1
        .attesting_indices
        .iter()
        .any(|index| *index >= validator_count)
    {
        return reject("validator index out of range in indexed attestation 1");
    }
    // [REJECT] All validator indices in the second indexed attestation are valid
    if attestation_2
        .attesting_indices
        .iter()
        .any(|index| *index >= validator_count)
    {
        return reject("validator index out of range in indexed attestation 2");
    }
    for indexed_attestation in [attestation_1, attestation_2] {
        let indices = &indexed_attestation.attesting_indices;
        // [REJECT] The indexed attestation has at least one index
        if indices.is_empty() {
            return reject("indexed attestation has no indices");
        }
        // [REJECT] The indexed attestation indices are sorted and unique
        if !indices.windows(2).all(|pair| pair[0] < pair[1]) {
            return reject("indexed attestation indices are not sorted and unique");
        }
        // [REJECT] The indexed attestation has one signature for each index
        if indexed_attestation.signature.len() != indices.len() {
            return reject("indexed attestation has the wrong number of signatures");
        }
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
    // [REJECT] Both indexed attestations have valid signatures
    if !is_valid_indexed_attestation(ctx, &state, attestation_1)? {
        return reject("invalid indexed attestation 1");
    }
    if !is_valid_indexed_attestation(ctx, &state, attestation_2)? {
        return reject("invalid indexed attestation 2");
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
    // [IGNORE] The attestation is for the upgrade epoch or later
    if target_epoch < ctx.config.pq_fork_epoch {
        return ignore("attestation epoch is before the PQ upgrade");
    }
    // The committees of the target epoch, from the head state processed to it
    let head_root = get_head(ctx, store)?.root;
    let mut state = store
        .block_states
        .get(&head_root)
        .cloned()
        .ok_or(Error::Index)?;
    // [IGNORE] The head state holds the attesting set of the target epoch: the
    // clock disparity admits a target two epochs before the head state's
    let state_epoch = compute_epoch_at_slot(state.slot());
    if add(target_epoch, 1)? < state_epoch {
        return ignore("attestation epoch is older than the head state's previous epoch");
    }
    if state_epoch < target_epoch {
        forks::process_slots(ctx, &mut state, compute_start_slot_at_epoch(target_epoch)?)?;
    }
    let state = own_state(&state)?.clone();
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
    // [REJECT] The attester is a member of the committee
    let committee = get_beacon_committee(&state, data.slot, committee_index)?;
    if !committee.contains(&attester_index) {
        return reject("attester is not a member of the committee");
    }
    // [REJECT] The attestation signature is valid
    let attester = at(&state.validators, attester_index)?;
    let domain = get_domain(ctx, &state, DOMAIN_BEACON_ATTESTER, Some(target_epoch))?;
    let signing_root = compute_signing_root(data, domain)?;
    if !xmss_verify(ctx, &attester.pubkey, &signing_root, &attestation.signature) {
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

// ------------------------------------------------------------------------ execution_payload

pub fn validate_execution_payload_envelope_gossip(
    ctx: Context<'_>,
    seen: &mut Seen,
    store: &Store,
    signed_execution_payload_envelope: &SignedExecutionPayloadEnvelope,
) -> GossipResult {
    let envelope = &signed_execution_payload_envelope.message;
    let payload = &envelope.payload;
    let block_root = envelope.beacon_block_root;
    // [IGNORE] The node has not seen another valid envelope for this block root from this builder
    let envelope_key = (block_root, envelope.builder_index);
    if seen.execution_payload_envelopes.contains(&envelope_key) {
        return ignore("already seen envelope for this block root from this builder");
    }
    // [IGNORE] The envelope's block root has been seen (via gossip or non-gossip sources)
    let Some(block) = store.blocks.get(&block_root) else {
        return ignore("envelope's block has not been seen");
    };
    // [REJECT] The envelope's block passes validation
    let Some(state) = store.block_states.get(&block_root) else {
        return reject("envelope's block failed validation");
    };
    // [IGNORE] The envelope is from a slot greater than or equal to the latest finalized slot
    let finalized_slot = compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)?;
    if payload.slot_number < finalized_slot {
        return ignore("envelope is from a slot before the latest finalized slot");
    }
    let bid = block.bid();
    // [REJECT] The block's slot matches the payload's slot number
    if block.slot() != payload.slot_number {
        return reject("block's slot does not match payload's slot number");
    }
    // [REJECT] The envelope's parent beacon block root matches the block's parent root
    if envelope.parent_beacon_block_root != block.parent_root() {
        return reject("envelope's parent beacon block root does not match the block's");
    }
    // [REJECT] The envelope is from the builder committed to by the bid
    if envelope.builder_index != bid.builder_index {
        return reject("envelope's builder index does not match the bid's builder index");
    }
    // [REJECT] The payload's previous randao matches the bid's previous randao
    if payload.prev_randao != bid.prev_randao {
        return reject("payload's previous randao does not match the bid's previous randao");
    }
    // [REJECT] The payload's gas limit matches the bid's gas limit
    if payload.gas_limit != bid.gas_limit {
        return reject("payload's gas limit does not match the bid's gas limit");
    }
    // [REJECT] The payload's block hash matches the bid's block hash
    if payload.block_hash != bid.block_hash {
        return reject("payload's block hash does not match the bid's block hash");
    }
    // [REJECT] The envelope's execution requests root matches the bid's execution requests root
    if hash_tree_root(&envelope.execution_requests)? != bid.execution_requests_root {
        return reject("envelope's execution requests root does not match the bid's");
    }
    // [REJECT] The number of transactions is within the limit implied by the parent payload's gas limit
    let max_gas_limit = get_max_payload_gas_limit_of(store, block)?;
    // An envelope of this fork is for a block of this fork
    let state = own_state(state)?;
    let max_payload_transactions = div(max_gas_limit, ctx.config.min_transaction_gas)?;
    if payload.transactions.len() as u64 > max_payload_transactions {
        return reject("too many transactions");
    }
    // [REJECT] The payload builds on the execution head of the block's post-state
    if payload.parent_hash != state.latest_block_hash {
        return reject("payload's parent hash does not match the latest block hash");
    }
    // [REJECT] The payload's timestamp is correct with respect to the slot
    if payload.timestamp != compute_time_at_slot(ctx, state.genesis_time, block.slot())? {
        return reject("incorrect execution payload timestamp");
    }
    // [REJECT] The payload contains no empty transactions
    if payload
        .transactions
        .iter()
        .any(|transaction| transaction.is_empty())
    {
        return reject("payload contains an empty transaction");
    }
    // [REJECT] The payload's withdrawals match the withdrawals expected by the block's post-state
    if hash_tree_root(&payload.withdrawals)? != hash_tree_root(&state.payload_expected_withdrawals)?
    {
        return reject("payload's withdrawals do not match the expected withdrawals");
    }
    // [REJECT] The payload's block hash is computed correctly
    let block_hash = compute_execution_block_hash(
        payload,
        envelope.parent_beacon_block_root,
        &envelope.execution_requests,
    )?;
    if payload.block_hash != block_hash {
        return reject("payload's block hash is not computed correctly");
    }
    // [REJECT] The envelope signature is valid
    if !verify_execution_payload_envelope_signature(ctx, state, signed_execution_payload_envelope)?
    {
        return reject("invalid envelope signature");
    }
    // Mark this envelope as seen and store its payload
    seen.execution_payload_envelopes.insert(envelope_key);
    seen.execution_payloads
        .insert(payload.block_hash, Arc::new(payload.clone()));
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
    // [REJECT] The payload attestation's slot is at or after the PQ fork
    if compute_epoch_at_slot(data.slot) < ctx.config.pq_fork_epoch {
        return reject("payload attestation's slot is pre-pq");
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
    let state = get_head_state(ctx, store)?;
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
    if !xmss_verify(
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
    // The parent may be the last block before the upgrade: `process_slots` crosses it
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
        // A payload from before the upgrade carries no request of this fork
        let Ok(envelope) = own_envelope(envelope) else {
            return ignore("the parent's payload is from before the upgrade");
        };
        for request in envelope.execution_requests.builder_exits.iter() {
            let mut pubkey = [0u8; 36];
            pubkey.copy_from_slice(&request.pubkey.0[12..]);
            if XMSSPubkey::from(pubkey) == builder.pubkey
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
    // [IGNORE] The proposal epoch is not the upgrade epoch, whose proposers the
    // upgrade draws again from the state at its start
    if proposal_epoch == ctx.config.pq_fork_epoch && ctx.config.pq_fork_epoch != GENESIS_EPOCH {
        return ignore("proposal epoch is the upgrade epoch");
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
    if !xmss_verify(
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
