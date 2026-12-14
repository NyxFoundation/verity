//! The gossip validation functions that PQ left as they are in Heze.
//!
//! Compiled once under each fork's gossip module, as the rest of `common/` is.
// A value one fork copies is one the other must clone.
#![allow(unused_imports, clippy::clone_on_copy)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use super::*;

// --------------------------------------------------------------------------------- helpers

pub fn ceillog2(x: u64) -> u64 {
    u64::from(64 - (x.max(1) - 1).leading_zeros())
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
