//! The fork choice of the PQ fork: `Store` and the specification's functions over it.
//!
//! Nothing here reads a clock, a database or the network. The time is an argument of
//! [`on_tick`]; what the specification fetches from outside while it handles an execution
//! payload — the data column sidecars and the execution engine's verdict — is an argument
//! of [`on_execution_payload_envelope`] ([`PayloadInputs`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use verity_types::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconState, Checkpoint, DataColumnSidecar, Epoch,
    ExecutionPayloadBid, ExecutionPayloadEnvelope, Gwei, Hash32, KZGCommitment,
    PayloadAttestationMessage, PayloadTimelinessCommittee, Root, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, Slot, ValidatorIndex, VersionedHash, constants::*, preset::*,
};

use crate::{
    Context,
    error::{Error, Result, ensure},
    state_transition::*,
};

/// `PayloadStatus`.
pub type PayloadStatus = u8;

/// `ForkChoiceNode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForkChoiceNode {
    pub root: Root,
    pub payload_status: PayloadStatus,
}

/// `LatestMessage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatestMessage {
    pub slot: Slot,
    pub root: Root,
    pub payload_present: bool,
}

/// `Store`. A checkpoint is keyed `(epoch, root)`.
#[derive(Clone, Debug)]
pub struct Store {
    pub time_ms: u64,
    pub genesis_time_ms: u64,
    pub justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    pub unrealized_justified_checkpoint: Checkpoint,
    pub unrealized_finalized_checkpoint: Checkpoint,
    pub proposer_boost_root: Root,
    pub equivocating_indices: BTreeSet<ValidatorIndex>,
    pub blocks: BTreeMap<Root, Arc<BeaconBlock>>,
    pub block_states: BTreeMap<Root, Arc<BeaconState>>,
    pub block_timeliness: BTreeMap<Root, [bool; 2]>,
    pub checkpoint_states: BTreeMap<(Epoch, Root), Arc<BeaconState>>,
    pub latest_messages: BTreeMap<ValidatorIndex, LatestMessage>,
    pub unrealized_justifications: BTreeMap<Root, Checkpoint>,
    pub payloads: BTreeMap<Root, Arc<ExecutionPayloadEnvelope>>,
    pub payload_timeliness_vote: BTreeMap<Root, Vec<Option<bool>>>,
    pub payload_data_availability_vote: BTreeMap<Root, Vec<Option<bool>>>,
}

/// What `on_execution_payload_envelope` takes from outside the fork choice.
#[derive(Clone, Copy, Debug)]
pub struct PayloadInputs<'a> {
    /// `retrieve_column_sidecars_and_kzg_commitments`: the sidecars to sample, or `None`
    /// when they are not available. The commitments are the block's own.
    pub column_sidecars: Option<&'a [DataColumnSidecar]>,
    /// `execution_engine.verify_and_notify_new_payload` for this payload.
    pub execution_valid: bool,
}

fn key(checkpoint: &Checkpoint) -> (Epoch, Root) {
    (checkpoint.epoch, checkpoint.root)
}

fn block<'a>(store: &'a Store, root: &Root) -> Result<&'a Arc<BeaconBlock>> {
    store.blocks.get(root).ok_or(Error::Index)
}

fn block_state<'a>(store: &'a Store, root: &Root) -> Result<&'a Arc<BeaconState>> {
    store.block_states.get(root).ok_or(Error::Index)
}

const ZERO_ROOT: Root = Root::ZERO;

// ------------------------------------------------------------------------------------ time

pub fn seconds_to_milliseconds(seconds: u64) -> u64 {
    seconds.saturating_mul(1000)
}

pub fn milliseconds_to_seconds(milliseconds: u64) -> u64 {
    milliseconds / 1000
}

pub fn compute_time_at_slot_ms(ctx: Context<'_>, genesis_time_ms: u64, slot: Slot) -> Result<u64> {
    add(genesis_time_ms, mul(slot, ctx.config.slot_duration_ms)?)
}

pub fn compute_time_at_slot(ctx: Context<'_>, genesis_time: u64, slot: Slot) -> Result<u64> {
    let genesis_time_ms = seconds_to_milliseconds(genesis_time);
    let time_ms = compute_time_at_slot_ms(ctx, genesis_time_ms, slot)?;
    Ok(milliseconds_to_seconds(time_ms))
}

pub fn compute_slot_at_time_ms(
    ctx: Context<'_>,
    genesis_time_ms: u64,
    time_ms: u64,
) -> Result<Slot> {
    div(sub(time_ms, genesis_time_ms)?, ctx.config.slot_duration_ms)
}

pub fn get_slots_since_genesis(ctx: Context<'_>, store: &Store) -> Result<Slot> {
    compute_slot_at_time_ms(ctx, store.genesis_time_ms, store.time_ms)
}

pub fn get_current_slot(ctx: Context<'_>, store: &Store) -> Result<Slot> {
    get_slots_since_genesis(ctx, store)
}

pub fn get_current_store_epoch(ctx: Context<'_>, store: &Store) -> Result<Epoch> {
    Ok(compute_epoch_at_slot(get_current_slot(ctx, store)?))
}

pub fn get_time_into_slot_ms(ctx: Context<'_>, store: &Store) -> Result<u64> {
    let slot_start =
        compute_time_at_slot_ms(ctx, store.genesis_time_ms, get_current_slot(ctx, store)?)?;
    sub(store.time_ms, slot_start)
}

pub fn compute_slots_since_epoch_start(slot: Slot) -> Result<Slot> {
    sub(
        slot,
        compute_start_slot_at_epoch(compute_epoch_at_slot(slot))?,
    )
}

pub fn get_slot_component_duration_ms(ctx: Context<'_>, basis_points: u64) -> Result<u64> {
    Ok(add(
        mul(basis_points, ctx.config.slot_duration_ms)?,
        BASIS_POINTS / 2,
    )? / BASIS_POINTS)
}

pub fn get_attestation_due_ms(ctx: Context<'_>) -> Result<u64> {
    get_slot_component_duration_ms(ctx, ctx.config.attestation_due_bps_gloas)
}

pub fn get_payload_attestation_due_ms(ctx: Context<'_>) -> Result<u64> {
    get_slot_component_duration_ms(ctx, ctx.config.payload_attestation_due_bps)
}

pub fn get_proposer_reorg_cutoff_ms(ctx: Context<'_>) -> Result<u64> {
    get_slot_component_duration_ms(ctx, ctx.config.proposer_reorg_cutoff_bps)
}

pub fn is_future_slot(
    ctx: Context<'_>,
    store: &Store,
    slot: Slot,
    current_time_ms: u64,
) -> Result<bool> {
    let current_time_with_disparity_ms =
        add(current_time_ms, ctx.config.maximum_gossip_clock_disparity)?;
    if current_time_with_disparity_ms < store.genesis_time_ms {
        return Ok(true);
    }
    let current_slot =
        compute_slot_at_time_ms(ctx, store.genesis_time_ms, current_time_with_disparity_ms)?;
    Ok(current_slot < slot)
}

pub fn is_within_slot_range(
    ctx: Context<'_>,
    store: &Store,
    slot: Slot,
    slot_range: u64,
    current_time_ms: u64,
) -> Result<bool> {
    if is_future_slot(ctx, store, slot, current_time_ms)? {
        return Ok(false);
    }
    let end_time_ms =
        compute_time_at_slot_ms(ctx, store.genesis_time_ms, add(add(slot, slot_range)?, 1)?)?;
    Ok(add(end_time_ms, ctx.config.maximum_gossip_clock_disparity)? >= current_time_ms)
}

pub fn is_current_slot(
    ctx: Context<'_>,
    store: &Store,
    slot: Slot,
    current_time_ms: u64,
) -> Result<bool> {
    is_within_slot_range(ctx, store, slot, 0, current_time_ms)
}

// ----------------------------------------------------------------------------------- store

pub fn get_forkchoice_store(
    ctx: Context<'_>,
    anchor_state: &BeaconState,
    anchor_block: &BeaconBlock,
) -> Result<Store> {
    ensure!(anchor_block.state_root == hash_tree_root(anchor_state)?);
    let anchor_root = hash_tree_root(anchor_block)?;
    let anchor_epoch = get_current_epoch(anchor_state);
    let justified_checkpoint = Checkpoint {
        epoch: anchor_epoch,
        root: anchor_root,
    };
    let finalized_checkpoint = Checkpoint {
        epoch: anchor_epoch,
        root: anchor_root,
    };
    let genesis_time_ms = seconds_to_milliseconds(anchor_state.genesis_time);
    let anchor_state = Arc::new(anchor_state.clone());
    Ok(Store {
        time_ms: compute_time_at_slot_ms(ctx, genesis_time_ms, anchor_state.slot)?,
        genesis_time_ms,
        justified_checkpoint: justified_checkpoint.clone(),
        finalized_checkpoint: finalized_checkpoint.clone(),
        unrealized_justified_checkpoint: justified_checkpoint.clone(),
        unrealized_finalized_checkpoint: finalized_checkpoint,
        proposer_boost_root: ZERO_ROOT,
        equivocating_indices: BTreeSet::new(),
        blocks: BTreeMap::from([(anchor_root, Arc::new(anchor_block.clone()))]),
        block_states: BTreeMap::from([(anchor_root, anchor_state.clone())]),
        block_timeliness: BTreeMap::from([(anchor_root, [true, true])]),
        checkpoint_states: BTreeMap::from([(key(&justified_checkpoint), anchor_state)]),
        latest_messages: BTreeMap::new(),
        unrealized_justifications: BTreeMap::from([(anchor_root, justified_checkpoint)]),
        payloads: BTreeMap::new(),
        payload_timeliness_vote: BTreeMap::from([(anchor_root, vec![None; PTC_SIZE_PQ as usize])]),
        payload_data_availability_vote: BTreeMap::from([(
            anchor_root,
            vec![None; PTC_SIZE_PQ as usize],
        )]),
    })
}

pub fn get_parent_payload_status(store: &Store, block_: &BeaconBlock) -> Result<PayloadStatus> {
    let parent = block(store, &block_.parent_root)?;
    let parent_block_hash = block_
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash;
    let message_block_hash = parent.body.signed_execution_payload_bid.message.block_hash;
    Ok(if parent_block_hash == message_block_hash {
        PAYLOAD_STATUS_FULL
    } else {
        PAYLOAD_STATUS_EMPTY
    })
}

pub fn is_parent_node_full(store: &Store, block: &BeaconBlock) -> Result<bool> {
    Ok(get_parent_payload_status(store, block)? == PAYLOAD_STATUS_FULL)
}

pub fn get_ancestor(store: &Store, mut node: ForkChoiceNode, slot: Slot) -> Result<ForkChoiceNode> {
    loop {
        let block_ = block(store, &node.root)?;
        if block_.slot <= slot {
            return Ok(node);
        }
        node = ForkChoiceNode {
            root: block_.parent_root,
            payload_status: get_parent_payload_status(store, block_)?,
        };
    }
}

pub fn is_ancestor(store: &Store, node: ForkChoiceNode, ancestor: ForkChoiceNode) -> Result<bool> {
    let node_ancestor = get_ancestor(store, node, block(store, &ancestor.root)?.slot)?;
    if node_ancestor.root != ancestor.root {
        return Ok(false);
    }
    Ok(node_ancestor.payload_status == ancestor.payload_status
        || ancestor.payload_status == PAYLOAD_STATUS_PENDING)
}

pub fn get_checkpoint_block(store: &Store, root: Root, epoch: Epoch) -> Result<Root> {
    let epoch_first_slot = compute_start_slot_at_epoch(epoch)?;
    let node = ForkChoiceNode {
        root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    Ok(get_ancestor(store, node, epoch_first_slot)?.root)
}

pub fn is_payload_verified(store: &Store, root: &Root) -> bool {
    store.payloads.contains_key(root)
}

pub fn get_supported_node(store: &Store, message: &LatestMessage) -> Result<ForkChoiceNode> {
    let block_ = block(store, &message.root)?;
    let payload_status = if block_.slot < message.slot {
        if message.payload_present {
            PAYLOAD_STATUS_FULL
        } else {
            PAYLOAD_STATUS_EMPTY
        }
    } else {
        PAYLOAD_STATUS_PENDING
    };
    Ok(ForkChoiceNode {
        root: message.root,
        payload_status,
    })
}

pub fn get_fork_choice_indices(state: &BeaconState) -> Result<BTreeSet<ValidatorIndex>> {
    Ok(get_attesting_set(state, get_current_epoch(state))?
        .core
        .iter()
        .copied()
        .collect())
}

pub fn calculate_committee_fraction(state: &BeaconState, committee_percent: u64) -> Result<Gwei> {
    let mut unslashed_and_active_indices = BTreeSet::new();
    for index in get_fork_choice_indices(state)? {
        if !at(&state.validators, index)?.slashed {
            unslashed_and_active_indices.insert(index);
        }
    }
    let total_balance = get_total_balance(state, &unslashed_and_active_indices)?;
    let committee_weight = total_balance / SLOTS_PER_EPOCH;
    Ok(mul(committee_weight, committee_percent)? / 100)
}

pub fn get_attestation_score(
    store: &Store,
    node: ForkChoiceNode,
    state: &BeaconState,
) -> Result<Gwei> {
    let mut score = 0u64;
    for index in get_fork_choice_indices(state)? {
        let validator = at(&state.validators, index)?;
        if validator.slashed || store.equivocating_indices.contains(&index) {
            continue;
        }
        let Some(message) = store.latest_messages.get(&index) else {
            continue;
        };
        if is_ancestor(store, get_supported_node(store, message)?, node)? {
            score = add(score, validator.effective_balance)?;
        }
    }
    Ok(score)
}

pub fn compute_proposer_score(ctx: Context<'_>, state: &BeaconState) -> Result<Gwei> {
    calculate_committee_fraction(state, ctx.config.proposer_score_boost)
}

pub fn store_target_checkpoint_state(
    ctx: Context<'_>,
    store: &mut Store,
    target: &Checkpoint,
) -> Result<()> {
    // Store target checkpoint state if not yet seen
    if !store.checkpoint_states.contains_key(&key(target)) {
        let mut base_state = BeaconState::clone(block_state(store, &target.root)?);
        let target_slot = compute_start_slot_at_epoch(target.epoch)?;
        if base_state.slot < target_slot {
            process_slots(ctx, &mut base_state, target_slot)?;
        }
        store
            .checkpoint_states
            .insert(key(target), Arc::new(base_state));
    }
    Ok(())
}

pub fn get_checkpoint_state(
    ctx: Context<'_>,
    store: &mut Store,
    checkpoint: &Checkpoint,
) -> Result<Arc<BeaconState>> {
    let mut checkpoint = checkpoint.clone();
    if checkpoint.epoch < ctx.config.pq_fork_epoch {
        checkpoint = Checkpoint {
            epoch: ctx.config.pq_fork_epoch,
            root: checkpoint.root,
        };
        store_target_checkpoint_state(ctx, store, &checkpoint)?;
    }
    store
        .checkpoint_states
        .get(&key(&checkpoint))
        .cloned()
        .ok_or(Error::Index)
}

pub fn get_proposer_score(ctx: Context<'_>, store: &mut Store) -> Result<Gwei> {
    let justified_checkpoint = store.justified_checkpoint.clone();
    let justified_checkpoint_state = get_checkpoint_state(ctx, store, &justified_checkpoint)?;
    compute_proposer_score(ctx, &justified_checkpoint_state)
}

pub fn is_previous_slot_payload_decision(
    ctx: Context<'_>,
    store: &Store,
    node: ForkChoiceNode,
) -> Result<bool> {
    let is_previous_slot = block(store, &node.root)?.slot + 1 == get_current_slot(ctx, store)?;
    let is_payload_decision =
        node.payload_status == PAYLOAD_STATUS_EMPTY || node.payload_status == PAYLOAD_STATUS_FULL;
    Ok(is_previous_slot && is_payload_decision)
}

pub fn payload_timeliness(store: &Store, root: &Root, timely: bool) -> Result<bool> {
    // The beacon block root must be known
    let all_votes = store
        .payload_timeliness_vote
        .get(root)
        .ok_or(Error::Assert("root in store.payload_timeliness_vote"))?;
    // If the payload is not locally available, the payload
    // is not considered available regardless of the PTC vote
    if !is_payload_verified(store, root) {
        return Ok(!timely);
    }
    let threshold = all_votes.len() as u64 / PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR;
    let count = all_votes
        .iter()
        .filter(|vote| **vote == Some(timely))
        .count() as u64;
    Ok(count > threshold)
}

pub fn payload_data_availability(store: &Store, root: &Root, available: bool) -> Result<bool> {
    // The beacon block root must be known
    let all_votes = store
        .payload_data_availability_vote
        .get(root)
        .ok_or(Error::Assert(
            "root in store.payload_data_availability_vote",
        ))?;
    // If the payload is not locally available, the blob data
    // is not considered available regardless of the PTC vote
    if !is_payload_verified(store, root) {
        return Ok(!available);
    }
    let threshold = all_votes.len() as u64 / DATA_AVAILABILITY_THRESHOLD_DENOMINATOR;
    let count = all_votes
        .iter()
        .filter(|vote| **vote == Some(available))
        .count() as u64;
    Ok(count > threshold)
}

pub fn has_payload_vote_margin(ctx: Context<'_>, votes: &[Option<bool>]) -> bool {
    let mut score = 0i128;
    for vote in votes {
        match vote {
            None => {}
            Some(true) => score += 1,
            Some(false) => score -= 1,
        }
    }
    score > (votes.len() as i128 * ctx.config.proposer_score_boost as i128) / 100
}

pub fn should_extend_payload(ctx: Context<'_>, store: &Store, root: &Root) -> Result<bool> {
    ensure!(block(store, root)?.slot + 1 == get_current_slot(ctx, store)?);
    if !is_payload_verified(store, root) {
        return Ok(false);
    }
    let proposer_root = store.proposer_boost_root;
    let timeliness_votes = store
        .payload_timeliness_vote
        .get(root)
        .ok_or(Error::Index)?;
    let payload_is_timely =
        payload_timeliness(store, root, true)? && has_payload_vote_margin(ctx, timeliness_votes);
    let availability_votes = store
        .payload_data_availability_vote
        .get(root)
        .ok_or(Error::Index)?;
    let payload_data_is_available = payload_data_availability(store, root, true)?
        && has_payload_vote_margin(ctx, availability_votes);
    if payload_is_timely && payload_data_is_available {
        return Ok(true);
    }
    if proposer_root == ZERO_ROOT {
        return Ok(true);
    }
    let proposer_block = block(store, &proposer_root)?;
    Ok(proposer_block.parent_root != *root || is_parent_node_full(store, proposer_block)?)
}

pub fn get_payload_status_tiebreaker(
    ctx: Context<'_>,
    store: &Store,
    node: ForkChoiceNode,
) -> Result<u8> {
    if is_previous_slot_payload_decision(ctx, store, node)? {
        // To decide on a payload from the previous slot, choose
        // between FULL and EMPTY based on `should_extend_payload`
        if node.payload_status == PAYLOAD_STATUS_EMPTY {
            return Ok(1);
        }
        if should_extend_payload(ctx, store, &node.root)? {
            return Ok(2);
        }
        Ok(0)
    } else {
        Ok(node.payload_status)
    }
}

pub fn is_head_weak(ctx: Context<'_>, store: &mut Store, head_root: &Root) -> Result<bool> {
    // Calculate weight threshold for weak head
    let justified_checkpoint = store.justified_checkpoint.clone();
    let justified_state = get_checkpoint_state(ctx, store, &justified_checkpoint)?;
    let reorg_threshold =
        calculate_committee_fraction(&justified_state, ctx.config.reorg_head_weight_threshold)?;
    // Compute head weight including equivocations
    let head_state = block_state(store, head_root)?.clone();
    let head_block = block(store, head_root)?.clone();
    let epoch = compute_epoch_at_slot(head_block.slot);
    let head_node = ForkChoiceNode {
        root: *head_root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    let mut head_weight = get_attestation_score(store, head_node, &justified_state)?;
    let voters = get_fork_choice_indices(&justified_state)?;
    for index in 0..get_committee_count_per_slot(&head_state, epoch)? {
        let committee = get_beacon_committee(&head_state, head_block.slot, index)?;
        for index in committee {
            if store.equivocating_indices.contains(&index) && voters.contains(&index) {
                head_weight = add(
                    head_weight,
                    at(&justified_state.validators, index)?.effective_balance,
                )?;
            }
        }
    }
    Ok(head_weight < reorg_threshold)
}

pub fn should_apply_proposer_boost(ctx: Context<'_>, store: &mut Store) -> Result<bool> {
    if store.proposer_boost_root == ZERO_ROOT {
        return Ok(false);
    }
    let block_ = block(store, &store.proposer_boost_root)?.clone();
    let parent_root = block_.parent_root;
    let parent = block(store, &parent_root)?.clone();
    let slot = block_.slot;
    // Apply proposer boost if `parent` is not from the previous slot
    if parent.slot + 1 < slot {
        return Ok(true);
    }
    // Apply proposer boost if `parent` is not weak
    if !is_head_weak(ctx, store, &parent_root)? {
        return Ok(true);
    }
    // If `parent` is weak and from the previous slot, apply
    // proposer boost if there are no early equivocations
    let equivocations = store.blocks.iter().any(|(root, block)| {
        store
            .block_timeliness
            .get(root)
            .is_some_and(|timeliness| timeliness[PTC_TIMELINESS_INDEX as usize])
            && block.proposer_index == parent.proposer_index
            && block.slot + 1 == slot
            && *root != parent_root
    });
    Ok(!equivocations)
}

pub fn get_weight(ctx: Context<'_>, store: &mut Store, node: ForkChoiceNode) -> Result<Gwei> {
    if is_previous_slot_payload_decision(ctx, store, node)? {
        return Ok(0);
    }
    let justified_checkpoint = store.justified_checkpoint.clone();
    let state = get_checkpoint_state(ctx, store, &justified_checkpoint)?;
    let attestation_score = get_attestation_score(store, node, &state)?;
    if !should_apply_proposer_boost(ctx, store)? {
        // Return only attestation score if proposer boost should not apply
        return Ok(attestation_score);
    }
    // Calculate proposer score if proposer boost should apply
    let mut proposer_score = 0;
    let proposer_boost_node = ForkChoiceNode {
        root: store.proposer_boost_root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    // Boost is applied if ``node`` is an ancestor of ``proposer_boost_node``
    if is_ancestor(store, proposer_boost_node, node)? {
        proposer_score = get_proposer_score(ctx, store)?;
    }
    add(attestation_score, proposer_score)
}

pub fn get_voting_source(ctx: Context<'_>, store: &Store, block_root: &Root) -> Result<Checkpoint> {
    let block_ = block(store, block_root)?;
    let current_epoch = get_current_store_epoch(ctx, store)?;
    let block_epoch = compute_epoch_at_slot(block_.slot);
    if current_epoch > block_epoch {
        // The block is from a prior epoch, the voting source will be pulled-up
        store
            .unrealized_justifications
            .get(block_root)
            .cloned()
            .ok_or(Error::Index)
    } else {
        // The block is not from a prior epoch, therefore the voting source is not pulled up
        Ok(block_state(store, block_root)?
            .current_justified_checkpoint
            .clone())
    }
}

pub fn get_node_children(store: &Store, node: ForkChoiceNode) -> Result<Vec<ForkChoiceNode>> {
    if node.payload_status == PAYLOAD_STATUS_PENDING {
        let mut children = vec![ForkChoiceNode {
            root: node.root,
            payload_status: PAYLOAD_STATUS_EMPTY,
        }];
        if is_payload_verified(store, &node.root) {
            children.push(ForkChoiceNode {
                root: node.root,
                payload_status: PAYLOAD_STATUS_FULL,
            });
        }
        Ok(children)
    } else {
        let mut children = Vec::new();
        for (root, block) in &store.blocks {
            if block.parent_root == node.root
                && node.payload_status == get_parent_payload_status(store, block)?
            {
                children.push(ForkChoiceNode {
                    root: *root,
                    payload_status: PAYLOAD_STATUS_PENDING,
                });
            }
        }
        Ok(children)
    }
}

pub fn filter_node_tree(
    ctx: Context<'_>,
    store: &Store,
    node: ForkChoiceNode,
) -> Result<Vec<ForkChoiceNode>> {
    let children = get_node_children(store, node)?;
    // If any children branches contain expected finalized/justified checkpoints,
    // include this node and those descendants in the filtered node tree.
    if !children.is_empty() {
        let mut viable_nodes = Vec::new();
        for child in children {
            viable_nodes.extend(filter_node_tree(ctx, store, child)?);
        }
        if !viable_nodes.is_empty() {
            viable_nodes.push(node);
            return Ok(viable_nodes);
        }
        return Ok(Vec::new());
    }
    let current_epoch = get_current_store_epoch(ctx, store)?;
    let voting_source = get_voting_source(ctx, store, &node.root)?;
    // The voting source should be either at the same height as the store's justified checkpoint or
    // not more than two epochs ago
    let correct_justified = store.justified_checkpoint.epoch == GENESIS_EPOCH
        || voting_source.epoch == store.justified_checkpoint.epoch
        || add(voting_source.epoch, 2)? >= current_epoch;
    let finalized_checkpoint_block =
        get_checkpoint_block(store, node.root, store.finalized_checkpoint.epoch)?;
    let correct_finalized = store.finalized_checkpoint.epoch == GENESIS_EPOCH
        || store.finalized_checkpoint.root == finalized_checkpoint_block;
    // If expected finalized/justified, add to viable node tree and signal viability to parent.
    if correct_justified && correct_finalized {
        return Ok(vec![node]);
    }
    // Otherwise, branch not viable
    Ok(Vec::new())
}

pub fn get_filtered_node_tree(ctx: Context<'_>, store: &Store) -> Result<Vec<ForkChoiceNode>> {
    let base = ForkChoiceNode {
        root: store.justified_checkpoint.root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    filter_node_tree(ctx, store, base)
}

pub fn get_head(ctx: Context<'_>, store: &mut Store) -> Result<ForkChoiceNode> {
    // Get filtered node tree that only includes viable branches
    let nodes: BTreeSet<_> = get_filtered_node_tree(ctx, store)?.into_iter().collect();
    // Return empty node if there are no viable nodes
    if nodes.is_empty() {
        return Ok(ForkChoiceNode {
            root: store.justified_checkpoint.root,
            payload_status: PAYLOAD_STATUS_EMPTY,
        });
    }
    // Execute the LMD-GHOST fork-choice
    let mut head = ForkChoiceNode {
        root: store.justified_checkpoint.root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    loop {
        let mut best: Option<((Gwei, Root, u8), ForkChoiceNode)> = None;
        for child in get_node_children(store, head)? {
            if !nodes.contains(&child) {
                continue;
            }
            // Sort by latest attesting balance with ties broken lexicographically
            let rank = (
                get_weight(ctx, store, child)?,
                child.root,
                get_payload_status_tiebreaker(ctx, store, child)?,
            );
            if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                best = Some((rank, child));
            }
        }
        match best {
            None => return Ok(head),
            Some((_, child)) => head = child,
        }
    }
}

pub fn update_checkpoints(
    store: &mut Store,
    justified_checkpoint: &Checkpoint,
    finalized_checkpoint: &Checkpoint,
) {
    // Update justified checkpoint
    if justified_checkpoint.epoch > store.justified_checkpoint.epoch {
        store.justified_checkpoint = justified_checkpoint.clone();
    }
    // Update finalized checkpoint
    if finalized_checkpoint.epoch > store.finalized_checkpoint.epoch {
        store.finalized_checkpoint = finalized_checkpoint.clone();
    }
}

pub fn update_unrealized_checkpoints(
    store: &mut Store,
    unrealized_justified_checkpoint: &Checkpoint,
    unrealized_finalized_checkpoint: &Checkpoint,
) {
    // Update unrealized justified checkpoint
    if unrealized_justified_checkpoint.epoch > store.unrealized_justified_checkpoint.epoch {
        store.unrealized_justified_checkpoint = unrealized_justified_checkpoint.clone();
    }
    // Update unrealized finalized checkpoint
    if unrealized_finalized_checkpoint.epoch > store.unrealized_finalized_checkpoint.epoch {
        store.unrealized_finalized_checkpoint = unrealized_finalized_checkpoint.clone();
    }
}

// ----------------------------------------------------------------------------- proposer head

pub fn is_head_late(store: &Store, head_root: &Root) -> Result<bool> {
    Ok(!store.block_timeliness.get(head_root).ok_or(Error::Index)?
        [ATTESTATION_TIMELINESS_INDEX as usize])
}

pub fn is_ffg_competitive(store: &Store, head_root: &Root, parent_root: &Root) -> Result<bool> {
    Ok(store
        .unrealized_justifications
        .get(head_root)
        .ok_or(Error::Index)?
        == store
            .unrealized_justifications
            .get(parent_root)
            .ok_or(Error::Index)?)
}

pub fn is_finalization_ok(ctx: Context<'_>, store: &Store, slot: Slot) -> Result<bool> {
    let epochs_since_finalization = sub(
        compute_epoch_at_slot(slot),
        store.finalized_checkpoint.epoch,
    )?;
    Ok(epochs_since_finalization <= ctx.config.reorg_max_epochs_since_finalization)
}

pub fn is_proposing_on_time(ctx: Context<'_>, store: &Store) -> Result<bool> {
    Ok(get_time_into_slot_ms(ctx, store)? <= get_proposer_reorg_cutoff_ms(ctx)?)
}

pub fn is_parent_strong(ctx: Context<'_>, store: &mut Store, root: &Root) -> Result<bool> {
    let justified_checkpoint = store.justified_checkpoint.clone();
    let justified_state = get_checkpoint_state(ctx, store, &justified_checkpoint)?;
    let parent_threshold =
        calculate_committee_fraction(&justified_state, ctx.config.reorg_parent_weight_threshold)?;
    let parent_root = block(store, root)?.parent_root;
    let parent_node = ForkChoiceNode {
        root: parent_root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    let parent_weight = get_attestation_score(store, parent_node, &justified_state)?;
    Ok(parent_weight > parent_threshold)
}

pub fn is_proposer_equivocation(store: &Store, root: &Root) -> Result<bool> {
    let block_ = block(store, root)?;
    let matching_roots = store
        .blocks
        .values()
        .filter(|other| other.proposer_index == block_.proposer_index && other.slot == block_.slot)
        .count();
    Ok(matching_roots > 1)
}

pub fn get_proposer_head(
    ctx: Context<'_>,
    store: &mut Store,
    head_node: ForkChoiceNode,
    slot: Slot,
) -> Result<ForkChoiceNode> {
    let head_block = block(store, &head_node.root)?.clone();
    let parent_root = head_block.parent_root;
    let parent_block = block(store, &parent_root)?.clone();
    let parent_payload_status = get_parent_payload_status(store, &head_block)?;
    let parent_node = ForkChoiceNode {
        root: parent_root,
        payload_status: parent_payload_status,
    };
    // Only re-org the head block if it arrived later than the attestation deadline.
    let head_late = is_head_late(store, &head_node.root)?;
    // Ensure that the FFG information of the new head will be competitive with the current head.
    let ffg_competitive = is_ffg_competitive(store, &head_node.root, &parent_root)?;
    // Do not re-org if the chain is not finalizing with acceptable frequency.
    let finalization_ok = is_finalization_ok(ctx, store, slot)?;
    // Only re-org if we are proposing on-time.
    let proposing_on_time = is_proposing_on_time(ctx, store)?;
    // Only re-org a single slot at most.
    let parent_slot_ok = parent_block.slot + 1 == head_block.slot;
    let current_time_ok = head_block.slot + 1 == slot;
    let single_slot_reorg = parent_slot_ok && current_time_ok;
    // Check that the head has few enough votes to be overpowered by our proposer boost.
    ensure!(store.proposer_boost_root != head_node.root); // ensure boost has worn off
    let head_weak = is_head_weak(ctx, store, &head_node.root)?;
    // Check that the missing votes are assigned to the parent and not being hoarded.
    let parent_strong = is_parent_strong(ctx, store, &head_node.root)?;
    // Re-org more aggressively if there is a proposer equivocation in the previous slot.
    let proposer_equivocation = is_proposer_equivocation(store, &head_node.root)?;
    if head_late
        && ffg_competitive
        && finalization_ok
        && proposing_on_time
        && single_slot_reorg
        && head_weak
        && parent_strong
    {
        // We can re-org the current head by building upon its parent node.
        Ok(parent_node)
    } else if head_weak && current_time_ok && proposer_equivocation {
        Ok(parent_node)
    } else {
        Ok(head_node)
    }
}

// --------------------------------------------------------------------------------- on_tick

pub fn on_tick_per_slot(ctx: Context<'_>, store: &mut Store, time_ms: u64) -> Result<()> {
    let previous_slot = get_current_slot(ctx, store)?;
    // The specification subtracts the genesis time from the new time: a time before genesis
    // is refused here, before the store is touched.
    let current_slot = compute_slot_at_time_ms(ctx, store.genesis_time_ms, time_ms)?;
    // Update store time
    store.time_ms = time_ms;
    // If this is a new slot, reset store.proposer_boost_root
    if current_slot > previous_slot {
        store.proposer_boost_root = ZERO_ROOT;
    }
    // If a new epoch, pull-up justification and finalization from previous epoch
    if current_slot > previous_slot && compute_slots_since_epoch_start(current_slot)? == 0 {
        let justified = store.unrealized_justified_checkpoint.clone();
        let finalized = store.unrealized_finalized_checkpoint.clone();
        update_checkpoints(store, &justified, &finalized);
    }
    Ok(())
}

pub fn on_tick(ctx: Context<'_>, store: &mut Store, time_ms: u64) -> Result<()> {
    // If the ``store.time_ms`` falls behind, while loop catches up slot by slot
    // to ensure that every previous slot is processed with ``on_tick_per_slot``
    let tick_slot = compute_slot_at_time_ms(ctx, store.genesis_time_ms, time_ms)?;
    while get_current_slot(ctx, store)? < tick_slot {
        let next_slot = get_current_slot(ctx, store)? + 1;
        let next_slot_time_ms = compute_time_at_slot_ms(ctx, store.genesis_time_ms, next_slot)?;
        on_tick_per_slot(ctx, store, next_slot_time_ms)?;
    }
    on_tick_per_slot(ctx, store, time_ms)
}

// -------------------------------------------------------------------------------- on_block

pub fn compute_pulled_up_tip(ctx: Context<'_>, store: &mut Store, block_root: &Root) -> Result<()> {
    let mut state = BeaconState::clone(block_state(store, block_root)?);
    // Pull up the post-state of the block to the next epoch boundary
    process_justification_and_finalization(&mut state)?;
    store
        .unrealized_justifications
        .insert(*block_root, state.current_justified_checkpoint.clone());
    update_unrealized_checkpoints(
        store,
        &state.current_justified_checkpoint,
        &state.finalized_checkpoint,
    );
    // If the block is from a prior epoch, apply the realized values
    let block_epoch = compute_epoch_at_slot(block(store, block_root)?.slot);
    let current_epoch = get_current_store_epoch(ctx, store)?;
    if block_epoch < current_epoch {
        update_checkpoints(
            store,
            &state.current_justified_checkpoint,
            &state.finalized_checkpoint,
        );
    }
    Ok(())
}

pub fn record_block_timeliness(ctx: Context<'_>, store: &mut Store, root: &Root) -> Result<()> {
    let block_slot = block(store, root)?.slot;
    let time_into_slot_ms = get_time_into_slot_ms(ctx, store)?;
    let attestation_threshold_ms = get_attestation_due_ms(ctx)?;
    let is_current_slot = get_current_slot(ctx, store)? == block_slot;
    let ptc_threshold_ms = get_payload_attestation_due_ms(ctx)?;
    store.block_timeliness.insert(
        *root,
        [
            is_current_slot && time_into_slot_ms < attestation_threshold_ms,
            is_current_slot && time_into_slot_ms < ptc_threshold_ms,
        ],
    );
    Ok(())
}

pub fn compute_shuffling_lookahead_start_slot(epoch: Epoch) -> Result<Slot> {
    let lookahead_epoch = saturating_sub(epoch, MIN_SEED_LOOKAHEAD);
    compute_start_slot_at_epoch(lookahead_epoch)
}

pub fn compute_shuffling_dependent_slot(epoch: Epoch) -> Result<Slot> {
    let lookahead_start_slot = compute_shuffling_lookahead_start_slot(epoch)?;
    Ok(saturating_sub(lookahead_start_slot, 1))
}

pub fn get_shuffling_dependent_root(store: &Store, root: Root, epoch: Epoch) -> Result<Root> {
    let node = ForkChoiceNode {
        root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    let dependent_slot = compute_shuffling_dependent_slot(epoch)?;
    Ok(get_ancestor(store, node, dependent_slot)?.root)
}

pub fn update_proposer_boost_root(
    ctx: Context<'_>,
    store: &mut Store,
    head: Root,
    root: Root,
) -> Result<()> {
    let is_first_block = store.proposer_boost_root == ZERO_ROOT;
    let is_timely = store.block_timeliness.get(&root).ok_or(Error::Index)?
        [ATTESTATION_TIMELINESS_INDEX as usize];
    let epoch = get_current_store_epoch(ctx, store)?;
    let head_dependent_root = get_shuffling_dependent_root(store, head, epoch)?;
    let block_dependent_root = get_shuffling_dependent_root(store, root, epoch)?;
    let is_same_dependent_root = head_dependent_root == block_dependent_root;
    // Add proposer score boost if the block is timely, not conflicting with an
    // existing block, with the same dependent root as the canonical chain head.
    if is_timely && is_first_block && is_same_dependent_root {
        store.proposer_boost_root = root;
    }
    Ok(())
}

pub fn on_block(
    ctx: Context<'_>,
    store: &mut Store,
    signed_block: &SignedBeaconBlock,
) -> Result<()> {
    let block_ = &signed_block.message;
    let block_root = hash_tree_root(block_)?;
    // Return early if the block is already known
    if store.blocks.contains_key(&block_root) {
        return Ok(());
    }
    // Parent block must be known
    ensure!(store.block_states.contains_key(&block_.parent_root));
    // If this block builds on the parent's full payload, that payload must
    // have been verified by on_execution_payload_envelope
    if is_parent_node_full(store, block_)? {
        ensure!(is_payload_verified(store, &block_.parent_root));
    }
    // Blocks cannot be in the future. If they are, their consideration must be delayed until they are in the past.
    let current_slot = get_current_slot(ctx, store)?;
    ensure!(current_slot >= block_.slot);
    // Check that block is later than the finalized epoch slot (optimization to reduce calls to get_ancestor)
    let finalized_slot = compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)?;
    ensure!(block_.slot > finalized_slot);
    // Check block is a descendant of the finalized block at the checkpoint finalized slot
    let finalized_checkpoint_block =
        get_checkpoint_block(store, block_.parent_root, store.finalized_checkpoint.epoch)?;
    ensure!(store.finalized_checkpoint.root == finalized_checkpoint_block);
    // Make a copy of the state to avoid mutability issues
    let mut state = BeaconState::clone(block_state(store, &block_.parent_root)?);
    // Check the block is valid and compute the post-state
    state_transition(ctx, &mut state, signed_block, true)?;
    // Compute head before applying the block
    let head = get_head(ctx, store)?;
    // Add new block to the store
    store.blocks.insert(block_root, Arc::new(block_.clone()));
    // Add new state for this block to the store
    let justified = state.current_justified_checkpoint.clone();
    let finalized = state.finalized_checkpoint.clone();
    store.block_states.insert(block_root, Arc::new(state));
    // Add a new PTC voting for this block to the store
    store
        .payload_timeliness_vote
        .insert(block_root, vec![None; PTC_SIZE_PQ as usize]);
    store
        .payload_data_availability_vote
        .insert(block_root, vec![None; PTC_SIZE_PQ as usize]);
    record_block_timeliness(ctx, store, &block_root)?;
    update_proposer_boost_root(ctx, store, head.root, block_root)?;
    // Update checkpoints in store if necessary
    update_checkpoints(store, &justified, &finalized);
    // Eagerly compute unrealized justification and finality.
    compute_pulled_up_tip(ctx, store, &block_root)
}

// -------------------------------------------------------------------------- on_attestation

pub fn validate_target_epoch_against_current_time(
    ctx: Context<'_>,
    store: &Store,
    attestation: &Attestation,
) -> Result<()> {
    let target = &attestation.data.target;
    // Attestations must be from the current or previous epoch
    let current_epoch = get_current_store_epoch(ctx, store)?;
    let previous_epoch = saturating_sub(current_epoch, 1);
    // If attestation target is from a future epoch, delay consideration until the epoch arrives
    ensure!(target.epoch == current_epoch || target.epoch == previous_epoch);
    Ok(())
}

pub fn validate_on_attestation(
    ctx: Context<'_>,
    store: &Store,
    attestation: &Attestation,
    is_from_block: bool,
) -> Result<()> {
    let target = &attestation.data.target;
    // Attestations with a target before the upgrade are not considered
    ensure!(target.epoch >= ctx.config.pq_fork_epoch);
    // If the given attestation is not from a beacon block message,
    // we have to check the target epoch scope.
    if !is_from_block {
        validate_target_epoch_against_current_time(ctx, store, attestation)?;
    }
    // Check that the epoch number and slot number are matching.
    ensure!(target.epoch == compute_epoch_at_slot(attestation.data.slot));
    // Attestation target must be for a known block. If target block
    // is unknown, delay consideration until block is found.
    ensure!(store.blocks.contains_key(&target.root));
    // Attestations must be for a known block. If block
    // is unknown, delay consideration until the block is found.
    let Some(attested_block) = store.blocks.get(&attestation.data.beacon_block_root) else {
        return Err(Error::Assert(
            "attestation.data.beacon_block_root in store.blocks",
        ));
    };
    // Attestations must not be for blocks in the future.
    // If not, the attestation should not be considered.
    let block_slot = attested_block.slot;
    ensure!(block_slot <= attestation.data.slot);
    ensure!(attestation.data.index == 0 || attestation.data.index == 1);
    if block_slot == attestation.data.slot {
        ensure!(attestation.data.index == 0);
    }
    // If attesting for a full node, the payload must be known
    if attestation.data.index == 1 {
        ensure!(is_payload_verified(
            store,
            &attestation.data.beacon_block_root
        ));
    }
    // LMD vote must be consistent with FFG vote target
    ensure!(
        target.root
            == get_checkpoint_block(store, attestation.data.beacon_block_root, target.epoch)?
    );
    // Attestations can only affect the fork-choice of subsequent slots.
    // Delay consideration in the fork-choice until their slot is in the past.
    ensure!(get_current_slot(ctx, store)? >= add(attestation.data.slot, 1)?);
    Ok(())
}

pub fn update_latest_messages(
    store: &mut Store,
    attesting_indices: &[ValidatorIndex],
    attestation: &Attestation,
) {
    let slot = attestation.data.slot;
    let beacon_block_root = attestation.data.beacon_block_root;
    let payload_present = attestation.data.index == 1;
    for i in attesting_indices {
        if store.equivocating_indices.contains(i) {
            continue;
        }
        if store
            .latest_messages
            .get(i)
            .is_none_or(|message| slot > message.slot)
        {
            store.latest_messages.insert(
                *i,
                LatestMessage {
                    slot,
                    root: beacon_block_root,
                    payload_present,
                },
            );
        }
    }
}

pub fn on_attestation(
    ctx: Context<'_>,
    store: &mut Store,
    attestation: &Attestation,
    is_from_block: bool,
) -> Result<()> {
    validate_on_attestation(ctx, store, attestation, is_from_block)?;
    store_target_checkpoint_state(ctx, store, &attestation.data.target)?;
    // Get state at the `target` to fully validate attestation
    let target_state = store
        .checkpoint_states
        .get(&key(&attestation.data.target))
        .cloned()
        .ok_or(Error::Index)?;
    let indexed_attestation = get_indexed_attestation(&target_state, attestation)?;
    ensure!(is_valid_indexed_attestation(
        ctx,
        &target_state,
        &indexed_attestation
    )?);
    // Update latest messages for attesting indices
    update_latest_messages(store, &indexed_attestation.attesting_indices, attestation);
    Ok(())
}

pub fn on_attester_slashing(
    ctx: Context<'_>,
    store: &mut Store,
    attester_slashing: &AttesterSlashing,
) -> Result<()> {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;
    ensure!(is_slashable_attestation_data(
        &attestation_1.data,
        &attestation_2.data
    ));
    let justified_checkpoint = store.justified_checkpoint.clone();
    let state = get_checkpoint_state(ctx, store, &justified_checkpoint)?;
    ensure!(is_valid_indexed_attestation(ctx, &state, attestation_1)?);
    ensure!(is_valid_indexed_attestation(ctx, &state, attestation_2)?);
    let second: BTreeSet<_> = attestation_2.attesting_indices.iter().copied().collect();
    for index in attestation_1.attesting_indices.iter() {
        if second.contains(index) {
            store.equivocating_indices.insert(*index);
        }
    }
    Ok(())
}

// ----------------------------------------------------------- on_execution_payload_envelope

pub fn kzg_commitment_to_versioned_hash(kzg_commitment: &KZGCommitment) -> VersionedHash {
    let mut hash = sha256(&kzg_commitment.0);
    hash.0[0] = VERSIONED_HASH_VERSION_KZG.0[0];
    hash
}

pub fn verify_data_column_sidecar(
    sidecar: &DataColumnSidecar,
    kzg_commitments: &[KZGCommitment],
) -> bool {
    // The sidecar index must be within the valid range
    if sidecar.index >= NUMBER_OF_COLUMNS {
        return false;
    }
    // A sidecar for zero blobs is invalid
    if sidecar.column.is_empty() {
        return false;
    }
    // The column length must be equal to the number of commitments
    if sidecar.column.len() != kzg_commitments.len() {
        return false;
    }
    // The column length must be equal to the number of proofs
    sidecar.column.len() == sidecar.kzg_proofs.len()
}

pub fn verify_data_column_sidecar_kzg_proofs(
    sidecar: &DataColumnSidecar,
    kzg_commitments: &[KZGCommitment],
) -> bool {
    // The column index also represents the cell index
    let cell_indices = vec![sidecar.index; sidecar.column.len()];
    let commitments: Vec<[u8; 48]> = kzg_commitments.iter().map(|c| c.0).collect();
    let cells: Vec<[u8; 2048]> = sidecar.column.iter().map(|cell| cell.0).collect();
    let proofs: Vec<[u8; 48]> = sidecar.kzg_proofs.iter().map(|proof| proof.0).collect();
    // Batch verify that the cells match the corresponding commitments and proofs
    verity_crypto::kzg::verify_cell_kzg_proof_batch(&commitments, &cell_indices, &cells, &proofs)
}

/// `is_data_available` over the sidecars the caller retrieved; `None` is the
/// specification's exception, data that could not be retrieved.
pub fn is_data_available(
    column_sidecars: Option<&[DataColumnSidecar]>,
    kzg_commitments: &[KZGCommitment],
) -> bool {
    let Some(column_sidecars) = column_sidecars else {
        return false;
    };
    column_sidecars.iter().all(|column_sidecar| {
        verify_data_column_sidecar(column_sidecar, kzg_commitments)
            && verify_data_column_sidecar_kzg_proofs(column_sidecar, kzg_commitments)
    })
}

pub fn get_ptc(
    ctx: Context<'_>,
    state: &BeaconState,
    slot: Slot,
) -> Result<PayloadTimelinessCommittee> {
    let epoch = compute_epoch_at_slot(slot);
    ensure!(epoch >= ctx.config.gloas_fork_epoch);
    let state_epoch = get_current_epoch(state);
    if epoch < state_epoch {
        ensure!(epoch + 1 == state_epoch);
        return Ok(at(state.ptc_window.as_slice(), slot % SLOTS_PER_EPOCH)?.clone());
    }
    ensure!(epoch <= add(state_epoch, MIN_SEED_LOOKAHEAD)?);
    let offset = mul(epoch - state_epoch + 1, SLOTS_PER_EPOCH)?;
    Ok(at(state.ptc_window.as_slice(), offset + slot % SLOTS_PER_EPOCH)?.clone())
}

pub fn verify_execution_payload_envelope_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    signed_envelope: &SignedExecutionPayloadEnvelope,
) -> Result<bool> {
    let builder_index = signed_envelope.message.builder_index;
    let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
        let validator_index = state.latest_block_header.proposer_index;
        at(&state.validators, validator_index)?.pubkey
    } else {
        at(&state.builders, builder_index)?.pubkey
    };
    let signing_root = compute_signing_root(
        &signed_envelope.message,
        get_domain(ctx, state, DOMAIN_BEACON_BUILDER, None)?,
    )?;
    Ok(xmss_verify(
        ctx,
        &pubkey,
        &signing_root,
        &signed_envelope.signature,
    ))
}

pub fn execution_payload_envelope_matches_block(
    envelope: &ExecutionPayloadEnvelope,
    beacon_block_root: Root,
    slot: Slot,
    parent_beacon_block_root: Root,
    parent_block_hash: Hash32,
    bid: &ExecutionPayloadBid,
) -> Result<bool> {
    Ok(envelope.builder_index == bid.builder_index
        && envelope.payload.gas_limit == bid.gas_limit
        && envelope.payload.slot_number == slot
        && envelope.beacon_block_root == beacon_block_root
        && envelope.parent_beacon_block_root == parent_beacon_block_root
        && envelope.payload.prev_randao == bid.prev_randao
        && envelope.payload.block_hash == bid.block_hash
        && envelope.payload.parent_hash == parent_block_hash
        && hash_tree_root(&envelope.execution_requests)? == bid.execution_requests_root)
}

/// The versioned hashes the execution engine checks the payload's blob transactions against:
/// the `versioned_hashes` of the specification's `NewPayloadRequest`.
pub fn compute_versioned_hashes(state: &BeaconState) -> Vec<VersionedHash> {
    state
        .latest_execution_payload_bid
        .blob_kzg_commitments
        .iter()
        .map(kzg_commitment_to_versioned_hash)
        .collect()
}

/// `verify_execution_payload_envelope`. The execution engine's answer to
/// `verify_and_notify_new_payload` is `execution_valid`.
pub fn verify_execution_payload_envelope(
    ctx: Context<'_>,
    state: &BeaconState,
    signed_envelope: &SignedExecutionPayloadEnvelope,
    execution_valid: bool,
) -> Result<()> {
    let envelope = &signed_envelope.message;
    let payload = &envelope.payload;
    let mut header = state.latest_block_header.clone();
    header.state_root = hash_tree_root(state)?;
    let block_root = hash_tree_root(&header)?;
    ensure!(execution_payload_envelope_matches_block(
        envelope,
        block_root,
        state.slot,
        state.latest_block_header.parent_root,
        state.latest_block_hash,
        &state.latest_execution_payload_bid,
    )?);
    ensure!(payload.timestamp == compute_time_at_slot(ctx, state.genesis_time, state.slot)?);
    ensure!(
        hash_tree_root(&payload.withdrawals)?
            == hash_tree_root(&state.payload_expected_withdrawals)?
    );
    ensure!(verify_execution_payload_envelope_signature(
        ctx,
        state,
        signed_envelope
    )?);
    ensure!(execution_valid);
    Ok(())
}

pub fn on_execution_payload_envelope(
    ctx: Context<'_>,
    store: &mut Store,
    signed_envelope: &SignedExecutionPayloadEnvelope,
    inputs: PayloadInputs<'_>,
) -> Result<()> {
    let envelope = &signed_envelope.message;
    // The corresponding beacon block root needs to be known
    let Some(state) = store.block_states.get(&envelope.beacon_block_root).cloned() else {
        return Err(Error::Assert(
            "envelope.beacon_block_root in store.block_states",
        ));
    };
    // Check if blob data is available
    // If not, this payload MAY be queued and subsequently considered when blob data becomes available
    ensure!(is_data_available(
        inputs.column_sidecars,
        &state.latest_execution_payload_bid.blob_kzg_commitments
    ));
    // Verify the execution payload envelope
    verify_execution_payload_envelope(ctx, &state, signed_envelope, inputs.execution_valid)?;
    // Add execution payload envelope to the store
    store
        .payloads
        .insert(envelope.beacon_block_root, Arc::new(envelope.clone()));
    Ok(())
}

// ---------------------------------------------------------- on_payload_attestation_message

pub fn on_payload_attestation_message(
    ctx: Context<'_>,
    store: &mut Store,
    ptc_message: &PayloadAttestationMessage,
) -> Result<()> {
    let data = &ptc_message.data;
    // PTC attestation must be for a known block. If block is unknown, delay consideration until the block is found
    let Some(state) = store.block_states.get(&data.beacon_block_root).cloned() else {
        return Err(Error::Assert(
            "data.beacon_block_root in store.block_states",
        ));
    };
    // PTC votes can only change the vote for their assigned beacon block, return early otherwise
    if data.slot != state.slot {
        return Ok(());
    }
    // Get all positions of the attester in the PTC
    let ptc = get_ptc(ctx, &state, data.slot)?;
    let ptc_indices: Vec<usize> = ptc
        .as_slice()
        .iter()
        .enumerate()
        .filter(|(_, validator_index)| **validator_index == ptc_message.validator_index)
        .map(|(ptc_index, _)| ptc_index)
        .collect();
    // Check that the attester is from the PTC
    ensure!(!ptc_indices.is_empty());
    // Check that the attestation is for the current slot
    ensure!(data.slot == get_current_slot(ctx, store)?);
    // Verify the signature
    let domain = get_domain(
        ctx,
        &state,
        DOMAIN_PTC_ATTESTER,
        Some(compute_epoch_at_slot(data.slot)),
    )?;
    let signing_root = compute_signing_root(data, domain)?;
    let pubkey = at(&state.validators, ptc_message.validator_index)?.pubkey;
    ensure!(xmss_verify(
        ctx,
        &pubkey,
        &signing_root,
        &ptc_message.signature
    ));
    // Update the votes for the block
    let payload_timeliness_vote = store
        .payload_timeliness_vote
        .get_mut(&data.beacon_block_root)
        .ok_or(Error::Index)?;
    for ptc_index in &ptc_indices {
        *payload_timeliness_vote
            .get_mut(*ptc_index)
            .ok_or(Error::Index)? = Some(data.payload_present);
    }
    let payload_data_availability_vote = store
        .payload_data_availability_vote
        .get_mut(&data.beacon_block_root)
        .ok_or(Error::Index)?;
    for ptc_index in &ptc_indices {
        *payload_data_availability_vote
            .get_mut(*ptc_index)
            .ok_or(Error::Index)? = Some(data.blob_data_available);
    }
    Ok(())
}
