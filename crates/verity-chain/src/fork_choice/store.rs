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
    Attestation, BeaconBlock, BeaconState, Checkpoint, ExecutionPayloadEnvelope, Gwei,
    PayloadAttestationMessage, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    ValidatorIndex, constants::*, preset::*,
};

pub use super::types::*;
pub use crate::state_transition::common_fork_choice::*;
use crate::{
    Context,
    error::{Error, Result, ensure},
    forks::{self, AnyBlock, AnyEnvelope, AnySignedBlock, AnyState},
    state_transition::*,
};

/// `state` as a state of this fork.
pub(crate) fn own_state(state: &AnyState) -> Result<&Arc<BeaconState>> {
    match state {
        AnyState::Pq(state) => Ok(state),
        AnyState::Heze(_) => Err(Error::Assert("the state is of this fork")),
    }
}

/// `envelope` as an envelope of this fork.
pub(crate) fn own_envelope(envelope: &AnyEnvelope) -> Result<&Arc<ExecutionPayloadEnvelope>> {
    match envelope {
        AnyEnvelope::Pq(envelope) => Ok(envelope),
        AnyEnvelope::Heze(_) => Err(Error::Assert("the envelope is of this fork")),
    }
}

/// This fork's kind of a value the store keeps for either.
pub(crate) fn any_state(state: Arc<BeaconState>) -> AnyState {
    AnyState::Pq(state)
}

pub(crate) fn any_block(block: BeaconBlock) -> AnyBlock {
    AnyBlock::Pq(Arc::new(block))
}

pub(crate) fn any_signed_block(block: &SignedBeaconBlock) -> AnySignedBlock {
    AnySignedBlock::Pq(Arc::new(block.clone()))
}

pub(crate) fn any_envelope(envelope: ExecutionPayloadEnvelope) -> AnyEnvelope {
    AnyEnvelope::Pq(Arc::new(envelope))
}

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
        blocks: BTreeMap::from([(anchor_root, any_block(anchor_block.clone()))]),
        block_states: BTreeMap::from([(anchor_root, any_state(anchor_state.clone()))]),
        block_timeliness: BTreeMap::from([(anchor_root, [true, true])]),
        checkpoint_states: BTreeMap::from([(key(&justified_checkpoint), any_state(anchor_state))]),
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
    own_state(
        store
            .checkpoint_states
            .get(&key(&checkpoint))
            .ok_or(Error::Index)?,
    )
    .cloned()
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
    ensure!(block(store, root)?.slot() + 1 == get_current_slot(ctx, store)?);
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
    Ok(proposer_block.parent_root() != *root || is_parent_node_full_of(store, proposer_block)?)
}

pub fn is_head_weak(ctx: Context<'_>, store: &mut Store, head_root: &Root) -> Result<bool> {
    // Calculate weight threshold for weak head
    let justified_checkpoint = store.justified_checkpoint.clone();
    let justified_state = get_checkpoint_state(ctx, store, &justified_checkpoint)?;
    let reorg_threshold =
        calculate_committee_fraction(&justified_state, ctx.config.reorg_head_weight_threshold)?;
    // Compute head weight including equivocations
    // The head may be a block from before the upgrade: its committees are its own fork's.
    let head_state = store.block_states.get(head_root).ok_or(Error::Index)?;
    let head_slot = block(store, head_root)?.slot();
    let committees = forks::beacon_committees_at_slot(head_state, head_slot)?;
    let head_node = ForkChoiceNode {
        root: *head_root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    let mut head_weight = get_attestation_score(store, head_node, &justified_state)?;
    let voters = get_fork_choice_indices(&justified_state)?;
    for committee in committees {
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

pub fn on_block(
    ctx: Context<'_>,
    store: &mut Store,
    signed_block: &SignedBeaconBlock,
) -> Result<()> {
    on_block_of(ctx, store, &any_signed_block(signed_block))
}

/// `on_block` for a block of either fork. A node that is past the upgrade still imports the
/// blocks from before it (a late block, or a chain it is syncing), and the specification's
/// `state_transition` is then the one of the block's slot.
pub fn on_block_of(
    ctx: Context<'_>,
    store: &mut Store,
    signed_block: &AnySignedBlock,
) -> Result<()> {
    let block_ = signed_block.message();
    let block_root = block_.root()?;
    // Return early if the block is already known
    if store.blocks.contains_key(&block_root) {
        return Ok(());
    }
    // Parent block must be known
    ensure!(store.block_states.contains_key(&block_.parent_root()));
    // If this block builds on the parent's full payload, that payload must
    // have been verified by on_execution_payload_envelope
    if is_parent_node_full_of(store, &block_)? {
        ensure!(is_payload_verified(store, &block_.parent_root()));
    }
    // Blocks cannot be in the future. If they are, their consideration must be delayed until they are in the past.
    let current_slot = get_current_slot(ctx, store)?;
    ensure!(current_slot >= block_.slot());
    // Check that block is later than the finalized epoch slot (optimization to reduce calls to get_ancestor)
    let finalized_slot = compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)?;
    ensure!(block_.slot() > finalized_slot);
    // Check block is a descendant of the finalized block at the checkpoint finalized slot
    let finalized_checkpoint_block = get_checkpoint_block(
        store,
        block_.parent_root(),
        store.finalized_checkpoint.epoch,
    )?;
    ensure!(store.finalized_checkpoint.root == finalized_checkpoint_block);
    // Make a copy of the state to avoid mutability issues
    let mut state = store
        .block_states
        .get(&block_.parent_root())
        .ok_or(Error::Index)?
        .clone();
    // Check the block is valid and compute the post-state
    forks::state_transition(ctx, &mut state, signed_block, true)?;
    // Compute head before applying the block
    let head = get_head(ctx, store)?;
    // Add new block to the store
    store.blocks.insert(block_root, block_);
    // Add new state for this block to the store
    let justified = state.current_justified_checkpoint();
    let finalized = state.finalized_checkpoint();
    store.block_states.insert(block_root, state);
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
    let block_slot = attested_block.slot();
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

// ---------------------------------------------------------- on_payload_attestation_message

pub fn on_payload_attestation_message(
    ctx: Context<'_>,
    store: &mut Store,
    ptc_message: &PayloadAttestationMessage,
) -> Result<()> {
    let data = &ptc_message.data;
    // PTC attestation must be for a known block. If block is unknown, delay consideration until the block is found
    let Some(state) = store.block_states.get(&data.beacon_block_root) else {
        return Err(Error::Assert(
            "data.beacon_block_root in store.block_states",
        ));
    };
    // PTC votes can only change the vote for their assigned beacon block, return early otherwise
    if data.slot != state.slot() {
        return Ok(());
    }
    // The slot is the current one, checked below, so the block is not from before the upgrade
    let state = own_state(state)?.clone();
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
