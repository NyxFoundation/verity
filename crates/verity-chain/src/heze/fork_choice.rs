//! The fork choice of Heze, where PQ modified it: the store of a chain before the upgrade.
//!
//! The functions PQ left as they are in Heze are in `common/fork_choice.rs`, compiled here
//! against the Heze containers. A store that these functions run on holds Heze values only:
//! the node runs them until the store's clock reaches `PQ_FORK_EPOCH`, and PQ's
//! (`fork_choice::store`) from then on, over the same store.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use verity_types::preset::*;

use super::{constants::*, types::*, *};
pub use crate::fork_choice::types::*;
use crate::{
    error::{Error, Result, ensure},
    forks::{self, AnyBlock, AnyEnvelope, AnySignedBlock, AnyState},
};

/// `state` as a state of this fork.
pub(crate) fn own_state(state: &AnyState) -> Result<&Arc<BeaconState>> {
    match state {
        AnyState::Heze(state) => Ok(state),
        AnyState::Pq(_) => Err(Error::Assert("the state is of this fork")),
    }
}

/// `envelope` as an envelope of this fork.
pub(crate) fn own_envelope(envelope: &AnyEnvelope) -> Result<&Arc<ExecutionPayloadEnvelope>> {
    match envelope {
        AnyEnvelope::Heze(envelope) => Ok(envelope),
        AnyEnvelope::Pq(_) => Err(Error::Assert("the envelope is of this fork")),
    }
}

/// This fork's kind of a value the store keeps for either.
pub(crate) fn any_state(state: Arc<BeaconState>) -> AnyState {
    AnyState::Heze(state)
}

pub(crate) fn any_block(block: BeaconBlock) -> AnyBlock {
    AnyBlock::Heze(Arc::new(block))
}

pub(crate) fn any_signed_block(block: &SignedBeaconBlock) -> AnySignedBlock {
    AnySignedBlock::Heze(Arc::new(block.clone()))
}

pub(crate) fn any_envelope(envelope: ExecutionPayloadEnvelope) -> AnyEnvelope {
    AnyEnvelope::Heze(Arc::new(envelope))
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
        payload_timeliness_vote: BTreeMap::from([(anchor_root, vec![None; PTC_SIZE as usize])]),
        payload_data_availability_vote: BTreeMap::from([(
            anchor_root,
            vec![None; PTC_SIZE as usize],
        )]),
    })
}

pub fn calculate_committee_fraction(state: &BeaconState, committee_percent: u64) -> Result<Gwei> {
    let mut unslashed_and_active_indices = BTreeSet::new();
    for index in get_active_validator_indices(state, get_current_epoch(state))? {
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
    for index in get_active_validator_indices(state, get_current_epoch(state))? {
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
    _ctx: Context<'_>,
    store: &mut Store,
    checkpoint: &Checkpoint,
) -> Result<Arc<BeaconState>> {
    own_state(
        store
            .checkpoint_states
            .get(&key(checkpoint))
            .ok_or(Error::Index)?,
    )
    .cloned()
}

pub fn should_extend_payload(ctx: Context<'_>, store: &Store, root: &Root) -> Result<bool> {
    ensure!(block(store, root)?.slot() + 1 == get_current_slot(ctx, store)?);
    if !is_payload_verified(store, root) {
        return Ok(false);
    }
    let proposer_root = store.proposer_boost_root;
    let payload_is_timely = payload_timeliness(store, root, true)?;
    let payload_data_is_available = payload_data_availability(store, root, true)?;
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
    let head_state = store.block_states.get(head_root).ok_or(Error::Index)?;
    let head_slot = block(store, head_root)?.slot();
    let committees = forks::beacon_committees_at_slot(head_state, head_slot)?;
    let head_node = ForkChoiceNode {
        root: *head_root,
        payload_status: PAYLOAD_STATUS_PENDING,
    };
    let mut head_weight = get_attestation_score(store, head_node, &justified_state)?;
    for committee in committees {
        for index in committee {
            if store.equivocating_indices.contains(&index) {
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
    let mut state = store
        .block_states
        .get(&block_.parent_root)
        .ok_or(Error::Index)?
        .clone();
    // Check the block is valid and compute the post-state
    forks::state_transition(ctx, &mut state, &any_signed_block(signed_block), true)?;
    let state = own_state(&state)?.clone();
    // Compute head before applying the block
    let head = get_head(ctx, store)?;
    // Add new block to the store
    store.blocks.insert(block_root, any_block(block_.clone()));
    // Add new state for this block to the store
    store
        .block_states
        .insert(block_root, any_state(state.clone()));
    // Add a new PTC voting for this block to the store
    store
        .payload_timeliness_vote
        .insert(block_root, vec![None; PTC_SIZE as usize]);
    store
        .payload_data_availability_vote
        .insert(block_root, vec![None; PTC_SIZE as usize]);
    // Notify the store about the payload_attestations in the block
    notify_ptc_messages(ctx, store, &state, &block_.body.payload_attestations)?;
    record_block_timeliness(ctx, store, &block_root)?;
    update_proposer_boost_root(ctx, store, head.root, block_root)?;
    // Update checkpoints in store if necessary
    update_checkpoints(
        store,
        &state.current_justified_checkpoint,
        &state.finalized_checkpoint,
    );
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
    Ok(bls_verify(
        ctx,
        &pubkey,
        &signing_root,
        &signed_envelope.signature,
    ))
}

/// Extracts a list of `PayloadAttestationMessage` from `payload_attestations` and updates the
/// store with them. These payload attestations are assumed to be in the beacon block, hence
/// signature verification is not needed.
pub fn notify_ptc_messages(
    ctx: Context<'_>,
    store: &mut Store,
    state: &BeaconState,
    payload_attestations: &[PayloadAttestation],
) -> Result<()> {
    if state.slot == 0 {
        return Ok(());
    }
    for payload_attestation in payload_attestations {
        let indexed_payload_attestation =
            get_indexed_payload_attestation(ctx, state, payload_attestation)?;
        for idx in indexed_payload_attestation.attesting_indices.iter() {
            on_payload_attestation_message(
                ctx,
                store,
                &PayloadAttestationMessage {
                    validator_index: *idx,
                    data: payload_attestation.data.clone(),
                    signature: BLSSignature::default(),
                },
                true,
            )?;
        }
    }
    Ok(())
}

pub fn on_payload_attestation_message(
    ctx: Context<'_>,
    store: &mut Store,
    ptc_message: &PayloadAttestationMessage,
    is_from_block: bool,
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
    // Verify the signature and check that it is for the current slot if it is coming from the wire
    if !is_from_block {
        // Check that the attestation is for the current slot
        ensure!(data.slot == get_current_slot(ctx, store)?);
        // Verify the signature
        ensure!(is_valid_indexed_payload_attestation(
            ctx,
            &state,
            &IndexedPayloadAttestation {
                attesting_indices: vec![ptc_message.validator_index].into(),
                data: data.clone(),
                signature: ptc_message.signature,
            },
        )?);
    }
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

/// The `Attestation` a `SingleAttestation` makes up alone: one bit of its committee, as the
/// attestation subnet's message is given to `on_attestation`.
pub fn attestation_from_single(
    state: &BeaconState,
    single: &SingleAttestation,
) -> Result<Attestation> {
    let committee = get_beacon_committee(state, single.data.slot, single.committee_index)?;
    let aggregation_bits: Vec<bool> = committee
        .iter()
        .map(|validator_index| *validator_index == single.attester_index)
        .collect();
    ensure!(aggregation_bits.iter().any(|bit| *bit));
    ensure!(single.committee_index < MAX_COMMITTEES_PER_SLOT);
    let mut committee_bits = CommitteeBits::default();
    committee_bits.set(single.committee_index as usize, true);
    Ok(Attestation {
        aggregation_bits: AggregationBits::from_bools(&aggregation_bits),
        data: single.data.clone(),
        signature: single.signature,
        committee_bits,
    })
}
