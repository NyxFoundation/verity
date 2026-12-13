//! Block processing that PQ left as it is in Heze.
//!
//! Every function here reads the same in Heze and in PQ: PQ did not modify it. The file is
//! compiled once under each fork (`heze::` and `state_transition::`), against that fork's
//! containers and that fork's versions of the functions PQ did modify.
// A value one fork copies is one the other must clone.
#![allow(unused_imports, clippy::clone_on_copy)]

use std::collections::BTreeSet;

use verity_types::{
    preset::*,
    ssz::{self, ByteVector, Ssz},
};

use super::{constants::*, types::*, *};
use crate::error::{Error, Result, ensure};

pub fn state_transition(
    ctx: Context<'_>,
    state: &mut BeaconState,
    signed_block: &SignedBeaconBlock,
    validate_result: bool,
) -> Result<()> {
    let block = &signed_block.message;
    // Process slots (including those with no blocks) since block
    process_slots(ctx, state, block.slot)?;
    // Verify signature
    if validate_result {
        ensure!(verify_block_signature(ctx, state, signed_block)?);
    }
    // Process block
    process_block(ctx, state, block)?;
    // Verify state root
    if validate_result {
        ensure!(block.state_root == hash_tree_root(state)?);
    }
    Ok(())
}

pub fn process_slots(ctx: Context<'_>, state: &mut BeaconState, slot: Slot) -> Result<()> {
    ensure!(state.slot < slot);
    while state.slot < slot {
        process_slot(state)?;
        // Process epoch on the start slot of the next epoch
        if (state.slot + 1).is_multiple_of(SLOTS_PER_EPOCH) {
            process_epoch(ctx, state)?;
        }
        state.slot += 1;
    }
    Ok(())
}

pub fn process_slot(state: &mut BeaconState) -> Result<()> {
    let slot_index = state.slot % SLOTS_PER_HISTORICAL_ROOT;
    // Cache state root
    let previous_state_root = hash_tree_root(state)?;
    *at_mut(state.state_roots.as_mut_slice(), slot_index)? = previous_state_root;
    // Cache latest block header state root
    if state.latest_block_header.state_root == Root::ZERO {
        state.latest_block_header.state_root = previous_state_root;
    }
    // Cache block root
    let previous_block_root = hash_tree_root(&state.latest_block_header)?;
    *at_mut(state.block_roots.as_mut_slice(), slot_index)? = previous_block_root;
    // Unset the next payload availability
    let next_slot_index = (add(state.slot, 1)? % SLOTS_PER_HISTORICAL_ROOT) as usize;
    state
        .execution_payload_availability
        .set(next_slot_index, false);
    Ok(())
}

pub fn process_block_header(state: &mut BeaconState, block: &BeaconBlock) -> Result<()> {
    // Verify that the slots match
    ensure!(block.slot == state.slot);
    // Verify that the block is newer than latest block header
    ensure!(block.slot > state.latest_block_header.slot);
    // Verify that proposer index is the correct index
    ensure!(block.proposer_index == get_beacon_proposer_index(state)?);
    // Verify that the parent matches
    ensure!(block.parent_root == hash_tree_root(&state.latest_block_header)?);
    // Cache current block as the new latest block
    state.latest_block_header = BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: Root::ZERO, // Overwritten in the next process_slot call
        body_root: hash_tree_root(&block.body)?,
    };
    // Verify proposer is not slashed
    let proposer = at(&state.validators, block.proposer_index)?;
    ensure!(!proposer.slashed);
    Ok(())
}

pub fn process_attester_slashing(
    ctx: Context<'_>,
    state: &mut BeaconState,
    attester_slashing: &AttesterSlashing,
) -> Result<()> {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;
    ensure!(is_slashable_attestation_data(
        &attestation_1.data,
        &attestation_2.data
    ));
    ensure!(is_valid_indexed_attestation(ctx, state, attestation_1)?);
    ensure!(is_valid_indexed_attestation(ctx, state, attestation_2)?);

    let mut slashed_any = false;
    let mut indices: Vec<_> = attestation_1
        .attesting_indices
        .iter()
        .copied()
        .filter(|index| attestation_2.attesting_indices.contains(index))
        .collect();
    indices.sort_unstable();
    indices.dedup();
    for index in indices {
        if is_slashable_validator(at(&state.validators, index)?, get_current_epoch(state)) {
            slash_validator(ctx, state, index, None)?;
            slashed_any = true;
        }
    }
    ensure!(slashed_any);
    Ok(())
}
