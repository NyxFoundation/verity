//! The honest validator's functions that PQ took from Heze unchanged.

#![allow(unused_imports, clippy::clone_on_copy)]

use super::*;

pub fn compute_new_state_root(
    ctx: Context<'_>,
    state: &BeaconState,
    block: &BeaconBlock,
) -> Result<Root> {
    let mut temp_state = state.clone();
    let signed_block = SignedBeaconBlock {
        message: block.clone(),
        ..SignedBeaconBlock::default()
    };
    state_transition(ctx, &mut temp_state, &signed_block, false)?;
    Ok(ByteVector(hash_tree_root(&temp_state)?))
}

/// The attestation data of the phase0 guide's "Construct attestation", with `index` as the
/// Gloas guide sets it. `head_state` is the head block's post-state processed up to `slot`;
/// `payload_is_full` is the head's payload status in fork choice.
pub fn get_attestation_data(
    head_state: &BeaconState,
    head_block_root: Root,
    head_block_slot: Slot,
    payload_is_full: bool,
    slot: Slot,
) -> Result<AttestationData> {
    let epoch = compute_epoch_at_slot(slot);
    let start_slot = compute_start_slot_at_epoch(epoch)?;
    let epoch_boundary_block_root = if start_slot >= head_block_slot {
        head_block_root
    } else {
        get_block_root(head_state, epoch)?
    };
    Ok(AttestationData {
        slot,
        index: u64::from(head_block_slot != slot && payload_is_full),
        beacon_block_root: head_block_root,
        source: head_state.current_justified_checkpoint.clone(),
        target: Checkpoint {
            epoch,
            root: epoch_boundary_block_root,
        },
    })
}

/// `prepare_execution_payload` up to its call of the execution engine: the head block hash to
/// build on and the payload attributes. `build_on_full` is
/// `should_build_on_full(store, head, state.slot)`, and `parent_requests` is
/// `store.payloads[head.root].execution_requests` when it holds.
pub fn prepare_execution_payload(
    ctx: Context<'_>,
    state: &BeaconState,
    build_on_full: bool,
    parent_requests: &ExecutionRequests,
    suggested_fee_recipient: ExecutionAddress,
    target_gas_limit: u64,
) -> Result<(Hash32, PayloadAttributes)> {
    let parent_bid = &state.latest_execution_payload_bid;
    let (withdrawals, head_block_hash) = if build_on_full {
        // Make a copy of the state to avoid mutability issues
        let mut state = state.clone();
        // Apply parent payload before computing withdrawals
        apply_parent_execution_payload(ctx, &mut state, parent_requests)?;
        (
            get_expected_withdrawals(&state)?.withdrawals,
            parent_bid.block_hash,
        )
    } else {
        (
            state.payload_expected_withdrawals.iter().cloned().collect(),
            parent_bid.parent_block_hash,
        )
    };
    Ok((
        head_block_hash,
        PayloadAttributes {
            timestamp: compute_time_at_slot(ctx, state.genesis_time, state.slot)?,
            prev_randao: get_randao_mix(state, get_current_epoch(state))?,
            suggested_fee_recipient,
            withdrawals,
            parent_beacon_block_root: ByteVector(hash_tree_root(&state.latest_block_header)?),
            slot_number: state.slot,
            target_gas_limit,
        },
    ))
}
