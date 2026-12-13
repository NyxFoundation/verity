//! `state_transition`, slot processing and block processing.

use verity_types::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconBlockBody, BeaconBlockHeader, BeaconState,
    BuilderPendingPayment, BuilderPendingWithdrawal, ProposerSlashing, Root, SignedBeaconBlock,
    SignedExecutionPayloadBid, Slot, XMSSSignature, constants::*, preset::*,
};

use super::{Context, epoch::process_epoch, helpers::*, requests::*, withdrawals::*};
use crate::error::{Result, ensure};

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

pub fn verify_block_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    signed_block: &SignedBeaconBlock,
) -> Result<bool> {
    let proposer = at(&state.validators, signed_block.message.proposer_index)?;
    let signing_root = compute_signing_root(
        &signed_block.message,
        get_domain(ctx, state, DOMAIN_BEACON_PROPOSER, None)?,
    )?;
    Ok(xmss_verify(
        ctx,
        &proposer.pubkey,
        &signing_root,
        &signed_block.signature,
    ))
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

pub fn process_block(ctx: Context<'_>, state: &mut BeaconState, block: &BeaconBlock) -> Result<()> {
    let parent_slot = state.latest_block_header.slot;
    process_parent_execution_payload(ctx, state, block)?;
    process_block_header(state, block)?;
    process_withdrawals(state)?;
    process_execution_payload_bid(ctx, state, &block.body.signed_execution_payload_bid)?;
    process_randao(state, &block.body)?;
    process_operations(ctx, state, &block.body, parent_slot)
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

pub fn process_randao(state: &mut BeaconState, body: &BeaconBlockBody) -> Result<()> {
    let epoch = get_current_epoch(state);
    ensure!(is_valid_vrf_proof(
        state,
        get_beacon_proposer_index(state)?,
        state.slot,
        &body.randao_reveal
    )?);
    let prev_randao = get_randao_mix(state, epoch)?;
    let mix = sha256(
        &[
            &prev_randao.0[..],
            &body.randao_reveal[0].0[..],
            &DOMAIN_RANDAO.0[..],
        ]
        .concat(),
    );
    *at_mut(
        state.randao_mixes.as_mut_slice(),
        epoch % EPOCHS_PER_HISTORICAL_VECTOR,
    )? = mix;
    Ok(())
}

/// The number of signatures that the attester slashings of `body` carry.
pub fn get_attester_slashing_signature_count(body: &BeaconBlockBody) -> Result<u64> {
    sum(body.attester_slashings.iter().map(|attester_slashing| {
        (attester_slashing.attestation_1.attesting_indices.len()
            + attester_slashing.attestation_2.attesting_indices.len()) as u64
    }))
}

/// The number of signatures that the attestations and attester slashings of `body` carry.
pub fn get_attestation_signature_count(body: &BeaconBlockBody) -> Result<u64> {
    let attestations = sum(body
        .attestations
        .iter()
        .map(|attestation| attestation.aggregation_bits.count_ones() as u64))?;
    add(attestations, get_attester_slashing_signature_count(body)?)
}

pub fn has_valid_signature_counts(body: &BeaconBlockBody) -> Result<bool> {
    Ok(
        get_attestation_signature_count(body)? <= MAX_ATTESTATION_SIGNATURES_PER_BLOCK
            && get_attester_slashing_signature_count(body)?
                <= MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
    )
}

pub fn process_operations(
    ctx: Context<'_>,
    state: &mut BeaconState,
    body: &BeaconBlockBody,
    parent_slot: Slot,
) -> Result<()> {
    ensure!(has_valid_signature_counts(body)?);
    for operation in body.proposer_slashings.iter() {
        process_proposer_slashing(ctx, state, operation)?;
    }
    for operation in body.attester_slashings.iter() {
        process_attester_slashing(ctx, state, operation)?;
    }
    for operation in body.attestations.iter() {
        process_attestation(ctx, state, operation, parent_slot)?;
    }
    Ok(())
}

pub fn process_proposer_slashing(
    ctx: Context<'_>,
    state: &mut BeaconState,
    proposer_slashing: &ProposerSlashing,
) -> Result<()> {
    let header_1 = &proposer_slashing.signed_header_1.message;
    let header_2 = &proposer_slashing.signed_header_2.message;
    // Verify header slots match
    ensure!(header_1.slot == header_2.slot);
    // Verify header proposer indices match
    ensure!(header_1.proposer_index == header_2.proposer_index);
    // Verify the headers are different
    ensure!(header_1 != header_2);
    // Verify the proposer is slashable
    let proposer = at(&state.validators, header_1.proposer_index)?;
    ensure!(is_slashable_validator(proposer, get_current_epoch(state)));
    // Verify signatures
    for signed_header in [
        &proposer_slashing.signed_header_1,
        &proposer_slashing.signed_header_2,
    ] {
        let domain = get_domain(
            ctx,
            state,
            DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(signed_header.message.slot)),
        )?;
        let signing_root = compute_signing_root(&signed_header.message, domain)?;
        ensure!(xmss_verify(
            ctx,
            &proposer.pubkey,
            &signing_root,
            &signed_header.signature
        ));
    }
    slash_validator(ctx, state, header_1.proposer_index, None)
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

pub fn process_attestation(
    ctx: Context<'_>,
    state: &mut BeaconState,
    attestation: &Attestation,
    parent_slot: Slot,
) -> Result<()> {
    let data = &attestation.data;
    ensure!(
        data.target.epoch == get_previous_epoch(state)
            || data.target.epoch == get_current_epoch(state)
    );
    ensure!(data.target.epoch == compute_epoch_at_slot(data.slot));
    ensure!(add(data.slot, MIN_ATTESTATION_INCLUSION_DELAY)? <= state.slot);
    ensure!(data.index < 2);
    let committee_indices = get_committee_indices(&attestation.committee_bits);
    let mut committee_offset = 0usize;
    for committee_index in committee_indices {
        ensure!(committee_index < get_committee_count_per_slot(state, data.target.epoch)?);
        let committee = get_beacon_committee(state, data.slot, committee_index)?;
        ensure!(committee_offset + committee.len() <= attestation.aggregation_bits.len());
        let committee_attesters = (0..committee.len())
            .filter(|index| attestation.aggregation_bits.get(committee_offset + index))
            .count();
        ensure!(committee_attesters > 0);
        committee_offset += committee.len();
    }
    // Bitfield length matches total number of participants
    ensure!(attestation.aggregation_bits.len() == committee_offset);

    // Participation flag indices
    let participation_flag_indices = get_attestation_participation_flag_indices(
        state,
        data,
        sub(state.slot, data.slot)?,
        parent_slot,
    )?;

    // Verify signature
    ensure!(is_valid_indexed_attestation(
        ctx,
        state,
        &get_indexed_attestation(state, attestation)?
    )?);

    let current_epoch_target = data.target.epoch == get_current_epoch(state);
    let payment_index = if current_epoch_target {
        SLOTS_PER_EPOCH + data.slot % SLOTS_PER_EPOCH
    } else {
        data.slot % SLOTS_PER_EPOCH
    };
    let mut payment = at(state.builder_pending_payments.as_slice(), payment_index)?.clone();
    let same_slot = is_attestation_same_slot(state, data)?;

    let mut proposer_reward_numerator = 0u64;
    for index in get_attesting_indices(state, attestation)? {
        let epoch_participation = if current_epoch_target {
            &state.current_epoch_participation
        } else {
            &state.previous_epoch_participation
        };
        let mut flags = *at(epoch_participation, index)?;
        let had_no_participation = flags == 0;
        let mut will_set_new_flag = false;
        for (flag_index, weight) in PARTICIPATION_FLAG_WEIGHTS.iter().enumerate() {
            let flag_index = flag_index as u64;
            if participation_flag_indices.contains(&flag_index) && !has_flag(flags, flag_index) {
                flags = add_flag(flags, flag_index);
                proposer_reward_numerator = add(
                    proposer_reward_numerator,
                    mul(
                        get_attester_base_reward(state, index, data.target.epoch)?,
                        *weight,
                    )?,
                )?;
                will_set_new_flag = true;
            }
        }
        let epoch_participation = if current_epoch_target {
            &mut state.current_epoch_participation
        } else {
            &mut state.previous_epoch_participation
        };
        *at_mut(epoch_participation, index)? = flags;
        if will_set_new_flag && had_no_participation && same_slot && payment.withdrawal.amount > 0 {
            payment.weight = add(
                payment.weight,
                at(&state.validators, index)?.effective_balance,
            )?;
        }
    }

    // Reward proposer
    let proposer_reward_denominator =
        (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
    let proposer_reward = proposer_reward_numerator / proposer_reward_denominator;
    increase_balance(state, get_beacon_proposer_index(state)?, proposer_reward)?;

    // Update builder payment weight
    *at_mut(state.builder_pending_payments.as_mut_slice(), payment_index)? = payment;
    Ok(())
}

pub fn verify_execution_payload_bid_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    signed_bid: &SignedExecutionPayloadBid,
) -> Result<bool> {
    let builder = at(&state.builders, signed_bid.message.builder_index)?;
    let signing_root = compute_signing_root(
        &signed_bid.message,
        get_domain(ctx, state, DOMAIN_BEACON_BUILDER, None)?,
    )?;
    Ok(xmss_verify(
        ctx,
        &builder.pubkey,
        &signing_root,
        &signed_bid.signature,
    ))
}

pub fn process_execution_payload_bid(
    ctx: Context<'_>,
    state: &mut BeaconState,
    signed_bid: &SignedExecutionPayloadBid,
) -> Result<()> {
    let bid = &signed_bid.message;
    let builder_index = bid.builder_index;
    let amount = bid.value;

    // For self-builds, amount must be zero regardless of withdrawal credential prefix
    if builder_index == BUILDER_INDEX_SELF_BUILD {
        ensure!(amount == 0);
        ensure!(signed_bid.signature == XMSSSignature::ZERO);
    } else {
        // Verify that the builder is active
        ensure!(is_active_builder(state, builder_index)?);
        // Verify that the builder is a payload builder
        ensure!(at(&state.builders, builder_index)?.version == PAYLOAD_BUILDER_VERSION);
        // Verify that the builder has funds to cover the bid
        ensure!(can_builder_cover_bid(state, builder_index, amount)?);
        // Verify that the bid signature is valid
        ensure!(verify_execution_payload_bid_signature(
            ctx, state, signed_bid
        )?);
    }

    // Verify commitments are under limit
    ensure!(
        bid.blob_kzg_commitments.len() as u64
            <= get_blob_parameters(ctx, get_current_epoch(state)).max_blobs_per_block
    );

    // Verify that the bid is for the current slot
    ensure!(bid.slot == state.slot);
    ensure!(state.slot > GENESIS_SLOT);
    // Verify that the bid is for the right parent block
    ensure!(bid.parent_block_hash == state.latest_block_hash);
    // Verify that the bid's block hash differs from its parent block hash
    ensure!(bid.block_hash != bid.parent_block_hash);
    ensure!(bid.parent_block_root == get_block_root_at_slot(state, state.slot - 1)?);
    ensure!(bid.prev_randao == get_randao_mix(state, get_current_epoch(state))?);

    // Record the pending payment if there is some payment
    if amount > 0 {
        let pending_payment = BuilderPendingPayment {
            weight: 0,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient: bid.fee_recipient,
                amount,
                builder_index,
            },
            proposer_index: get_beacon_proposer_index(state)?,
        };
        *at_mut(
            state.builder_pending_payments.as_mut_slice(),
            SLOTS_PER_EPOCH + bid.slot % SLOTS_PER_EPOCH,
        )? = pending_payment;
    }

    // Cache the signed execution payload bid
    state.latest_execution_payload_bid = bid.clone();
    Ok(())
}
