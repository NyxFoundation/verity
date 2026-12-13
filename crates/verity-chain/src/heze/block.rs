//! Block processing as Heze has it, where PQ modified or removed it.

use verity_crypto::bls;
use verity_types::{preset::*, ssz::ByteVector};

use super::{constants::*, types::*, *};
use crate::error::{Result, ensure};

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
    Ok(bls_verify(
        ctx,
        &proposer.pubkey,
        &signing_root,
        &signed_block.signature,
    ))
}

pub fn process_block(ctx: Context<'_>, state: &mut BeaconState, block: &BeaconBlock) -> Result<()> {
    let parent_slot = state.latest_block_header.slot;
    process_parent_execution_payload(ctx, state, block)?;
    process_block_header(state, block)?;
    process_withdrawals(state)?;
    process_execution_payload_bid(ctx, state, &block.body.signed_execution_payload_bid)?;
    process_randao(ctx, state, &block.body)?;
    process_operations(ctx, state, &block.body, parent_slot)?;
    process_sync_aggregate(ctx, state, &block.body.sync_aggregate)
}

pub fn process_randao(
    ctx: Context<'_>,
    state: &mut BeaconState,
    body: &BeaconBlockBody,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    // Verify RANDAO reveal
    let proposer = at(&state.validators, get_beacon_proposer_index(state)?)?;
    let signing_root = compute_signing_root(&epoch, get_domain(ctx, state, DOMAIN_RANDAO, None)?)?;
    ensure!(bls_verify(
        ctx,
        &proposer.pubkey,
        &signing_root,
        &body.randao_reveal
    ));
    // Mix in RANDAO reveal
    let mix = xor(
        &get_randao_mix(state, epoch)?,
        &sha256(&body.randao_reveal.0),
    );
    *at_mut(
        state.randao_mixes.as_mut_slice(),
        epoch % EPOCHS_PER_HISTORICAL_VECTOR,
    )? = mix;
    Ok(())
}

pub fn process_operations(
    ctx: Context<'_>,
    state: &mut BeaconState,
    body: &BeaconBlockBody,
    parent_slot: Slot,
) -> Result<()> {
    for operation in body.proposer_slashings.iter() {
        process_proposer_slashing(ctx, state, operation)?;
    }
    for operation in body.attester_slashings.iter() {
        process_attester_slashing(ctx, state, operation)?;
    }
    for operation in body.attestations.iter() {
        process_attestation(ctx, state, operation, parent_slot)?;
    }
    for operation in body.voluntary_exits.iter() {
        process_voluntary_exit(ctx, state, operation)?;
    }
    for operation in body.bls_to_execution_changes.iter() {
        process_bls_to_execution_change(ctx, state, operation)?;
    }
    for operation in body.payload_attestations.iter() {
        process_payload_attestation(ctx, state, operation)?;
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
        ensure!(bls_verify(
            ctx,
            &proposer.pubkey,
            &signing_root,
            &signed_header.signature
        ));
    }
    slash_validator(ctx, state, header_1.proposer_index, None)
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
                    mul(get_base_reward(state, index)?, *weight)?,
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
    Ok(bls_verify(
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
        ensure!(signed_bid.signature == ByteVector(bls::G2_POINT_AT_INFINITY));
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

pub fn process_voluntary_exit(
    ctx: Context<'_>,
    state: &mut BeaconState,
    signed_voluntary_exit: &SignedVoluntaryExit,
) -> Result<()> {
    let voluntary_exit = &signed_voluntary_exit.message;
    let validator = at(&state.validators, voluntary_exit.validator_index)?;
    // Verify the validator is active
    ensure!(is_active_validator(validator, get_current_epoch(state)));
    // Verify exit has not been initiated
    ensure!(validator.exit_epoch == FAR_FUTURE_EPOCH);
    // Exits must specify an epoch when they become valid; they are not valid before then
    ensure!(get_current_epoch(state) >= voluntary_exit.epoch);
    // Verify the validator has been active long enough
    ensure!(
        get_current_epoch(state)
            >= add(
                validator.activation_epoch,
                ctx.config.shard_committee_period
            )?
    );
    // Only exit validator if it has no pending withdrawals in the queue
    ensure!(get_pending_balance_to_withdraw(state, voluntary_exit.validator_index)? == 0);
    // Verify signature
    let domain = compute_domain(
        DOMAIN_VOLUNTARY_EXIT,
        ctx.config.capella_fork_version,
        state.genesis_validators_root,
    )?;
    let signing_root = compute_signing_root(voluntary_exit, domain)?;
    ensure!(bls_verify(
        ctx,
        &validator.pubkey,
        &signing_root,
        &signed_voluntary_exit.signature
    ));
    // Initiate exit
    initiate_validator_exit(ctx, state, voluntary_exit.validator_index)
}

pub fn process_bls_to_execution_change(
    ctx: Context<'_>,
    state: &mut BeaconState,
    signed_address_change: &SignedBLSToExecutionChange,
) -> Result<()> {
    let address_change = &signed_address_change.message;
    ensure!(address_change.validator_index < state.validators.len() as u64);
    let validator = at(&state.validators, address_change.validator_index)?;
    ensure!(validator.withdrawal_credentials.0[..1] == BLS_WITHDRAWAL_PREFIX.0);
    ensure!(
        validator.withdrawal_credentials.0[1..] == sha256(&address_change.from_bls_pubkey.0).0[1..]
    );
    // Fork-agnostic domain since address changes are valid across forks
    let domain = compute_domain(
        DOMAIN_BLS_TO_EXECUTION_CHANGE,
        ctx.config.genesis_fork_version,
        state.genesis_validators_root,
    )?;
    let signing_root = compute_signing_root(address_change, domain)?;
    ensure!(bls_verify(
        ctx,
        &address_change.from_bls_pubkey,
        &signing_root,
        &signed_address_change.signature
    ));
    let mut credentials = [0u8; 32];
    credentials[..1].copy_from_slice(&ETH1_ADDRESS_WITHDRAWAL_PREFIX.0);
    credentials[12..].copy_from_slice(&address_change.to_execution_address.0);
    at_mut(&mut state.validators, address_change.validator_index)?.withdrawal_credentials =
        ByteVector(credentials);
    Ok(())
}

pub fn process_payload_attestation(
    ctx: Context<'_>,
    state: &mut BeaconState,
    payload_attestation: &PayloadAttestation,
) -> Result<()> {
    let data = &payload_attestation.data;
    // Check that the attestation is for the parent beacon block
    ensure!(data.beacon_block_root == state.latest_block_header.parent_root);
    // Check that the attestation is for the previous slot
    ensure!(add(data.slot, 1)? == state.slot);
    // Verify signature
    let indexed_payload_attestation =
        get_indexed_payload_attestation(ctx, state, payload_attestation)?;
    ensure!(is_valid_indexed_payload_attestation(
        ctx,
        state,
        &indexed_payload_attestation
    )?);
    Ok(())
}

pub fn process_sync_aggregate(
    ctx: Context<'_>,
    state: &mut BeaconState,
    sync_aggregate: &SyncAggregate,
) -> Result<()> {
    // Verify sync committee aggregate signature signing over the previous slot block root
    let committee_pubkeys = &state.current_sync_committee.pubkeys;
    let committee_bits = &sync_aggregate.sync_committee_bits;
    let set_bits = get_set_bit_count(committee_bits.iter());
    let participant_pubkeys: Vec<[u8; 48]> = if set_bits == SYNC_COMMITTEE_SIZE {
        // All members participated - use precomputed aggregate key
        vec![state.current_sync_committee.aggregate_pubkey.0]
    } else if set_bits > SYNC_COMMITTEE_SIZE / 2 {
        // More than half participated - subtract non-participant keys.
        // First determine nonparticipating members
        let non_participant_pubkeys: Vec<[u8; 48]> = committee_pubkeys
            .iter()
            .zip(committee_bits.iter())
            .filter(|(_, bit)| !bit)
            .map(|(pubkey, _)| pubkey.0)
            .collect();
        // Compute aggregate of non-participants
        let non_participant_aggregate = eth_aggregate_pubkeys(&non_participant_pubkeys)?;
        // Subtract non-participants from the full aggregate
        // This is equivalent to: aggregate_pubkey + (-non_participant_aggregate)
        let participant_pubkey = bls::g1_sub(
            &state.current_sync_committee.aggregate_pubkey.0,
            &non_participant_aggregate.0,
        )
        .ok_or(crate::error::Error::Assert(
            "bls.bytes48_to_G1(aggregate_pubkey)",
        ))?;
        vec![participant_pubkey]
    } else {
        // Less than half participated - aggregate participant keys
        committee_pubkeys
            .iter()
            .zip(committee_bits.iter())
            .filter(|(_, bit)| *bit)
            .map(|(pubkey, _)| pubkey.0)
            .collect()
    };
    let previous_slot = state.slot.saturating_sub(1);
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_SYNC_COMMITTEE,
        Some(compute_epoch_at_slot(previous_slot)),
    )?;
    let signing_root =
        compute_signing_root(&get_block_root_at_slot(state, previous_slot)?, domain)?;
    ensure!(eth_fast_aggregate_verify(
        ctx,
        &participant_pubkeys,
        &signing_root,
        &sync_aggregate.sync_committee_signature
    ));

    // Compute participant and proposer rewards
    let total_active_increments = get_total_active_balance(state)? / EFFECTIVE_BALANCE_INCREMENT;
    let total_base_rewards = mul(
        get_base_reward_per_increment(state)?,
        total_active_increments,
    )?;
    let max_participant_rewards =
        mul(total_base_rewards, SYNC_REWARD_WEIGHT)? / WEIGHT_DENOMINATOR / SLOTS_PER_EPOCH;
    let participant_reward = max_participant_rewards / SYNC_COMMITTEE_SIZE;
    let proposer_reward =
        mul(participant_reward, PROPOSER_WEIGHT)? / (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT);

    // Apply participant and proposer rewards
    let mut committee_indices = Vec::with_capacity(SYNC_COMMITTEE_SIZE as usize);
    for pubkey in state.current_sync_committee.pubkeys.iter() {
        committee_indices
            .push(validator_index_of(state, pubkey).ok_or(crate::error::Error::Index)?);
    }
    let proposer_index = get_beacon_proposer_index(state)?;
    let bits: Vec<bool> = sync_aggregate.sync_committee_bits.iter().collect();
    for (participant_index, participation_bit) in committee_indices.into_iter().zip(bits) {
        if participation_bit {
            increase_balance(state, participant_index, participant_reward)?;
            increase_balance(state, proposer_index, proposer_reward)?;
        } else {
            decrease_balance(state, participant_index, participant_reward)?;
        }
    }
    Ok(())
}
