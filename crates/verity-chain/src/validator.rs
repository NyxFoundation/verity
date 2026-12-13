//! The honest validator's functions, `specs/_features/pq/validator.md` over the guides of the
//! forks under it, as pure functions: what to sign and what to put in a block. Keys, the
//! record of used leaves and the timing of the duties belong to `verity-validator`.

use std::collections::BTreeSet;

use verity_types::{
    Attestation, AttestationData, AttesterSlashing, BeaconBlock, BeaconState, Bytes32, Bytes36,
    Checkpoint, CommitteeBits, ExecutionAddress, ExecutionPayloadEnvelope, ExecutionRequests,
    Hash32, PayloadAttestationData, Root, SignedBeaconBlock, SingleAttestation, Slot, Withdrawal,
    XMSSSignature,
    constants::*,
    preset::*,
    ssz::{ByteVector, ProgressiveBitlist, hash_tree_root},
};

use crate::{
    error::{Error, Result},
    fork_choice::store::compute_time_at_slot,
    state_transition::*,
};

/// `xmss_sign(privkey, leaf_index, message)` with the key held by the implementor.
pub trait XmssSign {
    /// `None` when the key cannot sign at `leaf_index`.
    fn xmss_sign(&self, leaf_index: u64, message: &Bytes36) -> Option<XMSSSignature>;
}

fn sign(key: &dyn XmssSign, leaf_index: u64, signing_root: &Bytes36) -> Result<XMSSSignature> {
    key.xmss_sign(leaf_index, signing_root).ok_or(Error::Assert(
        "xmss_sign(privkey, leaf_index, signing_root)",
    ))
}

/// `XMSSLeafCounter`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XMSSLeafCounter {
    pub next_leaf_index: u64,
}

/// `get_next_xmss_leaf_index`.
pub fn get_next_xmss_leaf_index(counter: &mut XMSSLeafCounter) -> Result<u64> {
    if counter.next_leaf_index >= XMSS_KEY_LEAVES {
        return Err(Error::Assert("counter.next_leaf_index < XMSS_KEY_LEAVES"));
    }
    let leaf_index = counter.next_leaf_index;
    counter.next_leaf_index += 1;
    Ok(leaf_index)
}

pub fn is_valid_single_attestation_for_block(
    ctx: Context<'_>,
    state: &BeaconState,
    single_attestation: &SingleAttestation,
) -> Result<bool> {
    let data = &single_attestation.data;
    let committee_index = single_attestation.committee_index;
    let attester_index = single_attestation.attester_index;
    if committee_index >= get_committee_count_per_slot(state, compute_epoch_at_slot(data.slot))? {
        return Ok(false);
    }
    if !get_beacon_committee(state, data.slot, committee_index)?.contains(&attester_index) {
        return Ok(false);
    }
    let domain = get_domain(ctx, state, DOMAIN_BEACON_ATTESTER, Some(data.target.epoch))?;
    Ok(xmss_verify(
        ctx,
        &at(&state.validators, attester_index)?.pubkey,
        &compute_signing_root(data, domain)?,
        &single_attestation.signature,
    ))
}

pub fn group_single_attestations(
    ctx: Context<'_>,
    state: &BeaconState,
    single_attestations: &[SingleAttestation],
    signature_budget: u64,
) -> Result<Vec<Vec<SingleAttestation>>> {
    let mut data_roots: Vec<[u8; 32]> = Vec::new();
    let mut groups: Vec<Vec<SingleAttestation>> = Vec::new();
    let mut signature_count = 0;
    for single_attestation in single_attestations {
        if signature_count == signature_budget {
            break;
        }
        // A single attestation the state cannot place (a slot outside its committees' range)
        // is one the block cannot hold either.
        if !is_valid_single_attestation_for_block(ctx, state, single_attestation).unwrap_or(false) {
            continue;
        }
        let data_root = hash_tree_root(&single_attestation.data)?;
        let position = match data_roots.iter().position(|root| *root == data_root) {
            Some(position) => position,
            None => {
                if groups.len() as u64 == MAX_ATTESTATIONS_PQ {
                    continue;
                }
                data_roots.push(data_root);
                groups.push(Vec::new());
                groups.len() - 1
            }
        };
        let group = &mut groups[position];
        if !group
            .iter()
            .any(|single| single.attester_index == single_attestation.attester_index)
        {
            group.push(single_attestation.clone());
            signature_count += 1;
        }
    }
    Ok(groups)
}

pub fn compute_attestation_from_group(
    state: &BeaconState,
    group: &[SingleAttestation],
) -> Result<Attestation> {
    let data = &group.first().ok_or(Error::Index)?.data;
    let committee_indices: BTreeSet<u64> =
        group.iter().map(|single| single.committee_index).collect();
    let attester_indices: BTreeSet<u64> =
        group.iter().map(|single| single.attester_index).collect();
    let mut aggregation_bits = Vec::new();
    for committee_index in &committee_indices {
        for validator_index in get_beacon_committee(state, data.slot, *committee_index)? {
            aggregation_bits.push(attester_indices.contains(&validator_index));
        }
    }
    let mut sorted: Vec<&SingleAttestation> = group.iter().collect();
    sorted.sort_by_key(|single| single.attester_index);
    let mut committee_bits = CommitteeBits::default();
    for committee_index in &committee_indices {
        if *committee_index >= MAX_COMMITTEES_PER_SLOT {
            return Err(Error::Index);
        }
        committee_bits.set(*committee_index as usize, true);
    }
    Ok(Attestation {
        aggregation_bits: ProgressiveBitlist::from_bools(&aggregation_bits),
        data: data.clone(),
        signature: sorted
            .into_iter()
            .map(|single| single.signature)
            .collect::<Vec<_>>()
            .into(),
        committee_bits,
    })
}

pub fn compute_block_attestations(
    ctx: Context<'_>,
    state: &BeaconState,
    single_attestations: &[SingleAttestation],
    attester_slashings: &[AttesterSlashing],
) -> Result<Vec<Attestation>> {
    let slashing_signature_count: u64 = attester_slashings
        .iter()
        .map(|attester_slashing| {
            (attester_slashing.attestation_1.attesting_indices.len()
                + attester_slashing.attestation_2.attesting_indices.len()) as u64
        })
        .sum();
    let signature_budget = MAX_ATTESTATION_SIGNATURES_PER_BLOCK
        .checked_sub(slashing_signature_count)
        .ok_or(Error::Arithmetic)?;
    group_single_attestations(ctx, state, single_attestations, signature_budget)?
        .iter()
        .map(|group| compute_attestation_from_group(state, group))
        .collect()
}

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

pub fn get_block_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    block: &BeaconBlock,
    privkey: &dyn XmssSign,
    leaf_index: u64,
) -> Result<XMSSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_PROPOSER,
        Some(compute_epoch_at_slot(block.slot)),
    )?;
    sign(privkey, leaf_index, &compute_signing_root(block, domain)?)
}

pub fn get_attestation_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    attestation_data: &AttestationData,
    privkey: &dyn XmssSign,
    leaf_index: u64,
) -> Result<XMSSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_ATTESTER,
        Some(attestation_data.target.epoch),
    )?;
    sign(
        privkey,
        leaf_index,
        &compute_signing_root(attestation_data, domain)?,
    )
}

pub fn get_payload_attestation_message_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    data: &PayloadAttestationData,
    privkey: &dyn XmssSign,
    leaf_index: u64,
) -> Result<XMSSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_PTC_ATTESTER,
        Some(compute_epoch_at_slot(data.slot)),
    )?;
    sign(privkey, leaf_index, &compute_signing_root(data, domain)?)
}

pub fn get_execution_payload_envelope_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    envelope: &ExecutionPayloadEnvelope,
    privkey: &dyn XmssSign,
    leaf_index: u64,
) -> Result<XMSSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_BUILDER,
        Some(compute_epoch_at_slot(state.slot)),
    )?;
    sign(
        privkey,
        leaf_index,
        &compute_signing_root(envelope, domain)?,
    )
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

/// `PayloadAttributes` of the Engine API, as `prepare_execution_payload` fills it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayloadAttributes {
    pub timestamp: u64,
    pub prev_randao: Bytes32,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: Vec<Withdrawal>,
    pub parent_beacon_block_root: Root,
    pub slot_number: Slot,
    pub target_gas_limit: u64,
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
