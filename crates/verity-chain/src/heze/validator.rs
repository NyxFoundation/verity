//! The honest validator's functions before the upgrade: what to sign, with BLS, and what to
//! put in a block.
//!
//! Only what a network of this client needs to produce a Heze chain: a proposer aggregates
//! the single attestations it heard itself, so there is no aggregator duty and no
//! `beacon_aggregate_and_proof` of its own, and it includes an empty sync aggregate, so there
//! are no sync committee messages. Both are valid blocks; the validators forgo the sync
//! committee's reward. The gossip of other clients' aggregates and sync messages is still
//! validated and forwarded.

use std::collections::BTreeMap;

use verity_crypto::bls;
use verity_types::{
    preset::*,
    ssz::{ByteVector, hash_tree_root},
};

use super::*;
pub use crate::validator::PayloadAttributes;
use crate::{
    error::{Error, Result},
    heze::{constants::*, types::*},
};

#[path = "../common/validator.rs"]
mod common_validator;
pub use common_validator::*;

fn sign(privkey: &[u8; 32], signing_root: &Root) -> Result<BLSSignature> {
    bls::sign(privkey, &signing_root.0)
        .map(ByteVector)
        .ok_or(Error::Assert("bls.Sign(privkey, signing_root)"))
}

pub fn get_block_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    block: &BeaconBlock,
    privkey: &[u8; 32],
) -> Result<BLSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_PROPOSER,
        Some(compute_epoch_at_slot(block.slot)),
    )?;
    sign(privkey, &compute_signing_root(block, domain)?)
}

pub fn get_epoch_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    block: &BeaconBlock,
    privkey: &[u8; 32],
) -> Result<BLSSignature> {
    let epoch = compute_epoch_at_slot(block.slot);
    let domain = get_domain(ctx, state, DOMAIN_RANDAO, Some(epoch))?;
    sign(privkey, &compute_signing_root(&epoch, domain)?)
}

pub fn get_attestation_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    attestation_data: &AttestationData,
    privkey: &[u8; 32],
) -> Result<BLSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_ATTESTER,
        Some(attestation_data.target.epoch),
    )?;
    sign(privkey, &compute_signing_root(attestation_data, domain)?)
}

pub fn get_payload_attestation_message_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    data: &PayloadAttestationData,
    privkey: &[u8; 32],
) -> Result<BLSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_PTC_ATTESTER,
        Some(compute_epoch_at_slot(data.slot)),
    )?;
    sign(privkey, &compute_signing_root(data, domain)?)
}

pub fn get_execution_payload_envelope_signature(
    ctx: Context<'_>,
    state: &BeaconState,
    envelope: &ExecutionPayloadEnvelope,
    privkey: &[u8; 32],
) -> Result<BLSSignature> {
    let domain = get_domain(
        ctx,
        state,
        DOMAIN_BEACON_BUILDER,
        Some(compute_epoch_at_slot(state.slot)),
    )?;
    sign(privkey, &compute_signing_root(envelope, domain)?)
}

/// The attestations of a block from the single attestations a node heard: one per
/// `AttestationData`, over every committee that voted for it (EIP-7549), newest first, at most
/// `MAX_ATTESTATIONS_ELECTRA`. A single attestation that is not of its committee is left out;
/// signatures are not checked here, the caller holds only what gossip validation accepted.
pub fn compute_block_attestations(
    state: &BeaconState,
    single_attestations: &[SingleAttestation],
) -> Result<Vec<Attestation>> {
    let mut groups: BTreeMap<[u8; 32], Vec<&SingleAttestation>> = BTreeMap::new();
    for single in single_attestations {
        groups
            .entry(hash_tree_root(&single.data)?)
            .or_default()
            .push(single);
    }
    let mut groups: Vec<Vec<&SingleAttestation>> = groups.into_values().collect();
    groups.sort_by_key(|group| core::cmp::Reverse(group[0].data.slot));
    let mut attestations = Vec::new();
    for group in groups {
        if attestations.len() as u64 >= MAX_ATTESTATIONS_ELECTRA {
            break;
        }
        let data = &group[0].data;
        let mut by_committee: BTreeMap<u64, BTreeMap<u64, BLSSignature>> = BTreeMap::new();
        for single in &group {
            if single.committee_index >= MAX_COMMITTEES_PER_SLOT {
                continue;
            }
            by_committee
                .entry(single.committee_index)
                .or_default()
                .insert(single.attester_index, single.signature);
        }
        let mut aggregation_bits = Vec::new();
        let mut committee_bits = CommitteeBits::default();
        let mut signatures = Vec::new();
        for (committee_index, attesters) in &by_committee {
            let Ok(committee) = get_beacon_committee(state, data.slot, *committee_index) else {
                continue;
            };
            let bits: Vec<bool> = committee
                .iter()
                .map(|validator_index| attesters.contains_key(validator_index))
                .collect();
            if !bits.iter().any(|bit| *bit) {
                continue;
            }
            for validator_index in &committee {
                if let Some(signature) = attesters.get(validator_index) {
                    signatures.push(signature.0);
                }
            }
            aggregation_bits.extend(bits);
            committee_bits.set(*committee_index as usize, true);
        }
        let Some(signature) = bls::aggregate(&signatures) else {
            continue;
        };
        attestations.push(Attestation {
            aggregation_bits: AggregationBits::from_bools(&aggregation_bits),
            data: data.clone(),
            signature: ByteVector(signature),
            committee_bits,
        });
    }
    Ok(attestations)
}
