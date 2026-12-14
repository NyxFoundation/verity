//! The duties before the upgrade, signed with BLS: propose, attest, vote on payload
//! timeliness.
//!
//! They are what a network of this client needs to produce a Heze chain and no more
//! ([`verity_chain::heze::validator`]): the proposer aggregates the attestations it heard,
//! and its sync aggregate is empty. A validator performs them only with a key file that
//! holds a BLS secret. The record of signed slots is the one the PQ duties use, under the
//! validator's XMSS public key, so a slot signed before the upgrade stays signed after it.

use verity_chain::{
    Context,
    fork_choice::boundary::{FC_OK, ForkChoice},
    forks::{self, AnyEnvelope, AnySignedBlock},
    heze::{self, validator::*},
};
use verity_types::{
    ExecutionPayloadBid, Slot,
    constants::{BUILDER_INDEX_SELF_BUILD, G2_POINT_AT_INFINITY},
    heze::{
        BeaconBlock, BeaconBlockBody, BeaconState, ExecutionPayloadEnvelope, ExecutionRequests,
        PayloadAttestationData, PayloadAttestationMessage, SignedBeaconBlock,
        SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SingleAttestation,
        SyncAggregate,
    },
    ssz::{ByteVector, hash_tree_root},
};

use crate::{
    duties::{
        Duties, DutyError, KIND_ATTESTATION, KIND_PAYLOAD_ATTESTATION, KIND_PROPOSAL,
        PayloadBuilder, SigningRecord, block_state, head, new_state_root, payload,
    },
    keys::ValidatorKey,
};

/// `PAYLOAD_STATUS_FULL` of the fork choice.
const PAYLOAD_STATUS_FULL: u64 = 1;

/// A Heze block and the payload envelope its self-built bid commits to.
pub struct HezeProposal {
    pub signed_block: SignedBeaconBlock,
    pub signed_envelope: SignedExecutionPayloadEnvelope,
}

impl Duties {
    /// The key of the validator at `index` in the Heze `state`, when it is one of this
    /// node's and holds a BLS secret.
    fn heze_key(&self, state: &BeaconState, index: u64) -> Option<(&ValidatorKey, &[u8; 32])> {
        let pubkey = state.validators.get(index as usize)?.pubkey;
        self.keys
            .iter()
            .map(|(_, key)| key)
            .find(|key| key.bls_pubkey() == Some(pubkey))
            .and_then(|key| Some((key, key.bls_secret()?)))
    }

    /// [`Duties::propose`] for a slot before the upgrade. `single_attestations` are those the
    /// node accepted from gossip or made itself.
    pub fn heze_propose(
        &self,
        ctx: Context<'_>,
        fork_choice: &mut dyn ForkChoice,
        record: &mut dyn SigningRecord,
        builder: &mut dyn PayloadBuilder,
        slot: Slot,
        single_attestations: &[SingleAttestation],
    ) -> Result<Option<HezeProposal>, DutyError> {
        if self.is_empty() {
            return Ok(None);
        }
        let head = head(fork_choice)?;
        if head.slot >= slot {
            return Ok(None);
        }
        let parent_state = block_state(fork_choice, &head.root)?;
        let mut state = parent_state.clone();
        forks::process_slots(ctx, &mut state, slot)?;
        let Some(state) = state.heze() else {
            return Ok(None);
        };
        let state: &BeaconState = state;
        let proposer_index = heze::get_beacon_proposer_index(state)?;
        let Some((key, privkey)) = self.heze_key(state, proposer_index) else {
            return Ok(None);
        };

        let mut build_on_full = 0u32;
        match fork_choice.should_build_on_full(
            &head.root,
            head.payload_status,
            slot,
            &mut build_on_full,
        ) {
            FC_OK => {}
            code => return Err(DutyError::ForkChoice(code)),
        }
        let build_on_full = build_on_full != 0;
        let parent_execution_requests = match build_on_full {
            true => match payload(fork_choice, &head.root)? {
                AnyEnvelope::Heze(envelope) => envelope.execution_requests.clone(),
                AnyEnvelope::Pq(_) => return Ok(None),
            },
            false => ExecutionRequests::default(),
        };

        let (head_block_hash, attributes) = prepare_execution_payload(
            ctx,
            state,
            build_on_full,
            &parent_execution_requests,
            self.fee_recipient,
            self.target_gas_limit,
        )?;
        let (payload, execution_requests) = builder
            .build_payload(&head_block_hash, &attributes)
            .ok_or(DutyError::NoPayload)?;
        // The engine answers in the later fork's container; a request Heze has no field for
        // cannot go into a Heze payload.
        let execution_requests =
            forks::pre_fork_execution_requests(&execution_requests).ok_or(DutyError::NoPayload)?;

        let parent_root = ByteVector(head.root);
        let bid = ExecutionPayloadBid {
            parent_block_hash: head_block_hash,
            parent_block_root: parent_root,
            block_hash: payload.block_hash,
            prev_randao: attributes.prev_randao,
            fee_recipient: payload.fee_recipient,
            gas_limit: payload.gas_limit,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot,
            value: 0,
            execution_payment: 0,
            execution_requests_root: ByteVector(hash_tree_root(&execution_requests)?),
            ..ExecutionPayloadBid::default()
        };
        // As in the PQ duty: `process_attestation` on a scratch state filters what this
        // state would not take; the verdict is the state root below.
        let mut scratch = state.clone();
        let attestations: Vec<_> = compute_block_attestations(state, single_attestations)?
            .into_iter()
            .filter(|attestation| {
                heze::process_attestation(ctx, &mut scratch, attestation, head.slot).is_ok()
            })
            .collect();
        let mut block = BeaconBlock {
            slot,
            proposer_index,
            parent_root,
            ..BeaconBlock::default()
        };
        block.body = BeaconBlockBody {
            randao_reveal: get_epoch_signature(ctx, state, &block, privkey)?,
            attestations: attestations.into(),
            // No sync committee message is gathered: nobody participated.
            sync_aggregate: SyncAggregate {
                sync_committee_signature: G2_POINT_AT_INFINITY,
                ..SyncAggregate::default()
            },
            // For self-builds the signature is the point at infinity.
            signed_execution_payload_bid: SignedExecutionPayloadBid {
                message: bid,
                signature: G2_POINT_AT_INFINITY,
            },
            parent_execution_requests,
            ..BeaconBlockBody::default()
        };
        let unsigned = |block: &BeaconBlock| {
            AnySignedBlock::from(SignedBeaconBlock {
                message: block.clone(),
                ..SignedBeaconBlock::default()
            })
        };
        block.state_root = match new_state_root(ctx, &parent_state, unsigned(&block)) {
            Ok(root) => root,
            // A block without attestations is better than no block.
            Err(_) if !block.body.attestations.is_empty() => {
                block.body.attestations = Default::default();
                new_state_root(ctx, &parent_state, unsigned(&block))?
            }
            Err(error) => return Err(error.into()),
        };

        // Nothing is signed before the record says this slot is new.
        if !record.advance(&key.pubkey(), KIND_PROPOSAL, slot) {
            return Err(DutyError::Record);
        }
        let signature = get_block_signature(ctx, state, &block, privkey)?;
        let envelope = ExecutionPayloadEnvelope {
            payload,
            execution_requests,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            beacon_block_root: ByteVector(hash_tree_root(&block)?),
            parent_beacon_block_root: block.parent_root,
        };
        let envelope_signature =
            get_execution_payload_envelope_signature(ctx, state, &envelope, privkey)?;
        Ok(Some(HezeProposal {
            signed_block: SignedBeaconBlock {
                message: block,
                signature,
            },
            signed_envelope: SignedExecutionPayloadEnvelope {
                message: envelope,
                signature: envelope_signature,
            },
        }))
    }

    /// [`Duties::attest`] for a slot before the upgrade.
    pub fn heze_attest(
        &self,
        ctx: Context<'_>,
        fork_choice: &mut dyn ForkChoice,
        record: &mut dyn SigningRecord,
        slot: Slot,
    ) -> Result<Vec<SingleAttestation>, DutyError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let head = head(fork_choice)?;
        let mut state = block_state(fork_choice, &head.root)?;
        if state.slot() < slot {
            forks::process_slots(ctx, &mut state, slot)?;
        }
        let Some(state) = state.heze() else {
            return Ok(Vec::new());
        };
        let state: &BeaconState = state;
        let data = get_attestation_data(
            state,
            ByteVector(head.root),
            head.slot,
            head.payload_status == PAYLOAD_STATUS_FULL,
            slot,
        )?;
        let mut attestations = Vec::new();
        let committees =
            heze::get_committee_count_per_slot(state, heze::compute_epoch_at_slot(slot))?;
        for committee_index in 0..committees {
            for attester_index in heze::get_beacon_committee(state, slot, committee_index)? {
                let Some((key, privkey)) = self.heze_key(state, attester_index) else {
                    continue;
                };
                if !record.advance(&key.pubkey(), KIND_ATTESTATION, slot) {
                    continue;
                }
                attestations.push(SingleAttestation {
                    committee_index,
                    attester_index,
                    data: data.clone(),
                    signature: get_attestation_signature(ctx, state, &data, privkey)?,
                });
            }
        }
        Ok(attestations)
    }

    /// [`Duties::attest_payload`] for a slot before the upgrade.
    pub fn heze_attest_payload(
        &self,
        ctx: Context<'_>,
        fork_choice: &mut dyn ForkChoice,
        record: &mut dyn SigningRecord,
        slot: Slot,
    ) -> Result<Vec<PayloadAttestationMessage>, DutyError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let head = head(fork_choice)?;
        if head.slot != slot {
            return Ok(Vec::new());
        }
        let state = block_state(fork_choice, &head.root)?;
        let Some(state) = state.heze() else {
            return Ok(Vec::new());
        };
        let state: &BeaconState = state;
        let mut verified = 0u32;
        match fork_choice.is_payload_verified(&head.root, &mut verified) {
            FC_OK => {}
            code => return Err(DutyError::ForkChoice(code)),
        }
        let data = PayloadAttestationData {
            beacon_block_root: ByteVector(head.root),
            slot,
            payload_present: verified != 0,
            blob_data_available: verified != 0,
        };
        let mut messages = Vec::new();
        for validator_index in heze::get_ptc(ctx, state, slot)?.iter().copied() {
            let Some((key, privkey)) = self.heze_key(state, validator_index) else {
                continue;
            };
            // A validator can hold several seats of the committee; it votes once.
            if !record.advance(&key.pubkey(), KIND_PAYLOAD_ATTESTATION, slot) {
                continue;
            }
            messages.push(PayloadAttestationMessage {
                validator_index,
                data: data.clone(),
                signature: get_payload_attestation_message_signature(ctx, state, &data, privkey)?,
            });
        }
        Ok(messages)
    }
}
