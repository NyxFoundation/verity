//! The duties: propose, attest, vote on payload timeliness.
//!
//! Each duty reads the chain through the [`ForkChoice`] boundary, builds what the
//! specification's validator guide says, and signs it at a leaf that is first recorded as
//! used. A duty that cannot be recorded is not performed.

use std::fmt;

use verity_chain::{
    Context, Error,
    fork_choice::boundary::{FC_OK, FcNode, ForkChoice, fork_of, read_value},
    fork_choice::store::get_ptc,
    forks::{self, AnyEnvelope, AnySignedBlock, AnyState},
    state_transition::*,
    validator::*,
};
use verity_types::{
    BeaconBlock, BeaconBlockBody, BeaconState, ExecutionAddress, ExecutionPayload,
    ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests, Hash32,
    PayloadAttestationData, PayloadAttestationMessage, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SingleAttestation, Slot, XMSSPubkey,
    constants::*,
    ssz::{ByteVector, hash_tree_root},
};

use crate::keys::ValidatorKey;

/// `PAYLOAD_STATUS_FULL` of the fork choice.
const PAYLOAD_STATUS_FULL: u64 = 1;

/// A block proposal signs at this kind's slot at most once.
pub const KIND_PROPOSAL: u8 = 0;
/// An attestation signs at this kind's slot at most once.
pub const KIND_ATTESTATION: u8 = 1;
/// A payload timeliness vote signs at this kind's slot at most once.
pub const KIND_PAYLOAD_ATTESTATION: u8 = 2;

/// The validator's durable record. Both answers must be on disk before they are given.
pub trait SigningRecord {
    /// The next unused leaf of `pubkey`, which starts at `first_leaf`; `None` when the
    /// record could not be written.
    fn next_leaf(&mut self, pubkey: &XMSSPubkey, first_leaf: u64) -> Option<u64>;

    /// Record that `pubkey` signs a message of `kind` for `slot`. `false` when it already
    /// signed one for that slot or a later one, or when the record could not be written:
    /// the validator then does not sign.
    fn advance(&mut self, pubkey: &XMSSPubkey, kind: u8, slot: Slot) -> bool;
}

/// Where a self-built payload comes from: the execution engine.
pub trait PayloadBuilder {
    /// The payload on top of `head_block_hash` for `attributes`, and its execution requests.
    fn build_payload(
        &mut self,
        head_block_hash: &Hash32,
        attributes: &PayloadAttributes,
    ) -> Option<(ExecutionPayload, ExecutionRequests)>;
}

/// Why a duty was not performed.
#[derive(Debug)]
pub enum DutyError {
    /// The fork choice did not answer: a `FC_*` code.
    ForkChoice(u32),
    /// A function of the specification refused.
    Spec(Error),
    /// The signing record refused: a used slot, or a record that cannot be written.
    Record,
    /// The key cannot sign: its leaves or its VRF slots are used up.
    Key,
    /// The execution engine built no payload.
    NoPayload,
}

impl fmt::Display for DutyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForkChoice(code) => write!(f, "fork choice returned {code}"),
            Self::Spec(error) => write!(f, "{error}"),
            Self::Record => f.write_str("the signing record refused"),
            Self::Key => f.write_str("the key is outside its range"),
            Self::NoPayload => f.write_str("the execution engine built no payload"),
        }
    }
}

impl std::error::Error for DutyError {}

impl From<Error> for DutyError {
    fn from(error: Error) -> Self {
        Self::Spec(error)
    }
}

impl From<verity_types::ssz::Error> for DutyError {
    fn from(error: verity_types::ssz::Error) -> Self {
        Self::Spec(Error::Ssz(error))
    }
}

/// A block and the payload envelope its self-built bid commits to.
pub struct Proposal {
    pub signed_block: SignedBeaconBlock,
    pub signed_envelope: SignedExecutionPayloadEnvelope,
}

/// The keys of this node's validators and what they are told to build.
pub struct Duties {
    pub(crate) keys: Vec<(XMSSPubkey, ValidatorKey)>,
    /// The fee recipient of self-built payloads.
    pub fee_recipient: ExecutionAddress,
    /// The gas limit self-built payloads move towards.
    pub target_gas_limit: u64,
}

pub(crate) fn head(fork_choice: &mut dyn ForkChoice) -> Result<FcNode, DutyError> {
    let mut node = FcNode::default();
    match fork_choice.get_head(&mut node) {
        FC_OK => Ok(node),
        code => Err(DutyError::ForkChoice(code)),
    }
}

/// `store.block_states[root]`, of whichever fork the block is.
pub(crate) fn block_state(
    fork_choice: &dyn ForkChoice,
    root: &[u8; 32],
) -> Result<AnyState, DutyError> {
    let (bytes, fork) = read_value(|out, len, fork| fork_choice.block_state(root, out, len, fork))
        .map_err(DutyError::ForkChoice)?;
    let fork = fork_of(fork).ok_or(DutyError::ForkChoice(fork))?;
    Ok(AnyState::decode(fork, &bytes)?)
}

/// `store.payloads[root]`.
pub(crate) fn payload(
    fork_choice: &dyn ForkChoice,
    root: &[u8; 32],
) -> Result<AnyEnvelope, DutyError> {
    let (bytes, fork) = read_value(|out, len, fork| fork_choice.payload(root, out, len, fork))
        .map_err(DutyError::ForkChoice)?;
    let fork = fork_of(fork).ok_or(DutyError::ForkChoice(fork))?;
    Ok(AnyEnvelope::decode(fork, &bytes)?)
}

/// `compute_new_state_root(parent_state, block)`, where the block may be the first after
/// the upgrade and its parent's state Heze's.
pub(crate) fn new_state_root(
    ctx: Context<'_>,
    parent_state: &AnyState,
    signed_block: AnySignedBlock,
) -> Result<verity_types::Root, Error> {
    let mut state = parent_state.clone();
    forks::state_transition(ctx, &mut state, &signed_block, false)?;
    state.hash_tree_root()
}

impl Duties {
    #[must_use]
    pub fn new(
        keys: Vec<ValidatorKey>,
        fee_recipient: ExecutionAddress,
        target_gas_limit: u64,
    ) -> Self {
        Self {
            keys: keys.into_iter().map(|key| (key.pubkey(), key)).collect(),
            fee_recipient,
            target_gas_limit,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The public keys of this node's validators.
    pub fn pubkeys(&self) -> impl Iterator<Item = &XMSSPubkey> {
        self.keys.iter().map(|(pubkey, _)| pubkey)
    }

    /// The key of the validator at `index` in `state`, when it is one of this node's.
    fn key(&self, state: &BeaconState, index: u64) -> Option<&ValidatorKey> {
        let pubkey = &state.validators.get(index as usize)?.pubkey;
        self.keys
            .iter()
            .find(|(own, _)| own == pubkey)
            .map(|(_, key)| key)
    }

    pub(crate) fn leaf(
        record: &mut dyn SigningRecord,
        key: &ValidatorKey,
    ) -> Result<u64, DutyError> {
        let leaf = record
            .next_leaf(&key.pubkey(), key.first_leaf())
            .ok_or(DutyError::Record)?;
        if leaf > key.last_leaf() {
            return Err(DutyError::Key);
        }
        Ok(leaf)
    }

    /// Propose the block of `slot` if its proposer is one of this node's validators: the
    /// block on the fork choice's head with a self-built payload, and that payload's
    /// envelope. `single_attestations` are those the node accepted, in order of priority.
    pub fn propose(
        &self,
        ctx: Context<'_>,
        fork_choice: &mut dyn ForkChoice,
        record: &mut dyn SigningRecord,
        builder: &mut dyn PayloadBuilder,
        slot: Slot,
        single_attestations: &[SingleAttestation],
    ) -> Result<Option<Proposal>, DutyError> {
        if self.is_empty() {
            return Ok(None);
        }
        let head = head(fork_choice)?;
        if head.slot >= slot {
            return Ok(None);
        }
        // `parent_state` is the head's post-state; `state` is that state at the block's slot.
        let parent_state = block_state(fork_choice, &head.root)?;
        let mut state = parent_state.clone();
        forks::process_slots(ctx, &mut state, slot)?;
        // A slot before the upgrade is proposed by the duties of that fork.
        let Some(state) = state.pq() else {
            return Ok(None);
        };
        let state: &BeaconState = state;
        let proposer_index = get_beacon_proposer_index(state)?;
        let Some(key) = self.key(state, proposer_index) else {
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
        let parent_execution_requests = if build_on_full {
            match payload(fork_choice, &head.root)? {
                AnyEnvelope::Pq(envelope) => envelope.execution_requests.clone(),
                // The parent's payload is from before the upgrade: its requests, in this
                // fork's container.
                AnyEnvelope::Heze(envelope) => {
                    forks::post_fork_execution_requests(&envelope.execution_requests)
                }
            }
        } else {
            ExecutionRequests::default()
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
        // `compute_block_attestations` checks committee membership and signatures. Whether
        // the block processing of this state takes an attestation (its source, its target,
        // its inclusion window) is asked of `process_attestation` itself, on a scratch state:
        // one stale attestation in the pool must not cost the proposal. The scratch state
        // has not seen the block's earlier steps, so this is a filter and not the verdict;
        // the verdict is `compute_new_state_root` below.
        let mut scratch = state.clone();
        let attestations: Vec<_> =
            compute_block_attestations(ctx, state, single_attestations, &[])?
                .into_iter()
                .filter(|attestation| {
                    process_attestation(ctx, &mut scratch, attestation, head.slot).is_ok()
                })
                .collect();
        let body = BeaconBlockBody {
            randao_reveal: key.vrf_proof(slot).ok_or(DutyError::Key)?,
            attestations: attestations.into(),
            // For self-builds the signature is the empty `XMSSSignature()`.
            signed_execution_payload_bid: SignedExecutionPayloadBid {
                message: bid,
                ..Default::default()
            },
            parent_execution_requests,
            ..BeaconBlockBody::default()
        };
        let mut block = BeaconBlock {
            slot,
            proposer_index,
            parent_root,
            body,
            ..BeaconBlock::default()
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
        let signature = get_block_signature(ctx, state, &block, key, Self::leaf(record, key)?)?;
        let envelope = ExecutionPayloadEnvelope {
            payload,
            execution_requests,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            beacon_block_root: ByteVector(hash_tree_root(&block)?),
            parent_beacon_block_root: block.parent_root,
        };
        let envelope_signature = get_execution_payload_envelope_signature(
            ctx,
            state,
            &envelope,
            key,
            Self::leaf(record, key)?,
        )?;
        Ok(Some(Proposal {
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

    /// The attestations of this node's validators that are in a committee of `slot`.
    pub fn attest(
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
        let Some(state) = state.pq() else {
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
        for committee_index in 0..get_committee_count_per_slot(state, compute_epoch_at_slot(slot))?
        {
            for attester_index in get_beacon_committee(state, slot, committee_index)? {
                let Some(key) = self.key(state, attester_index) else {
                    continue;
                };
                if !record.advance(&key.pubkey(), KIND_ATTESTATION, slot) {
                    continue;
                }
                let Ok(leaf) = Self::leaf(record, key) else {
                    continue;
                };
                attestations.push(SingleAttestation {
                    committee_index,
                    attester_index,
                    data: data.clone(),
                    signature: get_attestation_signature(ctx, state, &data, key, leaf)?,
                });
            }
        }
        Ok(attestations)
    }

    /// The payload timeliness votes of this node's validators in the committee of `slot`,
    /// for the block of `slot` at the fork choice's head. No vote when no block of the slot
    /// was seen.
    pub fn attest_payload(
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
        let Some(state) = state.pq() else {
            return Ok(Vec::new());
        };
        let state: &BeaconState = state;
        let mut verified = 0u32;
        match fork_choice.is_payload_verified(&head.root, &mut verified) {
            FC_OK => {}
            code => return Err(DutyError::ForkChoice(code)),
        }
        // The payload is in the store only once its data was found available, so the two
        // answers are one here.
        let data = PayloadAttestationData {
            beacon_block_root: ByteVector(head.root),
            slot,
            payload_present: verified != 0,
            blob_data_available: verified != 0,
        };
        let mut messages = Vec::new();
        for validator_index in get_ptc(ctx, state, slot)?.iter().copied() {
            let Some(key) = self.key(state, validator_index) else {
                continue;
            };
            // A validator can hold several seats of the committee; it votes once.
            if !record.advance(&key.pubkey(), KIND_PAYLOAD_ATTESTATION, slot) {
                continue;
            }
            let Ok(leaf) = Self::leaf(record, key) else {
                continue;
            };
            messages.push(PayloadAttestationMessage {
                validator_index,
                data: data.clone(),
                signature: get_payload_attestation_message_signature(ctx, state, &data, key, leaf)?,
            });
        }
        Ok(messages)
    }
}
