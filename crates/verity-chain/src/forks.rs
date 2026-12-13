//! A chain that crosses the PQ fork: Heze before `PQ_FORK_EPOCH`, PQ from it.
//!
//! The specification writes each fork's `state_transition` over that fork's containers and
//! says, in `fork.md`, where one becomes the other: "the upgrade occurs after the completion
//! of the inner loop of `process_slots` that sets `state.slot` equal to `PQ_FORK_EPOCH *
//! SLOTS_PER_EPOCH`". [`process_slots`] and [`state_transition`] here are that sentence: the
//! fork's own function on either side of the boundary, `upgrade_to_pq` at it.
//!
//! A value of either fork is an enum, not a trait object: the two sets of containers share
//! no layout, and a caller that needs a field matches on the fork.

use std::sync::Arc;

use verity_types::{
    BeaconBlock, BeaconState, Epoch, ExecutionPayloadBid, ExecutionPayloadEnvelope, Root,
    SignedBeaconBlock, Slot, ValidatorIndex, heze,
    preset::SLOTS_PER_EPOCH,
    ssz::{self, Ssz},
};

use crate::{
    Context,
    error::{Error, Result, ensure},
    heze as heze_chain, state_transition as pq_chain,
};

/// Which fork an epoch belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkName {
    Heze,
    Pq,
}

/// The fork of `epoch` under `ctx.config`.
pub fn fork_at_epoch(ctx: Context<'_>, epoch: Epoch) -> ForkName {
    if epoch >= ctx.config.pq_fork_epoch {
        ForkName::Pq
    } else {
        ForkName::Heze
    }
}

/// The fork of `slot` under `ctx.config`.
pub fn fork_at_slot(ctx: Context<'_>, slot: Slot) -> ForkName {
    fork_at_epoch(ctx, slot / SLOTS_PER_EPOCH)
}

/// A `BeaconState` of either fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyState {
    Heze(Arc<heze::BeaconState>),
    Pq(Arc<BeaconState>),
}

/// A `SignedBeaconBlock` of either fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnySignedBlock {
    Heze(Arc<heze::SignedBeaconBlock>),
    Pq(Arc<SignedBeaconBlock>),
}

/// A `BeaconBlock` of either fork: what the fork choice store keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyBlock {
    Heze(Arc<heze::BeaconBlock>),
    Pq(Arc<BeaconBlock>),
}

/// An `ExecutionPayloadEnvelope` of either fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyEnvelope {
    Heze(Arc<heze::ExecutionPayloadEnvelope>),
    Pq(Arc<ExecutionPayloadEnvelope>),
}

impl AnyBlock {
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Heze(_) => ForkName::Heze,
            Self::Pq(_) => ForkName::Pq,
        }
    }

    pub fn slot(&self) -> Slot {
        match self {
            Self::Heze(block) => block.slot,
            Self::Pq(block) => block.slot,
        }
    }

    pub fn proposer_index(&self) -> ValidatorIndex {
        match self {
            Self::Heze(block) => block.proposer_index,
            Self::Pq(block) => block.proposer_index,
        }
    }

    pub fn parent_root(&self) -> Root {
        match self {
            Self::Heze(block) => block.parent_root,
            Self::Pq(block) => block.parent_root,
        }
    }

    pub fn state_root(&self) -> Root {
        match self {
            Self::Heze(block) => block.state_root,
            Self::Pq(block) => block.state_root,
        }
    }

    /// `block.body.signed_execution_payload_bid.message`.
    pub fn bid(&self) -> &ExecutionPayloadBid {
        match self {
            Self::Heze(block) => &block.body.signed_execution_payload_bid.message,
            Self::Pq(block) => &block.body.signed_execution_payload_bid.message,
        }
    }

    /// `hash_tree_root(block)`.
    pub fn root(&self) -> Result<Root> {
        match self {
            Self::Heze(block) => heze_chain::hash_tree_root(&**block),
            Self::Pq(block) => pq_chain::hash_tree_root(&**block),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Heze(block) => ssz::encode(&**block)?,
            Self::Pq(block) => ssz::encode(&**block)?,
        })
    }

    /// Decode a block of `fork`.
    pub fn decode(fork: ForkName, bytes: &[u8]) -> Result<Self> {
        Ok(match fork {
            ForkName::Heze => Self::Heze(Arc::new(ssz::decode(bytes)?)),
            ForkName::Pq => Self::Pq(Arc::new(ssz::decode(bytes)?)),
        })
    }

    pub fn pq(&self) -> Option<&Arc<BeaconBlock>> {
        match self {
            Self::Pq(block) => Some(block),
            Self::Heze(_) => None,
        }
    }

    pub fn heze(&self) -> Option<&Arc<heze::BeaconBlock>> {
        match self {
            Self::Heze(block) => Some(block),
            Self::Pq(_) => None,
        }
    }
}

impl From<BeaconBlock> for AnyBlock {
    fn from(block: BeaconBlock) -> Self {
        Self::Pq(Arc::new(block))
    }
}

impl From<heze::BeaconBlock> for AnyBlock {
    fn from(block: heze::BeaconBlock) -> Self {
        Self::Heze(Arc::new(block))
    }
}

impl From<SignedBeaconBlock> for AnySignedBlock {
    fn from(block: SignedBeaconBlock) -> Self {
        Self::Pq(Arc::new(block))
    }
}

impl From<heze::SignedBeaconBlock> for AnySignedBlock {
    fn from(block: heze::SignedBeaconBlock) -> Self {
        Self::Heze(Arc::new(block))
    }
}

impl From<BeaconState> for AnyState {
    fn from(state: BeaconState) -> Self {
        Self::Pq(Arc::new(state))
    }
}

impl From<heze::BeaconState> for AnyState {
    fn from(state: heze::BeaconState) -> Self {
        Self::Heze(Arc::new(state))
    }
}

impl From<ExecutionPayloadEnvelope> for AnyEnvelope {
    fn from(envelope: ExecutionPayloadEnvelope) -> Self {
        Self::Pq(Arc::new(envelope))
    }
}

impl From<heze::ExecutionPayloadEnvelope> for AnyEnvelope {
    fn from(envelope: heze::ExecutionPayloadEnvelope) -> Self {
        Self::Heze(Arc::new(envelope))
    }
}

impl AnyEnvelope {
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Heze(_) => ForkName::Heze,
            Self::Pq(_) => ForkName::Pq,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Heze(envelope) => ssz::encode(&**envelope)?,
            Self::Pq(envelope) => ssz::encode(&**envelope)?,
        })
    }

    /// Decode an envelope of `fork`.
    pub fn decode(fork: ForkName, bytes: &[u8]) -> Result<Self> {
        Ok(match fork {
            ForkName::Heze => Self::Heze(Arc::new(ssz::decode(bytes)?)),
            ForkName::Pq => Self::Pq(Arc::new(ssz::decode(bytes)?)),
        })
    }
    /// `envelope.payload.gas_limit`.
    pub fn gas_limit(&self) -> u64 {
        match self {
            Self::Heze(envelope) => envelope.payload.gas_limit,
            Self::Pq(envelope) => envelope.payload.gas_limit,
        }
    }

    pub fn pq(&self) -> Option<&Arc<ExecutionPayloadEnvelope>> {
        match self {
            Self::Pq(envelope) => Some(envelope),
            Self::Heze(_) => None,
        }
    }

    pub fn heze(&self) -> Option<&Arc<heze::ExecutionPayloadEnvelope>> {
        match self {
            Self::Heze(envelope) => Some(envelope),
            Self::Pq(_) => None,
        }
    }
}

impl AnySignedBlock {
    /// The block without its signature.
    pub fn message(&self) -> AnyBlock {
        match self {
            Self::Heze(block) => AnyBlock::Heze(Arc::new(block.message.clone())),
            Self::Pq(block) => AnyBlock::Pq(Arc::new(block.message.clone())),
        }
    }
}

impl AnyState {
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Heze(_) => ForkName::Heze,
            Self::Pq(_) => ForkName::Pq,
        }
    }

    pub fn slot(&self) -> Slot {
        match self {
            Self::Heze(state) => state.slot,
            Self::Pq(state) => state.slot,
        }
    }

    pub fn hash_tree_root(&self) -> Result<Root> {
        match self {
            Self::Heze(state) => heze_chain::hash_tree_root(&**state),
            Self::Pq(state) => pq_chain::hash_tree_root(&**state),
        }
    }

    /// The state's SSZ encoding. The fork is not in it.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Heze(state) => ssz::encode(&**state)?,
            Self::Pq(state) => ssz::encode(&**state)?,
        })
    }

    /// Decode a state of `fork`.
    pub fn decode(fork: ForkName, bytes: &[u8]) -> Result<Self> {
        Ok(match fork {
            ForkName::Heze => Self::Heze(Arc::new(ssz::decode(bytes)?)),
            ForkName::Pq => Self::Pq(Arc::new(ssz::decode(bytes)?)),
        })
    }

    /// `state.current_justified_checkpoint`.
    pub fn current_justified_checkpoint(&self) -> verity_types::Checkpoint {
        match self {
            Self::Heze(state) => state.current_justified_checkpoint.clone(),
            Self::Pq(state) => state.current_justified_checkpoint.clone(),
        }
    }

    /// `state.finalized_checkpoint`.
    pub fn finalized_checkpoint(&self) -> verity_types::Checkpoint {
        match self {
            Self::Heze(state) => state.finalized_checkpoint.clone(),
            Self::Pq(state) => state.finalized_checkpoint.clone(),
        }
    }

    /// `get_randao_mix(state, get_current_epoch(state))`.
    pub fn current_randao_mix(&self) -> Result<verity_types::Bytes32> {
        match self {
            Self::Heze(state) => {
                heze_chain::get_randao_mix(state, heze_chain::get_current_epoch(state))
            }
            Self::Pq(state) => pq_chain::get_randao_mix(state, pq_chain::get_current_epoch(state)),
        }
    }

    /// `state.genesis_time`.
    pub fn genesis_time(&self) -> u64 {
        match self {
            Self::Heze(state) => state.genesis_time,
            Self::Pq(state) => state.genesis_time,
        }
    }

    /// `state.genesis_validators_root`.
    pub fn genesis_validators_root(&self) -> Root {
        match self {
            Self::Heze(state) => state.genesis_validators_root,
            Self::Pq(state) => state.genesis_validators_root,
        }
    }

    /// The PQ state, of a chain that is past the fork.
    pub fn pq(&self) -> Option<&Arc<BeaconState>> {
        match self {
            Self::Pq(state) => Some(state),
            Self::Heze(_) => None,
        }
    }

    /// The Heze state, of a chain that is before the fork.
    pub fn heze(&self) -> Option<&Arc<heze::BeaconState>> {
        match self {
            Self::Heze(state) => Some(state),
            Self::Pq(_) => None,
        }
    }
}

impl AnySignedBlock {
    pub fn fork(&self) -> ForkName {
        match self {
            Self::Heze(_) => ForkName::Heze,
            Self::Pq(_) => ForkName::Pq,
        }
    }

    pub fn slot(&self) -> Slot {
        match self {
            Self::Heze(block) => block.message.slot,
            Self::Pq(block) => block.message.slot,
        }
    }

    pub fn parent_root(&self) -> Root {
        match self {
            Self::Heze(block) => block.message.parent_root,
            Self::Pq(block) => block.message.parent_root,
        }
    }

    pub fn state_root(&self) -> Root {
        match self {
            Self::Heze(block) => block.message.state_root,
            Self::Pq(block) => block.message.state_root,
        }
    }

    /// `hash_tree_root(signed_block.message)`.
    pub fn root(&self) -> Result<Root> {
        match self {
            Self::Heze(block) => heze_chain::hash_tree_root(&block.message),
            Self::Pq(block) => pq_chain::hash_tree_root(&block.message),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Heze(block) => ssz::encode(&**block)?,
            Self::Pq(block) => ssz::encode(&**block)?,
        })
    }

    /// Decode a block of `fork`: the fork of the fork digest it arrived under, or of the slot
    /// it is stored at.
    pub fn decode(fork: ForkName, bytes: &[u8]) -> Result<Self> {
        Ok(match fork {
            ForkName::Heze => Self::Heze(Arc::new(ssz::decode(bytes)?)),
            ForkName::Pq => Self::Pq(Arc::new(ssz::decode(bytes)?)),
        })
    }
}

/// `process_slots(state, slot)`, with the upgrade where `fork.md` puts it.
pub fn process_slots(ctx: Context<'_>, state: &mut AnyState, slot: Slot) -> Result<()> {
    ensure!(state.slot() < slot);
    if let AnyState::Heze(heze_state) = state {
        let fork_slot = ctx.config.pq_fork_epoch.saturating_mul(SLOTS_PER_EPOCH);
        if slot < fork_slot {
            return heze_chain::process_slots(ctx, Arc::make_mut(heze_state), slot);
        }
        // A state at or past the fork slot that is still Heze's is not a state of this chain.
        ensure!(heze_state.slot < fork_slot);
        let heze_state = Arc::make_mut(heze_state);
        heze_chain::process_slots(ctx, heze_state, fork_slot)?;
        let pre = core::mem::take(heze_state);
        *state = AnyState::Pq(Arc::new(pq_chain::upgrade_to_pq(ctx, pre)?));
        if slot == fork_slot {
            return Ok(());
        }
    }
    match state {
        AnyState::Pq(pq_state) => pq_chain::process_slots(ctx, Arc::make_mut(pq_state), slot),
        AnyState::Heze(_) => Err(Error::Assert("the state is upgraded at the fork slot")),
    }
}

/// `state_transition(state, signed_block, validate_result)` of the fork `signed_block` is of.
/// A block whose fork is not its slot's is refused.
pub fn state_transition(
    ctx: Context<'_>,
    state: &mut AnyState,
    signed_block: &AnySignedBlock,
    validate_result: bool,
) -> Result<()> {
    ensure!(signed_block.fork() == fork_at_slot(ctx, signed_block.slot()));
    // Process slots (including those with no blocks) since block
    process_slots(ctx, state, signed_block.slot())?;
    match (state, signed_block) {
        (AnyState::Heze(state), AnySignedBlock::Heze(signed_block)) => {
            let state = Arc::make_mut(state);
            let block = &signed_block.message;
            if validate_result {
                ensure!(heze_chain::verify_block_signature(
                    ctx,
                    state,
                    signed_block
                )?);
            }
            heze_chain::process_block(ctx, state, block)?;
            if validate_result {
                ensure!(block.state_root == heze_chain::hash_tree_root(state)?);
            }
            Ok(())
        }
        (AnyState::Pq(state), AnySignedBlock::Pq(signed_block)) => {
            let state = Arc::make_mut(state);
            let block = &signed_block.message;
            if validate_result {
                ensure!(pq_chain::verify_block_signature(ctx, state, signed_block)?);
            }
            pq_chain::process_block(ctx, state, block)?;
            if validate_result {
                ensure!(block.state_root == pq_chain::hash_tree_root(state)?);
            }
            Ok(())
        }
        _ => Err(Error::Assert("the block is of the fork of its slot")),
    }
}

/// Heze's execution requests in PQ's container, which adds fields to it: what a PQ block
/// carries as `parent_execution_requests` when its parent's payload is from before the
/// upgrade.
pub fn post_fork_execution_requests(
    requests: &heze::ExecutionRequests,
) -> verity_types::ExecutionRequests {
    use verity_types::ExecutionRequests;
    ExecutionRequests {
        deposits: requests.deposits.clone(),
        withdrawals: requests.withdrawals.clone(),
        consolidations: requests.consolidations.clone(),
        builder_deposits: requests.builder_deposits.clone(),
        builder_exits: requests.builder_exits.clone(),
        validator_pq_registrations: requests.validator_pq_registrations.clone(),
        builder_pq_registrations: requests.builder_pq_registrations.clone(),
        ..ExecutionRequests::default()
    }
}

/// PQ's execution requests in Heze's container; `None` when they hold a request Heze has
/// no field for.
pub fn pre_fork_execution_requests(
    requests: &verity_types::ExecutionRequests,
) -> Option<heze::ExecutionRequests> {
    let pre = heze::ExecutionRequests {
        deposits: requests.deposits.clone(),
        withdrawals: requests.withdrawals.clone(),
        consolidations: requests.consolidations.clone(),
        builder_deposits: requests.builder_deposits.clone(),
        builder_exits: requests.builder_exits.clone(),
        validator_pq_registrations: requests.validator_pq_registrations.clone(),
        builder_pq_registrations: requests.builder_pq_registrations.clone(),
    };
    (post_fork_execution_requests(&pre) == *requests).then_some(pre)
}

/// A value of the fork's type, for a caller that holds only bytes and a fork.
pub fn decode_as<T: Ssz>(bytes: &[u8]) -> Result<T> {
    Ok(ssz::decode(bytes)?)
}

/// The justified and the finalized checkpoint of `state` after
/// `process_justification_and_finalization`, on a copy: what `compute_pulled_up_tip` reads.
/// The function is the one of the state's own fork.
pub fn pulled_up_checkpoints(
    state: &AnyState,
) -> Result<(verity_types::Checkpoint, verity_types::Checkpoint)> {
    let mut state = state.clone();
    match &mut state {
        AnyState::Heze(state) => {
            heze_chain::process_justification_and_finalization(Arc::make_mut(state))?
        }
        AnyState::Pq(state) => {
            pq_chain::process_justification_and_finalization(Arc::make_mut(state))?
        }
    }
    Ok((
        state.current_justified_checkpoint(),
        state.finalized_checkpoint(),
    ))
}

/// The beacon committees of `slot` under `state`, by the functions of the state's own fork:
/// what `is_head_weak` walks.
pub fn beacon_committees_at_slot(state: &AnyState, slot: Slot) -> Result<Vec<Vec<ValidatorIndex>>> {
    let epoch = slot / SLOTS_PER_EPOCH;
    let mut committees = Vec::new();
    match state {
        AnyState::Heze(state) => {
            for index in 0..heze_chain::get_committee_count_per_slot(state, epoch)? {
                committees.push(heze_chain::get_beacon_committee(state, slot, index)?);
            }
        }
        AnyState::Pq(state) => {
            for index in 0..pq_chain::get_committee_count_per_slot(state, epoch)? {
                committees.push(pq_chain::get_beacon_committee(state, slot, index)?);
            }
        }
    }
    Ok(committees)
}
