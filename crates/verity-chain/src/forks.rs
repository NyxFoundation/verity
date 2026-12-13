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

use verity_types::{
    BeaconState, Epoch, Root, SignedBeaconBlock, Slot, heze,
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
    Heze(Box<heze::BeaconState>),
    Pq(Box<BeaconState>),
}

/// A `SignedBeaconBlock` of either fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnySignedBlock {
    Heze(Box<heze::SignedBeaconBlock>),
    Pq(Box<SignedBeaconBlock>),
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

    /// The state's SSZ encoding. The fork is not in it: [`AnyState::decode`] takes it from
    /// the slot the caller knows.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Heze(state) => ssz::encode(&**state)?,
            Self::Pq(state) => ssz::encode(&**state)?,
        })
    }

    /// Decode a state that is at `slot`.
    pub fn decode(ctx: Context<'_>, slot: Slot, bytes: &[u8]) -> Result<Self> {
        Ok(match fork_at_slot(ctx, slot) {
            ForkName::Heze => Self::Heze(Box::new(ssz::decode(bytes)?)),
            ForkName::Pq => Self::Pq(Box::new(ssz::decode(bytes)?)),
        })
    }

    /// The PQ state, of a chain that is past the fork.
    pub fn pq(&self) -> Option<&BeaconState> {
        match self {
            Self::Pq(state) => Some(state),
            Self::Heze(_) => None,
        }
    }

    /// The Heze state, of a chain that is before the fork.
    pub fn heze(&self) -> Option<&heze::BeaconState> {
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
            ForkName::Heze => Self::Heze(Box::new(ssz::decode(bytes)?)),
            ForkName::Pq => Self::Pq(Box::new(ssz::decode(bytes)?)),
        })
    }
}

/// `process_slots(state, slot)`, with the upgrade where `fork.md` puts it.
pub fn process_slots(ctx: Context<'_>, state: &mut AnyState, slot: Slot) -> Result<()> {
    ensure!(state.slot() < slot);
    if let AnyState::Heze(heze_state) = state {
        let fork_slot = ctx
            .config
            .pq_fork_epoch
            .checked_mul(SLOTS_PER_EPOCH)
            .unwrap_or(u64::MAX);
        if slot < fork_slot {
            return heze_chain::process_slots(ctx, heze_state, slot);
        }
        // A state at or past the fork slot that is still Heze's is not a state of this chain.
        ensure!(heze_state.slot < fork_slot);
        heze_chain::process_slots(ctx, heze_state, fork_slot)?;
        let pre = core::mem::take(&mut **heze_state);
        *state = AnyState::Pq(Box::new(pq_chain::upgrade_to_pq(ctx, pre)?));
        if slot == fork_slot {
            return Ok(());
        }
    }
    match state {
        AnyState::Pq(pq_state) => pq_chain::process_slots(ctx, pq_state, slot),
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
                ensure!(block.state_root == heze_chain::hash_tree_root(&**state)?);
            }
            Ok(())
        }
        (AnyState::Pq(state), AnySignedBlock::Pq(signed_block)) => {
            let block = &signed_block.message;
            if validate_result {
                ensure!(pq_chain::verify_block_signature(ctx, state, signed_block)?);
            }
            pq_chain::process_block(ctx, state, block)?;
            if validate_result {
                ensure!(block.state_root == pq_chain::hash_tree_root(&**state)?);
            }
            Ok(())
        }
        _ => Err(Error::Assert("the block is of the fork of its slot")),
    }
}

/// A value of the fork's type, for a caller that holds only bytes and a fork.
pub fn decode_as<T: Ssz>(bytes: &[u8]) -> Result<T> {
    Ok(ssz::decode(bytes)?)
}
