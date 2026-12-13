//! The fork choice `Store`, and what both forks' functions over it share.
//!
//! One store serves a chain on both sides of the PQ fork: the specification keeps the
//! blocks and states from before the upgrade as they are (`fork-choice.md`, "Pre-upgrade
//! blocks and checkpoints keep their pre-upgrade states"), so a block, a state and a payload
//! are held as a value of either fork.

use std::collections::{BTreeMap, BTreeSet};

use verity_types::{
    Checkpoint, DataColumnSidecar, Epoch, PayloadStatus, Root, Slot, ValidatorIndex,
};

use crate::{
    error::{Error, Result},
    forks::{AnyBlock, AnyEnvelope, AnyState},
};

/// `ForkChoiceNode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForkChoiceNode {
    pub root: Root,
    pub payload_status: PayloadStatus,
}

/// `LatestMessage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatestMessage {
    pub slot: Slot,
    pub root: Root,
    pub payload_present: bool,
}

/// `Store`. A checkpoint is keyed `(epoch, root)`.
#[derive(Clone, Debug)]
pub struct Store {
    pub time_ms: u64,
    pub genesis_time_ms: u64,
    pub justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    pub unrealized_justified_checkpoint: Checkpoint,
    pub unrealized_finalized_checkpoint: Checkpoint,
    pub proposer_boost_root: Root,
    pub equivocating_indices: BTreeSet<ValidatorIndex>,
    pub blocks: BTreeMap<Root, AnyBlock>,
    pub block_states: BTreeMap<Root, AnyState>,
    pub block_timeliness: BTreeMap<Root, [bool; 2]>,
    pub checkpoint_states: BTreeMap<(Epoch, Root), AnyState>,
    pub latest_messages: BTreeMap<ValidatorIndex, LatestMessage>,
    pub unrealized_justifications: BTreeMap<Root, Checkpoint>,
    pub payloads: BTreeMap<Root, AnyEnvelope>,
    pub payload_timeliness_vote: BTreeMap<Root, Vec<Option<bool>>>,
    pub payload_data_availability_vote: BTreeMap<Root, Vec<Option<bool>>>,
}

/// What `on_execution_payload_envelope` takes from outside the fork choice.
#[derive(Clone, Copy, Debug)]
pub struct PayloadInputs<'a> {
    /// `retrieve_column_sidecars_and_kzg_commitments`: the sidecars to sample, or `None`
    /// when they are not available. The commitments are the block's own.
    pub column_sidecars: Option<&'a [DataColumnSidecar]>,
    /// `execution_engine.verify_and_notify_new_payload` for this payload.
    pub execution_valid: bool,
}

pub(crate) fn key(checkpoint: &Checkpoint) -> (Epoch, Root) {
    (checkpoint.epoch, checkpoint.root)
}

pub(crate) fn block<'a>(store: &'a Store, root: &Root) -> Result<&'a AnyBlock> {
    store.blocks.get(root).ok_or(Error::Index)
}

pub(crate) const ZERO_ROOT: Root = Root::ZERO;

/// `store.block_states[root].copy()`, then `process_slots` to `slot` if it is behind: the
/// state `store_target_checkpoint_state` keeps. The upgrade is inside `process_slots`, so a
/// block from before the fork gives a state after it.
pub(crate) fn advanced_block_state(
    ctx: crate::Context<'_>,
    store: &Store,
    root: &Root,
    slot: Slot,
) -> Result<AnyState> {
    let mut state = store.block_states.get(root).ok_or(Error::Index)?.clone();
    if state.slot() < slot {
        crate::forks::process_slots(ctx, &mut state, slot)?;
    }
    Ok(state)
}
