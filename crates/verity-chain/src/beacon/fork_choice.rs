//! Gloas fork choice: LMD-GHOST over (block, payload status) nodes.
//!
//! Transcribed from `specs/gloas/fork-choice.md` at `v1.7.0`, with the handlers it
//! inherits from `specs/phase0/fork-choice.md`. A Gloas block is three nodes — `PENDING`,
//! then `EMPTY` or `FULL` — because the chain can build on a block with or without its
//! payload, and attesters vote on which.
//!
//! # What a validator needs of it, and has
//!
//! - **Time.** [`Store::on_tick`] moves the store's slot; a block's timeliness is recorded
//!   against it, the proposer boost expires with it, and unrealized checkpoints are
//!   realized at an epoch's first slot.
//! - **Proposer boost**, withheld from a weak parent with an early equivocation
//!   (`should_apply_proposer_boost`).
//! - **Unrealized justification and the viability filter** (`compute_pulled_up_tip`,
//!   `filter_node_tree`).
//! - **PTC votes**, from blocks and from gossip, and with them `should_extend_payload` and
//!   [`Store::should_build_on_full`].
//! - **Votes from gossip** ([`Store::on_attestation`]), counted from the slot after theirs.
//! - **Equivocating indices**, from the attester slashings blocks carry.
//! - **Execution validity**, asked of an [`ExecutionEngine`]. A payload the engine could
//!   not judge is admitted *optimistically*, and a chain that rests on one is reported as
//!   such ([`Store::is_optimistic`]): it may be followed and must not be voted for.
//!
//! # What it still omits
//!
//! - **`get_proposer_head`**: proposer re-orgs are optional and not attempted; a proposer
//!   builds on `get_head`.
//! - **Data availability** is the caller's gate, not this store's: `on_execution_payload_envelope`
//!   is called only once `is_data_available` holds (`super::das`), which is the queue the
//!   specification allows in place of its assertion.
//! - **Checkpoint states.** Weights are read from the justified *block's* state, not that
//!   state advanced to its epoch's first slot.
//!
//! The store keeps one state per unfinalized block and recomputes weights by walking
//! ancestors, which is exact and devnet-sized; the proto-array arrives with the storage
//! port.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use verity_types::beacon::{
    Attestation, AttestationData, AttesterSlashing, BeaconState, Checkpoint, Epoch,
    ExecutionPayloadEnvelope, ExecutionRequests, PayloadAttestationData, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, XmssSignature,
};
use verity_types::{Bytes32, Slot, ZERO_HASH};

use super::advanced::Advanced;
use super::block::{
    attesting_indices, is_valid_indexed_attestation, payload_attesting_indices,
    verify_execution_payload_envelope,
};
use super::epoch::process_justification_and_finalization;
use super::helpers::{self, Committees, PTC_SIZE, SLOTS_PER_EPOCH, at};
use super::proposers::EpochProposers;
use super::validator::proposer_at;
use super::{
    Bls, ChainConfig, Invalid, apply_block, check_known_proposer, check_proposer, ensure,
    process_slots, xmss,
};

/// `on_block`: the parent is not in the store. A node that sees this fetches the gap.
pub const UNKNOWN_PARENT: Invalid = Invalid("the block's parent is unknown");
/// `on_block`: the block builds on its parent's payload, which has not been verified here.
/// A node that sees this fetches the parent's envelope.
pub const PARENT_PAYLOAD_UNVERIFIED: Invalid =
    Invalid("the block builds on a parent payload that has not been verified");
/// `on_execution_payload_envelope`: the envelope's block is not in the store.
pub const UNKNOWN_BLOCK: Invalid = Invalid("the envelope's block is unknown");
/// `on_execution_payload_envelope`: the execution engine found the payload invalid.
pub const PAYLOAD_INVALID: Invalid = Invalid("the execution engine rejected the payload");

/// `PROPOSER_SCORE_BOOST`, a percentage of one slot's committee weight.
const PROPOSER_SCORE_BOOST: u64 = 40;
/// `REORG_HEAD_WEIGHT_THRESHOLD`, likewise.
const REORG_HEAD_WEIGHT_THRESHOLD: u64 = 20;
/// `PAYLOAD_TIMELY_THRESHOLD` and `DATA_AVAILABILITY_TIMELY_THRESHOLD`: half the PTC.
const PTC_THRESHOLD: usize = 256;
/// `ATTESTATION_DUE_BPS_GLOAS`, in basis points of a slot.
pub const ATTESTATION_DUE_BPS: u64 = 2500;
/// `PAYLOAD_DUE_BPS`.
pub const PAYLOAD_DUE_BPS: u64 = 5000;
/// `PAYLOAD_ATTESTATION_DUE_BPS`.
pub const PAYLOAD_ATTESTATION_DUE_BPS: u64 = 7500;

/// What an execution engine says of a payload (`verify_and_notify_new_payload`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadVerdict {
    /// Executed and valid.
    Valid,
    /// Executed and invalid: the envelope is rejected.
    Invalid,
    /// Not judged — the engine is syncing, unreachable, or absent. The payload is admitted
    /// optimistically.
    Unknown,
}

/// The execution engine, as the capability fork choice asks. Like [`Bls`], it is passed
/// in so that this crate links no client of anything.
pub trait ExecutionEngine {
    /// Asks the engine to execute `envelope`'s payload. `versioned_hashes` are those of the
    /// blob commitments the block's bid made.
    fn new_payload(
        &self,
        envelope: &ExecutionPayloadEnvelope,
        versioned_hashes: &[Bytes32],
    ) -> PayloadVerdict;
}

/// No engine: every payload is admitted optimistically. What a node that only follows
/// passes.
#[derive(Debug, Clone, Copy)]
pub struct NoEngine;

impl ExecutionEngine for NoEngine {
    fn new_payload(&self, _: &ExecutionPayloadEnvelope, _: &[Bytes32]) -> PayloadVerdict {
        PayloadVerdict::Unknown
    }
}

/// A node's payload status. The order is the specification's numbering, which the head
/// tiebreak compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PayloadStatus {
    /// The chain continues without this block's payload.
    Empty = 0,
    /// The chain continues with it.
    Full = 1,
    /// The block itself, before either.
    Pending = 2,
}

/// `ForkChoiceNode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Node {
    root: Bytes32,
    status: PayloadStatus,
}

/// `LatestMessage`.
#[derive(Debug, Clone, Copy)]
struct LatestMessage {
    slot: Slot,
    root: Bytes32,
    payload_present: bool,
}

/// What the store knows of a block's payload (`store.payloads[root]`).
#[derive(Debug, Clone)]
enum Payload {
    /// No envelope has been verified.
    Unseen,
    /// The anchor's: trusted with the checkpoint, its envelope never seen.
    Trusted,
    /// Verified, with the requests the next block must repeat when it builds on it.
    Verified {
        /// Boxed: the request lists of the later forks make it several hundred bytes.
        requests: Box<ExecutionRequests>,
        /// The envelope arrived before `PAYLOAD_DUE_BPS` of its own slot.
        timely: bool,
        /// The engine did not judge it.
        optimistic: bool,
    },
}

/// What the store keeps per block.
#[derive(Debug, Clone)]
struct BlockEntry {
    slot: Slot,
    parent_root: Bytes32,
    proposer_index: u64,
    /// `block.body.signed_execution_payload_bid.message.block_hash`.
    block_hash: Bytes32,
    /// `…message.parent_block_hash`.
    parent_block_hash: Bytes32,
    /// `store.block_states[root]`.
    state: BeaconState,
    payload: Payload,
    /// `store.block_timeliness[root]`: before the attestation deadline, before the PTC's.
    timeliness: [bool; 2],
    /// `store.unrealized_justifications[root]`.
    unrealized_justified: Checkpoint,
    /// `store.payload_timeliness_vote[root]` and `payload_data_availability_vote[root]`,
    /// by PTC position: `(payload_present, blob_data_available)`.
    ptc_votes: Vec<Option<(bool, bool)>>,
}

impl BlockEntry {
    const fn payload_verified(&self) -> bool {
        !matches!(self.payload, Payload::Unseen)
    }
}

/// The head `get_head` chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The head block's root.
    pub root: Bytes32,
    /// Its slot.
    pub slot: Slot,
    /// Whether the head is the block with its payload, without it, or undecided.
    pub payload_status: PayloadStatus,
}

/// The three block hashes `engine_forkchoiceUpdated` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionHead {
    /// The execution block the head node ends in.
    pub head: Bytes32,
    /// The justified block's parent payload: the newest execution block a justified
    /// beacon block is known to rest on.
    pub safe: Bytes32,
    /// `finalized_block_bid.parent_block_hash`.
    pub finalized: Bytes32,
}

/// An envelope that [`Store::verify_execution_payload_envelope`] held to its block: the one
/// kind that may be admitted, and that is worth keeping for its data.
#[derive(Debug, Clone)]
pub struct VerifiedEnvelope(Arc<SignedExecutionPayloadEnvelope>);

impl VerifiedEnvelope {
    /// The root of the block whose payload this is.
    #[must_use]
    pub fn block_root(&self) -> Bytes32 {
        self.0.message.beacon_block_root
    }

    /// The envelope as it was signed.
    #[must_use]
    pub fn signed(&self) -> Arc<SignedExecutionPayloadEnvelope> {
        Arc::clone(&self.0)
    }
}

/// `Store`.
#[derive(Debug)]
pub struct Store {
    /// `get_current_slot(store)`.
    current_slot: Slot,
    justified: Checkpoint,
    finalized: Checkpoint,
    unrealized_justified: Checkpoint,
    unrealized_finalized: Checkpoint,
    proposer_boost_root: Bytes32,
    equivocating: HashSet<u64>,
    blocks: HashMap<Bytes32, BlockEntry>,
    latest_messages: HashMap<u64, LatestMessage>,
    /// Votes for the current slot, which count from the next (`validate_on_attestation`'s
    /// last assertion, as a queue instead of a rejection).
    queued_messages: Vec<(u64, LatestMessage)>,
    /// `store.checkpoint_states`, for the targets no block's own state can speak for: a
    /// target more than an epoch past the block it names ([`Store::target_state`]).
    checkpoint_states: HashMap<Checkpoint, BeaconState>,
    /// The states of the slots around the current one ([`Store::advanced`]).
    advanced: Advanced,
    /// The proposers of an epoch that a block's own state does not know, by the block and the
    /// epoch ([`Store::remember_proposers`]).
    proposers: HashMap<(Bytes32, Epoch), EpochProposers>,
}

impl Store {
    /// `get_forkchoice_store`, from a trusted finalized state.
    ///
    /// The anchor block is the one the state names as latest. It is trusted whole —
    /// including whichever of its payload outcomes the chain went on to build on, since
    /// nothing local can verify an envelope against a state that has moved past its block.
    #[must_use]
    pub fn new(anchor_state: BeaconState) -> Self {
        let mut header = anchor_state.latest_block_header;
        if header.state_root == ZERO_HASH {
            header.state_root = helpers::root(&anchor_state);
        }
        let root = helpers::root(&header);
        let checkpoint = Checkpoint {
            epoch: helpers::current_epoch(&anchor_state),
            root,
        };
        let entry = BlockEntry {
            slot: header.slot,
            parent_root: header.parent_root,
            proposer_index: header.proposer_index.0,
            block_hash: anchor_state.latest_execution_payload_bid.block_hash,
            parent_block_hash: anchor_state.latest_execution_payload_bid.parent_block_hash,
            payload: Payload::Trusted,
            timeliness: [true, true],
            unrealized_justified: checkpoint,
            ptc_votes: vec![None; at(PTC_SIZE)],
            state: anchor_state,
        };
        Self {
            current_slot: entry.state.slot,
            justified: checkpoint,
            finalized: checkpoint,
            unrealized_justified: checkpoint,
            unrealized_finalized: checkpoint,
            proposer_boost_root: ZERO_HASH,
            equivocating: HashSet::new(),
            blocks: HashMap::from([(root, entry)]),
            latest_messages: HashMap::new(),
            queued_messages: Vec::new(),
            checkpoint_states: HashMap::new(),
            advanced: Advanced::default(),
            proposers: HashMap::new(),
        }
    }

    /// `store.finalized_checkpoint`.
    #[must_use]
    pub const fn finalized(&self) -> Checkpoint {
        self.finalized
    }

    /// `store.justified_checkpoint`.
    #[must_use]
    pub const fn justified(&self) -> Checkpoint {
        self.justified
    }

    /// `get_current_slot(store)`.
    #[must_use]
    pub const fn current_slot(&self) -> Slot {
        self.current_slot
    }

    /// `store.proposer_boost_root`.
    #[must_use]
    pub const fn proposer_boost_root(&self) -> Bytes32 {
        self.proposer_boost_root
    }

    /// `store.payload_timeliness_vote[root]` and `store.payload_data_availability_vote[root]`
    /// together, by PTC position: `(payload_present, blob_data_available)`, `None` where
    /// that member has not voted.
    #[must_use]
    pub fn ptc_votes(&self, root: &Bytes32) -> Option<&[Option<(bool, bool)>]> {
        self.blocks
            .get(root)
            .map(|entry| entry.ptc_votes.as_slice())
    }

    /// Whether the block is in the store.
    #[must_use]
    pub fn contains(&self, root: &Bytes32) -> bool {
        self.blocks.contains_key(root)
    }

    /// `is_payload_verified`.
    #[must_use]
    pub fn is_payload_verified(&self, root: &Bytes32) -> bool {
        self.blocks
            .get(root)
            .is_some_and(BlockEntry::payload_verified)
    }

    /// The slot of a block in the store.
    #[must_use]
    pub fn slot_of(&self, root: &Bytes32) -> Option<Slot> {
        self.blocks.get(root).map(|entry| entry.slot)
    }

    /// `store.block_states[root]`.
    #[must_use]
    pub fn state(&self, root: &Bytes32) -> Option<&BeaconState> {
        self.blocks.get(root).map(|entry| &entry.state)
    }

    /// `store.payloads[root].execution_requests`: what a block building on this block's
    /// payload must carry. `None` when no envelope was verified here — the anchor's
    /// included, which was trusted and never seen.
    #[must_use]
    pub fn payload_requests(&self, root: &Bytes32) -> Option<&ExecutionRequests> {
        match &self.blocks.get(root)?.payload {
            Payload::Verified { requests, .. } => Some(requests),
            Payload::Unseen | Payload::Trusted => None,
        }
    }

    /// Whether the block's envelope was verified here and was seen before `PAYLOAD_DUE_BPS`
    /// of its slot: what a PTC member reports as `payload_present`.
    #[must_use]
    pub fn is_payload_timely(&self, root: &Bytes32) -> bool {
        matches!(
            self.blocks.get(root).map(|entry| &entry.payload),
            Some(Payload::Verified { timely: true, .. })
        )
    }

    /// Whether the block's payload is held: its envelope was verified here, or it came
    /// trusted with the anchor.
    #[must_use]
    pub fn has_payload(&self, root: &Bytes32) -> bool {
        self.blocks
            .get(root)
            .is_some_and(BlockEntry::payload_verified)
    }

    /// Whether the block's payload was verified here and an engine judged it valid (the
    /// anchor's, trusted with the checkpoint, counts): what gossip requires before a vote
    /// for the payload, or the payload itself, is passed on.
    #[must_use]
    pub fn is_payload_judged(&self, root: &Bytes32) -> bool {
        matches!(
            self.blocks.get(root).map(|entry| &entry.payload),
            Some(
                Payload::Trusted
                    | Payload::Verified {
                        optimistic: false,
                        ..
                    }
            )
        )
    }

    /// The gas limit of the execution block `block_hash`, looked for among the payloads of
    /// `root` and its ancestors: what a bid's gas limit is measured against.
    #[must_use]
    pub fn gas_limit_of(&self, mut root: Bytes32, block_hash: &Bytes32) -> Option<u64> {
        while let Some(entry) = self.blocks.get(&root) {
            if entry.block_hash == *block_hash {
                return Some(entry.state.latest_execution_payload_bid.gas_limit);
            }
            root = entry.parent_root;
        }
        None
    }

    /// `get_max_payload_gas_limit`: the highest gas limit the EIP-1559 rule allows the
    /// payload of `root`, given the payload of its closest full ancestor — and the block's
    /// own bid when no ancestor held is full. `None` when the block is not held.
    ///
    /// A payload's gas limit is its bid's (`verify_execution_payload_envelope`), so the
    /// parent's is read from its block's bid and its envelope need not have been seen.
    #[must_use]
    pub fn max_payload_gas_limit(&self, root: &Bytes32) -> Option<u64> {
        let mut entry = self.blocks.get(root)?;
        let own = entry.state.latest_execution_payload_bid.gas_limit;
        while let Some(parent) = self.blocks.get(&entry.parent_root) {
            if entry.parent_block_hash == parent.block_hash {
                let limit = parent.state.latest_execution_payload_bid.gas_limit;
                return Some(limit + (limit / 1024).saturating_sub(1));
            }
            entry = parent;
        }
        Some(own)
    }

    /// `is_bid_compatible_with_head`, less the branch that re-orgs a late head: this node
    /// never builds on its head's parent (no `get_proposer_head`), so a bid that does is not
    /// one it would take.
    #[must_use]
    pub fn is_bid_compatible_with_head(
        &self,
        parent_block_root: &Bytes32,
        parent_block_hash: &Bytes32,
        slot: Slot,
    ) -> bool {
        let head = self.head();
        let Some(entry) = self.blocks.get(&head.root) else {
            return false;
        };
        if *parent_block_root != head.root {
            return false;
        }
        if self.should_build_on_full(&head, slot) {
            *parent_block_hash == entry.block_hash
        } else {
            *parent_block_hash == entry.parent_block_hash
        }
    }

    /// `is_valid_dependent_root`: whether `root` is, or could become, the latest block at
    /// or before `dependent_slot` on some branch.
    #[must_use]
    pub fn is_valid_dependent_root(&self, root: &Bytes32, dependent_slot: Slot) -> bool {
        *root == self.head().root
            || self
                .blocks
                .values()
                .any(|block| block.parent_root == *root && block.slot > dependent_slot)
    }

    /// The canonical chain's blocks at or after `from`, oldest first: what a by-range
    /// request is answered from.
    #[must_use]
    pub fn canonical_roots(&self, from: Slot) -> Vec<(Slot, Bytes32)> {
        let mut roots = Vec::new();
        let mut root = self.head().root;
        while let Some(entry) = self.blocks.get(&root) {
            if entry.slot < from {
                break;
            }
            roots.push((entry.slot, root));
            root = entry.parent_root;
        }
        roots.reverse();
        roots
    }

    /// The canonical chain's blocks at or after `from` whose payload the chain went on
    /// with, oldest first: what an envelope by-range request is answered from. A payload
    /// is part of the chain when the next block built on it, and the head's when
    /// `get_head` chose the block with it (`ExecutionPayloadEnvelopesByRange`).
    #[must_use]
    pub fn canonical_payloads(&self, from: Slot) -> Vec<(Slot, Bytes32)> {
        let head = self.head();
        let mut roots = Vec::new();
        let mut root = head.root;
        // The execution block the chain's next block rests on; nothing is above the head.
        let mut built_on = None;
        while let Some(entry) = self.blocks.get(&root) {
            if entry.slot < from {
                break;
            }
            let full = match built_on {
                Some(hash) => entry.block_hash == hash,
                None => head.payload_status == PayloadStatus::Full,
            };
            if full {
                roots.push((entry.slot, root));
            }
            built_on = Some(entry.parent_block_hash);
            root = entry.parent_root;
        }
        roots.reverse();
        roots
    }

    /// How many blocks the store holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Never: the store always holds its finalized block.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// `on_tick`, at slot granularity: a new slot ends the proposer boost and lets the
    /// votes cast for earlier slots count; a new epoch realizes the unrealized checkpoints.
    /// A slot that is not ahead changes nothing — the wall clock may step back, the store
    /// does not.
    pub fn on_tick(&mut self, slot: Slot) {
        if slot <= self.current_slot {
            return;
        }
        let new_epoch = helpers::epoch_at(slot) > helpers::epoch_at(self.current_slot);
        self.current_slot = slot;
        self.advanced.prune(slot);
        self.proposer_boost_root = ZERO_HASH;
        if new_epoch {
            self.update_checkpoints(self.unrealized_justified, self.unrealized_finalized);
        }
        let queued = core::mem::take(&mut self.queued_messages);
        let (due, later): (Vec<_>, Vec<_>) = queued
            .into_iter()
            .partition(|(_, message)| message.slot < slot);
        self.queued_messages = later;
        self.update_latest_messages(due);
    }

    /// `get_parent_payload_status`: `None` when the parent is not held.
    fn parent_status(&self, entry: &BlockEntry) -> Option<PayloadStatus> {
        let parent = self.blocks.get(&entry.parent_root)?;
        Some(if entry.parent_block_hash == parent.block_hash {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        })
    }

    /// `get_ancestor`: `None` when the walk leaves the store.
    fn ancestor(&self, mut node: Node, slot: Slot) -> Option<Node> {
        loop {
            let entry = self.blocks.get(&node.root)?;
            if entry.slot <= slot {
                return Some(node);
            }
            node = Node {
                root: entry.parent_root,
                status: self.parent_status(entry)?,
            };
        }
    }

    /// `is_ancestor`.
    fn is_ancestor(&self, node: Node, ancestor: Node) -> bool {
        let Some(ancestor_slot) = self.slot_of(&ancestor.root) else {
            return false;
        };
        self.ancestor(node, ancestor_slot).is_some_and(|found| {
            found.root == ancestor.root
                && (found.status == ancestor.status || ancestor.status == PayloadStatus::Pending)
        })
    }

    /// `get_checkpoint_block`.
    pub(super) fn checkpoint_block(&self, root: Bytes32, epoch: u64) -> Option<Bytes32> {
        let node = Node {
            root,
            status: PayloadStatus::Pending,
        };
        self.ancestor(node, helpers::start_slot(epoch))
            .map(|ancestor| ancestor.root)
    }

    /// `get_shuffling_dependent_root`.
    #[must_use]
    pub fn shuffling_dependent_root(&self, root: Bytes32, epoch: u64) -> Option<Bytes32> {
        let lookahead_start =
            helpers::start_slot(epoch.saturating_sub(helpers::MIN_SEED_LOOKAHEAD));
        let node = Node {
            root,
            status: PayloadStatus::Pending,
        };
        self.ancestor(node, Slot(lookahead_start.0.saturating_sub(1)))
            .map(|ancestor| ancestor.root)
    }

    /// `update_checkpoints`. A checkpoint whose block is not held — one from before the
    /// anchor — cannot become the root of the head walk, and is left alone.
    fn update_checkpoints(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        if justified.epoch > self.justified.epoch && self.blocks.contains_key(&justified.root) {
            self.justified = justified;
        }
        if finalized.epoch > self.finalized.epoch && self.blocks.contains_key(&finalized.root) {
            self.finalized = finalized;
            self.prune();
        }
    }

    /// What [`Store::on_block`] refuses a block for before it reaches the state the block
    /// builds on, its proposer and signature included as far as they can be told.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] naming the check that failed.
    pub fn check_block(
        &self,
        config: &ChainConfig,
        bls: &impl Bls,
        signed_block: &SignedBeaconBlock,
    ) -> Result<(), Invalid> {
        let block = &signed_block.message;
        let parent = self.blocks.get(&block.parent_root).ok_or(UNKNOWN_PARENT)?;
        let bid = &block.body.signed_execution_payload_bid.message;
        if bid.parent_block_hash == parent.block_hash && !parent.payload_verified() {
            return Err(PARENT_PAYLOAD_UNVERIFIED);
        }
        ensure!(
            self.current_slot >= block.slot,
            "the block is from a future slot"
        );
        ensure!(
            block.slot > helpers::start_slot(self.finalized.epoch),
            "the block is not after the finalized checkpoint"
        );
        ensure!(
            self.checkpoint_block(block.parent_root, self.finalized.epoch)
                == Some(self.finalized.root),
            "the block does not descend from the finalized checkpoint"
        );

        match self
            .proposers
            .get(&(block.parent_root, helpers::epoch_at(block.slot)))
        {
            Some(proposers) => check_known_proposer(bls, proposers, signed_block),
            None => check_proposer(config, bls, &parent.state, signed_block),
        }
    }

    /// Whether reaching the state that a block at `slot` on `parent_root` builds on crosses an
    /// epoch, which takes a second at 45,000 validators. Not when a state kept is past it, nor
    /// for a parent that is not held.
    #[must_use]
    pub fn crosses_an_epoch(&self, parent_root: Bytes32, slot: Slot) -> bool {
        self.to_advance(parent_root, slot)
            .is_some_and(|from| helpers::current_epoch(from) < helpers::epoch_at(slot))
    }

    /// Notes who proposes in the epoch of `state`, the one `root`'s block leaves taken through
    /// empty slots, when the block's own state does not tell. From then on a block that is not
    /// the proposer's is refused without that state.
    pub fn remember_proposers(&mut self, config: &ChainConfig, root: Bytes32, state: &BeaconState) {
        let epoch = helpers::current_epoch(state);
        let Some(block) = self.blocks.get(&root) else {
            return;
        };
        let told = proposer_at(&block.state, state.slot).is_some()
            && !config.upgrades_by(&block.state, epoch);
        if !told && let Ok(proposers) = EpochProposers::of(state, epoch) {
            self.proposers.insert((root, epoch), proposers);
        }
    }

    #[cfg(test)]
    pub(super) fn remembers_proposers(&self) -> bool {
        !self.proposers.is_empty()
    }

    /// `on_block`: runs the state transition on the parent's state and, if it holds,
    /// admits the block and the votes it carries. Returns the block's root.
    ///
    /// `time_into_slot_ms` is how far into the store's current slot the block arrived; it
    /// decides the block's timeliness, and with it the proposer boost.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the block cannot be admitted: unknown parent, a full parent whose
    /// payload has not been verified, a block from the future or not descending from the
    /// finalized checkpoint, or an invalid transition.
    pub fn on_block(
        &mut self,
        config: &ChainConfig,
        bls: &impl Bls,
        signed_block: &SignedBeaconBlock,
        time_into_slot_ms: u64,
    ) -> Result<Bytes32, Invalid> {
        let block = &signed_block.message;
        let root = helpers::root(block);
        if self.blocks.contains_key(&root) {
            return Ok(root);
        }
        self.check_block(config, bls, signed_block)?;
        let parent = self.blocks.get(&block.parent_root).ok_or(UNKNOWN_PARENT)?;
        let bid = &block.body.signed_execution_payload_bid.message;
        // Read and not kept: a peer may send blocks for any slot, on any block held.
        let (parent_root, slot) = (block.parent_root, block.slot);
        let ready = self
            .advanced
            .reach(config, bls, parent_root, &parent.state, slot)?;
        let mut state = Arc::unwrap_or_clone(ready);
        apply_block(config, bls, &mut state, signed_block)?;

        // `compute_pulled_up_tip`, on a copy: what this block's chain will justify and
        // finalize at the next epoch boundary.
        let mut pulled_up = state.clone();
        let (unrealized_justified, unrealized_finalized) =
            match process_justification_and_finalization(&mut pulled_up) {
                Ok(()) => (
                    pulled_up.current_justified_checkpoint,
                    pulled_up.finalized_checkpoint,
                ),
                Err(_) => (
                    state.current_justified_checkpoint,
                    state.finalized_checkpoint,
                ),
            };
        drop(pulled_up);

        let head_before = self.head().root;
        let justified = state.current_justified_checkpoint;
        let finalized = state.finalized_checkpoint;
        // `record_block_timeliness`.
        let is_current_slot = self.current_slot == block.slot;
        let before = |bps: u64| {
            is_current_slot && time_into_slot_ms < config.slot_duration_ms * bps / 10_000
        };
        let timeliness = [
            before(ATTESTATION_DUE_BPS),
            before(PAYLOAD_ATTESTATION_DUE_BPS),
        ];
        self.blocks.insert(
            root,
            BlockEntry {
                slot: block.slot,
                parent_root: block.parent_root,
                proposer_index: block.proposer_index.0,
                block_hash: bid.block_hash,
                parent_block_hash: bid.parent_block_hash,
                state,
                payload: Payload::Unseen,
                timeliness,
                unrealized_justified,
                ptc_votes: vec![None; at(PTC_SIZE)],
            },
        );
        // [Modified in PQ:EIP8530] `notify_ptc_messages` is removed: a block carries no
        // payload attestation.
        if !signed_block.message.body.is_pq() {
            self.notify_ptc_messages(signed_block, root);
        }
        self.record_block_votes(config, signed_block, root);
        for slashing in &signed_block.message.body.attester_slashings {
            self.record_attester_slashing(slashing);
        }

        // `update_proposer_boost_root`.
        let epoch = helpers::epoch_at(self.current_slot);
        if timeliness[0]
            && self.proposer_boost_root == ZERO_HASH
            && self.shuffling_dependent_root(head_before, epoch)
                == self.shuffling_dependent_root(root, epoch)
        {
            self.proposer_boost_root = root;
        }

        self.update_checkpoints(justified, finalized);
        // The rest of `compute_pulled_up_tip`.
        if unrealized_justified.epoch > self.unrealized_justified.epoch {
            self.unrealized_justified = unrealized_justified;
        }
        if unrealized_finalized.epoch > self.unrealized_finalized.epoch {
            self.unrealized_finalized = unrealized_finalized;
        }
        if helpers::epoch_at(block.slot) < epoch {
            self.update_checkpoints(unrealized_justified, unrealized_finalized);
        }
        Ok(root)
    }

    /// `notify_ptc_messages`: the payload attestations a block carries are its proposer's
    /// record of the PTC's votes on the parent.
    fn notify_ptc_messages(&mut self, signed_block: &SignedBeaconBlock, root: Bytes32) {
        let Some(entry) = self.blocks.get(&root) else {
            return;
        };
        let mut votes: Vec<(u64, PayloadAttestationData)> = Vec::new();
        for attestation in &signed_block.message.body.payload_attestations {
            if let Ok(indices) = payload_attesting_indices(&entry.state, attestation) {
                votes.extend(indices.into_iter().map(|index| (index, attestation.data)));
            }
        }
        for (validator_index, data) in votes {
            let _ = self.record_ptc_vote(validator_index, &data);
        }
    }

    /// The body of `on_payload_attestation_message` both sources share: the vote is placed
    /// at every position the validator holds in the block's PTC.
    fn record_ptc_vote(
        &mut self,
        validator_index: u64,
        data: &PayloadAttestationData,
    ) -> Result<(), Invalid> {
        let entry = self
            .blocks
            .get_mut(&data.beacon_block_root)
            .ok_or(Invalid("the payload attestation's block is unknown"))?;
        // A PTC vote only speaks for the block of its own slot.
        if data.slot != entry.slot {
            return Ok(());
        }
        let positions: Vec<usize> = helpers::ptc(&entry.state, data.slot)?
            .iter()
            .enumerate()
            .filter(|(_, member)| member.0 == validator_index)
            .map(|(position, _)| position)
            .collect();
        ensure!(
            !positions.is_empty(),
            "the payload attester is not in the PTC"
        );
        for position in positions {
            entry.ptc_votes[position] = Some((data.payload_present, data.blob_data_available));
        }
        Ok(())
    }

    /// `on_payload_attestation_message` for a message from the wire: it must be for the
    /// current slot and carry its validator's signature.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the block is unknown, the slot is not the current one, the
    /// validator is not in the PTC, or the signature does not verify.
    pub fn on_payload_attestation_message(
        &mut self,
        bls: &impl Bls,
        validator_index: u64,
        data: &PayloadAttestationData,
        signature: &[u8; 96],
        xmss_signature: Option<&XmssSignature>,
    ) -> Result<(), Invalid> {
        let entry = self
            .blocks
            .get(&data.beacon_block_root)
            .ok_or(Invalid("the payload attestation's block is unknown"))?;
        // A PTC vote only speaks for the block of its own slot: any other is dropped,
        // not refused.
        if data.slot != entry.slot {
            return Ok(());
        }
        ensure!(
            data.slot == self.current_slot,
            "the payload attestation is not for the current slot"
        );
        let pubkey = helpers::validator(&entry.state, validator_index)?.pubkey;
        let domain = helpers::domain(
            &entry.state,
            helpers::DOMAIN_PTC_ATTESTER,
            helpers::epoch_at(data.slot),
        );
        ensure!(
            xmss::verify(
                bls,
                &entry.state,
                &pubkey,
                &helpers::signing_root(data, domain),
                signature,
                xmss_signature
            ),
            "the payload attestation's signature is invalid"
        );
        self.record_ptc_vote(validator_index, data)
    }

    /// `on_attester_slashing` for a slashing from the wire: both attestations must be
    /// validly signed, judged against the justified block's state.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the two attestations are not slashable or either is not valid.
    pub fn on_attester_slashing(
        &mut self,
        bls: &impl Bls,
        slashing: &AttesterSlashing,
    ) -> Result<(), Invalid> {
        let state = &self
            .blocks
            .get(&self.justified.root)
            .ok_or(Invalid("the justified block is not in the store"))?
            .state;
        for attestation in [&slashing.attestation_1, &slashing.attestation_2] {
            let indices: Vec<u64> = attestation
                .attesting_indices
                .iter()
                .map(|index| index.0)
                .collect();
            ensure!(
                is_valid_indexed_attestation(
                    bls,
                    state,
                    &indices,
                    &attestation.data,
                    &attestation.signature,
                    attestation.proof.as_deref()
                ),
                "a slashing's attestation is not valid"
            );
        }
        ensure!(
            self.record_attester_slashing(slashing),
            "the slashing's attestations are not slashable"
        );
        Ok(())
    }

    /// The body of `on_attester_slashing`, which is all of it for a slashing a valid block
    /// carried: its signatures were checked by the transition. Returns whether the two
    /// attestations were slashable.
    fn record_attester_slashing(&mut self, slashing: &AttesterSlashing) -> bool {
        let (first, second) = (&slashing.attestation_1, &slashing.attestation_2);
        // `is_slashable_attestation_data`.
        let double =
            first.data != second.data && first.data.target.epoch == second.data.target.epoch;
        let surround = first.data.source.epoch < second.data.source.epoch
            && second.data.target.epoch < first.data.target.epoch;
        if !(double || surround) {
            return false;
        }
        let others: HashSet<u64> = second
            .attesting_indices
            .iter()
            .map(|index| index.0)
            .collect();
        self.equivocating.extend(
            first
                .attesting_indices
                .iter()
                .map(|index| index.0)
                .filter(|index| others.contains(index)),
        );
        true
    }

    /// The attestations a block carries move latest messages (`on_attestation` with
    /// `is_from_block`). One this store cannot place is skipped — the block that carried it
    /// has already been found valid.
    fn record_block_votes(
        &mut self,
        config: &ChainConfig,
        signed_block: &SignedBeaconBlock,
        root: Bytes32,
    ) {
        let body = &signed_block.message.body;
        let Some(entry) = self.blocks.get(&root) else {
            return;
        };

        let mut committees: Vec<Committees> = Vec::with_capacity(2);
        let mut messages: Vec<(u64, LatestMessage)> = Vec::new();
        for attestation in &body.attestations {
            let data = &attestation.data;
            if !self.is_vote_placeable(data.beacon_block_root, data.slot, data.index, data.target) {
                continue;
            }
            let epoch = data.target.epoch;
            // [New in PQ:EIP8530] The block's proof covers its attestations against the
            // block's own committees: one counts only if the target has the same
            // shuffling, or its votes would go to members who did not sign it.
            if entry.state.is_pq()
                && self.shuffling_dependent_root(root, epoch)
                    != self.shuffling_dependent_root(data.target.root, epoch)
            {
                continue;
            }
            if !committees.iter().any(|known| known.epoch == epoch) {
                committees.push(Committees::new(config, &entry.state, epoch));
            }
            let Some(known) = committees.iter().find(|known| known.epoch == epoch) else {
                continue;
            };
            let Ok(attesters) = attesting_indices(known, attestation) else {
                continue;
            };
            let message = LatestMessage {
                slot: data.slot,
                root: data.beacon_block_root,
                payload_present: data.index == 1,
            };
            messages.extend(attesters.into_iter().map(|index| (index, message)));
        }
        self.update_latest_messages(messages);
    }

    /// `update_latest_messages`.
    fn update_latest_messages(&mut self, messages: Vec<(u64, LatestMessage)>) {
        for (index, message) in messages {
            if self.equivocating.contains(&index) {
                continue;
            }
            let newer = self
                .latest_messages
                .get(&index)
                .is_none_or(|known| message.slot > known.slot);
            if newer {
                self.latest_messages.insert(index, message);
            }
        }
    }

    /// `validate_on_attestation`, less its timing assertions.
    fn is_vote_placeable(
        &self,
        block_root: Bytes32,
        slot: Slot,
        index: u64,
        target: Checkpoint,
    ) -> bool {
        let Some(block) = self.blocks.get(&block_root) else {
            return false;
        };
        self.blocks.contains_key(&target.root)
            && target.epoch == helpers::epoch_at(slot)
            && block.slot <= slot
            && index <= 1
            && (block.slot != slot || index == 0)
            && (index == 0 || block.payload_verified())
            && self.checkpoint_block(block_root, target.epoch) == Some(target.root)
    }

    /// The state an attestation's committees and keys are read from, once the attestation
    /// is known to fit the store: `validate_on_attestation`, then
    /// `store_target_checkpoint_state`.
    ///
    /// While the attested block is within an epoch of the target, that is the block's own
    /// state — it already knows the target epoch's shuffling, and nothing is copied. Past
    /// that (a chain with an epoch of empty slots) it is the target's checkpoint state:
    /// the target block's state advanced to the first slot of the target epoch, computed
    /// once and kept while the target can still be voted for.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the attestation is not for the current or previous epoch, is from
    /// a future slot, or cannot be placed in the store — all of it before any state is
    /// advanced, so that what a message can make this node compute is bounded by the
    /// blocks it holds.
    pub fn target_state(
        &mut self,
        config: &ChainConfig,
        bls: &impl Bls,
        data: &AttestationData,
    ) -> Result<&BeaconState, Invalid> {
        let target = data.target;
        let current_epoch = helpers::epoch_at(self.current_slot);
        ensure!(
            target.epoch == current_epoch || target.epoch + 1 == current_epoch,
            "the attestation is not for the current or previous epoch"
        );
        ensure!(
            data.slot <= self.current_slot,
            "the attestation is from a future slot"
        );
        ensure!(
            self.is_vote_placeable(data.beacon_block_root, data.slot, data.index, target),
            "the attestation does not fit the store"
        );
        let block = &self.blocks[&data.beacon_block_root].state;
        if helpers::current_epoch(block) + 1 >= target.epoch {
            return Ok(&self.blocks[&data.beacon_block_root].state);
        }
        if !self.checkpoint_states.contains_key(&target) {
            let mut state = self.blocks[&target.root].state.clone();
            let start = helpers::start_slot(target.epoch);
            if state.slot < start {
                process_slots(config, bls, &mut state, start)?;
            }
            // Only the current and the previous epoch can be voted for.
            self.checkpoint_states
                .retain(|kept, _| kept.epoch + 1 >= current_epoch);
            self.checkpoint_states.insert(target, state);
        }
        Ok(&self.checkpoint_states[&target])
    }

    /// `process_slots` of the state that `root`'s block leaves, up to `slot`. Kept until
    /// `slot` is over, for whoever asks next: a caller must not let a peer choose the two
    /// freely.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the block is not held, or is not before `slot`.
    pub fn advanced(
        &mut self,
        config: &ChainConfig,
        bls: &impl Bls,
        root: Bytes32,
        slot: Slot,
    ) -> Result<Arc<BeaconState>, Invalid> {
        let block = self.blocks.get(&root).ok_or(UNKNOWN_BLOCK)?;
        let state = self.advanced.reach(config, bls, root, &block.state, slot)?;
        if slot >= self.current_slot {
            self.advanced.keep(root, Arc::clone(&state));
        }
        Ok(state)
    }

    /// Where [`Store::advanced`] would start from, for a caller that advances the state
    /// elsewhere and hands it in with [`Store::keep_advanced`]. `None` when there is
    /// nothing to do: it is kept already, or the block is not held or not before `slot`.
    #[must_use]
    pub fn to_advance(&self, root: Bytes32, slot: Slot) -> Option<&BeaconState> {
        let block = self.blocks.get(&root)?;
        let needed = block.state.slot < slot && !self.advanced.holds(root, slot);
        needed.then(|| self.advanced.nearest(root, &block.state, slot))
    }

    /// Takes the state that `root`'s block leaves, advanced by `process_slots`: until the slot
    /// after its own is over, or until the next slot begins when that has passed.
    pub fn keep_advanced(&mut self, root: Bytes32, state: BeaconState) {
        if self.blocks.contains_key(&root) {
            self.advanced.keep(root, Arc::new(state));
        }
    }

    /// `on_attestation` for an attestation from the wire. Returns its attesters. The vote
    /// counts from the slot after its own.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the attestation cannot be placed in the store, is not for the
    /// current or previous epoch, or its signature does not verify.
    pub fn on_attestation(
        &mut self,
        config: &ChainConfig,
        bls: &impl Bls,
        attestation: &Attestation,
    ) -> Result<Vec<u64>, Invalid> {
        let data = &attestation.data;
        let state = self.target_state(config, bls, data)?;
        let committees = Committees::new(config, state, data.target.epoch);
        let attesters = attesting_indices(&committees, attestation)?;
        // [Modified in PQ:EIP8530] An attestation carries no signature: gossip validation
        // has checked the vote's own, or the aggregate's proof.
        ensure!(
            state.is_pq()
                || is_valid_indexed_attestation(
                    bls,
                    state,
                    &attesters,
                    data,
                    &attestation.signature,
                    None
                ),
            "the attestation's signature is invalid"
        );
        let message = LatestMessage {
            slot: data.slot,
            root: data.beacon_block_root,
            payload_present: data.index == 1,
        };
        let messages: Vec<_> = attesters.iter().map(|index| (*index, message)).collect();
        if data.slot < self.current_slot {
            self.update_latest_messages(messages);
        } else {
            self.queued_messages.extend(messages);
        }
        Ok(attesters)
    }

    /// The first half of `on_execution_payload_envelope`: holds the envelope to its block
    /// and its bid, signature included. It asks neither for the payload's data nor the
    /// engine, so gossip can pass the envelope on before either is known.
    ///
    /// # Errors
    ///
    /// [`UNKNOWN_BLOCK`], or the [`Invalid`] naming why this is not the payload the block
    /// committed to.
    pub fn verify_execution_payload_envelope(
        &self,
        config: &ChainConfig,
        bls: &impl Bls,
        signed_envelope: SignedExecutionPayloadEnvelope,
    ) -> Result<VerifiedEnvelope, Invalid> {
        let entry = self
            .blocks
            .get(&signed_envelope.message.beacon_block_root)
            .ok_or(UNKNOWN_BLOCK)?;
        // The anchor's payload is trusted with the checkpoint: its block's state has
        // moved past the block, and no envelope can be held to it.
        if !matches!(entry.payload, Payload::Trusted) {
            verify_execution_payload_envelope(config, bls, &entry.state, &signed_envelope)?;
        }
        Ok(VerifiedEnvelope(Arc::new(signed_envelope)))
    }

    /// The second half of `on_execution_payload_envelope`: puts the payload to the engine
    /// and admits it. Its data is the caller's to have found available first
    /// (`super::das`). `timely` says the envelope was seen before `PAYLOAD_DUE_BPS` of its
    /// block's slot.
    ///
    /// # Errors
    ///
    /// [`UNKNOWN_BLOCK`] when the block was dropped since the envelope was verified, or
    /// [`PAYLOAD_INVALID`].
    pub fn on_execution_payload_envelope(
        &mut self,
        engine: &impl ExecutionEngine,
        VerifiedEnvelope(signed_envelope): &VerifiedEnvelope,
        timely: bool,
    ) -> Result<(), Invalid> {
        let envelope = &signed_envelope.message;
        let entry = self
            .blocks
            .get_mut(&envelope.beacon_block_root)
            .ok_or(UNKNOWN_BLOCK)?;
        // A second copy changes nothing, and neither does one for the anchor.
        if entry.payload_verified() {
            return Ok(());
        }
        let versioned_hashes: Vec<Bytes32> = entry
            .state
            .latest_execution_payload_bid
            .blob_kzg_commitments
            .iter()
            .map(|commitment| {
                // `kzg_commitment_to_versioned_hash`.
                let mut hash = helpers::sha256(&[commitment]);
                hash[0] = 0x01;
                hash
            })
            .collect();
        let optimistic = match engine.new_payload(envelope, &versioned_hashes) {
            PayloadVerdict::Valid => false,
            PayloadVerdict::Unknown => true,
            PayloadVerdict::Invalid => return Err(PAYLOAD_INVALID),
        };
        entry.payload = Payload::Verified {
            requests: Box::new(envelope.execution_requests.clone()),
            timely,
            optimistic,
        };
        Ok(())
    }

    /// Whether the chain ending in `head` rests on a payload the engine did not judge. Such
    /// a head may be followed; it must not be attested to or built on.
    #[must_use]
    pub fn is_optimistic(&self, head: &Head) -> bool {
        let mut node = Node {
            root: head.root,
            status: head.payload_status,
        };
        while let Some(entry) = self.blocks.get(&node.root) {
            if node.status == PayloadStatus::Full
                && matches!(
                    entry.payload,
                    Payload::Verified {
                        optimistic: true,
                        ..
                    }
                )
            {
                return true;
            }
            let Some(status) = self.parent_status(entry) else {
                break;
            };
            node = Node {
                root: entry.parent_root,
                status,
            };
        }
        false
    }

    /// The engine judged the execution block `head` ends in valid, and with it every
    /// ancestor: nothing on that chain is optimistic any longer.
    pub fn on_valid_execution_head(&mut self, head: &Head) {
        let mut root = head.root;
        while let Some(entry) = self.blocks.get_mut(&root) {
            if let Payload::Verified { optimistic, .. } = &mut entry.payload {
                *optimistic = false;
            }
            root = entry.parent_root;
        }
    }

    /// What `engine_forkchoiceUpdated` is told for `head`. `None` when the head is not in
    /// the store.
    #[must_use]
    pub fn execution_head(&self, head: &Head) -> Option<ExecutionHead> {
        let entry = self.blocks.get(&head.root)?;
        let parent_hash = |root: &Bytes32| {
            self.blocks
                .get(root)
                .map_or(ZERO_HASH, |entry| entry.parent_block_hash)
        };
        Some(ExecutionHead {
            head: if head.payload_status == PayloadStatus::Full {
                entry.block_hash
            } else {
                entry.parent_block_hash
            },
            safe: parent_hash(&self.justified.root),
            finalized: parent_hash(&self.finalized.root),
        })
    }

    /// Drops every block that does not descend from the finalized checkpoint, and the
    /// votes for them.
    fn prune(&mut self) {
        let finalized = self.finalized;
        let keep: HashSet<Bytes32> = self
            .blocks
            .keys()
            .filter(|root| self.checkpoint_block(**root, finalized.epoch) == Some(finalized.root))
            .copied()
            .collect();
        self.blocks.retain(|root, _| keep.contains(root));
        let blocks = &self.blocks;
        self.latest_messages
            .retain(|_, message| blocks.contains_key(&message.root));
        self.queued_messages
            .retain(|(_, message)| blocks.contains_key(&message.root));
        self.checkpoint_states
            .retain(|target, _| blocks.contains_key(&target.root));
        self.proposers
            .retain(|(root, _), _| blocks.contains_key(root));
    }

    /// `is_previous_slot_payload_decision`.
    fn is_previous_slot_payload_decision(&self, node: Node) -> bool {
        node.status != PayloadStatus::Pending
            && self.slot_of(&node.root).map(|slot| slot.0 + 1) == Some(self.current_slot.0)
    }

    /// `payload_timeliness` (`data_availability == false`) and `payload_data_availability`
    /// (`true`): whether more than half the PTC voted `expected`. A payload not verified
    /// here is neither timely nor available, whatever the PTC says.
    fn ptc_view(&self, root: &Bytes32, data_availability: bool, expected: bool) -> bool {
        let Some(entry) = self.blocks.get(root) else {
            return !expected;
        };
        if !entry.payload_verified() {
            return !expected;
        }
        let matching = entry
            .ptc_votes
            .iter()
            .flatten()
            .filter(|(present, available)| {
                (if data_availability {
                    *available
                } else {
                    *present
                }) == expected
            })
            .count();
        // [Modified in PQ:EIP8530] Half of `PTC_SIZE_PQ`.
        if entry.state.is_pq() {
            matching > verity_types::beacon::preset::PTC_SIZE_PQ / 2
        } else {
            matching > PTC_THRESHOLD
        }
    }

    /// `should_build_on_full`: whether the proposer of `slot` builds on `head` with its
    /// payload.
    #[must_use]
    pub fn should_build_on_full(&self, head: &Head, slot: Slot) -> bool {
        if head.slot.0 + 1 != slot.0 {
            return head.payload_status == PayloadStatus::Full;
        }
        head.payload_status == PayloadStatus::Full
            && !self.ptc_view(&head.root, false, false)
            && !self.ptc_view(&head.root, true, false)
    }

    /// `should_extend_payload`.
    fn should_extend_payload(&self, root: &Bytes32) -> bool {
        if !self.is_payload_verified(root) {
            return false;
        }
        if self.ptc_view(root, false, true) && self.ptc_view(root, true, true) {
            return true;
        }
        let Some(boosted) = self.blocks.get(&self.proposer_boost_root) else {
            return true;
        };
        boosted.parent_root != *root || self.parent_status(boosted) == Some(PayloadStatus::Full)
    }

    /// `get_payload_status_tiebreaker`.
    fn tiebreaker(&self, node: Node) -> u8 {
        if !self.is_previous_slot_payload_decision(node) {
            return node.status as u8;
        }
        if node.status == PayloadStatus::Empty {
            1
        } else if self.should_extend_payload(&node.root) {
            2
        } else {
            0
        }
    }

    /// `get_supported_node`.
    fn supported_node(&self, message: &LatestMessage) -> Option<Node> {
        let block = self.blocks.get(&message.root)?;
        let status = if block.slot >= message.slot {
            PayloadStatus::Pending
        } else if message.payload_present {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        };
        Some(Node {
            root: message.root,
            status,
        })
    }

    /// `get_attestation_score`: the balance among `voters` whose vote supports `node`.
    fn attestation_score(&self, node: Node, voters: &[(Node, u64)]) -> u64 {
        voters
            .iter()
            .filter(|(supported, _)| self.is_ancestor(*supported, node))
            .map(|(_, balance)| *balance)
            .sum()
    }

    /// `should_apply_proposer_boost`, given the weight of one slot's committee in the
    /// justified state.
    fn should_apply_proposer_boost(&self, voters: &[(Node, u64)], committee_weight: u64) -> bool {
        let Some(block) = self.blocks.get(&self.proposer_boost_root) else {
            return false;
        };
        let Some(parent) = self.blocks.get(&block.parent_root) else {
            return true;
        };
        if parent.slot.0 + 1 < block.slot.0 {
            return true;
        }
        // `is_head_weak(parent)`: its support, with the equivocators of its slot's
        // committees counted for it.
        let parent_node = Node {
            root: block.parent_root,
            status: PayloadStatus::Pending,
        };
        let mut weight = self.attestation_score(parent_node, voters);
        if !self.equivocating.is_empty()
            && let Some(justified) = self.blocks.get(&self.justified.root)
        {
            weight += helpers::slot_attesters(&parent.state, parent.slot)
                .iter()
                .filter(|index| self.equivocating.contains(index))
                .filter_map(|index| justified.state.validators.get(at(*index)))
                .map(|validator| validator.effective_balance)
                .sum::<u64>();
        }
        if weight >= committee_weight * REORG_HEAD_WEIGHT_THRESHOLD / 100 {
            return true;
        }
        // A weak parent from the previous slot: boost only if its proposer did not
        // equivocate early.
        !self.blocks.iter().any(|(root, other)| {
            other.timeliness[1]
                && other.proposer_index == parent.proposer_index
                && other.slot.0 + 1 == block.slot.0
                && *root != block.parent_root
        })
    }

    /// `get_node_children`.
    fn children(&self, node: Node) -> Vec<Node> {
        if node.status == PayloadStatus::Pending {
            let mut children = vec![Node {
                root: node.root,
                status: PayloadStatus::Empty,
            }];
            // The anchor's payload was never seen, so by the specification's rule it has
            // no FULL node. A chain joined from a checkpoint may nonetheless build on
            // it, and nothing local can verify that envelope after the fact — so the
            // anchor has a FULL node exactly when a block in the store builds on one.
            let full = match self.blocks.get(&node.root).map(|entry| &entry.payload) {
                Some(Payload::Verified { .. }) => true,
                Some(Payload::Trusted) => self.blocks.values().any(|entry| {
                    entry.parent_root == node.root
                        && self.parent_status(entry) == Some(PayloadStatus::Full)
                }),
                Some(Payload::Unseen) | None => false,
            };
            if full {
                children.push(Node {
                    root: node.root,
                    status: PayloadStatus::Full,
                });
            }
            return children;
        }
        self.blocks
            .iter()
            .filter(|(_, entry)| {
                entry.parent_root == node.root && self.parent_status(entry) == Some(node.status)
            })
            .map(|(root, _)| Node {
                root: *root,
                status: PayloadStatus::Pending,
            })
            .collect()
    }

    /// `filter_node_tree`: collects into `viable` the nodes under `node` that lead to a
    /// leaf whose justified and finalized checkpoints agree with the store's.
    fn filter_node_tree(&self, node: Node, viable: &mut HashSet<Node>) -> bool {
        let children = self.children(node);
        if !children.is_empty() {
            let mut any = false;
            for child in children {
                any |= self.filter_node_tree(child, viable);
            }
            if any {
                viable.insert(node);
            }
            return any;
        }
        let Some(entry) = self.blocks.get(&node.root) else {
            return false;
        };
        let current_epoch = helpers::epoch_at(self.current_slot);
        // `get_voting_source`.
        let voting_source = if current_epoch > helpers::epoch_at(entry.slot) {
            entry.unrealized_justified
        } else {
            entry.state.current_justified_checkpoint
        };
        let correct_justified = self.justified.epoch == 0
            || voting_source.epoch == self.justified.epoch
            || voting_source.epoch + 2 >= current_epoch;
        let correct_finalized = self.finalized.epoch == 0
            || self.checkpoint_block(node.root, self.finalized.epoch) == Some(self.finalized.root);
        if correct_justified && correct_finalized {
            viable.insert(node);
            return true;
        }
        false
    }

    /// `get_head`.
    #[must_use]
    pub fn head(&self) -> Head {
        let justified_root = self.justified.root;
        let head_of = |node: Node| Head {
            root: node.root,
            slot: self.slot_of(&node.root).unwrap_or_default(),
            payload_status: node.status,
        };
        let mut head = Node {
            root: justified_root,
            status: PayloadStatus::Pending,
        };
        let mut viable = HashSet::new();
        if !self.filter_node_tree(head, &mut viable) {
            return head_of(Node {
                root: justified_root,
                status: PayloadStatus::Empty,
            });
        }

        // Who votes, for what, with how much, and what a slot's committee weighs: fixed
        // for the whole descent.
        let mut voters: Vec<(Node, u64)> = Vec::new();
        let mut committee_weight = 0;
        if let Some(justified) = self.blocks.get(&justified_root) {
            let state = &justified.state;
            let epoch = helpers::current_epoch(state);
            let mut total = 0u64;
            for (index, validator) in state.validators.iter().enumerate() {
                if !helpers::is_active(validator, epoch) {
                    continue;
                }
                // `calculate_committee_fraction` and `get_attestation_score` both leave
                // a slashed validator out; an equivocating one still counts towards the
                // committee's weight, and does not vote.
                if validator.slashed {
                    continue;
                }
                total += validator.effective_balance;
                let index = index as u64;
                if self.equivocating.contains(&index) {
                    continue;
                }
                if let Some(node) = self
                    .latest_messages
                    .get(&index)
                    .and_then(|message| self.supported_node(message))
                {
                    voters.push((node, validator.effective_balance));
                }
            }
            // `calculate_committee_fraction`'s committee weight.
            committee_weight = total.max(helpers::EFFECTIVE_BALANCE_INCREMENT) / SLOTS_PER_EPOCH;
        }
        // One entry per supported node: every score below walks the chain once per
        // entry, and validators outnumber the nodes they vote for.
        let mut by_node: HashMap<Node, u64> = HashMap::new();
        for (node, balance) in voters {
            *by_node.entry(node).or_default() += balance;
        }
        let voters: Vec<(Node, u64)> = by_node.into_iter().collect();
        let boost = self
            .should_apply_proposer_boost(&voters, committee_weight)
            .then(|| {
                let node = Node {
                    root: self.proposer_boost_root,
                    status: PayloadStatus::Pending,
                };
                (node, committee_weight * PROPOSER_SCORE_BOOST / 100)
            });
        // The chain under each supported node, by root: the status the chain has that
        // block in. `is_ancestor(supported, node)` is then one lookup — slots only fall
        // along a chain, so `get_ancestor` stops at `node`'s block exactly when the chain
        // holds it. Walked once here instead of once per node weighed: without finality
        // the descent is as long as the store, and so is every walk.
        let chains: Vec<(HashMap<Bytes32, PayloadStatus>, u64)> = voters
            .iter()
            .map(|(supported, balance)| {
                let mut chain = HashMap::new();
                let mut node = Some(*supported);
                while let Some(at) = node {
                    chain.insert(at.root, at.status);
                    node = self.blocks.get(&at.root).and_then(|entry| {
                        Some(Node {
                            root: entry.parent_root,
                            status: self.parent_status(entry)?,
                        })
                    });
                }
                (chain, *balance)
            })
            .collect();
        // `get_weight`, with `get_attestation_score` read from the chains.
        let weight = |node: Node| {
            if self.is_previous_slot_payload_decision(node) {
                return 0;
            }
            let boosted = boost
                .filter(|(boosted, _)| self.is_ancestor(*boosted, node))
                .map_or(0, |(_, score)| score);
            let score: u64 = chains
                .iter()
                .filter(|(chain, _)| {
                    chain.get(&node.root).is_some_and(|status| {
                        *status == node.status || node.status == PayloadStatus::Pending
                    })
                })
                .map(|(_, balance)| *balance)
                .sum();
            score + boosted
        };

        loop {
            let best = self
                .children(head)
                .into_iter()
                .filter(|child| viable.contains(child))
                .max_by_key(|child| (weight(*child), child.root, self.tiebreaker(*child)));
            match best {
                Some(child) => head = child,
                None => break,
            }
        }
        head_of(head)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use libssz_types::{ProgressiveList, SszBitvector, SszList};
    use verity_types::ValidatorIndex;
    use verity_types::beacon::{
        BeaconBlockHeader, Eth1Data, ExecutionPayloadBid, Fork, SyncCommittee, Validator,
    };

    use super::*;

    fn vector<T: Clone, V: TryFrom<Vec<T>>>(value: T, length: usize) -> V {
        V::try_from(vec![value; length])
            .ok()
            .expect("the length is the type's")
    }

    /// A state with `validators` active validators of 32 ETH and nothing else.
    pub(crate) fn state(validators: usize) -> BeaconState {
        let committee = || SyncCommittee {
            pubkeys: vector([0u8; 48], 512),
            aggregate_pubkey: [0u8; 48],
        };
        let validator = Validator {
            pubkey: [0u8; 48],
            withdrawal_credentials: [0u8; 32],
            effective_balance: 32_000_000_000,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: u64::MAX,
            withdrawable_epoch: u64::MAX,
            vrf_root: [0u8; 40],
        };
        BeaconState {
            validator_pq_registrations: None,
            builder_pq_registrations: None,
            genesis_time: 0,
            genesis_validators_root: [0u8; 32],
            slot: Slot(0),
            fork: Fork::default(),
            latest_block_header: BeaconBlockHeader::default(),
            block_roots: vector([0u8; 32], 8192),
            state_roots: vector([0u8; 32], 8192),
            historical_roots: SszList::new(),
            eth1_data: Eth1Data::default(),
            eth1_data_votes: SszList::new(),
            eth1_deposit_index: 0,
            validators: ProgressiveList::from(vec![validator; validators]),
            balances: ProgressiveList::from(vec![32_000_000_000; validators]),
            randao_mixes: vector([0u8; 32], 65_536),
            slashings: vector(0u64, 8192),
            previous_epoch_participation: ProgressiveList::from(vec![0u8; validators]),
            current_epoch_participation: ProgressiveList::from(vec![0u8; validators]),
            justification_bits: SszBitvector::new(),
            previous_justified_checkpoint: Checkpoint::default(),
            current_justified_checkpoint: Checkpoint::default(),
            finalized_checkpoint: Checkpoint::default(),
            inactivity_scores: ProgressiveList::from(vec![0u64; validators]),
            current_sync_committee: committee(),
            next_sync_committee: committee(),
            latest_block_hash: [0u8; 32],
            next_withdrawal_index: 0,
            next_withdrawal_validator_index: ValidatorIndex(0),
            historical_summaries: SszList::new(),
            deposit_requests_start_index: 0,
            deposit_balance_to_consume: 0,
            exit_balance_to_consume: 0,
            earliest_exit_epoch: 0,
            consolidation_balance_to_consume: 0,
            earliest_consolidation_epoch: 0,
            pending_deposits: ProgressiveList::new(),
            pending_partial_withdrawals: ProgressiveList::new(),
            pending_consolidations: ProgressiveList::new(),
            proposer_lookahead: vector(ValidatorIndex(0), 64),
            builders: ProgressiveList::new(),
            next_withdrawal_builder_index: 0,
            execution_payload_availability: SszBitvector::new(),
            builder_pending_payments: vector(Default::default(), 64),
            builder_pending_withdrawals: ProgressiveList::new(),
            latest_execution_payload_bid: ExecutionPayloadBid {
                parent_block_hash: [0u8; 32],
                parent_block_root: [0u8; 32],
                block_hash: [0xe0; 32],
                prev_randao: [0u8; 32],
                fee_recipient: [0u8; 20],
                gas_limit: 0,
                builder_index: 0,
                slot: Slot(0),
                value: 0,
                execution_payment: 0,
                blob_kzg_commitments: Default::default(),
                execution_requests_root: [0u8; 32],
            },
            payload_expected_withdrawals: Default::default(),
            ptc_window: vector(vector(ValidatorIndex(0), 512), 96),
            validator_preregistrations: None,
            builder_preregistrations: None,
            aggregation_committee_window: None,
        }
    }

    /// A store anchored at slot 0 with three validators, and the anchor's root.
    fn store() -> (Store, Bytes32) {
        let store = Store::new(state(3));
        let anchor = store.finalized().root;
        (store, anchor)
    }

    /// Adds a block at `slot` on `parent`, building on the parent's payload or not. Its own
    /// payload hash is its root, and its payload is verified when `payload` says so.
    fn add(store: &mut Store, root: u8, slot: u64, parent: Bytes32, on_full: bool, payload: bool) {
        let parent_hash = store.blocks[&parent].block_hash;
        let unrealized_justified = store.blocks[&parent].unrealized_justified;
        let state = store.blocks[&parent].state.clone();
        store.blocks.insert(
            [root; 32],
            BlockEntry {
                slot: Slot(slot),
                parent_root: parent,
                proposer_index: u64::from(root),
                block_hash: [root; 32],
                parent_block_hash: if on_full { parent_hash } else { [0xff; 32] },
                state,
                payload: if payload {
                    Payload::Verified {
                        requests: Box::new(requests()),
                        timely: true,
                        optimistic: false,
                    }
                } else {
                    Payload::Unseen
                },
                timeliness: [false, false],
                unrealized_justified,
                ptc_votes: vec![None; at(PTC_SIZE)],
            },
        );
    }

    /// Adds a block like [`add`]'s whose post-state `edit` has changed.
    pub(crate) fn add_with(
        store: &mut Store,
        root: u8,
        slot: u64,
        parent: Bytes32,
        edit: impl FnOnce(&mut BeaconState),
    ) {
        add(store, root, slot, parent, true, true);
        if let Some(entry) = store.blocks.get_mut(&[root; 32]) {
            edit(&mut entry.state);
        }
    }

    fn requests() -> ExecutionRequests {
        ExecutionRequests {
            validator_pq_registrations: None,
            builder_pq_registrations: None,
            validator_preregistrations: None,
            builder_preregistrations: None,
            voluntary_exits: None,
            deposits: ProgressiveList::new(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
            builder_deposits: Default::default(),
            builder_exits: Default::default(),
        }
    }

    /// The head as the store sees it at `slot`.
    fn head_at(store: &mut Store, slot: u64) -> Head {
        store.current_slot = Slot(slot);
        store.head()
    }

    fn vote(store: &mut Store, validator: u64, slot: u64, root: u8, payload_present: bool) {
        store.latest_messages.insert(
            validator,
            LatestMessage {
                slot: Slot(slot),
                root: [root; 32],
                payload_present,
            },
        );
    }

    #[test]
    fn should_follow_a_chain_through_the_payloads_its_blocks_built_on() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 2, [1; 32], true, false);

        let head = head_at(&mut store, 10);
        assert_eq!(head.root, [2; 32]);
        assert_eq!(head.slot, Slot(2));
        // Block 2's payload was never verified, so only its empty node exists.
        assert_eq!(head.payload_status, PayloadStatus::Empty);
    }

    #[test]
    fn should_prefer_the_branch_most_stake_last_voted_for() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 1, anchor, true, true);
        vote(&mut store, 0, 1, 1, false);
        vote(&mut store, 1, 1, 2, false);
        vote(&mut store, 2, 1, 2, false);
        assert_eq!(head_at(&mut store, 10).root, [2; 32]);

        // A later vote moves a validator's whole weight.
        vote(&mut store, 1, 2, 1, false);
        assert_eq!(head_at(&mut store, 10).root, [1; 32]);
    }

    #[test]
    fn should_choose_the_payload_status_attesters_signalled() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        // Votes cast after the block's slot say whether its payload was present.
        vote(&mut store, 0, 2, 1, false);
        vote(&mut store, 1, 2, 1, false);
        vote(&mut store, 2, 2, 1, true);
        assert_eq!(head_at(&mut store, 10).payload_status, PayloadStatus::Empty);

        vote(&mut store, 1, 3, 1, true);
        assert_eq!(head_at(&mut store, 10).payload_status, PayloadStatus::Full);
    }

    #[test]
    fn should_not_weigh_a_payload_decision_for_the_previous_slot() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        vote(&mut store, 0, 2, 1, false);
        // At slot 2 the decision about slot 1's payload is still open: votes do not count,
        // and a verified payload wins the tiebreak.
        assert_eq!(head_at(&mut store, 2).payload_status, PayloadStatus::Full);
        assert_eq!(head_at(&mut store, 3).payload_status, PayloadStatus::Empty);
    }

    #[test]
    fn should_only_offer_children_that_built_on_the_node_s_payload_status() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 2, [1; 32], false, false);
        // Everyone says block 1's payload was present, but the only child built on it
        // being absent: the head stays at block 1, full.
        for validator in 0..3 {
            vote(&mut store, validator, 3, 1, true);
        }
        let head = head_at(&mut store, 10);
        assert_eq!(
            (head.root, head.payload_status),
            ([1; 32], PayloadStatus::Full)
        );
    }

    #[test]
    fn should_name_only_the_payloads_the_canonical_chain_went_on_with() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        // Block 2's payload was revealed, and block 3 built on block 2 without it.
        add(&mut store, 2, 2, [1; 32], true, true);
        add(&mut store, 3, 3, [2; 32], false, true);
        vote(&mut store, 0, 4, 3, true);
        vote(&mut store, 1, 4, 3, true);

        let head = head_at(&mut store, 10);
        assert_eq!(head.root, [3; 32]);
        assert_eq!(head.payload_status, PayloadStatus::Full);
        assert_eq!(
            store.canonical_payloads(Slot(1)),
            vec![(Slot(1), [1; 32]), (Slot(3), [3; 32])]
        );
        assert_eq!(store.canonical_payloads(Slot(3)), vec![(Slot(3), [3; 32])]);
        assert_eq!(store.canonical_roots(Slot(2)).len(), 2);
    }

    #[test]
    fn should_drop_what_does_not_descend_from_the_finalized_block() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 32, anchor, true, true);
        add(&mut store, 2, 33, [1; 32], true, true);
        add(&mut store, 3, 31, anchor, true, true);
        vote(&mut store, 0, 33, 2, false);
        vote(&mut store, 1, 31, 3, false);

        store.finalized = Checkpoint {
            epoch: 1,
            root: [1; 32],
        };
        store.prune();

        assert!(store.contains(&[1; 32]) && store.contains(&[2; 32]));
        assert!(!store.contains(&[3; 32]) && !store.contains(&anchor));
        assert_eq!(store.latest_messages.len(), 1);
    }

    /// A block at `slot` on `parent` whose bid builds on execution block `parent_hash`.
    fn block(slot: u64, parent: Bytes32, parent_hash: Bytes32) -> SignedBeaconBlock {
        use verity_types::beacon::{
            BeaconBlock, BeaconBlockBody, SignedExecutionPayloadBid, SyncAggregate,
        };
        let mut bid = state(0).latest_execution_payload_bid;
        bid.parent_block_hash = parent_hash;
        SignedBeaconBlock {
            message: BeaconBlock {
                slot: Slot(slot),
                proposer_index: ValidatorIndex(0),
                parent_root: parent,
                state_root: [0u8; 32],
                body: BeaconBlockBody {
                    randao_reveal: [0u8; 96],
                    eth1_data: Eth1Data::default(),
                    graffiti: [0u8; 32],
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                    sync_aggregate: SyncAggregate {
                        sync_committee_bits: SszBitvector::new(),
                        sync_committee_signature: [0u8; 96],
                    },
                    bls_to_execution_changes: Default::default(),
                    signed_execution_payload_bid: SignedExecutionPayloadBid {
                        message: bid,
                        signature: [0u8; 96],
                        xmss_signature: None,
                    },
                    payload_attestations: Default::default(),
                    parent_execution_requests: requests(),
                    vrf_reveal: None,
                    proof: None,
                },
            },
            signature: [0u8; 96],
            xmss_signature: None,
        }
    }

    /// Rejects every signature: these tests stop before one is asked for, or at it.
    struct NoBls;

    impl Bls for NoBls {
        fn verify(&self, _: &[u8; 48], _: &[u8; 32], _: &[u8; 96]) -> bool {
            false
        }
        fn fast_aggregate_verify(&self, _: &[[u8; 48]], _: &[u8; 32], _: &[u8; 96]) -> bool {
            false
        }
        fn aggregate_pubkeys(&self, _: &[[u8; 48]]) -> Option<[u8; 48]> {
            None
        }
        fn aggregate_signatures(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }
    }

    #[test]
    fn should_name_what_to_fetch_when_a_block_does_not_link() {
        let (mut store, anchor) = store();
        let config = ChainConfig::default();
        add(&mut store, 1, 1, anchor, true, false);

        store.on_tick(Slot(1));
        let on_empty = block(2, [1; 32], [0xff; 32]);
        assert_eq!(
            store.on_block(&config, &NoBls, &on_empty, 0),
            Err(Invalid("the block is from a future slot"))
        );

        store.on_tick(Slot(10));
        let orphan = block(2, [7; 32], [0; 32]);
        assert_eq!(
            store.on_block(&config, &NoBls, &orphan, 0),
            Err(UNKNOWN_PARENT)
        );
        // Builds on block 1's payload, which was never verified here.
        let on_unseen_payload = block(2, [1; 32], [1; 32]);
        assert_eq!(
            store.on_block(&config, &NoBls, &on_unseen_payload, 0),
            Err(PARENT_PAYLOAD_UNVERIFIED)
        );
        // Builds on block 1 without its payload: admitted as far as the transition, which
        // refuses the signature.
        assert!(store.on_block(&config, &NoBls, &on_empty, 0).is_err());
        assert!(!store.contains(&helpers::root(&on_empty.message)));
    }

    #[test]
    fn should_boost_a_timely_block_until_the_slot_ends() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 1, anchor, true, true);
        // Nobody has voted: the tie goes to the greater root.
        assert_eq!(head_at(&mut store, 1).root, [2; 32]);

        // Block 1 was the slot's timely proposal: 40% of a committee's weight breaks the tie.
        store.proposer_boost_root = [1; 32];
        assert_eq!(store.head().root, [1; 32]);

        store.on_tick(Slot(2));
        assert_eq!(store.head().root, [2; 32]);
    }

    #[test]
    fn should_build_on_a_previous_slot_payload_unless_the_ptc_saw_it_late_or_unavailable() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        let full = Head {
            root: [1; 32],
            slot: Slot(1),
            payload_status: PayloadStatus::Full,
        };
        // No PTC vote yet: the verified payload is built on.
        assert!(store.should_build_on_full(&full, Slot(2)));
        // An older head follows its own status, whatever the PTC said.
        assert!(store.should_build_on_full(&full, Slot(5)));
        assert!(!store.should_build_on_full(
            &Head {
                payload_status: PayloadStatus::Empty,
                ..full
            },
            Slot(2)
        ));

        let votes = |present: bool, available: bool| {
            let mut votes = vec![None; at(PTC_SIZE)];
            for vote in votes.iter_mut().take(PTC_THRESHOLD + 1) {
                *vote = Some((present, available));
            }
            votes
        };
        let entry = store.blocks.get_mut(&[1; 32]).expect("block 1");
        entry.ptc_votes = votes(false, true);
        assert!(!store.should_build_on_full(&full, Slot(2)));
        let entry = store.blocks.get_mut(&[1; 32]).expect("block 1");
        entry.ptc_votes = votes(true, false);
        assert!(!store.should_build_on_full(&full, Slot(2)));
        let entry = store.blocks.get_mut(&[1; 32]).expect("block 1");
        entry.ptc_votes = votes(true, true);
        assert!(store.should_build_on_full(&full, Slot(2)));
    }

    #[test]
    fn should_call_a_chain_optimistic_until_the_engine_judges_its_head() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 2, [1; 32], true, true);
        if let Some(Payload::Verified { optimistic, .. }) = store
            .blocks
            .get_mut(&[1; 32])
            .map(|entry| &mut entry.payload)
        {
            *optimistic = true;
        }
        let head = head_at(&mut store, 10);
        assert_eq!(head.root, [2; 32]);
        assert!(store.is_optimistic(&head));

        // A chain that skips the unjudged payload does not rest on it.
        add(&mut store, 3, 2, [1; 32], false, true);
        let beside = Head {
            root: [3; 32],
            slot: Slot(2),
            payload_status: PayloadStatus::Full,
        };
        assert!(!store.is_optimistic(&beside));

        store.on_valid_execution_head(&head);
        assert!(!store.is_optimistic(&head));
    }

    #[test]
    fn should_name_the_execution_blocks_the_engine_is_told() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        let anchor_hash = store.blocks[&anchor].block_hash;
        let mut head = head_at(&mut store, 10);
        assert_eq!(head.payload_status, PayloadStatus::Full);
        assert_eq!(
            store.execution_head(&head).map(|hashes| hashes.head),
            Some([1; 32])
        );
        // Without its payload, the head ends in the execution block it was built on.
        head.payload_status = PayloadStatus::Empty;
        assert_eq!(
            store.execution_head(&head).map(|hashes| hashes.head),
            Some(anchor_hash)
        );
    }

    #[test]
    fn should_count_a_vote_from_the_slot_after_its_own() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 1, anchor, true, true);
        vote(&mut store, 0, 1, 1, false);
        store.current_slot = Slot(2);
        let message = LatestMessage {
            slot: Slot(2),
            root: [2; 32],
            payload_present: false,
        };
        store.queued_messages = vec![(1, message), (2, message)];
        assert_eq!(store.head().root, [1; 32]);

        store.on_tick(Slot(3));
        assert_eq!(store.head().root, [2; 32]);
        assert!(store.queued_messages.is_empty());
    }

    #[test]
    fn should_read_a_target_from_its_checkpoint_state_once_the_block_is_too_old() {
        let config = ChainConfig::default();
        // Enough validators for every slot of an epoch to have a committee, which the
        // epoch transition needs to fill the PTC window.
        let mut store = Store::new(state(64));
        let anchor = store.finalized().root;
        let vote = |slot: u64| AttestationData {
            slot: Slot(slot),
            index: 0,
            beacon_block_root: anchor,
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: slot / SLOTS_PER_EPOCH,
                root: anchor,
            },
        };

        // Within an epoch of its block, the block's own state answers and none is kept.
        store.on_tick(Slot(SLOTS_PER_EPOCH + 1));
        let state = store
            .target_state(&config, &NoBls, &vote(SLOTS_PER_EPOCH))
            .expect("placeable");
        assert_eq!(state.slot, Slot(0));
        assert!(store.checkpoint_states.is_empty());

        // Two epochs of empty slots on: the anchor's state, advanced to the target epoch.
        store.on_tick(Slot(2 * SLOTS_PER_EPOCH + 5));
        let data = vote(2 * SLOTS_PER_EPOCH + 3);
        let state = store
            .target_state(&config, &NoBls, &data)
            .expect("placeable");
        assert_eq!(state.slot, Slot(2 * SLOTS_PER_EPOCH));
        assert!(store.target_state(&config, &NoBls, &data).is_ok());
        assert_eq!(store.checkpoint_states.len(), 1);

        // A target outside the window is refused before any state is advanced.
        let future = vote(9 * SLOTS_PER_EPOCH);
        assert!(store.target_state(&config, &NoBls, &future).is_err());
        assert_eq!(store.checkpoint_states.len(), 1);

        // And a kept state goes once its epoch can no longer be voted for.
        store.on_tick(Slot(4 * SLOTS_PER_EPOCH));
        let data = vote(4 * SLOTS_PER_EPOCH);
        assert!(store.target_state(&config, &NoBls, &data).is_ok());
        assert_eq!(store.checkpoint_states.len(), 1);
        assert!(store.checkpoint_states.contains_key(&data.target));
    }

    #[test]
    fn should_discount_an_equivocating_validator() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        add(&mut store, 2, 1, anchor, true, true);
        vote(&mut store, 0, 1, 2, false);
        vote(&mut store, 1, 1, 2, false);
        vote(&mut store, 2, 1, 1, false);
        assert_eq!(head_at(&mut store, 10).root, [2; 32]);

        store.equivocating.extend([0, 1]);
        assert_eq!(store.head().root, [1; 32]);
    }
}
