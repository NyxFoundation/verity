//! Gloas fork choice: LMD-GHOST over (block, payload status) nodes.
//!
//! Transcribed from `specs/gloas/fork-choice.md` at `v1.7.0-beta.5`. A Gloas block is three
//! nodes — `PENDING`, then `EMPTY` or `FULL` — because the chain can build on a block with
//! or without its payload, and attesters vote on which.
//!
//! # What this store is fed, and what it therefore omits
//!
//! Votes arrive only inside blocks: the node that drives this store subscribes to no
//! attestation subnet and does not process gossip aggregates or PTC messages. That is
//! enough to follow a chain and is what a non-validating node needs; it also means the
//! pieces of the specification that exist for a node acting *within* a slot are not here:
//!
//! - **Proposer boost and block timeliness.** Nothing is boosted, so
//!   `should_extend_payload` holds whenever the payload has been verified.
//! - **`get_proposer_head` and the reorg helpers**, which only a proposer calls.
//! - **Unrealized justification and the viability filter.** Checkpoints move when a block's
//!   state realizes them. Every block held descends from the finalized checkpoint, which is
//!   the half of the filter that protects against a wrong chain.
//! - **PTC votes.** The state transition verifies the payload attestations a block
//!   carries; the store does not keep them, because only proposer boost and
//!   `should_build_on_full` read them.
//! - **Equivocating indices.** An attester slashing still slashes in the state; its
//!   attesters' latest messages are not discarded here.
//!
//! Each is additive when validator duties arrive. The store also keeps one state per
//! unfinalized block and recomputes weights by walking ancestors, which is exact and
//! devnet-sized; the proto-array arrives with the storage port.

use std::collections::HashMap;

use verity_types::gloas::{
    BeaconState, Checkpoint, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot, ZERO_HASH};

use super::block::{attesting_indices, verify_execution_payload_envelope};
use super::helpers::{self, Committees, at};
use super::{Bls, ChainConfig, Invalid, ensure, state_transition};

/// `on_block`: the parent is not in the store. A node that sees this fetches the gap.
pub const UNKNOWN_PARENT: Invalid = Invalid("the block's parent is unknown");
/// `on_block`: the block builds on its parent's payload, which has not been verified here.
/// A node that sees this fetches the parent's envelope.
pub const PARENT_PAYLOAD_UNVERIFIED: Invalid =
    Invalid("the block builds on a parent payload that has not been verified");
/// `on_execution_payload_envelope`: the envelope's block is not in the store.
pub const UNKNOWN_BLOCK: Invalid = Invalid("the envelope's block is unknown");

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// What the store keeps per block.
#[derive(Debug, Clone)]
struct BlockEntry {
    slot: Slot,
    parent_root: Bytes32,
    /// `block.body.signed_execution_payload_bid.message.block_hash`.
    block_hash: Bytes32,
    /// `…message.parent_block_hash`.
    parent_block_hash: Bytes32,
    /// `store.block_states[root]`.
    state: BeaconState,
    /// `root in store.payloads`.
    payload_verified: bool,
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

/// `Store`.
#[derive(Debug)]
pub struct Store {
    justified: Checkpoint,
    finalized: Checkpoint,
    blocks: HashMap<Bytes32, BlockEntry>,
    latest_messages: HashMap<u64, LatestMessage>,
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
            block_hash: anchor_state.latest_execution_payload_bid.block_hash,
            parent_block_hash: anchor_state.latest_execution_payload_bid.parent_block_hash,
            state: anchor_state,
            payload_verified: true,
        };
        Self {
            justified: checkpoint,
            finalized: checkpoint,
            blocks: HashMap::from([(root, entry)]),
            latest_messages: HashMap::new(),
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
            .is_some_and(|entry| entry.payload_verified)
    }

    /// The slot of a block in the store.
    #[must_use]
    pub fn slot_of(&self, root: &Bytes32) -> Option<Slot> {
        self.blocks.get(root).map(|entry| entry.slot)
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
    fn checkpoint_block(&self, root: Bytes32, epoch: u64) -> Option<Bytes32> {
        let node = Node {
            root,
            status: PayloadStatus::Pending,
        };
        self.ancestor(node, helpers::start_slot(epoch))
            .map(|ancestor| ancestor.root)
    }

    /// `on_block`: runs the state transition on the parent's state and, if it holds,
    /// admits the block and the votes it carries. Returns the block's root.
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
        current_slot: Slot,
    ) -> Result<Bytes32, Invalid> {
        let block = &signed_block.message;
        let root = helpers::root(block);
        if self.blocks.contains_key(&root) {
            return Ok(root);
        }
        let parent = self.blocks.get(&block.parent_root).ok_or(UNKNOWN_PARENT)?;
        let bid = &block.body.signed_execution_payload_bid.message;
        if bid.parent_block_hash == parent.block_hash && !parent.payload_verified {
            return Err(PARENT_PAYLOAD_UNVERIFIED);
        }
        ensure!(
            current_slot >= block.slot,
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

        let mut state = parent.state.clone();
        state_transition(config, bls, &mut state, signed_block)?;

        let justified = state.current_justified_checkpoint;
        let finalized = state.finalized_checkpoint;
        self.blocks.insert(
            root,
            BlockEntry {
                slot: block.slot,
                parent_root: block.parent_root,
                block_hash: bid.block_hash,
                parent_block_hash: bid.parent_block_hash,
                state,
                payload_verified: false,
            },
        );
        self.record_block_votes(signed_block, root);

        // `update_checkpoints`.
        if justified.epoch > self.justified.epoch && self.blocks.contains_key(&justified.root) {
            self.justified = justified;
        }
        if finalized.epoch > self.finalized.epoch && self.blocks.contains_key(&finalized.root) {
            self.finalized = finalized;
            self.prune();
        }
        Ok(root)
    }

    /// The attestations a block carries move latest messages (`on_attestation` with
    /// `is_from_block`). One this store cannot place is skipped — the block that carried it
    /// has already been found valid.
    fn record_block_votes(&mut self, signed_block: &SignedBeaconBlock, root: Bytes32) {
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
            if !committees.iter().any(|known| known.epoch == epoch) {
                committees.push(Committees::new(&entry.state, epoch));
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

        // `update_latest_messages`.
        for (index, message) in messages {
            let newer = self
                .latest_messages
                .get(&index)
                .is_none_or(|known| message.slot > known.slot);
            if newer {
                self.latest_messages.insert(index, message);
            }
        }
    }

    /// `validate_on_attestation` for a vote taken from a block.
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
            && (index == 0 || block.payload_verified)
            && self.checkpoint_block(block_root, target.epoch) == Some(target.root)
    }

    /// `on_execution_payload_envelope`, up to the execution engine and data availability
    /// (see [`verify_execution_payload_envelope`]).
    ///
    /// # Errors
    ///
    /// [`Invalid`] when the envelope's block is unknown or the envelope is not the payload
    /// that block committed to.
    pub fn on_execution_payload_envelope(
        &mut self,
        config: &ChainConfig,
        bls: &impl Bls,
        signed_envelope: &SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        let entry = self
            .blocks
            .get_mut(&signed_envelope.message.beacon_block_root)
            .ok_or(UNKNOWN_BLOCK)?;
        if entry.payload_verified {
            return Ok(());
        }
        verify_execution_payload_envelope(config, bls, &entry.state, signed_envelope)?;
        entry.payload_verified = true;
        Ok(())
    }

    /// Drops every block that does not descend from the finalized checkpoint, and the
    /// votes for them.
    fn prune(&mut self) {
        let finalized = self.finalized;
        let keep: Vec<Bytes32> = self
            .blocks
            .keys()
            .filter(|root| self.checkpoint_block(**root, finalized.epoch) == Some(finalized.root))
            .copied()
            .collect();
        self.blocks.retain(|root, _| keep.contains(root));
        let blocks = &self.blocks;
        self.latest_messages
            .retain(|_, message| blocks.contains_key(&message.root));
    }

    /// `is_previous_slot_payload_decision`.
    fn is_previous_slot_payload_decision(&self, node: Node, current_slot: Slot) -> bool {
        node.status != PayloadStatus::Pending
            && self.slot_of(&node.root).map(|slot| slot.0 + 1) == Some(current_slot.0)
    }

    /// `get_payload_status_tiebreaker`. With no proposer boost, `should_extend_payload`
    /// reduces to "the payload has been verified".
    fn tiebreaker(&self, node: Node, current_slot: Slot) -> u8 {
        if !self.is_previous_slot_payload_decision(node, current_slot) {
            return node.status as u8;
        }
        if node.status == PayloadStatus::Empty {
            1
        } else if self.is_payload_verified(&node.root) {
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

    /// `get_weight`, without proposer boost: the effective balance of the justified
    /// state's active, unslashed validators whose latest message supports `node`.
    fn weight(&self, node: Node, current_slot: Slot, voters: &[(Node, u64)]) -> u64 {
        if self.is_previous_slot_payload_decision(node, current_slot) {
            return 0;
        }
        voters
            .iter()
            .filter(|(supported, _)| self.is_ancestor(*supported, node))
            .map(|(_, balance)| *balance)
            .sum()
    }

    /// `get_node_children`.
    fn children(&self, node: Node) -> Vec<Node> {
        if node.status == PayloadStatus::Pending {
            let mut children = vec![Node {
                root: node.root,
                status: PayloadStatus::Empty,
            }];
            if self.is_payload_verified(&node.root) {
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

    /// `get_head`.
    #[must_use]
    pub fn head(&self, current_slot: Slot) -> Head {
        // Who votes, for what, with how much: fixed for the whole descent.
        let voters: Vec<(Node, u64)> = self
            .blocks
            .get(&self.justified.root)
            .map(|justified| {
                let state = &justified.state;
                let epoch = helpers::current_epoch(state);
                self.latest_messages
                    .iter()
                    .filter_map(|(index, message)| {
                        let validator = state.validators.get(at(*index))?;
                        if !helpers::is_active(validator, epoch) || validator.slashed {
                            return None;
                        }
                        Some((self.supported_node(message)?, validator.effective_balance))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut head = Node {
            root: self.justified.root,
            status: PayloadStatus::Pending,
        };
        loop {
            let best = self.children(head).into_iter().max_by_key(|child| {
                (
                    self.weight(*child, current_slot, &voters),
                    child.root,
                    self.tiebreaker(*child, current_slot),
                )
            });
            match best {
                Some(child) => head = child,
                None => break,
            }
        }
        Head {
            root: head.root,
            slot: self.slot_of(&head.root).unwrap_or_default(),
            payload_status: head.status,
        }
    }
}

#[cfg(test)]
mod tests {
    use libssz_types::{ProgressiveList, SszBitvector, SszList};
    use verity_types::ValidatorIndex;
    use verity_types::gloas::{
        BeaconBlockHeader, Eth1Data, ExecutionPayloadBid, Fork, SyncCommittee, Validator,
    };

    use super::*;

    fn vector<T: Clone, V: TryFrom<Vec<T>>>(value: T, length: usize) -> V {
        V::try_from(vec![value; length])
            .ok()
            .expect("the length is the type's")
    }

    /// A state with `validators` active validators of 32 ETH and nothing else.
    fn state(validators: usize) -> BeaconState {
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
        };
        BeaconState {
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
                blob_kzg_commitments: ProgressiveList::new(),
                execution_requests_root: [0u8; 32],
            },
            payload_expected_withdrawals: ProgressiveList::new(),
            ptc_window: vector(vector(ValidatorIndex(0), 512), 96),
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
        let state = store.blocks[&parent].state.clone();
        store.blocks.insert(
            [root; 32],
            BlockEntry {
                slot: Slot(slot),
                parent_root: parent,
                block_hash: [root; 32],
                parent_block_hash: if on_full { parent_hash } else { [0xff; 32] },
                state,
                payload_verified: payload,
            },
        );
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

        let head = store.head(Slot(10));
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
        assert_eq!(store.head(Slot(10)).root, [2; 32]);

        // A later vote moves a validator's whole weight.
        vote(&mut store, 1, 2, 1, false);
        assert_eq!(store.head(Slot(10)).root, [1; 32]);
    }

    #[test]
    fn should_choose_the_payload_status_attesters_signalled() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        // Votes cast after the block's slot say whether its payload was present.
        vote(&mut store, 0, 2, 1, false);
        vote(&mut store, 1, 2, 1, false);
        vote(&mut store, 2, 2, 1, true);
        assert_eq!(store.head(Slot(10)).payload_status, PayloadStatus::Empty);

        vote(&mut store, 1, 3, 1, true);
        assert_eq!(store.head(Slot(10)).payload_status, PayloadStatus::Full);
    }

    #[test]
    fn should_not_weigh_a_payload_decision_for_the_previous_slot() {
        let (mut store, anchor) = store();
        add(&mut store, 1, 1, anchor, true, true);
        vote(&mut store, 0, 2, 1, false);
        // At slot 2 the decision about slot 1's payload is still open: votes do not count,
        // and a verified payload wins the tiebreak.
        assert_eq!(store.head(Slot(2)).payload_status, PayloadStatus::Full);
        assert_eq!(store.head(Slot(3)).payload_status, PayloadStatus::Empty);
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
        let head = store.head(Slot(10));
        assert_eq!(
            (head.root, head.payload_status),
            ([1; 32], PayloadStatus::Full)
        );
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
        use verity_types::gloas::{
            BeaconBlock, BeaconBlockBody, ExecutionRequests, SignedExecutionPayloadBid,
            SyncAggregate,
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
                    proposer_slashings: ProgressiveList::new(),
                    attester_slashings: ProgressiveList::new(),
                    attestations: ProgressiveList::new(),
                    deposits: ProgressiveList::new(),
                    voluntary_exits: ProgressiveList::new(),
                    sync_aggregate: SyncAggregate {
                        sync_committee_bits: SszBitvector::new(),
                        sync_committee_signature: [0u8; 96],
                    },
                    bls_to_execution_changes: ProgressiveList::new(),
                    signed_execution_payload_bid: SignedExecutionPayloadBid {
                        message: bid,
                        signature: [0u8; 96],
                    },
                    payload_attestations: ProgressiveList::new(),
                    parent_execution_requests: ExecutionRequests {
                        deposits: ProgressiveList::new(),
                        withdrawals: ProgressiveList::new(),
                        consolidations: ProgressiveList::new(),
                        builder_deposits: ProgressiveList::new(),
                        builder_exits: ProgressiveList::new(),
                    },
                },
            },
            signature: [0u8; 96],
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
    }

    #[test]
    fn should_name_what_to_fetch_when_a_block_does_not_link() {
        let (mut store, anchor) = store();
        let config = ChainConfig::default();
        add(&mut store, 1, 1, anchor, true, false);

        let orphan = block(2, [7; 32], [0; 32]);
        assert_eq!(
            store.on_block(&config, &NoBls, &orphan, Slot(10)),
            Err(UNKNOWN_PARENT)
        );
        // Builds on block 1's payload, which was never verified here.
        let on_unseen_payload = block(2, [1; 32], [1; 32]);
        assert_eq!(
            store.on_block(&config, &NoBls, &on_unseen_payload, Slot(10)),
            Err(PARENT_PAYLOAD_UNVERIFIED)
        );
        // Builds on block 1 without its payload: admitted as far as the transition, which
        // refuses the signature.
        let on_empty = block(2, [1; 32], [0xff; 32]);
        assert_eq!(
            store.on_block(&config, &NoBls, &on_empty, Slot(1)),
            Err(Invalid("the block is from a future slot"))
        );
        assert!(
            store
                .on_block(&config, &NoBls, &on_empty, Slot(10))
                .is_err()
        );
        assert!(!store.contains(&helpers::root(&on_empty.message)));
    }
}
