//! The Gloas chain task: the one place the fork-choice store is written.
//!
//! This is the lean node's single writer (`docs/design/concurrency.md`, Decision 1) for the
//! beacon chain: one task owns the [`Store`], takes blocks and payload envelopes from a
//! channel in arrival order, and publishes a [`ChainView`] that every other task reads
//! without a lock. It runs on a blocking thread, because an import is the state transition
//! and its BLS checks — tens of milliseconds of CPU that must not sit on the async runtime.
//!
//! There is no separate verification stage in front of it yet (Decision 2). The beacon
//! transition cannot verify signatures first and apply after — a deposit's signature decides
//! whether a validator exists — so the checks run inside the import. A stage that batches
//! the signatures that *can* be hoisted is a later, measurable optimisation.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use verity_chain::gloas::fork_choice::UNKNOWN_BLOCK;
use verity_chain::gloas::{Bls, ChainConfig, Head, Invalid, PayloadStatus, Store};
use verity_p2p::beacon::Status;
use verity_types::gloas::{
    BlsPubkey, BlsSignature, Checkpoint, ForkDigest, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot, ZERO_HASH};

use super::config::NetworkSpec;

/// Imports waiting for the chain task. Gossip beyond this is dropped before it is decoded
/// further (the lean node's channel ③): a node that cannot keep up re-syncs by range.
const QUEUE: usize = 256;

/// Envelopes kept while their block is still on its way: a self-built payload is gossiped
/// within the same instant as its block and can overtake it. The oldest is dropped first.
const PENDING_ENVELOPES: usize = 8;

/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY`: how far ahead of the local clock a block's slot may be.
const CLOCK_DISPARITY_MS: u64 = 500;

/// `verity-crypto`'s BLS, as the capability the transition asks for.
#[derive(Debug, Clone, Copy)]
pub struct BlstVerifier;

impl Bls for BlstVerifier {
    fn verify(&self, pubkey: &BlsPubkey, message: &[u8; 32], signature: &BlsSignature) -> bool {
        verity_crypto::bls::verify(pubkey, message, signature)
    }

    fn fast_aggregate_verify(
        &self,
        pubkeys: &[BlsPubkey],
        message: &[u8; 32],
        signature: &BlsSignature,
    ) -> bool {
        verity_crypto::bls::fast_aggregate_verify(pubkeys, message, signature)
    }

    fn aggregate_pubkeys(&self, pubkeys: &[BlsPubkey]) -> Option<BlsPubkey> {
        verity_crypto::bls::aggregate_pubkeys(pubkeys)
    }
}

/// What the chain task last published: the head it chose and the checkpoints it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainView {
    /// `get_head`.
    pub head: Head,
    /// `store.justified_checkpoint`.
    pub justified: Checkpoint,
    /// `store.finalized_checkpoint`.
    pub finalized: Checkpoint,
    /// The slot of the finalized checkpoint's block: where a range sync that cannot link
    /// to the head restarts from.
    pub finalized_slot: Slot,
}

impl ChainView {
    fn of(store: &Store, current_slot: Slot) -> Self {
        let finalized = store.finalized();
        Self {
            head: store.head(current_slot),
            justified: store.justified(),
            finalized,
            finalized_slot: store.slot_of(&finalized.root).unwrap_or_default(),
        }
    }

    /// What this node tells a peer about itself.
    ///
    /// The genesis checkpoint's root is zero by definition (`specs/phase0/p2p-interface.md`,
    /// `Status`); every later one names its block. `earliest_available_slot` is the anchor
    /// block's slot: nothing before it was ever held.
    #[must_use]
    pub fn status(&self, fork_digest: ForkDigest, earliest_available_slot: Slot) -> Status {
        Status {
            fork_digest,
            finalized_root: if self.finalized.epoch == 0 {
                ZERO_HASH
            } else {
                self.finalized.root
            },
            finalized_epoch: self.finalized.epoch,
            head_root: self.head.root,
            head_slot: self.head.slot,
            earliest_available_slot,
        }
    }
}

enum Import {
    Block(
        Box<SignedBeaconBlock>,
        oneshot::Sender<Result<Bytes32, Invalid>>,
    ),
    Envelope(
        Box<SignedExecutionPayloadEnvelope>,
        oneshot::Sender<Result<(), Invalid>>,
    ),
}

/// The chain task stopped before answering; only happens at shutdown.
const STOPPED: Invalid = Invalid("the chain task has stopped");
/// The import queue is full.
pub const BUSY: Invalid = Invalid("the chain task is busy");

/// A cloneable handle to the chain task.
#[derive(Debug, Clone)]
pub struct ChainHandle {
    imports: mpsc::Sender<Import>,
    view: watch::Receiver<ChainView>,
}

impl ChainHandle {
    /// The latest published view.
    #[must_use]
    pub fn view(&self) -> ChainView {
        *self.view.borrow()
    }

    /// A receiver that wakes when the view changes.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<ChainView> {
        self.view.clone()
    }

    /// Imports a block, waiting for room in the queue. Returns its root.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn import_block(&self, block: SignedBeaconBlock) -> Result<Bytes32, Invalid> {
        let (reply, answer) = oneshot::channel();
        self.imports
            .send(Import::Block(Box::new(block), reply))
            .await
            .map_err(|_| STOPPED)?;
        answer.await.map_err(|_| STOPPED)?
    }

    /// Imports a payload envelope, waiting for room in the queue.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn import_envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        let (reply, answer) = oneshot::channel();
        self.imports
            .send(Import::Envelope(Box::new(envelope), reply))
            .await
            .map_err(|_| STOPPED)?;
        answer.await.map_err(|_| STOPPED)?
    }

    /// Queues a gossip block without waiting: [`BUSY`] when the queue is full.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] the store rejected it with.
    pub async fn offer_block(&self, block: SignedBeaconBlock) -> Result<Bytes32, Invalid> {
        let (reply, answer) = oneshot::channel();
        self.imports
            .try_send(Import::Block(Box::new(block), reply))
            .map_err(|_| BUSY)?;
        answer.await.map_err(|_| STOPPED)?
    }

    /// Queues a gossip envelope without waiting: [`BUSY`] when the queue is full.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] the store rejected it with.
    pub async fn offer_envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        let (reply, answer) = oneshot::channel();
        self.imports
            .try_send(Import::Envelope(Box::new(envelope), reply))
            .map_err(|_| BUSY)?;
        answer.await.map_err(|_| STOPPED)?
    }
}

/// Starts the chain task over `store`. It stops when every handle is dropped.
#[must_use]
pub fn spawn(store: Store, spec: &NetworkSpec, genesis_time: u64) -> (ChainHandle, JoinHandle<()>) {
    let clock = Clock {
        genesis_time,
        spec: spec.clone(),
    };
    let (imports, queue) = mpsc::channel(QUEUE);
    let (publish, view) = watch::channel(ChainView::of(&store, clock.slot()));
    let task = ChainTask {
        store,
        config: spec.chain.clone(),
        clock,
        queue,
        publish,
        pending: VecDeque::new(),
    };
    (
        ChainHandle { imports, view },
        tokio::task::spawn_blocking(move || task.run()),
    )
}

struct Clock {
    genesis_time: u64,
    spec: NetworkSpec,
}

impl Clock {
    /// The slot the wall clock is in, allowing the gossip clock disparity.
    fn slot(&self) -> Slot {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        self.spec
            .slot_at(self.genesis_time, now_ms.saturating_add(CLOCK_DISPARITY_MS))
    }
}

struct ChainTask {
    store: Store,
    config: ChainConfig,
    clock: Clock,
    queue: mpsc::Receiver<Import>,
    publish: watch::Sender<ChainView>,
    /// Envelopes whose block is not in the store yet.
    pending: VecDeque<Box<SignedExecutionPayloadEnvelope>>,
}

impl ChainTask {
    fn run(mut self) {
        while let Some(import) = self.queue.blocking_recv() {
            let current_slot = self.clock.slot();
            match import {
                Import::Block(block, reply) => {
                    let known = self.store.len();
                    let result =
                        self.store
                            .on_block(&self.config, &BlstVerifier, &block, current_slot);
                    if let (Ok(root), true) = (result, self.store.len() != known) {
                        self.apply_pending(root);
                        self.imported(&block, current_slot);
                    }
                    let _ = reply.send(result);
                }
                Import::Envelope(envelope, reply) => {
                    let result = self.store.on_execution_payload_envelope(
                        &self.config,
                        &BlstVerifier,
                        &envelope,
                    );
                    if result.is_ok() {
                        self.publish(current_slot);
                    } else if result == Err(UNKNOWN_BLOCK) {
                        if self.pending.len() == PENDING_ENVELOPES {
                            self.pending.pop_front();
                        }
                        self.pending.push_back(envelope);
                    }
                    let _ = reply.send(result);
                }
            }
        }
    }

    /// Applies the envelope that was waiting for the block just imported, if there is one.
    fn apply_pending(&mut self, block_root: Bytes32) {
        let Some(position) = self
            .pending
            .iter()
            .position(|envelope| envelope.message.beacon_block_root == block_root)
        else {
            return;
        };
        if let Some(envelope) = self.pending.remove(position)
            && let Err(reason) =
                self.store
                    .on_execution_payload_envelope(&self.config, &BlstVerifier, &envelope)
        {
            tracing::debug!(block_root = %short(&block_root), %reason, "pending envelope rejected");
        }
    }

    fn publish(&self, current_slot: Slot) -> ChainView {
        let view = ChainView::of(&self.store, current_slot);
        self.publish.send_if_modified(|published| {
            let changed = *published != view;
            *published = view;
            changed
        });
        view
    }

    fn imported(&self, block: &SignedBeaconBlock, current_slot: Slot) {
        let before = *self.publish.borrow();
        let view = self.publish(current_slot);
        tracing::info!(
            slot = block.message.slot.0,
            head_slot = view.head.slot.0,
            head = %short(&view.head.root),
            payload = payload_word(view.head.payload_status),
            justified = view.justified.epoch,
            finalized = view.finalized.epoch,
            "imported"
        );
        if view.finalized != before.finalized {
            tracing::info!(
                epoch = view.finalized.epoch,
                root = %hex::encode(view.finalized.root),
                blocks_held = self.store.len(),
                "finalized"
            );
        }
    }
}

fn short(root: &Bytes32) -> String {
    hex::encode(&root[..4])
}

const fn payload_word(status: PayloadStatus) -> &'static str {
    match status {
        PayloadStatus::Empty => "empty",
        PayloadStatus::Full => "full",
        PayloadStatus::Pending => "pending",
    }
}
