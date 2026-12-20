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
//!
//! # The engine, the pool, and duties
//!
//! The task also owns the two things that must agree with the store: the execution engine's
//! view of the head, and the pool of votes a proposer includes. Every payload is put to the
//! engine as it is imported, and the engine is told the head whenever it moves. Validator
//! duties (`duties`) own no chain state: they ask this task what to sign — the store
//! answers for the instant the question is handled — and hand their signed products back
//! through the same queue everything else arrives on, waiting for room rather than being
//! dropped (the lean node's channel ①).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use verity_chain::gloas::fork_choice::{PAYLOAD_DUE_BPS, UNKNOWN_BLOCK};
use verity_chain::gloas::validator::{
    self, BlockInputs, Pool, ProposalContext, PtcVote, SlotVotes,
};
use verity_chain::gloas::{
    Bls, ChainConfig, ExecutionHead, Head, Invalid, NoEngine, PayloadStatus, PayloadVerdict, Store,
};
use verity_p2p::beacon::Status;
use verity_types::gloas::{
    Attestation, BeaconBlock, BlsPubkey, BlsSignature, Checkpoint, ExecutionPayloadBid, ForkDigest,
    PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    SyncCommitteeContribution,
};
use verity_types::{Bytes32, Slot, ZERO_HASH};

use super::config::NetworkSpec;
use super::engine::EngineClient;

/// Imports waiting for the chain task. Gossip beyond this is dropped before it is decoded
/// further (the lean node's channel ③): a node that cannot keep up re-syncs by range.
const QUEUE: usize = 256;

/// Envelopes kept while their block is still on its way: a self-built payload is gossiped
/// within the same instant as its block and can overtake it. The oldest is dropped first.
const PENDING_ENVELOPES: usize = 8;

/// How far behind the wall clock the head may be and still be told to the engine: one
/// epoch, which is also as deep as geth lets its head be moved back.
const ENGINE_HEAD_WITHIN_SLOTS: u64 = 32;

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

    fn aggregate_signatures(&self, signatures: &[BlsSignature]) -> Option<BlsSignature> {
        verity_crypto::bls::aggregate_signatures(signatures)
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
    /// Whether the head rests on a payload no execution engine has judged valid. Such a
    /// head is followed and never voted for.
    pub optimistic: bool,
}

impl ChainView {
    fn of(store: &Store) -> Self {
        let finalized = store.finalized();
        let head = store.head();
        Self {
            head,
            justified: store.justified(),
            finalized,
            finalized_slot: store.slot_of(&finalized.root).unwrap_or_default(),
            optimistic: store.is_optimistic(&head),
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

type Reply<T> = oneshot::Sender<Result<T, Invalid>>;

/// The validators a duty question is asked for.
pub type Validators = Arc<[u64]>;

enum Command {
    Block(Box<SignedBeaconBlock>, Reply<Bytes32>),
    Envelope(Box<SignedExecutionPayloadEnvelope>, Reply<()>),
    /// A vote: an aggregate from gossip, or one of this node's own.
    Attestation(Box<Attestation>, Reply<()>),
    PayloadAttestation(Box<PayloadAttestationMessage>, Reply<()>),
    Contribution(Box<SyncCommitteeContribution>, Reply<()>),
    Votes(Slot, Validators, Reply<SlotVotes>),
    PtcVote(Slot, Validators, Reply<Option<PtcVote>>),
    Proposal(Slot, Validators, Reply<Option<ProposalContext>>),
    Produce(Box<Production>, Reply<BeaconBlock>),
}

/// What a proposer hands back once the engine built its payload.
struct Production {
    context: ProposalContext,
    inputs: BlockInputs,
}

/// The chain task stopped before answering; only happens at shutdown.
const STOPPED: Invalid = Invalid("the chain task has stopped");
/// The import queue is full.
pub const BUSY: Invalid = Invalid("the chain task is busy");
/// A duty was asked of a head that rests on a payload the engine has not judged.
pub const OPTIMISTIC: Invalid = Invalid("the head is optimistic");

/// A cloneable handle to the chain task.
#[derive(Debug, Clone)]
pub struct ChainHandle {
    commands: mpsc::Sender<Command>,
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

    /// Sends a command and waits for its answer, waiting for room in the queue first.
    async fn ask<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, Invalid> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(command(reply))
            .await
            .map_err(|_| STOPPED)?;
        answer.await.map_err(|_| STOPPED)?
    }

    /// Sends a command without waiting for room: [`BUSY`] when the queue is full.
    async fn offer<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, Invalid> {
        let (reply, answer) = oneshot::channel();
        self.commands.try_send(command(reply)).map_err(|_| BUSY)?;
        answer.await.map_err(|_| STOPPED)?
    }

    /// Imports a block, waiting for room in the queue. Returns its root.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn import_block(&self, block: SignedBeaconBlock) -> Result<Bytes32, Invalid> {
        self.ask(|reply| Command::Block(Box::new(block), reply))
            .await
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
        self.ask(|reply| Command::Envelope(Box::new(envelope), reply))
            .await
    }

    /// Queues a gossip block without waiting: [`BUSY`] when the queue is full.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] the store rejected it with.
    pub async fn offer_block(&self, block: SignedBeaconBlock) -> Result<Bytes32, Invalid> {
        self.offer(|reply| Command::Block(Box::new(block), reply))
            .await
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
        self.offer(|reply| Command::Envelope(Box::new(envelope), reply))
            .await
    }

    /// Queues an aggregate from gossip: counted as votes, and kept for a proposal.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] the store rejected it with.
    pub async fn offer_attestation(&self, attestation: Attestation) -> Result<(), Invalid> {
        self.offer(|reply| Command::Attestation(Box::new(attestation), reply))
            .await
    }

    /// Queues a PTC message from gossip.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] the store rejected it with.
    pub async fn offer_payload_attestation(
        &self,
        message: PayloadAttestationMessage,
    ) -> Result<(), Invalid> {
        self.offer(|reply| Command::PayloadAttestation(Box::new(message), reply))
            .await
    }

    /// Queues a sync-committee contribution from gossip.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] it was refused with.
    pub async fn offer_contribution(
        &self,
        contribution: SyncCommitteeContribution,
    ) -> Result<(), Invalid> {
        self.offer(|reply| Command::Contribution(Box::new(contribution), reply))
            .await
    }

    /// Hands in one of this node's own votes.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn submit_attestation(&self, attestation: Attestation) -> Result<(), Invalid> {
        self.ask(|reply| Command::Attestation(Box::new(attestation), reply))
            .await
    }

    /// Hands in one of this node's own PTC messages.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn submit_payload_attestation(
        &self,
        message: PayloadAttestationMessage,
    ) -> Result<(), Invalid> {
        self.ask(|reply| Command::PayloadAttestation(Box::new(message), reply))
            .await
    }

    /// What `validators` vote for at `slot`: the attestation, and who owes it.
    ///
    /// # Errors
    ///
    /// [`OPTIMISTIC`], or the [`Invalid`] the duty could not be derived for.
    pub async fn votes(&self, slot: Slot, validators: Validators) -> Result<SlotVotes, Invalid> {
        self.ask(|reply| Command::Votes(slot, validators, reply))
            .await
    }

    /// The payload-timeliness vote of `slot`, when its block is the head.
    ///
    /// # Errors
    ///
    /// [`OPTIMISTIC`], or the [`Invalid`] the duty could not be derived for.
    pub async fn ptc_vote(
        &self,
        slot: Slot,
        validators: Validators,
    ) -> Result<Option<PtcVote>, Invalid> {
        self.ask(|reply| Command::PtcVote(slot, validators, reply))
            .await
    }

    /// The proposal of `slot`, when one of `validators` is its proposer.
    ///
    /// # Errors
    ///
    /// [`OPTIMISTIC`], or the [`Invalid`] the proposal could not be prepared for.
    pub async fn proposal(
        &self,
        slot: Slot,
        validators: Validators,
    ) -> Result<Option<ProposalContext>, Invalid> {
        self.ask(|reply| Command::Proposal(slot, validators, reply))
            .await
    }

    /// The block of `context` around `bid`, filled from the pool, for the proposer to sign.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the block could not be built for.
    pub async fn produce(
        &self,
        context: ProposalContext,
        randao_reveal: BlsSignature,
        graffiti: Bytes32,
        bid: ExecutionPayloadBid,
    ) -> Result<BeaconBlock, Invalid> {
        let production = Box::new(Production {
            context,
            inputs: BlockInputs {
                randao_reveal,
                graffiti,
                bid,
            },
        });
        self.ask(|reply| Command::Produce(production, reply)).await
    }
}

/// Starts the chain task over `store`. It stops when every handle is dropped.
///
/// Without an `engine` every payload is admitted optimistically and the head is never
/// anything else: the node follows, and no duty is answered.
#[must_use]
pub fn spawn(
    store: Store,
    spec: &NetworkSpec,
    genesis_time: u64,
    engine: Option<EngineClient>,
) -> (ChainHandle, JoinHandle<()>) {
    let clock = Clock {
        genesis_time,
        spec: spec.clone(),
    };
    let (commands, queue) = mpsc::channel(QUEUE);
    let (publish, view) = watch::channel(ChainView::of(&store));
    let task = ChainTask {
        store,
        pool: Pool::default(),
        engine,
        told: None,
        config: spec.chain.clone(),
        clock,
        queue,
        publish,
        pending: VecDeque::new(),
    };
    (
        ChainHandle { commands, view },
        tokio::task::spawn_blocking(move || task.run()),
    )
}

/// The wall clock, read in slots.
#[derive(Debug, Clone)]
pub struct Clock {
    genesis_time: u64,
    spec: NetworkSpec,
}

impl Clock {
    /// A clock for the chain that started at `genesis_time`.
    #[must_use]
    pub const fn new(genesis_time: u64, spec: NetworkSpec) -> Self {
        Self { genesis_time, spec }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }

    /// The slot the wall clock is in, allowing the gossip clock disparity.
    fn slot(&self) -> Slot {
        self.spec.slot_at(
            self.genesis_time,
            Self::now_ms().saturating_add(CLOCK_DISPARITY_MS),
        )
    }

    /// The slot the wall clock is in, and how many milliseconds into it.
    #[must_use]
    pub fn position(&self) -> (Slot, u64) {
        let now_ms = Self::now_ms();
        let slot = self.spec.slot_at(self.genesis_time, now_ms);
        (slot, now_ms.saturating_sub(self.start_ms(slot)))
    }

    /// When `slot` starts, in Unix milliseconds.
    #[must_use]
    pub const fn start_ms(&self, slot: Slot) -> u64 {
        self.genesis_time
            .saturating_mul(1000)
            .saturating_add(slot.0.saturating_mul(self.spec.slot_duration_ms))
    }

    /// How long until `bps` basis points into `slot`; zero when that has passed.
    #[must_use]
    pub fn until(&self, slot: Slot, bps: u64) -> std::time::Duration {
        let at = self
            .start_ms(slot)
            .saturating_add(self.spec.slot_duration_ms * bps / 10_000);
        std::time::Duration::from_millis(at.saturating_sub(Self::now_ms()))
    }

    /// How far into `slot` the wall clock is: zero before it, `u64::MAX` after it.
    fn elapsed_in(&self, slot: Slot) -> u64 {
        let (now, into) = self.position();
        match slot.cmp(&now) {
            core::cmp::Ordering::Equal => into,
            core::cmp::Ordering::Greater => 0,
            core::cmp::Ordering::Less => u64::MAX,
        }
    }
}

struct ChainTask {
    store: Store,
    /// The votes a proposal is filled from.
    pool: Pool,
    engine: Option<EngineClient>,
    /// What the engine was last told the head is.
    told: Option<ExecutionHead>,
    config: ChainConfig,
    clock: Clock,
    queue: mpsc::Receiver<Command>,
    publish: watch::Sender<ChainView>,
    /// Envelopes whose block is not in the store yet.
    pending: VecDeque<Box<SignedExecutionPayloadEnvelope>>,
}

impl ChainTask {
    fn run(mut self) {
        while let Some(command) = self.queue.blocking_recv() {
            let slot = self.clock.slot();
            if slot > self.store.current_slot() {
                self.store.on_tick(slot);
                self.pool.prune(slot);
            }
            self.handle(command);
            self.refresh();
        }
    }

    fn handle(&mut self, command: Command) {
        let bls = &BlstVerifier;
        match command {
            Command::Block(block, reply) => {
                let known = self.store.len();
                let elapsed = self.clock.elapsed_in(block.message.slot);
                let result = self.store.on_block(&self.config, bls, &block, elapsed);
                if let (Ok(root), true) = (result, self.store.len() != known) {
                    self.apply_pending(root);
                    self.imported(&block);
                }
                let _ = reply.send(result);
            }
            Command::Envelope(envelope, reply) => {
                let result = self.import_envelope(&envelope);
                if result == Err(UNKNOWN_BLOCK) {
                    if self.pending.len() == PENDING_ENVELOPES {
                        self.pending.pop_front();
                    }
                    self.pending.push_back(envelope);
                }
                let _ = reply.send(result);
            }
            Command::Attestation(attestation, reply) => {
                let result = self.store.on_attestation(bls, &attestation).map(|_| ());
                if result.is_ok() {
                    self.pool.insert_attestation(bls, *attestation);
                }
                let _ = reply.send(result);
            }
            Command::PayloadAttestation(message, reply) => {
                let result = self.store.on_payload_attestation_message(
                    bls,
                    message.validator_index.0,
                    &message.data,
                    &message.signature,
                );
                if result.is_ok() {
                    self.pool.insert_payload_attestation(*message);
                }
                let _ = reply.send(result);
            }
            Command::Contribution(contribution, reply) => {
                let result = validator::verify_contribution(bls, &self.store, &contribution);
                if result.is_ok() {
                    self.pool.insert_contribution(*contribution);
                }
                let _ = reply.send(result);
            }
            Command::Votes(slot, validators, reply) => {
                let _ = reply.send(self.judged_head().and_then(|()| {
                    validator::slot_votes(&self.config, bls, &self.store, slot, &validators)
                }));
            }
            Command::PtcVote(slot, validators, reply) => {
                let _ = reply.send(
                    self.judged_head()
                        .and_then(|()| validator::ptc_vote(&self.store, slot, &validators)),
                );
            }
            Command::Proposal(slot, validators, reply) => {
                let _ = reply.send(self.judged_head().and_then(|()| {
                    validator::proposal_context(&self.config, bls, &self.store, slot, |proposer| {
                        validators.contains(&proposer)
                    })
                }));
            }
            Command::Produce(production, reply) => {
                let Production { context, inputs } = *production;
                let _ = reply.send(validator::produce_block(
                    &self.config,
                    bls,
                    &self.store,
                    &self.pool,
                    &context,
                    inputs,
                ));
            }
        }
    }

    /// Duties are owed only on a head whose every payload the engine has judged valid.
    fn judged_head(&self) -> Result<(), Invalid> {
        if self.store.is_optimistic(&self.store.head()) {
            return Err(OPTIMISTIC);
        }
        Ok(())
    }

    fn import_envelope(
        &mut self,
        envelope: &SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        let block_root = envelope.message.beacon_block_root;
        let timely = self.store.slot_of(&block_root).is_some_and(|slot| {
            self.clock.elapsed_in(slot) < self.config.slot_duration_ms * PAYLOAD_DUE_BPS / 10_000
        });
        match &self.engine {
            Some(engine) => self.store.on_execution_payload_envelope(
                &self.config,
                &BlstVerifier,
                engine,
                envelope,
                timely,
            ),
            None => self.store.on_execution_payload_envelope(
                &self.config,
                &BlstVerifier,
                &NoEngine,
                envelope,
                timely,
            ),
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
            && let Err(reason) = self.import_envelope(&envelope)
        {
            tracing::debug!(block_root = %short(&block_root), %reason, "pending envelope rejected");
        }
    }

    /// Tells the engine the head when the execution block it ends in has moved, and
    /// publishes the view.
    ///
    /// Not while the node is catching up: the engine may be far ahead of a head being
    /// synced through, and refuses to be walked back that deep. Every payload on the way
    /// is still put to it; the head follows once the node is within an epoch of the clock.
    fn refresh(&mut self) -> ChainView {
        let head = self.store.head();
        if let Some(engine) = &self.engine
            && head.slot.0 + ENGINE_HEAD_WITHIN_SLOTS >= self.store.current_slot().0
            && let Some(execution) = self.store.execution_head(&head)
            && self.told != Some(execution)
        {
            match engine.forkchoice_updated_blocking(&execution) {
                PayloadVerdict::Valid => {
                    self.store.on_valid_execution_head(&head);
                    self.told = Some(execution);
                }
                // Not judged yet: asked again at the next change of anything.
                PayloadVerdict::Unknown => {}
                PayloadVerdict::Invalid => {
                    // The store cannot unwind a payload it admitted optimistically; the
                    // head stays optimistic and no duty is performed on it.
                    tracing::error!(
                        head = %short(&head.root),
                        execution_head = %short(&execution.head),
                        "the engine found the head's execution chain invalid"
                    );
                    self.told = Some(execution);
                }
            }
        }
        let view = ChainView::of(&self.store);
        let before = *self.publish.borrow();
        self.publish.send_if_modified(|published| {
            let changed = *published != view;
            *published = view;
            changed
        });
        // Finality advances on an import or on the tick into a new epoch; either way it is
        // first seen here.
        if view.finalized != before.finalized {
            tracing::info!(
                epoch = view.finalized.epoch,
                root = %hex::encode(view.finalized.root),
                blocks_held = self.store.len(),
                "finalized"
            );
        }
        view
    }

    fn imported(&mut self, block: &SignedBeaconBlock) {
        let view = self.refresh();
        tracing::info!(
            slot = block.message.slot.0,
            head_slot = view.head.slot.0,
            head = %short(&view.head.root),
            payload = payload_word(view.head.payload_status),
            optimistic = view.optimistic,
            justified = view.justified.epoch,
            finalized = view.finalized.epoch,
            "imported"
        );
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
