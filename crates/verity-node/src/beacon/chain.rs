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
//! # The engine, the pool, the columns, and duties
//!
//! The task also owns what must agree with the store: the execution engine's view of the
//! head, the pool of votes a proposer includes and an aggregator aggregates, what gossip's
//! first-seen rules remember, the data columns this node keeps, and the signed blocks and
//! envelopes it answers peers' requests from. Every payload is put to the engine as it is
//! imported, and the engine is told the head whenever it moves.
//!
//! Gossip validation is this task's verdict too ([`Gossip`]): a message is passed on to
//! peers only when the handler it was for accepted it (`verity_chain::beacon::gossip`).
//!
//! A payload from gossip is imported only once the columns this node samples for its
//! block are here ([`DATA_UNAVAILABLE`] until then; the envelope waits). One fetched by
//! range is imported with whatever columns the serving peer had: the chain it is fetched
//! from has already built on it, and one peer need not custody this node's columns.
//!
//! The head is recomputed when a block or a payload may have moved it — a column only when
//! it released a held payload — and
//! otherwise once the queue is empty: a slot brings hundreds of votes, and `get_head` after
//! each would cost more than the votes do. Validator
//! duties (`duties`) own no chain state: they ask this task what to sign — the store
//! answers for the instant the question is handled — and hand their signed products back
//! through the same queue everything else arrives on, waiting for room rather than being
//! dropped (the lean node's channel ①).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
pub use verity_chain::beacon::das::DATA_UNAVAILABLE;
use verity_chain::beacon::das::{self, Columns};
use verity_chain::beacon::fork_choice::{
    PAYLOAD_ATTESTATION_DUE_BPS, PAYLOAD_DUE_BPS, UNKNOWN_BLOCK,
};
use verity_chain::beacon::gossip::{self, SEEN, Seen};
use verity_chain::beacon::validator::{
    self, AggregateInputs, BlockInputs, Pool, ProposalContext, PtcVote, SlotVotes,
};
use verity_chain::beacon::xmss::{self, XmssAggregateStatement};
use verity_chain::beacon::{
    Bls, ChainConfig, ExecutionHead, Head, Invalid, NoEngine, PayloadStatus, PayloadVerdict, Store,
    helpers, process_slots,
};
use verity_crypto::kzg::Kzg;
use verity_db::{BeaconRepository, FinalizedCommit, RocksBackend};
use verity_p2p::beacon::Status;
use verity_types::beacon::{
    Attestation, AttestationData, BeaconBlock, BlsPubkey, BlsSignature, Cell, Checkpoint,
    DataColumnSidecar, ExecutionAddress, ForkDigest, KzgCommitment, KzgProof,
    PayloadAttestationMessage, ProposerPreferences, SignedAggregateAndProof, SignedAggregateHeader,
    SignedBeaconBlock, SignedContributionAndProof, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope, SignedProposerPreferences, SingleAttestation,
    SyncCommitteeContribution, SyncCommitteeMessage, VrfProof, XmssPubkey, XmssSignature,
};
use verity_types::{Bytes32, Slot, ZERO_HASH};

use super::config::NetworkSpec;
use super::engine::EngineClient;

/// Imports waiting for the chain task. Gossip beyond this is dropped before it is decoded
/// further (the lean node's channel ③): a node that cannot keep up re-syncs by range.
/// Sized for the burst a slot brings at its attestation deadline, when every sync-committee
/// member's message and every attester's vote arrive together.
pub(super) const QUEUE: usize = 2048;

/// Envelopes kept while their block, or the columns of its blobs, are still on their way:
/// a payload is gossiped within the same instant as its block and its columns, and can
/// overtake either. The oldest is dropped first.
const PENDING_ENVELOPES: usize = 8;

/// The most sidecars one column request is answered with: a peer asking for more is given
/// the first of them and asks again.
const MAX_SIDECARS_SERVED: usize = 1024;

/// How far behind the wall clock the head may be and still be told to the engine: one
/// epoch, which is also as deep as geth lets its head be moved back.
const ENGINE_HEAD_WITHIN_SLOTS: u64 = 32;

/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY`: how far ahead of the local clock a block's slot may be.
const CLOCK_DISPARITY_MS: u64 = 500;
/// `MIN_EPOCHS_FOR_BLOCK_REQUESTS`: how far back a peer may ask for blocks and payloads,
/// and so how long the database keeps them.
const MIN_EPOCHS_FOR_BLOCK_REQUESTS: u64 = 33_024;
/// `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`: likewise for data columns.
const MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: u64 = 4096;

/// The beacon node's database, when it has one.
pub type BeaconDb = BeaconRepository<RocksBackend>;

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

    fn xmss_verify(
        &self,
        pubkey: &XmssPubkey,
        message: &[u8; 40],
        signature: &XmssSignature,
    ) -> bool {
        verity_crypto::xmss::verify(pubkey, message, signature.as_bytes())
    }

    fn stark_verify_aggregates(&self, statements: &[XmssAggregateStatement], proof: &[u8]) -> bool {
        verity_crypto::xmss::verify_aggregate(&xmss::claims(statements), proof)
    }

    fn stark_prove_aggregates(
        &self,
        statements: &[XmssAggregateStatement],
        signatures: &[Vec<XmssSignature>],
    ) -> Option<Vec<u8>> {
        let signatures = signatures.iter().flatten();
        let signed: Vec<_> = xmss::claims(statements)
            .into_iter()
            .zip(signatures)
            .map(|((pubkey, message), signature)| (pubkey, message, *signature.as_bytes()))
            .collect();
        verity_crypto::xmss::aggregate(&signed)
    }

    fn stark_merge_proofs(
        &self,
        proofs: &[(XmssAggregateStatement, Vec<u8>)],
        statements: &[XmssAggregateStatement],
        signatures: &[Vec<XmssSignature>],
    ) -> Option<Vec<u8>> {
        let children: Vec<_> = proofs
            .iter()
            .map(|(statement, proof)| {
                (
                    xmss::claims(core::slice::from_ref(statement)),
                    proof.clone(),
                )
            })
            .collect();
        let signed: Vec<_> = xmss::claims(statements)
            .into_iter()
            .zip(signatures.iter().flatten())
            .map(|((pubkey, message), signature)| (pubkey, message, *signature.as_bytes()))
            .collect();
        let started = std::time::Instant::now();
        let proof = verity_crypto::xmss::merge(&children, &signed);
        tracing::info!(
            aggregates = children.len(),
            committees_from_votes = statements.len(),
            proved = proof.is_some(),
            elapsed_ms = started.elapsed().as_millis(),
            "block proof merged"
        );
        proof
    }
}

/// `verity-crypto`'s KZG, as the capability a column sidecar is checked with.
struct CellVerifier(Arc<Kzg>);

impl das::Kzg for CellVerifier {
    fn verify_cells(
        &self,
        commitments: &[KzgCommitment],
        column: u64,
        cells: &[Cell],
        proofs: &[KzgProof],
    ) -> bool {
        self.0.verify_cells(commitments, column, cells, proofs)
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
    /// The first slot whose block this node can serve.
    pub served_from: Slot,
    /// Whether the head rests on a payload no execution engine has judged valid. Such a
    /// head is followed and never voted for.
    pub optimistic: bool,
}

impl ChainView {
    fn of(store: &Store, served_from: Slot) -> Self {
        let finalized = store.finalized();
        let head = store.head();
        Self {
            head,
            justified: store.justified(),
            finalized,
            finalized_slot: store.slot_of(&finalized.root).unwrap_or_default(),
            served_from,
            optimistic: store.is_optimistic(&head),
        }
    }

    /// What this node tells a peer about itself.
    ///
    /// The genesis checkpoint's root is zero by definition (`specs/phase0/p2p-interface.md`,
    /// `Status`); every later one names its block. `earliest_available_slot` is the first
    /// slot served ([`ChainView::served_from`]).
    #[must_use]
    pub fn status(&self, fork_digest: ForkDigest) -> Status {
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
            earliest_available_slot: self.served_from,
        }
    }
}

type Reply<T> = oneshot::Sender<Result<T, Invalid>>;

/// The validators a duty question is asked for.
pub type Validators = Arc<[u64]>;

/// A message that is validated as gossip: one heard on a topic, or one of this node's own
/// that is about to be published on it and is held to the same rules.
#[derive(Debug)]
pub enum Gossip {
    /// `beacon_aggregate_and_proof`.
    Aggregate(SignedAggregateAndProof),
    /// The header of an aggregate on its Waggle topic (EIP-8529), ahead of its proof.
    AggregateHeader(SignedAggregateHeader),
    /// `beacon_attestation_{subnet}`.
    Attestation(SingleAttestation, u8),
    /// `sync_committee_{subnet}`.
    SyncMessage(SyncCommitteeMessage, u8),
    /// `sync_committee_contribution_and_proof`.
    Contribution(SignedContributionAndProof),
    /// `proposer_preferences`.
    Preferences(SignedProposerPreferences),
    /// `proposer_slashing`.
    ProposerSlashing(verity_types::beacon::ProposerSlashing),
    /// `attester_slashing`.
    AttesterSlashing(verity_types::beacon::AttesterSlashing),
    /// `execution_payload_bid`.
    Bid(SignedExecutionPayloadBid),
    /// `data_column_sidecar_{subnet}`; no subnet for one fetched by request or built here.
    Column(DataColumnSidecar, Option<u8>),
}

/// Which sidecars a peer asks for.
#[derive(Debug, Clone)]
pub enum ColumnsQuery {
    /// `columns` of the canonical blocks in `[start, start + count)`.
    Range {
        /// First slot.
        start: Slot,
        /// Number of slots.
        count: u64,
        /// The columns.
        columns: Vec<u64>,
    },
    /// Columns of blocks named by root.
    Roots(Vec<(Bytes32, Vec<u64>)>),
}

/// Which blocks, or which blocks' payload envelopes, a peer asks for.
#[derive(Debug, Clone)]
pub enum BlocksQuery {
    /// Those of the canonical chain in `[start, start + count)`.
    Range {
        /// First slot.
        start: Slot,
        /// Number of slots.
        count: u64,
    },
    /// Those of the blocks named by root.
    Roots(Vec<Bytes32>),
}

enum Command {
    /// A block, and whether it came by gossip.
    Block(Box<SignedBeaconBlock>, bool, Reply<Bytes32>),
    /// An envelope, and whether its block's data must be here first.
    Envelope(Box<SignedExecutionPayloadEnvelope>, bool, Reply<()>),
    /// One of this node's own attestations.
    Attestation(Box<Attestation>, Reply<()>),
    PayloadAttestation(Box<PayloadAttestationMessage>, Reply<()>),
    Gossip(Box<Gossip>, Reply<()>),
    Votes(Slot, Validators, Reply<SlotVotes>),
    PtcVote(Slot, Validators, Reply<Option<PtcVote>>),
    Proposal(Slot, Validators, Reply<Option<ProposalContext>>),
    Produce(Box<Production>, Reply<BeaconBlock>),
    Aggregate(Box<AttestationData>, u64, Reply<Option<Attestation>>),
    AggregateInputs(Box<AttestationData>, u64, Reply<Option<AggregateInputs>>),
    Contribution(Slot, Bytes32, u8, Reply<Option<SyncCommitteeContribution>>),
    Preferences(
        Validators,
        ExecutionAddress,
        u64,
        Reply<Option<Vec<(ProposerPreferences, Bytes32)>>>,
    ),
    Bid(
        Slot,
        Bytes32,
        Bytes32,
        Reply<Option<SignedExecutionPayloadBid>>,
    ),
    MissingColumns(Bytes32, Reply<Vec<u64>>),
    Columns(ColumnsQuery, Reply<Vec<DataColumnSidecar>>),
    Blocks(BlocksQuery, Reply<Vec<Arc<SignedBeaconBlock>>>),
    Envelopes(BlocksQuery, Reply<Vec<Arc<SignedExecutionPayloadEnvelope>>>),
}

/// What a command leaves owed to the published view, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum After {
    /// A vote, which may move the head: the view is recomputed once the queue is empty.
    Vote,
    /// A block or a payload — a held one a column released included: recomputed at once.
    Publish,
}

impl After {
    /// `None` for a command that changes nothing the view shows.
    const fn of(command: &Command) -> Option<Self> {
        match command {
            Command::Block(..) | Command::Envelope(..) => Some(Self::Publish),
            Command::Attestation(..) | Command::PayloadAttestation(..) => Some(Self::Vote),
            Command::Gossip(message, _) => match **message {
                // A slashing takes its attesters' weight away.
                Gossip::Aggregate(_) | Gossip::Attestation(..) | Gossip::AttesterSlashing(_) => {
                    Some(Self::Vote)
                }
                // A column moves nothing by itself; the payload it releases does
                // (`apply_pending`).
                Gossip::Column(..)
                | Gossip::AggregateHeader(_)
                | Gossip::SyncMessage(..)
                | Gossip::Contribution(_)
                | Gossip::Preferences(_)
                | Gossip::ProposerSlashing(_)
                | Gossip::Bid(_) => None,
            },
            Command::Votes(..)
            | Command::PtcVote(..)
            | Command::Proposal(..)
            | Command::Produce(..)
            | Command::Aggregate(..)
            | Command::AggregateInputs(..)
            | Command::Contribution(..)
            | Command::Preferences(..)
            | Command::Bid(..)
            | Command::MissingColumns(..)
            | Command::Columns(..)
            | Command::Blocks(..)
            | Command::Envelopes(..) => None,
        }
    }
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
    custody: Arc<[u64]>,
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

    /// The data columns this node keeps, sorted.
    #[must_use]
    pub fn custody(&self) -> &[u64] {
        &self.custody
    }

    /// Imports a block, waiting for room in the queue. Returns its root.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn import_block(&self, block: SignedBeaconBlock) -> Result<Bytes32, Invalid> {
        self.ask(|reply| Command::Block(Box::new(block), false, reply))
            .await
    }

    /// Imports a payload envelope, waiting for room in the queue.
    ///
    /// # Errors
    ///
    /// [`DATA_UNAVAILABLE`] while the block's columns are missing — the envelope is kept
    /// and applied when they arrive — or the [`Invalid`] the store rejected it with.
    pub async fn import_envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        self.ask(|reply| Command::Envelope(Box::new(envelope), true, reply))
            .await
    }

    /// Imports a payload envelope fetched by range, with whatever columns were had.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] the store rejected it with.
    pub async fn import_synced_envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        self.ask(|reply| Command::Envelope(Box::new(envelope), false, reply))
            .await
    }

    /// Queues a gossip block without waiting: [`BUSY`] when the queue is full.
    ///
    /// # Errors
    ///
    /// [`BUSY`]; [`SEEN`] for a block already held, or a second one of its proposer for
    /// its slot; or the [`Invalid`] the store rejected it with.
    pub async fn offer_block(&self, block: SignedBeaconBlock) -> Result<Bytes32, Invalid> {
        self.offer(|reply| Command::Block(Box::new(block), true, reply))
            .await
    }

    /// Queues a gossip envelope without waiting: [`BUSY`] when the queue is full.
    ///
    /// # Errors
    ///
    /// [`BUSY`], [`DATA_UNAVAILABLE`] (see [`Self::import_envelope`]), or the [`Invalid`]
    /// the store rejected it with.
    pub async fn offer_envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        self.offer(|reply| Command::Envelope(Box::new(envelope), true, reply))
            .await
    }

    /// Queues a message from gossip for validation and its handler: [`BUSY`] when the
    /// queue is full. `Ok` means it may be passed on.
    ///
    /// # Errors
    ///
    /// [`BUSY`], or the [`Invalid`] it was refused with.
    pub async fn gossip(&self, message: Gossip) -> Result<(), Invalid> {
        self.offer(|reply| Command::Gossip(Box::new(message), reply))
            .await
    }

    /// Hands in one of this node's own messages, or a sidecar it fetched, to the same
    /// validation, waiting for room. `Ok` means it may be published.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] it was refused with.
    pub async fn submit(&self, message: Gossip) -> Result<(), Invalid> {
        self.ask(|reply| Command::Gossip(Box::new(message), reply))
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
        vrf_reveal: Option<VrfProof>,
        graffiti: Bytes32,
        bid: SignedExecutionPayloadBid,
    ) -> Result<BeaconBlock, Invalid> {
        let production = Box::new(Production {
            context,
            inputs: BlockInputs {
                vrf_reveal,
                randao_reveal,
                graffiti,
                bid,
            },
        });
        self.ask(|reply| Command::Produce(production, reply)).await
    }

    /// The widest aggregate held for `data` from `committee`.
    ///
    /// # Errors
    ///
    /// Only when the chain task has stopped.
    pub async fn aggregate(
        &self,
        data: AttestationData,
        committee: u64,
    ) -> Result<Option<Attestation>, Invalid> {
        self.ask(|reply| Command::Aggregate(Box::new(data), committee, reply))
            .await
    }

    /// The votes held for `data` from `committee`, with what an aggregator of the fork
    /// that proves its aggregates needs to prove them.
    ///
    /// # Errors
    ///
    /// Only when the chain task has stopped.
    pub async fn aggregate_inputs(
        &self,
        data: AttestationData,
        committee: u64,
    ) -> Result<Option<AggregateInputs>, Invalid> {
        self.ask(|reply| Command::AggregateInputs(Box::new(data), committee, reply))
            .await
    }

    /// What is held of one sync subcommittee's signatures over `root` at `slot`.
    ///
    /// # Errors
    ///
    /// Only when the chain task has stopped.
    pub async fn contribution(
        &self,
        slot: Slot,
        root: Bytes32,
        subcommittee: u8,
    ) -> Result<Option<SyncCommitteeContribution>, Invalid> {
        self.ask(|reply| Command::Contribution(slot, root, subcommittee, reply))
            .await
    }

    /// The preferences the proposers among `validators` announce for their coming slots.
    ///
    /// # Errors
    ///
    /// [`OPTIMISTIC`], or when the chain task has stopped.
    pub async fn preferences(
        &self,
        validators: Validators,
        fee_recipient: ExecutionAddress,
        target_gas_limit: u64,
    ) -> Result<Option<Vec<(ProposerPreferences, Bytes32)>>, Invalid> {
        self.ask(|reply| Command::Preferences(validators, fee_recipient, target_gas_limit, reply))
            .await
    }

    /// The best builder's bid heard for a block at `slot` on `parent_root` whose payload
    /// builds on `parent_block_hash`.
    ///
    /// # Errors
    ///
    /// Only when the chain task has stopped.
    pub async fn bid(
        &self,
        slot: Slot,
        parent_root: Bytes32,
        parent_block_hash: Bytes32,
    ) -> Result<Option<SignedExecutionPayloadBid>, Invalid> {
        self.ask(|reply| Command::Bid(slot, parent_root, parent_block_hash, reply))
            .await
    }

    /// The custody columns of `root`'s block that are not here.
    ///
    /// # Errors
    ///
    /// Only when the chain task has stopped.
    pub async fn missing_columns(&self, root: Bytes32) -> Result<Vec<u64>, Invalid> {
        self.ask(|reply| Command::MissingColumns(root, reply)).await
    }

    /// The sidecars held that `query` names, for a peer that asked.
    ///
    /// # Errors
    ///
    /// [`BUSY`]: a peer's request does not wait on the chain.
    pub async fn columns(&self, query: ColumnsQuery) -> Result<Vec<DataColumnSidecar>, Invalid> {
        self.offer(|reply| Command::Columns(query, reply)).await
    }

    /// The signed blocks held that `query` names, for a peer that asked.
    ///
    /// # Errors
    ///
    /// [`BUSY`]: a peer's request does not wait on the chain.
    pub async fn blocks(&self, query: BlocksQuery) -> Result<Vec<Arc<SignedBeaconBlock>>, Invalid> {
        self.offer(|reply| Command::Blocks(query, reply)).await
    }

    /// The payload envelopes held that `query` names, for a peer that asked. By range,
    /// only those of payloads the canonical chain went on with.
    ///
    /// # Errors
    ///
    /// [`BUSY`]: a peer's request does not wait on the chain.
    pub async fn envelopes(
        &self,
        query: BlocksQuery,
    ) -> Result<Vec<Arc<SignedExecutionPayloadEnvelope>>, Invalid> {
        self.offer(|reply| Command::Envelopes(query, reply)).await
    }
}

/// Starts the chain task over `store`. It stops when every handle is dropped.
///
/// Without an `engine` every payload is admitted optimistically and the head is never
/// anything else: the node follows, and no duty is answered. `custody` is the data columns
/// the node keeps, sorted. With a `db`, what is finalized is written to it and served from
/// it; without one, nothing outlives the process and nothing older than the finalized
/// block is served.
#[must_use]
pub fn spawn(
    store: Store,
    spec: &NetworkSpec,
    genesis_time: u64,
    engine: Option<EngineClient>,
    custody: Vec<u64>,
    kzg: Arc<Kzg>,
    db: Option<BeaconDb>,
) -> (ChainHandle, JoinHandle<()>) {
    let clock = Clock {
        genesis_time,
        spec: spec.clone(),
    };
    let (commands, queue) = mpsc::channel(QUEUE);
    let anchor = store.finalized().root;
    // The anchor's block is the one never held: the checkpoint brought its state.
    let anchor_slot = store.slot_of(&anchor).unwrap_or_default();
    let stored_from = db.as_ref().and_then(|db| match db.blocks_from() {
        Ok(from) => from,
        Err(error) => {
            tracing::error!(%error, "cannot read what the database serves from");
            None
        }
    });
    let unserved_below = Slot(anchor_slot.0 + 1);
    let served_from = stored_from.unwrap_or(unserved_below);
    let (publish, view) = watch::channel(ChainView::of(&store, served_from));
    let task = ChainTask {
        store,
        pool: Pool::default(),
        seen: Seen::default(),
        columns: Columns::new(custody.clone()),
        kzg: CellVerifier(kzg),
        engine,
        told: None,
        config: spec.chain.clone(),
        clock,
        queue,
        publish,
        pending: VecDeque::new(),
        blocks: HashMap::new(),
        envelopes: HashMap::new(),
        stale: None,
        db,
        persisted: anchor,
        stored_from,
        unserved_below,
    };
    (
        ChainHandle {
            commands,
            view,
            custody: Arc::from(custody),
        },
        tokio::task::spawn_blocking(move || task.run()),
    )
}

#[cfg(test)]
impl ChainHandle {
    /// A handle with no chain behind it: every gossip message is accepted, and handed to
    /// the caller. Another command is left unanswered.
    pub(super) fn accepting() -> (Self, mpsc::UnboundedReceiver<Gossip>) {
        let (commands, mut queue) = mpsc::channel(QUEUE);
        let (accepted, messages) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(command) = queue.recv().await {
                if let Command::Gossip(message, reply) = command {
                    let _ = accepted.send(*message);
                    let _ = reply.send(Ok(()));
                }
            }
        });
        let (_, view) = watch::channel(ChainView {
            head: Head {
                root: ZERO_HASH,
                slot: Slot(0),
                payload_status: PayloadStatus::Empty,
            },
            justified: Checkpoint::default(),
            finalized: Checkpoint::default(),
            finalized_slot: Slot(0),
            served_from: Slot(0),
            optimistic: false,
        });
        let handle = Self {
            commands,
            view,
            custody: Arc::from(Vec::new()),
        };
        (handle, messages)
    }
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
    /// What gossip's first-seen rules remember, and the bids and preferences heard.
    seen: Seen,
    /// The data columns kept.
    columns: Columns,
    kzg: CellVerifier,
    engine: Option<EngineClient>,
    /// What the engine was last told the head is.
    told: Option<ExecutionHead>,
    config: ChainConfig,
    clock: Clock,
    queue: mpsc::Receiver<Command>,
    publish: watch::Sender<ChainView>,
    /// Envelopes whose block, or whose block's columns, are not here yet.
    pending: VecDeque<Box<SignedExecutionPayloadEnvelope>>,
    /// The signed blocks the store holds, as they arrived, for peers that ask. The
    /// anchor's is not among them: it was never received.
    blocks: HashMap<Bytes32, Arc<SignedBeaconBlock>>,
    /// The envelopes of the payloads the store verified, by block root, likewise.
    envelopes: HashMap<Bytes32, Arc<SignedExecutionPayloadEnvelope>>,
    /// What the published view is behind by, if anything.
    stale: Option<After>,
    /// Where what is finalized is written, and served from once the store let it go.
    db: Option<BeaconDb>,
    /// The last finalized block written to `db`: the next finalization continues from it.
    /// At first the anchor's.
    persisted: Bytes32,
    /// The first slot whose block `db` holds, once it holds one.
    stored_from: Option<Slot>,
    /// The slot after the anchor's block: without a database nothing below is served.
    unserved_below: Slot,
}

impl ChainTask {
    fn run(mut self) {
        while let Some(command) = self.queue.blocking_recv() {
            let slot = self.clock.slot();
            if slot > self.store.current_slot() {
                self.store.on_tick(slot);
                self.pool.prune(slot);
                self.seen.prune(slot);
                // The votes queued for the new slot now count.
                self.stale = Some(After::Publish);
            }
            let after = After::of(&command);
            self.handle(command);
            self.stale = self.stale.max(after);
            // A vote may move the head; the view catches up when the burst it came in is
            // through. Everything else that moves it is published at once.
            if self.stale == Some(After::Publish)
                || (self.stale == Some(After::Vote) && self.queue.is_empty())
            {
                self.refresh();
                self.stale = None;
            }
        }
    }

    fn handle(&mut self, command: Command) {
        let bls = &BlstVerifier;
        match command {
            Command::Block(block, gossiped, reply) => {
                let known = self.store.len();
                let elapsed = self.clock.elapsed_in(block.message.slot);
                let mut result = self.store.on_block(&self.config, bls, &block, elapsed);
                if let Ok(root) = result {
                    let new = self.store.len() != known;
                    // One block per proposer and slot is passed on: a second is an
                    // equivocation, which fork choice still has to know of.
                    let first = self
                        .seen
                        .first_block(block.message.slot, block.message.proposer_index.0);
                    if gossiped && !(new && first) {
                        result = Err(SEEN);
                    }
                    if new {
                        self.apply_pending(root);
                        self.imported(&block);
                        self.blocks.insert(root, Arc::from(block));
                    }
                }
                let _ = reply.send(result);
            }
            Command::Envelope(envelope, data_required, reply) => {
                let root = envelope.message.beacon_block_root;
                let result = if self.store.has_payload(&root) {
                    Err(SEEN)
                } else {
                    self.import_envelope(&envelope, data_required)
                };
                if result == Err(UNKNOWN_BLOCK) || result == Err(DATA_UNAVAILABLE) {
                    self.keep_pending(envelope);
                } else if result.is_ok() {
                    self.envelopes.insert(root, Arc::from(envelope));
                }
                let _ = reply.send(result);
            }
            Command::Attestation(attestation, reply) => {
                let result = self
                    .store
                    .on_attestation(&self.config, bls, &attestation)
                    .map(|_| ());
                if result.is_ok() {
                    self.pool.insert_attestation(bls, *attestation);
                }
                let _ = reply.send(result);
            }
            Command::PayloadAttestation(message, reply) => {
                let (slot, member) = (message.data.slot, message.validator_index.0);
                let block_slot = self.store.slot_of(&message.data.beacon_block_root);
                let result = if self.seen.has_ptc_vote(slot, member) {
                    Err(SEEN)
                } else if block_slot.is_some_and(|block_slot| block_slot != slot) {
                    // The store drops such a vote without judging it, as the
                    // specification does; here that must not read as "valid, relay it".
                    Err(Invalid(
                        "the payload attestation is not for its block's slot",
                    ))
                } else {
                    self.store.on_payload_attestation_message(
                        bls,
                        member,
                        &message.data,
                        &message.signature,
                        message.xmss_signature.as_ref(),
                    )
                };
                if result.is_ok() {
                    self.seen.first_ptc_vote(slot, member);
                    self.pool.insert_payload_attestation(*message);
                }
                let _ = reply.send(result);
            }
            Command::Gossip(message, reply) => {
                let _ = reply.send(self.on_gossip(*message));
            }
            Command::Aggregate(data, committee, reply) => {
                let _ = reply.send(Ok(self.pool.aggregate(&data, committee).cloned()));
            }
            Command::AggregateInputs(data, committee, reply) => {
                let _ = reply.send(Ok(validator::aggregate_inputs(
                    &self.config,
                    bls,
                    &mut self.store,
                    &self.pool,
                    &data,
                    committee,
                )));
            }
            Command::Contribution(slot, root, subcommittee, reply) => {
                let held = self
                    .pool
                    .contribution(slot, &root, usize::from(subcommittee));
                let _ = reply.send(Ok(held.cloned()));
            }
            Command::Preferences(validators, fee_recipient, target_gas_limit, reply) => {
                let _ = reply.send(self.judged_head().map(|()| {
                    validator::proposer_preferences(
                        &self.config,
                        &self.store,
                        &validators,
                        fee_recipient,
                        target_gas_limit,
                    )
                }));
            }
            Command::Bid(slot, parent_root, parent_block_hash, reply) => {
                let bid = self.seen.bid(slot, &parent_root, &parent_block_hash);
                let _ = reply.send(Ok(bid.cloned()));
            }
            Command::MissingColumns(root, reply) => {
                let _ = reply.send(Ok(self.columns.missing(&self.store, &root)));
            }
            Command::Columns(query, reply) => {
                let _ = reply.send(Ok(self.sidecars(query)));
            }
            Command::Blocks(query, reply) => {
                let roots = self.roots(query, Store::canonical_roots);
                let held = roots.iter().filter_map(|root| {
                    self.blocks
                        .get(root)
                        .cloned()
                        .or_else(|| self.stored(|db| db.block(root)).map(Arc::new))
                });
                let _ = reply.send(Ok(held.collect()));
            }
            Command::Envelopes(query, reply) => {
                let roots = self.roots(query, Store::canonical_payloads);
                let held = roots.iter().filter_map(|root| {
                    self.envelopes
                        .get(root)
                        .cloned()
                        .or_else(|| self.stored(|db| db.envelope(root)).map(Arc::new))
                });
                let _ = reply.send(Ok(held.collect()));
            }
            Command::Votes(slot, validators, reply) => {
                let _ = reply.send(self.judged_head().and_then(|()| {
                    validator::slot_votes(&self.config, bls, &self.store, slot, &validators)
                }));
            }
            Command::PtcVote(slot, validators, reply) => {
                let _ = reply.send(self.judged_head().and_then(|()| {
                    validator::ptc_vote(&self.store, slot, &validators, |root| {
                        self.columns.is_available(&self.store, root)
                    })
                }));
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

    /// Validation and the handler of one gossip message.
    fn on_gossip(&mut self, message: Gossip) -> Result<(), Invalid> {
        let bls = &BlstVerifier;
        match message {
            Gossip::Aggregate(signed) => gossip::on_aggregate_and_proof(
                &self.config,
                bls,
                &mut self.store,
                &mut self.pool,
                &mut self.seen,
                &signed,
            ),
            Gossip::AggregateHeader(signed) => gossip::on_aggregate_header(
                &self.config,
                bls,
                &mut self.store,
                &self.pool,
                &self.seen,
                &signed,
            ),
            Gossip::Attestation(single, subnet) => gossip::on_single_attestation(
                &self.config,
                bls,
                &mut self.store,
                &mut self.pool,
                &mut self.seen,
                &single,
                subnet,
            ),
            Gossip::SyncMessage(message, subnet) => {
                let head_root = self.publish.borrow().head.root;
                gossip::on_sync_message(
                    bls,
                    &self.store,
                    &mut self.pool,
                    &mut self.seen,
                    &message,
                    subnet,
                    &head_root,
                )
            }
            Gossip::Contribution(signed) => {
                let head_root = self.publish.borrow().head.root;
                gossip::on_contribution_and_proof(
                    bls,
                    &self.store,
                    &mut self.pool,
                    &mut self.seen,
                    &signed,
                    &head_root,
                )
            }
            Gossip::ProposerSlashing(slashing) => gossip::on_proposer_slashing(
                &self.config,
                bls,
                &self.store,
                &mut self.pool,
                &mut self.seen,
                &slashing,
            ),
            Gossip::AttesterSlashing(slashing) => gossip::on_attester_slashing(
                &self.config,
                bls,
                &mut self.store,
                &mut self.pool,
                &mut self.seen,
                &slashing,
            ),
            Gossip::Preferences(signed) => gossip::on_proposer_preferences(
                &self.config,
                bls,
                &self.store,
                &mut self.seen,
                &signed,
            ),
            Gossip::Bid(signed) => {
                let previous = Slot(signed.message.slot.0.saturating_sub(1));
                let after_ptc_deadline = self.clock.elapsed_in(previous)
                    >= self.config.slot_duration_ms * PAYLOAD_ATTESTATION_DUE_BPS / 10_000;
                gossip::on_bid(
                    &self.config,
                    bls,
                    &self.store,
                    &mut self.seen,
                    &signed,
                    after_ptc_deadline,
                )
            }
            Gossip::Column(sidecar, subnet) => {
                let root = sidecar.beacon_block_root;
                self.columns
                    .on_sidecar(&self.kzg, &self.store, sidecar, subnet)?;
                if self.columns.is_available(&self.store, &root) {
                    self.apply_pending(root);
                }
                Ok(())
            }
        }
    }

    /// The sidecars held that a peer's request names, in slot and column order.
    fn sidecars(&self, query: ColumnsQuery) -> Vec<DataColumnSidecar> {
        let wanted: Vec<(Bytes32, Vec<u64>)> = match query {
            ColumnsQuery::Range {
                start,
                count,
                columns,
            } => self
                .roots(BlocksQuery::Range { start, count }, Store::canonical_roots)
                .into_iter()
                .map(|root| (root, columns.clone()))
                .collect(),
            ColumnsQuery::Roots(roots) => roots,
        };
        wanted
            .iter()
            .flat_map(|(root, columns)| {
                columns.iter().filter_map(|index| {
                    self.columns
                        .get(root, *index)
                        .cloned()
                        .or_else(|| self.stored(|db| db.column(root, *index)))
                })
            })
            .take(MAX_SIDECARS_SERVED)
            .collect()
    }

    /// Reads from the database, when there is one. A failed read is logged and answered
    /// as nothing held: a peer's request is not what stops the node.
    fn stored<T>(
        &self,
        read: impl FnOnce(&BeaconDb) -> Result<Option<T>, verity_db::StorageError>,
    ) -> Option<T> {
        match read(self.db.as_ref()?) {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(%error, "cannot read the database");
                None
            }
        }
    }

    /// The block roots a peer's request names, oldest first; by range, those `canonical`
    /// finds on the chain the head ends.
    fn roots(
        &self,
        query: BlocksQuery,
        canonical: fn(&Store, Slot) -> Vec<(Slot, Bytes32)>,
    ) -> Vec<Bytes32> {
        match query {
            BlocksQuery::Range { start, count } => {
                // Below the finalized block the store holds nothing; the database does.
                let finalized_slot = self.publish.borrow().finalized_slot;
                let end = Slot(start.0.saturating_add(count));
                let stored = self
                    .stored(|db| db.finalized_roots(start, end.min(finalized_slot)).map(Some))
                    .unwrap_or_default();
                stored
                    .into_iter()
                    .chain(
                        canonical(&self.store, start)
                            .into_iter()
                            .take_while(|(slot, _)| *slot < end),
                    )
                    .map(|(_, root)| root)
                    .collect()
            }
            BlocksQuery::Roots(roots) => roots,
        }
    }

    /// Writes what the finalization just seen settled: the blocks from the last one
    /// written up to the finalized block, the payloads and columns that chain went on
    /// with, and the finalized state a restart begins from — one batch. Called before the
    /// task lets go of what the store pruned.
    ///
    /// A failure is logged and the node goes on: it then serves and restarts from the
    /// last finalization that was written, and the next one is tried whole.
    fn persist(&mut self, finalized: Checkpoint) {
        let Some(db) = &mut self.db else {
            return;
        };
        let Settled {
            chain,
            envelopes,
            continues,
        } = settled(
            &self.blocks,
            &self.envelopes,
            self.persisted,
            finalized.root,
        );
        let columns: Vec<&DataColumnSidecar> = envelopes
            .iter()
            .flat_map(|(root, _)| {
                self.columns
                    .custody()
                    .iter()
                    .filter_map(|index| self.columns.get(root, *index))
            })
            .collect();

        let Some(mut anchor) = self.store.state(&finalized.root).cloned() else {
            return;
        };
        let start = helpers::start_slot(finalized.epoch);
        if anchor.slot < start
            && let Err(reason) = process_slots(&self.config, &BlstVerifier, &mut anchor, start)
        {
            tracing::error!(%reason, "cannot advance the finalized state to its epoch");
            return;
        }

        let first = chain.first().map(|(_, block)| block.message.slot);
        let served_from = match (self.stored_from, continues) {
            (Some(_), true) => None,
            _ => first,
        };
        let blocks: Vec<_> = chain
            .iter()
            .map(|(root, block)| (*root, &**block))
            .collect();
        let envelopes: Vec<_> = envelopes
            .iter()
            .map(|(root, envelope)| (*root, &**envelope))
            .collect();
        let commit = FinalizedCommit {
            blocks: &blocks,
            envelopes: &envelopes,
            columns: &columns,
            anchor: &anchor,
            served_from,
        };
        if let Err(error) = db.commit_finalized(&commit) {
            tracing::error!(%error, epoch = finalized.epoch, "cannot write the finalization");
            return;
        }
        if !continues && self.stored_from.is_some() {
            tracing::warn!(
                from = ?first,
                "the finalized chain does not continue what the database held"
            );
        }
        self.persisted = finalized.root;
        self.stored_from = served_from.or(self.stored_from);

        let now = self.store.current_slot().0;
        let floor = |epochs: u64| Slot(now.saturating_sub(epochs * helpers::SLOTS_PER_EPOCH));
        let blocks_floor = floor(MIN_EPOCHS_FOR_BLOCK_REQUESTS);
        match db.prune(
            blocks_floor,
            floor(MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS),
        ) {
            Ok(()) => self.stored_from = self.stored_from.map(|from| from.max(blocks_floor)),
            Err(error) => tracing::warn!(%error, "cannot prune the database"),
        }
        tracing::debug!(
            epoch = finalized.epoch,
            blocks = blocks.len(),
            payloads = envelopes.len(),
            columns = columns.len(),
            "finalization written"
        );
    }

    fn keep_pending(&mut self, envelope: Box<SignedExecutionPayloadEnvelope>) {
        let root = envelope.message.beacon_block_root;
        if self
            .pending
            .iter()
            .any(|kept| kept.message.beacon_block_root == root)
        {
            return;
        }
        if self.pending.len() == PENDING_ENVELOPES {
            self.pending.pop_front();
        }
        self.pending.push_back(envelope);
    }

    fn import_envelope(
        &mut self,
        envelope: &SignedExecutionPayloadEnvelope,
        data_required: bool,
    ) -> Result<(), Invalid> {
        let block_root = envelope.message.beacon_block_root;
        // `is_data_available`, where `on_execution_payload_envelope` asserts it.
        if data_required
            && self.store.contains(&block_root)
            && !self.columns.is_available(&self.store, &block_root)
        {
            return Err(DATA_UNAVAILABLE);
        }
        let timely = self.store.slot_of(&block_root).is_some_and(|slot| {
            self.clock.elapsed_in(slot) < self.config.slot_duration_ms * PAYLOAD_DUE_BPS / 10_000
        });
        match &self.engine {
            Some(engine) => gossip::on_execution_payload_envelope(
                &self.config,
                &BlstVerifier,
                engine,
                &mut self.store,
                &mut self.seen,
                envelope,
                timely,
            ),
            None => gossip::on_execution_payload_envelope(
                &self.config,
                &BlstVerifier,
                &NoEngine,
                &mut self.store,
                &mut self.seen,
                envelope,
                timely,
            ),
        }
    }

    /// Applies the envelope that was waiting for the block just imported, or for the
    /// column that just completed its data, if there is one. One whose columns are still
    /// missing goes on waiting.
    fn apply_pending(&mut self, block_root: Bytes32) {
        let Some(position) = self
            .pending
            .iter()
            .position(|envelope| envelope.message.beacon_block_root == block_root)
        else {
            return;
        };
        let Some(envelope) = self.pending.remove(position) else {
            return;
        };
        match self.import_envelope(&envelope, true) {
            Ok(()) => {
                self.stale = Some(After::Publish);
                self.envelopes.insert(block_root, Arc::from(envelope));
                tracing::debug!(block_root = %short(&block_root), "held payload imported");
            }
            Err(reason) if reason == DATA_UNAVAILABLE => self.pending.push_back(envelope),
            Err(reason) => {
                tracing::debug!(block_root = %short(&block_root), %reason, "pending envelope rejected");
            }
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
        let before = *self.publish.borrow();
        let finalized = self.store.finalized();
        if finalized != before.finalized {
            self.persist(finalized);
        }
        let view = ChainView::of(
            &self.store,
            self.stored_from.unwrap_or_else(|| {
                // Without a database blocks are kept, and served, from the finalized
                // block on — and the anchor's was never held.
                self.store
                    .slot_of(&finalized.root)
                    .unwrap_or_default()
                    .max(self.unserved_below)
            }),
        );
        self.publish.send_if_modified(|published| {
            let changed = *published != view;
            *published = view;
            changed
        });
        // Finality advances on an import or on the tick into a new epoch; either way it is
        // first seen here.
        if view.finalized != before.finalized {
            self.columns.prune(&self.store);
            self.blocks.retain(|root, _| self.store.contains(root));
            self.envelopes.retain(|root, _| self.store.contains(root));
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

/// What a finalization settles of the blocks and envelopes held.
struct Settled {
    /// The blocks after the one written last, up to the finalized one, oldest first.
    chain: Vec<(Bytes32, Arc<SignedBeaconBlock>)>,
    /// The envelopes of the payloads that chain went on with, by block root.
    envelopes: Vec<(Bytes32, Arc<SignedExecutionPayloadEnvelope>)>,
    /// Whether `chain` links to the block written last.
    continues: bool,
}

/// Walks back from `finalized` to `persisted`, the block written last.
///
/// A payload is part of the chain when the next block built on it. The finalized block's
/// own is therefore not settled yet — its child settles it, at the next finalization —
/// and the one settled first is `persisted`'s, which is why its envelope is still held.
fn settled(
    blocks: &HashMap<Bytes32, Arc<SignedBeaconBlock>>,
    envelopes: &HashMap<Bytes32, Arc<SignedExecutionPayloadEnvelope>>,
    persisted: Bytes32,
    finalized: Bytes32,
) -> Settled {
    let mut chain = Vec::new();
    let mut root = finalized;
    while root != persisted
        && let Some(block) = blocks.get(&root)
    {
        chain.push((root, Arc::clone(block)));
        root = block.message.parent_root;
    }
    chain.reverse();
    let continues = root == persisted;

    let built_on: Vec<Bytes32> = chain
        .iter()
        .map(|(_, block)| {
            let bid = &block.message.body.signed_execution_payload_bid.message;
            bid.parent_block_hash
        })
        .collect();
    let roots = chain.iter().map(|(root, _)| *root);
    let (parents, children): (Vec<Bytes32>, &[Bytes32]) = if continues {
        (std::iter::once(persisted).chain(roots).collect(), &built_on)
    } else {
        (roots.collect(), built_on.get(1..).unwrap_or_default())
    };
    let envelopes = parents
        .iter()
        .zip(children)
        .filter_map(|(parent, built_on)| {
            let envelope = envelopes.get(parent)?;
            (envelope.message.payload.block_hash == *built_on)
                .then(|| (*parent, Arc::clone(envelope)))
        })
        .collect();
    Settled {
        chain,
        envelopes,
        continues,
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

#[cfg(test)]
mod tests {
    use libssz_types::{ProgressiveList, SszBitvector, SszList};
    use verity_types::ValidatorIndex;
    use verity_types::beacon::{
        BeaconBlockBody, Eth1Data, ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope,
        ExecutionRequests, SignedExecutionPayloadBid, SyncAggregate,
    };

    use super::*;

    fn requests() -> ExecutionRequests {
        ExecutionRequests {
            builder_preregistrations: None,
            validator_preregistrations: None,
            voluntary_exits: None,
            validator_pq_registrations: None,
            builder_pq_registrations: None,
            deposits: ProgressiveList::new(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
            builder_deposits: Default::default(),
            builder_exits: Default::default(),
        }
    }

    /// A block at `slot` on `parent` whose payload is `hash` and builds on `built_on`.
    fn block(slot: u64, parent: u8, hash: u8, built_on: u8) -> Arc<SignedBeaconBlock> {
        Arc::new(SignedBeaconBlock {
            xmss_signature: None,
            message: BeaconBlock {
                slot: Slot(slot),
                proposer_index: ValidatorIndex(0),
                parent_root: [parent; 32],
                state_root: [0; 32],
                body: BeaconBlockBody {
                    proof: None,
                    vrf_reveal: None,
                    randao_reveal: [0; 96],
                    eth1_data: Eth1Data::default(),
                    graffiti: [0; 32],
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                    sync_aggregate: SyncAggregate {
                        sync_committee_bits: SszBitvector::new(),
                        sync_committee_signature: [0; 96],
                    },
                    bls_to_execution_changes: Default::default(),
                    signed_execution_payload_bid: SignedExecutionPayloadBid {
                        xmss_signature: None,
                        message: ExecutionPayloadBid {
                            parent_block_hash: [built_on; 32],
                            parent_block_root: [parent; 32],
                            block_hash: [hash; 32],
                            prev_randao: [0; 32],
                            fee_recipient: [0; 20],
                            gas_limit: 0,
                            builder_index: 0,
                            slot: Slot(slot),
                            value: 0,
                            execution_payment: 0,
                            blob_kzg_commitments: Default::default(),
                            execution_requests_root: [0; 32],
                        },
                        signature: [0; 96],
                    },
                    payload_attestations: Default::default(),
                    parent_execution_requests: requests(),
                },
            },
            signature: [0; 96],
        })
    }

    /// The envelope of `root`'s payload, whose hash is `hash`.
    fn envelope(root: u8, hash: u8) -> Arc<SignedExecutionPayloadEnvelope> {
        Arc::new(SignedExecutionPayloadEnvelope {
            xmss_signature: None,
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: [0; 32],
                    fee_recipient: [0; 20],
                    state_root: [0; 32],
                    receipts_root: [0; 32],
                    logs_bloom: [0; 256],
                    prev_randao: [0; 32],
                    block_number: 0,
                    gas_limit: 0,
                    gas_used: 0,
                    timestamp: 0,
                    extra_data: SszList::new(),
                    base_fee_per_gas: [0; 32],
                    block_hash: [hash; 32],
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 0,
                    excess_blob_gas: 0,
                    block_access_list: ProgressiveList::new(),
                    slot_number: 0,
                },
                execution_requests: requests(),
                builder_index: 0,
                beacon_block_root: [root; 32],
                parent_beacon_block_root: [0; 32],
            },
            signature: [0; 96],
        })
    }

    /// Roots 1 → 2 → 3 → 4 on a block 0 written last, payload hashes 0xa0 + root. Block 2
    /// built on 1's payload, 3 did not build on 2's, 4 built on 3's. Block 9 is a fork.
    fn held() -> (
        HashMap<Bytes32, Arc<SignedBeaconBlock>>,
        HashMap<Bytes32, Arc<SignedExecutionPayloadEnvelope>>,
    ) {
        let blocks = HashMap::from([
            ([1; 32], block(1, 0, 0xa1, 0xa0)),
            ([2; 32], block(2, 1, 0xa2, 0xa1)),
            ([3; 32], block(4, 2, 0xa3, 0xa1)),
            ([4; 32], block(5, 3, 0xa4, 0xa3)),
            ([9; 32], block(3, 2, 0xa9, 0xa2)),
        ]);
        let envelopes = (0..=4u8)
            .chain([9])
            .map(|root| ([root; 32], envelope(root, 0xa0 + root)))
            .collect();
        (blocks, envelopes)
    }

    fn roots<T>(of: &[(Bytes32, T)]) -> Vec<u8> {
        of.iter().map(|(root, _)| root[0]).collect()
    }

    #[test]
    fn should_settle_the_chain_and_the_payloads_it_went_on_with() {
        let (blocks, envelopes) = held();
        let settled = settled(&blocks, &envelopes, [0; 32], [4; 32]);
        assert!(settled.continues);
        // The fork is not on the way back from the finalized block.
        assert_eq!(roots(&settled.chain), [1, 2, 3, 4]);
        // The block written last had its payload built on, as did 1 and 3; 2's was
        // passed over, and 4's is not settled until 4 has a finalized child.
        assert_eq!(roots(&settled.envelopes), [0, 1, 3]);
    }

    #[test]
    fn should_leave_out_a_payload_whose_envelope_was_never_held() {
        let (blocks, mut envelopes) = held();
        // A node resumed from its database never received its anchor's envelope.
        envelopes.remove(&[0; 32]);
        let settled = settled(&blocks, &envelopes, [0; 32], [4; 32]);
        assert_eq!(roots(&settled.envelopes), [1, 3]);
    }

    #[test]
    fn should_say_when_the_chain_does_not_reach_the_block_written_last() {
        let (blocks, envelopes) = held();
        let settled = settled(&blocks, &envelopes, [7; 32], [4; 32]);
        assert!(!settled.continues);
        assert_eq!(roots(&settled.chain), [1, 2, 3, 4]);
        // Without the block before it, whether 1's parent was built on is not known —
        // and nothing is claimed for it.
        assert_eq!(roots(&settled.envelopes), [1, 3]);
    }

    #[test]
    fn should_settle_nothing_when_finality_stays_on_the_same_block() {
        let (blocks, envelopes) = held();
        let settled = settled(&blocks, &envelopes, [4; 32], [4; 32]);
        assert!(settled.continues);
        assert!(settled.chain.is_empty() && settled.envelopes.is_empty());
    }
}
