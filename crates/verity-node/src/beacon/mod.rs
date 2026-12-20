//! A Gloas beacon node: checkpoint anchor, sync, import, head — and validator duties.
//!
//! # What this is
//!
//! Verity's Gloas node (`docs/design/gloas-interop.md`). It starts from a finalized Gloas
//! state fetched over the Beacon API, syncs forward from it by range, and then follows
//! gossip: every block runs the Gloas state transition with its BLS checks, every payload
//! envelope is matched against the bid its block committed to and put to the execution
//! engine, fork choice picks the head, and finality advances as the chain's does.
//!
//! Given an execution engine (`engine`) and validator keys (`signer`), it also performs
//! those validators' duties (`duties`): it proposes blocks with self-built payloads,
//! attests, votes in the payload-timeliness committee and signs sync-committee messages.
//! Without an engine it follows optimistically and signs nothing.
//!
//! # What this is not
//!
//! A node others can rely on, or one to run where blobs are:
//!
//! - no data column is fetched or published, so availability is never checked and a
//!   proposal that carries blobs cannot be backed by its sidecars;
//! - gossip is still never relayed (`verity_p2p::beacon`), blocks are not served — the
//!   by-range protocols stay outbound-only — and there is no discovery;
//! - a validator's aggregation duties are not performed
//!   (`verity_chain::gloas::validator`).
//!
//! # Tasks
//!
//! The chain task (`chain`) is the single writer of the fork-choice store, and the only
//! caller of the engine for anything the store depends on. [`BeaconNode`] runs one more
//! task that owns the peer table and reads network events; a conversation with a peer
//! (handshake, then a range sync) and each gossip import run in tasks of their own and
//! reach the chain only through its handle. The duty task is driven by the slot clock and
//! reaches the chain the same way.

pub mod anchor;
pub mod chain;
pub mod config;
pub mod duties;
pub mod engine;
pub mod enr;
pub mod range;
pub mod signer;

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libssz::SszDecode;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use verity_chain::gloas::Store;
use verity_chain::gloas::fork_choice::{PARENT_PAYLOAD_UNVERIFIED, UNKNOWN_PARENT};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, GOODBYE_CLIENT_SHUTDOWN,
    GOODBYE_IRRELEVANT_NETWORK, GossipKind, Request, Response, Status,
};
use verity_p2p::multiaddr::Protocol;
use verity_p2p::{Multiaddr, PeerId, identity::Keypair};
use verity_types::gloas::{
    ExecutionAddress, ForkDigest, PayloadAttestationMessage, SignedAggregateAndProof,
    SignedBeaconBlock, SignedContributionAndProof, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

pub use anchor::{Anchor, fetch_anchor};
pub use chain::{ChainHandle, ChainView};
pub use config::NetworkSpec;

use chain::Clock;
use duties::Duties;
use engine::EngineClient;
use signer::Signer;

use crate::error::{ConfigError, NodeError};
use config::epoch_of;

/// How often every connected peer is pinged.
const PING_INTERVAL: Duration = Duration::from_secs(30);

/// How many times one sync asks the peer where its head is now and goes on to it. A peer
/// that keeps naming a head it does not serve is given up on.
const SYNC_ROUNDS: usize = 8;

/// How long to wait before asking again for a head the peer named and could not yet serve.
const SYNC_RETRY: Duration = Duration::from_millis(500);

/// How long shutdown waits for goodbyes to be written before closing connections anyway.
const GOODBYE_GRACE: Duration = Duration::from_millis(500);

/// Everything a beacon node needs to start.
#[derive(Debug)]
pub struct BeaconNodeConfig {
    /// The parsed `config.yaml`.
    pub spec: NetworkSpec,
    /// Base URL of the beacon node to fetch the finalized anchor from.
    pub checkpoint_sync_url: String,
    /// TCP port to listen on, on every interface. Zero asks the OS for one.
    pub tcp_port: u16,
    /// UDP port QUIC listens on. Zero asks the OS for one.
    pub quic_port: u16,
    /// The IPv4 address peers reach this node at. When given, the node signs and logs an
    /// ENR carrying it and the two ports, for clients that take a peer in that form.
    pub enr_address: Option<Ipv4Addr>,
    /// Peers to dial at startup.
    pub peers: Vec<Multiaddr>,
    /// The node's libp2p identity.
    pub keypair: Keypair,
    /// The execution engine. Without one the node follows optimistically.
    pub engine: Option<EngineConfig>,
    /// The validators to perform duties for. Needs an engine.
    pub validator: Option<ValidatorConfig>,
}

/// Where the execution engine is, and the secret that authenticates to it.
#[derive(Debug)]
pub struct EngineConfig {
    /// The engine's authenticated JSON-RPC endpoint.
    pub endpoint: String,
    /// File holding the JWT secret as hex.
    pub jwt_secret: PathBuf,
}

/// What validator duties need.
#[derive(Debug)]
pub struct ValidatorConfig {
    /// File holding one BLS secret key per line, as hex.
    pub keys: PathBuf,
    /// File the slashing-protection record is kept in. Created when absent.
    pub slashing_protection: PathBuf,
    /// Where a proposed payload's fees go.
    pub fee_recipient: ExecutionAddress,
    /// What a proposed block carries as graffiti.
    pub graffiti: Bytes32,
}

/// What the node has exchanged, for logs and tests. Every counter only grows.
#[derive(Debug, Default)]
pub struct BeaconCounters {
    /// `Status` requests this node sent and had answered by a peer on its fork.
    pub statuses_sent: AtomicU64,
    /// `Status` requests peers sent and this node answered.
    pub statuses_answered: AtomicU64,
    /// `Ping` requests this node sent and had answered.
    pub pings_answered_by_peers: AtomicU64,
    /// `MetaData` responses received.
    pub metadata_received: AtomicU64,
    /// Peers turned away for being on another fork or network.
    pub irrelevant_peers: AtomicU64,
    /// Blocks fetched by range and imported.
    pub blocks_synced: AtomicU64,
    /// Payload envelopes fetched by range and imported.
    pub envelopes_synced: AtomicU64,
    /// Range syncs that stopped on an error.
    pub syncs_failed: AtomicU64,
    /// Gossip blocks and envelopes the chain task rejected.
    pub gossip_rejected: AtomicU64,
    /// Gossip votes — aggregates, PTC messages, sync contributions — the chain task took.
    pub gossip_votes: AtomicU64,
    /// Gossip messages decoded, all kinds.
    pub gossip_decoded: AtomicU64,
    /// Gossip blocks decoded.
    pub gossip_blocks: AtomicU64,
    /// Gossip payload envelopes decoded.
    pub gossip_envelopes: AtomicU64,
    /// Gossip messages that were not the SSZ their topic promises.
    pub gossip_undecodable: AtomicU64,
}

impl BeaconCounters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// A running beacon node.
pub struct BeaconNode {
    anchor: Anchor,
    fork_digest: ForkDigest,
    enr: Option<String>,
    handle: BeaconHandle,
    chain: ChainHandle,
    counters: Arc<BeaconCounters>,
    listening: watch::Receiver<Vec<Multiaddr>>,
    shutdown: watch::Sender<bool>,
    peers: JoinHandle<()>,
    duties: Option<JoinHandle<()>>,
    network: verity_p2p::NetworkTask,
}

impl BeaconNode {
    /// Fetches the anchor, joins the network, and starts the peer task.
    ///
    /// # Errors
    ///
    /// [`NodeError::Checkpoint`] when the anchor cannot be had, [`NodeError::Config`] when
    /// the network has already left Gloas behind, and [`NodeError::Network`] when the swarm
    /// cannot bind or dial.
    pub async fn start(config: BeaconNodeConfig) -> Result<Self, NodeError> {
        let (anchor, anchor_state) = fetch_anchor(&config.checkpoint_sync_url, &config.spec)
            .await
            .map_err(NodeError::Checkpoint)?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        let current_slot = config.spec.slot_at(anchor.genesis_time, now_ms);
        let current_epoch = epoch_of(current_slot);
        if current_epoch >= config.spec.next_fork_epoch {
            return Err(NodeError::Config(ConfigError::UnsupportedSetting {
                setting: "fork schedule",
                reason: format!(
                    "the network is at epoch {current_epoch}, past the fork after Gloas (epoch \
                     {}), which this build has no containers for",
                    config.spec.next_fork_epoch
                ),
            }));
        }
        // Computed once. A blob-parameter-only fork changes the digest at its epoch; a
        // node that is still running then must be restarted, which is stated rather than
        // handled because nothing here survives a fork boundary yet anyway.
        let fork_digest = config
            .spec
            .fork_digest(anchor.genesis_validators_root, current_epoch);

        tracing::info!(
            anchor_slot = anchor.block_slot.0,
            anchor_root = %hex::encode(anchor.block_root),
            finalized_epoch = anchor.finalized_epoch(),
            fork_digest = %hex::encode(fork_digest),
            "anchored at a finalized Gloas checkpoint"
        );

        let enr = match config.enr_address {
            Some(address) => Some(
                enr::local_enr(
                    &config.keypair,
                    address,
                    config.tcp_port,
                    config.quic_port,
                    fork_digest,
                    &config.spec,
                )
                .map_err(|reason| {
                    NodeError::Config(ConfigError::UnsupportedSetting {
                        setting: "ENR address",
                        reason,
                    })
                })?,
            ),
            None => None,
        };
        if let Some(enr) = &enr {
            tracing::info!(%enr, "this node's record");
        }

        let listen = vec![
            Multiaddr::from(Ipv4Addr::UNSPECIFIED).with(Protocol::Tcp(config.tcp_port)),
            Multiaddr::from(Ipv4Addr::UNSPECIFIED)
                .with(Protocol::Udp(config.quic_port))
                .with(Protocol::QuicV1),
        ];
        let mut network = BeaconConfig::new(config.keypair, listen, fork_digest);
        network.peers = config.peers;
        let (handle, events, network_task) = verity_p2p::beacon::spawn(network)
            .await
            .map_err(NodeError::Network)?;
        tracing::info!(peer_id = %handle.local_peer_id(), "beacon network started");

        let engine = match &config.engine {
            Some(engine) => Some(
                EngineClient::new(engine.endpoint.clone(), &engine.jwt_secret)
                    .map_err(NodeError::Config)?,
            ),
            None => None,
        };
        let signer = match (&config.validator, &engine) {
            (Some(validator), Some(_)) => Some(
                Signer::load(
                    &validator.keys,
                    &validator.slashing_protection,
                    &anchor_state,
                    current_slot,
                )
                .map_err(NodeError::Config)?,
            ),
            (Some(_), None) => {
                return Err(NodeError::Config(ConfigError::UnsupportedSetting {
                    setting: "validator keys",
                    reason: "a validator needs an execution engine: a payload nobody executed \
                             must not be voted for or built on"
                        .to_string(),
                }));
            }
            (None, _) => None,
        };

        // The chain task stops by itself when the last handle to it is dropped.
        let (chain, _chain_task) = chain::spawn(
            Store::new(anchor_state),
            &config.spec,
            anchor.genesis_time,
            engine.clone(),
        );

        let counters = Arc::new(BeaconCounters::default());
        let syncing = Arc::new(Mutex::new(()));
        let (listening_tx, listening) = watch::channel(Vec::new());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = PeerTask {
            handle: handle.clone(),
            events,
            anchor,
            fork_digest,
            chain: chain.clone(),
            counters: Arc::clone(&counters),
            connected: HashSet::new(),
            syncing: Arc::clone(&syncing),
            listening: listening_tx,
            shutdown: shutdown_rx,
        };

        let duties = match (signer, engine, config.validator) {
            (Some(signer), Some(engine), Some(validator)) => {
                let duties = Duties {
                    clock: Clock::new(anchor.genesis_time, config.spec.clone()),
                    chain: chain.clone(),
                    network: handle.clone(),
                    engine,
                    signer,
                    fee_recipient: validator.fee_recipient,
                    graffiti: validator.graffiti,
                    syncing,
                };
                Some(tokio::spawn(duties.run(shutdown.subscribe())))
            }
            _ => None,
        };

        Ok(Self {
            anchor,
            fork_digest,
            enr,
            handle,
            chain,
            counters,
            listening,
            shutdown,
            peers: tokio::spawn(task.run()),
            duties,
            network: network_task,
        })
    }

    /// The checkpoint the node started from.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// The head and checkpoints the chain task last published.
    #[must_use]
    pub fn view(&self) -> ChainView {
        self.chain.view()
    }

    /// A receiver that wakes when the head or a checkpoint moves.
    #[must_use]
    pub fn watch_view(&self) -> watch::Receiver<ChainView> {
        self.chain.watch()
    }

    /// The fork digest the node is on.
    #[must_use]
    pub const fn fork_digest(&self) -> ForkDigest {
        self.fork_digest
    }

    /// This node's peer ID.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        self.handle.local_peer_id()
    }

    /// This node's signed record, when it was given an address to advertise.
    #[must_use]
    pub fn enr(&self) -> Option<&str> {
        self.enr.as_deref()
    }

    /// What the node has exchanged so far.
    #[must_use]
    pub fn counters(&self) -> Arc<BeaconCounters> {
        Arc::clone(&self.counters)
    }

    /// The addresses the node is listening on, as they are bound.
    #[must_use]
    pub fn listening(&self) -> watch::Receiver<Vec<Multiaddr>> {
        self.listening.clone()
    }

    /// Resolves when the network task has stopped on its own, which is always a failure.
    pub async fn wait_for_runtime_error(&mut self) -> NodeError {
        match (&mut self.network).await {
            Ok(Err(error)) => NodeError::Network(error),
            Ok(Ok(())) | Err(_) => NodeError::Network(verity_p2p::BuildError::Listen(
                "the network task stopped".to_string(),
            )),
        }
    }

    /// Says goodbye to every peer and stops.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        if let Some(duties) = self.duties {
            let _ = duties.await;
        }
        let _ = self.peers.await;
        self.network.abort();
    }
}

/// The task that owns the peer table.
struct PeerTask {
    handle: BeaconHandle,
    events: BeaconEvents,
    anchor: Anchor,
    fork_digest: ForkDigest,
    chain: ChainHandle,
    counters: Arc<BeaconCounters>,
    connected: HashSet<PeerId>,
    /// Held for the length of a range sync, so that two peers connecting together, or a
    /// burst of gossip that does not link, start one sync and not several.
    syncing: Arc<Mutex<()>>,
    listening: watch::Sender<Vec<Multiaddr>>,
    shutdown: watch::Receiver<bool>,
}

impl PeerTask {
    async fn run(mut self) {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown.changed() => break,
                event = self.events.recv() => match event {
                    Some(event) => self.on_event(event).await,
                    None => return,
                },
                _ = ping.tick() => self.ping_all(),
            }
        }
        self.say_goodbye().await;
    }

    async fn on_event(&mut self, event: BeaconEvent) {
        match event {
            BeaconEvent::NewListenAddr(address) => {
                tracing::info!(%address, "listening");
                self.listening
                    .send_modify(|addresses| addresses.push(address));
            }
            BeaconEvent::PeerConnected { peer, direction } => {
                tracing::info!(%peer, ?direction, "peer connected");
                self.connected.insert(peer);
                // The dialer opens the handshake; a peer that dialed us will send its
                // status, and that arrives as a `StatusRequest`.
                if direction == verity_p2p::Direction::Outbound {
                    tokio::spawn(self.conversation().open(peer));
                }
            }
            BeaconEvent::PeerDisconnected { peer, reason, .. } => {
                tracing::info!(%peer, ?reason, "peer disconnected");
                self.connected.remove(&peer);
            }
            BeaconEvent::ConnectionFailed {
                peer,
                direction,
                failure,
            } => tracing::warn!(?peer, ?direction, ?failure, "connection failed"),
            BeaconEvent::PeerIdentified { peer, agent } => {
                tracing::info!(%peer, %agent, "peer identified");
            }
            BeaconEvent::Goodbye { peer, reason } => {
                tracing::info!(%peer, reason, "peer said goodbye");
            }
            BeaconEvent::StatusRequest {
                peer,
                status,
                channel,
            } => {
                let ours = self.conversation().status();
                if self.handle.respond_status(channel, ours).await.is_ok() {
                    BeaconCounters::bump(&self.counters.statuses_answered);
                }
                tokio::spawn(self.conversation().after_status(peer, status));
            }
            BeaconEvent::Gossip {
                kind,
                source,
                payload,
            } => self.on_gossip(kind, source, &payload),
        }
    }

    /// Blocks, payload envelopes and votes go to the chain task; a builder's bid is decoded
    /// and counted, as this node takes none.
    fn on_gossip(&self, kind: GossipKind, source: PeerId, payload: &[u8]) {
        let conversation = self.conversation();
        match kind {
            GossipKind::BeaconBlock => {
                let Ok(block) = SignedBeaconBlock::from_ssz_bytes(payload) else {
                    return undecodable(&self.counters, kind, source, payload);
                };
                BeaconCounters::bump(&self.counters.gossip_decoded);
                BeaconCounters::bump(&self.counters.gossip_blocks);
                tokio::spawn(conversation.on_gossip_block(source, block));
            }
            GossipKind::ExecutionPayload => {
                let Ok(envelope) = SignedExecutionPayloadEnvelope::from_ssz_bytes(payload) else {
                    return undecodable(&self.counters, kind, source, payload);
                };
                BeaconCounters::bump(&self.counters.gossip_decoded);
                BeaconCounters::bump(&self.counters.gossip_envelopes);
                tokio::spawn(conversation.on_gossip_envelope(source, envelope));
            }
            GossipKind::PayloadAttestationMessage => {
                let Ok(message) = PayloadAttestationMessage::from_ssz_bytes(payload) else {
                    return undecodable(&self.counters, kind, source, payload);
                };
                BeaconCounters::bump(&self.counters.gossip_decoded);
                tokio::spawn(async move {
                    let result = conversation.chain.offer_payload_attestation(message).await;
                    conversation.on_gossip_vote(kind, result);
                });
            }
            GossipKind::AggregateAndProof => {
                let Ok(signed) = SignedAggregateAndProof::from_ssz_bytes(payload) else {
                    return undecodable(&self.counters, kind, source, payload);
                };
                BeaconCounters::bump(&self.counters.gossip_decoded);
                tokio::spawn(async move {
                    let aggregate = signed.message.aggregate;
                    let result = conversation.chain.offer_attestation(aggregate).await;
                    conversation.on_gossip_vote(kind, result);
                });
            }
            GossipKind::SyncContribution => {
                let Ok(signed) = SignedContributionAndProof::from_ssz_bytes(payload) else {
                    return undecodable(&self.counters, kind, source, payload);
                };
                BeaconCounters::bump(&self.counters.gossip_decoded);
                tokio::spawn(async move {
                    let contribution = signed.message.contribution;
                    let result = conversation.chain.offer_contribution(contribution).await;
                    conversation.on_gossip_vote(kind, result);
                });
            }
            GossipKind::ExecutionPayloadBid => {
                match SignedExecutionPayloadBid::from_ssz_bytes(payload) {
                    Ok(signed) => {
                        BeaconCounters::bump(&self.counters.gossip_decoded);
                        let bid = &signed.message;
                        tracing::debug!(
                            slot = bid.slot.0,
                            builder = bid.builder_index,
                            value = bid.value,
                            "gossip payload bid"
                        );
                    }
                    Err(_) => undecodable(&self.counters, kind, source, payload),
                }
            }
            // Published on, never subscribed to: nothing arrives here.
            GossipKind::Attestation(_) | GossipKind::SyncCommittee(_) => {}
        }
    }

    fn conversation(&self) -> Conversation {
        Conversation {
            handle: self.handle.clone(),
            anchor: self.anchor,
            fork_digest: self.fork_digest,
            chain: self.chain.clone(),
            counters: Arc::clone(&self.counters),
            syncing: Arc::clone(&self.syncing),
        }
    }

    fn ping_all(&self) {
        for peer in self.connected.iter().copied() {
            let handle = self.handle.clone();
            let counters = Arc::clone(&self.counters);
            tokio::spawn(async move {
                match handle.request(peer, Request::Ping(0)).await {
                    Ok(Response::Pong(seq_number)) => {
                        BeaconCounters::bump(&counters.pings_answered_by_peers);
                        tracing::debug!(%peer, seq_number, "pong");
                    }
                    other => tracing::debug!(%peer, ?other, "ping went unanswered"),
                }
            });
        }
    }

    async fn say_goodbye(&self) {
        for peer in self.connected.iter().copied() {
            let handle = self.handle.clone();
            tokio::spawn(async move {
                let _ = handle
                    .request(peer, Request::Goodbye(GOODBYE_CLIENT_SHUTDOWN))
                    .await;
            });
        }
        if !self.connected.is_empty() {
            tokio::time::sleep(GOODBYE_GRACE).await;
        }
    }
}

/// One peer's handshake and what follows it. Owns nothing but handles.
struct Conversation {
    handle: BeaconHandle,
    anchor: Anchor,
    fork_digest: ForkDigest,
    chain: ChainHandle,
    counters: Arc<BeaconCounters>,
    syncing: Arc<Mutex<()>>,
}

impl Conversation {
    /// What this node tells a peer about itself: the head and finalized checkpoint the
    /// chain task holds, and the anchor as the earliest block it ever had.
    fn status(&self) -> Status {
        self.chain
            .view()
            .status(self.fork_digest, self.anchor.block_slot)
    }

    /// A gossip block: imported, or — when it does not link to what the store holds — the
    /// cue to fetch the gap from the peer that forwarded it and then try once more. The
    /// peer forwards a block before it can serve it by range, so the gap ends one slot
    /// short of the block itself.
    async fn on_gossip_block(self, source: PeerId, block: SignedBeaconBlock) {
        let slot = block.message.slot;
        let mut result = self.chain.offer_block(block.clone()).await;
        if matches!(result, Err(reason) if reason == UNKNOWN_PARENT || reason == PARENT_PAYLOAD_UNVERIFIED)
        {
            tracing::debug!(slot = slot.0, %source, "gossip block does not link; syncing");
            self.sync(source, Slot(slot.0.saturating_sub(1))).await;
            result = self.chain.import_block(block).await;
        }
        match result {
            Ok(_) => {}
            // Still unlinked: a sync that was already running owns the gap and will reach
            // this slot by range.
            Err(reason) if reason == UNKNOWN_PARENT || reason == PARENT_PAYLOAD_UNVERIFIED => {
                tracing::debug!(slot = slot.0, %reason, %source, "gossip block left to the running sync");
            }
            Err(reason) => {
                BeaconCounters::bump(&self.counters.gossip_rejected);
                tracing::warn!(slot = slot.0, %reason, %source, "gossip block rejected");
            }
        }
    }

    /// What became of a vote from gossip. A refusal is routine — a vote for a block this
    /// node has not seen, or one it already counted — and only worth a debug line.
    fn on_gossip_vote(&self, kind: GossipKind, result: Result<(), verity_chain::gloas::Invalid>) {
        match result {
            Ok(()) => BeaconCounters::bump(&self.counters.gossip_votes),
            Err(reason) => tracing::debug!(?kind, %reason, "gossip vote not taken"),
        }
    }

    /// A gossip payload envelope. One that arrives ahead of its block is kept by the chain
    /// task and applied when the block is; one that is lost is fetched by range when the
    /// next block turns out to build on it.
    async fn on_gossip_envelope(self, source: PeerId, envelope: SignedExecutionPayloadEnvelope) {
        let block_root = envelope.message.beacon_block_root;
        if let Err(reason) = self.chain.offer_envelope(envelope).await {
            BeaconCounters::bump(&self.counters.gossip_rejected);
            tracing::debug!(
                block_root = %hex::encode(block_root),
                %reason,
                %source,
                "gossip payload envelope not imported"
            );
        }
    }

    /// Opens the handshake with a peer this node dialed.
    async fn open(self, peer: PeerId) {
        let ours = self.status();
        match self.handle.request(peer, Request::Status(ours)).await {
            Ok(Response::Status(theirs)) => {
                if theirs.fork_digest == self.fork_digest {
                    BeaconCounters::bump(&self.counters.statuses_sent);
                }
                self.after_status(peer, theirs).await;
            }
            other => tracing::warn!(%peer, ?other, "status handshake failed"),
        }
    }

    /// What follows once the peer's status is known, whoever asked first.
    async fn after_status(self, peer: PeerId, theirs: Status) {
        if theirs.fork_digest != self.fork_digest {
            BeaconCounters::bump(&self.counters.irrelevant_peers);
            tracing::warn!(
                %peer,
                theirs = %hex::encode(theirs.fork_digest),
                ours = %hex::encode(self.fork_digest),
                "peer is on another fork; saying goodbye"
            );
            let _ = self
                .handle
                .request(peer, Request::Goodbye(GOODBYE_IRRELEVANT_NETWORK))
                .await;
            let _ = self.handle.disconnect(peer).await;
            return;
        }
        tracing::info!(
            %peer,
            head_slot = theirs.head_slot.0,
            head_root = %hex::encode(theirs.head_root),
            finalized_epoch = theirs.finalized_epoch,
            "peer status"
        );

        match self.handle.request(peer, Request::MetaData).await {
            Ok(Response::MetaData(metadata)) => {
                BeaconCounters::bump(&self.counters.metadata_received);
                tracing::info!(
                    %peer,
                    seq_number = metadata.seq_number,
                    custody_group_count = metadata.custody_group_count,
                    "peer metadata"
                );
            }
            other => tracing::warn!(%peer, ?other, "metadata request failed"),
        }

        if theirs.head_slot > self.chain.view().head.slot {
            self.sync(peer, theirs.head_slot).await;
        }
    }

    /// Range-syncs from `peer` up to `to_slot`, unless a sync is already running — and then
    /// on to wherever the peer's head has moved meanwhile, until this node stands level
    /// with it.
    ///
    /// The lock is what tells the duty task the head is not the tip (`duties`), so it must
    /// not be released on reaching a head the peer named seconds ago: a sync of a few dozen
    /// blocks takes slots, and a validator released there proposes on a stale parent.
    async fn sync(&self, peer: PeerId, mut to_slot: Slot) {
        // A sync already in progress is covering the same history; let it.
        let Ok(_guard) = self.syncing.try_lock() else {
            return;
        };
        for _ in 0..SYNC_ROUNDS {
            if !self.sync_range(peer, to_slot).await {
                return;
            }
            let head_slot = self.chain.view().head.slot;
            match self
                .handle
                .request(peer, Request::Status(self.status()))
                .await
            {
                Ok(Response::Status(theirs)) if theirs.head_slot > head_slot => {
                    // The peer names a block before it can serve it by range.
                    if theirs.head_slot == to_slot {
                        tokio::time::sleep(SYNC_RETRY).await;
                    }
                    to_slot = theirs.head_slot;
                }
                _ => return,
            }
        }
    }

    /// One range sync up to `to_slot`. Says whether it completed.
    async fn sync_range(&self, peer: PeerId, to_slot: Slot) -> bool {
        let from_slot = self.chain.view().head.slot;
        match range::sync(&self.handle, &self.chain, peer, self.fork_digest, to_slot).await {
            Ok(report) => {
                self.counters
                    .blocks_synced
                    .fetch_add(report.blocks, Ordering::Relaxed);
                self.counters
                    .envelopes_synced
                    .fetch_add(report.envelopes, Ordering::Relaxed);
                let view = self.chain.view();
                tracing::info!(
                    %peer,
                    blocks = report.blocks,
                    envelopes = report.envelopes,
                    from_slot = from_slot.0,
                    head_slot = view.head.slot.0,
                    head_root = %hex::encode(view.head.root),
                    finalized_epoch = view.finalized.epoch,
                    "synced"
                );
                true
            }
            Err(error) => {
                BeaconCounters::bump(&self.counters.syncs_failed);
                tracing::warn!(%peer, %error, "range sync stopped");
                false
            }
        }
    }
}

fn undecodable(counters: &BeaconCounters, kind: GossipKind, source: PeerId, payload: &[u8]) {
    BeaconCounters::bump(&counters.gossip_undecodable);
    tracing::warn!(?kind, bytes = payload.len(), %source, "undecodable gossip");
}
