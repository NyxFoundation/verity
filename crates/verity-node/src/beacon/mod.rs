//! A Gloas beacon node, as far as the wire: checkpoint anchor, handshake, observation.
//!
//! # What this is
//!
//! The first stage of Verity's Gloas support, and deliberately only the outermost one. It
//! starts from a finalized Gloas state fetched over the Beacon API, joins the network with
//! the right fork digest, and holds a conversation a beacon client accepts: `Status` in
//! both directions, `Ping` and `MetaData` answered, blocks and payload envelopes requested
//! by range and checked structurally, gossip received and decoded.
//!
//! # What this is not
//!
//! A consensus client. In the architecture's terms (`docs/src/reference/architecture.md`)
//! this is I/O Edge code with an empty Runtime Shell behind it: there is no Gloas state
//! transition, no fork choice, and no BLS verification in the tree, so nothing received is
//! ever *believed*. The consequences are designed in rather than papered over:
//!
//! - the node's `Status` never moves off its anchor, because a head it has not verified is
//!   not its head;
//! - gossip is decoded and counted, then dropped — and never relayed (`verity_p2p::beacon`);
//! - blocks fetched by range are checked for what hashes can prove and then discarded.
//!
//! The lean pipeline beside this module — verification stage, single writer, sync service —
//! is the shape the Gloas node grows into. Each stage arrives when the capability behind it
//! does; this module is what exists until then, and it shrinks as they land.
//!
//! # One task, no shared state
//!
//! [`BeaconNode`] runs one task that owns the peer table and reads network events. A
//! conversation with a peer (handshake, then a range walk) runs in its own task and reports
//! back through the counters; the anchor it reads is `Copy` and never changes.

pub mod anchor;
pub mod config;
pub mod enr;
pub mod range;

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libssz::SszDecode;
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, GOODBYE_CLIENT_SHUTDOWN,
    GOODBYE_IRRELEVANT_NETWORK, GossipKind, Request, Response, Status,
};
use verity_p2p::multiaddr::Protocol;
use verity_p2p::{Multiaddr, PeerId, identity::Keypair};
use verity_types::gloas::{
    ForkDigest, PayloadAttestationMessage, SignedAggregateAndProof, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

pub use anchor::{Anchor, fetch_anchor};
pub use config::NetworkSpec;

use crate::error::{ConfigError, NodeError};
use config::epoch_of;

/// How often every connected peer is pinged.
const PING_INTERVAL: Duration = Duration::from_secs(30);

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
    /// Blocks fetched by range, decoded, and linked back to the anchor.
    pub blocks_walked: AtomicU64,
    /// Payload envelopes fetched by range and matched to their blocks.
    pub envelopes_walked: AtomicU64,
    /// Range walks that stopped on an error.
    pub walks_failed: AtomicU64,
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
    counters: Arc<BeaconCounters>,
    listening: watch::Receiver<Vec<Multiaddr>>,
    shutdown: watch::Sender<bool>,
    peers: JoinHandle<()>,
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
        let anchor = fetch_anchor(&config.checkpoint_sync_url, &config.spec)
            .await
            .map_err(NodeError::Checkpoint)?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        let current_epoch = epoch_of(config.spec.slot_at(anchor.genesis_time, now_ms));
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

        let counters = Arc::new(BeaconCounters::default());
        let (listening_tx, listening) = watch::channel(Vec::new());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = PeerTask {
            handle: handle.clone(),
            events,
            anchor,
            fork_digest,
            counters: Arc::clone(&counters),
            connected: HashSet::new(),
            walked: Arc::new(Mutex::new((anchor.block_slot, anchor.block_root))),
            listening: listening_tx,
            shutdown: shutdown_rx,
        };

        Ok(Self {
            anchor,
            fork_digest,
            enr,
            handle,
            counters,
            listening,
            shutdown,
            peers: tokio::spawn(task.run()),
            network: network_task,
        })
    }

    /// The checkpoint the node started from.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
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
    counters: Arc<BeaconCounters>,
    connected: HashSet<PeerId>,
    /// How far a range walk has reached: the anchor at first, then the last block a walk
    /// linked back to it. Locked for the length of a walk, so that two peers connecting
    /// together do not each serve the same history, and so that a peer's periodic
    /// re-`Status` continues from here instead of starting over. This is where the node has
    /// *looked*, not what it believes: it never reaches `Status`.
    walked: Arc<Mutex<(Slot, Bytes32)>>,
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
                let ours = self.anchor.status(self.fork_digest);
                if self.handle.respond_status(channel, ours).await.is_ok() {
                    BeaconCounters::bump(&self.counters.statuses_answered);
                }
                tokio::spawn(self.conversation().after_status(peer, status));
            }
            BeaconEvent::Gossip {
                kind,
                source,
                payload,
            } => observe_gossip(&self.counters, kind, source, &payload),
        }
    }

    fn conversation(&self) -> Conversation {
        Conversation {
            handle: self.handle.clone(),
            anchor: self.anchor,
            fork_digest: self.fork_digest,
            counters: Arc::clone(&self.counters),
            walked: Arc::clone(&self.walked),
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
    counters: Arc<BeaconCounters>,
    walked: Arc<Mutex<(Slot, Bytes32)>>,
}

impl Conversation {
    /// Opens the handshake with a peer this node dialed.
    async fn open(self, peer: PeerId) {
        let ours = self.anchor.status(self.fork_digest);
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

        // A walk already in progress is covering the same history; let it.
        let Ok(mut walked) = self.walked.try_lock() else {
            return;
        };
        if theirs.head_slot > walked.0 {
            self.walk(peer, theirs, &mut walked).await;
        }
    }

    async fn walk(&self, peer: PeerId, theirs: Status, walked: &mut (Slot, Bytes32)) {
        let (from_slot, from_root) = *walked;
        let result = range::walk(
            &self.handle,
            peer,
            self.fork_digest,
            from_slot,
            from_root,
            theirs.head_slot,
        )
        .await;
        match result {
            Ok(report) => {
                if let Some(tip) = report.tip {
                    *walked = tip;
                }
                self.counters
                    .blocks_walked
                    .fetch_add(report.blocks, Ordering::Relaxed);
                self.counters
                    .envelopes_walked
                    .fetch_add(report.envelopes, Ordering::Relaxed);
                tracing::info!(
                    %peer,
                    blocks = report.blocks,
                    envelopes = report.envelopes,
                    tip_slot = report.tip.map(|(slot, _)| slot.0),
                    tip_root = report.tip.map(|(_, root)| hex::encode(root)),
                    from_slot = from_slot.0,
                    "walked the peer's chain: every block links back to the anchor and every \
                     envelope is the payload its block's bid committed to (structure only; \
                     nothing was verified or kept)"
                );
            }
            Err(error) => {
                BeaconCounters::bump(&self.counters.walks_failed);
                tracing::warn!(%peer, %error, "range walk stopped");
            }
        }
    }
}

/// Decodes one gossip message into the container its topic promises, and says what it was.
fn observe_gossip(counters: &BeaconCounters, kind: GossipKind, source: PeerId, payload: &[u8]) {
    let decoded = match kind {
        GossipKind::BeaconBlock => SignedBeaconBlock::from_ssz_bytes(payload).map(|signed| {
            BeaconCounters::bump(&counters.gossip_blocks);
            let block = &signed.message;
            tracing::info!(
                slot = block.slot.0,
                root = %hex::encode(block.hash_tree_root(&Sha2Hasher)),
                parent = %hex::encode(block.parent_root),
                proposer = block.proposer_index.0,
                attestations = block.body.attestations.len(),
                %source,
                "gossip block"
            );
        }),
        GossipKind::ExecutionPayload => SignedExecutionPayloadEnvelope::from_ssz_bytes(payload)
            .map(|signed| {
                BeaconCounters::bump(&counters.gossip_envelopes);
                let envelope = &signed.message;
                tracing::info!(
                    block_root = %hex::encode(envelope.beacon_block_root),
                    block_number = envelope.payload.block_number,
                    block_hash = %hex::encode(envelope.payload.block_hash),
                    transactions = envelope.payload.transactions.len(),
                    %source,
                    "gossip payload envelope"
                );
            }),
        GossipKind::ExecutionPayloadBid => {
            SignedExecutionPayloadBid::from_ssz_bytes(payload).map(|signed| {
                let bid = &signed.message;
                tracing::debug!(
                    slot = bid.slot.0,
                    builder = bid.builder_index,
                    value = bid.value,
                    "gossip payload bid"
                );
            })
        }
        GossipKind::PayloadAttestationMessage => PayloadAttestationMessage::from_ssz_bytes(payload)
            .map(|message| {
                tracing::debug!(
                    slot = message.data.slot.0,
                    validator = message.validator_index.0,
                    payload_present = message.data.payload_present,
                    "gossip payload attestation"
                );
            }),
        GossipKind::AggregateAndProof => {
            SignedAggregateAndProof::from_ssz_bytes(payload).map(|signed| {
                let aggregate = &signed.message.aggregate;
                tracing::debug!(
                    slot = aggregate.data.slot.0,
                    aggregator = signed.message.aggregator_index.0,
                    "gossip aggregate"
                );
            })
        }
    };
    match decoded {
        Ok(()) => BeaconCounters::bump(&counters.gossip_decoded),
        Err(_) => {
            BeaconCounters::bump(&counters.gossip_undecodable);
            tracing::warn!(?kind, bytes = payload.len(), %source, "undecodable gossip");
        }
    }
}
