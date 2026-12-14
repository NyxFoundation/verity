//! [`RustNetwork`]: the [`Network`] boundary over rust-libp2p.
//!
//! One task owns the swarm. It turns what the swarm reports into events, queued for the node,
//! and carries out the node's actions. The queue is bounded: when the node falls behind,
//! gossip is dropped (and reported to gossipsub as ignored), never buffered without limit.
//! Events about connections, requests and responses are bounded by what causes them: the
//! peer limit, the table of inbound requests, and the requests the node itself made.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageId};
use libp2p::multiaddr::Protocol as AddressPart;
use libp2p::request_response::{self, OutboundRequestId, ResponseChannel};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, identify, identity, noise, tcp, yamux};
use tokio::sync::mpsc;

use crate::boundary::*;
use crate::config::{
    ATTESTATION_SUBNET_COUNT, MAX_ERROR_MESSAGE_SIZE, MAX_PAYLOAD_SIZE, NetworkConfig,
    PING_INTERVAL, RESP_TIMEOUT,
};
use crate::discovery::{self, Discovery};
use crate::gossip::{self, parse_topic, topic_string};
use crate::reqresp::{self, Codec, PROTOCOLS, Protocol, Response};
use crate::wire::snappy::{compress_block, decompress_block};

/// Gossip messages that may wait for the node's verdict. A message pushed out by a newer one
/// is reported as ignored.
const MAX_PENDING_VERDICTS: usize = 8192;
/// Inbound requests that may wait for the node's response.
const MAX_INBOUND_REQUESTS: usize = 256;
/// Actions that may wait for the network task.
const ACTION_BUFFER: usize = 1024;
/// How long a peer that was said goodbye to keeps its connection, for the message to leave.
const GOODBYE_GRACE: Duration = Duration::from_millis(500);
/// How long after it connected a peer is first pinged.
const FIRST_PING: Duration = Duration::from_secs(1);

#[derive(NetworkBehaviour)]
struct Behaviour {
    identify: identify::Behaviour,
    gossipsub: gossipsub::Behaviour,
    status: request_response::Behaviour<Codec>,
    goodbye: request_response::Behaviour<Codec>,
    ping: request_response::Behaviour<Codec>,
    metadata: request_response::Behaviour<Codec>,
    metadata_v3: request_response::Behaviour<Codec>,
    blocks_by_range: request_response::Behaviour<Codec>,
    blocks_by_root: request_response::Behaviour<Codec>,
    blocks_by_head: request_response::Behaviour<Codec>,
    envelopes_by_range: request_response::Behaviour<Codec>,
    envelopes_by_root: request_response::Behaviour<Codec>,
}

impl Behaviour {
    fn reqresp(&mut self, protocol: Protocol) -> &mut request_response::Behaviour<Codec> {
        match protocol {
            Protocol::Status => &mut self.status,
            Protocol::Goodbye => &mut self.goodbye,
            Protocol::Ping => &mut self.ping,
            Protocol::MetaData => &mut self.metadata,
            Protocol::MetaDataV3 => &mut self.metadata_v3,
            Protocol::BeaconBlocksByRange => &mut self.blocks_by_range,
            Protocol::BeaconBlocksByRoot => &mut self.blocks_by_root,
            Protocol::BeaconBlocksByHead => &mut self.blocks_by_head,
            Protocol::ExecutionPayloadEnvelopesByRange => &mut self.envelopes_by_range,
            Protocol::ExecutionPayloadEnvelopesByRoot => &mut self.envelopes_by_root,
        }
    }
}

/// The events waiting for the node.
struct Queue {
    inner: Mutex<QueueInner>,
    ready: Condvar,
    gossip_capacity: usize,
}

#[derive(Default)]
struct QueueInner {
    events: VecDeque<OwnedEvent>,
    gossip: usize,
    closed: bool,
}

impl Queue {
    /// Queue an event; a gossip event is refused when the node is `gossip_capacity` behind.
    fn push(&self, event: NetEvent, payload: Vec<u8>) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if event.kind == NET_EVENT_GOSSIP {
            if inner.gossip >= self.gossip_capacity {
                return false;
            }
            inner.gossip += 1;
        }
        inner.events.push_back(OwnedEvent { event, payload });
        self.ready.notify_one();
        true
    }

    fn close(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.closed = true;
        self.ready.notify_all();
    }
}

/// The network over rust-libp2p: QUIC and TCP (noise, yamux), gossipsub, the req/resp
/// protocols, and discv5 when a discovery port is configured.
pub struct RustNetwork {
    queue: Arc<Queue>,
    actions: mpsc::Sender<(NetAction, Vec<u8>)>,
    runtime: Option<tokio::runtime::Runtime>,
    peer_id: String,
    enr: Option<String>,
}

impl RustNetwork {
    /// Start the network. It runs on threads of its own.
    pub fn start(config: NetworkConfig) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("verity-p2p")
            .enable_all()
            .build()
            .map_err(|error| format!("network runtime: {error}"))?;
        let queue = Arc::new(Queue {
            inner: Mutex::new(QueueInner::default()),
            ready: Condvar::new(),
            gossip_capacity: config.event_buffer.max(1),
        });
        let (actions, action_rx) = mpsc::channel(ACTION_BUFFER);
        let service = runtime.block_on(Service::new(config, Arc::clone(&queue), action_rx))?;
        let peer_id = service.swarm.local_peer_id().to_string();
        let enr = service.discovery.as_ref().map(Discovery::local_enr);
        runtime.spawn(service.run());
        Ok(Self {
            queue,
            actions,
            runtime: Some(runtime),
            peer_id,
            enr,
        })
    }

    /// The node's libp2p peer id, as text.
    #[must_use]
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// The node's ENR, as text, when discovery runs.
    #[must_use]
    pub fn enr(&self) -> Option<&str> {
        self.enr.as_deref()
    }
}

impl Drop for RustNetwork {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Network for RustNetwork {
    fn poll(
        &mut self,
        timeout_ms: u64,
        event: &mut NetEvent,
        payload: &mut [u8],
        payload_len: &mut u64,
    ) -> u32 {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut inner = self
            .queue
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(next) = inner.events.front() {
                *payload_len = next.payload.len() as u64;
                if next.payload.len() > payload.len() {
                    return NET_BUFFER_TOO_SMALL;
                }
                let next = inner.events.pop_front().expect("the front was just read");
                if next.event.kind == NET_EVENT_GOSSIP {
                    inner.gossip -= 1;
                }
                payload[..next.payload.len()].copy_from_slice(&next.payload);
                *event = next.event;
                return NET_OK;
            }
            if inner.closed {
                return NET_CLOSED;
            }
            let now = Instant::now();
            if now >= deadline {
                return NET_EMPTY;
            }
            inner = self
                .queue
                .ready
                .wait_timeout(inner, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }

    fn submit(&mut self, action: &NetAction, payload: &[u8]) -> u32 {
        let well_formed = match action.kind {
            NET_ACTION_DIAL => core::str::from_utf8(payload).is_ok() && payload.len() <= 2048,
            NET_ACTION_PUBLISH => {
                topic_string([0; 4], action.a, action.b).is_some()
                    && payload.len() <= MAX_PAYLOAD_SIZE
            }
            NET_ACTION_GOSSIP_VERDICT => action.a <= NET_VERDICT_REJECT,
            NET_ACTION_REQUEST => Protocol::from_id(action.a)
                .is_some_and(|protocol| payload.len() <= protocol.max_request_len()),
            NET_ACTION_RESPONSE_CHUNK => payload.len() <= MAX_PAYLOAD_SIZE,
            NET_ACTION_RESPONSE_END => {
                action.a <= NET_RESPONSE_RESOURCE_UNAVAILABLE
                    && payload.len() <= MAX_ERROR_MESSAGE_SIZE
            }
            NET_ACTION_DISCONNECT | NET_ACTION_UNSUBSCRIBE_FORK => true,
            NET_ACTION_SUBSCRIBE_FORK => {
                action.a <= NET_FORK_PQ
                    && payload.len() <= ATTESTATION_SUBNET_COUNT
                    && payload
                        .iter()
                        .all(|subnet| usize::from(*subnet) < ATTESTATION_SUBNET_COUNT)
            }
            NET_ACTION_ENTER_FORK => action.a <= NET_FORK_PQ && payload.len() == 16,
            _ => false,
        };
        if !well_formed {
            return NET_MALFORMED;
        }
        match self.actions.try_send((*action, payload.to_vec())) {
            Ok(()) => NET_OK,
            Err(mpsc::error::TrySendError::Full(_)) => NET_BACKPRESSURE,
            Err(mpsc::error::TrySendError::Closed(_)) => NET_CLOSED,
        }
    }
}

struct Inbound {
    protocol: Protocol,
    channel: ResponseChannel<Response>,
    response: Response,
    received: Instant,
}

/// What the network keeps of a connected peer for the exchanges it carries out itself.
struct Link {
    handle: u64,
    next_ping: Instant,
    /// The `seq_number` of the MetaData the peer was last asked for.
    metadata_seq: Option<u64>,
}

struct Service {
    swarm: Swarm<Behaviour>,
    config: NetworkConfig,
    queue: Arc<Queue>,
    actions: mpsc::Receiver<(NetAction, Vec<u8>)>,
    discovery: Option<Discovery>,
    peers: HashMap<PeerId, Link>,
    handles: HashMap<u64, PeerId>,
    /// The Ping and GetMetaData requests the network itself sent.
    own_requests: HashMap<(Protocol, OutboundRequestId), PeerId>,
    next_handle: u64,
    verdicts: HashMap<u64, (MessageId, PeerId)>,
    verdict_order: VecDeque<u64>,
    inbound: HashMap<u64, Inbound>,
    outbound: HashMap<(Protocol, OutboundRequestId), u64>,
    leaving: Vec<(PeerId, Instant)>,
    /// `MetaData.seq_number`: it grows when the node enters a fork, which changes `attnets`
    /// and `syncnets`.
    seq_number: u64,
    /// The forks whose topics the node is subscribed to: the digest, and the attestation
    /// subnets under it.
    subscribed: Vec<([u8; 4], Vec<u64>)>,
}

fn keypair(secret_key: [u8; 32]) -> Result<identity::Keypair, String> {
    let secret = identity::secp256k1::SecretKey::try_from_bytes(secret_key)
        .map_err(|error| format!("node key: {error}"))?;
    Ok(identity::secp256k1::Keypair::from(secret).into())
}

impl Service {
    async fn new(
        config: NetworkConfig,
        queue: Arc<Queue>,
        actions: mpsc::Receiver<(NetAction, Vec<u8>)>,
    ) -> Result<Self, String> {
        let seen_ttl_ms = config.seen_ttl_ms;
        let mut swarm = SwarmBuilder::with_existing_identity(keypair(config.secret_key)?)
            .with_tokio()
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|error| format!("tcp transport: {error}"))?
            .with_quic()
            .with_behaviour(|key| {
                Ok(Behaviour {
                    identify: identify::Behaviour::new(
                        identify::Config::new("eth2/1.0.0".to_string(), key.public())
                            .with_agent_version(format!("verity/{}", env!("CARGO_PKG_VERSION"))),
                    ),
                    gossipsub: gossip::build_behaviour(seen_ttl_ms)?,
                    status: reqresp::build_behaviour(Protocol::Status),
                    goodbye: reqresp::build_behaviour(Protocol::Goodbye),
                    ping: reqresp::build_behaviour(Protocol::Ping),
                    metadata: reqresp::build_behaviour(Protocol::MetaData),
                    metadata_v3: reqresp::build_behaviour(Protocol::MetaDataV3),
                    blocks_by_range: reqresp::build_behaviour(Protocol::BeaconBlocksByRange),
                    blocks_by_root: reqresp::build_behaviour(Protocol::BeaconBlocksByRoot),
                    blocks_by_head: reqresp::build_behaviour(Protocol::BeaconBlocksByHead),
                    envelopes_by_range: reqresp::build_behaviour(
                        Protocol::ExecutionPayloadEnvelopesByRange,
                    ),
                    envelopes_by_root: reqresp::build_behaviour(
                        Protocol::ExecutionPayloadEnvelopesByRoot,
                    ),
                })
            })
            .map_err(|error| format!("behaviour: {error}"))?
            .with_swarm_config(|swarm| {
                swarm.with_idle_connection_timeout(Duration::from_secs(24 * 60 * 60))
            })
            .build();

        let ip: std::net::IpAddr = config
            .listen_address
            .parse()
            .map_err(|error| format!("listen address {:?}: {error}", config.listen_address))?;
        let family = if ip.is_ipv4() { "ip4" } else { "ip6" };
        if !config.tcp && !config.quic {
            return Err("neither TCP nor QUIC is enabled".to_string());
        }
        let mut listen = Vec::new();
        if config.quic {
            listen.push(format!("/{family}/{ip}/udp/{}/quic-v1", config.quic_port));
        }
        if config.tcp {
            listen.push(format!("/{family}/{ip}/tcp/{}", config.tcp_port));
        }
        for address in listen {
            let address: Multiaddr = address
                .parse()
                .map_err(|error| format!("listen address {address}: {error}"))?;
            swarm
                .listen_on(address.clone())
                .map_err(|error| format!("listen {address}: {error}"))?;
        }

        let discovery = if config.discovery_port == 0 {
            None
        } else {
            Some(Discovery::start(&config).await?)
        };

        let mut service = Self {
            swarm,
            queue,
            actions,
            discovery,
            peers: HashMap::new(),
            handles: HashMap::new(),
            own_requests: HashMap::new(),
            next_handle: 1,
            verdicts: HashMap::new(),
            verdict_order: VecDeque::new(),
            inbound: HashMap::new(),
            outbound: HashMap::new(),
            leaving: Vec::new(),
            seq_number: 0,
            subscribed: Vec::new(),
            config,
        };
        let fork = if service.config.heze {
            NET_FORK_HEZE
        } else {
            NET_FORK_PQ
        };
        let subnets = service.config.attestation_subnets.clone();
        service.subscribe_fork(service.config.fork_digest, fork, &subnets)?;
        // The record is told the way an address is: it is where the node can be found.
        if let Some(enr) = service.discovery.as_ref().map(Discovery::local_enr) {
            service.emit(
                NetEvent {
                    kind: NET_EVENT_LISTENING,
                    ..NetEvent::default()
                },
                enr.into_bytes(),
            );
        }
        for bootnode in service.config.bootnodes.clone() {
            service.dial(&bootnode);
        }
        Ok(service)
    }

    fn handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle += 1;
        handle
    }

    fn emit(&self, event: NetEvent, payload: Vec<u8>) -> bool {
        self.queue.push(event, payload)
    }

    /// `MetaData`: `seq_number`, `attnets`, `custody_group_count`, and before them the
    /// `syncnets` that GetMetaData v3 still carries.
    fn metadata(&self, v3: bool) -> Vec<u8> {
        let mut attnets = [0u8; ATTESTATION_SUBNET_COUNT / 8];
        for subnet in &self.config.attestation_subnets {
            attnets[(*subnet / 8) as usize] |= 1 << (*subnet % 8);
        }
        let mut metadata = self.seq_number.to_le_bytes().to_vec();
        metadata.extend_from_slice(&attnets);
        if v3 {
            metadata.push(discovery::syncnets(&self.config));
        }
        metadata.extend_from_slice(&self.config.custody_group_count.to_le_bytes());
        metadata
    }

    /// Subscribe to the topics of `fork` under `digest`.
    fn subscribe_fork(
        &mut self,
        digest: [u8; 4],
        fork: u32,
        attestation_subnets: &[u64],
    ) -> Result<(), String> {
        if let Some(subnet) = attestation_subnets
            .iter()
            .find(|subnet| **subnet >= ATTESTATION_SUBNET_COUNT as u64)
        {
            return Err(format!("attestation subnet {subnet} is out of range"));
        }
        if self.subscribed.iter().any(|(known, _)| *known == digest) {
            return Ok(());
        }
        for (topic, subnet) in gossip::fork_topics(fork, attestation_subnets) {
            let name = topic_string(digest, topic, subnet).expect("a known topic");
            self.swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&IdentTopic::new(name.clone()))
                .map_err(|error| format!("subscribing to {name}: {error}"))?;
        }
        self.subscribed.push((digest, attestation_subnets.to_vec()));
        Ok(())
    }

    fn unsubscribe_fork(&mut self, digest: [u8; 4]) {
        self.subscribed.retain(|(known, _)| *known != digest);
        let prefix = format!(
            "/eth2/{}/",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let topics: Vec<_> = self
            .swarm
            .behaviour()
            .gossipsub
            .topics()
            .filter(|topic| topic.as_str().starts_with(&prefix))
            .cloned()
            .collect();
        for topic in topics {
            self.swarm
                .behaviour_mut()
                .gossipsub
                .unsubscribe(&IdentTopic::new(topic.into_string()));
        }
    }

    /// The node entered a fork: its digest, the rest of the `ENRForkID`, and the `nfd`.
    fn enter_fork(&mut self, digest: [u8; 4], fork: u32, payload: &[u8]) {
        let (Some(version), Some(epoch), Some(next_digest)) = (
            payload.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()),
            payload.get(4..12).and_then(|b| <[u8; 8]>::try_from(b).ok()),
            payload
                .get(12..16)
                .and_then(|b| <[u8; 4]>::try_from(b).ok()),
        ) else {
            return;
        };
        self.config.fork_digest = digest;
        self.config.heze = fork == NET_FORK_HEZE;
        self.config.next_fork_version = version;
        self.config.next_fork_epoch = u64::from_le_bytes(epoch);
        self.config.next_fork_digest = next_digest;
        if let Some((_, subnets)) = self.subscribed.iter().find(|(known, _)| *known == digest) {
            self.config.attestation_subnets = subnets.clone();
        }
        // `attnets` and `syncnets` may have changed.
        self.seq_number += 1;
        if let Some(enr) = self
            .discovery
            .as_ref()
            .map(|discovery| discovery.enter_fork(&self.config))
        {
            self.emit(
                NetEvent {
                    kind: NET_EVENT_LISTENING,
                    ..NetEvent::default()
                },
                enr.into_bytes(),
            );
        }
    }

    /// Whether this node uses the transport of `address`.
    fn speaks(&self, address: &Multiaddr) -> bool {
        if address.iter().any(|part| part == AddressPart::QuicV1) {
            self.config.quic
        } else {
            self.config.tcp
        }
    }

    fn dial(&mut self, address: &str) {
        let addresses: Vec<Multiaddr> = if address.starts_with("enr:") {
            discovery::enr_multiaddrs(address).unwrap_or_default()
        } else {
            address.parse().into_iter().collect()
        };
        let peer = addresses.iter().find_map(|address| {
            address.iter().find_map(|part| match part {
                AddressPart::P2p(peer) => Some(peer),
                _ => None,
            })
        });
        match peer {
            Some(peer) => self.dial_peer(peer, addresses),
            None => {
                for address in addresses {
                    if !self.speaks(&address) {
                        continue;
                    }
                    let dial = DialOpts::unknown_peer_id()
                        .address(address)
                        .allocate_new_port()
                        .build();
                    if self.swarm.dial(dial).is_ok() {
                        break;
                    }
                }
            }
        }
    }

    /// Dial `peer` at those of `addresses` this node has a transport for, unless it is
    /// connected or being dialed already.
    ///
    /// Every dial leaves from a port of its own. rust-libp2p's TCP would otherwise dial from
    /// the listening port, and a node that was killed and started again would then ask for
    /// the very connection (same two addresses, same two ports) its last run left in
    /// TIME_WAIT: the system refuses that with "address in use" for about half a minute,
    /// during which the node reaches nobody over TCP. QUIC dials from its listening socket
    /// whatever is asked here.
    fn dial_peer(&mut self, peer: PeerId, addresses: Vec<Multiaddr>) {
        if peer == *self.swarm.local_peer_id() {
            return;
        }
        let addresses: Vec<Multiaddr> = addresses
            .into_iter()
            .filter(|address| self.speaks(address))
            .map(|address| {
                address
                    .iter()
                    .filter(|part| !matches!(part, AddressPart::P2p(_)))
                    .collect()
            })
            .collect();
        if addresses.is_empty() {
            return;
        }
        let _ = self.swarm.dial(
            DialOpts::peer_id(peer)
                .addresses(addresses)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .allocate_new_port()
                .build(),
        );
    }

    async fn run(mut self) {
        let mut sweep = tokio::time::interval(Duration::from_millis(250));
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let discovered = async {
                match self.discovery.as_mut() {
                    Some(discovery) => discovery.next().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                action = self.actions.recv() => match action {
                    Some((action, payload)) => self.on_action(action, payload),
                    None => break,
                },
                event = self.swarm.select_next_some() => self.on_swarm_event(event),
                (peer, addresses) = discovered => {
                    if self.peers.len() < self.config.max_peers {
                        self.dial_peer(peer, addresses);
                    }
                }
                _ = sweep.tick() => self.sweep(),
            }
        }
        self.queue.close();
    }

    /// Drop what waited too long: inbound requests the node never answered, and the
    /// connections of peers that were said goodbye to.
    fn sweep(&mut self) {
        let now = Instant::now();
        self.inbound
            .retain(|_, inbound| now.duration_since(inbound.received) < RESP_TIMEOUT);
        let (gone, staying): (Vec<_>, Vec<_>) = self
            .leaving
            .drain(..)
            .partition(|(_, since)| now.duration_since(*since) >= GOODBYE_GRACE);
        self.leaving = staying;
        for (peer, _) in gone {
            let _ = self.swarm.disconnect_peer_id(peer);
        }
        let due: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, link)| link.next_ping <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            if let Some(link) = self.peers.get_mut(&peer) {
                link.next_ping = now + PING_INTERVAL;
            }
            let request = self.seq_number.to_le_bytes().to_vec();
            let id = self.swarm.behaviour_mut().ping.send_request(&peer, request);
            self.own_requests.insert((Protocol::Ping, id), peer);
        }
    }

    /// Report an exchange the network carried out itself.
    fn exchange(&self, peer: &PeerId, protocol: u32, outbound: bool, ok: bool) {
        let Some(link) = self.peers.get(peer) else {
            return;
        };
        let mut b = 0;
        if outbound {
            b |= NET_EXCHANGE_OUTBOUND;
        }
        if ok {
            b |= NET_EXCHANGE_OK;
        }
        self.emit(
            NetEvent {
                kind: NET_EVENT_EXCHANGE,
                a: protocol,
                peer: link.handle,
                b,
                ..NetEvent::default()
            },
            Vec::new(),
        );
    }

    /// The answer, or the failure, of a Ping or GetMetaData this network sent.
    fn on_own_response(&mut self, protocol: Protocol, peer: PeerId, response: Option<Response>) {
        let chunk = response
            .filter(|response| response.error.is_none())
            .and_then(|mut response| response.chunks.pop())
            .map(|(_, chunk)| chunk);
        match protocol {
            Protocol::Ping => {
                let seq = chunk
                    .and_then(|chunk| <[u8; 8]>::try_from(chunk.as_slice()).ok())
                    .map(u64::from_le_bytes);
                self.exchange(&peer, NET_PROTOCOL_PING, true, seq.is_some());
                // A sequence number this node has not seen the MetaData of.
                let known = self.peers.get(&peer).and_then(|link| link.metadata_seq);
                if let Some(seq) = seq
                    && known != Some(seq)
                    && self.peers.contains_key(&peer)
                {
                    // The MetaData of the fork this node is in.
                    let protocol = if self.config.heze {
                        Protocol::MetaDataV3
                    } else {
                        Protocol::MetaData
                    };
                    let id = self
                        .swarm
                        .behaviour_mut()
                        .reqresp(protocol)
                        .send_request(&peer, Vec::new());
                    self.own_requests.insert((protocol, id), peer);
                }
            }
            Protocol::MetaData | Protocol::MetaDataV3 => {
                // seq_number, attnets, (syncnets,) custody_group_count.
                let seq = chunk
                    .filter(|chunk| chunk.len() == protocol.max_chunk_len())
                    .and_then(|chunk| <[u8; 8]>::try_from(&chunk[..8]).ok())
                    .map(u64::from_le_bytes);
                self.exchange(&peer, NET_PROTOCOL_METADATA, true, seq.is_some());
                if let (Some(seq), Some(link)) = (seq, self.peers.get_mut(&peer)) {
                    link.metadata_seq = Some(seq);
                }
            }
            _ => {}
        }
    }

    fn on_action(&mut self, action: NetAction, payload: Vec<u8>) {
        match action.kind {
            NET_ACTION_DIAL => {
                if let Ok(address) = String::from_utf8(payload) {
                    self.dial(&address);
                }
            }
            NET_ACTION_SUBSCRIBE_FORK => {
                let subnets: Vec<u64> = payload.iter().map(|subnet| u64::from(*subnet)).collect();
                // The subnets were checked when the action was submitted.
                let _ = self.subscribe_fork(action.digest, action.a, &subnets);
            }
            NET_ACTION_UNSUBSCRIBE_FORK => self.unsubscribe_fork(action.digest),
            NET_ACTION_ENTER_FORK => self.enter_fork(action.digest, action.a, &payload),
            NET_ACTION_PUBLISH => {
                let digest = if action.digest == [0; 4] {
                    self.config.fork_digest
                } else {
                    action.digest
                };
                let Some(topic) = topic_string(digest, action.a, action.b) else {
                    return;
                };
                // A publish with no peer on the topic is not an error of the node's.
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .publish(IdentTopic::new(topic), compress_block(&payload));
            }
            NET_ACTION_GOSSIP_VERDICT => {
                let Some((message_id, source)) = self.verdicts.remove(&action.id) else {
                    return;
                };
                let acceptance = match action.a {
                    NET_VERDICT_ACCEPT => MessageAcceptance::Accept,
                    NET_VERDICT_REJECT => MessageAcceptance::Reject,
                    _ => MessageAcceptance::Ignore,
                };
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .report_message_validation_result(&message_id, &source, acceptance);
            }
            NET_ACTION_REQUEST => {
                let (Some(protocol), Some(peer)) = (
                    Protocol::from_id(action.a),
                    self.handles.get(&action.peer).copied(),
                ) else {
                    self.end_response(
                        action.peer,
                        action.id,
                        action.a,
                        NET_RESPONSE_FAILED,
                        b"unknown peer",
                    );
                    return;
                };
                let request_id = self
                    .swarm
                    .behaviour_mut()
                    .reqresp(protocol)
                    .send_request(&peer, payload);
                self.outbound.insert((protocol, request_id), action.id);
            }
            NET_ACTION_RESPONSE_CHUNK => {
                let Some(inbound) = self.inbound.get_mut(&action.id) else {
                    return;
                };
                if inbound.response.chunks.len() < inbound.protocol.max_chunks()
                    && payload.len() <= inbound.protocol.max_chunk_len()
                {
                    inbound.response.chunks.push((action.digest, payload));
                }
            }
            NET_ACTION_RESPONSE_END => {
                let Some(mut inbound) = self.inbound.remove(&action.id) else {
                    return;
                };
                if action.a != NET_RESPONSE_SUCCESS {
                    inbound.response.error = Some((action.a as u8, payload));
                }
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .reqresp(inbound.protocol)
                    .send_response(inbound.channel, inbound.response);
            }
            NET_ACTION_DISCONNECT => {
                let Some(peer) = self.handles.get(&action.peer).copied() else {
                    return;
                };
                self.swarm
                    .behaviour_mut()
                    .goodbye
                    .send_request(&peer, action.b.to_le_bytes().to_vec());
                self.leaving.push((peer, Instant::now()));
            }
            _ => {}
        }
    }

    fn end_response(&self, peer: u64, id: u64, protocol: u32, code: u32, message: &[u8]) {
        self.emit(
            NetEvent {
                kind: NET_EVENT_RESPONSE_END,
                a: code,
                peer,
                id,
                b: u64::from(protocol),
                ..NetEvent::default()
            },
            message.to_vec(),
        );
    }

    fn on_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                let address = format!("{address}/p2p/{}", self.swarm.local_peer_id());
                self.emit(
                    NetEvent {
                        kind: NET_EVENT_LISTENING,
                        ..NetEvent::default()
                    },
                    address.into_bytes(),
                );
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                endpoint,
                num_established,
                ..
            } => {
                if num_established.get() != 1 {
                    return;
                }
                if self.peers.len() >= self.config.max_peers {
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }
                let handle = self.handle();
                self.peers.insert(
                    peer_id,
                    Link {
                        handle,
                        next_ping: Instant::now() + FIRST_PING,
                        metadata_seq: None,
                    },
                );
                self.handles.insert(handle, peer_id);
                self.emit(
                    NetEvent {
                        kind: NET_EVENT_PEER_CONNECTED,
                        a: u32::from(endpoint.is_listener()),
                        peer: handle,
                        ..NetEvent::default()
                    },
                    endpoint
                        .get_remote_address()
                        .iter()
                        .filter(|part| !matches!(part, AddressPart::P2p(_)))
                        .collect::<Multiaddr>()
                        .with(AddressPart::P2p(peer_id))
                        .to_string()
                        .into_bytes(),
                );
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                if let Some(link) = self.peers.remove(&peer_id) {
                    self.handles.remove(&link.handle);
                    self.emit(
                        NetEvent {
                            kind: NET_EVENT_PEER_DISCONNECTED,
                            peer: link.handle,
                            ..NetEvent::default()
                        },
                        Vec::new(),
                    );
                }
            }
            SwarmEvent::Behaviour(event) => self.on_behaviour_event(event),
            _ => {}
        }
    }

    fn on_behaviour_event(&mut self, event: BehaviourEvent) {
        match event {
            BehaviourEvent::Identify(_) => {}
            BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            }) => self.on_gossip(propagation_source, message_id, message),
            BehaviourEvent::Gossipsub(_) => {}
            BehaviourEvent::Status(event) => self.on_reqresp(Protocol::Status, event),
            BehaviourEvent::Goodbye(event) => self.on_reqresp(Protocol::Goodbye, event),
            BehaviourEvent::Ping(event) => self.on_reqresp(Protocol::Ping, event),
            BehaviourEvent::Metadata(event) => self.on_reqresp(Protocol::MetaData, event),
            BehaviourEvent::MetadataV3(event) => self.on_reqresp(Protocol::MetaDataV3, event),
            BehaviourEvent::BlocksByRange(event) => {
                self.on_reqresp(Protocol::BeaconBlocksByRange, event);
            }
            BehaviourEvent::BlocksByRoot(event) => {
                self.on_reqresp(Protocol::BeaconBlocksByRoot, event);
            }
            BehaviourEvent::BlocksByHead(event) => {
                self.on_reqresp(Protocol::BeaconBlocksByHead, event);
            }
            BehaviourEvent::EnvelopesByRange(event) => {
                self.on_reqresp(Protocol::ExecutionPayloadEnvelopesByRange, event);
            }
            BehaviourEvent::EnvelopesByRoot(event) => {
                self.on_reqresp(Protocol::ExecutionPayloadEnvelopesByRoot, event);
            }
        }
    }

    fn on_gossip(&mut self, source: PeerId, message_id: MessageId, message: gossipsub::Message) {
        let report = |service: &mut Self, acceptance| {
            let _ = service
                .swarm
                .behaviour_mut()
                .gossipsub
                .report_message_validation_result(&message_id, &source, acceptance);
        };
        // A topic of a fork this node is subscribed to; gossipsub delivers no other.
        let parsed = self.subscribed.iter().find_map(|(digest, _)| {
            parse_topic(*digest, message.topic.as_str()).map(|topic| (*digest, topic))
        });
        let Some((digest, (topic, subnet))) = parsed else {
            return report(self, MessageAcceptance::Reject);
        };
        // A payload that is not snappy, or is over MAX_PAYLOAD_SIZE once decompressed.
        let Ok(payload) = decompress_block(&message.data, MAX_PAYLOAD_SIZE) else {
            return report(self, MessageAcceptance::Reject);
        };
        let Some(peer) = self.peers.get(&source).map(|link| link.handle) else {
            return report(self, MessageAcceptance::Ignore);
        };
        let handle = self.handle();
        let event = NetEvent {
            kind: NET_EVENT_GOSSIP,
            a: topic,
            peer,
            id: handle,
            b: subnet,
            digest,
            ..NetEvent::default()
        };
        if !self.emit(event, payload) {
            return report(self, MessageAcceptance::Ignore);
        }
        self.verdicts.insert(handle, (message_id.clone(), source));
        self.verdict_order.push_back(handle);
        while self.verdict_order.len() > MAX_PENDING_VERDICTS {
            let Some(oldest) = self.verdict_order.pop_front() else {
                break;
            };
            if let Some((message_id, source)) = self.verdicts.remove(&oldest) {
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .report_message_validation_result(
                        &message_id,
                        &source,
                        MessageAcceptance::Ignore,
                    );
            }
        }
        // Verdicts already returned leave their handle in the order; drop those in front.
        while self
            .verdict_order
            .front()
            .is_some_and(|front| !self.verdicts.contains_key(front))
        {
            self.verdict_order.pop_front();
        }
    }

    fn on_reqresp(
        &mut self,
        protocol: Protocol,
        event: request_response::Event<Vec<u8>, Response>,
    ) {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    self.on_request(protocol, peer, request, channel);
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some(peer) = self.own_requests.remove(&(protocol, request_id)) {
                        return self.on_own_response(protocol, peer, Some(response));
                    }
                    let Some(id) = self.outbound.remove(&(protocol, request_id)) else {
                        return;
                    };
                    let peer = self.peers.get(&peer).map_or(0, |link| link.handle);
                    for (digest, chunk) in response.chunks {
                        self.emit(
                            NetEvent {
                                kind: NET_EVENT_RESPONSE_CHUNK,
                                a: protocol.id(),
                                peer,
                                id,
                                digest,
                                ..NetEvent::default()
                            },
                            chunk,
                        );
                    }
                    let (code, message) = match response.error {
                        None => (NET_RESPONSE_SUCCESS, Vec::new()),
                        Some((code, message)) => (u32::from(code), message),
                    };
                    self.end_response(peer, id, protocol.id(), code, &message);
                }
            },
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                if let Some(peer) = self.own_requests.remove(&(protocol, request_id)) {
                    return self.on_own_response(protocol, peer, None);
                }
                if let Some(id) = self.outbound.remove(&(protocol, request_id)) {
                    let peer = self.peers.get(&peer).map_or(0, |link| link.handle);
                    self.end_response(
                        peer,
                        id,
                        protocol.id(),
                        NET_RESPONSE_FAILED,
                        error.to_string().as_bytes(),
                    );
                }
            }
            request_response::Event::InboundFailure { .. }
            | request_response::Event::ResponseSent { .. } => {}
        }
    }

    fn on_request(
        &mut self,
        protocol: Protocol,
        source: PeerId,
        request: Vec<u8>,
        channel: ResponseChannel<Response>,
    ) {
        fn respond(
            service: &mut Service,
            protocol: Protocol,
            channel: ResponseChannel<Response>,
            response: Response,
        ) {
            let _ = service
                .swarm
                .behaviour_mut()
                .reqresp(protocol)
                .send_response(channel, response);
        }
        let Some(peer) = self.peers.get(&source).map(|link| link.handle) else {
            return;
        };
        match protocol {
            Protocol::Ping => {
                self.exchange(&source, NET_PROTOCOL_PING, false, request.len() == 8);
                let chunk = self.seq_number.to_le_bytes().to_vec();
                respond(
                    self,
                    protocol,
                    channel,
                    Response {
                        chunks: vec![([0; 4], chunk)],
                        error: None,
                    },
                );
            }
            Protocol::MetaData | Protocol::MetaDataV3 => {
                self.exchange(&source, NET_PROTOCOL_METADATA, false, true);
                let chunk = self.metadata(protocol == Protocol::MetaDataV3);
                respond(
                    self,
                    protocol,
                    channel,
                    Response {
                        chunks: vec![([0; 4], chunk)],
                        error: None,
                    },
                );
            }
            Protocol::Goodbye => {
                let reason = <[u8; 8]>::try_from(request.as_slice()).map_or(0, u64::from_le_bytes);
                self.emit(
                    NetEvent {
                        kind: NET_EVENT_GOODBYE,
                        peer,
                        b: reason,
                        ..NetEvent::default()
                    },
                    Vec::new(),
                );
                self.leaving.push((source, Instant::now()));
            }
            Protocol::Status
            | Protocol::BeaconBlocksByRange
            | Protocol::BeaconBlocksByRoot
            | Protocol::BeaconBlocksByHead
            | Protocol::ExecutionPayloadEnvelopesByRange
            | Protocol::ExecutionPayloadEnvelopesByRoot => {
                if self.inbound.len() >= MAX_INBOUND_REQUESTS {
                    let busy = Response {
                        chunks: Vec::new(),
                        error: Some((2, b"busy".to_vec())),
                    };
                    return respond(self, protocol, channel, busy);
                }
                let id = self.handle();
                self.inbound.insert(
                    id,
                    Inbound {
                        protocol,
                        channel,
                        response: Response::default(),
                        received: Instant::now(),
                    },
                );
                self.emit(
                    NetEvent {
                        kind: NET_EVENT_REQUEST,
                        a: protocol.id(),
                        peer,
                        id,
                        ..NetEvent::default()
                    },
                    request,
                );
            }
        }
    }
}

// Every protocol has a behaviour.
const _: () = assert!(PROTOCOLS.len() == 10);
