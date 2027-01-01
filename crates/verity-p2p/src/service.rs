//! The network task: one tokio task owning the swarm, commands in, events out.
//!
//! This is the "network task" of `docs/design/concurrency.md` Decision 2. Its inbound
//! contract is deliberately minimal — topic check and deduplication only, then `try_send`
//! of raw bytes — so that network liveness (mesh maintenance, keep-alives) never waits on
//! anything downstream. The bounded lossy queue is the single drop point of the inbound
//! pipeline: when it is full, raw gossip is dropped and counted, while listener and peer
//! lifecycle events continue through a separate reliable queue.
//!
//! Shutdown follows the lifecycle rule that channel closure is the only signal: dropping
//! every [`NetworkHandle`] (and the command senders inside pending requests) closes the
//! command channel, the task breaks out of its loop, and dropping its event sender closes
//! the event stream for downstream consumers.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::StreamExt;
use libp2p::core::ConnectedPoint;
use libp2p::gossipsub::{self, IdentTopic};
use libp2p::request_response::{self, OutboundRequestId};
use libp2p::swarm::{ConnectionError, ConnectionId, DialError, ListenError, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};
use tokio::sync::{mpsc, oneshot};

use crate::behaviour::{Behaviour, BehaviourEvent};
use crate::config::{MAX_PAYLOAD_SIZE, NetworkConfig};
use crate::error::{BuildError, CommandError, PublishError, RequestError};
use crate::gossip::topic::{GossipKind, GossipTopic};
use crate::reqresp::messages::{ErrorCode, MALFORMED_REQUEST, Protocol, Request, Response};
use crate::wire::snappy::{compress_block, decompress_block};

/// The channel on which an inbound request awaits its response. Carried inside
/// [`NetworkEvent::InboundRequest`] and returned through [`NetworkHandle::respond`].
pub type ResponseChannel = request_response::ResponseChannel<Response>;

/// How often the gossip mesh size is sampled into [`NetworkCounters`].
///
/// gossipsub raises no event when a peer is grafted or pruned, so the mesh is read off the
/// behaviour on a timer. One second is well under a scrape interval and costs one small
/// iteration per tick.
const MESH_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// Who opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// The peer dialed this node.
    Inbound,
    /// This node dialed the peer.
    Outbound,
}

impl Direction {
    pub(crate) fn of(endpoint: &ConnectedPoint) -> Self {
        if endpoint.is_dialer() {
            Self::Outbound
        } else {
            Self::Inbound
        }
    }
}

/// Why a connection attempt did not produce a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectFailure {
    /// The attempt timed out.
    Timeout,
    /// Anything else: refused, denied, wrong peer, transport failure.
    Error,
}

impl ConnectFailure {
    pub(crate) fn of_dial(error: &DialError) -> Self {
        let timed_out = match error {
            DialError::Transport(attempts) => attempts
                .iter()
                .any(|(_, error)| error.to_string().to_lowercase().contains("timed out")),
            DialError::LocalPeerId { .. }
            | DialError::NoAddresses
            | DialError::DialPeerConditionFalse(_)
            | DialError::Aborted
            | DialError::WrongPeerId { .. }
            | DialError::Denied { .. } => false,
        };
        if timed_out {
            Self::Timeout
        } else {
            Self::Error
        }
    }

    pub(crate) fn of_listen(error: &ListenError) -> Self {
        if error.to_string().to_lowercase().contains("timed out") {
            Self::Timeout
        } else {
            Self::Error
        }
    }
}

/// Why an established connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The keep-alive expired.
    Timeout,
    /// The peer closed or reset the connection.
    RemoteClose,
    /// This node closed the connection.
    LocalClose,
    /// The transport failed.
    Error,
}

impl DisconnectReason {
    /// The lean clients agree on this reading of libp2p's cause: a close with no error is the
    /// remote hanging up cleanly (this node never closes a connection itself), a keep-alive
    /// expiry is a timeout, a reset is the remote, and any other I/O failure is an error.
    pub(crate) fn of(cause: Option<&ConnectionError>) -> Self {
        match cause {
            None => Self::RemoteClose,
            Some(ConnectionError::KeepAliveTimeout) => Self::Timeout,
            Some(ConnectionError::IO(error)) => match error.kind() {
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
                    Self::RemoteClose
                }
                std::io::ErrorKind::TimedOut => Self::Timeout,
                _ => Self::Error,
            },
        }
    }
}

/// Commands into the network task.
pub enum NetworkCommand {
    /// Dial a peer at an address.
    Dial {
        /// The address to dial, e.g. `/ip4/10.0.0.1/udp/9000/quic-v1/p2p/16Uiu...`.
        address: Multiaddr,
        /// Resolves once the dial is initiated (not established).
        reply: oneshot::Sender<Result<(), CommandError>>,
    },
    /// Publish uncompressed SSZ bytes on a gossip channel.
    Publish {
        /// The gossip channel.
        kind: GossipKind,
        /// The uncompressed SSZ payload; this crate compresses it.
        payload: Vec<u8>,
        /// Resolves with the publish outcome.
        reply: oneshot::Sender<Result<(), PublishError>>,
    },
    /// Send a req/resp request to a peer.
    SendRequest {
        /// The peer to ask. Must be connected or dialable by its known addresses.
        peer: PeerId,
        /// The request; its variant selects the protocol.
        request: Request,
        /// Resolves with the peer's response or the transport failure.
        reply: oneshot::Sender<Result<Response, RequestError>>,
    },
    /// Answer an inbound request received via [`NetworkEvent::InboundRequest`].
    Respond {
        /// The channel that arrived with the request.
        channel: ResponseChannel,
        /// The response to send.
        response: Response,
        /// Resolves with whether libp2p accepted the response channel.
        reply: oneshot::Sender<Result<(), CommandError>>,
    },
}

/// Events out of the network task.
///
/// The stream returned by [`spawn`] must be drained continuously — typically by a dedicated
/// task looping on `recv()`. Gossip and inbound requests use a bounded lossy queue. Listen
/// addresses and peer lifecycle changes use a separate reliable queue so saturation cannot
/// leave downstream state stale.
#[derive(Debug)]
pub enum NetworkEvent {
    /// The swarm bound a listen address. With port 0 in the configuration, this is where
    /// the actual port becomes known.
    NewListenAddr(Multiaddr),
    /// First connection to a peer established.
    PeerConnected {
        /// The peer.
        peer: PeerId,
        /// Who dialed whom.
        direction: Direction,
    },
    /// Last connection to a peer closed.
    PeerDisconnected {
        /// The peer.
        peer: PeerId,
        /// Who had dialed whom.
        direction: Direction,
        /// Why it ended.
        reason: DisconnectReason,
    },
    /// A connection attempt failed before any connection existed.
    ConnectionFailed {
        /// The peer, when the attempt got far enough to learn it.
        peer: Option<PeerId>,
        /// Who was dialing whom.
        direction: Direction,
        /// Why it failed.
        failure: ConnectFailure,
    },
    /// A gossip message on a subscribed topic of this network, decompressed. Raw SSZ
    /// bytes — decoding and verification happen downstream, never here.
    Gossip {
        /// The gossip channel the message arrived on.
        kind: GossipKind,
        /// The uncompressed SSZ payload.
        payload: Vec<u8>,
    },
    /// A peer sent a request; answer it via [`NetworkHandle::respond`]. Dropping the
    /// channel instead lets the peer's request time out.
    InboundRequest {
        /// The requesting peer.
        peer: PeerId,
        /// The decoded request envelope.
        request: Request,
        /// Where the response goes.
        channel: ResponseChannel,
    },
}

/// Merged event stream returned by [`spawn`].
///
/// Lifecycle events are read before lossy traffic whenever both are ready. The separate
/// queues keep gossip bounded while preserving listener and peer state under saturation.
pub struct NetworkEvents<E = NetworkEvent> {
    control: mpsc::UnboundedReceiver<E>,
    lossy: mpsc::Receiver<E>,
    control_closed: bool,
    lossy_closed: bool,
}

impl<E> NetworkEvents<E> {
    /// Receives the next event, prioritizing lifecycle control events.
    pub async fn recv(&mut self) -> Option<E> {
        loop {
            tokio::select! {
                biased;
                event = self.control.recv(), if !self.control_closed => match event {
                    Some(event) => return Some(event),
                    None => self.control_closed = true,
                },
                event = self.lossy.recv(), if !self.lossy_closed => match event {
                    Some(event) => return Some(event),
                    None => self.lossy_closed = true,
                },
                else => return None,
            }
        }
    }
}

/// Drop and failure counters, and the sampled mesh size, shared between the task and its
/// handle. The node reads them into `verity-metrics`; the task itself records no metric.
#[derive(Debug, Default)]
pub struct NetworkCounters {
    pub(crate) gossip_dropped: AtomicU64,
    pub(crate) gossip_invalid: AtomicU64,
    pub(crate) events_dropped: AtomicU64,
    pub(crate) mesh_peers: AtomicU64,
    pub(crate) gossip_forwarded: AtomicU64,
}

impl NetworkCounters {
    /// Distinct peers in this node's gossipsub mesh, over every subscribed topic, as of the
    /// last sample (`lean_gossip_mesh_peers`).
    pub fn mesh_peers(&self) -> u64 {
        self.mesh_peers.load(Ordering::Relaxed)
    }

    /// Gossip messages handed to gossipsub for forwarding after the application accepted
    /// them. Only the beacon service counts: the lean one forwards without a verdict.
    pub fn gossip_forwarded(&self) -> u64 {
        self.gossip_forwarded.load(Ordering::Relaxed)
    }

    /// Gossip messages dropped because the event channel was full — the pipeline's one
    /// deliberate load-shedding point.
    pub fn gossip_dropped(&self) -> u64 {
        self.gossip_dropped.load(Ordering::Relaxed)
    }

    /// Gossip messages discarded as undecodable: foreign or malformed topic, wrong
    /// network, or failed decompression. Counted, never peer-punished
    /// (`docs/design/sync.md`, Decision 3).
    pub fn gossip_invalid(&self) -> u64 {
        self.gossip_invalid.load(Ordering::Relaxed)
    }

    /// Inbound requests and connection failures dropped on a full lossy event channel.
    pub fn events_dropped(&self) -> u64 {
        self.events_dropped.load(Ordering::Relaxed)
    }
}

/// Cloneable handle for talking to the network task.
#[derive(Clone)]
pub struct NetworkHandle {
    commands: mpsc::Sender<NetworkCommand>,
    local_peer_id: PeerId,
    counters: Arc<NetworkCounters>,
}

impl NetworkHandle {
    /// Builds an in-process handle whose commands are inspected by orchestration tests.
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    #[must_use]
    pub fn testing(command_buffer: usize) -> (Self, mpsc::Receiver<NetworkCommand>) {
        let (commands, receiver) = mpsc::channel(command_buffer);
        let keypair = libp2p::identity::Keypair::generate_secp256k1();
        (
            Self {
                commands,
                local_peer_id: keypair.public().to_peer_id(),
                counters: Arc::new(NetworkCounters::default()),
            },
            receiver,
        )
    }

    /// The local peer ID derived from the configured keypair.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// The task's drop and failure counters.
    #[must_use]
    pub fn counters(&self) -> Arc<NetworkCounters> {
        Arc::clone(&self.counters)
    }

    /// Dials a peer. Resolves when the dial is initiated; the connection itself is
    /// reported later as [`NetworkEvent::PeerConnected`].
    pub async fn dial(&self, address: Multiaddr) -> Result<(), CommandError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(NetworkCommand::Dial { address, reply })
            .await
            .map_err(|_| CommandError::ServiceStopped)?;
        response.await.map_err(|_| CommandError::ServiceStopped)?
    }

    /// Publishes uncompressed SSZ bytes on a gossip channel.
    pub async fn publish(&self, kind: GossipKind, payload: Vec<u8>) -> Result<(), PublishError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(NetworkCommand::Publish {
                kind,
                payload,
                reply,
            })
            .await
            .map_err(|_| PublishError::ServiceStopped)?;
        response.await.map_err(|_| PublishError::ServiceStopped)?
    }

    /// Sends a request and awaits the peer's response.
    pub async fn request(&self, peer: PeerId, request: Request) -> Result<Response, RequestError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(NetworkCommand::SendRequest {
                peer,
                request,
                reply,
            })
            .await
            .map_err(|_| RequestError::ServiceStopped)?;
        response.await.map_err(|_| RequestError::ServiceStopped)?
    }

    /// Answers an inbound request, resolving once libp2p accepts or rejects its channel.
    pub async fn respond(
        &self,
        channel: ResponseChannel,
        response: Response,
    ) -> Result<(), CommandError> {
        let (reply, accepted) = oneshot::channel();
        self.commands
            .send(NetworkCommand::Respond {
                channel,
                response,
                reply,
            })
            .await
            .map_err(|_| CommandError::ServiceStopped)?;
        accepted.await.map_err(|_| CommandError::ServiceStopped)?
    }
}

/// The owned network task. Callers supervise it and await it during shutdown.
pub type NetworkTask = tokio::task::JoinHandle<Result<(), BuildError>>;

/// Builds the swarm, starts its task, and waits until the listen address is actually bound.
/// Returns the handle, event stream, and owned task.
pub async fn spawn(
    config: NetworkConfig,
) -> Result<(NetworkHandle, NetworkEvents, NetworkTask), BuildError> {
    validate_channel_capacities(&config)?;
    let mut swarm = build_swarm(&config)?;
    let local_peer_id = *swarm.local_peer_id();

    swarm
        .listen_on(config.listen.clone())
        .map_err(|e| BuildError::Listen(e.to_string()))?;
    subscribe_topics(&mut swarm, &config)?;
    for bootnode in &config.bootnodes {
        swarm
            .dial(bootnode.clone())
            .map_err(|e| BuildError::Bootnode(format!("{bootnode}: {e}")))?;
    }

    let (command_tx, command_rx) = mpsc::channel(config.command_buffer);
    let (event_tx, control_tx, event_rx) = event_channels(config.event_buffer);
    let (ready_tx, ready_rx) = oneshot::channel();
    let counters = Arc::new(NetworkCounters::default());

    let service = Service {
        swarm,
        commands: command_rx,
        events: event_tx,
        control_events: control_tx,
        pending: HashMap::new(),
        network_name: config.network_name,
        counters: Arc::clone(&counters),
        ready: Some(ready_tx),
    };
    let task = tokio::spawn(service.run());

    match ready_rx.await {
        Ok(Ok(())) => Ok((
            NetworkHandle {
                commands: command_tx,
                local_peer_id,
                counters,
            },
            event_rx,
            task,
        )),
        Ok(Err(reason)) => {
            let _ = task.await;
            Err(BuildError::Listen(reason))
        }
        Err(_) => match task.await {
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) | Err(_) => Err(BuildError::Listen(
                "network task stopped before binding the listen address".to_string(),
            )),
        },
    }
}

/// Logs a connection to a peer that has one already. The caller is told of the first alone.
pub(crate) fn log_another_connection(peer: &PeerId, connection: ConnectionId, connections: u32) {
    tracing::info!(%peer, %connection, connections, "another connection to a connected peer");
}

/// Logs that one of a peer's connections closed and others stay. Gossip to and from the
/// peer can stop then, and nothing else says so (issue #98).
pub(crate) fn log_connection_lost(peer: &PeerId, connection: ConnectionId, connections: u32) {
    tracing::warn!(
        %peer, %connection, connections,
        "one of several connections to a peer closed; gossip with it can stop"
    );
}

pub(crate) fn event_channels<E>(
    capacity: usize,
) -> (mpsc::Sender<E>, mpsc::UnboundedSender<E>, NetworkEvents<E>) {
    let (lossy_tx, lossy) = mpsc::channel(capacity);
    let (control_tx, control) = mpsc::unbounded_channel();
    (
        lossy_tx,
        control_tx,
        NetworkEvents {
            control,
            lossy,
            control_closed: false,
            lossy_closed: false,
        },
    )
}

fn validate_channel_capacities(config: &NetworkConfig) -> Result<(), BuildError> {
    if config.command_buffer == 0 {
        return Err(BuildError::InvalidCommandCapacity(config.command_buffer));
    }
    if config.event_buffer == 0 {
        return Err(BuildError::InvalidEventCapacity(config.event_buffer));
    }
    Ok(())
}

/// Builds the QUIC swarm. Transport security and multiplexing come from QUIC itself —
/// no separate noise or yamux layer, matching leanSpec's transport stack.
fn build_swarm(config: &NetworkConfig) -> Result<Swarm<Behaviour>, BuildError> {
    let swarm = SwarmBuilder::with_existing_identity(config.keypair.clone())
        .with_tokio()
        .with_quic()
        .with_behaviour(|key| {
            Behaviour::new(key.public())
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })
        })
        .map_err(|e| BuildError::Behaviour(e.to_string()))?
        .with_swarm_config(|c| {
            // Consensus connections are long-lived by design; without this, libp2p's
            // idle timeout would sever a healthy but momentarily quiet peer.
            c.with_idle_connection_timeout(Duration::from_secs(24 * 60 * 60))
        })
        .build();
    Ok(swarm)
}

/// Subscribes the always-on block and aggregation topics plus the configured attestation
/// subnets.
fn subscribe_topics(
    swarm: &mut Swarm<Behaviour>,
    config: &NetworkConfig,
) -> Result<(), BuildError> {
    let mut kinds = vec![GossipKind::Block, GossipKind::Aggregation];
    kinds.extend(
        config
            .attestation_subnets
            .iter()
            .map(|subnet| GossipKind::Attestation(*subnet)),
    );
    for kind in kinds {
        let topic = GossipTopic::new(kind, &config.network_name);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&IdentTopic::new(topic.to_string()))
            .map_err(|e| BuildError::Behaviour(format!("subscribing {topic}: {e:?}")))?;
    }
    Ok(())
}

/// The state owned by the network task.
struct Service {
    swarm: Swarm<Behaviour>,
    commands: mpsc::Receiver<NetworkCommand>,
    events: mpsc::Sender<NetworkEvent>,
    control_events: mpsc::UnboundedSender<NetworkEvent>,
    /// Outbound requests awaiting a response. Keyed by protocol as well as ID because
    /// each per-protocol behaviour numbers its requests independently.
    pending:
        HashMap<(Protocol, OutboundRequestId), oneshot::Sender<Result<Response, RequestError>>>,
    network_name: String,
    counters: Arc<NetworkCounters>,
    ready: Option<oneshot::Sender<Result<(), String>>>,
}

impl Service {
    async fn run(mut self) -> Result<(), BuildError> {
        let mut mesh_sample = tokio::time::interval(MESH_SAMPLE_INTERVAL);
        mesh_sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                // Commands first: the node's own work (duty products, sync requests)
                // ahead of any volume of network input, mirroring the chain task's bias.
                biased;
                command = self.commands.recv() => match command {
                    Some(command) => self.handle_command(command),
                    // Every handle dropped: shutdown. Pending oneshots drop with the
                    // task, resolving their awaiters to ServiceStopped.
                    None => {
                        self.fail_startup("network service stopped before listening".to_string());
                        break;
                    },
                },
                event = self.swarm.select_next_some() => self.handle_swarm_event(event)?,
                _ = mesh_sample.tick() => self.sample_mesh(),
            }
        }
        Ok(())
    }

    fn fail_startup(&mut self, reason: String) {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(reason));
        }
    }

    /// Reads the mesh size off the gossipsub behaviour into the shared counters.
    fn sample_mesh(&self) {
        let peers = self.swarm.behaviour().gossipsub.all_mesh_peers().count();
        self.counters
            .mesh_peers
            .store(peers as u64, Ordering::Relaxed);
    }

    fn handle_command(&mut self, command: NetworkCommand) {
        match command {
            NetworkCommand::Dial { address, reply } => {
                let result = self
                    .swarm
                    .dial(address)
                    .map_err(|e| CommandError::Failed(e.to_string()));
                let _ = reply.send(result);
            }
            NetworkCommand::Publish {
                kind,
                payload,
                reply,
            } => {
                let _ = reply.send(self.publish(kind, &payload));
            }
            NetworkCommand::SendRequest {
                peer,
                request,
                reply,
            } => {
                let (protocol, request) = (request.protocol(), Ok(request));
                let behaviour = self.swarm.behaviour_mut();
                let id = match protocol {
                    Protocol::Status => behaviour.status.send_request(&peer, request),
                    Protocol::BlocksByRoot => behaviour.blocks_by_root.send_request(&peer, request),
                    Protocol::BlocksByRange => {
                        behaviour.blocks_by_range.send_request(&peer, request)
                    }
                };
                self.pending.insert((protocol, id), reply);
            }
            NetworkCommand::Respond {
                channel,
                response,
                reply,
            } => {
                // `send_response` only feeds the channel that arrived with the request;
                // which behaviour instance relays it is immaterial, so the status
                // behaviour serves all three protocols here. An error means the inbound
                // stream expired before the response reached libp2p.
                let result = self
                    .swarm
                    .behaviour_mut()
                    .status
                    .send_response(channel, response)
                    .map_err(|_| CommandError::Failed("response channel expired".to_string()));
                let _ = reply.send(result);
            }
        }
    }

    fn publish(&mut self, kind: GossipKind, payload: &[u8]) -> Result<(), PublishError> {
        if payload.len() > MAX_PAYLOAD_SIZE {
            return Err(PublishError::PayloadTooLarge);
        }
        let topic = GossipTopic::new(kind, &self.network_name);
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(IdentTopic::new(topic.to_string()), compress_block(payload))
            .map(|_| ())
            .map_err(PublishError::from)
    }

    fn handle_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) -> Result<(), BuildError> {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                if let Some(ready) = self.ready.take() {
                    let _ = ready.send(Ok(()));
                }
                self.emit_control(NetworkEvent::NewListenAddr(address));
            }
            SwarmEvent::ListenerError { error, .. } if self.ready.is_some() => {
                let reason = error.to_string();
                self.fail_startup(reason.clone());
                return Err(BuildError::Listen(reason));
            }
            SwarmEvent::ListenerClosed { reason, .. } => {
                let reason = reason.map_or_else(
                    |error| error.to_string(),
                    |()| "network listener closed unexpectedly".to_string(),
                );
                self.fail_startup(reason.clone());
                return Err(BuildError::Listen(reason));
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                endpoint,
                num_established,
                ..
            } if num_established.get() == 1 => {
                self.emit_control(NetworkEvent::PeerConnected {
                    peer: peer_id,
                    direction: Direction::of(&endpoint),
                });
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                endpoint,
                num_established: 0,
                cause,
                ..
            } => {
                self.emit_control(NetworkEvent::PeerDisconnected {
                    peer: peer_id,
                    direction: Direction::of(&endpoint),
                    reason: DisconnectReason::of(cause.as_ref()),
                });
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                num_established,
                ..
            } => log_another_connection(&peer_id, connection_id, num_established.get()),
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => log_connection_lost(&peer_id, connection_id, num_established),
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                self.emit(NetworkEvent::ConnectionFailed {
                    peer: peer_id,
                    direction: Direction::Outbound,
                    failure: ConnectFailure::of_dial(&error),
                });
            }
            SwarmEvent::IncomingConnectionError { peer_id, error, .. } => {
                self.emit(NetworkEvent::ConnectionFailed {
                    peer: peer_id,
                    direction: Direction::Inbound,
                    failure: ConnectFailure::of_listen(&error),
                });
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                message,
                ..
            })) => {
                self.handle_gossip(&message);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Status(event)) => {
                self.handle_reqresp(Protocol::Status, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::BlocksByRoot(event)) => {
                self.handle_reqresp(Protocol::BlocksByRoot, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::BlocksByRange(event)) => {
                self.handle_reqresp(Protocol::BlocksByRange, event);
            }
            // Identify runs for gossipsub interop only; gossipsub's own subscription
            // and peer bookkeeping events need no reaction. Dial progress and non-fatal
            // listener errors after startup carry no obligation for this task.
            _ => {}
        }
        Ok(())
    }

    /// Topic check and deduplication only — the gossipsub behaviour has already
    /// deduplicated by message ID; what remains is deciding whether the topic is ours
    /// and handing the bytes on.
    fn handle_gossip(&mut self, message: &gossipsub::Message) {
        let Some(topic) = GossipTopic::parse(message.topic.as_str()) else {
            self.counters.gossip_invalid.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if topic.network_name != self.network_name {
            self.counters.gossip_invalid.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(payload) = decompress_block(&message.data, MAX_PAYLOAD_SIZE) else {
            self.counters.gossip_invalid.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // The single deliberate drop point: full channel means the node is behind, and
        // what is shed is raw gossip — peer-recoverable by range sync.
        if self
            .events
            .try_send(NetworkEvent::Gossip {
                kind: topic.kind,
                payload,
            })
            .is_err()
        {
            self.counters.gossip_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn handle_reqresp(
        &mut self,
        protocol: Protocol,
        event: request_response::Event<io::Result<Request>, Response>,
    ) {
        match event {
            request_response::Event::Message {
                peer,
                message:
                    request_response::Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let Ok(request) = request else {
                    let refusal = Response::Error {
                        code: ErrorCode::InvalidRequest,
                        message: MALFORMED_REQUEST.to_string(),
                    };
                    let _ = self
                        .swarm
                        .behaviour_mut()
                        .status
                        .send_response(channel, refusal);
                    return;
                };
                // Dropping the event (full channel) drops the response channel with it;
                // the peer sees a timeout — the same outcome as any overloaded responder.
                self.emit(NetworkEvent::InboundRequest {
                    peer,
                    request,
                    channel,
                });
            }
            request_response::Event::Message {
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                if let Some(reply) = self.pending.remove(&(protocol, request_id)) {
                    let _ = reply.send(Ok(response));
                }
            }
            request_response::Event::OutboundFailure {
                request_id, error, ..
            } => {
                if let Some(reply) = self.pending.remove(&(protocol, request_id)) {
                    let _ = reply.send(Err(RequestError::from_outbound_failure(&error)));
                }
            }
            // An inbound failure is the *peer's* problem to retry; the response-sent
            // acknowledgement carries no obligation.
            request_response::Event::InboundFailure { .. }
            | request_response::Event::ResponseSent { .. } => {}
        }
    }

    fn emit(&mut self, event: NetworkEvent) {
        if self.events.try_send(event).is_err() {
            self.counters.events_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn emit_control(&self, event: NetworkEvent) {
        let _ = self.control_events.send(event);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Direction, DisconnectReason, NetworkEvent, event_channels, spawn,
        validate_channel_capacities,
    };
    use crate::{BuildError, GossipKind, NetworkConfig, identity};

    fn config(command_buffer: usize, event_buffer: usize) -> NetworkConfig {
        let mut config = NetworkConfig::new(
            identity::Keypair::generate_secp256k1(),
            "/ip4/127.0.0.1/udp/0/quic-v1"
                .parse()
                .expect("valid listen address"),
            "12345678".to_string(),
        );
        config.command_buffer = command_buffer;
        config.event_buffer = event_buffer;
        config
    }

    #[tokio::test]
    async fn should_preserve_lifecycle_events_when_the_lossy_queue_is_full() {
        let (lossy, control, mut events) = event_channels(1);
        lossy
            .try_send(NetworkEvent::Gossip {
                kind: GossipKind::Block,
                payload: vec![1],
            })
            .expect("first gossip fills the queue");
        assert!(
            lossy
                .try_send(NetworkEvent::Gossip {
                    kind: GossipKind::Block,
                    payload: vec![2],
                })
                .is_err()
        );

        let address: libp2p::Multiaddr = "/ip4/127.0.0.1/udp/9000/quic-v1"
            .parse()
            .expect("valid listen address");
        let peer = identity::Keypair::generate_secp256k1()
            .public()
            .to_peer_id();
        control
            .send(NetworkEvent::NewListenAddr(address.clone()))
            .expect("control receiver is open");
        control
            .send(NetworkEvent::PeerConnected {
                peer,
                direction: Direction::Inbound,
            })
            .expect("control receiver is open");
        control
            .send(NetworkEvent::PeerDisconnected {
                peer,
                direction: Direction::Inbound,
                reason: DisconnectReason::RemoteClose,
            })
            .expect("control receiver is open");

        assert!(matches!(
            events.recv().await,
            Some(NetworkEvent::NewListenAddr(actual)) if actual == address
        ));
        assert!(matches!(
            events.recv().await,
            Some(NetworkEvent::PeerConnected { peer: actual, .. }) if actual == peer
        ));
        assert!(matches!(
            events.recv().await,
            Some(NetworkEvent::PeerDisconnected { peer: actual, .. }) if actual == peer
        ));
        assert!(matches!(
            events.recv().await,
            Some(NetworkEvent::Gossip { payload, .. }) if payload == vec![1]
        ));
    }

    #[tokio::test]
    async fn should_reject_a_zero_command_capacity() {
        assert!(matches!(
            spawn(config(0, 1)).await,
            Err(BuildError::InvalidCommandCapacity(0))
        ));
    }

    #[tokio::test]
    async fn should_reject_a_zero_event_capacity() {
        assert!(matches!(
            spawn(config(1, 0)).await,
            Err(BuildError::InvalidEventCapacity(0))
        ));
    }

    #[test]
    fn should_accept_the_minimum_channel_capacities() {
        assert!(validate_channel_capacities(&config(1, 1)).is_ok());
    }
}
