//! The beacon network service: one long-lived task that owns the swarm.
//!
//! The shape is the lean service's — commands in, events out, lifecycle events on a queue
//! that cannot be starved by gossip — and the connection vocabulary ([`Direction`],
//! [`DisconnectReason`], [`ConnectFailure`]) is shared with it. Three things are specific to
//! this network:
//!
//! - **`Ping` and `MetaData` are answered here.** Both are about the wire itself — a
//!   sequence number and the node's advertised subnets — so no data owner needs to be
//!   asked, and a peer's liveness check never waits on another task. `Status` is about the
//!   chain, so it leaves as an event carrying its response channel.
//! - **`Goodbye` is an event, not a request to answer.** The protocol has no response; the
//!   channel is dropped and the reason is reported.
//! - **A gossip message is forwarded on the caller's verdict.** It leaves as an event
//!   carrying its message ID and is held until [`BeaconHandle::report`] says whether it
//!   passed validation (`super`, "Relay follows validation"). One that cannot be delivered
//!   — a full event queue — is reported ignored here. What this node *originates* goes out
//!   through [`BeaconHandle::publish`].
//! - **Waggle is carried, not run.** What a peer says on a Waggle channel leaves as an
//!   event and what this node says is one [`BeaconHandle::waggle`] per peer: which piece
//!   goes to whom is the caller's (`super::waggle`).
//! - **Data-column requests are events too**, answered through [`BeaconHandle::respond`]:
//!   the columns are the chain's to give.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageId};
use libp2p::request_response::{self, OutboundRequestId};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, identify, noise, tcp, yamux};
use tokio::sync::{mpsc, oneshot};
use verity_types::beacon::ForkDigest;

use super::BeaconConfig;
use super::behaviour::{Behaviour, BehaviourEvent};
use super::messages::{MetaData, Protocol, Request, Response, Status};
use super::topic::{GossipKind, GossipTopic};
use super::waggle::{ObjectPieces, Waggle};
use crate::config::MAX_PAYLOAD_SIZE;
use crate::error::{BuildError, CommandError, PublishError, RequestError};
use crate::gossip::message_id::compute_message_id;
use crate::reqresp::messages::{ErrorCode, MALFORMED_REQUEST};
use crate::service::{
    ConnectFailure, Direction, DisconnectReason, NetworkCounters, NetworkEvents, NetworkTask,
    event_channels, log_another_connection, log_connection_lost,
};
use crate::wire::snappy::{compress_block, decompress_block};

/// How many data columns are remembered as being out already: eight blocks' worth.
const COLUMNS_REMEMBERED: usize = 1024;

/// The channel an inbound request is answered on.
pub type StatusChannel = request_response::ResponseChannel<Response>;

/// The event stream [`spawn`] returns.
pub type BeaconEvents = NetworkEvents<BeaconEvent>;

/// What the network task reports.
#[derive(Debug)]
pub enum BeaconEvent {
    /// The node is listening on this address.
    NewListenAddr(Multiaddr),
    /// The first connection to a peer was established.
    PeerConnected {
        /// The peer.
        peer: PeerId,
        /// Who dialed. The dialer is the side that sends `Status` first.
        direction: Direction,
    },
    /// The last connection to a peer closed.
    PeerDisconnected {
        /// The peer.
        peer: PeerId,
        /// Who had dialed.
        direction: Direction,
        /// Why it closed, as far as the transport knows.
        reason: DisconnectReason,
    },
    /// A connection attempt failed.
    ConnectionFailed {
        /// The peer, when known.
        peer: Option<PeerId>,
        /// Who was dialing.
        direction: Direction,
        /// How it failed.
        failure: ConnectFailure,
    },
    /// The peer identified itself. Untrusted text, for logs.
    PeerIdentified {
        /// The peer.
        peer: PeerId,
        /// Its agent string, e.g. `Lighthouse/v8.4.0-…`.
        agent: String,
    },
    /// The peer said goodbye.
    Goodbye {
        /// The peer.
        peer: PeerId,
        /// Its reason code.
        reason: u64,
    },
    /// The peer sent its status and awaits ours.
    StatusRequest {
        /// The peer.
        peer: PeerId,
        /// Its status.
        status: Status,
        /// Where the answer goes.
        channel: StatusChannel,
    },
    /// The peer asks for blocks, payload envelopes or data-column sidecars, by range or
    /// by root, and awaits `Response::Chunks`.
    DataRequest {
        /// The peer.
        peer: PeerId,
        /// What it asks for.
        request: Request,
        /// Where the answer goes.
        channel: StatusChannel,
    },
    /// A gossip message on a subscribed topic: uncompressed SSZ, undecoded
    /// and unvalidated. It is forwarded to no one until [`BeaconHandle::report`] is called
    /// with `id` and `source`.
    Gossip {
        /// The topic it arrived on.
        topic: GossipTopic,
        /// The peer that forwarded it.
        source: PeerId,
        /// The message ID, which the verdict is reported under.
        id: MessageId,
        /// The payload.
        payload: Vec<u8>,
    },
    /// What a peer said about one object on a Waggle channel of this fork: undecoded and
    /// unvalidated, `pieces` uncompressed.
    Waggle {
        /// The topic it arrived on.
        topic: GossipTopic,
        /// The peer that sent it.
        source: PeerId,
        /// The message.
        message: ObjectPieces,
    },
    /// A peer subscribed to a Waggle topic this node is on, or one of the two left it.
    WaggleSubscription {
        /// The topic.
        topic: GossipTopic,
        /// The peer.
        peer: PeerId,
        /// Whether it is subscribed now.
        subscribed: bool,
    },
}

enum Command {
    Dial {
        address: Multiaddr,
        reply: oneshot::Sender<Result<(), CommandError>>,
    },
    Request {
        peer: PeerId,
        request: Request,
        reply: oneshot::Sender<Result<Response, RequestError>>,
    },
    Respond {
        channel: StatusChannel,
        response: Response,
    },
    Report {
        id: MessageId,
        source: PeerId,
        accept: bool,
    },
    Publish {
        topic: GossipTopic,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), PublishError>>,
    },
    Waggle {
        topic: GossipTopic,
        peer: PeerId,
        message: ObjectPieces,
    },
    Disconnect {
        peer: PeerId,
    },
    Rejoin {
        fork_digest: ForkDigest,
        topics: Vec<GossipTopic>,
        waggle: Vec<GossipTopic>,
        metadata: MetaData,
    },
}

/// A cloneable handle to the network task.
#[derive(Clone)]
pub struct BeaconHandle {
    commands: mpsc::Sender<Command>,
    local_peer_id: PeerId,
    counters: Arc<NetworkCounters>,
}

impl BeaconHandle {
    /// This node's peer ID.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// The task's counters: mesh size and what was dropped.
    #[must_use]
    pub fn counters(&self) -> Arc<NetworkCounters> {
        Arc::clone(&self.counters)
    }

    /// Dials `address`. Success means the dial started; the outcome arrives as an event.
    pub async fn dial(&self, address: Multiaddr) -> Result<(), CommandError> {
        let (reply, response) = oneshot::channel();
        self.send(Command::Dial { address, reply }).await?;
        response.await.map_err(|_| CommandError::ServiceStopped)?
    }

    /// Sends `request` to `peer` and waits for the response, the peer's error, or a
    /// transport failure.
    pub async fn request(&self, peer: PeerId, request: Request) -> Result<Response, RequestError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Request {
                peer,
                request,
                reply,
            })
            .await
            .map_err(|_| RequestError::ServiceStopped)?;
        response.await.map_err(|_| RequestError::ServiceStopped)?
    }

    /// Answers a peer's `Status` with ours.
    pub async fn respond_status(
        &self,
        channel: StatusChannel,
        status: Status,
    ) -> Result<(), CommandError> {
        self.respond(channel, Response::Status(status)).await
    }

    /// Answers an inbound request.
    pub async fn respond(
        &self,
        channel: StatusChannel,
        response: Response,
    ) -> Result<(), CommandError> {
        self.send(Command::Respond { channel, response }).await
    }

    /// Reports the verdict on a gossip message: `accept` forwards it to the mesh, anything
    /// else drops it here. No peer is scored either way.
    pub async fn report(
        &self,
        id: MessageId,
        source: PeerId,
        accept: bool,
    ) -> Result<(), CommandError> {
        self.send(Command::Report { id, source, accept }).await
    }

    /// Publishes uncompressed SSZ bytes this node originated on `topic`. A topic the node
    /// has not joined is reached through the peers that have.
    ///
    /// # Errors
    ///
    /// [`PublishError::ColumnOut`] for a data column that a peer sent or that was published
    /// before; any other message of which that is so is a [`PublishError::Duplicate`], and
    /// gossipsub warns of it. So is a column that came and was refused: it went no further.
    pub async fn publish(&self, topic: GossipTopic, payload: Vec<u8>) -> Result<(), PublishError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Publish {
                topic,
                payload,
                reply,
            })
            .await
            .map_err(|_| PublishError::ServiceStopped)?;
        response.await.map_err(|_| PublishError::ServiceStopped)?
    }

    /// Says `message` to `peer` on a Waggle topic, in the order of the calls. Nothing is
    /// sent to a peer that is not subscribed to the topic.
    pub async fn waggle(
        &self,
        topic: GossipTopic,
        peer: PeerId,
        message: ObjectPieces,
    ) -> Result<(), CommandError> {
        self.send(Command::Waggle {
            topic,
            peer,
            message,
        })
        .await
    }

    /// Closes every connection to `peer`.
    pub async fn disconnect(&self, peer: PeerId) -> Result<(), CommandError> {
        self.send(Command::Disconnect { peer }).await
    }

    /// Puts the node on `topics` and no others over gossip, and on those of `waggle` over
    /// Waggle; both may be of other digests than `fork_digest`, the one in force. It answers
    /// `MetaData` requests with `metadata` from now on. A topic it is on already is not left
    /// and joined again: its mesh is kept.
    pub async fn rejoin(
        &self,
        fork_digest: ForkDigest,
        topics: Vec<GossipTopic>,
        waggle: Vec<GossipTopic>,
        metadata: MetaData,
    ) -> Result<(), CommandError> {
        self.send(Command::Rejoin {
            fork_digest,
            topics,
            waggle,
            metadata,
        })
        .await
    }

    async fn send(&self, command: Command) -> Result<(), CommandError> {
        self.commands
            .send(command)
            .await
            .map_err(|_| CommandError::ServiceStopped)
    }
}

/// Builds the swarm, starts its task, and waits until the first listen address is bound.
pub async fn spawn(
    config: BeaconConfig,
) -> Result<(BeaconHandle, BeaconEvents, NetworkTask), BuildError> {
    if config.command_buffer == 0 {
        return Err(BuildError::InvalidCommandCapacity(config.command_buffer));
    }
    if config.event_buffer == 0 {
        return Err(BuildError::InvalidEventCapacity(config.event_buffer));
    }
    if config.listen.is_empty() {
        return Err(BuildError::Listen("no listen address given".to_string()));
    }
    let mut swarm = build_swarm(&config)?;
    let local_peer_id = *swarm.local_peer_id();

    for address in &config.listen {
        swarm
            .listen_on(address.clone())
            .map_err(|e| BuildError::Listen(format!("{address}: {e}")))?;
    }
    for topic in &config.topics {
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&IdentTopic::new(topic.to_string()))
            .map_err(|e| BuildError::Behaviour(format!("subscribing {topic}: {e:?}")))?;
    }
    for peer in &config.peers {
        swarm
            .dial(peer.clone())
            .map_err(|e| BuildError::Bootnode(format!("{peer}: {e}")))?;
    }

    let (command_tx, command_rx) = mpsc::channel(config.command_buffer);
    let (event_tx, control_tx, event_rx) = event_channels(config.event_buffer);
    let (ready_tx, ready_rx) = oneshot::channel();
    let counters = Arc::new(NetworkCounters::default());
    let waggle = Waggle::new(
        swarm.behaviour().waggle.new_control(),
        config.waggle,
        config.fork_digest,
        event_tx.clone(),
        control_tx.clone(),
    )
    .map_err(|e| BuildError::Behaviour(e.to_string()))?;

    let service = Service {
        swarm,
        commands: command_rx,
        events: event_tx,
        control_events: control_tx,
        pending: HashMap::new(),
        topics: config.topics,
        columns: VecDeque::new(),
        metadata: config.metadata,
        waggle,
        counters: Arc::clone(&counters),
        ready: Some(ready_tx),
    };
    let task = tokio::spawn(service.run());

    match ready_rx.await {
        Ok(Ok(())) => Ok((
            BeaconHandle {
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
                "network task stopped before binding a listen address".to_string(),
            )),
        },
    }
}

/// TCP with noise and yamux, and QUIC: the two transports beacon nodes listen on. Which
/// one a connection uses is decided by the address dialed.
fn build_swarm(config: &BeaconConfig) -> Result<Swarm<Behaviour>, BuildError> {
    let swarm = SwarmBuilder::with_existing_identity(config.keypair.clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| BuildError::Behaviour(e.to_string()))?
        .with_quic()
        .with_behaviour(|key| {
            Behaviour::new(key.public())
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })
        })
        .map_err(|e| BuildError::Behaviour(e.to_string()))?
        // Keepalive is application-level here (`Ping`, re-`Status`), so an idle connection
        // is not evidence of a dead peer; the default zero idle timeout would tear down
        // every connection between two exchanges.
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(24 * 60 * 60)))
        .build();
    Ok(swarm)
}

struct Service {
    swarm: Swarm<Behaviour>,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<BeaconEvent>,
    control_events: mpsc::UnboundedSender<BeaconEvent>,
    pending:
        HashMap<(Protocol, OutboundRequestId), oneshot::Sender<Result<Response, RequestError>>>,
    /// The gossip topics joined.
    topics: Vec<GossipTopic>,
    /// The data columns that are out, newest first: those a peer sent, unless they were
    /// refused, and those published here.
    columns: VecDeque<MessageId>,
    metadata: MetaData,
    waggle: Waggle,
    counters: Arc<NetworkCounters>,
    ready: Option<oneshot::Sender<Result<(), String>>>,
}

impl Service {
    async fn run(mut self) -> Result<(), BuildError> {
        let mut mesh_sample = tokio::time::interval(Duration::from_secs(1));
        mesh_sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                command = self.commands.recv() => match command {
                    Some(command) => self.handle_command(command),
                    None => {
                        self.fail_startup("network service stopped before listening".to_string());
                        break;
                    },
                },
                event = self.swarm.select_next_some() => self.handle_swarm_event(event)?,
                Some((peer, stream)) = self.waggle.incoming.next() => {
                    self.waggle.accept(peer, stream);
                },
                _ = mesh_sample.tick() => {
                    let peers = self.swarm.behaviour().gossipsub.all_mesh_peers().count();
                    self.counters.mesh_peers.store(peers as u64, Ordering::Relaxed);
                },
            }
        }
        Ok(())
    }

    fn fail_startup(&mut self, reason: String) {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(reason));
        }
    }

    fn handle_command(&mut self, command: Command) {
        match command {
            Command::Dial { address, reply } => {
                let result = self
                    .swarm
                    .dial(address)
                    .map_err(|e| CommandError::Failed(e.to_string()));
                let _ = reply.send(result);
            }
            Command::Request {
                peer,
                request,
                reply,
            } => {
                let (protocol, request) = (request.protocol(), Ok(request));
                let behaviour = self.swarm.behaviour_mut();
                let id = match protocol {
                    Protocol::Status => behaviour.status.send_request(&peer, request),
                    Protocol::Goodbye => behaviour.goodbye.send_request(&peer, request),
                    Protocol::Ping => behaviour.ping.send_request(&peer, request),
                    Protocol::MetaData | Protocol::MetaDataV4 => {
                        behaviour.metadata.send_request(&peer, request)
                    }
                    Protocol::BlocksByRange => {
                        behaviour.blocks_by_range.send_request(&peer, request)
                    }
                    Protocol::BlocksByRoot => behaviour.blocks_by_root.send_request(&peer, request),
                    Protocol::EnvelopesByRange => {
                        behaviour.envelopes_by_range.send_request(&peer, request)
                    }
                    Protocol::EnvelopesByRoot => {
                        behaviour.envelopes_by_root.send_request(&peer, request)
                    }
                    Protocol::ColumnsByRange => {
                        behaviour.columns_by_range.send_request(&peer, request)
                    }
                    Protocol::ColumnsByRoot => {
                        behaviour.columns_by_root.send_request(&peer, request)
                    }
                };
                self.pending.insert((protocol, id), reply);
            }
            Command::Respond { channel, response } => self.respond(channel, response),
            Command::Report { id, source, accept } => self.report(&id, &source, accept),
            Command::Publish {
                topic,
                payload,
                reply,
            } => {
                let _ = reply.send(self.publish(topic, &payload));
            }
            Command::Waggle {
                topic,
                peer,
                message,
            } => self.waggle.send(topic, peer, message),
            Command::Disconnect { peer } => {
                let _ = self.swarm.disconnect_peer_id(peer);
            }
            Command::Rejoin {
                fork_digest,
                topics,
                waggle,
                metadata,
            } => {
                self.rejoin(topics, metadata);
                let peers: Vec<PeerId> = self.swarm.connected_peers().copied().collect();
                self.waggle.rejoin(waggle, fork_digest, peers.into_iter());
            }
        }
    }

    fn rejoin(&mut self, topics: Vec<GossipTopic>, metadata: MetaData) {
        let gossipsub = &mut self.swarm.behaviour_mut().gossipsub;
        for topic in topics.iter().filter(|topic| !self.topics.contains(topic)) {
            // Refused only by the topic filter, which allows every topic of this network
            // (`gossip::limits`).
            let _ = gossipsub.subscribe(&IdentTopic::new(topic.to_string()));
        }
        for topic in self.topics.iter().filter(|topic| !topics.contains(topic)) {
            gossipsub.unsubscribe(&IdentTopic::new(topic.to_string()));
        }
        self.topics = topics;
        self.metadata = metadata;
    }

    fn publish(&mut self, topic: GossipTopic, payload: &[u8]) -> Result<(), PublishError> {
        if payload.len() > MAX_PAYLOAD_SIZE {
            return Err(PublishError::PayloadTooLarge);
        }
        let (name, data) = (topic.to_string(), compress_block(payload));
        let is_column = matches!(topic.kind, GossipKind::DataColumnSidecar(_));
        // Gossipsub would refuse it too, and warn of each.
        if is_column && self.columns.contains(&compute_message_id(&name, &data)) {
            return Err(PublishError::ColumnOut);
        }
        let id = self
            .swarm
            .behaviour_mut()
            .gossipsub
            .publish(IdentTopic::new(name), data)?;
        if is_column {
            self.remember_column(id);
        }
        Ok(())
    }

    fn remember_column(&mut self, id: MessageId) {
        self.columns.truncate(COLUMNS_REMEMBERED - 1);
        self.columns.push_front(id);
    }

    /// Tells gossipsub what became of a message it is holding.
    fn report(&mut self, id: &MessageId, source: &PeerId, accept: bool) {
        let acceptance = if accept {
            MessageAcceptance::Accept
        } else {
            // It is not out: gossipsub lets go of it, and takes no second one.
            self.columns.retain(|column| column != id);
            MessageAcceptance::Ignore
        };
        // `false` is a verdict that came after the message left the cache: nothing is
        // forwarded then, whatever the verdict was.
        let held = self
            .swarm
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(id, source, acceptance);
        if accept && held {
            self.counters
                .gossip_forwarded
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Sends a response. A response channel is a one-shot sender to the stream that
    /// carried the request, so any of the per-protocol behaviours can complete it; a
    /// failure means the peer already gave up, which obliges nothing.
    fn respond(&mut self, channel: StatusChannel, response: Response) {
        let _ = self
            .swarm
            .behaviour_mut()
            .status
            .send_response(channel, response);
    }

    fn handle_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) -> Result<(), BuildError> {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                if let Some(ready) = self.ready.take() {
                    let _ = ready.send(Ok(()));
                }
                self.emit_control(BeaconEvent::NewListenAddr(address));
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
                self.waggle.open(peer_id);
                self.emit_control(BeaconEvent::PeerConnected {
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
                self.waggle.disconnected(&peer_id);
                self.emit_control(BeaconEvent::PeerDisconnected {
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
                self.emit(BeaconEvent::ConnectionFailed {
                    peer: peer_id,
                    direction: Direction::Outbound,
                    failure: ConnectFailure::of_dial(&error),
                });
            }
            SwarmEvent::IncomingConnectionError { peer_id, error, .. } => {
                self.emit(BeaconEvent::ConnectionFailed {
                    peer: peer_id,
                    direction: Direction::Inbound,
                    failure: ConnectFailure::of_listen(&error),
                });
            }
            SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                self.emit(BeaconEvent::PeerIdentified {
                    peer: peer_id,
                    agent: info.agent_version,
                });
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            })) => {
                // A message that reached the caller is the caller's to judge.
                if !self.handle_gossip(propagation_source, &message_id, &message) {
                    self.report(&message_id, &propagation_source, false);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Status(event)) => {
                self.handle_reqresp(Protocol::Status, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Goodbye(event)) => {
                self.handle_reqresp(Protocol::Goodbye, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Ping(event)) => {
                self.handle_reqresp(Protocol::Ping, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Metadata(event)) => {
                self.handle_reqresp(Protocol::MetaData, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::BlocksByRange(event)) => {
                self.handle_reqresp(Protocol::BlocksByRange, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::BlocksByRoot(event)) => {
                self.handle_reqresp(Protocol::BlocksByRoot, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::EnvelopesByRange(event)) => {
                self.handle_reqresp(Protocol::EnvelopesByRange, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::EnvelopesByRoot(event)) => {
                self.handle_reqresp(Protocol::EnvelopesByRoot, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::ColumnsByRange(event)) => {
                self.handle_reqresp(Protocol::ColumnsByRange, event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::ColumnsByRoot(event)) => {
                self.handle_reqresp(Protocol::ColumnsByRoot, event);
            }
            // Gossipsub's subscription bookkeeping, identify's other events, dial
            // progress, and non-fatal listener errors after startup oblige nothing.
            _ => {}
        }
        Ok(())
    }

    /// Hands a gossip message to the caller; `false` when it went nowhere.
    fn handle_gossip(
        &mut self,
        source: PeerId,
        id: &MessageId,
        message: &gossipsub::Message,
    ) -> bool {
        // Gossipsub hands out only what came on a topic the node is on.
        let Some(topic) = GossipTopic::parse(message.topic.as_str()) else {
            self.counters.gossip_invalid.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let Ok(payload) = decompress_block(&message.data, MAX_PAYLOAD_SIZE) else {
            self.counters.gossip_invalid.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let event = BeaconEvent::Gossip {
            topic,
            source,
            id: id.clone(),
            payload,
        };
        if self.events.try_send(event).is_err() {
            self.counters.gossip_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if matches!(topic.kind, GossipKind::DataColumnSidecar(_)) {
            self.remember_column(id.clone());
        }
        true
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
            } => match request {
                Ok(request) => self.handle_inbound(peer, request, channel),
                Err(_) => self.respond(
                    channel,
                    Response::Error {
                        code: ErrorCode::InvalidRequest,
                        message: MALFORMED_REQUEST.to_string(),
                    },
                ),
            },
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
            request_response::Event::InboundFailure { .. }
            | request_response::Event::ResponseSent { .. } => {}
        }
    }

    fn handle_inbound(&mut self, peer: PeerId, request: Request, channel: StatusChannel) {
        match request {
            Request::Ping(_) => {
                let pong = Response::Pong(self.metadata.seq_number);
                self.respond(channel, pong);
            }
            Request::MetaData => {
                let metadata = Response::MetaData(self.metadata.clone());
                self.respond(channel, metadata);
            }
            Request::Status(status) => self.emit(BeaconEvent::StatusRequest {
                peer,
                status,
                channel,
            }),
            // No response exists for a goodbye; dropping the channel closes the stream.
            Request::Goodbye(reason) => self.emit_control(BeaconEvent::Goodbye { peer, reason }),
            request @ (Request::BlocksByRange(_)
            | Request::BlocksByRoot(_)
            | Request::EnvelopesByRange(_)
            | Request::EnvelopesByRoot(_)
            | Request::ColumnsByRange(_)
            | Request::ColumnsByRoot(_)) => {
                self.emit(BeaconEvent::DataRequest {
                    peer,
                    request,
                    channel,
                });
            }
        }
    }

    fn emit(&mut self, event: BeaconEvent) {
        if self.events.try_send(event).is_err() {
            self.counters.events_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn emit_control(&self, event: BeaconEvent) {
        let _ = self.control_events.send(event);
    }
}
