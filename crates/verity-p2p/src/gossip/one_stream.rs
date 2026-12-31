//! Gossipsub, sending to each peer on one stream at a time.
//!
//! Two connections to one peer are ordinary: both sides dialed, or the peer came back before
//! its old connection timed out. Gossipsub 0.50.1 gives all of them one send queue and lets
//! whichever is polled while the queue holds something open a stream of its own. That fails
//! in two ways, and `publish` succeeds in both.
//!
//! - **Nothing is sent after the older connection closes.** The one that is left never
//!   opened a stream, so it does not wait on the queue, and nothing polls it when a message
//!   goes in.
//! - **A second stream stops gossip with go-libp2p-pubsub**, which keeps one inbound stream
//!   per peer and resets the other. Both connections open theirs again in turn, and after
//!   five attempts gossipsub gives a connection up for good. Any request on the second
//!   connection while a message waits is enough to start it.
//!
//! So [`Behaviour`] gives one connection of each peer the *turn*. That one opens a stream as
//! soon as it gets the turn, whether or not anything waits, and from then on waits on the
//! queue. The others are kept from opening one. The turn moves when its connection closes,
//! and when it stops answering ([`Behaviour::set_alive`]).
//!
//! # Being heard from
//!
//! A peer may send on any connection, and that is not touched. But go-libp2p-pubsub forgets
//! what a peer is subscribed to when the connection *it* sends on closes, and gossipsub says
//! it once per peer. This node would hear nothing more from that peer until every connection
//! had closed. The same goes for a peer that restarted and came back on a second connection.
//! So the subscriptions are said again after a connection closed or died and another stays.
//!
//! Remove this once gossipsub does all of it itself; `tests/second_connection.rs` says
//! whether it does.

use std::collections::{HashMap, VecDeque};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use libp2p::PeerId;
use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint, Multiaddr};
use libp2p::gossipsub::{self, IdentityTransform, MaxCountSubscriptionFilter};
use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished};
use libp2p::swarm::handler::{ConnectionEvent, ConnectionHandlerEvent, DialUpgradeError};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler,
    StreamUpgradeError, SubstreamProtocol, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use tokio::time::{Sleep, sleep};

use super::limits::TopicFilter;

type Inner = gossipsub::Behaviour<IdentityTransform, MaxCountSubscriptionFilter<TopicFilter>>;
type InnerHandler = THandler<Inner>;

/// The connections to one peer and the one that sends.
struct Connections {
    /// Oldest first, each with whether it answers.
    ids: Vec<(ConnectionId, bool)>,
    turn: Option<ConnectionId>,
}

/// Gossipsub with the rule of this module. Everything else is reached through [`Deref`].
pub struct Behaviour {
    inner: Inner,
    peers: HashMap<PeerId, Connections>,
    /// What connections are still to be told.
    pending: VecDeque<(PeerId, ConnectionId, ToHandler)>,
    /// The peers to say the subscriptions to again, soonest first.
    forgetful: VecDeque<(PeerId, Pin<Box<Sleep>>)>,
}

/// How long after a connection closed the subscriptions are said again. The peer has to
/// have noticed first: what it is told before that it forgets with the rest.
const SUBSCRIBE_AGAIN_AFTER: Duration = Duration::from_secs(1);

impl Behaviour {
    pub(super) fn new(inner: Inner) -> Self {
        Self {
            inner,
            peers: HashMap::new(),
            pending: VecDeque::new(),
            forgetful: VecDeque::new(),
        }
    }

    /// Says whether `connection` answers. One that does not is left alone — it would go on
    /// taking messages from the queue and lose them — and another gets its turn.
    pub fn set_alive(&mut self, peer: PeerId, connection: ConnectionId, alive: bool) {
        let ids = self.peers.get_mut(&peer).map(|peer| &mut peer.ids);
        let known = ids.into_iter().flatten().find(|(id, _)| *id == connection);
        if let Some((_, answers)) = known {
            *answers = alive;
            self.pending
                .push_back((peer, connection, ToHandler::Alive(alive)));
            self.assign_turn(peer);
            if !alive {
                self.subscribe_again_soon(peer);
            }
        }
    }

    fn subscribe_again_soon(&mut self, peer: PeerId) {
        if self.forgetful.iter().all(|(waiting, _)| *waiting != peer) {
            let soon = Box::pin(sleep(SUBSCRIBE_AGAIN_AFTER));
            self.forgetful.push_back((peer, soon));
        }
    }

    /// Has gossipsub say every subscription to `peer`. It has no call for that, and does it
    /// on a peer's first connection alone, so it is told of one. Nothing else comes of it:
    /// what gossipsub keeps of a connection it takes from the handlers it makes, and the
    /// address is for peer scoring, which is off.
    fn subscribe_again(&mut self, peer: PeerId) {
        let Some(connections) = self.peers.get(&peer) else {
            return;
        };
        let Some(connection_id) = connections.turn else {
            return;
        };
        let endpoint = ConnectedPoint::Listener {
            local_addr: Multiaddr::empty(),
            send_back_addr: Multiaddr::empty(),
        };
        self.inner
            .on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id,
                endpoint: &endpoint,
                failed_addresses: &[],
                other_established: 0,
            }));
    }

    /// Leaves the turn where it is while that connection is open and answers. Otherwise the
    /// youngest that does gets it: a peer that came back did so on that one.
    fn assign_turn(&mut self, peer: PeerId) {
        let Some(connections) = self.peers.get_mut(&peer) else {
            return;
        };
        if let Some(turn) = connections.turn
            && connections.ids.contains(&(turn, true))
        {
            return;
        }
        let next = connections.ids.iter().rev().find(|(_, alive)| *alive);
        let next = next.map(|(id, _)| *id);
        if let Some(former) = std::mem::replace(&mut connections.turn, next) {
            self.pending
                .push_back((peer, former, ToHandler::Turn(false)));
        }
        if let Some(next) = next {
            self.pending.push_back((peer, next, ToHandler::Turn(true)));
        }
    }

    fn on_established(&mut self, peer: PeerId, connection: ConnectionId) {
        let connections = self.peers.entry(peer).or_insert_with(|| Connections {
            ids: Vec::new(),
            turn: None,
        });
        connections.ids.push((connection, true));
        self.assign_turn(peer);
    }

    fn on_closed(&mut self, peer: PeerId, connection: ConnectionId) {
        let Some(connections) = self.peers.get_mut(&peer) else {
            return;
        };
        connections.ids.retain(|(id, _)| *id != connection);
        if connections.ids.is_empty() {
            self.peers.remove(&peer);
        } else {
            self.assign_turn(peer);
            self.subscribe_again_soon(peer);
        }
    }
}

impl Deref for Behaviour {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.inner
    }
}

impl DerefMut for Behaviour {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.inner
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = gossipsub::Event;

    fn handle_pending_inbound_connection(
        &mut self,
        connection: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(connection, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<Handler, ConnectionDenied> {
        self.inner
            .handle_established_inbound_connection(connection, peer, local, remote)
            .map(Handler::new)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner
            .handle_pending_outbound_connection(connection, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<Handler, ConnectionDenied> {
        self.inner
            .handle_established_outbound_connection(connection, peer, address, role, port_use)
            .map(Handler::new)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.inner.on_swarm_event(event);
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            }) => self.on_established(peer_id, connection_id),
            FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id,
                connection_id,
                ..
            }) => self.on_closed(peer_id, connection_id),
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer, connection, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<gossipsub::Event, THandlerInEvent<Self>>> {
        if let Some((peer_id, connection, event)) = self.pending.pop_front() {
            return Poll::Ready(ToSwarm::NotifyHandler {
                peer_id,
                handler: NotifyHandler::One(connection),
                event,
            });
        }
        while let Some((peer, soon)) = self.forgetful.front_mut() {
            if soon.as_mut().poll(cx).is_pending() {
                break;
            }
            let peer = *peer;
            self.forgetful.pop_front();
            self.subscribe_again(peer);
        }
        self.inner
            .poll(cx)
            .map(|event| event.map_in(ToHandler::Gossip))
    }
}

/// What a connection is told.
#[derive(Debug)]
pub enum ToHandler {
    /// Whether it has the turn.
    Turn(bool),
    /// Whether it answers.
    Alive(bool),
    /// What gossipsub says to it.
    Gossip(<InnerHandler as ConnectionHandler>::FromBehaviour),
}

/// Gossipsub's handler, which opens a stream on this connection's turn alone.
pub struct Handler {
    inner: InnerHandler,
    turn: bool,
    alive: bool,
    /// The turn came, or an attempt failed, and no stream was asked for since.
    ask: bool,
    /// A stream is being opened.
    opening: bool,
    /// A stream was opened. Gossipsub sees to what becomes of it, and asks for another
    /// itself; a second beside it would be a bug it panics on.
    opened: bool,
}

impl Handler {
    fn new(inner: InnerHandler) -> Self {
        Self {
            inner,
            turn: false,
            alive: true,
            ask: false,
            opening: false,
            opened: false,
        }
    }
}

impl ConnectionHandler for Handler {
    type FromBehaviour = ToHandler;
    type ToBehaviour = <InnerHandler as ConnectionHandler>::ToBehaviour;
    type InboundProtocol = <InnerHandler as ConnectionHandler>::InboundProtocol;
    type OutboundProtocol = <InnerHandler as ConnectionHandler>::OutboundProtocol;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        self.inner.listen_protocol()
    }

    fn connection_keep_alive(&self) -> bool {
        self.inner.connection_keep_alive()
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Self::ToBehaviour>> {
        if !self.alive {
            return Poll::Pending;
        }
        if self.turn && self.ask && !self.opening {
            self.ask = false;
            // The protocol a gossip stream is accepted with is the one it is opened with.
            // There is none once gossipsub has given this connection up.
            if let Some(protocol) = self.inner.listen_protocol().into_upgrade().0.left() {
                self.opening = true;
                return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                    protocol: SubstreamProtocol::new(protocol, ()),
                });
            }
        }
        loop {
            match self.inner.poll(cx) {
                // Gossipsub asks once and waits for the outcome: of the stream already being
                // opened, or of the one that is opened when the turn comes.
                Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { .. })
                    if self.opening || !self.turn =>
                {
                    self.ask |= !self.opening;
                }
                Poll::Ready(event) => {
                    self.opening |= matches!(
                        event,
                        ConnectionHandlerEvent::OutboundSubstreamRequest { .. }
                    );
                    return Poll::Ready(event);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Option<Self::ToBehaviour>> {
        self.inner.poll_close(cx)
    }

    fn on_behaviour_event(&mut self, event: ToHandler) {
        match event {
            ToHandler::Turn(turn) => {
                self.turn = turn;
                self.ask |= turn && !self.opened;
            }
            ToHandler::Alive(alive) => self.alive = alive,
            ToHandler::Gossip(event) => self.inner.on_behaviour_event(event),
        }
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>,
    ) {
        match &event {
            ConnectionEvent::FullyNegotiatedOutbound(_) => {
                self.opening = false;
                self.opened = true;
                self.ask = false;
            }
            // Gossipsub tries again when it is next polled with something to send, which
            // nothing may do. It counts the attempts, and gives up after five.
            ConnectionEvent::DialUpgradeError(DialUpgradeError { error, .. }) => {
                self.opening = false;
                self.ask = !matches!(error, StreamUpgradeError::NegotiationFailed);
            }
            _ => {}
        }
        self.inner.on_connection_event(event);
    }
}
