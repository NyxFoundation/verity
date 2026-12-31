//! Finds out that an older connection to a peer is dead when the peer opens another.
//!
//! A peer that vanished and came back has two connections here until the old one fails by
//! itself: ten seconds on QUIC, and on TCP as long as the kernel retransmits, which is many
//! minutes. What this node keeps on one connection of each peer — its gossip
//! ([`crate::gossip::one_stream`]) — would wait that long.
//!
//! So each connection a peer already has is asked for a sign of life when the peer opens
//! another: a stream for libp2p's ping protocol. Its refusal is an answer as good as its
//! acceptance, so a peer need not speak it. A connection that gives none in
//! [`RESP_TIMEOUT`] is reported ([`Event`]) and asked again until it does or closes. It is
//! not closed from here: closing waits for the dead peer as well.

use std::collections::{HashMap, VecDeque};
use std::task::{Context, Poll};

use libp2p::PeerId;
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::{DeniedUpgrade, ReadyUpgrade};
use libp2p::core::{Endpoint, Multiaddr};
use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished};
use libp2p::swarm::handler::{ConnectionEvent, ConnectionHandlerEvent, DialUpgradeError};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler,
    StreamProtocol, StreamUpgradeError, SubstreamProtocol, THandlerInEvent, THandlerOutEvent,
    ToSwarm,
};

use crate::config::RESP_TIMEOUT;

const PING: StreamProtocol = StreamProtocol::new("/ipfs/ping/1.0.0");

/// A connection stopped answering, or answers again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// The peer.
    pub peer: PeerId,
    /// The connection.
    pub connection: ConnectionId,
    /// Whether it answers now.
    pub alive: bool,
}

/// Asks the older connections of a peer when it opens another.
#[derive(Debug, Default)]
pub struct Behaviour {
    connections: HashMap<PeerId, Vec<ConnectionId>>,
    pending: VecDeque<ToSwarm<Event, Check>>,
}

/// Tells a connection to ask its peer for a sign of life.
#[derive(Debug, Clone, Copy)]
pub struct Check;

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = Event;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(Handler::default())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(Handler::default())
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            }) => {
                let connections = self.connections.entry(peer_id).or_default();
                self.pending
                    .extend(connections.iter().map(|older| ToSwarm::NotifyHandler {
                        peer_id,
                        handler: NotifyHandler::One(*older),
                        event: Check,
                    }));
                connections.push(connection_id);
            }
            FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id,
                connection_id,
                remaining_established,
                ..
            }) => {
                if remaining_established == 0 {
                    self.connections.remove(&peer_id);
                } else if let Some(connections) = self.connections.get_mut(&peer_id) {
                    connections.retain(|id| *id != connection_id);
                }
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        alive: THandlerOutEvent<Self>,
    ) {
        self.pending.push_back(ToSwarm::GenerateEvent(Event {
            peer,
            connection,
            alive,
        }));
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Event, THandlerInEvent<Self>>> {
        self.pending.pop_front().map_or(Poll::Pending, Poll::Ready)
    }
}

/// The part of one connection. It says when the connection stops answering (`false`) and
/// when it answers again (`true`).
#[derive(Debug, Default)]
pub struct Handler {
    /// To ask as soon as the connection is polled.
    ask: bool,
    /// Asked, with no outcome yet.
    asked: bool,
    dead: bool,
    /// What is still to be said.
    news: Option<bool>,
}

impl ConnectionHandler for Handler {
    type FromBehaviour = Check;
    type ToBehaviour = bool;
    type InboundProtocol = DeniedUpgrade;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<DeniedUpgrade> {
        SubstreamProtocol::new(DeniedUpgrade, ())
    }

    fn on_behaviour_event(&mut self, _: Check) {
        self.ask |= !self.asked;
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, (), bool>> {
        if let Some(alive) = self.news.take() {
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(alive));
        }
        if std::mem::take(&mut self.ask) {
            self.asked = true;
            return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol: SubstreamProtocol::new(ReadyUpgrade::new(PING), ())
                    .with_timeout(RESP_TIMEOUT),
            });
        }
        Poll::Pending
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<DeniedUpgrade, ReadyUpgrade<StreamProtocol>>,
    ) {
        if !event.is_outbound() {
            return;
        }
        self.asked = false;
        // Any other failure came from the peer, or from a connection about to close.
        let dead = matches!(
            event,
            ConnectionEvent::DialUpgradeError(DialUpgradeError {
                error: StreamUpgradeError::Timeout,
                ..
            })
        );
        self.ask = dead;
        if dead != self.dead {
            self.dead = dead;
            self.news = Some(!dead);
        }
    }
}
