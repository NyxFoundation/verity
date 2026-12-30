//! Wakes every connection twice a second, so that gossip never waits on one that sleeps.
//!
//! This works around <https://github.com/libp2p/rust-libp2p/issues/6749>, present in
//! gossipsub 0.50.1. The connections to one peer share a send queue, and a connection that
//! has not sent gossip yet neither opens a stream nor asks to be told about new messages
//! while that queue is empty. When the older of two connections closes, what is published
//! afterwards stays in the queue, and nothing says so: `publish` succeeds and the peer is
//! still connected. Any wake-up of the remaining connection ends that, because it then
//! finds the queue filled.
//!
//! A peer that dies without closing its QUIC connection and comes back within the idle
//! timeout is enough to get there.
//!
//! Remove this module once the gossipsub in use fixes that issue; `tests/second_connection.rs`
//! says whether it does.

use std::convert::Infallible;
use std::task::{Context, Poll};
use std::time::Duration;

use libp2p::PeerId;
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::DeniedUpgrade;
use libp2p::core::{Endpoint, Multiaddr};
use libp2p::swarm::handler::{ConnectionEvent, ConnectionHandlerEvent};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionId, FromSwarm, NetworkBehaviour,
    SubstreamProtocol, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use tokio::time::{Interval, MissedTickBehavior, interval};

/// The longest a message waits on a sleeping connection. Below a gossip heartbeat, and
/// seldom enough to be cheap: with 200 idle peers, about 1.2% of one core.
const WAKE_INTERVAL: Duration = Duration::from_millis(500);

/// Gives every connection a [`Handler`]. It speaks no protocol and changes no connection.
#[derive(Debug, Default)]
pub struct Behaviour;

/// A timer in the connection's own task. When it fires the task polls every handler of the
/// connection, gossipsub's among them, which is all this is for.
#[derive(Debug)]
pub struct Handler {
    interval: Interval,
}

impl Handler {
    fn new() -> Self {
        let mut interval = interval(WAKE_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self { interval }
    }
}

impl ConnectionHandler for Handler {
    type FromBehaviour = Infallible;
    type ToBehaviour = Infallible;
    type InboundProtocol = DeniedUpgrade;
    type OutboundProtocol = DeniedUpgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<DeniedUpgrade> {
        SubstreamProtocol::new(DeniedUpgrade, ())
    }

    fn on_behaviour_event(&mut self, event: Infallible) {
        match event {}
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<DeniedUpgrade, (), Infallible>> {
        // Polled until it is pending, which is what registers the next wake-up.
        while self.interval.poll_tick(cx).is_ready() {}
        Poll::Pending
    }

    fn on_connection_event(&mut self, _: ConnectionEvent<DeniedUpgrade, DeniedUpgrade>) {}
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(Handler::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(Handler::new())
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Infallible, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}
