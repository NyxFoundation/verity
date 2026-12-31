//! A hand-written gossip peer that packs its messages the way other implementations do.
//!
//! libp2p sends one message per RPC, so two nodes of this crate never exercise how many one
//! RPC may carry. go-libp2p-pubsub answers an `IWANT` with everything it was asked for in
//! one RPC, and the node must take that.

use std::collections::VecDeque;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::{BoxFuture, FutureExt};
use futures::{AsyncWriteExt, StreamExt};
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::{OutboundUpgrade, ReadyUpgrade, UpgradeInfo};
use libp2p::core::{Endpoint, Multiaddr};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler, OneShotHandler,
    Stream, StreamProtocol, SubstreamProtocol, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{PeerId, SwarmBuilder};
use tokio::time::timeout;
use verity_p2p::beacon::{BeaconConfig, BeaconEvent, GossipKind, GossipTopic};
use verity_p2p::identity;
use verity_p2p::wire::snappy::compress_block;

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];
const MESHSUB: StreamProtocol = StreamProtocol::new("/meshsub/1.2.0");

/// What one `IWANT` of this node asks for at most, and so what one answer may hold.
const ASKED_FOR: usize = 5_000;

/// Writes ready-made bytes to a gossip stream, and leaves the stream open.
#[derive(Debug, Clone)]
struct SendRaw(Vec<u8>);

impl UpgradeInfo for SendRaw {
    type Info = StreamProtocol;
    type InfoIter = std::iter::Once<StreamProtocol>;

    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once(MESHSUB)
    }
}

impl OutboundUpgrade<Stream> for SendRaw {
    type Output = Stream;
    type Error = std::io::Error;
    type Future = BoxFuture<'static, Result<Stream, std::io::Error>>;

    fn upgrade_outbound(self, mut stream: Stream, _: StreamProtocol) -> Self::Future {
        async move {
            stream.write_all(&self.0).await?;
            stream.flush().await?;
            Ok(stream)
        }
        .boxed()
    }
}

type Handler = OneShotHandler<ReadyUpgrade<StreamProtocol>, SendRaw, Stream>;

/// Sends `rpcs` on one stream to the first peer it meets, and accepts what it is sent
/// without reading it.
struct RawPeer {
    rpcs: Option<Vec<u8>>,
    actions: VecDeque<ToSwarm<(), SendRaw>>,
    open: Vec<Stream>,
}

fn handler() -> Handler {
    OneShotHandler::new(
        SubstreamProtocol::new(ReadyUpgrade::new(MESHSUB), ()),
        libp2p::swarm::OneShotHandlerConfig::default(),
    )
}

impl NetworkBehaviour for RawPeer {
    type ConnectionHandler = Handler;
    type ToSwarm = ();

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(handler())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<Handler, ConnectionDenied> {
        Ok(handler())
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        if let FromSwarm::ConnectionEstablished(established) = event
            && let Some(rpcs) = self.rpcs.take()
        {
            self.actions.push_back(ToSwarm::NotifyHandler {
                peer_id: established.peer_id,
                handler: NotifyHandler::Any,
                event: SendRaw(rpcs),
            });
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.open.extend(event);
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<(), THandlerInEvent<Self>>> {
        self.actions.pop_front().map_or(Poll::Pending, Poll::Ready)
    }
}

/// A protobuf field of wire type 2: its tag, its length, its bytes.
fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![tag << 3 | 2];
    let mut length = bytes.len();
    while length >= 0x80 {
        out.push((length & 0x7f) as u8 | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
    out.extend_from_slice(bytes);
    out
}

/// One length-prefixed RPC that publishes `payloads` (`RPC.publish` is field 2, and of a
/// `Message` the data is field 2 and the topic field 4).
fn rpc(topic: &str, payloads: impl Iterator<Item = u32>) -> Vec<u8> {
    let body: Vec<u8> = payloads
        .flat_map(|payload| {
            let data = compress_block(&payload.to_le_bytes());
            field(2, &[field(2, &data), field(4, topic.as_bytes())].concat())
        })
        .collect();
    // The prefix is the length alone, which is a field without its tag.
    field(0, &body).split_off(1)
}

#[tokio::test]
async fn should_take_a_full_iwant_answer_in_one_rpc_and_keep_listening() {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    config.event_buffer = 2 * ASKED_FOR;
    let (_node, mut events, _task) = verity_p2p::beacon::spawn(config).await.expect("a node");
    let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };

    let topic = GossipTopic::new(GossipKind::BeaconBlock, FORK_DIGEST).to_string();
    let full = ASKED_FOR as u32;
    let mut peer = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .expect("a transport")
        .with_behaviour(|_| RawPeer {
            rpcs: Some([rpc(&topic, 0..full), rpc(&topic, full..full + 1)].concat()),
            actions: VecDeque::new(),
            open: Vec::new(),
        })
        .expect("a behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    peer.dial(address).expect("a dial");
    let peer = tokio::spawn(async move { while peer.next().await.is_some() {} });

    let mut received = 0;
    timeout(Duration::from_secs(30), async {
        // One more than the full answer: the stream it came on still works.
        while received < ASKED_FOR + 1 {
            let event = events.recv().await.expect("the node runs");
            received += usize::from(matches!(event, BeaconEvent::Gossip { .. }));
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{received} messages arrived"));
    peer.abort();
}
