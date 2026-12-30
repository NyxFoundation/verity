//! Gossip to a peer that had two connections and closed the older one.
//!
//! Two connections to one peer are ordinary: both sides dialed, or the peer came back
//! before its old connection timed out. The test fails without `verity_p2p::wake`, for the
//! reason given there, and passing without it is what would let that module go.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, noise, tcp, yamux};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{self, BeaconConfig, BeaconEvent};
use verity_p2p::{NetworkConfig, NetworkEvent, identity};
use verity_types::config::GOSSIP_DIGEST;

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// Long enough for both sides to go quiet, so that nothing but the node itself can wake
/// the connection that is left.
const QUIET: Duration = Duration::from_secs(2);

type Peer = Swarm<gossipsub::Behaviour>;

/// A plain gossipsub node on `topic`, over either transport.
fn peer(topic: &str) -> Peer {
    let config = gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(|message| {
            let mut hasher = DefaultHasher::new();
            message.data.hash(&mut hasher);
            gossipsub::MessageId::from(hasher.finish().to_string())
        })
        .build()
        .expect("a configuration");
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .expect("a transport")
        .with_quic()
        .with_behaviour(|_| {
            gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, config)
                .expect("a behaviour")
        })
        .expect("a behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    swarm
        .behaviour_mut()
        .subscribe(&IdentTopic::new(topic))
        .expect("a subscription");
    swarm
}

/// Opens one more connection to `node`, whether or not there is one already.
async fn connect(peer: &mut Peer, node: PeerId, address: &Multiaddr) -> ConnectionId {
    let dial = DialOpts::peer_id(node)
        .condition(PeerCondition::Always)
        .addresses(vec![address.clone()])
        .build();
    peer.dial(dial).expect("a dial");
    loop {
        if let SwarmEvent::ConnectionEstablished { connection_id, .. } =
            peer.select_next_some().await
        {
            return connection_id;
        }
    }
}

/// Keeps `peer` running for `duration` and drops what happens.
async fn run_for(peer: &mut Peer, duration: Duration) {
    let _ = timeout(duration, async {
        loop {
            peer.select_next_some().await;
        }
    })
    .await;
}

/// Connects twice, closes the older connection, says so on `closed`, and returns when the
/// first message arrives — with the peer, so that it stays connected.
async fn hear_over_the_newer(
    node: PeerId,
    address: Multiaddr,
    topic: String,
    closed: oneshot::Sender<()>,
) -> Peer {
    let mut peer = peer(&topic);
    let older = connect(&mut peer, node, &address).await;
    run_for(&mut peer, QUIET).await;
    connect(&mut peer, node, &address).await;
    run_for(&mut peer, QUIET).await;
    assert!(peer.close_connection(older));
    run_for(&mut peer, QUIET).await;
    assert!(peer.is_connected(&node), "the newer connection is still up");
    closed.send(()).expect("the test waits");
    loop {
        if let SwarmEvent::Behaviour(gossipsub::Event::Message { .. }) =
            peer.select_next_some().await
        {
            return peer;
        }
    }
}

/// Runs the peer, publishes through `publish` once it is down to its newer connection, and
/// requires that it hears something.
async fn expect_delivery(
    node: PeerId,
    address: Multiaddr,
    topic: String,
    publish: impl AsyncFn(u8),
) {
    let (closed, down_to_one) = oneshot::channel();
    let hearing = tokio::spawn(hear_over_the_newer(node, address, topic, closed));
    timeout(STAGE_TIMEOUT, down_to_one)
        .await
        .expect("the peer never got there")
        .expect("the peer runs");
    for payload in 0..20 {
        publish(payload).await;
        sleep(Duration::from_millis(100)).await;
    }
    timeout(Duration::from_secs(5), hearing)
        .await
        .expect("nothing arrived over the newer connection")
        .expect("the peer runs");
}

async fn beacon_node_delivers(listen: &str) {
    let config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![listen.parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    let (node, mut events, _task) = beacon::spawn(config).await.expect("a node");
    let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let kind = beacon::GossipKind::BeaconBlock;
    let topic = beacon::GossipTopic::new(kind, FORK_DIGEST).to_string();
    expect_delivery(node.local_peer_id(), address, topic, async |payload| {
        node.publish(kind, vec![payload; 64])
            .await
            .expect("the peer is connected and subscribed");
    })
    .await;
}

#[tokio::test]
async fn should_reach_a_peer_that_closed_its_older_connection_over_tcp() {
    beacon_node_delivers("/ip4/127.0.0.1/tcp/0").await;
}

#[tokio::test]
async fn should_reach_a_peer_that_closed_its_older_connection_over_quic() {
    beacon_node_delivers("/ip4/127.0.0.1/udp/0/quic-v1").await;
}

#[tokio::test]
async fn should_reach_a_lean_peer_that_closed_its_older_connection() {
    let config = NetworkConfig::new(
        identity::Keypair::generate_secp256k1(),
        "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("multiaddr"),
        GOSSIP_DIGEST.to_string(),
    );
    let (node, mut events, _task) = verity_p2p::spawn(config).await.expect("a node");
    let Some(NetworkEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let kind = verity_p2p::GossipKind::Block;
    let topic = verity_p2p::GossipTopic::new(kind, GOSSIP_DIGEST).to_string();
    expect_delivery(node.local_peer_id(), address, topic, async |payload| {
        node.publish(kind, vec![payload; 64])
            .await
            .expect("the peer is connected and subscribed");
    })
    .await;
}
