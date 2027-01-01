//! What becomes of a Waggle stream, seen by a peer that is not this crate.
//!
//! The peer also stops reading gossip, which two nodes of this crate never do: Waggle has
//! to go on when gossipsub's send queue to a peer is full.
//!
//! The devnet's other client writes on the stream its subscriber opened, and resets that
//! stream when the subscriber writes more on it than its subscription
//! (`verity_p2p::beacon::waggle`, "Which end writes"). Two nodes of this crate tolerate
//! either reading, so they never show a write on the wrong stream; this peer does.

use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::{Multiaddr, PeerId, Stream, StreamProtocol, SwarmBuilder};
use libp2p_stream::{Control, IncomingStreams};
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, GossipKind, GossipTopic, MetaData,
    ObjectPieces,
};
use verity_p2p::{PublishError, identity};

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];
const NEXT_DIGEST: [u8; 4] = [0x21, 0x40, 0x59, 0xa8];
const WAGGLE: StreamProtocol = StreamProtocol::new("/waggle/1.0");
const MESHSUB: StreamProtocol = StreamProtocol::new("/meshsub/1.1.0");
const KIND: GossipKind = GossipKind::AggregateAndProof;
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

const fn on(digest: [u8; 4]) -> GossipTopic {
    GossipTopic::new(KIND, digest)
}

/// `TopicSubscription { topicID = 1 }`, framed: every length here is below 128.
fn subscription(digest: [u8; 4]) -> Vec<u8> {
    let topic = GossipTopic::new(KIND, digest).to_string();
    let len = u8::try_from(topic.len()).expect("a short topic");
    [&[len + 2, 0x0a, len], topic.as_bytes()].concat()
}

/// `RPC { subscriptions = 1: SubOpts { subscribe = 1, topicid = 2 } }`, framed.
fn gossip_subscription(kind: GossipKind) -> Vec<u8> {
    let topic = GossipTopic::new(kind, FORK_DIGEST).to_string();
    let len = u8::try_from(topic.len()).expect("a short topic");
    [
        &[len + 6, 0x0a, len + 4, 0x08, 1, 0x12, len],
        topic.as_bytes(),
    ]
    .concat()
}

/// `ObjectPieces { objectID = 2 }`, framed.
fn object(id: u8) -> Vec<u8> {
    vec![3, 0x12, 1, id]
}

fn about(id: u8) -> ObjectPieces {
    ObjectPieces {
        object_id: vec![id],
        metadata: None,
        pieces: None,
    }
}

async fn exactly<T: AsyncRead + Unpin>(stream: &mut T, expected: &[u8]) {
    let mut read = vec![0; expected.len()];
    timeout(STAGE_TIMEOUT, stream.read_exact(&mut read))
        .await
        .expect("nothing arrived")
        .expect("the stream ended");
    assert_eq!(read, expected);
}

async fn wait_for<T>(
    events: &mut BeaconEvents,
    mut select: impl FnMut(BeaconEvent) -> Option<T>,
) -> T {
    timeout(STAGE_TIMEOUT, async {
        loop {
            let event = events.recv().await.expect("event stream closed");
            if let Some(found) = select(event) {
                return found;
            }
        }
    })
    .await
    .expect("timed out waiting for an event")
}

async fn heard(events: &mut BeaconEvents) -> ObjectPieces {
    wait_for(events, |event| match event {
        BeaconEvent::Waggle { message, .. } => Some(message),
        _ => None,
    })
    .await
}

async fn subscribed(events: &mut BeaconEvents) -> bool {
    wait_for(events, |event| match event {
        BeaconEvent::WaggleSubscription { subscribed, .. } => Some(subscribed),
        _ => None,
    })
    .await
}

/// The other client's end of the connection: it opens streams and takes the node's.
struct Peer {
    id: PeerId,
    node: PeerId,
    control: Control,
    incoming: IncomingStreams,
    /// The gossip streams the node opened: a peer that refuses the first is taken for one
    /// without gossip.
    gossip: IncomingStreams,
}

impl Peer {
    async fn dial(node: PeerId, address: Multiaddr) -> Self {
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .expect("a transport")
            .with_quic()
            .with_behaviour(|_| libp2p_stream::Behaviour::new())
            .expect("a behaviour")
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        let id = *swarm.local_peer_id();
        let mut control = swarm.behaviour().new_control();
        let incoming = control.accept(WAGGLE).expect("the only acceptor");
        let gossip = control.accept(MESHSUB).expect("the only acceptor");
        swarm.dial(address).expect("a dial");
        tokio::spawn(async move { while swarm.next().await.is_some() {} });
        Self {
            id,
            node,
            control,
            incoming,
            gossip,
        }
    }

    /// The stream the node opened to subscribe here.
    async fn accept(&mut self) -> Stream {
        self.accept_on(FORK_DIGEST).await
    }

    async fn accept_on(&mut self, digest: [u8; 4]) -> Stream {
        let (_, mut stream) = timeout(STAGE_TIMEOUT, self.incoming.next())
            .await
            .expect("the node opened no stream")
            .expect("the swarm runs");
        exactly(&mut stream, &subscription(digest)).await;
        stream
    }

    /// Joins a gossip topic at the node, and takes the node's gossip stream without ever
    /// reading it. Both streams stay open while they are held.
    async fn join_and_never_read(&mut self, kind: GossipKind) -> [Stream; 2] {
        let mut joined = self
            .control
            .open_stream(self.node, MESHSUB)
            .await
            .expect("a stream");
        joined
            .write_all(&gossip_subscription(kind))
            .await
            .expect("a subscription");
        joined.flush().await.expect("a flush");
        let (_, unread) = timeout(STAGE_TIMEOUT, self.gossip.next())
            .await
            .expect("the node opened no gossip stream")
            .expect("the swarm runs");
        [joined, unread]
    }

    /// Subscribes at the node.
    async fn subscribe(&mut self) -> Stream {
        self.subscribe_to(FORK_DIGEST).await
    }

    async fn subscribe_to(&mut self, digest: [u8; 4]) -> Stream {
        let mut stream = self
            .control
            .open_stream(self.node, WAGGLE)
            .await
            .expect("a stream");
        stream
            .write_all(&subscription(digest))
            .await
            .expect("a subscription");
        stream.flush().await.expect("a flush");
        stream
    }
}

async fn node(listen: &str) -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![listen.parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    config.waggle = vec![on(FORK_DIGEST)];
    let (handle, mut events, _task) = verity_p2p::beacon::spawn(config).await.expect("a node");
    let address = wait_for(&mut events, |event| match event {
        BeaconEvent::NewListenAddr(address) => Some(address),
        _ => None,
    })
    .await;
    (handle, events, address)
}

async fn write_on_the_peers_stream_alone(listen: &str) {
    let (node, mut events, address) = node(listen).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let mut from_node = peer.accept().await;
    let mut to_node = peer.subscribe().await;
    assert!(subscribed(&mut events).await);

    // What the peer says on the stream the node opened is heard, and the node answers on
    // the stream the peer opened: a byte on the other would have this client reset it.
    from_node.write_all(&object(1)).await.expect("a message");
    from_node.flush().await.expect("a flush");
    assert_eq!(heard(&mut events).await, about(1));
    node.waggle(on(FORK_DIGEST), peer.id, about(2))
        .await
        .expect("queued");
    exactly(&mut to_node, &object(2)).await;
    let mut byte = [0];
    let written = timeout(Duration::from_secs(1), from_node.read(&mut byte)).await;
    assert!(
        written.is_err(),
        "the node wrote on, or closed, its own subscription: {written:?}"
    );

    // Both streams outlive the pause.
    from_node.write_all(&object(3)).await.expect("a message");
    from_node.flush().await.expect("a flush");
    assert_eq!(heard(&mut events).await, about(3));
    node.waggle(on(FORK_DIGEST), peer.id, about(4))
        .await
        .expect("queued");
    exactly(&mut to_node, &object(4)).await;
}

async fn follow_a_reset_and_a_new_subscription(listen: &str) {
    let (node, mut events, address) = node(listen).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let mut from_node = peer.accept().await;
    let to_node = peer.subscribe().await;
    assert!(subscribed(&mut events).await);

    // Dropping a stream that was not closed resets it: the peer has left the topic, and
    // the stream the node opened goes on.
    drop(to_node);
    assert!(!subscribed(&mut events).await);
    from_node.write_all(&object(1)).await.expect("a message");
    from_node.flush().await.expect("a flush");
    assert_eq!(heard(&mut events).await, about(1));

    // It comes back on the same connection, and the node writes on the new stream.
    let mut to_node = peer.subscribe().await;
    assert!(subscribed(&mut events).await);
    node.waggle(on(FORK_DIGEST), peer.id, about(2))
        .await
        .expect("queued");
    exactly(&mut to_node, &object(2)).await;

    // The other way round: the peer resets the node's stream, and its own goes on.
    drop(from_node);
    sleep(Duration::from_millis(200)).await;
    node.waggle(on(FORK_DIGEST), peer.id, about(3))
        .await
        .expect("queued");
    exactly(&mut to_node, &object(3)).await;
}

/// The node moves to another fork digest, and the peer does not. The stream it subscribed
/// with names the topic the node left: what belongs to the new one may not go on it. Nor is
/// it the node's to close, and the devnet's other client would only open it again for the
/// old topic.
async fn leave_the_old_topics_stream_alone_after_a_move(listen: &str) {
    let (node, mut events, address) = node(listen).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let _from_node = peer.accept().await;
    let mut old = peer.subscribe().await;
    assert!(subscribed(&mut events).await);

    // What was sent before the move still arrives.
    node.waggle(on(FORK_DIGEST), peer.id, about(1))
        .await
        .expect("queued");
    let moved = node.rejoin(
        NEXT_DIGEST,
        Vec::new(),
        vec![on(NEXT_DIGEST)],
        MetaData::default(),
    );
    moved.await.expect("a move");
    assert!(!subscribed(&mut events).await);
    exactly(&mut old, &object(1)).await;
    node.waggle(on(NEXT_DIGEST), peer.id, about(2))
        .await
        .expect("queued");
    let mut byte = [0];
    let read = timeout(Duration::from_secs(1), old.read(&mut byte)).await;
    assert!(read.is_err(), "the node wrote on, or closed: {read:?}");

    // The peer moves as well.
    let mut from_node = peer.accept_on(NEXT_DIGEST).await;
    let mut new = peer.subscribe_to(NEXT_DIGEST).await;
    assert!(subscribed(&mut events).await);
    node.waggle(on(NEXT_DIGEST), peer.id, about(3))
        .await
        .expect("queued");
    exactly(&mut new, &object(3)).await;
    from_node.write_all(&object(4)).await.expect("a message");
    from_node.flush().await.expect("a flush");
    assert_eq!(heard(&mut events).await, about(4));

    // The old stream is still the peer's to close: one on both topics would open it again.
    let read = timeout(Duration::from_secs(1), old.read(&mut byte)).await;
    assert!(
        read.is_err(),
        "the new subscription ended the old: {read:?}"
    );

    // Its leaving the old stream does not take the new subscription with it.
    drop(old);
    sleep(Duration::from_millis(200)).await;
    node.waggle(on(NEXT_DIGEST), peer.id, about(5))
        .await
        .expect("queued");
    exactly(&mut new, &object(5)).await;
}

/// The node moves while it reads the subscription: the topic it names is one it left.
#[tokio::test]
async fn should_not_take_a_subscription_to_the_old_topic_that_arrives_across_the_move() {
    let (node, mut events, address) = node(TCP).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let _from_node = peer.accept().await;
    let stream = peer.control.open_stream(peer.node, WAGGLE).await;
    let mut stream = stream.expect("a stream");
    let frame = subscription(FORK_DIGEST);
    stream.write_all(&frame[..1]).await.expect("half of it");
    stream.flush().await.expect("a flush");
    sleep(Duration::from_millis(200)).await;
    let moved = node.rejoin(
        NEXT_DIGEST,
        Vec::new(),
        vec![on(NEXT_DIGEST)],
        MetaData::default(),
    );
    moved.await.expect("a move");
    sleep(Duration::from_millis(200)).await;
    stream.write_all(&frame[1..]).await.expect("the rest");
    stream.flush().await.expect("a flush");
    let taken = timeout(Duration::from_secs(1), subscribed(&mut events)).await;
    assert!(taken.is_err(), "subscribed to a topic the node left");
}

#[tokio::test]
async fn should_leave_the_old_topics_stream_alone_after_a_move_over_tcp() {
    leave_the_old_topics_stream_alone_after_a_move(TCP).await;
}

#[tokio::test]
async fn should_leave_the_old_topics_stream_alone_after_a_move_over_quic() {
    leave_the_old_topics_stream_alone_after_a_move(QUIC).await;
}

async fn says_nothing(stream: &mut Stream) -> bool {
    timeout(Duration::from_millis(500), stream.read(&mut [0]))
        .await
        .is_err()
}

/// Around a change of digest the node is on both topics, and so is the peer. Each message
/// goes on the stream of its topic, and no stream ends before its topic is left.
async fn be_on_both_topics_around_a_change(listen: &str) {
    let (old, new) = (on(FORK_DIGEST), on(NEXT_DIGEST));
    let (node, mut events, address) = node(listen).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let mut from_node = peer.accept().await;
    let mut to_old = peer.subscribe().await;
    assert!(subscribed(&mut events).await);

    // Ahead of the change.
    let joined = node.rejoin(FORK_DIGEST, Vec::new(), vec![old, new], MetaData::default());
    joined.await.expect("a move");
    let mut from_node_new = peer.accept_on(NEXT_DIGEST).await;
    let mut to_new = peer.subscribe_to(NEXT_DIGEST).await;
    assert!(subscribed(&mut events).await);
    for (topic, object_id) in [(old, 1), (new, 2)] {
        let sent = node.waggle(topic, peer.id, about(object_id));
        sent.await.expect("queued");
    }
    exactly(&mut to_old, &object(1)).await;
    exactly(&mut to_new, &object(2)).await;

    // The change itself opens and ends nothing.
    let changed = node.rejoin(NEXT_DIGEST, Vec::new(), vec![old, new], MetaData::default());
    changed.await.expect("a move");
    for stream in [&mut from_node, &mut from_node_new, &mut to_old, &mut to_new] {
        assert!(says_nothing(stream).await);
    }
    let opened = timeout(Duration::from_secs(1), peer.incoming.next()).await;
    assert!(opened.is_err(), "the node opened a stream again");
    let sent = node.waggle(old, peer.id, about(3));
    sent.await.expect("queued");
    exactly(&mut to_old, &object(3)).await;

    // The old topic is left: the node's own subscription ends, and the peer's is unused.
    let left = node.rejoin(NEXT_DIGEST, Vec::new(), vec![new], MetaData::default());
    left.await.expect("a move");
    assert!(!subscribed(&mut events).await);
    let ended = timeout(STAGE_TIMEOUT, from_node.read(&mut [0])).await;
    assert!(matches!(ended, Ok(Ok(0) | Err(_))), "{ended:?}");
    for (topic, object_id) in [(old, 4), (new, 5)] {
        let sent = node.waggle(topic, peer.id, about(object_id));
        sent.await.expect("queued");
    }
    exactly(&mut to_new, &object(5)).await;
    assert!(says_nothing(&mut to_old).await);
    assert!(says_nothing(&mut from_node_new).await);
}

#[tokio::test]
async fn should_be_on_both_topics_around_a_change_over_tcp() {
    be_on_both_topics_around_a_change(TCP).await;
}

#[tokio::test]
async fn should_be_on_both_topics_around_a_change_over_quic() {
    be_on_both_topics_around_a_change(QUIC).await;
}

/// The devnet's other client keeps one subscription for a peer, and ends it when another
/// comes, for whatever digest. The node settles on the one in force.
#[tokio::test]
async fn should_settle_on_the_topic_in_force_with_a_peer_that_keeps_one_subscription() {
    let (old, new) = (on(FORK_DIGEST), on(NEXT_DIGEST));
    let (node, _events, address) = node(TCP).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let mut kept = None;
    let mut opened = Vec::new();
    for (digest, topics, expected) in [
        (FORK_DIGEST, vec![old], vec![old]),
        // The new one ends the old, which is in force and is opened again.
        (FORK_DIGEST, vec![old, new], vec![new, old]),
        (NEXT_DIGEST, vec![old, new], vec![new]),
        (NEXT_DIGEST, vec![new], vec![]),
    ] {
        let moved = node.rejoin(digest, Vec::new(), topics, MetaData::default());
        moved.await.expect("a move");
        opened.clear();
        let _ = timeout(Duration::from_secs(4), async {
            while let Some((_, mut stream)) = peer.incoming.next().await {
                let mut frame = vec![0; subscription(FORK_DIGEST).len()];
                stream.read_exact(&mut frame).await.expect("a topic");
                let topic = String::from_utf8_lossy(&frame[3..]).into_owned();
                opened.push(GossipTopic::parse(&topic).expect("a beacon topic"));
                kept = Some(stream);
            }
        })
        .await;
        assert_eq!(opened, expected);
    }
    assert!(says_nothing(kept.as_mut().expect("a subscription")).await);
}

/// Publishes until the queue to the only peer has no room.
async fn fill_the_gossip_queue(node: &BeaconHandle, topic: GossipTopic) {
    let mut noise = 1u32;
    timeout(STAGE_TIMEOUT, async {
        loop {
            // Incompressible: a compressed run would fit in the transport's own buffers.
            let payload = std::iter::repeat_with(|| {
                noise ^= noise << 13;
                noise ^= noise >> 17;
                noise ^= noise << 5;
                noise.to_le_bytes()
            });
            match node
                .publish(topic, payload.take(4096).flatten().collect())
                .await
            {
                Ok(()) => {}
                Err(PublishError::InsufficientPeers) => sleep(Duration::from_millis(50)).await,
                Err(PublishError::Other(_)) => return,
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .expect("the queue never filled");
}

async fn carry_waggle_past_a_full_gossip_queue(listen: &str) {
    let (node, mut events, address) = node(listen).await;
    let mut peer = Peer::dial(node.local_peer_id(), address).await;
    let mut from_node = peer.accept().await;
    let mut to_node = peer.subscribe().await;
    assert!(subscribed(&mut events).await);
    let _unread = peer.join_and_never_read(GossipKind::BeaconBlock).await;
    fill_the_gossip_queue(
        &node,
        GossipTopic::new(GossipKind::BeaconBlock, FORK_DIGEST),
    )
    .await;

    node.waggle(on(FORK_DIGEST), peer.id, about(1))
        .await
        .expect("queued");
    exactly(&mut to_node, &object(1)).await;
    from_node.write_all(&object(2)).await.expect("a message");
    from_node.flush().await.expect("a flush");
    assert_eq!(heard(&mut events).await, about(2));
}

#[tokio::test]
async fn should_carry_waggle_when_the_gossip_queue_to_the_peer_is_full_over_tcp() {
    carry_waggle_past_a_full_gossip_queue(TCP).await;
}

#[tokio::test]
async fn should_carry_waggle_when_the_gossip_queue_to_the_peer_is_full_over_quic() {
    carry_waggle_past_a_full_gossip_queue(QUIC).await;
}

#[tokio::test]
async fn should_write_on_the_stream_the_peer_opened_and_never_on_its_own_over_tcp() {
    write_on_the_peers_stream_alone(TCP).await;
}

#[tokio::test]
async fn should_write_on_the_stream_the_peer_opened_and_never_on_its_own_over_quic() {
    write_on_the_peers_stream_alone(QUIC).await;
}

#[tokio::test]
async fn should_keep_one_waggle_stream_when_the_peer_resets_the_other_over_tcp() {
    follow_a_reset_and_a_new_subscription(TCP).await;
}

#[tokio::test]
async fn should_keep_one_waggle_stream_when_the_peer_resets_the_other_over_quic() {
    follow_a_reset_and_a_new_subscription(QUIC).await;
}
