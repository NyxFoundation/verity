//! A Waggle subscription that was lost is made again, and not too often.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, SwarmEvent};
use libp2p::{Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, noise, tcp, yamux};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconHandle, GossipKind, GossipTopic, MetaData, ObjectPieces,
};
use verity_p2p::identity;

const WAGGLE: StreamProtocol = StreamProtocol::new("/waggle/1.0");
const KIND: GossipKind = GossipKind::AggregateAndProof;
const fn topic(fork: u8) -> GossipTopic {
    GossipTopic::new(KIND, [fork; 4])
}

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

#[derive(Default)]
struct Seen {
    subscribers: HashSet<PeerId>,
    heard: HashSet<Vec<u8>>,
    connected: usize,
}

struct Node {
    handle: BeaconHandle,
    fork: AtomicU8,
    address: Multiaddr,
    seen: Arc<Mutex<Seen>>,
}

impl Node {
    fn id(&self) -> PeerId {
        self.handle.local_peer_id()
    }

    /// Waits until `condition` holds of what the node saw.
    async fn sees(&self, what: &str, condition: impl Fn(&Seen) -> bool) {
        let held = timeout(Duration::from_secs(20), async {
            while !condition(&self.seen.lock().expect("a lock")) {
                sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(held.await.is_ok(), "{what}");
    }

    async fn say(&self, to: &Self, object: u8) {
        let message = ObjectPieces {
            object_id: vec![object],
            metadata: None,
            pieces: None,
        };
        self.handle
            .waggle(self.topic(), to.id(), message)
            .await
            .expect("queued");
    }

    async fn move_to(&self, fork: u8) {
        let metadata = MetaData::default();
        self.handle
            .rejoin([fork; 4], Vec::new(), vec![topic(fork)], metadata)
            .await
            .expect("a move");
        self.fork.store(fork, Ordering::Relaxed);
    }

    /// The topic of the fork the node is on.
    fn topic(&self) -> GossipTopic {
        topic(self.fork.load(Ordering::Relaxed))
    }
}

/// A node on the aggregates' topic of fork 1.
async fn node(listen: &str) -> Node {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![listen.parse().expect("multiaddr")],
        [1; 4],
    );
    config.waggle = vec![topic(1)];
    let (handle, mut events, _task) = verity_p2p::beacon::spawn(config).await.expect("a node");
    let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    let seen = Arc::new(Mutex::new(Seen::default()));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            let mut seen = record.lock().expect("a lock");
            match event {
                BeaconEvent::WaggleSubscription {
                    peer, subscribed, ..
                } => {
                    if subscribed {
                        seen.subscribers.insert(peer);
                    } else {
                        seen.subscribers.remove(&peer);
                    }
                }
                BeaconEvent::Waggle { message, .. } => {
                    seen.heard.insert(message.object_id);
                }
                BeaconEvent::PeerConnected { .. } => seen.connected += 1,
                _ => {}
            }
        }
    });
    Node {
        handle,
        fork: AtomicU8::new(1),
        address,
        seen,
    }
}

/// Each is subscribed at the other, and hears it.
async fn hear_each_other(one: &Node, other: &Node, object: u8) {
    for (from, to) in [(one, other), (other, one)] {
        let what = format!("no subscription before object {object}");
        from.sees(&what, |seen| seen.subscribers.contains(&to.id()))
            .await;
        from.say(to, object).await;
        let what = format!("object {object} did not arrive");
        to.sees(&what, |seen| seen.heard.contains(&vec![object]))
            .await;
    }
}

/// Nodes reach a fork at different instants. Whichever is first subscribes with a digest
/// the other refuses until it has moved too.
async fn cross_forks_one_after_the_other(listen: &str) {
    let (one, other) = (node(listen).await, node(listen).await);
    let dialed = one.handle.dial(other.address.clone());
    dialed.await.expect("a dial");
    hear_each_other(&one, &other, 0).await;
    for (fork, (first, second)) in (2..).zip([(&one, &other), (&other, &one), (&one, &other)]) {
        first.move_to(fork).await;
        sleep(Duration::from_millis(700)).await;
        second.move_to(fork).await;
        // Until the old streams have ended they count as subscriptions, to a topic left.
        sleep(Duration::from_millis(200)).await;
        hear_each_other(&one, &other, fork).await;
    }
}

#[tokio::test]
async fn should_cross_forks_one_after_the_other_over_tcp() {
    cross_forks_one_after_the_other(TCP).await;
}

#[tokio::test]
async fn should_cross_forks_one_after_the_other_over_quic() {
    cross_forks_one_after_the_other(QUIC).await;
}

/// Of the streams that arrive at one instant all but one or a few are dropped unread.
async fn subscribe_together(listen: &str) {
    const PEERS: usize = 30;
    let hub = node(listen).await;
    let mut peers = Vec::new();
    for _ in 0..PEERS {
        peers.push(node(listen).await);
    }
    let dials = peers
        .iter()
        .map(|peer| peer.handle.dial(hub.address.clone()));
    for dialed in futures::future::join_all(dials).await {
        dialed.expect("a dial");
    }
    hub.sees("after connecting", |seen| seen.subscribers.len() == PEERS)
        .await;
    let moves = peers.iter().chain([&hub]).map(|node| node.move_to(2));
    futures::future::join_all(moves).await;
    // The streams of the fork left have to end before the count means the new one.
    sleep(Duration::from_millis(200)).await;
    hub.sees("after the fork", |seen| seen.subscribers.len() == PEERS)
        .await;
    for peer in &peers {
        let what = "the hub's own subscription";
        peer.sees(what, |seen| seen.subscribers.len() == 1).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn should_keep_every_subscription_made_together_over_tcp() {
    subscribe_together(TCP).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn should_keep_every_subscription_made_together_over_quic() {
    subscribe_together(QUIC).await;
}

type Raw = Swarm<libp2p_stream::Behaviour>;

fn raw_peer() -> Raw {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .expect("a transport")
        .with_quic()
        .with_behaviour(|_| libp2p_stream::Behaviour::new())
        .expect("a behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build()
}

/// Opens one more connection, whether or not there is one already.
async fn connect(peer: &mut Raw, node: &Node) -> ConnectionId {
    let dial = DialOpts::peer_id(node.id())
        .condition(PeerCondition::Always)
        .addresses(vec![node.address.clone()]);
    peer.dial(dial.build()).expect("a dial");
    loop {
        if let SwarmEvent::ConnectionEstablished { connection_id, .. } =
            peer.select_next_some().await
        {
            return connection_id;
        }
    }
}

async fn run_for(peer: &mut Raw, duration: Duration) {
    let _ = timeout(duration, async {
        loop {
            peer.select_next_some().await;
        }
    })
    .await;
}

/// The connection a subscription is on closes, and another to the peer stays.
async fn subscribe_again_on_the_other_connection(listen: &str) {
    let node = node(listen).await;
    let mut peer = raw_peer();
    let mut incoming = peer
        .behaviour()
        .new_control()
        .accept(WAGGLE)
        .expect("the only acceptor");
    let (accepted, mut streams) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some((_, stream)) = incoming.next().await {
            let _ = accepted.send(stream);
        }
    });
    let mut older = connect(&mut peer, &node).await;
    let mut held = Vec::new();
    for round in 0..3 {
        // One subscription, and no more while it lasts.
        run_for(&mut peer, Duration::from_secs(4)).await;
        while let Ok(stream) = streams.try_recv() {
            held.push(stream);
        }
        assert_eq!(held.len(), round + 1, "in round {round}");
        let newer = connect(&mut peer, &node).await;
        // The node has to know of the newer first, or it sees the peer leave and return.
        run_for(&mut peer, Duration::from_millis(500)).await;
        assert!(peer.close_connection(older));
        older = newer;
    }
}

#[tokio::test]
async fn should_subscribe_again_when_only_that_connection_closes_over_tcp() {
    subscribe_again_on_the_other_connection(TCP).await;
}

#[tokio::test]
async fn should_subscribe_again_when_only_that_connection_closes_over_quic() {
    subscribe_again_on_the_other_connection(QUIC).await;
}

/// A peer that resets every stream is asked less and less often: after 0.5, 1, 2 and 4
/// seconds at the soonest.
#[tokio::test]
async fn should_ask_a_peer_that_refuses_less_and_less_often() {
    let node = node(TCP).await;
    let mut peer = raw_peer();
    let mut incoming = peer
        .behaviour()
        .new_control()
        .accept(WAGGLE)
        .expect("the only acceptor");
    let asked = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        while incoming.next().await.is_some() {
            count.fetch_add(1, Ordering::Relaxed);
        }
    });
    connect(&mut peer, &node).await;
    tokio::spawn(async move {
        loop {
            peer.select_next_some().await;
        }
    });
    sleep(Duration::from_secs(10)).await;
    let asked = asked.load(Ordering::Relaxed);
    assert!((3..=5).contains(&asked), "asked {asked} times in 10 s");
}

/// A peer that keeps the stream and says nothing on it may be gone, on a connection that
/// did not close.
#[tokio::test]
async fn should_subscribe_again_after_three_and_a_half_slots_without_a_message() {
    let node = node(TCP).await;
    let mut peer = raw_peer();
    let mut incoming = peer
        .behaviour()
        .new_control()
        .accept(WAGGLE)
        .expect("the only acceptor");
    connect(&mut peer, &node).await;
    tokio::spawn(async move {
        loop {
            peer.select_next_some().await;
        }
    });
    let _first = incoming.next().await.expect("a subscription");
    let quiet = tokio::time::Instant::now();
    let again = timeout(Duration::from_secs(51), incoming.next()).await;
    assert!(matches!(again, Ok(Some(_))), "not subscribed again");
    assert!(quiet.elapsed() > Duration::from_secs(41), "too early");
}

/// The other way round there is nothing to hear: a subscriber says which topic it wants
/// and need not say more. Its stream stays, however long that is.
#[tokio::test]
async fn should_go_on_serving_a_subscriber_that_says_nothing() {
    let node = node(TCP).await;
    let mut peer = raw_peer();
    let id = *peer.local_peer_id();
    let mut control = peer.behaviour().new_control();
    connect(&mut peer, &node).await;
    tokio::spawn(async move {
        loop {
            peer.select_next_some().await;
        }
    });
    let mut stream = control
        .open_stream(node.id(), WAGGLE)
        .await
        .expect("a stream");
    // `TopicSubscription`, field 1, behind its length. Both lengths fit in one byte.
    let topic = topic(1).to_string();
    let length = u8::try_from(topic.len()).expect("a short topic");
    let mut frame = vec![length + 2, 0x0a, length];
    frame.extend(topic.into_bytes());
    stream.write_all(&frame).await.expect("an open stream");
    stream.flush().await.expect("an open stream");
    node.sees("not subscribed", |seen| seen.subscribers.contains(&id))
        .await;

    sleep(Duration::from_secs(45)).await;
    let subscribed = node.seen.lock().expect("a lock").subscribers.contains(&id);
    assert!(subscribed, "the subscription was ended");
    let message = ObjectPieces {
        object_id: vec![7],
        metadata: None,
        pieces: None,
    };
    let sent = node.handle.waggle(node.topic(), id, message);
    sent.await.expect("queued");
    // `ObjectPieces`, field 2, behind its length.
    let mut heard = [0; 4];
    let read = timeout(Duration::from_secs(5), stream.read_exact(&mut heard)).await;
    assert!(matches!(read, Ok(Ok(()))), "nothing arrives");
    assert_eq!(heard, [3, 0x12, 1, 7]);
}

/// Opening a stream to a peer that is gone would dial it.
#[tokio::test]
async fn should_leave_a_peer_alone_once_it_has_disconnected() {
    let (one, other) = (node(TCP).await, node(TCP).await);
    let dialed = one.handle.dial(other.address.clone());
    dialed.await.expect("a dial");
    hear_each_other(&one, &other, 0).await;
    other.handle.disconnect(one.id()).await.expect("sent");
    one.sees("still subscribed", |seen| seen.subscribers.is_empty())
        .await;
    // The side that disconnected is told no more of the streams it closed.
    other
        .sees("still a subscriber", |seen| seen.subscribers.is_empty())
        .await;
    sleep(Duration::from_secs(5)).await;
    assert_eq!(one.seen.lock().expect("a lock").connected, 1);
}
