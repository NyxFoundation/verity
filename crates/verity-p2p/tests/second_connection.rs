//! Gossip to a peer with more than one connection (`verity_p2p::gossip::one_stream`).
//!
//! Two peers, because each hides what the other shows. A rust-libp2p one accepts a gossip
//! stream on every connection, so it never shows that the node opened too many. One that
//! does as go-libp2p-pubsub does keeps the latest stream alone and resets the one before.

use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::{BoxFuture, FutureExt};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::{OutboundUpgrade, ReadyUpgrade, UpgradeInfo};
use libp2p::core::{Endpoint, Multiaddr};
use libp2p::gossipsub::{self, IdentTopic};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler, OneShotHandler,
    OneShotHandlerConfig, Stream, StreamProtocol, SubstreamProtocol, SwarmEvent, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{PeerId, Swarm, SwarmBuilder, noise, tcp, yamux};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{self, BeaconConfig, BeaconEvent, BeaconHandle, Request};
use verity_p2p::{NetworkConfig, NetworkEvent, PublishError, identity};
use verity_types::config::GOSSIP_DIGEST;

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
const MESHSUB: StreamProtocol = StreamProtocol::new("/meshsub/1.2.0");

/// Long enough for both sides to go quiet, so that nothing but the node itself can wake
/// the connection that is left.
const QUIET: Duration = Duration::from_secs(1);

/// Writes ready-made bytes to a gossip stream, and leaves the stream open.
#[derive(Debug, Clone)]
struct SendRaw(Vec<u8>);

/// A gossip stream, by who opened it.
#[derive(Debug)]
enum Opened {
    ByNode(Stream),
    ByPeer(Mine),
}

/// Held open; nothing more is sent on it.
#[derive(Debug)]
struct Mine(#[expect(dead_code)] Stream);

impl From<Stream> for Opened {
    fn from(stream: Stream) -> Self {
        Self::ByNode(stream)
    }
}

impl From<Mine> for Opened {
    fn from(stream: Mine) -> Self {
        Self::ByPeer(stream)
    }
}

impl UpgradeInfo for SendRaw {
    type Info = StreamProtocol;
    type InfoIter = std::iter::Once<StreamProtocol>;

    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once(MESHSUB)
    }
}

impl OutboundUpgrade<Stream> for SendRaw {
    type Output = Mine;
    type Error = std::io::Error;
    type Future = BoxFuture<'static, Result<Mine, std::io::Error>>;

    fn upgrade_outbound(self, mut stream: Stream, _: StreamProtocol) -> Self::Future {
        async move {
            stream.write_all(&self.0).await?;
            stream.flush().await?;
            Ok(Mine(stream))
        }
        .boxed()
    }
}

/// What a [`GoLike`] peer was sent.
#[derive(Default)]
struct Counts {
    /// Messages.
    heard: Arc<AtomicUsize>,
    /// RPCs that say what the node is subscribed to.
    subscriptions: Arc<AtomicUsize>,
    /// Streams that took another's place.
    replaced: Arc<AtomicUsize>,
}

/// Reads the RPCs of one stream and counts them by their first field: `subscriptions` is 1
/// and `publish` 2, both length-delimited, and the node puts one message in each.
async fn count(mut stream: Stream, heard: Arc<AtomicUsize>, subscriptions: Arc<AtomicUsize>) {
    loop {
        let (mut len, mut shift) = (0usize, 0);
        loop {
            let mut byte = [0];
            if stream.read_exact(&mut byte).await.is_err() {
                return;
            }
            len |= usize::from(byte[0] & 0x7f) << shift;
            shift += 7;
            if byte[0] & 0x80 == 0 {
                break;
            }
        }
        let mut rpc = vec![0; len];
        if stream.read_exact(&mut rpc).await.is_err() {
            return;
        }
        match rpc.first() {
            Some(0x0a) => subscriptions.fetch_add(1, Ordering::Relaxed),
            Some(0x12) => heard.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }
}

type RawHandler = OneShotHandler<ReadyUpgrade<StreamProtocol>, SendRaw, Opened>;

/// A peer that keeps one inbound gossip stream: a new one resets the one before it,
/// whichever connection either is on.
struct GoLike {
    subscription: Option<Vec<u8>>,
    actions: VecDeque<ToSwarm<(), SendRaw>>,
    /// The stream this peer sends on, held open.
    mine: Option<Mine>,
    reading: Option<AbortHandle>,
    counts: Counts,
}

fn raw_handler() -> RawHandler {
    OneShotHandler::new(
        SubstreamProtocol::new(ReadyUpgrade::new(MESHSUB), ()),
        OneShotHandlerConfig::default(),
    )
}

impl NetworkBehaviour for GoLike {
    type ConnectionHandler = RawHandler;
    type ToSwarm = ();

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<RawHandler, ConnectionDenied> {
        Ok(raw_handler())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<RawHandler, ConnectionDenied> {
        Ok(raw_handler())
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        if let FromSwarm::ConnectionEstablished(established) = event
            && let Some(rpc) = self.subscription.take()
        {
            self.actions.push_back(ToSwarm::NotifyHandler {
                peer_id: established.peer_id,
                handler: NotifyHandler::Any,
                event: SendRaw(rpc),
            });
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {
            Ok(Opened::ByPeer(stream)) => self.mine = Some(stream),
            Ok(Opened::ByNode(stream)) => {
                let task = tokio::spawn(count(
                    stream,
                    Arc::clone(&self.counts.heard),
                    Arc::clone(&self.counts.subscriptions),
                ));
                if let Some(former) = self.reading.replace(task.abort_handle()) {
                    former.abort();
                    self.counts.replaced.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {}
        }
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<(), THandlerInEvent<Self>>> {
        self.actions.pop_front().map_or(Poll::Pending, Poll::Ready)
    }
}

/// `RPC { subscriptions = 1: SubOpts { subscribe = 1, topicid = 2 } }`, framed: every
/// length here is below 128.
fn subscription(topic: &str) -> Vec<u8> {
    let len = u8::try_from(topic.len()).expect("a short topic");
    [
        &[len + 6, 0x0a, len + 4, 0x08, 1, 0x12, len],
        topic.as_bytes(),
    ]
    .concat()
}

/// Which implementation the peer behaves as.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Rust,
    GoLike,
}

/// Which connection is closed.
#[derive(Debug, Clone, Copy)]
enum Which {
    Older,
    Newer,
}

enum Command {
    /// Opens one more connection, whether or not there is one already.
    Connect(Multiaddr, oneshot::Sender<()>),
    Close(Which, oneshot::Sender<()>),
}

/// The peer, in a task of its own.
struct Peer {
    id: PeerId,
    commands: mpsc::UnboundedSender<Command>,
    counts: Counts,
}

impl Peer {
    fn new(kind: Kind, node: PeerId, topics: &[String]) -> Self {
        let counts = Counts::default();
        let (commands, inbox) = mpsc::unbounded_channel();
        let id = match kind {
            Kind::Rust => {
                let config = gossipsub::ConfigBuilder::default()
                    .validation_mode(gossipsub::ValidationMode::Anonymous)
                    .max_transmit_size(10 << 20)
                    .message_id_fn(|message| {
                        let mut hasher = DefaultHasher::new();
                        message.data.hash(&mut hasher);
                        gossipsub::MessageId::from(hasher.finish().to_string())
                    })
                    .build()
                    .expect("a configuration");
                let anonymous = gossipsub::MessageAuthenticity::Anonymous;
                let mut behaviour: gossipsub::Behaviour =
                    gossipsub::Behaviour::new(anonymous, config).expect("a behaviour");
                for topic in topics {
                    let topic = IdentTopic::new(topic);
                    behaviour.subscribe(&topic).expect("a subscription");
                }
                let count = Arc::clone(&counts.heard);
                start(behaviour, node, inbox, move |event| {
                    let message = matches!(event, gossipsub::Event::Message { .. });
                    count.fetch_add(usize::from(message), Ordering::Relaxed);
                })
            }
            Kind::GoLike => {
                let behaviour = GoLike {
                    subscription: Some(topics.iter().flat_map(|t| subscription(t)).collect()),
                    actions: VecDeque::new(),
                    mine: None,
                    reading: None,
                    counts: Counts {
                        heard: Arc::clone(&counts.heard),
                        subscriptions: Arc::clone(&counts.subscriptions),
                        replaced: Arc::clone(&counts.replaced),
                    },
                };
                start(behaviour, node, inbox, |()| {})
            }
        };
        Self {
            id,
            commands,
            counts,
        }
    }

    async fn ask(&self, command: impl FnOnce(oneshot::Sender<()>) -> Command) {
        let (done, wait) = oneshot::channel();
        assert!(self.commands.send(command(done)).is_ok(), "the peer runs");
        timeout(STAGE_TIMEOUT, wait)
            .await
            .expect("the peer never got there")
            .expect("the peer runs");
    }

    async fn connect(&self, address: &Multiaddr) {
        self.ask(|done| Command::Connect(address.clone(), done))
            .await;
    }

    async fn close(&self, which: Which) {
        self.ask(|done| Command::Close(which, done)).await;
    }

    fn heard(&self) -> usize {
        self.counts.heard.load(Ordering::Relaxed)
    }

    /// Waits until the peer has heard `count` messages in all.
    async fn hears(&self, count: usize, when: &str) {
        let all = timeout(Duration::from_secs(10), async {
            while self.heard() < count {
                sleep(Duration::from_millis(20)).await;
            }
        });
        if all.await.is_err() {
            panic!("{when}: heard {} of {count}", self.heard());
        }
    }
}

/// Runs a peer with `behaviour` and returns its ID.
fn start<B: NetworkBehaviour<ToSwarm: Send> + Send>(
    behaviour: B,
    node: PeerId,
    commands: mpsc::UnboundedReceiver<Command>,
    on_event: impl Fn(B::ToSwarm) + Send + 'static,
) -> PeerId {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .expect("a transport")
        .with_quic()
        .with_behaviour(|_| behaviour)
        .expect("a behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    let id = *swarm.local_peer_id();
    tokio::spawn(run(swarm, node, commands, on_event));
    id
}

async fn run<B: NetworkBehaviour>(
    mut swarm: Swarm<B>,
    node: PeerId,
    mut commands: mpsc::UnboundedReceiver<Command>,
    on_event: impl Fn(B::ToSwarm),
) {
    let mut connections = Vec::new();
    let mut done: Option<oneshot::Sender<()>> = None;
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(Command::Connect(address, reply)) => {
                    let dial = DialOpts::peer_id(node)
                        .condition(PeerCondition::Always)
                        .addresses(vec![address]);
                    swarm.dial(dial.build()).expect("a dial");
                    done = Some(reply);
                }
                Some(Command::Close(which, reply)) => {
                    let connection = match which {
                        Which::Older => connections.first(),
                        Which::Newer => connections.last(),
                    };
                    swarm.close_connection(*connection.expect("a connection"));
                    done = Some(reply);
                }
                None => return,
            },
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                    connections.push(connection_id);
                    done.take().map(|done| done.send(()));
                }
                SwarmEvent::ConnectionClosed { connection_id, .. } => {
                    connections.retain(|id| *id != connection_id);
                    done.take().map(|done| done.send(()));
                }
                SwarmEvent::Behaviour(event) => on_event(event),
                _ => {}
            },
        }
    }
}

async fn beacon_node(listen: &str) -> (BeaconHandle, Multiaddr) {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![listen.parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    let columns = (0..COLUMNS).map(beacon::GossipKind::DataColumnSidecar);
    config.topics.extend(columns);
    config.topics.push(beacon::GossipKind::Attestation(0));
    let (node, mut events, _task) = beacon::spawn(config).await.expect("a node");
    let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    (node, address)
}

fn topic(kind: beacon::GossipKind) -> String {
    beacon::GossipTopic::new(kind, FORK_DIGEST).to_string()
}

/// `len` bytes that do not compress, different for every `seed`.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
    let words = std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()
    });
    words.flatten().take(len).collect()
}

/// Publishes once the peer's subscription has arrived.
async fn publish(node: &BeaconHandle, kind: beacon::GossipKind, payload: Vec<u8>) {
    timeout(STAGE_TIMEOUT, async {
        loop {
            match node.publish(kind, payload.clone()).await {
                Err(PublishError::InsufficientPeers) => sleep(Duration::from_millis(20)).await,
                result => return result.expect("the peer is subscribed"),
            }
        }
    })
    .await
    .expect("the peer never subscribed");
}

const ROUNDS: u32 = 5;
const MESSAGES: u32 = 10;

/// Opens a second connection and closes one of the two, over and over. What is published
/// after each arrives whole, and the node says again what it is subscribed to: which of the
/// two a peer sends on, and so whether it forgot, the node does not know.
async fn go_on_when_one_closes(listen: &str, kind: Kind, which: Which) {
    let (node, address) = beacon_node(listen).await;
    let block = beacon::GossipKind::BeaconBlock;
    let peer = Peer::new(kind, node.local_peer_id(), &[topic(block)]);
    peer.connect(&address).await;
    publish(&node, block, noise(0, 64)).await;
    peer.hears(1, "one connection").await;
    let mut sent = 1;
    for round in 0..ROUNDS {
        peer.connect(&address).await;
        sleep(QUIET).await;
        let said = peer.counts.subscriptions.load(Ordering::Relaxed);
        peer.close(which).await;
        sleep(QUIET).await;
        for _ in 0..MESSAGES {
            publish(&node, block, noise(sent, 64)).await;
            sent += 1;
        }
        let when = format!("{listen}, {kind:?}, {which:?} closed, round {round}");
        peer.hears(sent as usize, &when).await;
        if matches!(kind, Kind::GoLike) {
            let again = timeout(STAGE_TIMEOUT, async {
                while peer.counts.subscriptions.load(Ordering::Relaxed) == said {
                    sleep(Duration::from_millis(20)).await;
                }
            });
            assert!(again.await.is_ok(), "{when}: not subscribed again");
        }
    }
}

#[tokio::test]
async fn should_go_on_when_the_older_connection_closes_over_tcp() {
    go_on_when_one_closes(TCP, Kind::Rust, Which::Older).await;
    go_on_when_one_closes(TCP, Kind::GoLike, Which::Older).await;
}

#[tokio::test]
async fn should_go_on_when_the_older_connection_closes_over_quic() {
    go_on_when_one_closes(QUIC, Kind::Rust, Which::Older).await;
    go_on_when_one_closes(QUIC, Kind::GoLike, Which::Older).await;
}

#[tokio::test]
async fn should_go_on_when_the_newer_connection_closes_over_tcp() {
    go_on_when_one_closes(TCP, Kind::Rust, Which::Newer).await;
    go_on_when_one_closes(TCP, Kind::GoLike, Which::Newer).await;
}

#[tokio::test]
async fn should_go_on_when_the_newer_connection_closes_over_quic() {
    go_on_when_one_closes(QUIC, Kind::Rust, Which::Newer).await;
    go_on_when_one_closes(QUIC, Kind::GoLike, Which::Newer).await;
}

/// Of three connections the oldest closes and two stay.
#[tokio::test]
async fn should_go_on_when_two_connections_are_left() {
    let (node, address) = beacon_node(TCP).await;
    let block = beacon::GossipKind::BeaconBlock;
    let peer = Peer::new(Kind::GoLike, node.local_peer_id(), &[topic(block)]);
    for _ in 0..3 {
        peer.connect(&address).await;
    }
    publish(&node, block, noise(0, 64)).await;
    peer.hears(1, "three connections").await;
    peer.close(Which::Older).await;
    sleep(QUIET).await;
    publish(&node, block, noise(1, 64)).await;
    peer.hears(2, "two connections").await;
}

const COLUMNS: u8 = 128;
const VOTES: u32 = 256;

/// A proposal and a slot's votes, over and over, to a peer with two live connections, while
/// requests go out on both. A request makes its connection look at the send queue, which is
/// when gossipsub by itself opens a second stream.
async fn carry_slots_over_two_connections(listen: &str, kind: Kind) {
    use beacon::GossipKind::{Attestation, BeaconBlock, DataColumnSidecar};
    let (node, address) = beacon_node(listen).await;
    let mut topics = vec![topic(BeaconBlock), topic(Attestation(0))];
    topics.extend((0..COLUMNS).map(|column| topic(DataColumnSidecar(column))));
    let peer = Peer::new(kind, node.local_peer_id(), &topics);
    peer.connect(&address).await;
    peer.connect(&address).await;
    for (seed, kind) in (0..).zip([BeaconBlock, Attestation(0), DataColumnSidecar(COLUMNS - 1)]) {
        publish(&node, kind, noise(seed, 64)).await;
    }
    peer.hears(3, "before the first slot").await;

    // The peer speaks no such protocol: its refusal wakes the connection as an answer would.
    let (asking, id) = (node.clone(), peer.id);
    let requests = tokio::spawn(async move {
        loop {
            let _ = asking.request(id, Request::Ping(1)).await;
            sleep(Duration::from_millis(20)).await;
        }
    });
    let mut sent = 3;
    for slot in 0..4 {
        let mut slot_of = vec![(BeaconBlock, 100_000)];
        slot_of.extend((0..COLUMNS).map(|column| (DataColumnSidecar(column), 46_000)));
        slot_of.extend((0..VOTES).map(|_| (Attestation(0), 2_400)));
        for (kind, len) in slot_of {
            publish(&node, kind, noise(sent, len)).await;
            sent += 1;
        }
        let when = format!("{listen}, {kind:?}, slot {slot}");
        peer.hears(sent as usize, &when).await;
    }
    requests.abort();
    assert_eq!(peer.counts.replaced.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn should_carry_proposals_and_votes_over_two_live_connections_over_tcp() {
    carry_slots_over_two_connections(TCP, Kind::Rust).await;
    carry_slots_over_two_connections(TCP, Kind::GoLike).await;
}

#[tokio::test]
async fn should_carry_proposals_and_votes_over_two_live_connections_over_quic() {
    carry_slots_over_two_connections(QUIC, Kind::Rust).await;
    carry_slots_over_two_connections(QUIC, Kind::GoLike).await;
}

/// A relay to `port` that goes silent when told to: what it is given after that it takes
/// and drops, and it closes nothing. To the node this is a peer that vanished.
fn relay(port: u16) -> (Multiaddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let own = listener.local_addr().expect("an address").port();
    let silent = Arc::<AtomicBool>::default();
    let flag = Arc::clone(&silent);
    std::thread::spawn(move || {
        let (from, _) = listener.accept().expect("a connection");
        let to = TcpStream::connect(("127.0.0.1", port)).expect("the node");
        let both = [
            (from.try_clone(), to.try_clone()),
            (to.try_clone(), from.try_clone()),
        ];
        for (read, write) in both {
            let (mut read, mut write) = (read.expect("a socket"), write.expect("a socket"));
            let silent = Arc::clone(&flag);
            std::thread::spawn(move || {
                let mut buffer = vec![0; 64 * 1024];
                while let Ok(len @ 1..) = std::io::Read::read(&mut read, &mut buffer) {
                    if silent.load(Ordering::Relaxed) {
                        continue;
                    }
                    if std::io::Write::write_all(&mut write, &buffer[..len]).is_err() {
                        break;
                    }
                }
                if !silent.load(Ordering::Relaxed) {
                    let _ = write.shutdown(Shutdown::Both);
                }
            });
        }
    });
    let address = format!("/ip4/127.0.0.1/tcp/{own}");
    (address.parse().expect("multiaddr"), silent)
}

/// The older connection is dead and does not close, which on TCP it would not for minutes.
/// The node finds out by itself, in the ten seconds a peer has to answer.
#[tokio::test]
async fn should_move_to_the_newer_connection_when_the_older_is_dead() {
    let (node, address) = beacon_node(TCP).await;
    let port = address.to_string().rsplit('/').next().map(str::parse);
    let (relayed, silent) = relay(port.expect("a port").expect("a number"));
    let block = beacon::GossipKind::BeaconBlock;
    let peer = Peer::new(Kind::GoLike, node.local_peer_id(), &[topic(block)]);
    peer.connect(&relayed).await;
    publish(&node, block, noise(0, 64)).await;
    peer.hears(1, "one connection").await;
    silent.store(true, Ordering::Relaxed);
    peer.connect(&address).await;
    sleep(Duration::from_secs(12)).await;
    let before = peer.heard();
    for seed in 1..=MESSAGES {
        publish(&node, block, noise(seed, 64)).await;
    }
    peer.hears(before + MESSAGES as usize, "the older is dead")
        .await;
}

/// The lean node sends through the same behaviour.
#[tokio::test]
async fn should_go_on_when_the_older_connection_of_a_lean_peer_closes() {
    let config = NetworkConfig::new(
        identity::Keypair::generate_secp256k1(),
        QUIC.parse().expect("multiaddr"),
        GOSSIP_DIGEST.to_string(),
    );
    let (node, mut events, _task) = verity_p2p::spawn(config).await.expect("a node");
    let Some(NetworkEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let kind = verity_p2p::GossipKind::Block;
    let topic = verity_p2p::GossipTopic::new(kind, GOSSIP_DIGEST).to_string();
    let peer = Peer::new(Kind::Rust, node.local_peer_id(), &[topic]);
    peer.connect(&address).await;
    peer.connect(&address).await;
    sleep(2 * QUIET).await;
    peer.close(Which::Older).await;
    sleep(QUIET).await;
    for seed in 0..MESSAGES {
        node.publish(kind, noise(seed, 64))
            .await
            .expect("published");
    }
    peer.hears(MESSAGES as usize, "the older closed").await;
}
