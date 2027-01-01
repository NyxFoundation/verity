//! What a peer sees of this node around a change of fork digest, over real connections: the
//! peer task and its conversations as they run, a peer that is a bare network task, and a
//! chain that judges linkage alone (`chain::scripted`).

use libssz::SszEncode;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::EnvelopesByRangeRequest;
use verity_types::beacon::{BlobParameters, Epoch, SignedExecutionPayloadEnvelope};

use super::chain::scripted::{self, Taken, block, envelope};
use super::*;

const SLOT_MS: u64 = 1000;
/// The first slot of the epoch the digest changes at.
const CHANGE: Slot = Slot(32);
/// A slot away from it.
const ELSEWHERE: Slot = Slot(10);
/// Generous: a local connection is fast, but CI machines are not.
const STAGE: Duration = Duration::from_secs(20);
const GENESIS_ROOT: Bytes32 = [7; 32];

fn spec() -> NetworkSpec {
    NetworkSpec {
        gloas_fork_version: [0x80, 0, 0, 0x38],
        gloas_fork_epoch: 0,
        next_fork_version: None,
        next_fork_epoch: u64::MAX,
        izar_fork_version: None,
        izar_fork_epoch: u64::MAX,
        blob_schedule: [(1, 15), (3, 18)]
            .map(|(epoch, max_blobs_per_block)| BlobParameters {
                epoch,
                max_blobs_per_block,
            })
            .to_vec(),
        electra_blob_parameters: BlobParameters {
            epoch: 0,
            max_blobs_per_block: 9,
        },
        slot_duration_ms: SLOT_MS,
        chain: verity_chain::beacon::ChainConfig::default(),
    }
}

fn digest(epoch: Epoch) -> ForkDigest {
    spec().fork_digest(GENESIS_ROOT, epoch)
}

/// The node under test, with a peer connected to it.
struct Scene {
    clock: Clock,
    counters: Arc<BeaconCounters>,
    /// What the node's chain took.
    taken: mpsc::UnboundedReceiver<Taken>,
    /// The block both hold, and its root.
    anchor: Bytes32,
    node: PeerId,
    peer: BeaconHandle,
    /// Whether and why the node let go of the peer.
    dropped: mpsc::UnboundedReceiver<BeaconEvent>,
    /// The requests for blocks and payloads the node sent the peer.
    asked: mpsc::UnboundedReceiver<Request>,
    _shutdown: watch::Sender<bool>,
}

async fn listening(events: &mut BeaconEvents) -> Multiaddr {
    loop {
        if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
            return address;
        }
    }
}

fn config(topics: Vec<GossipTopic>) -> BeaconConfig {
    let listen = vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")];
    let mut config = BeaconConfig::new(Keypair::generate_secp256k1(), listen, digest(0));
    config.topics = topics;
    config
}

/// A peer on the topics of every digest, which serves `payloads` by root and no range.
async fn peer(
    payloads: Vec<SignedExecutionPayloadEnvelope>,
) -> (
    BeaconHandle,
    Multiaddr,
    mpsc::UnboundedReceiver<BeaconEvent>,
    mpsc::UnboundedReceiver<Request>,
) {
    let topics = [0, 1, 3]
        .into_iter()
        .flat_map(|epoch| GossipKind::ALL.map(|kind| GossipTopic::new(kind, digest(epoch))))
        .collect();
    let (handle, mut events, _) = verity_p2p::beacon::spawn(config(topics))
        .await
        .expect("a peer");
    let address = listening(&mut events).await;
    let (dropped_tx, dropped) = mpsc::unbounded_channel();
    let (asked_tx, asked) = mpsc::unbounded_channel();
    let answering = handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                BeaconEvent::DataRequest {
                    request, channel, ..
                } => {
                    let chunks = match &request {
                        Request::EnvelopesByRoot(roots) => payloads
                            .iter()
                            .filter(|held| roots.contains(&held.message.beacon_block_root))
                            .map(|held| Chunk {
                                fork_digest: digest(1),
                                payload: held.to_ssz(),
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                    let _ = asked_tx.send(request);
                    let _ = answering.respond(channel, Response::Chunks(chunks)).await;
                }
                BeaconEvent::Goodbye { .. } | BeaconEvent::PeerDisconnected { .. } => {
                    let _ = dropped_tx.send(event);
                }
                _ => {}
            }
        }
    });
    (handle, address, dropped, asked)
}

impl Scene {
    /// Starts the node some four seconds before `slot`, and connects the two.
    async fn before(
        slot: Slot,
        anchor: SignedBeaconBlock,
        payloads: Vec<SignedExecutionPayloadEnvelope>,
    ) -> Self {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let genesis_time = now_s + 5 - slot.0 * SLOT_MS / 1000;
        let clock = Clock::new(genesis_time, spec());
        let anchor_root = verity_chain::beacon::helpers::root(&anchor.message);
        let (chain, taken) = scripted::spawn(anchor);

        let wire = Wire {
            spec: spec(),
            genesis_validators_root: GENESIS_ROOT,
            custody: Vec::new(),
            custody_group_count: 8,
        };
        let start = clock.position().0;
        let joined = wire.at(epoch_of(start), METADATA_SEQ);
        let mut network = config(joined.topics.clone());
        network.metadata = joined.metadata.clone();
        let (handle, events, _) = verity_p2p::beacon::spawn(network).await.expect("a node");
        let counters = Arc::new(BeaconCounters::default());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let node = handle.local_peer_id();
        let task = PeerTask {
            handle: handle.clone(),
            events,
            fork_digests: spec().fork_digests(GENESIS_ROOT),
            clock: Arc::new(clock.clone()),
            checked: start,
            record: wire.record_fields(&joined, epoch_of(start), no_record()),
            wire,
            joined,
            chain,
            counters: Arc::clone(&counters),
            connected: HashSet::new(),
            discovery: None,
            dialed: HashMap::new(),
            syncing: Arc::new(Mutex::new(())),
            listening: watch::channel(Vec::new()).0,
            shutdown: shutdown_rx,
        };
        tokio::spawn(task.run());

        let (peer, address, dropped, asked) = peer(payloads).await;
        handle.dial(address).await.expect("a dial");
        Self {
            clock,
            counters,
            taken,
            anchor: anchor_root,
            node,
            peer,
            dropped,
            asked,
            _shutdown: shutdown,
        }
    }

    /// Waits until `ms` milliseconds after `slot` starts on the node's clock; before it when
    /// negative.
    async fn at(&self, slot: Slot, ms: i64) {
        let at = self.clock.start_ms(slot).saturating_add_signed(ms);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_millis() as u64;
        assert!(at > now, "the scene took too long to set up");
        sleep(Duration::from_millis(at - now)).await;
    }

    async fn gossip(&self, kind: GossipKind, epoch: Epoch, payload: Vec<u8>) {
        self.peer
            .publish(GossipTopic::new(kind, digest(epoch)), payload)
            .await
            .expect("somebody is on the topic");
    }

    async fn gossip_block(&self, block: &SignedBeaconBlock) {
        let epoch = epoch_of(block.message.slot);
        self.gossip(GossipKind::BeaconBlock, epoch, block.to_ssz())
            .await;
    }

    async fn take(&mut self) -> Taken {
        timeout(STAGE, self.taken.recv())
            .await
            .expect("the chain is given something more")
            .expect("the chain runs")
    }

    /// Names `digest` to the node in a `Status`, and returns the digest it names.
    async fn say_status(&self, fork_digest: ForkDigest) -> ForkDigest {
        let status = Status {
            fork_digest,
            finalized_root: [0; 32],
            finalized_epoch: 0,
            head_root: [0; 32],
            head_slot: Slot(0),
            earliest_available_slot: Slot(0),
        };
        match self.peer.request(self.node, Request::Status(status)).await {
            Ok(Response::Status(theirs)) => theirs.fork_digest,
            other => panic!("no status: {other:?}"),
        }
    }
}

const fn no_record() -> enr::RecordFields {
    enr::RecordFields {
        address: None,
        tcp_port: 0,
        udp_port: 0,
        quic_port: 0,
        epoch: 0,
        fork_digest: [0; 4],
        next_fork_digest: [0; 4],
        custody_group_count: 8,
        attnets: [0; 8],
        syncnets: None,
    }
}

fn root(block: &SignedBeaconBlock) -> Bytes32 {
    verity_chain::beacon::helpers::root(&block.message)
}

#[tokio::test(flavor = "multi_thread")]
async fn should_hear_the_first_block_and_payload_when_the_peer_s_clock_is_ahead() {
    let mut scene = Scene::before(CHANGE, block(31, [0; 32], 0xa0, 0), Vec::new()).await;
    let first = block(CHANGE.0, scene.anchor, 0xa1, 0xa0);
    let mut payload = envelope(root(&first), 0xa1);
    payload.message.payload.slot_number = CHANGE.0;

    scene.at(CHANGE, -300).await;
    scene.gossip_block(&first).await;
    scene
        .gossip(GossipKind::ExecutionPayload, 1, payload.to_ssz())
        .await;

    assert_eq!(scene.take().await, Taken::Block(root(&first)));
    assert_eq!(scene.take().await, Taken::Payload(root(&first)));
    assert!(scene.asked.try_recv().is_err(), "nothing had to be fetched");
}

#[tokio::test(flavor = "multi_thread")]
async fn should_join_the_topics_of_a_change_an_epoch_before_it_while_running() {
    // The digest changes again at epoch 3.
    let mut scene = Scene::before(Slot(64), block(63, [0; 32], 0xa0, 0), Vec::new()).await;
    let first = block(96, scene.anchor, 0xa1, 0xa0);
    let topic = GossipTopic::new(GossipKind::BeaconBlock, digest(3));
    scene.at(Slot(64), -500).await;
    assert_eq!(
        scene.peer.publish(topic, first.to_ssz()).await,
        Err(verity_p2p::PublishError::InsufficientPeers)
    );
    scene.at(Slot(64), 500).await;
    scene.gossip_block(&first).await;
    assert_eq!(scene.take().await, Taken::Block(root(&first)));
}

#[tokio::test(flavor = "multi_thread")]
async fn should_still_hear_the_former_topics_after_the_change() {
    let mut scene = Scene::before(CHANGE, block(30, [0; 32], 0xa0, 0), Vec::new()).await;
    let last = block(CHANGE.0 - 1, scene.anchor, 0xa1, 0xa0);
    // The last block of the epoch before, from a peer that is late with it.
    scene.at(CHANGE, 300).await;
    scene.gossip_block(&last).await;
    assert_eq!(scene.take().await, Taken::Block(root(&last)));
}

#[tokio::test(flavor = "multi_thread")]
async fn should_take_a_block_from_the_topic_of_its_own_slot_alone() {
    let mut scene = Scene::before(CHANGE, block(31, [0; 32], 0xa0, 0), Vec::new()).await;
    let first = block(CHANGE.0, scene.anchor, 0xa1, 0xa0);
    scene.at(CHANGE, 0).await;
    // The copy on the former topic comes first and must not stand in the other's way.
    scene
        .gossip(GossipKind::BeaconBlock, 0, first.to_ssz())
        .await;
    timeout(STAGE, async {
        while scene.counters.gossip_blocks.load(Ordering::Relaxed) < 1 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the copy arrives");
    sleep(Duration::from_millis(200)).await;
    assert!(scene.taken.try_recv().is_err(), "it is not taken");
    scene.gossip_block(&first).await;
    assert_eq!(scene.take().await, Taken::Block(root(&first)));
    sleep(Duration::from_millis(200)).await;
    let passed_on = scene.counters.gossip_relayed.load(Ordering::Relaxed);
    assert_eq!(passed_on, 1, "the one on its own topic is passed on");
}

#[tokio::test(flavor = "multi_thread")]
async fn should_keep_a_peer_on_the_other_side_of_the_change() {
    let mut scene = Scene::before(CHANGE, block(31, [0; 32], 0xa0, 0), Vec::new()).await;

    // The peer's clock is ahead, and then behind.
    scene.at(CHANGE, -300).await;
    assert_eq!(scene.say_status(digest(1)).await, digest(0));
    scene.at(CHANGE, 300).await;
    assert_eq!(scene.say_status(digest(0)).await, digest(1));

    sleep(Duration::from_millis(300)).await;
    let dropped = scene.dropped.try_recv();
    assert!(dropped.is_err(), "the peer was sent away: {dropped:?}");

    // One that is still on the former digest slots later did not change at all.
    scene.at(Slot(CHANGE.0 + 4), 0).await;
    scene.say_status(digest(0)).await;
    timeout(STAGE, scene.dropped.recv())
        .await
        .expect("the peer is sent away");
    assert_eq!(scene.counters.irrelevant_peers.load(Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn should_name_the_new_digest_from_the_first_moment_of_the_change() {
    let scene = Scene::before(CHANGE, block(31, [0; 32], 0xa0, 0), Vec::new()).await;
    scene.at(CHANGE, -200).await;
    assert_eq!(scene.say_status(digest(0)).await, digest(0));
    scene.at(CHANGE, 5).await;
    assert_eq!(scene.say_status(digest(1)).await, digest(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn should_fetch_a_missed_payload_before_the_next_slot() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let first = block(ELSEWHERE.0, root(&anchor), 0xa1, 0xa0);
    let mut scene = Scene::before(ELSEWHERE, anchor, vec![envelope(root(&first), 0xa1)]).await;
    scene.at(ELSEWHERE, 50).await;
    scene.gossip_block(&first).await;
    assert_eq!(scene.take().await, Taken::Block(root(&first)));
    assert_eq!(scene.take().await, Taken::Payload(root(&first)));
    assert_eq!(scene.clock.position().0, ELSEWHERE);
}

#[tokio::test(flavor = "multi_thread")]
async fn should_fetch_the_payload_a_block_builds_on_and_then_take_the_block() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let first = block(ELSEWHERE.0, root(&anchor), 0xa1, 0xa0);
    let second = block(ELSEWHERE.0 + 1, root(&first), 0xa2, 0xa1);
    let mut scene = Scene::before(ELSEWHERE, anchor, vec![envelope(root(&first), 0xa1)]).await;
    // Both in the first slot, before the payload is overdue.
    scene.at(ELSEWHERE, 20).await;
    scene.gossip_block(&first).await;
    assert_eq!(scene.take().await, Taken::Block(root(&first)));
    scene.gossip_block(&second).await;
    assert_eq!(scene.take().await, Taken::Payload(root(&first)));
    assert_eq!(scene.take().await, Taken::Block(root(&second)));
    assert!(
        matches!(scene.asked.try_recv(), Ok(Request::EnvelopesByRoot(_))),
        "by root, and no range sync first"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn should_sync_past_a_payload_the_node_s_own_chain_left_out() {
    // The node holds the first block without its payload, and a block of its own on it that
    // left the payload out. The peer's chain went on with the payload, and a range that
    // starts at the node's head does not bring it.
    let anchor = block(31, [0; 32], 0xa0, 0);
    let first = block(CHANGE.0, root(&anchor), 0xa1, 0xa0);
    let own = block(CHANGE.0 + 1, root(&first), 0xa2, 0xa0);
    let theirs = block(CHANGE.0 + 2, root(&first), 0xa3, 0xa1);
    let (chain, mut taken) = scripted::spawn(anchor);
    for held in [&first, &own] {
        chain.import_block(held.clone()).await.expect("it links");
        assert_eq!(taken.recv().await, Some(Taken::Block(root(held))));
    }

    let (peer, mut events, _) = verity_p2p::beacon::spawn(config(Vec::new()))
        .await
        .expect("a peer");
    let address = listening(&mut events).await;
    let (range, by_root) = (theirs.to_ssz(), envelope(root(&first), 0xa1).to_ssz());
    let serving = peer.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            let BeaconEvent::DataRequest {
                request, channel, ..
            } = event
            else {
                continue;
            };
            let served = match request {
                Request::BlocksByRange(_) => vec![range.clone()],
                Request::EnvelopesByRoot(_) => vec![by_root.clone()],
                Request::EnvelopesByRange(EnvelopesByRangeRequest { start_slot, .. }) => {
                    assert!(start_slot > CHANGE, "the sync starts at the head");
                    Vec::new()
                }
                _ => Vec::new(),
            };
            let chunks = served.into_iter().map(|payload| Chunk {
                fork_digest: digest(1),
                payload,
            });
            let _ = serving
                .respond(channel, Response::Chunks(chunks.collect()))
                .await;
        }
    });

    let (node, mut events, _) = verity_p2p::beacon::spawn(config(Vec::new()))
        .await
        .expect("a node");
    node.dial(address).await.expect("a dial");
    while !matches!(
        events.recv().await.expect("the node runs"),
        BeaconEvent::PeerConnected { .. }
    ) {}
    let digests = spec().fork_digests(GENESIS_ROOT);
    let report = range::sync(
        &node,
        &chain,
        peer.local_peer_id(),
        &digests,
        theirs.message.slot,
    )
    .await
    .expect("the sync completes");
    assert_eq!(report.blocks, 1);
    assert_eq!(taken.recv().await, Some(Taken::Payload(root(&first))));
    assert_eq!(taken.recv().await, Some(Taken::Block(root(&theirs))));
}
