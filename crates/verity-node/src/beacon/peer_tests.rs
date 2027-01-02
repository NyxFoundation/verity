//! What a peer sees of this node around a change of fork digest and when a payload is
//! missed, over real connections: the peer task and its conversations as they run, a peer
//! that is a bare network task, and a chain that judges linkage alone (`chain::scripted`).

use libssz::SszEncode;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use verity_types::beacon::{
    BlobParameters, DataColumnSidecar, Epoch, SignedExecutionPayloadEnvelope,
};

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

pub(super) fn spec() -> NetworkSpec {
    NetworkSpec {
        gloas_fork_version: [0x80, 0, 0, 0x38],
        gloas_fork_epoch: 0,
        next_fork_version: None,
        next_fork_epoch: u64::MAX,
        // From genesis, so that there are Waggle topics to move as well.
        pq_fork_version: Some([0xe0, 0, 0, 0x38]),
        pq_fork_epoch: 0,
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
    /// The Waggle topics the node subscribed to at the peer.
    waggle: mpsc::UnboundedReceiver<GossipTopic>,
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

/// What a peer runs beside its handle: where it listens, and what it reports.
struct Reports {
    address: Multiaddr,
    dropped: mpsc::UnboundedReceiver<BeaconEvent>,
    asked: mpsc::UnboundedReceiver<Request>,
    waggle: mpsc::UnboundedReceiver<GossipTopic>,
}

/// The sidecar the scripted chain waits for, of `root`'s block.
fn column(root: Bytes32) -> DataColumnSidecar {
    DataColumnSidecar {
        index: scripted::COLUMN,
        column: Default::default(),
        kzg_proofs: Default::default(),
        slot: ELSEWHERE,
        beacon_block_root: root,
    }
}

/// What a peer gives to who asks by root. It serves no range.
#[derive(Default)]
struct Serves {
    payloads: Vec<SignedExecutionPayloadEnvelope>,
    /// How many requests it has no column for; then it has any block's.
    no_column_for: usize,
}

/// A peer on the topics of every digest.
async fn peer(mut serves: Serves) -> (BeaconHandle, Reports) {
    let on = |kind| [0, 1, 3].map(|epoch| GossipTopic::new(kind, digest(epoch)));
    let mut config = config(GossipKind::ALL.into_iter().flat_map(on).collect());
    config.waggle = on(GossipKind::AggregateAndProof).to_vec();
    let (handle, mut events, _) = verity_p2p::beacon::spawn(config).await.expect("a peer");
    let address = listening(&mut events).await;
    let (dropped_tx, dropped) = mpsc::unbounded_channel();
    let (asked_tx, asked) = mpsc::unbounded_channel();
    let (waggle_tx, waggle) = mpsc::unbounded_channel();
    let answering = handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                BeaconEvent::DataRequest {
                    request, channel, ..
                } => {
                    let chunks = match &request {
                        Request::EnvelopesByRoot(roots) => serves
                            .payloads
                            .iter()
                            .filter(|held| roots.contains(&held.message.beacon_block_root))
                            .map(|held| Chunk {
                                fork_digest: digest(1),
                                payload: held.to_ssz(),
                            })
                            .collect(),
                        Request::ColumnsByRoot(_) if serves.no_column_for > 0 => {
                            serves.no_column_for -= 1;
                            Vec::new()
                        }
                        Request::ColumnsByRoot(wanted) => wanted
                            .iter()
                            .map(|wanted| Chunk {
                                fork_digest: digest(1),
                                payload: column(wanted.block_root).to_ssz(),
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
                BeaconEvent::WaggleSubscription {
                    topic,
                    subscribed: true,
                    ..
                } => {
                    let _ = waggle_tx.send(topic);
                }
                _ => {}
            }
        }
    });
    let reports = Reports {
        address,
        dropped,
        asked,
        waggle,
    };
    (handle, reports)
}

impl Scene {
    /// Starts the node some four seconds before `slot`, and connects the two.
    async fn before(
        slot: Slot,
        anchor: SignedBeaconBlock,
        payloads: Vec<SignedExecutionPayloadEnvelope>,
    ) -> Self {
        let serves = Serves {
            payloads,
            ..Serves::default()
        };
        Self::beside(slot, anchor, serves).await
    }

    /// The same, with a peer that gives what `serves` says.
    async fn beside(slot: Slot, anchor: SignedBeaconBlock, serves: Serves) -> Self {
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
            node_id: [0; 32],
            validating: true,
            custody: vec![scripted::COLUMN],
            custody_group_count: 8,
        };
        let start = clock.position().0;
        let joined = wire.at(epoch_of(start), METADATA_SEQ);
        let mut network = config(joined.topics.clone());
        network.waggle = joined.waggle.clone();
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
            woof: woof::spawn(
                chain.clone(),
                handle.clone(),
                clock.clone(),
                spec().fork_digests(GENESIS_ROOT),
            ),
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

        let (peer, reports) = peer(serves).await;
        handle.dial(reports.address).await.expect("a dial");
        Self {
            clock,
            counters,
            taken,
            anchor: anchor_root,
            node,
            peer,
            dropped: reports.dropped,
            asked: reports.asked,
            waggle: reports.waggle,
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
    let waggle = GossipTopic::new(GossipKind::AggregateAndProof, digest(3));
    scene.at(Slot(64), -500).await;
    while let Ok(topic) = scene.waggle.try_recv() {
        assert_ne!(topic, waggle, "an epoch too early");
    }
    assert_eq!(
        scene.peer.publish(topic, first.to_ssz()).await,
        Err(verity_p2p::PublishError::InsufficientPeers)
    );
    // Long before the change, which is an epoch away: a busy machine takes its time.
    timeout(STAGE, async {
        while scene.peer.publish(topic, first.to_ssz()).await.is_err() {
            sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(scene.taken.recv().await, Some(Taken::Block(root(&first))));
        // Over Waggle likewise. That the node was on the former topic may be heard only now.
        let former = GossipTopic::new(GossipKind::AggregateAndProof, digest(1));
        loop {
            let subscribed = scene.waggle.recv().await.expect("the peer runs");
            if subscribed == waggle {
                break;
            }
            assert_eq!(subscribed, former);
        }
    })
    .await
    .expect("it joins them");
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

/// A block whose payload carries a blob when `blobs`, its payload, and a forgery of that.
struct Proposal {
    block: SignedBeaconBlock,
    payload: SignedExecutionPayloadEnvelope,
    forged: SignedExecutionPayloadEnvelope,
}

impl Proposal {
    fn on(anchor: &SignedBeaconBlock, blobs: bool) -> Self {
        let mut block = block(ELSEWHERE.0, root(anchor), 0xa1, 0xa0);
        if blobs {
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            bid.blob_kzg_commitments = vec![[0xc0; 48]].into();
        }
        let payload = payload(root(&block));
        let forged = SignedExecutionPayloadEnvelope {
            signature: [0xff; 96],
            ..payload.clone()
        };
        Self {
            block,
            payload,
            forged,
        }
    }
}

/// The payload of `root`'s block, for the slot the relay tests are about.
fn payload(root: Bytes32) -> SignedExecutionPayloadEnvelope {
    let mut payload = envelope(root, 0xa1);
    payload.message.payload.slot_number = ELSEWHERE.0;
    payload
}

impl Scene {
    /// Starts the node some four seconds before the slot of the relay tests, and waits for it.
    async fn to_relay(anchor: SignedBeaconBlock) -> Self {
        let scene = Self::before(ELSEWHERE, anchor, Vec::new()).await;
        scene.at(ELSEWHERE, 20).await;
        scene
    }

    async fn gossip_payload(&self, payload: &SignedExecutionPayloadEnvelope) {
        self.gossip(GossipKind::ExecutionPayload, 0, payload.to_ssz())
            .await;
    }

    /// Asserts that the node passes on `messages` messages in all, and no more.
    async fn assert_relayed(&self, messages: u64) {
        let relayed = || self.counters.gossip_relayed.load(Ordering::Relaxed);
        let enough = async {
            while relayed() < messages {
                sleep(Duration::from_millis(10)).await;
            }
        };
        let _ = timeout(Duration::from_secs(2), enough).await;
        // Time for the verdict on anything else that was sent.
        sleep(Duration::from_millis(1200)).await;
        assert_eq!(relayed(), messages, "messages passed on");
    }
}

/// Gossipsub forwards nothing it was told to ignore, so the verdict has to wait.
#[tokio::test(flavor = "multi_thread")]
async fn should_pass_on_a_payload_that_overtook_its_block() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, false);
    let scene = Scene::to_relay(anchor).await;
    scene.gossip_payload(&proposal.payload).await;
    sleep(Duration::from_millis(150)).await;
    scene.gossip_block(&proposal.block).await;
    scene.assert_relayed(2).await;
}

/// Behind slow links a large block is more than a second later than a payload sent with it.
#[tokio::test(flavor = "multi_thread")]
async fn should_pass_on_a_payload_that_was_far_ahead_of_its_block() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, false);
    let scene = Scene::to_relay(anchor).await;
    scene.gossip_payload(&proposal.payload).await;
    sleep(Duration::from_millis(2000)).await;
    scene.gossip_block(&proposal.block).await;
    scene.assert_relayed(2).await;
}

/// The specification's gossip rules ask nothing of the payload's columns. They are asked for
/// afterwards, and the payload is imported with them.
#[tokio::test(flavor = "multi_thread")]
async fn should_pass_on_a_payload_before_its_columns_are_here() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, true);
    let root = root(&proposal.block);
    let mut scene = Scene::to_relay(anchor).await;
    scene.gossip_block(&proposal.block).await;
    assert_eq!(scene.take().await, Taken::Block(root));
    scene.gossip_payload(&proposal.payload).await;
    timeout(Duration::from_millis(400), async {
        while scene.counters.gossip_relayed.load(Ordering::Relaxed) < 2 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("it is passed on while its column is missing");
    assert!(scene.asked.try_recv().is_err() && scene.taken.try_recv().is_err());
    assert_eq!(scene.take().await, Taken::Payload(root));
    assert!(matches!(
        scene.asked.try_recv(),
        Ok(Request::ColumnsByRoot(_))
    ));
}

/// Who it was passed on to may ask for it, and scores an empty answer down.
#[tokio::test(flavor = "multi_thread")]
async fn should_give_a_payload_whose_columns_never_come_to_a_peer_that_asks() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, true);
    let root = root(&proposal.block);
    let serves = Serves {
        no_column_for: usize::MAX,
        ..Serves::default()
    };
    let mut scene = Scene::beside(ELSEWHERE, anchor, serves).await;
    scene.at(ELSEWHERE, 20).await;
    scene.gossip_block(&proposal.block).await;
    assert_eq!(scene.take().await, Taken::Block(root));
    scene.gossip_payload(&proposal.payload).await;
    let request = Request::EnvelopesByRoot(vec![root].try_into().expect("one root"));
    match scene.peer.request(scene.node, request).await {
        Ok(Response::Chunks(chunks)) => {
            let given: Vec<_> = chunks.into_iter().map(|chunk| chunk.payload).collect();
            assert_eq!(given, [proposal.payload.to_ssz()]);
        }
        other => panic!("no payload: {other:?}"),
    }
    assert!(scene.taken.try_recv().is_err(), "it is not imported");
}

/// The peer has no column yet when it is asked first. The envelope is here: it is the
/// columns that are asked for again.
#[tokio::test(flavor = "multi_thread")]
async fn should_ask_for_the_columns_again_when_a_payload_still_waits_for_them() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, true);
    let root = root(&proposal.block);
    let serves = Serves {
        no_column_for: 1,
        payloads: vec![proposal.payload.clone()],
    };
    let mut scene = Scene::beside(ELSEWHERE, anchor, serves).await;
    scene.at(ELSEWHERE, 20).await;
    scene.gossip_block(&proposal.block).await;
    scene.gossip_payload(&proposal.payload).await;
    assert_eq!(scene.take().await, Taken::Block(root));
    assert_eq!(scene.take().await, Taken::Payload(root));
    for _ in 0..2 {
        let asked = scene.asked.try_recv();
        assert!(matches!(asked, Ok(Request::ColumnsByRoot(_))), "{asked:?}");
    }
    assert!(scene.asked.try_recv().is_err(), "the envelope was here");
}

/// Gossip brings no column here: the peer that forwarded the payload is asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn should_pass_on_a_payload_with_blobs_that_overtook_its_block() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, true);
    let scene = Scene::to_relay(anchor).await;
    scene.gossip_payload(&proposal.payload).await;
    sleep(Duration::from_millis(150)).await;
    scene.gossip_block(&proposal.block).await;
    scene.assert_relayed(2).await;
}

/// Gossipsub brings a column once.
#[tokio::test(flavor = "multi_thread")]
async fn should_keep_and_pass_on_a_column_that_overtook_its_block() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, true);
    let root = root(&proposal.block);
    let mut scene = Scene::to_relay(anchor).await;
    let kind = GossipKind::DataColumnSidecar(scripted::COLUMN as u8);
    scene.gossip(kind, 0, column(root).to_ssz()).await;
    sleep(Duration::from_millis(150)).await;
    scene.gossip_block(&proposal.block).await;
    scene.gossip_payload(&proposal.payload).await;
    assert_eq!(scene.take().await, Taken::Block(root));
    assert_eq!(scene.take().await, Taken::Payload(root));
    scene.assert_relayed(3).await;
    assert!(scene.asked.try_recv().is_err(), "nothing had to be fetched");
}

/// The payload waits for its column, and the forgery looks like a second copy of it.
#[tokio::test(flavor = "multi_thread")]
async fn should_not_pass_on_a_forged_payload_that_came_while_its_column_was_missing() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, true);
    let mut scene = Scene::to_relay(anchor).await;
    scene.gossip_block(&proposal.block).await;
    assert_eq!(scene.take().await, Taken::Block(root(&proposal.block)));
    scene.gossip_payload(&proposal.payload).await;
    sleep(Duration::from_millis(100)).await;
    scene.gossip_payload(&proposal.forged).await;
    scene.assert_relayed(2).await;
}

/// Each is judged for itself when the block comes.
#[tokio::test(flavor = "multi_thread")]
async fn should_pass_on_an_early_payload_that_a_forged_one_was_ahead_of() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, false);
    let scene = Scene::to_relay(anchor).await;
    scene.gossip_payload(&proposal.forged).await;
    sleep(Duration::from_millis(50)).await;
    scene.gossip_payload(&proposal.payload).await;
    sleep(Duration::from_millis(150)).await;
    scene.gossip_block(&proposal.block).await;
    scene.assert_relayed(2).await;
}

/// Forgeries do not push it out.
#[tokio::test(flavor = "multi_thread")]
async fn should_pass_on_an_early_payload_among_many_forged_ones() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let proposal = Proposal::on(&anchor, false);
    let scene = Scene::to_relay(anchor).await;
    scene.gossip_payload(&proposal.payload).await;
    sleep(Duration::from_millis(50)).await;
    for nobody in 1..=8 {
        scene.gossip_payload(&payload([nobody; 32])).await;
    }
    sleep(Duration::from_millis(100)).await;
    scene.gossip_block(&proposal.block).await;
    scene.assert_relayed(2).await;
}
