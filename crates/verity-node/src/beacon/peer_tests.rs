//! What a peer sees of this node when a payload is missed, over real connections: the peer
//! task and its conversations as they run, a peer that is a bare network task, and a chain
//! that judges linkage alone (`chain::scripted`).

use libssz::SszEncode;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use verity_types::beacon::{BlobParameters, SignedExecutionPayloadEnvelope};

use super::chain::scripted::{self, Taken, block, envelope};
use super::*;

const SLOT_MS: u64 = 1000;
/// The slot each test is about.
const SLOT: Slot = Slot(10);
/// Generous: a local connection is fast, but CI machines are not.
const STAGE: Duration = Duration::from_secs(20);
const DIGEST: ForkDigest = [7; 4];

fn spec() -> NetworkSpec {
    NetworkSpec {
        gloas_fork_version: [0x80, 0, 0, 0x38],
        gloas_fork_epoch: 0,
        next_fork_version: None,
        next_fork_epoch: u64::MAX,
        izar_fork_version: None,
        izar_fork_epoch: u64::MAX,
        blob_schedule: Vec::new(),
        electra_blob_parameters: BlobParameters {
            epoch: 0,
            max_blobs_per_block: 9,
        },
        slot_duration_ms: SLOT_MS,
        deposit_chain_id: None,
        chain: verity_chain::beacon::ChainConfig::default(),
    }
}

/// The node under test, with a peer connected to it.
struct Scene {
    clock: Clock,
    /// What the node's chain took.
    taken: mpsc::UnboundedReceiver<Taken>,
    peer: BeaconHandle,
    /// The requests for blocks and payloads the node sent the peer.
    asked: mpsc::UnboundedReceiver<Request>,
    _shutdown: watch::Sender<bool>,
}

async fn network() -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let listen = vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")];
    let config = BeaconConfig::new(Keypair::generate_secp256k1(), listen, DIGEST);
    let (handle, mut events, _) = verity_p2p::beacon::spawn(config).await.expect("a node");
    loop {
        if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
            return (handle, events, address);
        }
    }
}

/// Serves `payloads` by root and no range, and reports what it was asked for.
async fn serve(
    handle: BeaconHandle,
    mut events: BeaconEvents,
    payloads: Vec<SignedExecutionPayloadEnvelope>,
    asked: mpsc::UnboundedSender<Request>,
) {
    while let Some(event) = events.recv().await {
        let BeaconEvent::DataRequest {
            request, channel, ..
        } = event
        else {
            continue;
        };
        let chunks = match &request {
            Request::EnvelopesByRoot(roots) => payloads
                .iter()
                .filter(|held| roots.contains(&held.message.beacon_block_root))
                .map(|held| Chunk {
                    fork_digest: DIGEST,
                    payload: held.to_ssz(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let _ = asked.send(request);
        let _ = handle.respond(channel, Response::Chunks(chunks)).await;
    }
}

impl Scene {
    /// Starts the node some four seconds before [`SLOT`], and connects the two.
    async fn start(
        anchor: SignedBeaconBlock,
        payloads: Vec<SignedExecutionPayloadEnvelope>,
    ) -> Self {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let clock = Clock::new(now_s + 5 - SLOT.0 * SLOT_MS / 1000, spec());
        let (chain, taken) = scripted::spawn(anchor);
        let (handle, events, _) = network().await;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = PeerTask {
            handle: handle.clone(),
            events,
            clock: Arc::new(clock.clone()),
            fork_digest: DIGEST,
            fork_digests: ForkDigests::of([(0, DIGEST)]),
            chain,
            counters: Arc::new(BeaconCounters::default()),
            connected: HashSet::new(),
            discovery: None,
            dialed: HashMap::new(),
            syncing: Arc::new(Mutex::new(())),
            listening: watch::channel(Vec::new()).0,
            shutdown: shutdown_rx,
        };
        tokio::spawn(task.run());

        let (peer, peer_events, address) = network().await;
        let (asked_tx, asked) = mpsc::unbounded_channel();
        tokio::spawn(serve(peer.clone(), peer_events, payloads, asked_tx));
        handle.dial(address).await.expect("a dial");
        Self {
            clock,
            taken,
            peer,
            asked,
            _shutdown: shutdown,
        }
    }

    /// Waits until `ms` milliseconds after [`SLOT`] starts on the node's clock.
    async fn at(&self, ms: u64) {
        let until = self.clock.until(SLOT, 0);
        assert!(!until.is_zero(), "the scene took too long to set up");
        sleep(until + Duration::from_millis(ms)).await;
    }

    async fn gossip_block(&self, block: &SignedBeaconBlock) {
        self.peer
            .publish(GossipKind::BeaconBlock, block.to_ssz())
            .await
            .expect("the node is on the topic");
    }

    async fn take(&mut self) -> Taken {
        timeout(STAGE, self.taken.recv())
            .await
            .expect("the chain is given something more")
            .expect("the chain runs")
    }
}

fn root(block: &SignedBeaconBlock) -> Bytes32 {
    verity_chain::beacon::helpers::root(&block.message)
}

#[tokio::test(flavor = "multi_thread")]
async fn should_fetch_a_missed_payload_before_the_next_slot() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let first = block(SLOT.0, root(&anchor), 0xa1, 0xa0);
    let mut scene = Scene::start(anchor, vec![envelope(root(&first), 0xa1)]).await;
    scene.at(50).await;
    scene.gossip_block(&first).await;
    assert_eq!(scene.take().await, Taken::Block(root(&first)));
    assert_eq!(scene.take().await, Taken::Payload(root(&first)));
    assert_eq!(scene.clock.position().0, SLOT);
}

#[tokio::test(flavor = "multi_thread")]
async fn should_fetch_the_payload_a_block_builds_on_and_then_take_the_block() {
    let anchor = block(9, [0; 32], 0xa0, 0);
    let first = block(SLOT.0, root(&anchor), 0xa1, 0xa0);
    let second = block(SLOT.0 + 1, root(&first), 0xa2, 0xa1);
    let mut scene = Scene::start(anchor, vec![envelope(root(&first), 0xa1)]).await;
    // Both in the first slot, before the payload is overdue.
    scene.at(20).await;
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
