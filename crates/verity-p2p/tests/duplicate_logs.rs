//! Gossipsub warns of every message it is given to publish and has seen. Of a data column
//! that is no news: whoever has the blobs makes the same ones, and a proposal found most of
//! this node's out already. Of anything else, and of a column that went no further than here,
//! it is.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, GossipKind, GossipTopic,
};
use verity_p2p::{Multiaddr, PublishError, identity};

const FORK_DIGEST: [u8; 4] = [1; 4];
const KINDS: [GossipKind; 2] = [GossipKind::DataColumnSidecar(3), GossipKind::Attestation(0)];
/// Generous: a local connection is fast, but CI machines are not.
const STAGE: Duration = Duration::from_secs(20);

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("a lock").write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn warnings(&self) -> usize {
        let log = self.0.lock().expect("a lock");
        String::from_utf8_lossy(&log)
            .lines()
            .filter(|line| line.contains("WARN") && line.contains("already been published"))
            .count()
    }
}

async fn node() -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let listen = vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")];
    let key = identity::Keypair::generate_secp256k1();
    let mut config = BeaconConfig::new(key, listen, FORK_DIGEST);
    config.topics = KINDS.map(on).to_vec();
    let (handle, mut events, _) = verity_p2p::beacon::spawn(config).await.expect("a node");
    loop {
        if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
            return (handle, events, address);
        }
    }
}

const fn on(kind: GossipKind) -> GossipTopic {
    GossipTopic::new(kind, FORK_DIGEST)
}

struct Scene {
    log: Log,
    node: BeaconHandle,
    events: BeaconEvents,
    peer: BeaconHandle,
    _peer_events: BeaconEvents,
}

impl Scene {
    async fn new(log: Log) -> Self {
        let (node, events, _) = self::node().await;
        let (peer, peer_events, address) = self::node().await;
        node.dial(address).await.expect("a dial");
        Self {
            log,
            node,
            events,
            peer,
            _peer_events: peer_events,
        }
    }

    /// Has the peer publish `message`, and gives the node's verdict on it.
    async fn hear(&mut self, kind: GossipKind, message: u8, accept: bool) {
        timeout(STAGE, async {
            while let Err(error) = self.peer.publish(on(kind), vec![message; 64]).await {
                assert_eq!(error, PublishError::InsufficientPeers);
                sleep(Duration::from_millis(50)).await;
            }
            loop {
                let event = self.events.recv().await.expect("it runs");
                if let BeaconEvent::Gossip { id, source, .. } = event {
                    let reported = self.node.report(id, source, accept).await;
                    return reported.expect("it runs");
                }
            }
        })
        .await
        .expect("the message arrives");
    }

    /// What becomes of `message` when the node publishes it, and how often that is warned of.
    async fn publish(&self, kind: GossipKind, message: u8) -> (Result<(), PublishError>, usize) {
        let before = self.log.warnings();
        let result = self.node.publish(on(kind), vec![message; 64]).await;
        (result, self.log.warnings() - before)
    }
}

#[tokio::test]
async fn should_warn_of_a_duplicate_unless_it_is_a_column_that_is_out_already() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("the only one");
    let mut scene = Scene::new(log).await;
    let [column, vote] = KINDS;

    scene.hear(column, 1, true).await;
    let out = || Err(PublishError::ColumnOut);
    assert_eq!(scene.publish(column, 1).await, (out(), 0));
    // The node's own, a second time.
    assert_eq!(scene.publish(column, 2).await, (Ok(()), 0));
    assert_eq!(scene.publish(column, 2).await, (out(), 0));

    // One that was refused went no further, and cannot any more.
    let duplicate = || Err(PublishError::Duplicate);
    scene.hear(column, 3, false).await;
    assert_eq!(scene.publish(column, 3).await, (duplicate(), 1));
    // Nobody else should have signed this node's vote.
    scene.hear(vote, 4, true).await;
    assert_eq!(scene.publish(vote, 4).await, (duplicate(), 1));
    assert_eq!(scene.publish(vote, 5).await, (Ok(()), 0));
    assert_eq!(scene.publish(vote, 5).await, (duplicate(), 1));
}
