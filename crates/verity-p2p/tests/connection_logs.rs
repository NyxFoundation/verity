//! The log says when a peer has more than one connection, and when one of them closes.
//! Gossip with the peer can stop then (issue #98), and there is no other sign of it.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, SwarmEvent, dummy};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};
use tokio::time::timeout;
use verity_p2p::beacon::{self, BeaconConfig, BeaconEvent};
use verity_p2p::{NetworkConfig, NetworkEvent, identity};

const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
const ANOTHER: &str = "another connection to a connected peer";
const LOST: &str = "one of several connections to a peer closed";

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
    /// The lines about `peer` that say `what`.
    fn count(&self, peer: &PeerId, what: &str) -> usize {
        let log = self.0.lock().expect("a lock");
        let log = String::from_utf8_lossy(&log);
        let about = |line: &&str| line.contains(&peer.to_string()) && line.contains(what);
        log.lines().filter(about).count()
    }
}

async fn connect(peer: &mut Swarm<dummy::Behaviour>, to: PeerId, at: &Multiaddr) -> ConnectionId {
    let dial = DialOpts::peer_id(to)
        .condition(PeerCondition::Always)
        .addresses(vec![at.clone()]);
    peer.dial(dial.build()).expect("a dial");
    loop {
        if let SwarmEvent::ConnectionEstablished { connection_id, .. } =
            peer.select_next_some().await
        {
            return connection_id;
        }
    }
}

/// Connects twice, closes the older connection and then the other.
async fn come_and_go(log: &Log, node: PeerId, address: &Multiaddr) {
    let mut peer = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| dummy::Behaviour)
        .expect("a behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    let id = *peer.local_peer_id();
    let older = connect(&mut peer, node, address).await;
    let newer = connect(&mut peer, node, address).await;
    let steps = [(1, 0, Some(older)), (1, 1, Some(newer)), (1, 1, None)];
    // The last step looks again, after the last connection has closed as well.
    for (another, lost, close) in steps {
        let _ = timeout(Duration::from_secs(1), async {
            loop {
                peer.select_next_some().await;
            }
        })
        .await;
        assert_eq!(
            (log.count(&id, ANOTHER), log.count(&id, LOST)),
            (another, lost)
        );
        if let Some(connection) = close {
            assert!(peer.close_connection(connection));
        }
    }
}

#[tokio::test]
async fn should_log_a_second_connection_and_the_loss_of_one_of_two() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("the only one");

    let key = identity::Keypair::generate_secp256k1;
    let listen: Multiaddr = QUIC.parse().expect("multiaddr");
    let config = BeaconConfig::new(key(), vec![listen.clone()], [1; 4]);
    let (node, mut events, _task) = beacon::spawn(config).await.expect("a node");
    let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    come_and_go(&log, node.local_peer_id(), &address).await;

    let config = NetworkConfig::new(key(), listen, "12345678".to_string());
    let (node, mut events, _task) = verity_p2p::spawn(config).await.expect("a lean node");
    let Some(NetworkEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    come_and_go(&log, node.local_peer_id(), &address).await;
}
