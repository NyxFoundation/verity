//! Observe complete subscription frames without using Verity's protobuf decoder.

use std::time::Duration;

use futures::{AsyncReadExt, StreamExt};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, StreamProtocol, SwarmBuilder, noise, tcp, yamux};
use libp2p_stream::IncomingStreams;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use verity_p2p::beacon::{BeaconConfig, GossipKind, GossipTopic};
use verity_p2p::identity;

const DEADLINE: Duration = Duration::from_secs(30);

async fn raw_receiver() -> (IncomingStreams, Multiaddr, JoinHandle<()>) {
    let mut swarm = SwarmBuilder::with_existing_identity(identity::Keypair::generate_secp256k1())
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| libp2p_stream::Behaviour::new())
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(DEADLINE))
        .build();
    let incoming = swarm
        .behaviour()
        .new_control()
        .accept(StreamProtocol::new("/waggle/1.0"))
        .unwrap();
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = timeout(DEADLINE, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .unwrap();
    let task = tokio::spawn(async move { while swarm.next().await.is_some() {} });
    (incoming, address, task)
}

async fn compare_frame(incoming: &mut IncomingStreams, sender: libp2p::PeerId, expected: &[u8]) {
    timeout(DEADLINE, async {
        let (peer, mut stream) = incoming.next().await.unwrap();
        assert_eq!(peer, sender);
        let mut frame = vec![0; expected.len()];
        stream.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, expected);
        // The sender leaves this direction open for the subscription lifetime.
        assert!(
            timeout(Duration::from_millis(100), stream.read(&mut [0]))
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn should_send_fixed_subscription_frames_when_a_raw_peer_accepts_tcp_streams() {
    let (mut incoming, address, receiver_task) = raw_receiver().await;
    // Literal framing length, field-1 tag, topic length, and topic bytes.
    // Neither an encoder nor a decoder from the implementation builds this oracle.
    let cases: [(GossipKind, &[u8]); 3] = [
        (
            GossipKind::BeaconBlock,
            b"\x28\x0a\x26/eth2/254fa0bf/beacon_block/ssz_snappy",
        ),
        (
            GossipKind::AggregateAndProof,
            b"\x36\x0a\x34/eth2/254fa0bf/beacon_aggregate_and_proof/ssz_snappy",
        ),
        (
            GossipKind::Attestation(7),
            b"\x30\x0a\x2e/eth2/254fa0bf/beacon_attestation_7/ssz_snappy",
        ),
    ];
    for (kind, expected) in cases {
        let mut config = BeaconConfig::new(
            identity::Keypair::generate_secp256k1(),
            vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            [0x25, 0x4f, 0xa0, 0xbf],
        );
        config.waggle = vec![GossipTopic::new(kind, config.fork_digest)];
        let (sender, _events, sender_task) = verity_p2p::beacon::spawn(config).await.unwrap();
        sender.dial(address.clone()).await.unwrap();
        compare_frame(&mut incoming, sender.local_peer_id(), expected).await;
        drop(sender);
        timeout(DEADLINE, sender_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    receiver_task.abort();
}
