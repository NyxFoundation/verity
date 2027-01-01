//! Feed independently constructed protobuf bodies through real TCP/Noise/Yamux streams.

use std::time::Duration;

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Stream, StreamProtocol, SwarmBuilder, noise, tcp, yamux};
use libp2p_stream::Control;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, GossipKind, GossipTopic, ObjectPieces,
};
use verity_p2p::identity;

const DEADLINE: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_millis(100);
const PROTOCOL: StreamProtocol = StreamProtocol::new("/waggle/1.0");
const SUBSCRIPTION: &[u8] = b"\x36\x0a\x34/eth2/254fa0bf/beacon_aggregate_and_proof/ssz_snappy";

fn varint(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value > 127 {
        bytes.push(value as u8 | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

fn frame(body: &[u8]) -> Vec<u8> {
    [varint(body.len()), body.to_vec()].concat()
}

fn field(number: usize, bytes: &[u8]) -> Vec<u8> {
    [varint(number << 3 | 2), varint(bytes.len()), bytes.to_vec()].concat()
}

fn compressed(bytes: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new().compress_vec(bytes).unwrap()
}

fn good() -> (Vec<u8>, ObjectPieces) {
    (
        [
            field(2, &[7; 48]),
            field(3, &[1; 16]),
            field(4, &compressed(&[9; 500])),
        ]
        .concat(),
        ObjectPieces {
            object_id: vec![7; 48],
            metadata: Some(vec![1; 16]),
            pieces: Some(vec![9; 500]),
        },
    )
}

fn max_pieces() -> Vec<u8> {
    let mut state = 1u64;
    (0..23_276)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

type Case = (&'static str, Vec<u8>, Option<ObjectPieces>);

fn valid_cases() -> Vec<Case> {
    let (good_body, expected) = good();
    // Unknown VARINT, I64, I32, wrong-wire known fields, and a matched group.
    let unknown = vec![
        8, 150, 1, 17, 1, 2, 3, 4, 5, 6, 7, 8, 29, 0, 0, 0, 0, 32, 5, 43, 18, 1, 9, 44,
    ];
    vec![
        ("canonical", good_body.clone(), Some(expected.clone())),
        (
            "unknown wire types",
            [unknown, good_body.clone()].concat(),
            Some(expected.clone()),
        ),
        (
            "overwritten bad Snappy",
            [field(2, b"o"), field(4, &[255]), good_body].concat(),
            Some(expected.clone()),
        ),
    ]
}

fn boundary_cases() -> Vec<Case> {
    let pieces = max_pieces();
    let full = [
        field(2, &[7; 48]),
        field(3, &[1; 16]),
        field(4, &compressed(&pieces)),
    ]
    .concat();
    assert!(frame(&full).len() <= 28_211);
    vec![
        (
            "empty optionals",
            [field(2, b""), field(3, b""), field(4, &compressed(b""))].concat(),
            Some(ObjectPieces {
                object_id: vec![],
                metadata: Some(vec![]),
                pieces: Some(vec![]),
            }),
        ),
        (
            "incompressible maximum",
            full,
            Some(ObjectPieces {
                pieces: Some(pieces),
                ..good().1
            }),
        ),
        (
            "depth 100",
            [field(2, b"x"), vec![43; 100], vec![44; 100]].concat(),
            Some(ObjectPieces {
                object_id: b"x".to_vec(),
                metadata: None,
                pieces: None,
            }),
        ),
    ]
}

fn invalid_cases() -> Vec<Case> {
    vec![
        (
            "empty raw Snappy",
            [field(2, b"x"), field(4, b"")].concat(),
            None,
        ),
        ("trailing garbage", [good().0, vec![128]].concat(), None),
        ("missing object", field(3, b"a"), None),
        (
            "4 GiB declaration",
            [field(2, b"x"), field(4, &[255, 255, 255, 255, 15, 0])].concat(),
            None,
        ),
        (
            "pieces one byte over",
            [field(2, b"x"), field(4, &compressed(&vec![0; 23_277]))].concat(),
            None,
        ),
        (
            "depth 101",
            [field(2, b"x"), vec![43; 101], vec![44; 101]].concat(),
            None,
        ),
        (
            "LEN outside int32",
            [field(2, b"x"), vec![42, 255, 255, 255, 255, 15]].concat(),
            None,
        ),
    ]
}

async fn raw_peer(address: Multiaddr) -> (Control, Stream, JoinHandle<()>) {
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
    let mut control = swarm.behaviour().new_control();
    let mut incoming = control.accept(PROTOCOL).unwrap();
    swarm.dial(address).unwrap();
    timeout(DEADLINE, async {
        loop {
            if let SwarmEvent::ConnectionEstablished { .. } = swarm.select_next_some().await {
                break;
            }
        }
    })
    .await
    .unwrap();
    let task = tokio::spawn(async move { while swarm.next().await.is_some() {} });
    let (_, outgoing_subscription) = timeout(DEADLINE, incoming.next()).await.unwrap().unwrap();
    (control, outgoing_subscription, task)
}

async fn next_message(events: &mut BeaconEvents) -> ObjectPieces {
    loop {
        if let BeaconEvent::Waggle { topic, message, .. } = events.recv().await.unwrap() {
            assert_eq!(topic.kind, GossipKind::AggregateAndProof);
            return message;
        }
    }
}

async fn check_case(control: &mut Control, peer: PeerId, events: &mut BeaconEvents, case: Case) {
    let (name, body, expected) = case;
    timeout(DEADLINE, async {
        let mut stream = control.open_stream(peer, PROTOCOL).await.unwrap();
        // A valid second frame detects both early parser acceptance and premature EOF handling.
        let wire = [SUBSCRIPTION.to_vec(), frame(&body), frame(&good().0)].concat();
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
        if let Some(expected) = expected {
            assert_eq!(next_message(events).await, expected, "{name}");
            assert_eq!(
                next_message(events).await,
                good().1,
                "{name}: following frame"
            );
            assert!(
                timeout(QUIET, stream.read(&mut [0])).await.is_err(),
                "{name}: closed valid stream"
            );
        } else {
            match stream.read(&mut [0]).await {
                Ok(0) | Err(_) => {}
                Ok(_) => panic!("{name}: unexpected response bytes"),
            }
        }
        assert!(
            timeout(QUIET, next_message(events)).await.is_err(),
            "{name}: unexpected delivery"
        );
    })
    .await
    .unwrap_or_else(|_| panic!("{name}: TCP case timed out"));
}

#[tokio::test]
async fn should_validate_entire_object_frames_when_a_raw_tcp_peer_sends_hostile_protobuf() {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        [0x25, 0x4f, 0xa0, 0xbf],
    );
    config.waggle = vec![GossipTopic::new(
        GossipKind::AggregateAndProof,
        config.fork_digest,
    )];
    let (node, mut events, node_task) = verity_p2p::beacon::spawn(config).await.unwrap();
    let address = timeout(DEADLINE, async {
        loop {
            if let BeaconEvent::NewListenAddr(address) = events.recv().await.unwrap() {
                break address;
            }
        }
    })
    .await
    .unwrap();
    // Retain the service's opposite-direction subscription while exercising raw input streams.
    let (mut control, _outgoing_subscription, peer_task) = raw_peer(address).await;
    for case in valid_cases()
        .into_iter()
        .chain(boundary_cases())
        .chain(invalid_cases())
    {
        check_case(&mut control, node.local_peer_id(), &mut events, case).await;
    }
    peer_task.abort();
    drop(node);
    timeout(DEADLINE, node_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
