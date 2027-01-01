//! The WOOF task over real sockets: an aggregate pushed by its aggregator, reconstructed by
//! a peer, and fetched from that peer by one the aggregator does not know. What the chain
//! task validates is outside these tests: it accepts everything here.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;
use verity_chain::beacon::validator::{AttesterDuty, single_vote};
use verity_p2p::Multiaddr;
use verity_p2p::beacon::{BeaconConfig, BeaconEvent, BeaconHandle, GossipKind, GossipTopic};
use verity_p2p::identity::Keypair;
use verity_types::beacon::{
    AggregateAndProof, AttestationData, AttestationProof, SignedAggregateAndProof, XmssSignature,
};
use verity_types::{Slot, ValidatorIndex};

use super::super::EVENT_BUFFER;
use super::super::chain::{ChainHandle, Clock, Gossip};
use super::super::config::{ForkDigests, NetworkSpec};
use super::{AggregatePiece, ObjectPieces, PeerId, SszEncode, WoofHandle, woof};

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

struct Node {
    network: BeaconHandle,
    woof: WoofHandle,
    address: Multiaddr,
    /// What the node handed its chain task.
    accepted: mpsc::UnboundedReceiver<Gossip>,
    /// The peers that subscribed to the aggregates' Waggle topic.
    subscribers: mpsc::UnboundedReceiver<()>,
}

/// A chain that started just now, with slots longer than any of these tests.
fn clock() -> Clock {
    let spec = NetworkSpec::parse(
        "
PRESET_BASE: 'mainnet'
DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa
ELECTRA_FORK_VERSION: 0x60000038
GLOAS_FORK_VERSION: 0x80000038
GLOAS_FORK_EPOCH: 0
ELECTRA_FORK_EPOCH: 0
SLOT_DURATION_MS: 600000
MAX_BLOBS_PER_BLOCK_ELECTRA: 9
",
    )
    .expect("a network config");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock past 1970")
        .as_secs();
    Clock::new(now, spec)
}

async fn node(listen: &str) -> Node {
    let mut config = BeaconConfig::new(
        Keypair::generate_secp256k1(),
        vec![listen.parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    config.waggle = vec![GossipTopic::new(GossipKind::AggregateAndProof, FORK_DIGEST)];
    config.event_buffer = EVENT_BUFFER;
    let (network, mut events, _task) = verity_p2p::beacon::spawn(config).await.expect("a node");
    let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await else {
        panic!("the first event is the listen address");
    };
    let (chain, accepted) = ChainHandle::accepting();
    let digests = ForkDigests::of([(0, FORK_DIGEST)]);
    let woof = super::spawn(chain, network.clone(), clock(), digests);
    let (subscribed, subscribers) = mpsc::unbounded_channel();
    // The peer task's part (`Peers::on_event`).
    let task = woof.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                BeaconEvent::Waggle {
                    topic,
                    source,
                    message,
                } => task.message(topic.fork_digest, source, message),
                BeaconEvent::WaggleSubscription {
                    topic,
                    peer,
                    subscribed: on,
                } => {
                    task.subscription(topic.fork_digest, peer, on);
                    if on {
                        let _ = subscribed.send(());
                    }
                }
                _ => {}
            }
        }
    });
    Node {
        network,
        woof,
        address,
        accepted,
        subscribers,
    }
}

async fn next<T>(queue: &mut mpsc::UnboundedReceiver<T>) -> T {
    timeout(STAGE_TIMEOUT, queue.recv())
        .await
        .expect("nothing arrived")
        .expect("the node runs")
}

/// Connects `dialer` to `listener` and waits until each is on the topic at the other.
async fn connect(dialer: &mut Node, listener: &mut Node) {
    let address = listener.address.clone();
    dialer.network.dial(address).await.expect("a dial");
    next(&mut dialer.subscribers).await;
    next(&mut listener.subscribers).await;
}

/// The next aggregate the node reconstructed.
async fn reconstructed(node: &mut Node) -> SignedAggregateAndProof {
    loop {
        if let Gossip::Aggregate(signed) = next(&mut node.accepted).await {
            return signed;
        }
    }
}

/// An aggregate of the current slot, with a proof as long as a real one.
fn aggregate(aggregator: u64) -> SignedAggregateAndProof {
    let duty = AttesterDuty {
        validator_index: aggregator,
        committee_index: 0,
        position: 1,
        committee_len: 6,
        subnet: 0,
        aggregator: Some(0),
    };
    let data = AttestationData {
        slot: Slot(0),
        ..AttestationData::default()
    };
    let proof: Vec<u8> = (0..200_000u32)
        .map(|byte| (byte.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: ValidatorIndex(aggregator),
            aggregate: single_vote(&duty, data, [0; 96]),
            selection_proof: [0; 96],
            proof: Some(AttestationProof::try_from(proof).expect("within the limit")),
        },
        signature: [0; 96],
        xmss_signature: Some(XmssSignature::default()),
    }
}

/// Alice and Carol know only Bob: Alice pushes to him, and Carol gets the aggregate only by
/// asking him for what he announces.
async fn disseminate(listen: &str) {
    let mut alice = node(listen).await;
    let mut bob = node(listen).await;
    let mut carol = node(listen).await;
    connect(&mut alice, &mut bob).await;
    connect(&mut carol, &mut bob).await;

    let from_alice = aggregate(7);
    alice.woof.broadcast(from_alice.clone());
    assert_eq!(reconstructed(&mut bob).await, from_alice);
    assert_eq!(reconstructed(&mut carol).await, from_alice);

    let from_carol = aggregate(8);
    carol.woof.broadcast(from_carol.clone());
    assert_eq!(reconstructed(&mut bob).await, from_carol);
    assert_eq!(reconstructed(&mut alice).await, from_carol);
}

#[tokio::test]
async fn should_reconstruct_a_pushed_and_a_relayed_aggregate_over_tcp() {
    disseminate(TCP).await;
}

#[tokio::test]
async fn should_reconstruct_a_pushed_and_a_relayed_aggregate_over_quic() {
    disseminate(QUIC).await;
}

#[tokio::test]
async fn should_ignore_an_aggregate_on_the_topic_of_another_digest_than_its_slots() {
    let mut node = node(TCP).await;
    let (header, chunks) = woof::split(&aggregate(7))
        .expect("within the limit")
        .expect("a proof");
    let id = woof::id(&header.message);
    let message = ObjectPieces {
        object_id: id.to_ssz(),
        metadata: None,
        pieces: Some(
            AggregatePiece {
                chunk: chunks[0].clone(),
                signed_header: vec![header].try_into().expect("one header"),
            }
            .to_ssz(),
        ),
    };
    let peer = PeerId::random();
    node.woof.message([9; 4], peer, message.clone());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(node.accepted.try_recv().is_err(), "nothing is made of it");
    // The same on the topic of its slot's digest is read.
    node.woof.message(FORK_DIGEST, peer, message);
    assert!(matches!(
        next(&mut node.accepted).await,
        Gossip::AggregateHeader(_)
    ));
}
