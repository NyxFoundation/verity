//! What a peer sees of a self-built proposal, over a real connection: how long after its
//! block the payload comes, and what comes first.

use std::time::{SystemTime, UNIX_EPOCH};

use tokio::time::{sleep, timeout};
use verity_crypto::kzg::BYTES_PER_BLOB;
use verity_p2p::beacon::{BeaconConfig, BeaconEvent, BeaconEvents};
use verity_p2p::identity::Keypair;
use verity_types::beacon::ForkDigest;

use super::*;
use crate::beacon::chain::BlocksQuery;
use crate::beacon::chain::scripted::{self, block, envelope};
use crate::beacon::config::NetworkSpec;
use crate::beacon::peer_tests::spec;

const DIGEST: ForkDigest = [7; 4];
const KINDS: [GossipKind; 3] = [
    GossipKind::BeaconBlock,
    GossipKind::ExecutionPayload,
    GossipKind::DataColumnSidecar(0),
];
/// Sent ahead on every topic, to know that the peer is on it.
const HELLO: &[u8] = b"hello";
const SLOT: Slot = Slot(10);
const SLOT_MS: u64 = 12_000;
/// Generous: a local connection is fast, but CI machines are not.
const STAGE: Duration = Duration::from_secs(20);

async fn network() -> (BeaconHandle, BeaconEvents, verity_p2p::Multiaddr) {
    let listen = vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")];
    let mut config = BeaconConfig::new(Keypair::generate_secp256k1(), listen, DIGEST);
    config.topics = KINDS.map(|kind| GossipTopic::new(kind, DIGEST)).to_vec();
    let (handle, mut events, _) = verity_p2p::beacon::spawn(config).await.expect("a node");
    loop {
        if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
            return (handle, events, address);
        }
    }
}

/// What a peer hears of a proposal, in order, each with how far into the slot it came.
struct Heard {
    /// Whether the proposer's chain, which a peer's request is answered from, had the payload
    /// while it waited, and whether it was given it in the end.
    held: (bool, bool),
    messages: Vec<(GossipKind, Duration)>,
}

impl Heard {
    /// Publishes a block `into_s` to `into_s + 1` seconds into its slot, and then reveals
    /// its payload, with one blob or none.
    async fn of_a_proposal(into_s: u64, blobs: usize) -> Self {
        // Takes a while, and the slot's clock runs from where the proposal starts.
        let kzg = Arc::new(Kzg::new());
        let (proposer, _proposers_events, _) = network().await;
        let (_peer, mut events, address) = network().await;
        proposer.dial(address).await.expect("a dial");
        for kind in KINDS {
            let topic = GossipTopic::new(kind, DIGEST);
            while proposer.publish(topic, HELLO.to_vec()).await.is_err() {
                sleep(Duration::from_millis(5)).await;
            }
        }

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let clock = Clock::new(
            now_s - SLOT.0 * SLOT_MS / 1000 - into_s,
            NetworkSpec {
                slot_duration_ms: SLOT_MS,
                ..spec()
            },
        );
        let parent = block(SLOT.0 - 1, [0; 32], 0xa0, 0);
        let parent_root = verity_chain::beacon::helpers::root(&parent.message);
        let (chain, _taken) = scripted::spawn(parent);
        let proposal = block(SLOT.0, parent_root, 0xa1, 0xa0);
        let block_root = verity_chain::beacon::helpers::root(&proposal.message);
        let topic = GossipTopic::new(GossipKind::BeaconBlock, DIGEST);
        let published = proposer.publish(topic, proposal.to_ssz()).await;
        published.expect("the peer is on the topic");
        chain.import_block(proposal).await.expect("it links");
        let reveal = Reveal {
            clock: clock.clone(),
            chain: chain.clone(),
            network: proposer.clone(),
            fork_digests: ForkDigests::of([(0, DIGEST)]),
            kzg,
            slot: SLOT,
            block_root,
            envelope: envelope(block_root, 0xa1),
            blobs: vec![vec![0; BYTES_PER_BLOB]; blobs],
            cell_proofs: vec![[0; 48]; blobs * NUMBER_OF_COLUMNS as usize],
        };
        tokio::spawn(reveal.run());

        let held = async || {
            let query = BlocksQuery::Roots(vec![block_root]);
            !chain.envelopes(query).await.expect("an answer").is_empty()
        };
        let (mut early, mut messages) = (false, Vec::new());
        while messages.len() < 2 + blobs {
            match timeout(STAGE, events.recv()).await.expect("a message") {
                Some(BeaconEvent::Gossip { topic, payload, .. }) if payload != HELLO => {
                    let (slot, into_ms) = clock.position();
                    assert_eq!(slot, SLOT);
                    messages.push((topic.kind, Duration::from_millis(into_ms)));
                    if topic.kind == GossipKind::BeaconBlock {
                        sleep(Duration::from_millis(200)).await;
                        early = held().await;
                    }
                }
                Some(_) => {}
                None => panic!("the peer stopped"),
            }
        }
        sleep(Duration::from_millis(200)).await;
        Self {
            held: (early, held().await),
            messages,
        }
    }

    fn when(&self, kind: GossipKind) -> Duration {
        let heard = self.messages.iter().find(|(heard, _)| *heard == kind);
        heard.expect("it was heard").1
    }
}

/// A peer that has the envelope before it has imported the block may keep it to itself.
async fn assert_peers_have_time_to_import_a_block(into_s: u64) {
    let heard = Heard::of_a_proposal(into_s, 0).await;
    let waited = heard.when(GossipKind::ExecutionPayload) - heard.when(GossipKind::BeaconBlock);
    assert!(waited >= Duration::from_millis(1700), "{waited:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn should_give_peers_time_to_import_the_block_before_the_payload() {
    assert_peers_have_time_to_import_a_block(1).await;
}

/// A peer that asks by root would otherwise have it, and pass it on, before the others have
/// the block.
#[tokio::test(flavor = "multi_thread")]
async fn should_not_give_the_payload_to_its_own_chain_before_it_is_revealed() {
    let heard = Heard::of_a_proposal(1, 0).await;
    assert_eq!(heard.held, (false, true), "while it waited, and after");
}

#[tokio::test(flavor = "multi_thread")]
async fn should_give_peers_that_time_when_the_payload_is_overdue_already() {
    assert_peers_have_time_to_import_a_block(7).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn should_reveal_the_payload_of_a_late_block_before_it_is_due() {
    let heard = Heard::of_a_proposal(4, 0).await;
    let due = Duration::from_millis(SLOT_MS * PAYLOAD_DUE_BPS / 10_000);
    let block = heard.when(GossipKind::BeaconBlock);
    let payload = heard.when(GossipKind::ExecutionPayload);
    assert!(payload > block, "{payload:?} after {block:?}");
    // Half of what the slot had left is for the payload to get around.
    let left = due - block;
    assert!(due - payload >= left / 4, "{payload:?}, due at {due:?}");
}

/// The payload is due half way into the slot, and the columns three quarters into it.
#[tokio::test(flavor = "multi_thread")]
async fn should_send_the_payload_ahead_of_its_columns() {
    let heard = Heard::of_a_proposal(1, 1).await;
    let order: Vec<GossipKind> = heard.messages.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(
        order,
        [
            GossipKind::BeaconBlock,
            GossipKind::ExecutionPayload,
            GossipKind::DataColumnSidecar(0),
        ]
    );
}
