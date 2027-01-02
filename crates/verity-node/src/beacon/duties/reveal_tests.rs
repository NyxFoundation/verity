//! What a peer sees of a self-built proposal, over a real connection: how long after its
//! block the payload comes, and what comes first.

use std::ops::RangeInclusive;
use std::time::{SystemTime, UNIX_EPOCH};

use libssz::SszDecode;

use tokio::time::{sleep, timeout};
use verity_chain::beacon::helpers;
use verity_chain::beacon::helpers::Edit as _;
use verity_chain::beacon::xmss::message;
use verity_crypto::kzg::BYTES_PER_BLOB;
use verity_crypto::{vrf, xmss};
use verity_p2p::beacon::{BeaconConfig, BeaconEvent, BeaconEvents};
use verity_p2p::identity::Keypair;
use verity_types::beacon::xmss::deposit_pubkey;
use verity_types::beacon::{ExecutionRequests, ForkDigest, SignedBeaconBlock};
use verity_types::{Bytes32, ZERO_HASH};

use super::*;
use crate::beacon::chain::scripted::{self, block, envelope};
use crate::beacon::chain::{DATA_UNAVAILABLE, genesis};
use crate::beacon::config::NetworkSpec;
use crate::beacon::peer_tests::spec;
use crate::beacon::signer::KeyRanges;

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

/// A proposer with a peer on its topics, and the one block it has to propose.
struct Node {
    clock: Clock,
    chain: ChainHandle,
    network: BeaconHandle,
    /// What the peer hears.
    peer: BeaconEvents,
    _own: (BeaconEvents, BeaconHandle),
    kzg: Arc<Kzg>,
    directory: tempfile::TempDir,
    block: SignedBeaconBlock,
    payload: Payload,
}

impl Node {
    /// Its slot began `into_s` to `into_s + 1` seconds ago, and the payload has `blobs`.
    async fn new(into_s: u64, blobs: usize) -> Self {
        // Takes a while, and the slot's clock runs from where the proposal starts.
        let kzg = Arc::new(Kzg::new());
        let (network, own_events, _) = self::network().await;
        let (peer_handle, peer, address) = self::network().await;
        network.dial(address).await.expect("a dial");
        for kind in KINDS {
            let topic = GossipTopic::new(kind, DIGEST);
            while network.publish(topic, HELLO.to_vec()).await.is_err() {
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
        let parent_root = helpers::root(&parent.message);
        let (chain, _) = scripted::spawn(parent);
        let mut block = block(SLOT.0, parent_root, 0xa1, 0xa0);
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![[0xc0; 48]; blobs].into();
        let mut envelope = envelope(helpers::root(&block.message), 0xa1).message;
        envelope.payload.slot_number = SLOT.0;
        envelope.execution_requests = ExecutionRequests::empty_pq();
        let directory = tempfile::tempdir().expect("temporary directory");
        let seeds = format!("{} {}", hex::encode([7; 32]), hex::encode([8; 32]));
        std::fs::write(directory.path().join("keys"), seeds).expect("written");
        Self {
            clock,
            chain,
            network,
            peer,
            _own: (own_events, peer_handle),
            kzg,
            directory,
            block,
            payload: Payload {
                proposer: 0,
                domain: [3; 32],
                envelope,
                blobs: vec![vec![0; BYTES_PER_BLOB]; blobs],
                cell_proofs: vec![[0; 48]; blobs * NUMBER_OF_COLUMNS as usize],
            },
        }
    }

    /// The signer and what is owed, as a process that starts now finds them on disk.
    fn start(&self) -> (Signer, Payloads) {
        let protection = self.directory.path().join("protection");
        let mut state = genesis(0, deposit_pubkey(&key().public_key()));
        let tree = vrf::Key::pruned([8; 32], SLOTS).expect("a tree");
        state
            .validators
            .edit(|validators| validators[0].vrf_root = tree.root());
        let signer = Signer::load(
            &self.directory.path().join("keys"),
            &protection,
            &state,
            Slot(SLOT.0 - 1),
            &KeyRanges {
                xmss_leaves: Some(LEAVES),
                vrf_slots: Some(SLOTS),
                first_leaf: None,
            },
        );
        let payloads = Payloads::open(
            self.clock.clone(),
            self.chain.clone(),
            self.network.clone(),
            ForkDigests::of([(0, DIGEST)]),
            Arc::clone(&self.kzg),
            &protection,
        );
        (signer.expect("the keys are there"), payloads)
    }

    fn sign_block(&self, signer: &mut Signer) -> bool {
        signer.sign_block(0, SLOT, &ZERO_HASH).is_some()
    }

    async fn publish_block(&self) {
        let imported = self.chain.import_block(self.block.clone()).await;
        imported.expect("it links");
        let topic = GossipTopic::new(GossipKind::BeaconBlock, DIGEST);
        let published = self.network.publish(topic, self.block.to_ssz()).await;
        published.expect("the peer is on the topic");
    }

    /// Whether the proposer's chain, which a peer's request is answered from, has the payload.
    async fn holds_payload(&self) -> bool {
        let query = BlocksQuery::Roots(vec![self.payload.block_root()]);
        !self
            .chain
            .envelopes(query)
            .await
            .expect("an answer")
            .is_empty()
    }

    /// The next message the peer hears, but for the greeting.
    async fn heard(&mut self) -> (GossipKind, Vec<u8>) {
        loop {
            match timeout(STAGE, self.peer.recv()).await.expect("a message") {
                Some(BeaconEvent::Gossip { topic, payload, .. }) if payload != HELLO => {
                    return (topic.kind, payload);
                }
                Some(_) => {}
                None => panic!("the peer stopped"),
            }
        }
    }

    /// Hears the payload, signed by the proposer.
    async fn assert_payload_heard(&mut self) {
        let (kind, bytes) = self.heard().await;
        assert_eq!(kind, GossipKind::ExecutionPayload);
        let envelope = SignedExecutionPayloadEnvelope::from_ssz_bytes(&bytes).expect("decodes");
        assert_eq!(envelope.message, self.payload.envelope);
        let root = self.payload.signing_root();
        let signature = envelope.xmss_signature.expect("a leanXMSS signature");
        assert!(xmss::verify(
            &key().public_key(),
            &message(&root),
            signature.as_bytes()
        ));
    }

    async fn assert_nothing_heard(&mut self) {
        let heard = timeout(Duration::from_millis(700), self.heard()).await;
        assert!(heard.is_err(), "{:?}", heard.map(|(kind, _)| kind));
    }

    /// How many leaves the record says were used: one signature each.
    fn signatures(&self) -> u32 {
        let record = self.directory.path().join("protection");
        let record = std::fs::read_to_string(record).expect("the record");
        let leaf = record.split_whitespace().last().expect("a leaf");
        leaf.parse().expect("a number")
    }

    /// Looks after what is owed until nothing is.
    async fn settled(&self, payloads: &mut Payloads, signer: &mut Signer) {
        for _ in 0..40 {
            payloads.look_after(signer).await;
            if !self.owes_on_disk() {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("it is still owed");
    }

    fn owes_on_disk(&self) -> bool {
        self.directory.path().join("protection.payload").exists()
    }
}

const LEAVES: RangeInclusive<u32> = 0..=7;
const SLOTS: RangeInclusive<u32> = 0..=15;

fn key() -> xmss::SecretKey {
    xmss::SecretKey::pruned([7; 32], LEAVES).expect("a key")
}

/// What a peer hears of a proposal, in order, each with how far into the slot it came.
struct Heard {
    /// Whether the proposer's chain had the payload while it waited, and in the end.
    held: (bool, bool),
    messages: Vec<(GossipKind, Duration)>,
}

impl Heard {
    /// Publishes a block `into_s` to `into_s + 1` seconds into its slot, and then reveals
    /// its payload, with one blob or none.
    async fn of_a_proposal(into_s: u64, blobs: usize) -> Self {
        let mut node = Node::new(into_s, blobs).await;
        let (mut signer, mut payloads) = node.start();
        assert!(node.sign_block(&mut signer));
        payloads.owe(node.payload.clone());
        node.publish_block().await;
        payloads.reveal_after_block(&mut signer);

        let (mut early, mut messages) = (false, Vec::new());
        while messages.len() < 2 + blobs {
            let (kind, _) = node.heard().await;
            let (slot, into_ms) = node.clock.position();
            assert_eq!(slot, SLOT);
            messages.push((kind, Duration::from_millis(into_ms)));
            if kind == GossipKind::BeaconBlock {
                sleep(Duration::from_millis(200)).await;
                early = node.holds_payload().await;
            }
        }
        sleep(Duration::from_millis(200)).await;
        payloads.look_after(&mut signer).await;
        assert!(!node.owes_on_disk(), "it is owed no longer");
        Self {
            held: (early, node.holds_payload().await),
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

/// The process stopped with the block out and its payload not even signed.
#[tokio::test(flavor = "multi_thread")]
async fn should_reveal_after_a_restart_the_payload_of_the_block_that_is_out() {
    let mut node = Node::new(1, 1).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    node.publish_block().await;
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    drop((signer, payloads));

    let (mut signer, mut payloads) = node.start();
    // No second block for the slot, and the payload of the first.
    assert!(!node.sign_block(&mut signer));
    payloads.look_after(&mut signer).await;
    node.assert_payload_heard().await;
    assert_eq!(node.heard().await.0, GossipKind::DataColumnSidecar(0));
    node.settled(&mut payloads, &mut signer).await;
    assert!(node.holds_payload().await);
    node.assert_nothing_heard().await;
    assert_eq!(node.signatures(), 2, "the block's and the payload's");
}

/// The process stopped between signing the payload and sending it.
#[tokio::test(flavor = "multi_thread")]
async fn should_send_after_a_restart_the_signature_that_was_made_and_make_no_other() {
    let mut node = Node::new(1, 0).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    node.publish_block().await;
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    payloads.reveal_after_block(&mut signer);
    let waiting = payloads.owed.take().and_then(|owed| owed.revealing);
    waiting.expect("it waits behind its block").abort();
    assert_eq!(node.signatures(), 2, "the block's and the payload's");
    drop((signer, payloads));

    let (mut signer, mut payloads) = node.start();
    payloads.look_after(&mut signer).await;
    node.assert_payload_heard().await;
    assert_eq!(node.signatures(), 2, "the block's and the payload's");
}

#[tokio::test(flavor = "multi_thread")]
async fn should_not_reveal_after_a_restart_what_the_chain_went_on_without() {
    let mut node = Node::new(1, 0).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    node.publish_block().await;
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    drop((signer, payloads));
    // Built on the block, and not on its payload.
    let root: Bytes32 = node.payload.block_root();
    let next = node.chain.import_block(block(SLOT.0 + 1, root, 0xa2, 0xa0));
    next.await.expect("it links");

    let (mut signer, mut payloads) = node.start();
    payloads.look_after(&mut signer).await;
    assert!(!node.owes_on_disk());
    node.assert_nothing_heard().await;
    assert_eq!(node.signatures(), 1, "the block's");
}

#[tokio::test(flavor = "multi_thread")]
async fn should_not_reveal_again_after_a_restart_what_is_out() {
    let mut node = Node::new(1, 0).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    node.publish_block().await;
    payloads.reveal_after_block(&mut signer);
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    node.assert_payload_heard().await;
    // Stopped before it was noted.
    drop((signer, payloads));
    assert!(node.owes_on_disk());

    let (mut signer, mut payloads) = node.start();
    node.settled(&mut payloads, &mut signer).await;
    node.assert_nothing_heard().await;
}

/// The process stopped between sending the payload and its columns, and a peer gave the
/// payload back. Its columns are still this node's to send.
#[tokio::test(flavor = "multi_thread")]
async fn should_send_the_columns_after_a_restart_when_the_payload_waits_for_them() {
    let mut node = Node::new(1, 1).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    node.publish_block().await;
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    drop((signer, payloads));
    let root = node.payload.block_root();
    let given = SeenEnvelope::now(envelope(root, 0xa1));
    let held = node.chain.import_envelope(given).await;
    assert_eq!(held, Err(DATA_UNAVAILABLE));
    assert!(
        node.holds_payload().await,
        "a peer that asks by root has it"
    );

    let (mut signer, mut payloads) = node.start();
    payloads.look_after(&mut signer).await;
    node.assert_payload_heard().await;
    assert_eq!(node.heard().await.0, GossipKind::DataColumnSidecar(0));
}

/// The process stopped with the block signed for and never sent.
#[tokio::test(flavor = "multi_thread")]
async fn should_sign_no_payload_when_its_block_is_not_known_and_wait_for_it() {
    let mut node = Node::new(1, 0).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    drop((signer, payloads));

    let (mut signer, mut payloads) = node.start();
    assert!(!node.sign_block(&mut signer));
    payloads.look_after(&mut signer).await;
    node.assert_nothing_heard().await;
    assert!(node.owes_on_disk());
    // It had been sent after all, and a peer has it.
    node.publish_block().await;
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    payloads.look_after(&mut signer).await;
    node.assert_payload_heard().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn should_reveal_a_payload_later_when_the_record_could_not_be_written() {
    let mut node = Node::new(1, 0).await;
    let (mut signer, mut payloads) = node.start();
    assert!(node.sign_block(&mut signer));
    payloads.owe(node.payload.clone());
    node.publish_block().await;
    assert_eq!(node.heard().await.0, GossipKind::BeaconBlock);
    let block_out = Instant::now();

    // Nothing can be written where the next record would be.
    let in_the_way = node.directory.path().join("protection.tmp");
    std::fs::create_dir(&in_the_way).expect("made");
    payloads.reveal_after_block(&mut signer);
    payloads.look_after(&mut signer).await;
    node.assert_nothing_heard().await;
    node.assert_nothing_heard().await;
    assert_eq!(node.signatures(), 1);
    std::fs::remove_dir(&in_the_way).expect("removed");
    payloads.look_after(&mut signer).await;
    node.assert_payload_heard().await;
    // As long behind the block as any other, and not behind the signature.
    let waited = block_out.elapsed();
    assert!(waited >= Duration::from_millis(1700), "{waited:?}");
    assert!(waited < Duration::from_millis(3000), "{waited:?}");
}
