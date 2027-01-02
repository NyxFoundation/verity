//! What the chain task makes of a payload whose block or columns come after it: when its
//! envelope may be passed on, when it is imported, and what a PTC member votes of it.

use verity_types::beacon::DepositRequest;

use super::world::{Answer, CUSTODY, SLOT, World};
use super::*;

const FORGED: Invalid = Invalid("the envelope's signature is invalid");

impl World {
    /// Offers the payload as gossip does, seen `ms` milliseconds into the slot.
    fn gossip_payload(&mut self, ms: u64) -> Answer<()> {
        let envelope = self.envelope.clone();
        self.gossip(PeerId::random(), envelope, ms)
    }

    /// Offers a forgery of it: another signature.
    fn gossip_forgery(&mut self, ms: u64) -> Answer<()> {
        let mut forged = self.envelope.clone();
        forged.signature = self.block.signature;
        self.gossip(PeerId::random(), forged, ms)
    }

    fn gossip(
        &mut self,
        from: PeerId,
        envelope: SignedExecutionPayloadEnvelope,
        ms: u64,
    ) -> Answer<()> {
        let seen_ms = self.at(ms);
        let seen = Box::new(SeenEnvelope { envelope, seen_ms });
        self.send(|reply| Command::GossipEnvelope(from, seen, reply))
    }

    fn give_columns(&mut self) {
        for index in CUSTODY {
            self.give_column(index);
        }
    }

    /// Whether the payload is imported.
    fn has_payload(&self) -> bool {
        self.task.store.has_payload(&self.root)
    }

    /// The payloads a peer is given that asks by root.
    fn served_by_root(&mut self) -> Vec<Arc<SignedExecutionPayloadEnvelope>> {
        self.served(BlocksQuery::Roots(vec![self.root]))
    }

    fn served(&mut self, query: BlocksQuery) -> Vec<Arc<SignedExecutionPayloadEnvelope>> {
        self.ask(|reply| Command::Envelopes(query, reply))
            .expect("an answer")
    }

    fn payload_progress(&mut self) -> PayloadProgress {
        let root = self.root;
        self.ask(|reply| Command::PayloadProgress(root, reply))
            .expect("an answer")
    }
}

/// Seen in time, and its last column after the payload was due.
#[test]
fn should_vote_a_payload_present_that_was_seen_in_time_when_its_columns_came_late() {
    let mut world = World::new(7);
    world.import_block();
    world.gossip_payload(4_000);
    world.give_columns();
    assert_eq!(world.ptc_vote(), (true, true));
}

#[test]
fn should_vote_a_payload_present_that_was_seen_in_time_when_its_block_came_late() {
    let mut world = World::new(7);
    let _waits = world.gossip_payload(4_000);
    world.import_block();
    world.give_columns();
    assert_eq!(world.ptc_vote(), (true, true));
}

/// The two fields are about two things.
#[test]
fn should_vote_a_payload_present_whose_columns_have_not_come() {
    let mut world = World::new(7);
    world.import_block();
    world.gossip_forgery(4_000);
    assert_eq!(world.ptc_vote(), (false, false));
    world.gossip_payload(4_000);
    world.give_column(CUSTODY[0]);
    assert_eq!(world.ptc_vote(), (true, false));
}

#[test]
fn should_vote_a_payload_absent_that_was_seen_when_it_was_overdue() {
    let mut world = World::new(7);
    world.import_block();
    world.gossip_payload(6_000);
    assert_eq!(world.ptc_vote(), (false, false));
    world.give_columns();
    assert_eq!(world.ptc_vote(), (false, true));
}

/// A node that lost the payload's columns asks for both by root, after the payload was due.
#[test]
fn should_keep_the_time_a_payload_was_first_seen_when_it_is_fetched_again() {
    let mut world = World::new(7);
    world.import_block();
    world.gossip_payload(4_000);
    let again = Box::new(SeenEnvelope::now(world.envelope.clone()));
    let result = world.ask(|reply| Command::Envelope(again, true, reply));
    assert_eq!(result, Err(DATA_UNAVAILABLE));
    world.give_columns();
    assert_eq!(world.ptc_vote(), (true, true));
}

#[test]
fn should_pass_on_a_payload_before_its_columns_are_here_and_import_it_with_the_last() {
    let mut world = World::new(1);
    world.import_block();
    assert_eq!(world.gossip_payload(1_000).now(), Some(Ok(())));
    world.give_column(CUSTODY[0]);
    assert!(!world.has_payload());
    world.give_column(CUSTODY[1]);
    assert!(world.has_payload());
}

/// Whoever it was passed on to knows that this node has it, and may ask for it.
#[test]
fn should_serve_by_root_a_payload_that_waits_for_its_columns() {
    let mut world = World::new(1);
    world.import_block();
    world.gossip_forgery(1_000);
    assert_eq!(world.served_by_root(), []);
    world.gossip_payload(1_000);
    assert!(!world.has_payload());
    let served = world.served_by_root();
    assert_eq!(served, [Arc::new(world.envelope.clone())]);
    world.give_columns();
    assert!(world.has_payload());
    assert_eq!(world.served_by_root(), served);
}

/// By range it is given only once the chain went on with it.
#[test]
fn should_not_serve_by_range_a_payload_that_waits_for_its_columns() {
    let mut world = World::new(1);
    world.import_block();
    world.gossip_payload(1_000);
    let range = BlocksQuery::Range {
        start: Slot(0),
        count: 8,
    };
    assert_eq!(world.served(range.clone()), []);
    world.give_columns();
    assert_eq!(world.served(range).len(), 1);
}

/// What the node goes by when it looks for a payload of its own or of another.
#[test]
fn should_tell_a_payload_that_waits_for_its_columns_from_one_that_is_imported() {
    let mut world = World::new(1);
    world.import_block();
    assert_eq!(world.payload_progress(), PayloadProgress::Missing);
    world.gossip_payload(1_000);
    assert_eq!(world.payload_progress(), PayloadProgress::AwaitsColumns);
    world.give_columns();
    assert_eq!(world.payload_progress(), PayloadProgress::Imported);
}

/// The forgeries come before the payload, while it waits for its columns, and after.
#[test]
fn should_not_pass_on_a_forged_payload_whatever_it_waits_for() {
    let mut world = World::new(1);
    let mut early = world.gossip_forgery(1_000);
    assert_eq!(early.now(), None);
    world.import_block();
    assert_eq!(early.now(), Some(Err(FORGED)));
    assert_eq!(world.gossip_forgery(1_000).now(), Some(Err(FORGED)));
    assert_eq!(world.gossip_payload(1_000).now(), Some(Ok(())));
    assert_eq!(world.gossip_forgery(1_000).now(), Some(Err(SEEN)));
    world.give_columns();
    assert_eq!(world.gossip_forgery(1_000).now(), Some(Err(SEEN)));
    assert!(world.has_payload());
}

#[test]
fn should_answer_for_an_early_payload_when_its_block_comes() {
    let mut world = World::new(1);
    let mut forged = world.gossip_forgery(1_000);
    let mut answer = world.gossip_payload(1_000);
    assert_eq!(answer.now(), None);
    world.import_block();
    assert_eq!(answer.now(), Some(Ok(())));
    assert_eq!(forged.now(), Some(Err(FORGED)));
}

/// Nobody can make this node keep more, nor push out what another peer sent.
#[test]
fn should_keep_the_payload_of_one_peer_when_another_floods() {
    let mut world = World::new(1);
    let mut answer = world.gossip_payload(1_000);
    let flooder = PeerId::random();
    for nobody in 0..200 {
        let mut envelope = world.envelope.clone();
        envelope.message.beacon_block_root = [nobody; 32];
        envelope.message.payload.transactions = vec![vec![0; 1024 * 1024].into()].into();
        world.gossip(flooder, envelope, 1_000);
    }
    assert_eq!(answer.now(), None);
    world.import_block();
    assert_eq!(answer.now(), Some(Ok(())));
}

#[test]
fn should_keep_sixteen_early_payloads_of_a_peer_and_drop_its_oldest_for_another() {
    let mut world = World::new(1);
    let peer = PeerId::random();
    let mut answers: Vec<_> = (0..17)
        .map(|nobody| {
            let mut envelope = world.envelope.clone();
            envelope.message.beacon_block_root = [nobody; 32];
            world.gossip(peer, envelope, 1_000)
        })
        .collect();
    assert_eq!(answers[0].now(), Some(Err(UNKNOWN_BLOCK)));
    assert!(answers[1..].iter_mut().all(|answer| answer.now().is_none()));
}

#[test]
fn should_give_an_early_payload_up_when_no_block_came_by_the_end_of_the_next_slot() {
    let mut world = World::new(1);
    let mut answer = world.gossip_payload(1_000);
    world.move_to(Slot(SLOT.0 + 1));
    assert_eq!(answer.now(), None);
    world.move_to(Slot(SLOT.0 + 2));
    assert_eq!(answer.now(), Some(Err(UNKNOWN_BLOCK)));
}

/// Whatever part of it is large.
#[test]
fn should_not_keep_an_early_payload_that_is_over_a_peer_s_share() {
    let mut world = World::new(1);
    let deposit = DepositRequest {
        pubkey: [0; 48],
        withdrawal_credentials: [0; 32],
        amount: 0,
        signature: [0; 96],
        index: 0,
    };
    let mut deposits = world.envelope.clone();
    deposits.message.execution_requests.deposits = vec![deposit; 80_000].into();
    let mut transactions = world.envelope.clone();
    transactions.message.payload.transactions = vec![vec![0].into(); 200_000].into();
    for envelope in [deposits, transactions] {
        let mut answer = world.gossip(PeerId::random(), envelope, 1_000);
        assert_eq!(answer.now(), Some(Err(UNKNOWN_BLOCK)));
    }
}

/// The task runs as it does in a node, and is given a block, its payload and its columns and
/// nothing else. Duties and the engine go by the head it publishes.
async fn assert_the_payload_reaches_the_published_head(columns_first: bool) {
    let World {
        task,
        block,
        root,
        envelope,
        sidecars,
        handle,
    } = World::new(1);
    let clock = task.clock.clone();
    std::thread::spawn(move || task.run());
    let mut view = handle.watch();
    assert_eq!(handle.import_block(block).await, Ok(root));
    let head = view.borrow_and_update().head;
    assert_eq!(
        (head.root, head.payload_status),
        (root, PayloadStatus::Empty)
    );

    let give_payload = async || {
        let seen = SeenEnvelope::now(envelope.clone());
        let verdict = handle.gossip_envelope(PeerId::random(), seen).await;
        assert_eq!(verdict, Ok(()));
    };
    if !columns_first {
        give_payload().await;
    }
    for index in CUSTODY {
        let sidecar = Gossip::Column(sidecars[index as usize].clone());
        assert_eq!(handle.submit(sidecar).await, Ok(()));
    }
    if columns_first {
        give_payload().await;
    }

    // At the next slot the head is published whatever became of the payload.
    let in_the_slot = clock.until(SLOT, 9_000);
    assert!(!in_the_slot.is_zero(), "the scene took too long to set up");
    let full = view.wait_for(|view| view.head.payload_status == PayloadStatus::Full);
    let published = tokio::time::timeout(in_the_slot, full).await;
    let head = published.expect("within the slot").expect("it runs").head;
    assert_eq!(head.root, root);
}

#[tokio::test]
async fn should_publish_the_head_when_the_last_column_brings_its_payload_in() {
    assert_the_payload_reaches_the_published_head(false).await;
}

#[tokio::test]
async fn should_publish_the_head_when_its_payload_comes_after_its_columns() {
    assert_the_payload_reaches_the_published_head(true).await;
}
