//! What the chain task makes of a payload whose block or columns come after it: when its
//! envelope may be passed on, when it is imported, and what a PTC member votes of it.

use verity_types::beacon::DepositRequest;

use super::world::{Answer, CUSTODY, World};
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

    /// Whether the payload is imported, and there to be served.
    fn has_payload(&mut self) -> bool {
        let query = BlocksQuery::Roots(vec![self.root]);
        let served = self.ask(|reply| Command::Envelopes(query, reply));
        let imported = self.task.store.has_payload(&self.root);
        assert_eq!(served.is_ok_and(|held| !held.is_empty()), imported);
        imported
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
