//! What the chain task makes of a payload whose block or columns come after it.

use super::world::{CUSTODY, World};
use super::*;

impl World {
    /// Offers the payload as gossip does, seen `ms` milliseconds into the slot.
    fn offer_payload(&mut self, ms: u64) -> Option<Result<(), Invalid>> {
        let seen = Box::new(SeenEnvelope {
            envelope: self.envelope.clone(),
            seen_ms: self.at(ms),
        });
        self.ask(|reply| Command::Envelope(seen, true, reply))
    }
}

/// Seen in time, and its last column after the payload was due.
#[test]
fn should_vote_a_payload_present_that_was_seen_in_time_when_its_columns_came_late() {
    let mut world = World::new(7);
    world.import_block();
    world.offer_payload(4_000);
    for index in CUSTODY {
        world.give_column(index);
    }
    assert_eq!(world.ptc_vote(), (true, true));
}

#[test]
fn should_vote_a_payload_present_that_was_seen_in_time_when_its_block_came_late() {
    let mut world = World::new(7);
    world.offer_payload(4_000);
    for index in CUSTODY {
        assert_eq!(world.task.columns.get(&world.root, index), None);
    }
    world.import_block();
    for index in CUSTODY {
        world.give_column(index);
    }
    assert_eq!(world.ptc_vote(), (true, true));
}

#[test]
fn should_vote_a_payload_absent_that_was_seen_when_it_was_overdue() {
    let mut world = World::new(7);
    world.import_block();
    for index in CUSTODY {
        world.give_column(index);
    }
    assert_eq!(world.offer_payload(6_000), Some(Ok(())));
    assert_eq!(world.ptc_vote(), (false, true));
}
