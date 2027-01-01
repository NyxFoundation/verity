//! The head's state, carried to the next slot while this one still runs.
//!
//! Everything a slot begins with reads that state: its proposal, the import of its block
//! and, in front of an epoch, the proposer preferences. At the first slot of an epoch it
//! takes a second to reach at 45,000 validators, and nearly five at 200,000, so it is
//! reached before, on a thread of its own. When the head is another by then, the slot
//! begins as it would have.

use std::thread::JoinHandle;

use tokio::sync::mpsc;
use verity_chain::beacon::gossip::preferences_read_from;
use verity_chain::beacon::{ChainConfig, Invalid, Store, process_slots};
use verity_types::beacon::BeaconState;
use verity_types::{Bytes32, Slot};

use super::{BlstVerifier, Clock, Command, ENGINE_HEAD_WITHIN_SLOTS, Gossip};

/// Where in a slot the next one's state is begun: the slot's block is mostly here by then,
/// and a payload that comes later does not change it.
const AHEAD_BPS: u64 = 5000;

/// A state being reached: the block it follows, the slot it is for, and the work.
struct Work {
    root: Bytes32,
    slot: Slot,
    thread: JoinHandle<Result<BeaconState, Invalid>>,
}

/// The state being reached, if one is.
#[derive(Default)]
pub(super) struct Ahead(Option<Work>);

impl Ahead {
    /// Begins on the state of `head`, the block the chain ends in, at `slot`, unless it is
    /// here or on its way. A node that is still syncing has better to do.
    pub(super) fn begin(&mut self, config: &ChainConfig, store: &Store, head: Bytes32, slot: Slot) {
        if self.is_reaching(head, slot) {
            return;
        }
        let Some(from) = store.to_advance(head, slot) else {
            return;
        };
        if from.slot.0 + ENGINE_HEAD_WITHIN_SLOTS < slot.0 {
            return;
        }
        let (mut state, config) = (from.clone(), config.clone());
        let thread = std::thread::spawn(move || {
            process_slots(&config, &BlstVerifier, &mut state, slot)?;
            Ok(state)
        });
        self.0 = Some(Work {
            root: head,
            slot,
            thread,
        });
    }

    fn is_reaching(&self, root: Bytes32, slot: Slot) -> bool {
        let work = self.0.as_ref();
        work.is_some_and(|work| (work.root, work.slot) == (root, slot))
    }

    /// Hands the state to `store` once it is reached, and waits for it when it is the one
    /// `needed`, by block and slot: whoever needs it would only do the same work again.
    pub(super) fn hand_in(&mut self, store: &mut Store, needed: Option<(Bytes32, Slot)>) {
        let wanted = needed.is_some_and(|(root, slot)| self.is_reaching(root, slot));
        let ready = self.0.take_if(|work| wanted || work.thread.is_finished());
        if let Some(Work { root, thread, .. }) = ready
            && let Ok(Ok(state)) = thread.join()
        {
            store.keep_advanced(root, state);
        }
    }
}

/// Whether the next slot's state is due to be begun, and which slot that is.
pub(super) fn due(clock: &Clock) -> Option<Slot> {
    let (slot, _) = clock.position();
    clock
        .until(slot, AHEAD_BPS)
        .is_zero()
        .then_some(Slot(slot.0 + 1))
}

/// Wakes the chain task in every slot when the next one's state is due, until the task's
/// handles are gone.
pub(super) async fn wake(clock: Clock, commands: mpsc::WeakSender<Command>) {
    let (mut slot, _) = clock.position();
    loop {
        tokio::time::sleep(clock.until(slot, AHEAD_BPS)).await;
        let Some(commands) = commands.upgrade() else {
            return;
        };
        if commands.send(Command::Ahead).await.is_err() {
            return;
        }
        slot = Slot(slot.0.max(clock.position().0.0) + 1);
    }
}

/// The state `command` begins from, by block and slot, when it is one that may be on its
/// way at `current`. `head` is the block the chain ends in.
///
/// A message for a slot still to come is refused without one, and must not make the chain
/// task wait. A bid alone is taken for the next slot, and waits for that slot's state at most
/// once.
pub(super) fn needed(command: &Command, head: Bytes32, current: Slot) -> Option<(Bytes32, Slot)> {
    if let Command::Gossip(message, _) = command
        && let Gossip::Bid(signed) = &**message
    {
        return Some((signed.message.parent_block_root, signed.message.slot));
    }
    let (root, slot) = match command {
        Command::Block(block, ..) => (block.message.parent_root, block.message.slot),
        Command::Proposal(slot, ..) | Command::Votes(slot, ..) => (head, *slot),
        Command::Produce(production, _) => {
            (production.context.parent_root, production.context.slot)
        }
        Command::Gossip(message, _) => match &**message {
            Gossip::Preferences(signed) => preferences_read_from(&signed.message),
            _ => return None,
        },
        _ => return None,
    };
    (slot <= current).then_some((root, slot))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use verity_chain::beacon::helpers::SLOTS_PER_EPOCH;
    use verity_chain::beacon::testing::state;

    use tokio::sync::oneshot;

    use super::super::scripted::block as signed_block;
    use super::*;
    use crate::beacon::config::NetworkSpec;
    use crate::beacon::peer_tests::spec;

    const LAST_SLOT: Slot = Slot(4 * SLOTS_PER_EPOCH - 1);
    const NEXT: Slot = Slot(LAST_SLOT.0 + 1);

    /// A store whose head is the last block of an epoch, and that block's root.
    fn store() -> (Store, Bytes32) {
        let mut anchor = state(64);
        anchor.slot = LAST_SLOT;
        anchor.latest_block_header.slot = LAST_SLOT;
        let store = Store::new(anchor);
        let head = store.head().root;
        (store, head)
    }

    #[test]
    fn should_hand_in_the_state_of_the_next_slot_when_it_is_needed() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let mut ahead = Ahead::default();
        ahead.begin(&config, &store, head, NEXT);
        ahead.hand_in(&mut store, Some((head, NEXT)));
        assert!(store.to_advance(head, NEXT).is_none());
        // Once is enough.
        ahead.begin(&config, &store, head, NEXT);
        assert!(ahead.0.is_none());
    }

    #[test]
    fn should_hand_in_a_state_nobody_asked_for_once_it_is_reached() {
        let (mut store, head) = store();
        let mut ahead = Ahead::default();
        ahead.begin(&ChainConfig::default(), &store, head, NEXT);
        while ahead.0.is_some() {
            std::thread::sleep(Duration::from_millis(5));
            ahead.hand_in(&mut store, None);
        }
        assert!(store.to_advance(head, NEXT).is_none());
    }

    #[test]
    fn should_reach_no_state_far_from_the_head() {
        let (store, head) = store();
        let mut ahead = Ahead::default();
        let far = Slot(LAST_SLOT.0 + ENGINE_HEAD_WITHIN_SLOTS + 1);
        ahead.begin(&ChainConfig::default(), &store, head, far);
        assert!(ahead.0.is_none());
        ahead.begin(&ChainConfig::default(), &store, [9; 32], NEXT);
        assert!(ahead.0.is_none());
    }

    #[test]
    fn should_not_wait_for_a_state_when_a_message_is_ahead_of_its_time() {
        let proposal = signed_block(4, [1; 32], 0xa2, 0xa1);
        let (reply, _answer) = oneshot::channel();
        let command = Command::Block(Box::new(proposal), true, reply);
        assert_eq!(needed(&command, [9; 32], Slot(3)), None);
        assert_eq!(needed(&command, [9; 32], Slot(4)), Some(([1; 32], Slot(4))));
    }

    #[tokio::test]
    async fn should_wake_the_chain_task_in_the_second_half_of_each_slot_until_it_has_no_handle() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let spec = NetworkSpec {
            slot_duration_ms: 400,
            ..spec()
        };
        let clock = Clock::new(now.expect("after 1970").as_secs() - 10, spec);
        let (commands, mut queue) = mpsc::channel(4);
        let task = tokio::spawn(wake(clock.clone(), commands.downgrade()));
        let mut slots = Vec::new();
        for _ in 0..3 {
            assert!(matches!(queue.recv().await, Some(Command::Ahead)));
            slots.push(due(&clock).expect("half of the slot is over").0);
        }
        assert!(slots.windows(2).all(|pair| pair[0] < pair[1]), "{slots:?}");
        drop(commands);
        let ended = tokio::time::timeout(Duration::from_secs(5), task).await;
        assert!(ended.is_ok());
    }
}
