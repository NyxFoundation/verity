//! The head's state, carried to the next slot while this one still runs.
//!
//! Everything a slot begins with reads that state: its proposal, the import of its block
//! and, in front of an epoch, the proposer preferences. At the first slot of an epoch it
//! takes a second to reach at 45,000 validators, and nearly five at 200,000, so it is
//! reached before, on a thread of its own. When the head is another by then, the slot
//! begins as it would have.

use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};

use tokio::sync::mpsc::WeakSender;
use verity_chain::beacon::gossip::preferences_read_from;
use verity_chain::beacon::{ChainConfig, Invalid, Store, process_slots};
use verity_types::beacon::BeaconState;
use verity_types::{Bytes32, Slot};

use super::{BlstVerifier, Clock, Command, ENGINE_HEAD_WITHIN_SLOTS, Gossip};

/// Where in a slot the next one's state is begun: the slot's block is mostly here by then,
/// and a payload that comes later does not change it.
const AHEAD_BPS: u64 = 5000;

/// A state being reached: the block it follows, the slot it is for, and where it comes from.
struct Work {
    root: Bytes32,
    slot: Slot,
    result: Receiver<Result<BeaconState, Invalid>>,
}

/// A thread's end of the work. The chain task hears of it when the work is over, by a panic
/// too: nobody else may have anything to say to it for long.
struct Finish {
    reached: Option<Sender<Result<BeaconState, Invalid>>>,
    commands: WeakSender<Command>,
}

impl Finish {
    fn with(mut self, result: Result<BeaconState, Invalid>) {
        if let Some(reached) = self.reached.take() {
            let _ = reached.send(result);
        }
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        // Before the task looks for what came of it.
        self.reached = None;
        // A queue that is full wakes the task by itself.
        if let Some(commands) = self.commands.upgrade() {
            let _ = commands.try_send(Command::Ahead);
        }
    }
}

/// Runs work elsewhere, or says why it cannot.
type Spawn = fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>;

pub(super) fn on_a_thread(work: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// The state being reached, if one is: one at a time, however often the head changes. What
/// has begun cannot be stopped, and is as long as an epoch transition. The state of a newer
/// head waits behind it.
pub(super) struct Ahead {
    work: Option<Work>,
    /// What could not be reached, and is not tried again until [`Self::forget_failure`].
    failed: Option<(Bytes32, Slot)>,
    /// Wakes the chain task when a state is reached.
    commands: WeakSender<Command>,
    spawn: Spawn,
}

impl Ahead {
    pub(super) const fn new(commands: WeakSender<Command>) -> Self {
        Self {
            work: None,
            failed: None,
            commands,
            spawn: on_a_thread,
        }
    }

    /// Begins on the state of `head`, the block the chain ends in, at `slot`. A node that is
    /// still syncing has better to do.
    pub(super) fn begin(&mut self, config: &ChainConfig, store: &Store, head: Bytes32, slot: Slot) {
        let far = |from: &BeaconState| from.slot.0 + ENGINE_HEAD_WITHIN_SLOTS < slot.0;
        if !store.to_advance(head, slot).is_some_and(far) {
            self.reach(config, store, head, slot);
        }
    }

    /// Begins on the state of `root`'s block at `slot`, unless it is here or one is on its
    /// way.
    pub(super) fn reach(&mut self, config: &ChainConfig, store: &Store, root: Bytes32, slot: Slot) {
        if self.work.is_some() || self.has_failed(root, slot) {
            return;
        }
        let Some(from) = store.to_advance(root, slot) else {
            return;
        };
        let (mut state, config) = (from.clone(), config.clone());
        let (reached, result) = channel();
        let finish = Finish {
            reached: Some(reached),
            commands: self.commands.clone(),
        };
        let begun = (self.spawn)(Box::new(move || {
            // Taken whole, so that a panic below drops it.
            let finish = finish;
            let result = process_slots(&config, &BlstVerifier, &mut state, slot);
            finish.with(result.map(|()| state));
        }));
        match begun {
            Ok(()) => self.work = Some(Work { root, slot, result }),
            Err(error) => {
                tracing::warn!(slot = slot.0, %error, "no thread to reach a state on");
                self.failed = Some((root, slot));
            }
        }
    }

    /// Whether the state of `root`'s block at `slot` was tried last and not reached.
    pub(super) fn has_failed(&self, root: Bytes32, slot: Slot) -> bool {
        self.failed == Some((root, slot))
    }

    /// Lets what could not be reached be tried again. A thread fails for reasons that pass.
    pub(super) const fn forget_failure(&mut self) {
        self.failed = None;
    }

    /// Whether the state of `root`'s block at `slot` is on its way.
    pub(super) fn is_reaching(&self, root: Bytes32, slot: Slot) -> bool {
        let work = self.work.as_ref();
        work.is_some_and(|work| (work.root, work.slot) == (root, slot))
    }

    /// Hands the state to `store` once it is reached, and waits for it when it is the one
    /// `needed`, by block and slot: whoever needs it would only do the same work again. Returns
    /// whether nothing is on its way any longer that was.
    pub(super) fn hand_in(&mut self, store: &mut Store, needed: Option<(Bytes32, Slot)>) -> bool {
        let wait = needed.is_some_and(|(root, slot)| self.is_reaching(root, slot));
        let Some((root, state)) = self.take(wait) else {
            return false;
        };
        if let Some(state) = state {
            store.keep_advanced(root, state);
        }
        true
    }

    /// What came of the work, once it is through: the block, and the state that follows it
    /// unless that could not be reached.
    pub(super) fn take(&mut self, wait: bool) -> Option<(Bytes32, Option<BeaconState>)> {
        let Work { root, slot, result } = self.work.as_ref()?;
        let (root, slot) = (*root, *slot);
        let result = if wait {
            result.recv().ok()
        } else {
            match result.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Empty) => return None,
                // The thread ended without one.
                Err(TryRecvError::Disconnected) => None,
            }
        };
        self.work = None;
        let reason = match result {
            Some(Ok(state)) => return Some((root, Some(state))),
            Some(Err(invalid)) => invalid.0,
            None => "the thread panicked",
        };
        tracing::warn!(slot = slot.0, reason, "a state was not reached");
        self.failed = Some((root, slot));
        Some((root, None))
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
pub(super) async fn wake(clock: Clock, commands: WeakSender<Command>) {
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
/// task wait. Neither must a bid, or a block: those are held instead ([`super::bids`],
/// [`super::distant`]).
pub(super) fn needed(command: &Command, head: Bytes32, current: Slot) -> Option<(Bytes32, Slot)> {
    let (root, slot) = match command {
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
impl Ahead {
    pub(super) const fn is_busy(&self) -> bool {
        self.work.is_some()
    }

    /// Has `spawn` run the work from here on.
    pub(super) const fn spawn_with(&mut self, spawn: Spawn) {
        self.spawn = spawn;
    }

    /// One that is on the state of `root`'s block at `slot` until it is sent it, and wakes
    /// nobody then.
    pub(super) fn stuck(
        root: Bytes32,
        slot: Slot,
    ) -> (std::sync::mpsc::Sender<Result<BeaconState, Invalid>>, Self) {
        let (reached, result) = channel();
        let mut ahead = Self::new(tokio::sync::mpsc::channel(1).0.downgrade());
        ahead.work = Some(Work { root, slot, result });
        (reached, ahead)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use tokio::sync::{mpsc, oneshot};
    use verity_types::beacon::SignedExecutionPayloadBid;

    use super::super::scripted::block as signed_block;
    use super::super::world::{SLOT, World, genesis};
    use super::*;
    use crate::beacon::config::NetworkSpec;
    use crate::beacon::peer_tests::spec;

    const NEXT: Slot = Slot(1);

    /// A store whose head is at slot 0, and the head's root.
    fn store() -> (Store, Bytes32) {
        let store = Store::new(genesis(0, [0; 48]));
        let head = store.head().root;
        (store, head)
    }

    /// Nobody to wake.
    fn ahead() -> Ahead {
        Ahead::new(mpsc::channel(1).0.downgrade())
    }

    fn busy_with(root: Bytes32) -> (Ahead, Sender<Result<BeaconState, Invalid>>) {
        let (reached, ahead) = Ahead::stuck(root, NEXT);
        (ahead, reached)
    }

    #[test]
    fn should_hand_in_the_state_of_the_next_slot_when_it_is_needed() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let mut ahead = ahead();
        ahead.begin(&config, &store, head, NEXT);
        ahead.hand_in(&mut store, Some((head, NEXT)));
        assert!(store.to_advance(head, NEXT).is_none());
        // Once is enough.
        ahead.begin(&config, &store, head, NEXT);
        assert!(ahead.work.is_none());
    }

    #[test]
    fn should_hand_in_a_state_nobody_asked_for_once_it_is_reached() {
        let (mut store, head) = store();
        let mut ahead = ahead();
        ahead.begin(&ChainConfig::default(), &store, head, NEXT);
        while ahead.work.is_some() {
            std::thread::sleep(Duration::from_millis(5));
            ahead.hand_in(&mut store, None);
        }
        assert!(store.to_advance(head, NEXT).is_none());
    }

    #[test]
    fn should_reach_one_state_at_a_time_when_the_head_goes_on_changing() {
        let (mut store, head) = store();
        let older = [7; 32];
        let (mut ahead, reached) = busy_with(older);
        for _ in 0..20 {
            ahead.begin(&ChainConfig::default(), &store, head, NEXT);
            ahead.hand_in(&mut store, None);
            assert!(ahead.is_reaching(older, NEXT));
        }
        // And what was not begun meanwhile is, as soon as that one is through.
        reached.send(Ok(genesis(0, [0; 48]))).expect("awaited");
        ahead.hand_in(&mut store, None);
        ahead.begin(&ChainConfig::default(), &store, head, NEXT);
        assert!(ahead.is_reaching(head, NEXT));
    }

    #[test]
    fn should_not_wait_for_another_state_than_the_one_needed() {
        let (mut store, head) = store();
        let (mut ahead, _reached) = busy_with([7; 32]);
        ahead.hand_in(&mut store, Some((head, NEXT)));
        assert!(ahead.is_reaching([7; 32], NEXT));
    }

    #[test]
    fn should_not_try_again_what_could_not_be_reached() {
        let (mut store, head) = store();
        let refused = Err(Invalid("a reason"));
        for result in [Some(refused), None] {
            let (mut ahead, reached) = busy_with(head);
            if let Some(result) = result {
                reached.send(result).expect("awaited");
            }
            // Or the thread panicked.
            drop(reached);
            ahead.hand_in(&mut store, Some((head, NEXT)));
            assert!(ahead.work.is_none());
            ahead.begin(&ChainConfig::default(), &store, head, NEXT);
            assert!(ahead.work.is_none());
            // Another state is not held to that.
            ahead.begin(&ChainConfig::default(), &store, head, Slot(NEXT.0 + 1));
            assert!(ahead.work.is_some());
        }
    }

    #[test]
    fn should_reach_no_state_far_from_the_head() {
        let (store, head) = store();
        let mut ahead = ahead();
        let far = Slot(ENGINE_HEAD_WITHIN_SLOTS + 1);
        ahead.begin(&ChainConfig::default(), &store, head, far);
        assert!(ahead.work.is_none());
        ahead.begin(&ChainConfig::default(), &store, [9; 32], NEXT);
        assert!(ahead.work.is_none());
    }

    /// The chain task, woken in the second half of a slot, and again once the state is here.
    #[test]
    fn should_have_the_next_slots_state_before_the_slot_begins() {
        let mut world = World::new(7);
        let head = world.task.store.head().root;
        let next = Slot(SLOT.0 + 1);
        assert!(world.task.store.to_advance(head, next).is_some());
        world.task.step(Command::Ahead);
        assert!(world.task.ahead.is_reaching(head, next));
        let woken = (0..1_000).find_map(|_| {
            std::thread::sleep(Duration::from_millis(5));
            world.task.queue.try_recv().ok()
        });
        let woken = woken.expect("it is woken when the state is reached");
        assert!(matches!(woken, Command::Ahead));
        world.task.step(woken);
        assert!(world.task.store.to_advance(head, next).is_none());
    }

    #[test]
    fn should_not_begin_on_the_next_slots_state_early_in_a_slot() {
        let mut world = World::new(1);
        world.task.step(Command::Ahead);
        assert!(world.task.ahead.work.is_none());
    }

    fn unsigned_bid(parent: Bytes32, slot: Slot) -> SignedExecutionPayloadBid {
        let mut bid = signed_block(slot.0, parent, 0xa2, 0xa1)
            .message
            .body
            .signed_execution_payload_bid;
        bid.message.slot = slot;
        bid
    }

    #[test]
    fn should_refuse_an_unsigned_bid_at_once_while_its_state_is_on_its_way() {
        let mut world = World::new(10);
        let head = world.task.store.head().root;
        let next = Slot(SLOT.0 + 1);
        let (reached, result) = channel();
        world.task.ahead.work = Some(Work {
            root: head,
            slot: next,
            result,
        });
        let (reply, mut verdict) = oneshot::channel();
        let message = Box::new(Gossip::Bid(unsigned_bid(head, next)));
        world.task.step(Command::Gossip(message, reply));
        assert!(matches!(verdict.try_recv(), Ok(Err(_))));
        drop(reached);
    }

    #[test]
    fn should_hold_a_bid_until_its_state_is_here_and_the_chain_task_with_nothing() {
        let mut world = World::new(10);
        let head = world.task.store.head().root;
        let next = Slot(SLOT.0 + 1);
        let (reached, result) = channel();
        world.task.ahead.work = Some(Work {
            root: head,
            slot: next,
            result,
        });
        let (reply, mut verdict) = oneshot::channel();
        world.task.bids.hold(unsigned_bid(head, next), reply);
        // The task goes on with its other work.
        world.import_block();
        world.task.step(Command::Ahead);
        assert!(verdict.try_recv().is_err(), "it is not judged yet");
        reached.send(Ok(genesis(0, [0; 48]))).expect("awaited");
        world.task.step(Command::Ahead);
        assert!(matches!(verdict.try_recv(), Ok(Err(_))), "it is judged now");
    }

    #[test]
    fn should_not_wait_for_a_state_when_a_message_is_ahead_of_its_time() {
        let (reply, _answer) = oneshot::channel();
        let command = Command::Votes(Slot(4), [].into(), reply);
        assert_eq!(needed(&command, [9; 32], Slot(3)), None);
        assert_eq!(needed(&command, [9; 32], Slot(4)), Some(([9; 32], Slot(4))));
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
