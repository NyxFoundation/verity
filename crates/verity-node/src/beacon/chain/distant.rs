//! Blocks that build on a state an epoch away.
//!
//! Crossing an epoch takes a second at 45,000 validators, and a block may ask for more than
//! one: nothing but a silent chain makes an honest one do that, and any validator can sign
//! one that does. So the chain task does not do that work for a block. The block is checked as
//! far as the states held go and then waits, while its state is reached on another thread, one
//! at a time. The first block of an epoch does not wait as a rule: its state is there already
//! ([`super::ahead`]).
//!
//! Once an epoch was reached from a block, its proposers are known
//! ([`Store::remember_proposers`]), and a block of anybody else is refused at once. So a
//! validator that is not the proposer has one state reached for a parent and an epoch, and not
//! one for each block it signs.
//!
//! When a state cannot be reached, the blocks that wait for it are refused, and that is the end
//! of it: one that is given again has its state tried again. Every block of the chain may come
//! after that one.

use verity_types::beacon::BeaconState;

use super::*;

/// How many blocks from gossip are held. One may be megabytes.
const HELD_BLOCKS: usize = 16;

/// The state a block builds on could not be reached.
const UNREACHED: Invalid = Invalid("the state the block builds on could not be reached");

/// A block that waits for its state.
struct Held {
    block: Box<SignedBeaconBlock>,
    gossiped: bool,
    /// How far into its slot it came.
    elapsed: u64,
    reply: Reply<Bytes32>,
}

impl Held {
    /// What its state follows, and the slot it is at.
    const fn builds_on(&self) -> (Bytes32, Slot) {
        (self.block.message.parent_root, self.block.message.slot)
    }
}

/// The blocks that wait for a state, in the order they came, and the state on its way.
pub(super) struct Distant {
    held: Vec<Held>,
    reaching: ahead::Ahead,
}

impl Distant {
    pub(super) const fn new(reaching: ahead::Ahead) -> Self {
        Self {
            held: Vec::new(),
            reaching,
        }
    }

    /// Why a block from gossip is not held: it has to leave room for others. `is_signed` says
    /// that it is the validator's it names, which then has one held at a time.
    fn refuses(&self, block: &SignedBeaconBlock, is_signed: bool) -> Option<Invalid> {
        let others = || self.held.iter().filter(|held| held.gossiped);
        let proposer = block.message.proposer_index;
        if others().any(|held| *held.block == *block) {
            return Some(SEEN);
        }
        let has_one = others().any(|held| held.block.message.proposer_index == proposer);
        let full = others().count() >= HELD_BLOCKS;
        (full || (is_signed && has_one)).then_some(BUSY)
    }
}

impl ChainTask {
    /// Takes a block in, at once unless its state is an epoch away.
    pub(super) fn on_block(
        &mut self,
        block: Box<SignedBeaconBlock>,
        gossiped: bool,
        reply: Reply<Bytes32>,
    ) {
        let elapsed = self.clock.elapsed_in(block.message.slot);
        let held = Held {
            block,
            gossiped,
            elapsed,
            reply,
        };
        let (parent, slot) = held.builds_on();
        if !self.store.crosses_an_epoch(parent, slot)
            || self.store.contains(&helpers::root(&held.block.message))
        {
            return self.import(held);
        }
        match self.refuses_to_hold(&held) {
            Some(reason) => drop(held.reply.send(Err(reason))),
            None => self.distant.held.push(held),
        }
        self.reach_distant();
    }

    fn refuses_to_hold(&self, held: &Held) -> Option<Invalid> {
        let (config, block) = (&self.config, &held.block);
        if let Err(reason) = self.store.check_block(config, &BlstVerifier, block) {
            return Some(reason);
        }
        // What this node asked for always has a place.
        if !held.gossiped {
            return None;
        }
        let (parent, slot) = held.builds_on();
        let parent = self.store.state(&parent);
        let is_signed =
            parent.is_some_and(|state| !config.upgrades_by(state, helpers::epoch_at(slot)));
        self.distant.refuses(block, is_signed)
    }

    /// Takes in the blocks whose state is here. `changed` says that a state was handed in which
    /// one may have waited for.
    pub(super) fn release_blocks(&mut self, changed: bool) {
        let reached = self.distant.reaching.take(false);
        if reached.is_none() && !changed {
            return;
        }
        if let Some((root, Some(state))) = reached {
            self.take_reached(root, state);
        }
        for held in core::mem::take(&mut self.distant.held) {
            let (parent, slot) = held.builds_on();
            let (config, bls) = (&self.config, &BlstVerifier);
            if let Err(reason) = self.store.check_block(config, bls, &held.block) {
                let _ = held.reply.send(Err(reason));
            } else if !self.store.crosses_an_epoch(parent, slot) {
                self.import(held);
                self.stale = Some(After::Publish);
            } else if self.distant.reaching.has_failed(parent, slot) {
                let _ = held.reply.send(Err(UNREACHED));
            } else {
                self.distant.held.push(held);
            }
        }
        self.distant.reaching.forget_failure();
        self.reach_distant();
    }

    /// Notes what `state`, which follows `root`'s block, says of its epoch's proposers, and
    /// keeps it if a block that waits for it is theirs. A few states are kept in all, and this
    /// one is in the way of the head's otherwise.
    fn take_reached(&mut self, root: Bytes32, state: BeaconState) {
        self.store.remember_proposers(&self.config, root, &state);
        let (config, bls) = (&self.config, &BlstVerifier);
        let wanted = self.distant.held.iter().any(|held| {
            held.builds_on() == (root, state.slot)
                && self.store.check_block(config, bls, &held.block).is_ok()
        });
        if wanted {
            self.store.keep_advanced(root, state);
        }
    }

    /// Begins on the state of a block that waits. What cannot be begun on is refused here:
    /// nothing would come back to it.
    fn reach_distant(&mut self) {
        while let Some((root, slot)) = self.next_distant() {
            let reaching = &mut self.distant.reaching;
            reaching.reach(&self.config, &self.store, root, slot);
            if !reaching.has_failed(root, slot) {
                return;
            }
            reaching.forget_failure();
            let unreached = |held: &mut Held| held.builds_on() == (root, slot);
            for held in self.distant.held.extract_if(.., unreached) {
                let _ = held.reply.send(Err(UNREACHED));
            }
        }
    }

    /// The state to reach next, by block and slot: one on the head first, since that is where a
    /// chain goes on.
    fn next_distant(&self) -> Option<(Bytes32, Slot)> {
        let head = self.publish.borrow().head.root;
        let waiting = || {
            self.distant
                .held
                .iter()
                .map(Held::builds_on)
                .filter(|(root, slot)| !self.ahead.is_reaching(*root, *slot))
        };
        let next = waiting().find(|(root, _)| *root == head);
        next.or_else(|| waiting().next())
    }

    fn import(&mut self, held: Held) {
        let Held {
            block,
            gossiped,
            elapsed,
            reply,
        } = held;
        let known = self.store.len();
        let mut result = self
            .store
            .on_block(&self.config, &BlstVerifier, &block, elapsed);
        let imported = result.ok().filter(|_| self.store.len() != known);
        if let Ok(root) = result {
            let new = self.store.len() != known;
            // One block per proposer and slot is passed on: a second is an
            // equivocation, which fork choice still has to know of.
            let first = self
                .seen
                .first_block(block.message.slot, block.message.proposer_index.0);
            if gossiped && !(new && first) {
                result = Err(SEEN);
            }
            if new {
                self.imported(&block);
                self.blocks.insert(root, Arc::from(block));
            }
        }
        let _ = reply.send(result);
        // After the answer: the block is passed on without waiting for its payload.
        if let Some(root) = imported {
            self.judge_early(&root);
            self.judge_early_columns(&root);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::world::{genesis_time, key, propose, silent_chain};
    use super::*;

    /// Two epochs and more behind the anchor: whose turn it is there, its state does not say.
    const SLOT: Slot = Slot(70);

    /// A chain task in [`SLOT`] that has seen nothing since the anchor, and the block of the
    /// slot's proposer.
    struct Chain {
        _handle: ChainHandle,
        task: ChainTask,
        anchor: Bytes32,
        proposal: SignedBeaconBlock,
    }

    impl Chain {
        fn new() -> Self {
            let genesis_time = genesis_time(SLOT);
            // Made by another node: this one has reached no state for it.
            let (_, mut elsewhere) = silent_chain(genesis_time, SLOT);
            let proposal = propose(&mut elsewhere, &key(), SLOT).0;
            let (handle, task) = silent_chain(genesis_time, SLOT);
            Self {
                _handle: handle,
                anchor: task.store.head().root,
                task,
                proposal,
            }
        }

        /// The proposal with another proposer and graffiti, signed by the one it names.
        fn forged(&self, proposer: u64, graffiti: u8) -> SignedBeaconBlock {
            let mut block = self.proposal.clone();
            block.message.proposer_index.0 = proposer;
            block.message.body.graffiti = [graffiti; 32];
            let state = self.task.store.state(&self.anchor).expect("held");
            let (signing, epoch) = (validator::Signing::of(state), helpers::epoch_at(SLOT));
            let root = signing.root(helpers::DOMAIN_BEACON_PROPOSER, epoch, &block.message);
            block.signature = key().sign(&root);
            block
        }

        /// A validator whose turn [`SLOT`] is not.
        fn somebody_else(&self) -> u64 {
            (self.proposal.message.proposer_index.0 + 1) % 64
        }

        fn give(&mut self, block: &SignedBeaconBlock, gossiped: bool) -> Answer {
            let (reply, answer) = oneshot::channel();
            let block = Box::new(block.clone());
            self.task.step(Command::Block(block, gossiped, reply));
            answer
        }

        /// Lets the task work until the block is answered.
        fn wait_for(&mut self, mut answer: Answer) -> Result<Bytes32, Invalid> {
            for _ in 0..4_000 {
                if let Ok(answer) = answer.try_recv() {
                    return answer;
                }
                match self.task.queue.try_recv() {
                    Ok(command) => self.task.step(command),
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            panic!("no answer");
        }

        fn is_reached(&self) -> bool {
            !self.task.store.crosses_an_epoch(self.anchor, SLOT)
        }
    }

    type Answer = oneshot::Receiver<Result<Bytes32, Invalid>>;

    const NOT_THE_PROPOSER: Invalid = Invalid("the block's proposer is not the slot's proposer");

    #[test]
    fn should_take_a_block_epochs_behind_its_parent_once_its_state_is_reached_elsewhere() {
        let mut chain = Chain::new();
        let mut answer = chain.give(&chain.proposal.clone(), true);
        assert!(answer.try_recv().is_err(), "it is not answered yet");
        assert!(
            !chain.is_reached(),
            "and the chain task did not do the work"
        );
        let root = helpers::root(&chain.proposal.message);
        assert_eq!(chain.wait_for(answer), Ok(root));
        assert_eq!(chain.task.publish.borrow().head.root, root);
    }

    #[test]
    fn should_reach_one_state_for_all_the_blocks_of_validators_whose_turn_it_is_not() {
        let mut chain = Chain::new();
        let forged = chain.forged(chain.somebody_else(), 1);
        let answer = chain.give(&forged, true);
        assert_eq!(chain.wait_for(answer), Err(NOT_THE_PROPOSER));
        // The state is in nobody's way, and what it said of the epoch is known.
        assert!(!chain.is_reached());
        for graffiti in 2..10 {
            let forged = chain.forged(chain.somebody_else(), graffiti);
            let answer = chain.give(&forged, true).try_recv();
            assert_eq!(answer, Ok(Err(NOT_THE_PROPOSER)), "at once");
        }
        assert!(chain.task.distant.held.is_empty());
        // And the proposer's own block is taken.
        let answer = chain.give(&chain.proposal.clone(), true);
        assert!(chain.wait_for(answer).is_ok());
    }

    /// As the first block of an epoch finds it.
    #[test]
    fn should_take_a_block_at_once_when_its_state_is_there() {
        let mut chain = Chain::new();
        let (config, store) = (&chain.task.config, &mut chain.task.store);
        let state = store.advanced(config, &BlstVerifier, chain.anchor, SLOT);
        state.expect("empty slots");
        let answer = chain.give(&chain.proposal.clone(), true).try_recv();
        assert!(matches!(answer, Ok(Ok(_))), "{answer:?}");
    }

    #[test]
    fn should_wait_for_the_state_that_is_on_its_way_for_the_head() {
        let mut chain = Chain::new();
        let (reached, ahead) = ahead::Ahead::stuck(chain.anchor, SLOT);
        chain.task.ahead = ahead;
        let mut answer = chain.give(&chain.proposal.clone(), true);
        assert!(answer.try_recv().is_err());
        assert!(!chain.task.distant.reaching.is_busy(), "once is enough");
        let mut state = chain.task.store.state(&chain.anchor).expect("held").clone();
        process_slots(&chain.task.config, &BlstVerifier, &mut state, SLOT).expect("empty slots");
        reached.send(Ok(state)).expect("awaited");
        chain.task.step(Command::Ahead);
        assert!(matches!(answer.try_recv(), Ok(Ok(_))));
    }

    #[test]
    fn should_refuse_at_once_a_block_nobody_signed() {
        let mut chain = Chain::new();
        let mut unsigned = chain.proposal.clone();
        unsigned.signature = [0xff; 96];
        assert!(matches!(chain.give(&unsigned, true).try_recv(), Ok(Err(_))));
        assert!(chain.task.distant.held.is_empty());
    }

    #[test]
    fn should_hold_one_block_a_validator_and_leave_room_for_the_others() {
        let mut chain = Chain::new();
        // Nothing comes of the work, so that nothing is released.
        let (_never, reaching) = ahead::Ahead::stuck(chain.anchor, SLOT);
        chain.task.distant.reaching = reaching;
        let forged = |proposer, graffiti| chain.forged(proposer, graffiti);
        let by_many: Vec<_> = (0..20).map(|proposer| forged(proposer, 1)).collect();
        let (again, another) = (by_many[0].clone(), forged(0, 2));

        let mut answers: Vec<_> = by_many
            .iter()
            .map(|block| chain.give(block, true))
            .collect();
        assert_eq!(chain.task.distant.held.len(), HELD_BLOCKS);
        for answer in &mut answers[HELD_BLOCKS..] {
            assert_eq!(answer.try_recv(), Ok(Err(BUSY)));
        }
        assert_eq!(chain.give(&again, true).try_recv(), Ok(Err(SEEN)));
        chain.task.distant.held.truncate(1);
        assert_eq!(chain.give(&another, true).try_recv(), Ok(Err(BUSY)));
        // What the node asked a peer for has a place whatever else is held.
        chain.give(&another, false);
        assert_eq!(chain.task.distant.held.len(), 2);
    }

    #[test]
    fn should_answer_a_block_whose_state_cannot_be_reached() {
        let mut chain = Chain::new();
        let (never, reaching) = ahead::Ahead::stuck(chain.anchor, SLOT);
        chain.task.distant.reaching = reaching;
        let answer = chain.give(&chain.proposal.clone(), true);
        // As a thread that panicked does.
        drop(never);
        assert_eq!(chain.wait_for_after_a_wake(answer), Err(UNREACHED));
    }

    #[test]
    fn should_try_again_when_a_block_comes_back_after_its_state_was_not_reached() {
        let mut chain = Chain::new();
        // A thread that panics drops what it was given, and that alone wakes the task.
        let panics = |work| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                drop(work);
            });
            Ok(())
        };
        let refused = |_| Err(std::io::Error::other("no thread"));
        for spawn in [panics, refused, panics] {
            chain.task.distant.reaching.spawn_with(spawn);
            let answer = chain.give(&chain.proposal.clone(), true);
            assert_eq!(chain.wait_for(answer), Err(UNREACHED));
            assert!(chain.task.distant.held.is_empty());
        }
        chain.task.distant.reaching.spawn_with(ahead::on_a_thread);
        let answer = chain.give(&chain.proposal.clone(), true);
        assert!(chain.wait_for(answer).is_ok());
    }

    #[test]
    fn should_refuse_at_once_every_block_that_waits_when_no_thread_can_be_begun() {
        let (mut chain, [first, second]) = chain_with(SLOT, [SLOT, Slot(40)]);
        // One waits behind the other, whose thread is the last there is.
        let (never, mut reaching) = ahead::Ahead::stuck(chain.anchor, SLOT);
        reaching.spawn_with(|_| Err(std::io::Error::other("no thread")));
        chain.task.distant.reaching = reaching;
        let mut answers = [&first, &second].map(|block| chain.give(block, true));
        drop(never);
        chain.task.step(Command::Ahead);
        for answer in &mut answers {
            assert_eq!(answer.try_recv(), Ok(Err(UNREACHED)));
        }
    }

    /// A task in `now` and blocks for `slots`, all on the anchor and made by another node.
    fn chain_with(now: Slot, slots: [Slot; 2]) -> (Chain, [SignedBeaconBlock; 2]) {
        let genesis_time = genesis_time(now);
        let (_, mut elsewhere) = silent_chain(genesis_time, now);
        let blocks = slots.map(|slot| propose(&mut elsewhere, &key(), slot).0);
        let (handle, task) = silent_chain(genesis_time, now);
        let chain = Chain {
            _handle: handle,
            anchor: task.store.head().root,
            task,
            proposal: blocks[0].clone(),
        };
        (chain, blocks)
    }

    #[test]
    fn should_reach_the_state_of_the_next_block_when_one_is_through() {
        let (mut chain, [first, second]) = chain_with(SLOT, [SLOT, Slot(40)]);
        let answers = [chain.give(&first, true), chain.give(&second, true)];
        for answer in answers {
            assert!(chain.wait_for(answer).is_ok());
        }
    }

    #[test]
    fn should_not_take_the_proposers_of_one_epoch_for_those_of_another() {
        let (mut chain, blocks) = chain_with(Slot(110), [SLOT, Slot(109)]);
        for block in blocks {
            let answer = chain.give(&block, true);
            assert!(chain.wait_for(answer).is_ok());
        }
    }

    impl Chain {
        fn wait_for_after_a_wake(&mut self, answer: Answer) -> Result<Bytes32, Invalid> {
            self.task.step(Command::Ahead);
            self.wait_for(answer)
        }
    }
}
