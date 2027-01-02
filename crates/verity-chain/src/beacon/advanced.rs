//! States carried through the empty slots behind a block, kept to be read again.
//!
//! A block's proposal, its import and the bids for its slot all start from the same state:
//! the parent's, at the block's slot. Reaching it hashes the state once a slot, and crosses
//! an epoch at the first slot of one, which takes a second at 45,000 validators. What a
//! block leaves and how many empty slots follow decide the state, so it is kept by the two.

use std::collections::VecDeque;
use std::sync::Arc;

use verity_types::beacon::BeaconState;
use verity_types::{Bytes32, Slot};

use super::{Bls, ChainConfig, Invalid, process_slots};

/// How many states are kept: a slot has use for two, its own and the next one's, and a head
/// that changes for as many again. They are megabytes each, and a node that catches up goes
/// through a head a block.
const KEPT: usize = 4;

/// The states kept and the blocks they follow, the one kept last behind the others.
#[derive(Debug, Default)]
pub struct Advanced(VecDeque<(Bytes32, Arc<BeaconState>)>);

impl Advanced {
    /// `process_slots` of `block`, the state that `root`'s block leaves, up to `slot` —
    /// from the state kept nearest to it.
    ///
    /// # Errors
    ///
    /// What [`process_slots`] refuses.
    pub fn reach(
        &self,
        config: &ChainConfig,
        bls: &impl Bls,
        root: Bytes32,
        block: &BeaconState,
        slot: Slot,
    ) -> Result<Arc<BeaconState>, Invalid> {
        if let Some(state) = self.get(root, slot) {
            return Ok(Arc::clone(state));
        }
        let mut state = self.nearest(root, block, slot).clone();
        process_slots(config, bls, &mut state, slot)?;
        Ok(Arc::new(state))
    }

    /// Of `block` and the states kept behind it, the last that is not past `slot`.
    pub fn nearest<'a>(
        &'a self,
        root: Bytes32,
        block: &'a BeaconState,
        slot: Slot,
    ) -> &'a BeaconState {
        self.0
            .iter()
            .filter(|(of, state)| *of == root && state.slot <= slot)
            .max_by_key(|(_, state)| state.slot)
            .map_or(block, |(_, state)| state)
    }

    /// Whether the state of `root`'s block is kept at `slot`.
    pub fn holds(&self, root: Bytes32, slot: Slot) -> bool {
        self.get(root, slot).is_some()
    }

    fn get(&self, root: Bytes32, slot: Slot) -> Option<&Arc<BeaconState>> {
        self.0
            .iter()
            .find(|(of, state)| (*of, state.slot) == (root, slot))
            .map(|(_, state)| state)
    }

    /// Keeps `state`, which follows `root`'s block, and lets go of the one kept longest when
    /// there are too many.
    pub fn keep(&mut self, root: Bytes32, state: Arc<BeaconState>) {
        if self.holds(root, state.slot) {
            return;
        }
        self.0.push_back((root, state));
        if self.0.len() > KEPT {
            self.0.pop_front();
        }
    }

    /// Lets go of the states from before the slot ahead of `current`: that one is what
    /// `current`'s is reached from when it stays empty.
    pub fn prune(&mut self, current: Slot) {
        self.0.retain(|(_, state)| state.slot.0 + 1 >= current.0);
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use verity_types::beacon::SignedBeaconBlock;

    use super::super::fork_choice::tests::{add_with, state};
    use super::super::helpers::{self, SLOTS_PER_EPOCH};
    use super::super::validator::Pool;
    use super::super::validator::tests::produced;
    use super::super::{Store, check_proposer, process_slots};
    use super::*;

    /// The slot of the head, which begins an epoch.
    const HEAD_SLOT: u64 = FIRST - SLOTS_PER_EPOCH;
    /// The first slot of the next one, and of a sync-committee period: reaching it asks for
    /// an aggregate of public keys, and nothing else here does.
    const FIRST: u64 = 256 * SLOTS_PER_EPOCH;

    /// Every signature is valid but [`FORGED`].
    #[derive(Default)]
    struct Crossings(Cell<usize>);

    const FORGED: [u8; 96] = [0xff; 96];

    impl Bls for Crossings {
        fn verify(&self, _: &[u8; 48], _: &[u8; 32], signature: &[u8; 96]) -> bool {
            *signature != FORGED
        }
        fn fast_aggregate_verify(&self, _: &[[u8; 48]], _: &[u8; 32], _: &[u8; 96]) -> bool {
            true
        }
        fn aggregate_pubkeys(&self, _: &[[u8; 48]]) -> Option<[u8; 48]> {
            self.0.set(self.0.get() + 1);
            Some([0; 48])
        }
        fn aggregate_signatures(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }
    }

    /// A store whose head is at [`HEAD_SLOT`], and the head's root.
    fn store() -> (Store, Bytes32) {
        let mut anchor = state(64);
        anchor.slot = Slot(HEAD_SLOT);
        anchor.latest_block_header.slot = anchor.slot;
        let store = Store::new(anchor);
        let head = store.head().root;
        (store, head)
    }

    /// The state of `root`'s block at `slot`, reached at once.
    fn straight(store: &Store, root: Bytes32, slot: u64) -> Bytes32 {
        let mut state = store.state(&root).expect("held").clone();
        let config = ChainConfig::default();
        process_slots(&config, &Crossings::default(), &mut state, Slot(slot)).expect("empty slots");
        helpers::root(&state)
    }

    #[test]
    fn should_cross_an_epoch_once_for_a_proposal_and_its_own_import() {
        let (mut store, _) = store();
        let crossings = Crossings::default();
        store.on_tick(Slot(FIRST));
        let block = produced(&crossings, &mut store, &Pool::default(), FIRST);
        let signed = SignedBeaconBlock {
            message: block,
            signature: [0; 96],
            xmss_signature: None,
        };
        // The import compares the block's state root with the one it reaches.
        let root = store.on_block(&ChainConfig::default(), &crossings, &signed, 0);
        assert_eq!(crossings.0.get(), 1);

        // What the import builds on is as it was: the same block is valid elsewhere.
        let mut other = self::store().0;
        other.on_tick(Slot(FIRST));
        let elsewhere = other.on_block(&ChainConfig::default(), &crossings, &signed, 0);
        assert!(root.is_ok(), "{root:?}");
        assert_eq!(root, elsewhere);
    }

    /// The block of the head's proposer at `slot`.
    fn proposed(slot: u64) -> SignedBeaconBlock {
        let mut store = store().0;
        store.on_tick(Slot(slot));
        SignedBeaconBlock {
            message: produced(&Crossings::default(), &mut store, &Pool::default(), slot),
            signature: [0; 96],
            xmss_signature: None,
        }
    }

    #[test]
    fn should_reach_no_state_for_a_block_its_proposer_did_not_sign() {
        // Within the lookahead of the head's state, and past it.
        for slot in [FIRST, FIRST + 3 * SLOTS_PER_EPOCH] {
            let signed = proposed(slot);
            let mut store = store().0;
            store.on_tick(Slot(slot));
            let crossings = Crossings::default();
            let config = ChainConfig::default();

            let mut forged = signed.clone();
            forged.signature = FORGED;
            let mut nobodys = signed.clone();
            nobodys.message.proposer_index.0 = 1_000;
            for block in [forged, nobodys] {
                assert!(store.on_block(&config, &crossings, &block, 0).is_err());
            }
            assert_eq!(crossings.0.get(), 0);
            assert!(store.on_block(&config, &crossings, &signed, 0).is_ok());
            assert_eq!(crossings.0.get(), 1);
        }
    }

    #[test]
    fn should_reach_no_state_for_a_block_another_validator_signed() {
        let mut signed = proposed(FIRST);
        signed.message.proposer_index.0 = (signed.message.proposer_index.0 + 1) % 64;
        let mut store = store().0;
        store.on_tick(Slot(FIRST));
        let crossings = Crossings::default();
        let refused = store.on_block(&ChainConfig::default(), &crossings, &signed, 0);
        assert!(refused.is_err());
        assert_eq!(crossings.0.get(), 0);
    }

    #[test]
    fn should_leave_the_signature_to_the_transition_across_an_upgrade() {
        let (store, head) = store();
        let parent = store.state(&head).expect("held");
        let mut forged = proposed(FIRST);
        forged.signature = FORGED;
        let check = |config: &ChainConfig| {
            check_proposer(config, &Crossings::default(), parent, &forged).is_ok()
        };
        let upgrading = ChainConfig {
            heze_fork_epoch: FIRST / SLOTS_PER_EPOCH,
            heze_fork_version: [1; 4],
            ..ChainConfig::default()
        };
        // The signature is under the next fork, which the parent's state does not know.
        assert!(check(&upgrading));
        assert!(!check(&ChainConfig::default()));
    }

    /// Nothing was checked ahead of the transition there, so the transition has to.
    #[test]
    fn should_refuse_an_unsigned_block_across_an_upgrade() {
        let mut store = store().0;
        store.on_tick(Slot(FIRST));
        let mut forged = proposed(FIRST);
        forged.signature = FORGED;
        let upgrading = ChainConfig {
            heze_fork_epoch: FIRST / SLOTS_PER_EPOCH,
            heze_fork_version: [1; 4],
            ..ChainConfig::default()
        };
        let refused = store.on_block(&upgrading, &Crossings::default(), &forged, 0);
        let reason = Invalid("the proposer's block signature is invalid");
        assert_eq!(refused, Err(reason));
    }

    /// Epochs past the lookahead of the parent's state, and across a fork it does not know.
    #[test]
    fn should_refuse_without_a_state_who_is_not_the_proposer_once_an_epoch_was_reached() {
        let upgrading = ChainConfig {
            heze_fork_epoch: FIRST / SLOTS_PER_EPOCH,
            heze_fork_version: [1; 4],
            ..ChainConfig::default()
        };
        let late = FIRST + 3 * SLOTS_PER_EPOCH;
        for (config, slot) in [(ChainConfig::default(), late), (upgrading, FIRST)] {
            let signed = proposed(slot);
            let mut store = store().0;
            store.on_tick(Slot(slot));
            let crossings = Crossings::default();
            let head = signed.message.parent_root;
            let mut another = signed.clone();
            another.message.proposer_index.0 = (signed.message.proposer_index.0 + 1) % 64;
            let mut forged = signed.clone();
            forged.signature = FORGED;
            // As far as the parent's state tells, it may be anybody's turn.
            assert!(store.check_block(&config, &crossings, &another).is_ok());
            assert!(store.crosses_an_epoch(head, Slot(slot)));

            let mut state = store.to_advance(head, Slot(slot)).expect("held").clone();
            process_slots(&config, &crossings, &mut state, Slot(slot)).expect("empty slots");
            store.remember_proposers(&config, head, &state);
            for block in [&another, &forged] {
                assert!(store.check_block(&config, &crossings, block).is_err());
            }
            assert!(store.check_block(&config, &crossings, &signed).is_ok());
            // The state itself is not kept.
            assert!(store.crosses_an_epoch(head, Slot(slot)));
        }
    }

    #[test]
    fn should_remember_no_proposers_that_the_blocks_own_state_tells() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let mut state = store.state(&head).expect("held").clone();
        process_slots(&config, &Crossings::default(), &mut state, Slot(FIRST)).expect("empty");
        store.remember_proposers(&config, head, &state);
        assert!(!store.remembers_proposers());
    }

    #[test]
    fn should_reach_the_same_state_from_one_kept_on_the_way() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let crossings = Crossings::default();
        for slot in [FIRST, FIRST + 1, FIRST + 4] {
            let state = store
                .advanced(&config, &crossings, head, Slot(slot))
                .expect("empty slots");
            assert_eq!(state.slot, Slot(slot));
            assert_eq!(helpers::root(&*state), straight(&store, head, slot));
        }
        assert_eq!(crossings.0.get(), 1);
    }

    #[test]
    fn should_keep_the_states_of_two_branches_apart() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let other = [2; 32];
        add_with(&mut store, 2, HEAD_SLOT, head, |state| {
            state.genesis_time = 7
        });
        let slot = Slot(FIRST);
        for root in [head, other] {
            let state = store.advanced(&config, &Crossings::default(), root, slot);
            let state = state.expect("empty slots");
            assert_eq!(helpers::root(&*state), straight(&store, root, slot.0));
        }
    }

    #[test]
    fn should_keep_a_state_until_the_slot_after_its_own_is_over() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let slot = Slot(FIRST);
        store
            .advanced(&config, &Crossings::default(), head, slot)
            .expect("empty slots");
        assert!(store.to_advance(head, slot).is_none());
        // The slot stayed empty, and the next one's state is reached from there.
        store.on_tick(Slot(slot.0 + 1));
        let from = store.to_advance(head, Slot(slot.0 + 1));
        assert_eq!(from.expect("to be reached").slot, slot);
        store.on_tick(Slot(slot.0 + 2));
        let from = store.to_advance(head, Slot(slot.0 + 2));
        assert_eq!(from.expect("to be reached").slot, Slot(HEAD_SLOT));
    }

    #[test]
    fn should_keep_no_more_states_when_the_head_goes_on_changing() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let slot = Slot(HEAD_SLOT + 1);
        for root in 2..40 {
            add_with(&mut store, root, HEAD_SLOT, head, |_| {});
            let state = store.to_advance([root; 32], slot).expect("to be reached");
            let mut state = state.clone();
            process_slots(&config, &Crossings::default(), &mut state, slot).expect("empty slots");
            store.keep_advanced([root; 32], state);
        }
        let kept = (2..40).filter(|root| store.to_advance([*root; 32], slot).is_none());
        // The last ones, which the head is among.
        assert_eq!(kept.collect::<Vec<_>>(), [36, 37, 38, 39]);
    }

    /// The next slot's state is kept already when the block of this one comes.
    #[test]
    fn should_take_a_late_block_when_a_later_state_is_kept() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let crossings = Crossings::default();
        store.on_tick(Slot(FIRST));
        store
            .advanced(&config, &crossings, head, Slot(FIRST + 1))
            .expect("empty slots");

        let late = proposed(FIRST);
        let root = store.on_block(&config, &crossings, &late, 0);
        let root = root.expect("the store takes it");
        // And the slot after builds on it, not on the state kept before.
        store.on_tick(Slot(FIRST + 1));
        let next = store.advanced(&config, &crossings, root, Slot(FIRST + 1));
        let next = helpers::root(&*next.expect("empty slots"));
        assert_eq!(next, straight(&store, root, FIRST + 1));
    }

    #[test]
    fn should_refuse_a_slot_that_is_not_past_the_block() {
        let (mut store, head) = store();
        let config = ChainConfig::default();
        let refused = store.advanced(&config, &Crossings::default(), head, Slot(HEAD_SLOT));
        assert!(refused.is_err());
        let unknown = store.advanced(&config, &Crossings::default(), [9; 32], Slot(FIRST));
        assert!(unknown.is_err());
    }
}
