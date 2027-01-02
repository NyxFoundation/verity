//! The beacon state's root, with the trees of its validators and balances kept between calls.
//!
//! Those two lists are nearly all of a state's hashing and little of them changes from one
//! root to the next. What changed is found by comparing encodings with those of the last
//! state hashed, so nothing that edits a state has to say so and no edit can be missed.
//! The other fields are hashed whole.
//!
//! One pair of trees is kept for the process, not one per state: the states a node hashes
//! follow one another. A state that resembles the last one little costs about a full root.

use std::sync::{Mutex, TryLockError};

use verity_ssz_sys::{
    Error, GLOAS_STATE, HEZE_STATE, ProgressiveTree, RUNTIME, Schema, StateField, StateFields,
    hash_nodes, mix_in_length, root_of_encoding, schemas, validate,
};

use super::DeclaredFork;
use crate::primitives::Bytes32;

const CHUNK: usize = 32;

/// The root of the state `bytes` encode, `None` when they are no encoding under `schema`.
pub(super) fn root(schema: &Schema, fork: DeclaredFork, bytes: &[u8]) -> Option<Bytes32> {
    static KEPT: Mutex<Trees> = Mutex::new(Trees::new());
    let root = match KEPT.try_lock() {
        Ok(mut kept) => kept.root(schema, fork, bytes),
        // A thread that panicked may have left a tree half updated.
        Err(TryLockError::Poisoned(poisoned)) => {
            let mut kept = poisoned.into_inner();
            *kept = Trees::new();
            KEPT.clear_poison();
            kept.root(schema, fork, bytes)
        }
        // Another state is being hashed; waiting for it gains nothing.
        Err(TryLockError::WouldBlock) => root_of_encoding(schema, bytes),
    };
    root.ok()
}

/// The kept trees.
struct Trees {
    validators: Kept,
    balances: Kept,
}

impl Trees {
    const fn new() -> Self {
        Self {
            validators: Kept::new(Items::Validators),
            balances: Kept::new(Items::Balances),
        }
    }

    fn root(
        &mut self,
        schema: &Schema,
        fork: DeclaredFork,
        bytes: &[u8],
    ) -> Result<Bytes32, Error> {
        // `field` says where a field is only in bytes that were validated.
        validate(schema, bytes)?;
        let layout: &StateFields = match fork {
            DeclaredFork::Gloas => &GLOAS_STATE,
            DeclaredFork::Heze => &HEZE_STATE,
        };
        // A field the fork does not have keeps its leaf, of zeros.
        let mut leaves = Vec::new();
        for (k, field) in (0..).zip(layout.fields) {
            let encoding = &bytes[(schema.field)(bytes, k)];
            let root = match field {
                StateField::Whole(declaration) => root_of_encoding(declaration, encoding)?,
                StateField::Validators => self.validators.root(encoding)?,
                StateField::Balances => self.balances.root(encoding)?,
            };
            let leaf = index((schema.field_leaf)(k).ok_or(Error::Invalid)?)?;
            if leaves.len() <= leaf {
                leaves.resize(leaf + 1, [0; CHUNK]);
            }
            leaves[leaf] = root;
        }
        let fields = ProgressiveTree::new(leaves.as_flattened())?.root()?;
        let mut root = [0; CHUNK];
        hash_nodes([fields, layout.active_fields].as_flattened(), &mut root)?;
        Ok(root)
    }
}

/// The lists that are kept.
#[derive(Clone, Copy)]
enum Items {
    Validators,
    Balances,
}

impl Items {
    /// The length of an element's encoding.
    const fn size(self) -> usize {
        match self {
            Self::Validators => 121,
            Self::Balances => 8,
        }
    }

    /// The leaf that element `item` is in, by the generated function.
    fn leaf(self, item: usize) -> Result<usize, Error> {
        let of = match self {
            Self::Validators => RUNTIME.item_leaf.other,
            Self::Balances => RUNTIME.item_leaf.u64,
        };
        index(of(item as u64))
    }

    /// The content of leaf `leaf` of the list `encoding`.
    fn chunk(self, encoding: &[u8], leaf: usize) -> Result<Bytes32, Error> {
        match self {
            Self::Validators => {
                let size = self.size();
                root_of_encoding(&schemas::State_validator, &encoding[leaf * size..][..size])
            }
            Self::Balances => {
                let packed = encoding[leaf * CHUNK..].chunks(CHUNK).next();
                let packed = packed.ok_or(Error::Invalid)?;
                let mut chunk = [0; CHUNK];
                chunk[..packed.len()].copy_from_slice(packed);
                Ok(chunk)
            }
        }
    }
}

/// A list's tree, and the encoding of the list it is the tree of.
struct Kept {
    items: Items,
    /// Empty beside a `None`.
    encoding: Vec<u8>,
    tree: Option<ProgressiveTree>,
}

impl Kept {
    const fn new(items: Items) -> Self {
        Self {
            items,
            encoding: Vec::new(),
            tree: None,
        }
    }

    /// The root of the list `encoding`, whose tree is then the one kept.
    fn root(&mut self, encoding: &[u8]) -> Result<Bytes32, Error> {
        // Out of `self` until it is whole again: an error on the way leaves none.
        let kept = self.tree.take();
        let mut tree = match kept {
            // No list of a state loses elements from one block to the next.
            Some(tree) if encoding.len() >= self.encoding.len() => self.update(tree, encoding)?,
            _ => self.build(encoding)?,
        };
        let length = encoding.len() / self.items.size();
        let root = mix_in_length(&tree.root()?, length as u64)?;
        self.encoding.clear();
        self.encoding.extend_from_slice(encoding);
        self.tree = Some(tree);
        Ok(root)
    }

    fn build(&self, encoding: &[u8]) -> Result<ProgressiveTree, Error> {
        let length = encoding.len() / self.items.size();
        let leaves = match length.checked_sub(1) {
            Some(last) => self.items.leaf(last)? + 1,
            None => 0,
        };
        let chunks = (0..leaves)
            .map(|leaf| self.items.chunk(encoding, leaf))
            .collect::<Result<Vec<_>, _>>()?;
        ProgressiveTree::new(chunks.as_flattened())
    }

    /// `tree`, of the kept encoding, as that of `encoding`, which is no shorter.
    fn update(&self, mut tree: ProgressiveTree, encoding: &[u8]) -> Result<ProgressiveTree, Error> {
        let size = self.items.size();
        let mut kept = self.encoding.chunks_exact(size);
        let mut written = None;
        for (item, element) in encoding.chunks_exact(size).enumerate() {
            if kept.next() == Some(element) {
                continue;
            }
            let leaf = self.items.leaf(item)?;
            // Elements that share a leaf follow one another.
            if written == Some(leaf) {
                continue;
            }
            written = Some(leaf);
            let chunk = self.items.chunk(encoding, leaf)?;
            if (leaf as u64) < tree.len() {
                tree.set(leaf as u64, &chunk)?;
            } else {
                tree.push(&chunk)?;
            }
        }
        Ok(tree)
    }
}

fn index(leaf: u64) -> Result<usize, Error> {
    usize::try_from(leaf).map_err(|_| Error::Overflow)
}

#[cfg(test)]
mod tests {
    use libssz::{SszDecode, SszEncode};
    use libssz_merkle::{HashTreeRoot, Sha2Hasher};
    use libssz_types::{ProgressiveList, SszBitvector, SszList};

    use super::super::BeaconSsz;
    use super::*;
    use crate::beacon::{
        BeaconBlockHeader, BeaconState, Checkpoint, Eth1Data, ExecutionPayloadBid, Fork,
        SyncCommittee, Validator,
    };
    use crate::{Slot, ValidatorIndex};

    /// xorshift64*: the same updates in every run.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, bound: usize) -> usize {
            usize::try_from(self.next() % bound as u64).expect("below a usize")
        }

        fn validator(&mut self) -> Validator {
            let mut bytes = [0; 121];
            for byte in &mut bytes {
                *byte = self.next().to_le_bytes()[7];
            }
            bytes[88] &= 1;
            Validator::from_ssz_bytes(&bytes).expect("a validator")
        }
    }

    fn vector<T: Clone, V: TryFrom<Vec<T>>>(value: T, length: usize) -> V {
        V::try_from(vec![value; length])
            .ok()
            .expect("the length is the type's")
    }

    /// A state with nothing in it.
    fn empty(fork: DeclaredFork) -> BeaconState {
        let heze = fork == DeclaredFork::Heze;
        let committee = || SyncCommittee {
            pubkeys: vector([0u8; 48], 512),
            aggregate_pubkey: [0u8; 48],
        };
        BeaconState {
            validator_pq_registrations: heze.then(ProgressiveList::new),
            builder_pq_registrations: heze.then(ProgressiveList::new),
            genesis_time: 0,
            genesis_validators_root: [0u8; 32],
            slot: Slot(0),
            fork: Fork::default(),
            latest_block_header: BeaconBlockHeader::default(),
            block_roots: vector([0u8; 32], 8192),
            state_roots: vector([0u8; 32], 8192),
            historical_roots: SszList::new(),
            eth1_data: Eth1Data::default(),
            eth1_data_votes: SszList::new(),
            eth1_deposit_index: 0,
            validators: ProgressiveList::new(),
            balances: ProgressiveList::new(),
            randao_mixes: vector([0u8; 32], 65_536),
            slashings: vector(0u64, 8192),
            previous_epoch_participation: ProgressiveList::new(),
            current_epoch_participation: ProgressiveList::new(),
            justification_bits: SszBitvector::new(),
            previous_justified_checkpoint: Checkpoint::default(),
            current_justified_checkpoint: Checkpoint::default(),
            finalized_checkpoint: Checkpoint::default(),
            inactivity_scores: ProgressiveList::new(),
            current_sync_committee: committee(),
            next_sync_committee: committee(),
            latest_block_hash: [0u8; 32],
            next_withdrawal_index: 0,
            next_withdrawal_validator_index: ValidatorIndex(0),
            historical_summaries: SszList::new(),
            deposit_requests_start_index: 0,
            deposit_balance_to_consume: 0,
            exit_balance_to_consume: 0,
            earliest_exit_epoch: 0,
            consolidation_balance_to_consume: 0,
            earliest_consolidation_epoch: 0,
            pending_deposits: ProgressiveList::new(),
            pending_partial_withdrawals: ProgressiveList::new(),
            pending_consolidations: ProgressiveList::new(),
            proposer_lookahead: vector(ValidatorIndex(0), 64),
            builders: ProgressiveList::new(),
            next_withdrawal_builder_index: 0,
            execution_payload_availability: SszBitvector::new(),
            builder_pending_payments: vector(Default::default(), 64),
            builder_pending_withdrawals: ProgressiveList::new(),
            latest_execution_payload_bid: ExecutionPayloadBid {
                parent_block_hash: [0u8; 32],
                parent_block_root: [0u8; 32],
                block_hash: [0xe0; 32],
                prev_randao: [0u8; 32],
                fee_recipient: [0u8; 20],
                gas_limit: 0,
                builder_index: 0,
                slot: Slot(0),
                value: 0,
                execution_payment: 0,
                blob_kzg_commitments: Default::default(),
                execution_requests_root: [0u8; 32],
            },
            payload_expected_withdrawals: Default::default(),
            ptc_window: vector(vector(ValidatorIndex(0), 512), 96),
        }
    }

    fn vec_of<T: Clone>(list: &ProgressiveList<T>) -> Vec<T> {
        list.clone().into_inner()
    }

    /// One round of random changes to the two lists and to a field beside them.
    fn change(state: &mut BeaconState, random: &mut Random) {
        let mut validators = vec_of(&state.validators);
        let mut balances = vec_of(&state.balances);
        match random.below(12) {
            // An epoch's rewards: every balance.
            0 => balances.iter_mut().for_each(|b| *b = b.wrapping_add(1)),
            // Nothing.
            1 => {}
            // Another state altogether, shorter or longer.
            2 => {
                let length = random.below(400);
                validators = (0..length).map(|_| random.validator()).collect();
                balances = (0..length).map(|_| random.next()).collect();
            }
            // Deposits, one or enough to outgrow the tree.
            3..=6 => {
                for _ in 0..[1, 2, 5, 90][random.below(4)] {
                    validators.push(random.validator());
                    balances.push(random.next());
                }
            }
            _ => {
                for _ in 0..random.below(8) {
                    if validators.is_empty() {
                        break;
                    }
                    let at = random.below(validators.len());
                    balances[at] = random.next();
                    let at = random.below(validators.len());
                    if random.below(2) == 0 {
                        validators[at] = random.validator();
                    } else {
                        validators[at].effective_balance ^= 1;
                    }
                }
            }
        }
        state.validators = validators.into();
        state.balances = balances.into();
        state.slot.0 += 1;
    }

    fn random_updates(fork: DeclaredFork, seed: u64) {
        let mut random = Random(seed);
        let mut state = empty(fork);
        let mut trees = Trees::new();
        for round in 0..120 {
            let schema = state.declaration().expect("a declaration");
            let bytes = state.to_ssz();
            let kept = trees.root(schema, fork, &bytes).expect("a root");
            assert_eq!(Ok(kept), root_of_encoding(schema, &bytes), "round {round}");
            // libssz is slower: it confirms some.
            if round % 10 == 0 {
                assert_eq!(kept, state.hash_tree_root(&Sha2Hasher), "round {round}");
            }
            change(&mut state, &mut random);
        }
    }

    #[test]
    fn should_give_the_full_root_after_random_updates_of_a_gloas_state() {
        random_updates(DeclaredFork::Gloas, 0x9E37_79B9_7F4A_7C15);
    }

    #[test]
    fn should_give_the_full_root_after_random_updates_of_a_heze_state() {
        random_updates(DeclaredFork::Heze, 0xD1B5_4A32_D192_ED03);
    }
}
