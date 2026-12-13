//! `hash_tree_root` of a `BeaconState`, kept from one call to the next.
//!
//! asm-ssz lays out and hashes a whole value on every call. A state of a million validators
//! is hashed at every slot, and between two calls little of it changes. This module keeps
//! the Merkle tree of the state's large fields and the root of every other field, compares
//! the state it is given with the one it hashed last, and hashes again only what differs.
//!
//! The roots are asm-ssz's: every element of a list of containers (a `Validator`) and every
//! small field is hashed by [`ssz::hash_tree_root`]; this module only combines 32-byte chunks
//! into the trees SSZ defines (`merkleize`, EIP-7916's `merkleize_progressive`, the length
//! and active-fields mix-ins), with SHA-256 from asm-crypto. What is kept is compared with
//! the state, not trusted to have been told of changes, so the root never depends on which
//! states were hashed before or in which order. `tests` holds the root equal to asm-ssz's
//! whole computation over states changed field by field.

use std::sync::{LazyLock, Mutex};

use verity_types::{
    heze,
    ssz::{self, Ssz, TypeDef},
};

use crate::error::Result;

type Chunk = [u8; 32];

fn hash_pair(left: &Chunk, right: &Chunk) -> Chunk {
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(left);
    both[32..].copy_from_slice(right);
    verity_crypto::hash(&both)
}

/// The roots of all-zero subtrees: entry `d` has depth `d`.
static ZERO_HASHES: LazyLock<Vec<Chunk>> = LazyLock::new(|| {
    let mut zeros = vec![[0u8; 32]];
    for depth in 1..=64 {
        let below = zeros[depth - 1];
        zeros.push(hash_pair(&below, &below));
    }
    zeros
});

fn mix_in(root: &Chunk, word: u64) -> Chunk {
    let mut chunk = [0u8; 32];
    chunk[..8].copy_from_slice(&word.to_le_bytes());
    hash_pair(root, &chunk)
}

/// A binary Merkle tree of fixed depth over its leaves, padded with zero chunks: `merkleize`
/// with a limit of `2^depth` chunks. Levels hold only the nodes over leaves that exist.
#[derive(Clone, Debug)]
struct Tree {
    depth: usize,
    /// `levels[0]` the leaves, `levels[depth]` the root (when there is a leaf).
    levels: Vec<Vec<Chunk>>,
    /// Leaves set since the last root, by index.
    dirty: Vec<usize>,
    /// Whether every node must be computed again.
    rebuild: bool,
}

impl Tree {
    fn new(depth: usize) -> Self {
        Self {
            depth,
            levels: vec![Vec::new(); depth + 1],
            dirty: Vec::new(),
            rebuild: false,
        }
    }

    fn len(&self) -> usize {
        self.levels[0].len()
    }

    fn resize(&mut self, len: usize) {
        let old = self.len();
        if len < old {
            self.levels[0].truncate(len);
            self.rebuild = true;
        } else if len > old {
            self.levels[0].resize(len, [0; 32]);
            self.dirty.extend(old..len);
        }
    }

    fn set(&mut self, index: usize, chunk: Chunk) {
        if self.levels[0][index] != chunk {
            self.levels[0][index] = chunk;
            self.dirty.push(index);
        }
    }

    fn root(&mut self) -> Chunk {
        if self.len() == 0 {
            self.dirty.clear();
            self.rebuild = false;
            for level in &mut self.levels[1..] {
                level.clear();
            }
            return ZERO_HASHES[self.depth];
        }
        if self.rebuild {
            for level in 1..=self.depth {
                let below = self.levels[level - 1].len();
                self.levels[level].resize(below.div_ceil(2), [0; 32]);
                for index in 0..below.div_ceil(2) {
                    self.levels[level][index] = self.node(level, index);
                }
            }
        } else if !self.dirty.is_empty() {
            let mut dirty = std::mem::take(&mut self.dirty);
            dirty.sort_unstable();
            dirty.dedup();
            for level in 1..=self.depth {
                let below = self.levels[level - 1].len();
                self.levels[level].resize(below.div_ceil(2), [0; 32]);
                for index in &mut dirty {
                    *index /= 2;
                }
                dirty.dedup();
                for index in &dirty {
                    self.levels[level][*index] = self.node(level, *index);
                }
            }
        }
        self.dirty.clear();
        self.rebuild = false;
        self.levels[self.depth][0]
    }

    /// The node at `index` of `level`, from the two below it.
    fn node(&self, level: usize, index: usize) -> Chunk {
        let below = &self.levels[level - 1];
        let zero = &ZERO_HASHES[level - 1];
        let left = below.get(2 * index).unwrap_or(zero);
        let right = below.get(2 * index + 1).unwrap_or(zero);
        hash_pair(left, right)
    }
}

/// EIP-7916's progressive tree: level `k` a [`Tree`] of `4^k` chunks, the levels hung on a
/// right-leaning spine closed by a zero chunk.
#[derive(Clone, Debug, Default)]
struct Progressive {
    levels: Vec<Tree>,
    len: usize,
}

impl Progressive {
    /// The level of chunk `index` and its place in that level.
    fn place(index: usize) -> (usize, usize) {
        let (mut level, mut start, mut width) = (0, 0, 1);
        while index >= start + width {
            start += width;
            width *= 4;
            level += 1;
        }
        (level, index - start)
    }

    fn resize(&mut self, len: usize) {
        self.len = len;
        let mut levels = 0;
        let (mut start, mut width) = (0, 1);
        while start < len {
            if self.levels.len() == levels {
                self.levels.push(Tree::new(2 * levels));
            }
            self.levels[levels].resize((len - start).min(width));
            start += width;
            width *= 4;
            levels += 1;
        }
        self.levels.truncate(levels);
    }

    fn set(&mut self, index: usize, chunk: Chunk) {
        let (level, at) = Self::place(index);
        self.levels[level].set(at, chunk);
    }

    fn root(&mut self) -> Chunk {
        let mut root = [0u8; 32];
        for level in self.levels.iter_mut().rev() {
            root = hash_pair(&level.root(), &root);
        }
        root
    }
}

/// The chunks of a sequence and the tree over them.
#[derive(Clone, Debug)]
enum Shape {
    /// `Vector[T, N]`: `merkleize` with the vector's chunk count as the limit.
    Fixed(Tree),
    /// `ProgressiveList[T]`: `merkleize_progressive`, then the length mixed in.
    Progressive(Progressive),
}

impl Shape {
    fn resize(&mut self, chunks: usize) {
        match self {
            Self::Fixed(tree) => tree.resize(chunks),
            Self::Progressive(tree) => tree.resize(chunks),
        }
    }

    fn set(&mut self, index: usize, chunk: Chunk) {
        match self {
            Self::Fixed(tree) => tree.set(index, chunk),
            Self::Progressive(tree) => tree.set(index, chunk),
        }
    }

    fn root(&mut self, length: usize) -> Chunk {
        match self {
            Self::Fixed(tree) => tree.root(),
            Self::Progressive(tree) => mix_in(&tree.root(), length as u64),
        }
    }
}

/// The depth `merkleize` pads `chunks` chunks to.
fn depth_for(chunks: usize) -> usize {
    chunks.next_power_of_two().trailing_zeros() as usize
}

/// A basic type packed into chunks, little-endian.
trait Packed: Copy + 'static {
    const SIZE: usize;
    fn put(self, out: &mut [u8]);
}

impl Packed for u8 {
    const SIZE: usize = 1;
    fn put(self, out: &mut [u8]) {
        out[0] = self;
    }
}

impl Packed for u64 {
    const SIZE: usize = 8;
    fn put(self, out: &mut [u8]) {
        out.copy_from_slice(&self.to_le_bytes());
    }
}

/// A sequence of basic values: the chunks are the values packed, so each call packs them
/// again and the tree hashes the chunks that changed.
#[derive(Clone, Debug)]
struct PackedField(Shape);

impl PackedField {
    fn root<T: Packed>(&mut self, values: &[T]) -> Chunk {
        let per_chunk = 32 / T::SIZE;
        let chunks = values.len().div_ceil(per_chunk);
        self.0.resize(chunks);
        for (index, group) in values.chunks(per_chunk).enumerate() {
            let mut chunk = [0u8; 32];
            for (at, value) in group.iter().enumerate() {
                value.put(&mut chunk[at * T::SIZE..(at + 1) * T::SIZE]);
            }
            self.0.set(index, chunk);
        }
        self.0.root(values.len())
    }
}

/// A sequence of 32-byte values: each value is its chunk.
#[derive(Clone, Debug)]
struct RootsField(Shape);

impl RootsField {
    fn root(&mut self, values: &[ssz::ByteVector<32>]) -> Chunk {
        self.0.resize(values.len());
        for (index, value) in values.iter().enumerate() {
            self.0.set(index, value.0);
        }
        self.0.root(values.len())
    }
}

/// A sequence of containers: each element's root is its chunk. The elements hashed last are
/// kept, and an element is hashed again only when it differs from the one kept.
#[derive(Clone, Debug)]
struct ElementsField<T> {
    shape: Shape,
    kept: Vec<T>,
}

impl<T: Ssz + Clone + PartialEq> ElementsField<T> {
    fn root(&mut self, values: &[T]) -> Result<Chunk> {
        self.shape.resize(values.len());
        self.kept.truncate(values.len());
        for (index, value) in values.iter().enumerate() {
            if self.kept.get(index) == Some(value) {
                continue;
            }
            self.shape.set(index, ssz::hash_tree_root(value)?);
            if index < self.kept.len() {
                self.kept[index] = value.clone();
            } else {
                self.kept.push(value.clone());
            }
        }
        Ok(self.shape.root(values.len()))
    }
}

/// The root of a field hashed whole by asm-ssz: the small fields.
fn whole<T: Ssz>(value: &T) -> Result<Chunk> {
    Ok(ssz::hash_tree_root(value)?)
}

/// The container's root from its field roots, by its definition: `merkleize` over the
/// fields, or EIP-7495's progressive tree over the active positions, gaps zero, with the
/// active fields mixed in.
fn container_root(def: &TypeDef, fields: &[Chunk]) -> Chunk {
    match def {
        TypeDef::ProgressiveContainer(_, active) => {
            let mut chunks = Vec::with_capacity(active.len());
            let mut fields = fields.iter();
            for is_active in active {
                chunks.push(if *is_active {
                    *fields.next().expect("one root per active field")
                } else {
                    [0; 32]
                });
            }
            let mut tree = Progressive::default();
            tree.resize(chunks.len());
            for (index, chunk) in chunks.into_iter().enumerate() {
                tree.set(index, chunk);
            }
            let mut word = [0u8; 32];
            for (bit, is_active) in active.iter().enumerate() {
                if *is_active {
                    word[bit / 8] |= 1 << (bit % 8);
                }
            }
            hash_pair(&tree.root(), &word)
        }
        _ => {
            let mut tree = Tree::new(depth_for(fields.len()));
            tree.resize(fields.len());
            for (index, chunk) in fields.iter().enumerate() {
                tree.set(index, *chunk);
            }
            tree.root()
        }
    }
}

fn fixed(chunks: usize) -> Shape {
    Shape::Fixed(Tree::new(depth_for(chunks)))
}

fn progressive() -> Shape {
    Shape::Progressive(Progressive::default())
}

/// What is kept of the fields every fork's state has and that grow with the validator set
/// or the history: the rest are hashed whole.
#[derive(Clone, Debug)]
struct Common<V> {
    block_roots: RootsField,
    state_roots: RootsField,
    validators: ElementsField<V>,
    balances: PackedField,
    randao_mixes: RootsField,
    slashings: PackedField,
    previous_epoch_participation: PackedField,
    current_epoch_participation: PackedField,
    inactivity_scores: PackedField,
}

impl<V> Common<V> {
    fn new(block_roots: usize, state_roots: usize, randao_mixes: usize, slashings: usize) -> Self {
        Self {
            block_roots: RootsField(fixed(block_roots)),
            state_roots: RootsField(fixed(state_roots)),
            validators: ElementsField {
                shape: progressive(),
                kept: Vec::new(),
            },
            balances: PackedField(progressive()),
            randao_mixes: RootsField(fixed(randao_mixes)),
            slashings: PackedField(fixed(slashings.div_ceil(4))),
            previous_epoch_participation: PackedField(progressive()),
            current_epoch_participation: PackedField(progressive()),
            inactivity_scores: PackedField(progressive()),
        }
    }
}

macro_rules! state_root {
    ($name:ident, $state:ty, $validator:ty, [$($field:tt)*]) => {
        /// The cached root of a state of this fork.
        fn $name(cache: &mut Common<$validator>, state: &$state) -> Result<Chunk> {
            let fields: Vec<Chunk> = state_root!(@fields cache, state, [], $($field)*);
            Ok(container_root(&<$state>::def(), &fields))
        }
    };
    (@fields $cache:ident, $state:ident, [$($done:expr,)*], ) => { vec![$($done),*] };
    (@fields $cache:ident, $state:ident, [$($done:expr,)*], kept $field:ident, $($rest:tt)*) => {
        state_root!(@fields $cache, $state, [$($done,)* kept!($cache, $state, $field),], $($rest)*)
    };
    (@fields $cache:ident, $state:ident, [$($done:expr,)*], $field:ident, $($rest:tt)*) => {
        state_root!(@fields $cache, $state, [$($done,)* whole(&$state.$field)?,], $($rest)*)
    };
}

macro_rules! kept {
    ($cache:ident, $state:ident, block_roots) => {
        $cache.block_roots.root($state.block_roots.as_slice())
    };
    ($cache:ident, $state:ident, state_roots) => {
        $cache.state_roots.root($state.state_roots.as_slice())
    };
    ($cache:ident, $state:ident, randao_mixes) => {
        $cache.randao_mixes.root($state.randao_mixes.as_slice())
    };
    ($cache:ident, $state:ident, validators) => {
        $cache.validators.root(&$state.validators)?
    };
    ($cache:ident, $state:ident, slashings) => {
        $cache.slashings.root($state.slashings.as_slice())
    };
    ($cache:ident, $state:ident, $field:ident) => {
        $cache.$field.root(&$state.$field)
    };
}

state_root!(pq_state_root, verity_types::BeaconState, verity_types::Validator, [
    genesis_time, genesis_validators_root, slot, fork, latest_block_header,
    kept block_roots, kept state_roots, historical_roots, kept validators, kept balances,
    kept randao_mixes, kept slashings, kept previous_epoch_participation,
    kept current_epoch_participation, justification_bits, previous_justified_checkpoint,
    current_justified_checkpoint, finalized_checkpoint, kept inactivity_scores,
    latest_block_hash, next_withdrawal_index, next_withdrawal_validator_index,
    historical_summaries, deposit_balance_to_consume, exit_balance_to_consume,
    earliest_exit_epoch, consolidation_balance_to_consume, earliest_consolidation_epoch,
    pending_deposits, pending_partial_withdrawals, pending_consolidations, proposer_lookahead,
    builders, next_withdrawal_builder_index, execution_payload_availability,
    builder_pending_payments, builder_pending_withdrawals, latest_execution_payload_bid,
    payload_expected_withdrawals, ptc_window, validator_preregistrations,
    builder_preregistrations, attesting_sets, core_entry_balance,
]);

state_root!(heze_state_root, heze::BeaconState, heze::Validator, [
    genesis_time, genesis_validators_root, slot, fork, latest_block_header,
    kept block_roots, kept state_roots, historical_roots, kept validators, kept balances,
    kept randao_mixes, kept slashings, kept previous_epoch_participation,
    kept current_epoch_participation, justification_bits, previous_justified_checkpoint,
    current_justified_checkpoint, finalized_checkpoint, kept inactivity_scores,
    current_sync_committee, next_sync_committee, latest_block_hash, next_withdrawal_index,
    next_withdrawal_validator_index, historical_summaries, deposit_balance_to_consume,
    exit_balance_to_consume, earliest_exit_epoch, consolidation_balance_to_consume,
    earliest_consolidation_epoch, pending_deposits, pending_partial_withdrawals,
    pending_consolidations, proposer_lookahead, builders, next_withdrawal_builder_index,
    execution_payload_availability, builder_pending_payments, builder_pending_withdrawals,
    latest_execution_payload_bid, payload_expected_withdrawals, ptc_window,
    validator_pq_registrations, builder_pq_registrations,
]);

fn new_cache<V>() -> Common<V> {
    use verity_types::preset::{
        EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR, SLOTS_PER_HISTORICAL_ROOT,
    };
    Common::new(
        SLOTS_PER_HISTORICAL_ROOT as usize,
        SLOTS_PER_HISTORICAL_ROOT as usize,
        EPOCHS_PER_HISTORICAL_VECTOR as usize,
        EPOCHS_PER_SLASHINGS_VECTOR as usize,
    )
}

static PQ: LazyLock<Mutex<Common<verity_types::Validator>>> =
    LazyLock::new(|| Mutex::new(new_cache()));
static HEZE: LazyLock<Mutex<Common<heze::Validator>>> = LazyLock::new(|| Mutex::new(new_cache()));

/// The root of `object` from the kept trees if it is a state of either fork, `None` for any
/// other type.
pub(crate) fn cached<T: Ssz>(object: &T) -> Option<Result<Chunk>> {
    let any = object as &dyn std::any::Any;
    if let Some(state) = any.downcast_ref::<verity_types::BeaconState>() {
        let mut cache = PQ.lock().unwrap_or_else(|e| e.into_inner());
        return Some(pq_state_root(&mut cache, state));
    }
    if let Some(state) = any.downcast_ref::<heze::BeaconState>() {
        let mut cache = HEZE.lock().unwrap_or_else(|e| e.into_inner());
        return Some(heze_state_root(&mut cache, state));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use verity_types::{BeaconState, Validator, ssz::ByteVector};

    fn sample(validators: usize) -> BeaconState {
        BeaconState {
            validators: (0..validators)
                .map(|index| Validator {
                    effective_balance: index as u64,
                    ..Validator::default()
                })
                .collect::<Vec<_>>()
                .into(),
            balances: (0..validators as u64).collect::<Vec<_>>().into(),
            previous_epoch_participation: vec![1u8; validators].into(),
            current_epoch_participation: vec![2u8; validators].into(),
            inactivity_scores: vec![3u64; validators].into(),
            ..BeaconState::default()
        }
    }

    /// Each change, alone and in sequence, against asm-ssz's root of the whole state.
    #[test]
    fn the_kept_root_is_the_whole_root() {
        let mut cache = new_cache::<Validator>();
        let mut state = sample(0);
        let check = |cache: &mut Common<Validator>, state: &BeaconState, what: &str| {
            assert_eq!(
                pq_state_root(cache, state).expect("kept"),
                ssz::hash_tree_root(state).expect("whole"),
                "{what}"
            );
        };
        check(&mut cache, &state, "the empty state");
        for len in [1, 2, 3, 4, 5, 6, 21, 22, 85, 86, 341, 500] {
            state = sample(len);
            check(&mut cache, &state, &format!("{len} validators"));
        }
        // Shrinking, then growing again.
        state = sample(7);
        check(&mut cache, &state, "shrunk to 7");
        state = sample(400);
        check(&mut cache, &state, "grown to 400");

        state.validators[17].slashed = true;
        check(&mut cache, &state, "a validator");
        state.balances[399] += 1;
        check(&mut cache, &state, "the last balance");
        state.balances[0] = 0;
        check(&mut cache, &state, "the first balance");
        state.current_epoch_participation[33] = 7;
        check(&mut cache, &state, "a participation flag");
        state.inactivity_scores[100] = 9;
        check(&mut cache, &state, "an inactivity score");
        state.block_roots[5] = ByteVector([5; 32]);
        state.state_roots[0] = ByteVector([6; 32]);
        state.randao_mixes[3] = ByteVector([7; 32]);
        state.slashings[2] = 8;
        check(&mut cache, &state, "the vectors");
        state.slot = 99;
        state.core_entry_balance = 5;
        check(&mut cache, &state, "small fields");
        state.validators.push(Validator::default());
        state.balances.push(1);
        check(&mut cache, &state, "a new validator");
        state.validators.truncate(300);
        check(&mut cache, &state, "validators dropped");
        // A different state, then the earlier one again: nothing kept is taken on trust.
        let other = sample(64);
        check(&mut cache, &other, "another state");
        check(&mut cache, &state, "the earlier state again");
    }

    #[test]
    fn a_heze_state_too() {
        let mut cache = new_cache::<heze::Validator>();
        let mut state = heze::BeaconState::default();
        for len in [0, 1, 6, 30] {
            state.validators = vec![heze::Validator::default(); len].into();
            state.balances = vec![32u64; len].into();
            state.slot = len as u64;
            assert_eq!(
                heze_state_root(&mut cache, &state).expect("kept"),
                ssz::hash_tree_root(&state).expect("whole")
            );
        }
    }
}
