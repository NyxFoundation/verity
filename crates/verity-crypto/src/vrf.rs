//! The VRF tree of the beacon chain (EIP-8530), over leanVM's Rust binding (`lean-vm`): a
//! validator commits to a tree of per-slot secrets, and its RANDAO reveal opens one leaf.

use core::ops::RangeInclusive;

use lean_vm::vrf;

/// The root of a VRF tree.
pub type Root = vrf::Root;
/// A slot's secret and the siblings of its leaf.
pub type Proof = vrf::Proof;

/// Whether `proof` opens `slot` under `root`: `is_valid_vrf_proof`.
#[must_use]
pub fn verify(root: &Root, slot: u64, proof: &Proof) -> bool {
    vrf::verify(root, slot, proof).is_ok()
}

/// A validator's VRF tree over a range of slots.
#[derive(Debug)]
pub struct Key(vrf::Key);

impl Key {
    /// The tree of `seed` able to reveal `slots` only. Its root depends on the range.
    /// `None` for an empty range.
    #[must_use]
    pub fn pruned(seed: [u8; 32], slots: RangeInclusive<u32>) -> Option<Self> {
        vrf::Key::pruned(seed, slots).ok().map(Self)
    }

    /// The tree's root: `Validator.vrf_root`.
    #[must_use]
    pub fn root(&self) -> Root {
        self.0.root()
    }

    /// The reveal of `slot`. `None` outside the tree's range.
    #[must_use]
    pub fn proof(&self, slot: u64) -> Option<Proof> {
        self.0.proof(u32::try_from(slot).ok()?).ok()
    }
}
