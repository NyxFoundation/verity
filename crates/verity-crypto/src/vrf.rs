//! The VRF tree of the beacon chain (Izar, EIP-8530), over leanVM's `lean_vrf`: a
//! validator commits to a tree of per-slot secrets, and its RANDAO reveal opens one leaf.
//!
//! Checking a reveal is plain hashing and lives with the transition
//! (`verity_chain::beacon::block::is_valid_vrf_proof`); this module is the side that holds
//! the secrets.

use core::ops::RangeInclusive;

use lean_vrf::VrfKey;

/// The root of a VRF tree: `Validator.vrf_root`.
pub type Root = lean_vrf::VrfValue;
/// A slot's secret, then the siblings of its leaf: `VRFProof`.
pub type Proof = lean_vrf::VrfProof;

/// Whether `proof` opens `slot` under `root`: `is_valid_vrf_proof`.
#[must_use]
pub fn verify(root: &Root, slot: u64, proof: &Proof) -> bool {
    lean_vrf::verify_vrf_proof(root, slot, proof)
}

/// A validator's VRF tree over a range of slots.
#[derive(Debug)]
pub struct Key(VrfKey);

impl Key {
    /// The tree of `seed` able to reveal `slots` only, as a testnet's are made. Its root
    /// depends on the range. `None` for an empty range.
    #[must_use]
    pub fn pruned(seed: [u8; 32], slots: RangeInclusive<u32>) -> Option<Self> {
        VrfKey::pruned(seed, slots).map(Self)
    }

    /// The tree's root.
    #[must_use]
    pub fn root(&self) -> Root {
        self.0.root()
    }

    /// The reveal of `slot`. `None` outside the tree's range.
    #[must_use]
    pub fn proof(&self, slot: u64) -> Option<Proof> {
        self.0.proof(u32::try_from(slot).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_open_a_slot_of_its_range_under_its_root() {
        let key = Key::pruned([3; 32], 0..=63).expect("a non-empty range");
        let proof = key.proof(17).expect("a slot of the range");

        assert!(verify(&key.root(), 17, &proof));
        assert!(!verify(&key.root(), 18, &proof));
        assert_eq!(key.proof(64).map(|_| ()), None);
    }

    /// The root the devnet tooling (`eth2-val-tools pq-keys`) derives from the same seed
    /// over the same slots.
    #[test]
    fn should_derive_the_root_the_tooling_does() {
        let seed = [
            0x8f, 0x08, 0xbc, 0xd8, 0x6f, 0x55, 0x5c, 0x72, 0x54, 0xb1, 0x4c, 0xb2, 0xf9, 0xb3,
            0x5a, 0xfa, 0xea, 0x02, 0xa0, 0x9e, 0xb7, 0x9e, 0x7c, 0x60, 0xb5, 0x9d, 0x11, 0xec,
            0x9f, 0x5c, 0xa9, 0xfa,
        ];
        let key = Key::pruned(seed, 0..=4095).expect("a non-empty range");

        assert_eq!(
            key.root(),
            [
                0xdd, 0x7b, 0x9d, 0x67, 0xe8, 0x16, 0x5d, 0x57, 0x3f, 0xa0, 0xf6, 0x18, 0xad, 0x77,
                0xf2, 0x26, 0x5b, 0x49, 0xbb, 0x5e, 0xf8, 0xd9, 0xd9, 0x4f, 0x7a, 0x24, 0x2a, 0x25,
                0x26, 0xb7, 0xa7, 0xb1, 0x4c, 0xd5, 0x1a, 0x5e, 0x05, 0xfc, 0x35, 0x36,
            ]
        );
    }
}
