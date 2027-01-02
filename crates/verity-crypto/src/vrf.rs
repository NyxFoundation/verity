//! The VRF tree of the beacon chain (Izar, EIP-8530), over `eth-xmss-vrf`: a validator
//! commits to a tree of per-slot secrets, and its RANDAO reveal opens one leaf.
//!
//! Checking a reveal is plain hashing and lives with the transition
//! (`verity_chain::beacon::block::is_valid_vrf_proof`); this module is the side that holds
//! the secrets.

use core::ops::RangeInclusive;

use eth_xmss_vrf::vrf as scheme;

/// The root of a VRF tree: `Validator.vrf_root`.
pub type Root = [u8; scheme::VALUE_LEN];
/// A slot's secret, then the siblings of its leaf: `VRFProof`.
pub type Proof = [Root; scheme::TREE_DEPTH + 1];

/// The length of a node of the tree, and so of a cached one.
pub const NODE_LENGTH: usize = scheme::VALUE_LEN;

/// The level of the tree whose nodes the cache of a tree over `2^log_lifetime` slots
/// holds: ERC-8519's default, `ceil(log_lifetime / 2)`, and the only one read or written
/// here.
#[must_use]
pub const fn cache_level(log_lifetime: u32) -> u32 {
    log_lifetime.div_ceil(2)
}

/// Whether `proof` opens `slot` under `root`: `is_valid_vrf_proof`.
#[must_use]
pub fn verify(root: &Root, slot: u64, proof: &Proof) -> bool {
    let mut bytes = [0u8; scheme::PROOF_LEN];
    bytes.copy_from_slice(proof.as_flattened());
    scheme::verify_bytes(root, slot, &bytes).is_ok()
}

/// A validator's VRF tree over a range of slots.
#[derive(Debug)]
pub struct Key(scheme::SecretKey);

impl Key {
    /// The tree of `seed` able to reveal `slots` only, as a testnet's are made. Its root
    /// depends on the range. `None` for an empty range.
    #[must_use]
    pub fn pruned(seed: [u8; 32], slots: RangeInclusive<u32>) -> Option<Self> {
        scheme::SecretKey::from_seed(&seed, slots).ok().map(Self)
    }

    /// The tree of `seed` from the nodes [`Self::cache`] returned instead of from its
    /// slots. `None` unless they lead to `root` and the first and the last slot of the
    /// range they name open under it — `root` must come from somewhere trusted.
    #[must_use]
    pub fn from_cache(seed: [u8; 32], root: &Root, cache: &[u8]) -> Option<Self> {
        scheme::SecretKey::from_cache_bytes(&seed, &scheme::PublicKey::from(*root), cache)
            .ok()
            .map(Self)
    }

    /// The first and the last slot, four little-endian bytes each, then the nodes of
    /// level [`cache_level`]. It holds nothing secret.
    #[must_use]
    pub fn cache(&self) -> Vec<u8> {
        self.0.cache_to_bytes()
    }

    /// The tree's root.
    #[must_use]
    pub fn root(&self) -> Root {
        self.0.public_key().to_bytes()
    }

    /// The slots the tree reveals.
    #[must_use]
    pub fn slots(&self) -> RangeInclusive<u32> {
        self.0.slots()
    }

    /// The reveal of `slot`. `None` outside the tree's range.
    #[must_use]
    pub fn proof(&self, slot: u64) -> Option<Proof> {
        let bytes = self.0.prove(u32::try_from(slot).ok()?).ok()?.to_bytes();
        let mut proof = [[0u8; scheme::VALUE_LEN]; scheme::TREE_DEPTH + 1];
        proof.as_flattened_mut().copy_from_slice(&bytes);
        Some(proof)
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

    /// ERC-8519's pruned validator (`ERCS/erc-8519.md` at `6604c3ba`, "Pruned keys"): the
    /// VRF seed of an account seed of 32 bytes `0x11`, its tree over eight slots, and the
    /// level-2 cache of that tree without the two bytes of its header.
    #[test]
    fn should_derive_and_reload_the_pruned_tree_of_the_keystore_standard() {
        let seed: [u8; 32] =
            hex("ecb646690a5c7e71d649e42e556f9c6d63feb03c0cf9d017f014a23113d0c41c")
                .try_into()
                .expect("32 bytes");
        let root: Root =
            hex("365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654")
                .try_into()
                .expect("40 bytes");
        let cache = hex(
            "00000000070000001260209ae35a612583aae5a9c8e70c6b928980ccab93c138cc6250df03b00d54\
             f36f5e877f89ddc69c022e58f5ea471f40b8419894546f44f43ff52a889a27db4ed738c88643c3ff\
             125b3fbd5aa4bab5",
        );

        let key = Key::pruned(seed, 0..=7).expect("a non-empty range");
        assert_eq!(key.root(), root);
        assert_eq!(key.cache(), cache);
        assert_eq!(cache_level(3), 2);

        let reloaded = Key::from_cache(seed, &root, &cache).expect("the tree's cache");
        assert_eq!(reloaded.slots(), 0..=7);
        let proof = reloaded.proof(7).expect("a slot of the range");
        assert!(verify(&root, 7, &proof));
        let mut other = root;
        other[0] ^= 1;
        assert!(Key::from_cache(seed, &other, &cache).is_none());
    }

    #[test]
    fn should_cache_the_level_the_keystore_standard_defaults_to() {
        assert_eq!(cache_level(0), 0);
        assert_eq!(cache_level(21), 11);
        assert_eq!(cache_level(32), 16);
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }
}
