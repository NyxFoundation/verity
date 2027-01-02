//! leanXMSS for the beacon chain (Izar, EIP-8530), over `eth-xmss-vrf`. The VRF tree of the
//! same release is [`crate::vrf`].
//!
//! This sits beside [`crate::bls`] as that module sits beside the lean client's XMSS: the
//! lean chain signs through leanSig at one leanVM revision, the beacon chain through
//! `eth-xmss-vrf` at the release its devnets name, and no type is shared between them.
//!
//! The functions take and return the byte forms the containers carry, so no `eth-xmss-vrf`
//! type crosses this module's boundary except the key a validator holds. Every 40 bytes
//! are a public key and every 2264 a signature to the decoder; one that was not made by
//! the scheme simply does not verify, which is what the specification's `xmss_verify`
//! returns for it.

use core::ops::RangeInclusive;

use eth_xmss_vrf::xmss as scheme;

/// A leanXMSS public key: the public parameter, then the Merkle root.
pub type PublicKeyBytes = [u8; scheme::PUBLIC_KEY_LEN];
/// What is signed: a signing root, padded to this length by the caller.
pub type Message = scheme::Message;
/// A leanXMSS signature.
pub type SignatureBytes = [u8; scheme::SIGNATURE_LEN];

/// The level of the tree whose nodes a key's cache holds: the one ERC-8519 requires every
/// reader and writer of an XMSS cache to support, and the only one read or written here.
pub const CACHE_LEVEL: u32 = 13;
/// The length of a node of the tree, and so of a cached one.
pub const NODE_LENGTH: usize = 20;

/// `xmss_verify`.
#[must_use]
pub fn verify(pubkey: &PublicKeyBytes, message: &Message, signature: &SignatureBytes) -> bool {
    scheme::verify_bytes(pubkey, message, signature).is_ok()
}

/// A validator's leanXMSS key over a range of leaves. A leaf signs once: the caller keeps
/// the record of which were used (`verity_node::beacon::signer`).
#[derive(Debug)]
pub struct SecretKey(scheme::SecretKey);

impl SecretKey {
    /// The key of `seed` able to sign with `leaves` only, as a testnet's keys are made:
    /// the full tree has 2^32 leaves, and its public key is another. `None` for a range
    /// that is not `0..=2^b - 1`, the only ones a key is made over (ERC-8519).
    #[must_use]
    pub fn pruned(seed: [u8; 32], leaves: RangeInclusive<u32>) -> Option<Self> {
        Self::from_seed(seed, log_lifetime(&leaves)?)
    }

    /// The key of `seed` over leaves `0..=2^log_lifetime - 1`. `None` above 32.
    #[must_use]
    pub fn from_seed(seed: [u8; 32], log_lifetime: u32) -> Option<Self> {
        scheme::SecretKey::from_seed(&seed, log_lifetime)
            .ok()
            .map(Self)
    }

    /// The key of `seed` from the nodes [`Self::cache`] returned instead of from its
    /// leaves. `None` unless they are the nodes of the tree `pubkey` is the key of —
    /// `pubkey` must come from somewhere trusted, a cache proves nothing by itself.
    #[must_use]
    pub fn from_cache(seed: [u8; 32], pubkey: &PublicKeyBytes, cache: &[u8]) -> Option<Self> {
        let pubkey = scheme::PublicKey::from_bytes(pubkey).ok()?;
        scheme::SecretKey::from_cache_bytes(&seed, &pubkey, cache)
            .ok()
            .map(Self)
    }

    /// The first and the last leaf, four little-endian bytes each, then the nodes of
    /// level [`CACHE_LEVEL`]: what spares the next start the hashing of every leaf. It
    /// holds nothing secret.
    #[must_use]
    pub fn cache(&self) -> Vec<u8> {
        self.0.cache_to_bytes()
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKeyBytes {
        self.0.public_key().to_bytes()
    }

    /// The leaves this key signs with.
    #[must_use]
    pub fn leaves(&self) -> RangeInclusive<u32> {
        self.0.leaf_indices()
    }

    /// `xmss_sign`. `None` for a leaf outside the key's range.
    #[must_use]
    pub fn sign(&self, message: &Message, leaf: u32) -> Option<SignatureBytes> {
        self.0
            .sign(message, leaf)
            .ok()
            .map(|signature| signature.to_bytes())
    }
}

/// `b` when `range` is `0..=2^b - 1`: the ranges ERC-8519 lets a key or a tree be made
/// over, named by their `log_lifetime`.
#[must_use]
pub fn log_lifetime(range: &RangeInclusive<u32>) -> Option<u32> {
    let count = u64::from(*range.end()) + 1;
    (*range.start() == 0 && count.is_power_of_two()).then(|| count.trailing_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_verify_what_a_key_signed_and_nothing_else() {
        let key = SecretKey::pruned([7; 32], 0..=7).expect("a range from zero");
        let message = [9u8; 40];
        let signature = key.sign(&message, 5).expect("a leaf of the range");

        assert!(verify(&key.public_key(), &message, &signature));
        assert!(!verify(&key.public_key(), &[8u8; 40], &signature));
        assert!(!verify(&[0u8; 40], &message, &signature));
        assert!(!verify(&key.public_key(), &message, &[0u8; 2264]));
    }

    /// The key the devnet tooling (`eth2-val-tools pq-keys`) derives from the same seed
    /// over the same leaves: a different answer here is a validator nobody recognizes.
    #[test]
    fn should_derive_the_public_key_the_tooling_does() {
        let seed = [
            0xb4, 0xd6, 0x57, 0xdc, 0x50, 0xd9, 0x90, 0x79, 0x13, 0x3f, 0xae, 0x51, 0xfc, 0xc3,
            0x1f, 0xad, 0x26, 0xec, 0x6b, 0x0c, 0x01, 0x5f, 0xa5, 0x93, 0x59, 0x96, 0xa3, 0xce,
            0xbe, 0x3f, 0x92, 0xce,
        ];
        let key = SecretKey::pruned(seed, 0..=1023).expect("a range from zero");

        assert_eq!(
            key.public_key(),
            [
                0x64, 0xac, 0x57, 0xc1, 0xf3, 0xab, 0xe6, 0x84, 0x79, 0x11, 0xfc, 0x71, 0xea, 0xd5,
                0xd0, 0x56, 0x43, 0xe0, 0x6a, 0x2c, 0x1e, 0xc7, 0x56, 0x50, 0x2f, 0xed, 0x1f, 0xa5,
                0x33, 0x08, 0x1c, 0xdd, 0xda, 0x5c, 0x93, 0x1a, 0x5d, 0xa8, 0xb2, 0x2d,
            ]
        );
    }

    /// ERC-8519's pruned validator (`ERCS/erc-8519.md` at `6604c3ba`, "Pruned keys"): the
    /// leanXMSS seed of an account seed of 32 bytes `0x11`, its key over four leaves, and
    /// the level-13 cache of that key without the two bytes of its header.
    #[test]
    fn should_derive_and_reload_the_pruned_key_of_the_keystore_standard() {
        let seed: [u8; 32] =
            hex("bcb87658344e5b7d392e08e62892996d035d25b31d369825d8c04540a39448ac")
                .try_into()
                .expect("32 bytes");
        let pubkey: PublicKeyBytes =
            hex("e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54")
                .try_into()
                .expect("40 bytes");
        let cache = hex("0000000003000000de475bc0e98c313618e30e17cb34f32e5701ae3e");

        let key = SecretKey::from_seed(seed, 2).expect("a lifetime of four leaves");
        assert_eq!(key.public_key(), pubkey);
        assert_eq!(key.cache(), cache);

        let reloaded = SecretKey::from_cache(seed, &pubkey, &cache).expect("the key's cache");
        assert_eq!(reloaded.public_key(), pubkey);
        let mut other = pubkey;
        other[39] ^= 1;
        assert!(SecretKey::from_cache(seed, &other, &cache).is_none());
        assert!(SecretKey::from_cache(seed, &pubkey, &cache[..cache.len() - 1]).is_none());
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn should_refuse_a_leaf_outside_the_range() {
        let key = SecretKey::pruned([7; 32], 0..=7).expect("a range from zero");

        assert_eq!(key.sign(&[9u8; 40], 8), None);
        assert_eq!(key.leaves(), 0..=7);
    }

    #[test]
    fn should_refuse_a_range_no_key_is_made_over() {
        assert!(SecretKey::pruned([7; 32], 4..=5).is_none());
        assert!(SecretKey::pruned([7; 32], 0..=5).is_none());
        assert_eq!(log_lifetime(&(0..=0)), Some(0));
        assert_eq!(log_lifetime(&(0..=16_383)), Some(14));
        assert_eq!(log_lifetime(&(0..=u32::MAX)), Some(32));
    }
}
