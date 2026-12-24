//! leanXMSS for the beacon chain (Izar, EIP-8530), over leanVM's `lean_xmss`. The VRF tree
//! of the same release is [`crate::vrf`].
//!
//! This sits beside [`crate::bls`] as that module sits beside the lean client's XMSS: the
//! lean chain signs through leanSig at one leanVM revision, the beacon chain through
//! `lean_xmss` at the release its devnets name, and no type is shared between them.
//!
//! The functions take and return the byte forms the containers carry, so no `lean_xmss`
//! type crosses this module's boundary except the key a validator holds. Every 40 bytes
//! are a public key and every 2264 a signature to the decoder; one that was not made by
//! the scheme simply does not verify, which is what the specification's `xmss_verify`
//! returns for it.

use core::ops::RangeInclusive;

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature};

/// A leanXMSS public key: the Merkle root, then the public parameter.
pub type PublicKeyBytes = [u8; lean_xmss::PUB_KEY_SIZE];
/// What is signed: a signing root, padded to this length by the caller.
pub type Message = lean_xmss::Message;
/// A leanXMSS signature.
pub type SignatureBytes = [u8; lean_xmss::SIG_SIZE];

/// `xmss_verify`.
#[must_use]
pub fn verify(pubkey: &PublicKeyBytes, message: &Message, signature: &SignatureBytes) -> bool {
    lean_xmss::verify(
        &LeanXmssPublicKey::from_bytes(pubkey),
        message,
        &LeanXmssSignature::from_bytes(signature),
    )
}

/// A validator's leanXMSS key over a range of leaves. A leaf signs once: the caller keeps
/// the record of which were used (`verity_node::beacon::signer`).
#[derive(Debug)]
pub struct SecretKey(LeanXmssExpandedSecretKey);

impl SecretKey {
    /// The key of `seed` able to sign with `leaves` only, as a testnet's keys are made:
    /// the full tree has 2^32 leaves, and its public key is another. `None` for an empty
    /// range.
    #[must_use]
    pub fn pruned(seed: [u8; 32], leaves: RangeInclusive<u32>) -> Option<Self> {
        LeanXmssExpandedSecretKey::pruned(&seed, leaves).map(Self)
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
        self.leaves()
            .contains(&leaf)
            .then(|| lean_xmss::sign(&self.0, message, leaf).to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_verify_what_a_key_signed_and_nothing_else() {
        let key = SecretKey::pruned([7; 32], 4..=5).expect("a non-empty range");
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
        let key = SecretKey::pruned(seed, 0..=1023).expect("a non-empty range");

        assert_eq!(
            key.public_key(),
            [
                0x64, 0xac, 0x57, 0xc1, 0xf3, 0xab, 0xe6, 0x84, 0x79, 0x11, 0xfc, 0x71, 0xea, 0xd5,
                0xd0, 0x56, 0x43, 0xe0, 0x6a, 0x2c, 0x1e, 0xc7, 0x56, 0x50, 0x2f, 0xed, 0x1f, 0xa5,
                0x33, 0x08, 0x1c, 0xdd, 0xda, 0x5c, 0x93, 0x1a, 0x5d, 0xa8, 0xb2, 0x2d,
            ]
        );
    }

    #[test]
    fn should_refuse_a_leaf_outside_the_range() {
        let key = SecretKey::pruned([7; 32], 4..=5).expect("a non-empty range");

        assert_eq!(key.sign(&[9u8; 40], 6), None);
        assert_eq!(key.leaves(), 4..=5);
    }
}
