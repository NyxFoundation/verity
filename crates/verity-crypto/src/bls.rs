//! BLS signatures, for the chain before the PQ fork.
//!
//! Each function is the one of the same name in the specification's `bls` (`specs/phase0/
//! beacon-chain.md`, "BLS signatures", and `specs/altair/bls.md`), over asm-crypto's
//! `crypto_bls_*`: the proof-of-possession ciphersuite of the IETF draft, public keys in G1.
//! A public key or signature that does not decode makes a check fail; nothing panics.

use crate::raw;

/// A compressed G1 point.
pub type PublicKey = [u8; 48];
/// A compressed G2 point.
pub type Signature = [u8; 96];

/// The signature of the point at infinity, `G2_POINT_AT_INFINITY`.
pub const G2_POINT_AT_INFINITY: Signature = {
    let mut bytes = [0u8; 96];
    bytes[0] = 0xc0;
    bytes
};

/// `bls.Verify(pubkey, message, signature)`.
pub fn verify(pubkey: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    raw::bls_verify(pubkey, message, signature)
}

/// `bls.FastAggregateVerify(pubkeys, message, signature)`.
pub fn fast_aggregate_verify(pubkeys: &[PublicKey], message: &[u8], signature: &Signature) -> bool {
    raw::bls_fast_aggregate_verify(pubkeys, message, signature, false)
}

/// `eth_fast_aggregate_verify(pubkeys, message, signature)`: as `FastAggregateVerify`, but no
/// key at all passes with the signature of the point at infinity.
pub fn eth_fast_aggregate_verify(
    pubkeys: &[PublicKey],
    message: &[u8],
    signature: &Signature,
) -> bool {
    raw::bls_fast_aggregate_verify(pubkeys, message, signature, true)
}

/// `eth_aggregate_pubkeys(pubkeys)`: `None` where the specification asserts (no key, or a key
/// that fails `KeyValidate`).
pub fn eth_aggregate_pubkeys(pubkeys: &[PublicKey]) -> Option<PublicKey> {
    raw::bls_eth_aggregate_pubkeys(pubkeys)
}

/// `bls.KeyValidate(pubkey)`.
pub fn key_validate(pubkey: &PublicKey) -> bool {
    raw::bls_key_validate(pubkey)
}

/// `bls.Aggregate(signatures)`: `None` for no signature, or one that is not a point.
pub fn aggregate(signatures: &[Signature]) -> Option<Signature> {
    raw::bls_aggregate(signatures)
}

/// `bls.Sign(privkey, message)`: `None` for a key that is 0 or not below the group order.
pub fn sign(privkey: &[u8; 32], message: &[u8]) -> Option<Signature> {
    raw::bls_sign(privkey, message)
}

/// `bls.SkToPk(privkey)`: `None` for a key that is 0 or not below the group order.
pub fn sk_to_pk(privkey: &[u8; 32]) -> Option<PublicKey> {
    raw::bls_sk_to_pk(privkey)
}

/// `aggregate - subtracted`, both compressed points of G1: `None` when either is not one.
/// `process_sync_aggregate` subtracts the keys of the members that did not sign from the
/// committee's aggregate key. The specification decodes without the subgroup check; a point
/// outside G1 would give a key that fails `KeyValidate` in the check that follows, so the
/// block is refused either way.
pub fn g1_sub(aggregate: &PublicKey, subtracted: &PublicKey) -> Option<PublicKey> {
    raw::bls_g1_sub(aggregate, subtracted)
}

/// The checks the state transition makes with `bls`. An implementation other than
/// [`AsmBls`] exists for the reference tests generated without signatures.
pub trait Bls: Sync {
    fn verify(&self, pubkey: &PublicKey, message: &[u8], signature: &Signature) -> bool;
    fn fast_aggregate_verify(
        &self,
        pubkeys: &[PublicKey],
        message: &[u8],
        signature: &Signature,
    ) -> bool;
    fn eth_fast_aggregate_verify(
        &self,
        pubkeys: &[PublicKey],
        message: &[u8],
        signature: &Signature,
    ) -> bool;
}

/// `bls` by asm-crypto.
#[derive(Clone, Copy, Debug, Default)]
pub struct AsmBls;

impl Bls for AsmBls {
    fn verify(&self, pubkey: &PublicKey, message: &[u8], signature: &Signature) -> bool {
        verify(pubkey, message, signature)
    }

    fn fast_aggregate_verify(
        &self,
        pubkeys: &[PublicKey],
        message: &[u8],
        signature: &Signature,
    ) -> bool {
        fast_aggregate_verify(pubkeys, message, signature)
    }

    fn eth_fast_aggregate_verify(
        &self,
        pubkeys: &[PublicKey],
        message: &[u8],
        signature: &Signature,
    ) -> bool {
        eth_fast_aggregate_verify(pubkeys, message, signature)
    }
}

/// `bls` as the specification's tests run it with `bls_active = False`: every check passes.
#[cfg(feature = "reftest-stubs")]
#[derive(Clone, Copy, Debug, Default)]
pub struct StubBls;

#[cfg(feature = "reftest-stubs")]
impl Bls for StubBls {
    fn verify(&self, _: &PublicKey, _: &[u8], _: &Signature) -> bool {
        true
    }

    fn fast_aggregate_verify(&self, _: &[PublicKey], _: &[u8], _: &Signature) -> bool {
        true
    }

    fn eth_fast_aggregate_verify(&self, _: &[PublicKey], _: &[u8], _: &Signature) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[31] = n;
        key
    }

    #[test]
    fn the_public_key_of_one_is_the_generator() {
        // The compressed generator of G1.
        let generator = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
                         6c55e83ff97a1aeffb3af00adb22c6bb";
        let hex: String = sk_to_pk(&key(1))
            .expect("a valid key")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, generator);
        assert!(sk_to_pk(&[0u8; 32]).is_none());
    }

    #[test]
    fn a_signature_verifies_only_for_its_key_and_message() {
        let message = [7u8; 32];
        let public = sk_to_pk(&key(5)).expect("a valid key");
        let signature = sign(&key(5), &message).expect("a valid key");
        assert!(key_validate(&public));
        assert!(verify(&public, &message, &signature));
        assert!(!verify(&public, &[8u8; 32], &signature));
        assert!(!verify(
            &sk_to_pk(&key(6)).expect("a valid key"),
            &message,
            &signature
        ));
        assert!(!verify(&public, &message, &G2_POINT_AT_INFINITY));
        assert!(!verify(&[0u8; 48], &message, &signature));
    }

    #[test]
    fn an_aggregate_verifies_for_exactly_its_keys() {
        let message = [9u8; 32];
        let secrets = [key(2), key(3), key(4)];
        let publics: Vec<PublicKey> = secrets
            .iter()
            .map(|s| sk_to_pk(s).expect("a valid key"))
            .collect();
        let signatures: Vec<Signature> = secrets
            .iter()
            .map(|s| sign(s, &message).expect("a valid key"))
            .collect();
        let aggregate = aggregate(&signatures).expect("signatures");
        assert!(fast_aggregate_verify(&publics, &message, &aggregate));
        assert!(eth_fast_aggregate_verify(&publics, &message, &aggregate));
        assert!(!fast_aggregate_verify(&publics[..2], &message, &aggregate));
        assert!(!fast_aggregate_verify(&[], &message, &G2_POINT_AT_INFINITY));
        assert!(eth_fast_aggregate_verify(
            &[],
            &message,
            &G2_POINT_AT_INFINITY
        ));
        assert!(eth_aggregate_pubkeys(&publics).is_some());
        let all = eth_aggregate_pubkeys(&publics).expect("keys");
        let first_two = eth_aggregate_pubkeys(&publics[..2]).expect("keys");
        assert_eq!(g1_sub(&all, &publics[2]), Some(first_two));
        let mut infinity = [0u8; 48];
        infinity[0] = 0xc0;
        assert_eq!(g1_sub(&all, &all), Some(infinity));
        assert_eq!(g1_sub(&all, &infinity), Some(all));
        assert_eq!(g1_sub(&[1u8; 48], &all), None);
        assert!(eth_aggregate_pubkeys(&[]).is_none());
        assert!(super::aggregate(&[]).is_none());
    }
}
