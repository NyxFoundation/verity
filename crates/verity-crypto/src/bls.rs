//! BLS12-381 signature verification for the beacon chain (Gloas), over `blst`.
//!
//! This sits beside the post-quantum scheme and shares nothing with it: the lean chain signs
//! with XMSS, the beacon chain with BLS, and a node runs one or the other. Only verification
//! and public-key aggregation are here, because that is all a node that follows the chain
//! needs — Verity holds no BLS secret key and signs nothing on the beacon chain.
//!
//! The functions take and return the compressed byte forms the containers carry, so no
//! `blst` type crosses this module's boundary. A malformed key or signature is not an error
//! to report: it makes the signature invalid, which is what the specification's `bls.Verify`
//! returns for it.
//!
//! Ciphersuite: `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` (public keys in G1,
//! signatures in G2), per `specs/phase0/beacon-chain.md` "BLS signatures".

use blst::BLST_ERROR;
use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};

/// The domain separation tag of the beacon chain's ciphersuite.
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// A compressed G1 public key.
pub type PublicKeyBytes = [u8; 48];
/// A compressed G2 signature.
pub type SignatureBytes = [u8; 96];

/// The compressed point at infinity in G2: what an empty aggregate signs as.
pub const G2_POINT_AT_INFINITY: SignatureBytes = {
    let mut bytes = [0u8; 96];
    bytes[0] = 0xc0;
    bytes
};

/// `KeyValidate` and decompression in one step: `None` for bytes that are not a point, a
/// point outside the subgroup, or the identity.
fn public_key(bytes: &PublicKeyBytes) -> Option<PublicKey> {
    PublicKey::key_validate(bytes).ok()
}

/// `bls.Verify`.
#[must_use]
pub fn verify(pubkey: &PublicKeyBytes, message: &[u8; 32], signature: &SignatureBytes) -> bool {
    let (Some(pubkey), Ok(signature)) = (public_key(pubkey), Signature::from_bytes(signature))
    else {
        return false;
    };
    // The key was validated above; the signature's subgroup check is asked for here.
    signature.verify(true, message, DST, &[], &pubkey, false) == BLST_ERROR::BLST_SUCCESS
}

/// `bls.FastAggregateVerify`: every key signed the same message. False for no keys.
#[must_use]
pub fn fast_aggregate_verify(
    pubkeys: &[PublicKeyBytes],
    message: &[u8; 32],
    signature: &SignatureBytes,
) -> bool {
    if pubkeys.is_empty() {
        return false;
    }
    let Some(pubkeys) = pubkeys.iter().map(public_key).collect::<Option<Vec<_>>>() else {
        return false;
    };
    let Ok(signature) = Signature::from_bytes(signature) else {
        return false;
    };
    let pubkeys: Vec<&PublicKey> = pubkeys.iter().collect();
    signature.fast_aggregate_verify(true, message, DST, &pubkeys) == BLST_ERROR::BLST_SUCCESS
}

/// `eth_aggregate_pubkeys`: the sum of the keys, or `None` when there are none or one of
/// them is invalid.
#[must_use]
pub fn aggregate_pubkeys(pubkeys: &[PublicKeyBytes]) -> Option<PublicKeyBytes> {
    if pubkeys.is_empty() {
        return None;
    }
    let pubkeys = pubkeys.iter().map(public_key).collect::<Option<Vec<_>>>()?;
    let pubkeys: Vec<&PublicKey> = pubkeys.iter().collect();
    let aggregate = AggregatePublicKey::aggregate(&pubkeys, false).ok()?;
    Some(aggregate.to_public_key().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use blst::min_pk::{AggregateSignature, SecretKey};

    fn key(seed: u8) -> SecretKey {
        SecretKey::key_gen(&[seed; 32], &[]).expect("32 bytes of key material")
    }

    #[test]
    fn should_accept_a_signature_only_for_its_key_and_message() {
        let secret = key(1);
        let pubkey = secret.sk_to_pk().to_bytes();
        let signature = secret.sign(&[7u8; 32], DST, &[]).to_bytes();

        assert!(verify(&pubkey, &[7u8; 32], &signature));
        assert!(!verify(&pubkey, &[8u8; 32], &signature));
        assert!(!verify(
            &key(2).sk_to_pk().to_bytes(),
            &[7u8; 32],
            &signature
        ));
        assert!(!verify(&[0u8; 48], &[7u8; 32], &signature));
    }

    #[test]
    fn should_verify_an_aggregate_against_exactly_its_signers() {
        let secrets = [key(1), key(2), key(3)];
        let pubkeys: Vec<_> = secrets.iter().map(|s| s.sk_to_pk().to_bytes()).collect();
        let signatures: Vec<_> = secrets
            .iter()
            .map(|s| s.sign(&[9u8; 32], DST, &[]))
            .collect();
        let references: Vec<_> = signatures.iter().collect();
        let aggregate = AggregateSignature::aggregate(&references, true)
            .expect("valid signatures")
            .to_signature()
            .to_bytes();

        assert!(fast_aggregate_verify(&pubkeys, &[9u8; 32], &aggregate));
        assert!(!fast_aggregate_verify(
            &pubkeys[..2],
            &[9u8; 32],
            &aggregate
        ));
        assert!(!fast_aggregate_verify(
            &[],
            &[9u8; 32],
            &G2_POINT_AT_INFINITY
        ));

        // The aggregate key verifies the aggregate signature as one signer would.
        let combined = aggregate_pubkeys(&pubkeys).expect("valid keys");
        assert!(verify(&combined, &[9u8; 32], &aggregate));
        assert_eq!(aggregate_pubkeys(&[]), None);
    }
}
