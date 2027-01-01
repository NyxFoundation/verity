//! leanXMSS for the beacon chain (EIP-8530), over leanVM's Rust binding: signatures
//! and the proof that aggregates them. The VRF tree of the same binding is [`crate::vrf`].
//!
//! This sits beside [`crate::bls`] as that module sits beside the lean client's XMSS: the
//! lean chain signs through leanSig at one leanVM revision, the beacon chain through
//! `lean-vm` at the release its specification names, and no type is shared between them.
//!
//! The functions take and return the byte forms the containers carry, so no `lean-vm` type
//! crosses this module's boundary except the keys a validator holds. A malformed key,
//! signature or proof is not an error to report: it makes the check false, which is what
//! the specification's `xmss_verify` and `stark_verify_aggregates` return for it.

use core::ops::RangeInclusive;

use experimental_dispatch::{Tier, tier};
use lean_vm::{Aggregate, xmss};

/// A leanXMSS public key.
pub type PublicKeyBytes = [u8; lean_vm::PUBLIC_KEY_LEN];
/// What is signed: a signing root, hashed to this length by the caller.
pub type Message = [u8; lean_vm::MESSAGE_LEN];
/// A leanXMSS signature.
pub type SignatureBytes = [u8; xmss::SIGNATURE_LEN];

/// Starts the prover and builds what proofs are made and checked with, once per process. It
/// takes a few seconds, which the first proof or check takes longer otherwise.
///
/// Returns whether the prover uses this CPU's instructions. It does not when the build went
/// without `scripts/tier-rustc`: everything works, and a proof takes some 25 times as long.
#[must_use]
pub fn set_up() -> bool {
    // It fails for a caller that wants another number of threads, and nobody here does.
    let _ = lean_vm::setup(0);
    let faster = is_x86_feature_detected!("avx2") && is_x86_feature_detected!("pclmulqdq");
    // A build for such a CPU alone holds no tier beside its own code.
    !faster || cfg!(target_feature = "avx2") || tier() != Tier::base
}

/// `xmss_verify`.
#[must_use]
pub fn verify(pubkey: &PublicKeyBytes, message: &Message, signature: &SignatureBytes) -> bool {
    let (Ok(pubkey), Ok(signature)) = (
        xmss::PublicKey::from_bytes(pubkey),
        xmss::Signature::from_bytes(signature),
    ) else {
        return false;
    };
    pubkey.verify(message, &signature).is_ok()
}

fn claims(pairs: &[(PublicKeyBytes, Message)]) -> Option<Vec<(xmss::PublicKey, Message)>> {
    pairs
        .iter()
        .map(|(pubkey, message)| Some((xmss::PublicKey::from_bytes(pubkey).ok()?, *message)))
        .collect()
}

/// `stark_verify_aggregates`, the statements flattened to one `(public key, message)` pair
/// per signer: whether `proof` proves exactly that every pair was signed.
#[must_use]
pub fn verify_aggregate(pairs: &[(PublicKeyBytes, Message)], proof: &[u8]) -> bool {
    claims(pairs).is_some_and(|claims| Aggregate::from_bytes(proof, &claims, &[]).is_ok())
}

/// `stark_prove_aggregates`: the proof that every `(public key, message)` was signed, from
/// the signatures themselves. `None` when a signature does not verify or the prover fails.
///
/// Proving takes seconds and gigabytes; proofs run one at a time per process.
#[must_use]
pub fn aggregate(signed: &[(PublicKeyBytes, Message, SignatureBytes)]) -> Option<Vec<u8>> {
    let signed: Vec<_> = signed
        .iter()
        .map(|(pubkey, message, signature)| {
            Some((
                xmss::PublicKey::from_bytes(pubkey).ok()?,
                *message,
                xmss::Signature::from_bytes(signature).ok()?,
            ))
        })
        .collect::<Option<_>>()?;
    Some(lean_vm::aggregate(&[], &signed, &[]).ok()?.to_bytes())
}

/// A proof, with the `(public key, message)` pairs it proves.
pub type Proved = (Vec<(PublicKeyBytes, Message)>, Vec<u8>);

/// The most child aggregates one proof takes.
const MAX_CHILDREN: usize = 16;

/// `stark_merge_proofs`: one proof of everything `children` prove — each a proof with the
/// `(public key, message)` pairs it proves — and of `signed` besides, as [`aggregate`]
/// proves them. `None` when a child does not prove its pairs, a signature does not
/// verify, or the prover fails. More children than one proof takes are merged in groups
/// first.
#[must_use]
pub fn merge(
    children: &[Proved],
    signed: &[(PublicKeyBytes, Message, SignatureBytes)],
) -> Option<Vec<u8>> {
    let mut parts: Vec<Aggregate> = children
        .iter()
        .map(|(pairs, proof)| Aggregate::from_bytes(proof, &claims(pairs)?, &[]).ok())
        .collect::<Option<_>>()?;
    let signed: Vec<_> = signed
        .iter()
        .map(|(pubkey, message, signature)| {
            Some((
                xmss::PublicKey::from_bytes(pubkey).ok()?,
                *message,
                xmss::Signature::from_bytes(signature).ok()?,
            ))
        })
        .collect::<Option<_>>()?;
    while parts.len() > MAX_CHILDREN {
        parts = parts
            .chunks(MAX_CHILDREN)
            .map(|group| lean_vm::aggregate(&group.iter().collect::<Vec<_>>(), &[], &[]).ok())
            .collect::<Option<_>>()?;
    }
    let parts: Vec<&Aggregate> = parts.iter().collect();
    Some(lean_vm::aggregate(&parts, &signed, &[]).ok()?.to_bytes())
}

/// A validator's leanXMSS key over a range of leaves. A leaf signs once: the caller keeps
/// the record of which were used (`verity_node::beacon::signer`).
#[derive(Debug)]
pub struct SecretKey(xmss::SecretKey);

impl SecretKey {
    /// The key of `seed` able to sign with `leaves` only, as a testnet's keys are made: the
    /// full tree has 2^32 leaves. `None` for an empty range.
    #[must_use]
    pub fn pruned(seed: [u8; 32], leaves: RangeInclusive<u32>) -> Option<Self> {
        xmss::SecretKey::pruned(seed, leaves).ok().map(Self)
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
        self.0.sign(message, leaf).ok().map(|s| s.to_bytes())
    }
}
