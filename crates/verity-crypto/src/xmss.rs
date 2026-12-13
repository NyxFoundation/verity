//! leanXMSS signatures.

use core::ops::RangeInclusive;

use lean_pq::xmss::{PublicKey, SecretKey, Signature};

/// `XMSSPubkey`: 36 bytes.
pub type XMSSPubkey = [u8; 36];
/// `XMSSSignature`: 1894 bytes.
pub type XMSSSignature = [u8; 1894];
/// A signing root, `Bytes36`.
pub type Bytes36 = [u8; 36];

/// `xmss_verify(pubkey, message, signature)`: `true` only if `signature` is a signature of
/// `message` by `pubkey` at the leaf that `signature` carries.
pub fn xmss_verify(pubkey: &XMSSPubkey, message: &Bytes36, signature: &XMSSSignature) -> bool {
    let (Ok(pubkey), Ok(signature)) = (
        PublicKey::from_bytes(pubkey),
        Signature::from_bytes(signature),
    ) else {
        return false;
    };
    pubkey.verify(message, &signature).is_ok()
}

/// The index of the leaf `signature` was made at: its first 4 bytes, little-endian.
pub fn xmss_leaf_index(signature: &XMSSSignature) -> u64 {
    u64::from(u32::from_le_bytes([
        signature[0],
        signature[1],
        signature[2],
        signature[3],
    ]))
}

/// What the state transition and the gossip rules need from the signature scheme. One
/// implementation is real; the other exists only for reference tests generated with signing
/// switched off.
pub trait Xmss: Send + Sync {
    fn xmss_verify(
        &self,
        pubkey: &XMSSPubkey,
        message: &Bytes36,
        signature: &XMSSSignature,
    ) -> bool;

    fn xmss_leaf_index(&self, signature: &XMSSSignature) -> u64;
}

/// leanXMSS.
#[derive(Clone, Copy, Debug, Default)]
pub struct LeanXmss;

impl Xmss for LeanXmss {
    fn xmss_verify(
        &self,
        pubkey: &XMSSPubkey,
        message: &Bytes36,
        signature: &XMSSSignature,
    ) -> bool {
        xmss_verify(pubkey, message, signature)
    }

    fn xmss_leaf_index(&self, signature: &XMSSSignature) -> u64 {
        xmss_leaf_index(signature)
    }
}

/// The specification's test mode with XMSS inactive (`xmss.xmss_active = False`): every
/// signature verifies, and every signature is at the last leaf, so that no leaf is rejected.
#[cfg(feature = "reftest-stubs")]
#[derive(Clone, Copy, Debug, Default)]
pub struct StubXmss;

#[cfg(feature = "reftest-stubs")]
impl Xmss for StubXmss {
    fn xmss_verify(&self, _: &XMSSPubkey, _: &Bytes36, _: &XMSSSignature) -> bool {
        true
    }

    fn xmss_leaf_index(&self, _: &XMSSSignature) -> u64 {
        u64::from(u32::MAX)
    }
}

/// Why a key could not be built or could not sign.
#[derive(Debug)]
pub struct XmssKeyError(lean_pq::Error);

impl core::fmt::Display for XmssKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for XmssKeyError {}

/// A leanXMSS secret key.
///
/// The specification writes `xmss_sign(privkey, leaf_index, message)` with the 32-byte seed
/// as `privkey`. Growing a key from its seed hashes every one-time key of its range, so the
/// grown key is held here and [`Self::xmss_sign`] takes the place of that function.
///
/// The key keeps no record of the leaves it has signed at. A signer must never sign two
/// messages at the same leaf; the caller owns that record.
pub struct XmssSecretKey(SecretKey);

impl XmssSecretKey {
    /// The specification's key for `seed`: all `2^32` leaves. Takes hours.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SecretKey::from_seed(seed))
    }

    /// A key over `leaf_indices` only, for testnets. Its public key is not that of the full
    /// key of the same seed, so the range belongs with the seed.
    pub fn pruned(seed: [u8; 32], leaf_indices: RangeInclusive<u32>) -> Result<Self, XmssKeyError> {
        SecretKey::pruned(seed, leaf_indices)
            .map(Self)
            .map_err(XmssKeyError)
    }

    /// Rebuild a key from its seed, its public key and its cache, without hashing its range.
    pub fn from_cache_bytes(
        seed: [u8; 32],
        pubkey: &XMSSPubkey,
        cache: &[u8],
    ) -> Result<Self, XmssKeyError> {
        let pubkey = PublicKey::from_bytes(pubkey).map_err(XmssKeyError)?;
        SecretKey::from_cache_bytes(seed, &pubkey, cache)
            .map(Self)
            .map_err(XmssKeyError)
    }

    /// The key's cache: its range and the stored level of its tree. Not secret.
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        self.0.cache_to_bytes()
    }

    pub fn pubkey(&self) -> XMSSPubkey {
        self.0.public_key().to_bytes()
    }

    /// The leaves this key can sign at.
    pub fn leaf_indices(&self) -> RangeInclusive<u32> {
        self.0.leaf_indices()
    }

    /// `xmss_sign(privkey, leaf_index, message)`: the signature of `message` at `leaf_index`.
    pub fn xmss_sign(
        &self,
        leaf_index: u64,
        message: &Bytes36,
    ) -> Result<XMSSSignature, XmssKeyError> {
        let leaf_index = u32::try_from(leaf_index).map_err(|_| {
            XmssKeyError(lean_pq::Error::XmssLeafIndex {
                leaf_index: u32::MAX,
            })
        })?;
        self.0
            .sign(message, leaf_index)
            .map(|signature| signature.to_bytes())
            .map_err(XmssKeyError)
    }
}

impl core::fmt::Debug for XmssSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}
