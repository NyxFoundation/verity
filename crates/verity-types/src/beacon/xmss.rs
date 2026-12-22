//! leanXMSS in the beacon containers (EIP-8530): the public key, the signature, and the
//! STARK proof that stands for the signatures of a block's attestations.
//!
//! Transcribed from `ethereum/consensus-specs` branch `pq`, `specs/_features/pq/`, at
//! commit `4aa9b2e5` (leanVM 0.24 sizes).
//!
//! **A public key stays 48 bytes in memory.** The fork shortens `Validator.pubkey` and
//! `Builder.pubkey` to the 40 bytes of an `XMSSPubkey`, and names one in a deposit or a
//! request as `XMSS_DEPOSIT_PREFIX` — eight zero bytes — followed by those 40. A value of
//! that fork holds exactly that 48-byte form, and its layout drops the prefix on the wire
//! and in the root ([`xmss_pubkey`], [`deposit_pubkey`]). The registry is therefore
//! searched with the bytes a request carries, as before the fork.

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Node, Sha256Hasher};
use libssz_types::SszList;

use super::BlsPubkey;
use super::layout::{Field, Stored};
use super::preset::MAX_STARK_PROOF_SIZE;

/// `XMSSPubkey`: a leanXMSS public key, the Merkle root followed by the public parameter.
pub type XmssPubkey = [u8; 40];
/// `AttestationProof`: a STARK proof of the leanXMSS signatures of attestations.
pub type AttestationProof = SszList<u8, MAX_STARK_PROOF_SIZE>;
/// `XMSS_SIGNATURE_SIZE`.
pub const XMSS_SIGNATURE_SIZE: usize = 2264;
/// `XMSS_DEPOSIT_PREFIX`: what precedes an `XMSSPubkey` where 48 bytes name one.
pub const XMSS_DEPOSIT_PREFIX: [u8; 8] = [0; 8];

/// `XMSSSignature`: a leanXMSS signature — the leaf index, the randomizer, the chain
/// values, then the authentication path. Boxed: it is 2,264 bytes, and the containers
/// that hold one are moved about.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct XmssSignature(pub Box<[u8; XMSS_SIGNATURE_SIZE]>);

impl Default for XmssSignature {
    /// `XMSSSignature()`: all zero bytes, which is what a self-built bid carries.
    fn default() -> Self {
        Self(Box::new([0; XMSS_SIGNATURE_SIZE]))
    }
}

impl core::fmt::Debug for XmssSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "XmssSignature({:02x?}…)", &self.0[..8])
    }
}

impl XmssSignature {
    /// The signature's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XMSS_SIGNATURE_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for XmssSignature {
    type Error = core::array::TryFromSliceError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(Box::new(bytes.try_into()?)))
    }
}

impl SszEncode for XmssSignature {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        XMSS_SIGNATURE_SIZE
    }

    fn encoded_len(&self) -> usize {
        XMSS_SIGNATURE_SIZE
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.0[..]);
    }
}

impl SszDecode for XmssSignature {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        XMSS_SIGNATURE_SIZE
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::try_from(bytes).map_err(|_| DecodeError::InvalidFixedLength {
            expected: XMSS_SIGNATURE_SIZE,
            got: bytes.len(),
        })
    }
}

impl HashTreeRoot for XmssSignature {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        self.0.hash_tree_root(hasher)
    }
}

/// The 40 bytes of the `XMSSPubkey` a PQ value's 48-byte public key holds.
#[must_use]
pub fn xmss_pubkey(pubkey: &BlsPubkey) -> XmssPubkey {
    let mut key = [0; 40];
    key.copy_from_slice(&pubkey[8..]);
    key
}

/// `Bytes48(XMSS_DEPOSIT_PREFIX + pubkey)`: how 48 bytes name an `XMSSPubkey`, and how a
/// PQ value holds one.
#[must_use]
pub fn deposit_pubkey(pubkey: &XmssPubkey) -> BlsPubkey {
    let mut key = [0; 48];
    key[8..].copy_from_slice(pubkey);
    key
}

/// `is_legacy_pubkey`: whether 48 bytes are a BLS public key rather than a prefixed
/// `XMSSPubkey`.
#[must_use]
pub fn is_legacy_pubkey(pubkey: &BlsPubkey) -> bool {
    pubkey[..8] != XMSS_DEPOSIT_PREFIX
}

/// A public key: 48 bytes in the container, the last 40 of them in a PQ layout.
impl Stored<XmssPubkey> for BlsPubkey {
    fn stored(&self) -> Field<'_, XmssPubkey> {
        Field::Owned(xmss_pubkey(self))
    }

    fn store(value: XmssPubkey) -> Self {
        deposit_pubkey(&value)
    }
}
