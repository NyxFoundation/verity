//! A validator's keys: its XMSS signing key and its VRF key, and the BLS key it signs with
//! before the upgrade when its network starts in Heze.
//!
//! The specification's keys cover `2^32` leaves and slots, and growing one hashes all of
//! them, which takes hours. A key file therefore states the range its keys were grown over,
//! and the keys are *pruned* to it: a pruned key's public key is not the full key's, so the
//! range is part of the key's identity and a validator registered with a pruned key can only
//! ever sign inside it. That is right for a test network and wrong for a real one; a real
//! key is `first..=last` over the whole range.

use std::fmt;

use verity_chain::validator::XmssSign;
use verity_crypto::{XmssSecretKey, vrf::VrfKey};
use verity_types::{
    BLSPubkey, Bytes36, VRFProof, VRFRoot, XMSSPubkey, XMSSSignature, ssz::ByteVector,
};

/// What a key file holds: two seeds and the ranges their keys are grown over.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFile {
    pub xmss_seed: [u8; 32],
    pub vrf_seed: [u8; 32],
    /// The leaves the XMSS key can sign at. Leaf 0 signs the key's registration, so a
    /// registered key signs from leaf 1.
    pub first_leaf: u32,
    pub last_leaf: u32,
    /// The slots the VRF key can reveal: `0..=last_slot`.
    pub last_slot: u32,
    /// The BLS secret key of the validator before the upgrade, when its network starts in
    /// Heze.
    pub bls_secret: Option<[u8; 32]>,
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The seeds are secrets.
        write!(
            f,
            "KeyFile(leaves {}..={}, slots 0..={})",
            self.first_leaf, self.last_leaf, self.last_slot
        )
    }
}

/// Why a key file could not be read or its keys grown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validator key: {}", self.0)
    }
}

impl std::error::Error for KeyError {}

impl KeyFile {
    /// The file's text: one `name: value` per line.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = format!(
            "xmss_seed: {}\nvrf_seed: {}\nfirst_leaf: {}\nlast_leaf: {}\nlast_slot: {}\n",
            hex::encode(self.xmss_seed),
            hex::encode(self.vrf_seed),
            self.first_leaf,
            self.last_leaf,
            self.last_slot
        );
        if let Some(secret) = self.bls_secret {
            text.push_str(&format!("bls_secret: {}\n", hex::encode(secret)));
        }
        text
    }

    pub fn from_text(text: &str) -> Result<Self, KeyError> {
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .map(str::trim)
                .ok_or_else(|| KeyError(format!("no `{name}`")))
        };
        let seed = |name: &str| {
            let mut seed = [0u8; 32];
            hex::decode_to_slice(field(name)?, &mut seed)
                .map_err(|_| KeyError(format!("`{name}` is not 32 bytes of hex")))?;
            Ok::<_, KeyError>(seed)
        };
        let number = |name: &str| {
            field(name)?
                .parse::<u32>()
                .map_err(|_| KeyError(format!("`{name}` is not a number")))
        };
        Ok(Self {
            xmss_seed: seed("xmss_seed")?,
            vrf_seed: seed("vrf_seed")?,
            first_leaf: number("first_leaf")?,
            last_leaf: number("last_leaf")?,
            last_slot: number("last_slot")?,
            bls_secret: match field("bls_secret") {
                Ok(_) => Some(seed("bls_secret")?),
                Err(_) => None,
            },
        })
    }

    /// Grow the keys.
    pub fn grow(&self) -> Result<ValidatorKey, KeyError> {
        if self.first_leaf == 0 || self.first_leaf > self.last_leaf {
            return Err(KeyError(
                "the leaves of a registered key start at 1".to_string(),
            ));
        }
        let xmss = XmssSecretKey::pruned(self.xmss_seed, self.first_leaf..=self.last_leaf)
            .map_err(|error| KeyError(error.to_string()))?;
        let vrf = VrfKey::pruned(self.vrf_seed, 0..=self.last_slot)
            .map_err(|error| KeyError(error.to_string()))?;
        let bls = match self.bls_secret {
            Some(secret) => Some((
                secret,
                ByteVector(
                    verity_crypto::bls::sk_to_pk(&secret)
                        .ok_or_else(|| KeyError("`bls_secret` is not a BLS secret key".into()))?,
                ),
            )),
            None => None,
        };
        Ok(ValidatorKey {
            xmss,
            vrf,
            first_leaf: self.first_leaf,
            last_leaf: self.last_leaf,
            bls,
        })
    }
}

/// A validator's grown keys.
pub struct ValidatorKey {
    xmss: XmssSecretKey,
    vrf: VrfKey,
    first_leaf: u32,
    last_leaf: u32,
    bls: Option<([u8; 32], BLSPubkey)>,
}

impl ValidatorKey {
    /// The validator's BLS public key before the upgrade, when it has one.
    #[must_use]
    pub fn bls_pubkey(&self) -> Option<BLSPubkey> {
        self.bls.map(|(_, pubkey)| pubkey)
    }

    /// The BLS secret key.
    #[must_use]
    pub fn bls_secret(&self) -> Option<&[u8; 32]> {
        self.bls.as_ref().map(|(secret, _)| secret)
    }

    /// The 72 bytes a validator registers for the upgrade: its XMSS public key, then its
    /// VRF root.
    #[must_use]
    pub fn pq_data(&self) -> [u8; 72] {
        let mut data = [0u8; 72];
        data[..36].copy_from_slice(&self.xmss.pubkey());
        data[36..].copy_from_slice(&self.vrf.root());
        data
    }

    #[must_use]
    pub fn pubkey(&self) -> XMSSPubkey {
        ByteVector(self.xmss.pubkey())
    }

    #[must_use]
    pub fn vrf_root(&self) -> VRFRoot {
        ByteVector(self.vrf.root())
    }

    /// The first leaf a duty may sign at.
    #[must_use]
    pub fn first_leaf(&self) -> u64 {
        u64::from(self.first_leaf)
    }

    /// The last leaf the key can sign at.
    #[must_use]
    pub fn last_leaf(&self) -> u64 {
        u64::from(self.last_leaf)
    }

    /// `compute_vrf_proof(vrf_seed, slot)`.
    #[must_use]
    pub fn vrf_proof(&self, slot: u64) -> Option<VRFProof> {
        let proof = self.vrf.proof(slot).ok()?;
        VRFProof::try_from(
            proof
                .iter()
                .map(|node| ByteVector(*node))
                .collect::<Vec<_>>(),
        )
        .ok()
    }
}

impl XmssSign for ValidatorKey {
    fn xmss_sign(&self, leaf_index: u64, message: &Bytes36) -> Option<XMSSSignature> {
        self.xmss
            .xmss_sign(leaf_index, &message.0)
            .ok()
            .map(ByteVector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_round_trips_and_hides_its_seeds() {
        let file = KeyFile {
            xmss_seed: [3; 32],
            vrf_seed: [4; 32],
            first_leaf: 1,
            last_leaf: 64,
            last_slot: 255,
            bls_secret: Some([5; 32]),
        };
        assert_eq!(KeyFile::from_text(&file.to_text()), Ok(file.clone()));
        assert!(!format!("{file:?}").contains("0303"));
        assert!(KeyFile::from_text("xmss_seed: 00").is_err());
    }

    #[test]
    fn a_grown_key_signs_inside_its_range_only() {
        let key = KeyFile {
            xmss_seed: [3; 32],
            vrf_seed: [4; 32],
            first_leaf: 1,
            last_leaf: 4,
            last_slot: 7,
            bls_secret: None,
        }
        .grow()
        .expect("keys");
        let message = Bytes36::default();
        let signature = key.xmss_sign(2, &message).expect("a leaf of the key");
        assert!(verity_crypto::xmss::xmss_verify(
            &key.pubkey().0,
            &message.0,
            &signature.0
        ));
        assert_eq!(verity_crypto::xmss::xmss_leaf_index(&signature.0), 2);
        assert!(key.xmss_sign(5, &message).is_none());
        let proof = key.vrf_proof(7).expect("a slot of the key");
        let raw: Vec<[u8; 36]> = proof.iter().map(|node| node.0).collect();
        let raw: [[u8; 36]; 33] = raw.try_into().expect("33 nodes");
        assert!(verity_crypto::vrf::vrf_verify(&key.vrf_root().0, 7, &raw));
        assert!(key.vrf_proof(8).is_none());
        let zero = KeyFile {
            xmss_seed: [3; 32],
            vrf_seed: [4; 32],
            first_leaf: 0,
            last_leaf: 4,
            last_slot: 7,
            bls_secret: None,
        };
        assert!(zero.grow().is_err());
    }
}
