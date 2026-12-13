//! The VRF tree: a Merkle tree of SHAKE256 whose leaf at index `slot` commits to a secret.
//! A proposer reveals the secret of its slot, with the leaf's branch, as its RANDAO reveal.

use core::ops::RangeInclusive;

use lean_pq::vrf::{self, Key};

/// `VRFRoot`: 36 bytes.
pub type VRFRoot = [u8; 36];
/// `VRFProof`: the slot's secret, then the 32 siblings of its leaf.
pub type VRFProof = [[u8; 36]; 33];

/// Whether `proof` reveals the secret that the leaf at index `slot` of the tree under `root`
/// commits to. The check of the specification's `is_valid_vrf_proof`, once the validator's
/// root is read from the state.
pub fn vrf_verify(root: &VRFRoot, slot: u64, proof: &VRFProof) -> bool {
    vrf::verify(root, slot, proof).is_ok()
}

/// Why a VRF key could not be built or could not open a slot.
#[derive(Debug)]
pub struct VrfKeyError(lean_pq::Error);

impl core::fmt::Display for VrfKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for VrfKeyError {}

/// A validator's VRF key: a seed and its tree.
#[derive(Clone, Debug)]
pub struct VrfKey(Key);

impl VrfKey {
    /// The key over the full tree. Hashes all `2^32` slots.
    pub fn new(seed: [u8; 32]) -> Self {
        Self(Key::new(seed))
    }

    /// A key over `slots` only, for testnets. Its root is not the full tree's.
    pub fn pruned(seed: [u8; 32], slots: RangeInclusive<u32>) -> Result<Self, VrfKeyError> {
        Key::pruned(seed, slots).map(Self).map_err(VrfKeyError)
    }

    pub fn from_cache_bytes(
        seed: [u8; 32],
        root: &VRFRoot,
        cache: &[u8],
    ) -> Result<Self, VrfKeyError> {
        Key::from_cache_bytes(seed, root, cache)
            .map(Self)
            .map_err(VrfKeyError)
    }

    pub fn cache_to_bytes(&self) -> Vec<u8> {
        self.0.cache_to_bytes()
    }

    pub fn root(&self) -> VRFRoot {
        self.0.root()
    }

    /// The proof of `slot`: its secret, then its leaf's branch.
    pub fn proof(&self, slot: u64) -> Result<VRFProof, VrfKeyError> {
        let narrow = u32::try_from(slot)
            .map_err(|_| VrfKeyError(lean_pq::Error::VrfSlot { slot: u32::MAX }))?;
        self.0.proof(narrow).map_err(VrfKeyError)
    }
}
