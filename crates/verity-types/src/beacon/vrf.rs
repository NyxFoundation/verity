//! The VRF tree in the beacon containers (EIP-8530): the root a validator commits to and
//! the proof that reveals one slot's secret, which is the RANDAO reveal of that fork.
//!
//! Transcribed from `ethereum/consensus-specs` branch `pq`, `specs/_features/pq/`, at
//! commit `4aa9b2e5`.

use libssz_types::SszVector;

/// `VRFRoot`: the root of a validator's VRF tree.
pub type VrfRoot = [u8; 40];
/// `VRF_TREE_DEPTH`.
pub const VRF_TREE_DEPTH: usize = 32;
/// `VRFProof`: the secret a leaf of the VRF tree commits to, then the leaf's branch.
pub type VrfProof = SszVector<[u8; 40], { VRF_TREE_DEPTH + 1 }>;
