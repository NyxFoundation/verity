//! The VRF tree behind the RANDAO reveal (EIP-8530): a validator commits to a tree of
//! per-slot secrets, and a proposer reveals its slot's secret with the leaf's branch.
//!
//! Transcribed from `ethereum/consensus-specs` branch `pq`, `specs/_features/pq/`
//! (`beacon-chain.md`, `fork.md`), at commit `4aa9b2e5`. What that fork changes in a
//! function Gloas or Heze already has sits beside that function, switched on
//! `state.is_pq()`; what is new is here.

use verity_types::Slot;
use verity_types::beacon::xmss::is_legacy_pubkey;
use verity_types::beacon::{BeaconState, BlsPubkey, PendingDeposit, VrfProof, VrfRoot};

use super::helpers::at;
use super::xmss::shake256;

const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
const LEGACY_VRF_ROOT_DOMAIN: u8 = 0x01;

/// `compute_legacy_vrf_root`.
#[must_use]
pub fn legacy_vrf_root(pubkey: &BlsPubkey) -> VrfRoot {
    shake256(&[pubkey, &[LEGACY_VRF_ROOT_DOMAIN]])
}

/// `compute_deposit_vrf_root`.
#[must_use]
pub fn deposit_vrf_root(deposit: &PendingDeposit) -> VrfRoot {
    if is_legacy_pubkey(&deposit.pubkey) {
        return legacy_vrf_root(&deposit.pubkey);
    }
    let mut root = [0; 40];
    root.copy_from_slice(&deposit.signature[..40]);
    root
}

/// `is_valid_vrf_proof`: `proof` reveals the secret that leaf `slot` of the tree under the
/// validator's VRF root commits to.
#[must_use]
pub fn is_valid_vrf_proof(
    state: &BeaconState,
    validator_index: u64,
    slot: Slot,
    proof: &VrfProof,
) -> bool {
    let Some(validator) = state.validators.get(at(validator_index)) else {
        return false;
    };
    // `compute_vrf_leaf`.
    let mut value = shake256(&[VRF_LEAF_DOMAIN, &proof[0], &slot.0.to_le_bytes()]);
    for (height, sibling) in proof[1..].iter().enumerate() {
        value = if slot.0 >> height & 1 == 1 {
            shake256(&[sibling, &value])
        } else {
            shake256(&[&value, sibling])
        };
    }
    value == validator.vrf_root
}
