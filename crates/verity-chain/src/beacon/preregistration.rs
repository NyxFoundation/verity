//! Preregistration of leanXMSS keys (EIP-8205): a key and a VRF root registered through a
//! predeploy contract before the deposit that creates their validator or builder.
//!
//! Transcribed from `ethereum/consensus-specs` branch `pq`, `specs/_features/pq/`
//! (`beacon-chain.md`, `fork.md`), at commit `4aa9b2e5`. What that fork changes in a
//! function Gloas or Heze already has sits beside that function, switched on
//! `state.is_pq()`; what is new is here.

use verity_types::beacon::{
    BeaconState, BuilderPreregistration, BuilderPreregistrationRequest, ValidatorPreregistration,
    ValidatorPreregistrationRequest, XmssPubkey,
};

use super::helpers::{self, Edit};
use super::xmss::deposit_key;
use verity_types::beacon::xmss::deposit_pubkey;

/// `PREREGISTRATIONS_LIMIT`.
pub const PREREGISTRATIONS_LIMIT: usize = 1 << 19;
/// `PREREGISTRATION_EXPIRY_EPOCHS`.
pub const PREREGISTRATION_EXPIRY_EPOCHS: u64 = 1 << 13;

/// `process_preregistration_expiry`: against the epoch of the latest payload, whose
/// requests are not applied until the next block.
pub fn process_preregistration_expiry(state: &mut BeaconState) {
    let latest_payload_epoch = helpers::epoch_at(state.latest_execution_payload_bid.slot);
    if let Some(preregistrations) = &mut state.validator_preregistrations {
        preregistrations.edit(|preregistrations| {
            preregistrations
                .retain(|preregistration| latest_payload_epoch < preregistration.expiry_epoch);
        });
    }
    if let Some(preregistrations) = &mut state.builder_preregistrations {
        preregistrations.edit(|preregistrations| {
            preregistrations
                .retain(|preregistration| latest_payload_epoch < preregistration.expiry_epoch);
        });
    }
}

/// `get_validator_preregistration`, and `remove_validator_preregistration` when `take`.
pub fn validator_preregistration(
    state: &mut BeaconState,
    pubkey: &XmssPubkey,
    take: bool,
) -> Option<ValidatorPreregistration> {
    let preregistrations = state.validator_preregistrations.as_mut()?;
    let position = preregistrations
        .iter()
        .position(|preregistration| preregistration.pubkey == *pubkey)?;
    let found = preregistrations[position];
    if take {
        preregistrations.edit(|preregistrations| preregistrations.remove(position));
    }
    Some(found)
}

/// `get_builder_preregistration`, and `remove_builder_preregistration` when `take`.
pub fn builder_preregistration(
    state: &mut BeaconState,
    pubkey: &XmssPubkey,
    take: bool,
) -> Option<BuilderPreregistration> {
    let preregistrations = state.builder_preregistrations.as_mut()?;
    let position = preregistrations
        .iter()
        .position(|preregistration| preregistration.pubkey == *pubkey)?;
    let found = preregistrations[position];
    if take {
        preregistrations.edit(|preregistrations| preregistrations.remove(position));
    }
    Some(found)
}

/// `process_validator_preregistration_request`: ignored when the preregistrations are
/// full or the key is already preregistered, a validator, or in a pending deposit.
pub fn process_validator_preregistration_request(
    state: &mut BeaconState,
    request: &ValidatorPreregistrationRequest,
) {
    let key = deposit_pubkey(&request.pubkey);
    let expiry_epoch = helpers::current_epoch(state) + PREREGISTRATION_EXPIRY_EPOCHS;
    if validator_preregistration(state, &request.pubkey, false).is_some()
        || helpers::validator_index(state, &key).is_some()
        // `is_pending_validator`.
        || state
            .pending_deposits
            .iter()
            .any(|deposit| deposit_key(state, &deposit.pubkey) == key)
    {
        return;
    }
    if let Some(preregistrations) = &mut state.validator_preregistrations
        && preregistrations.len() < PREREGISTRATIONS_LIMIT
    {
        preregistrations.push(ValidatorPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            vrf_root: request.vrf_root,
            expiry_epoch,
        });
    }
}

/// `process_builder_preregistration_request`: ignored when the preregistrations are full
/// or the key is already preregistered or a builder.
pub fn process_builder_preregistration_request(
    state: &mut BeaconState,
    request: &BuilderPreregistrationRequest,
) {
    let key = deposit_pubkey(&request.pubkey);
    let expiry_epoch = helpers::current_epoch(state) + PREREGISTRATION_EXPIRY_EPOCHS;
    if builder_preregistration(state, &request.pubkey, false).is_some()
        || state.builders.iter().any(|builder| builder.pubkey == key)
    {
        return;
    }
    if let Some(preregistrations) = &mut state.builder_preregistrations
        && preregistrations.len() < PREREGISTRATIONS_LIMIT
    {
        preregistrations.push(BuilderPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            expiry_epoch,
        });
    }
}
