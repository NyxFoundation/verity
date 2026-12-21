//! Registration of post-quantum material (Heze, EIP-8483).
//!
//! Transcribed from `specs/heze/beacon-chain.md` of `ethereum/consensus-specs` at
//! `v1.7.0`. A validator or a builder registers, from its withdrawal or execution address
//! and through a predeploy contract, the material a later fork will take its post-quantum
//! key from; a validator may instead register a consolidation into another. Heze gives
//! the material no meaning beyond keeping its first 40 bytes unique: these functions keep
//! the two lists in the state, and nothing reads them.
//!
//! An invalid request is ignored, never an invalid block — it comes from the execution
//! layer, which the proposer does not control.

use verity_types::ValidatorIndex;
use verity_types::beacon::{
    BeaconState, BlsPubkey, BuilderPqRegistration, BuilderPqRegistrationRequest,
    ValidatorPqRegistration, ValidatorPqRegistrationRequest,
};

use super::helpers::{self, Edit, FAR_FUTURE_EPOCH, at};

/// How much of a registration's material must be unique: the public key.
const PQ_PUBKEY_LENGTH: usize = 40;

/// `remove_validator_pq_registration`: by swapping the last registration into its place.
/// Nothing to do in a Gloas state, which has none.
pub fn remove_validator_pq_registration(state: &mut BeaconState, validator_index: u64) {
    if let Some(registrations) = &mut state.validator_pq_registrations {
        registrations.edit(|registrations| {
            if let Some(position) = registrations
                .iter()
                .position(|registration| registration.validator_index.0 == validator_index)
            {
                registrations.swap_remove(position);
            }
        });
    }
}

/// `remove_builder_pq_registration`.
pub fn remove_builder_pq_registration(state: &mut BeaconState, builder_pubkey: &BlsPubkey) {
    if let Some(registrations) = &mut state.builder_pq_registrations {
        registrations.edit(|registrations| {
            if let Some(position) = registrations
                .iter()
                .position(|registration| registration.builder_pubkey == *builder_pubkey)
            {
                registrations.swap_remove(position);
            }
        });
    }
}

/// `process_validator_pq_registration_request`: one step of the transition, public so
/// that the consensus-spec vectors can run it alone.
pub fn process_validator_pq_registration_request(
    state: &mut BeaconState,
    request: &ValidatorPqRegistrationRequest,
) {
    let Some(validator_index) = helpers::validator_index(state, &request.validator_pubkey) else {
        return;
    };
    let validator = &state.validators[at(validator_index)];
    if validator.exit_epoch != FAR_FUTURE_EPOCH
        || !helpers::has_execution_credential(validator)
        || helpers::credential_address(&validator.withdrawal_credentials) != request.source_address
    {
        return;
    }
    let slot = state.slot;
    let current_epoch = helpers::current_epoch(state);
    let registered: &[ValidatorPqRegistration] = state
        .validator_pq_registrations
        .as_deref()
        .unwrap_or_default();

    // A request whose first 32 bytes of material are zero is a consolidation.
    let (target_index, pq_data) = if request.pq_data[..32] == [0u8; 32] {
        // The last 48 bytes are the target's public key.
        let mut target_pubkey = [0u8; 48];
        target_pubkey.copy_from_slice(&request.pq_data[32..]);
        let Some(target_index) = helpers::validator_index(state, &target_pubkey) else {
            return;
        };
        if target_index == validator_index
            || request.sweep_threshold != 0
            || !helpers::is_active(&state.validators[at(target_index)], current_epoch)
            // The target has registered for itself.
            || !registered.iter().any(|registration| {
                registration.validator_index.0 == target_index
                    && registration.target_index == registration.validator_index
            })
        {
            return;
        }
        (target_index, [0u8; 80])
    } else {
        // The public key is not another validator's.
        if registered.iter().any(|registration| {
            registration.validator_index.0 != validator_index
                && registration.pq_data[..PQ_PUBKEY_LENGTH] == request.pq_data[..PQ_PUBKEY_LENGTH]
        }) {
            return;
        }
        (validator_index, request.pq_data)
    };

    let written = ValidatorPqRegistration {
        validator_index: ValidatorIndex(validator_index),
        pq_data,
        target_index: ValidatorIndex(target_index),
        sweep_threshold: request.sweep_threshold,
        slot,
    };
    if let Some(registrations) = &mut state.validator_pq_registrations {
        registrations.edit(|registrations| {
            match registrations
                .iter_mut()
                .find(|registration| registration.validator_index.0 == validator_index)
            {
                Some(registration) => *registration = written,
                None => registrations.push(written),
            }
        });
    }
}

/// `process_builder_pq_registration_request`: one step of the transition, public so that
/// the consensus-spec vectors can run it alone.
pub fn process_builder_pq_registration_request(
    state: &mut BeaconState,
    request: &BuilderPqRegistrationRequest,
) {
    let Some(builder) = state
        .builders
        .iter()
        .find(|builder| builder.pubkey == request.builder_pubkey)
    else {
        return;
    };
    if builder.withdrawable_epoch != FAR_FUTURE_EPOCH
        || builder.execution_address != request.source_address
    {
        return;
    }
    let written = BuilderPqRegistration {
        builder_pubkey: request.builder_pubkey,
        pq_data: request.pq_data,
        slot: state.slot,
    };
    if let Some(registrations) = &mut state.builder_pq_registrations {
        // The material is not registered already, by this builder or another.
        if registrations
            .iter()
            .any(|registration| registration.pq_data == request.pq_data)
        {
            return;
        }
        registrations.edit(|registrations| {
            match registrations
                .iter_mut()
                .find(|registration| registration.builder_pubkey == request.builder_pubkey)
            {
                Some(registration) => *registration = written,
                None => registrations.push(written),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::fork_choice::tests::state;
    use super::super::{ChainConfig, upgrade_to_heze};
    use super::*;

    const ADDRESS: [u8; 20] = [0xaa; 20];

    /// A Heze state of three validators, each with its own key and `ADDRESS` as its
    /// withdrawal address.
    fn heze_state() -> BeaconState {
        let mut state = state(3);
        state.validators.edit(|validators| {
            for (index, validator) in validators.iter_mut().enumerate() {
                validator.pubkey = [index as u8 + 1; 48];
                validator.withdrawal_credentials[0] = helpers::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
                validator.withdrawal_credentials[12..].copy_from_slice(&ADDRESS);
            }
        });
        upgrade_to_heze(&ChainConfig::default(), &mut state);
        state
    }

    fn request(validator: u8, pq_data: [u8; 80]) -> ValidatorPqRegistrationRequest {
        ValidatorPqRegistrationRequest {
            source_address: ADDRESS,
            validator_pubkey: [validator + 1; 48],
            pq_data,
            sweep_threshold: 0,
        }
    }

    fn registered(state: &BeaconState) -> Vec<(u64, u64)> {
        state
            .validator_pq_registrations
            .iter()
            .flatten()
            .map(|registration| (registration.validator_index.0, registration.target_index.0))
            .collect()
    }

    #[test]
    fn should_make_the_state_a_heze_one_when_it_is_upgraded() {
        let mut state = state(1);
        assert!(!state.is_heze());
        upgrade_to_heze(&ChainConfig::default(), &mut state);
        assert!(state.is_heze());
        assert_eq!(state.fork.current_version, [8, 0, 0, 0]);
        assert_eq!(registered(&state), []);
    }

    #[test]
    fn should_record_a_registration_when_the_withdrawal_address_asks() {
        let mut state = heze_state();
        process_validator_pq_registration_request(&mut state, &request(0, [5; 80]));
        assert_eq!(registered(&state), [(0, 0)]);

        // From another address: ignored.
        let mut foreign = request(1, [6; 80]);
        foreign.source_address = [0xbb; 20];
        process_validator_pq_registration_request(&mut state, &foreign);
        assert_eq!(registered(&state), [(0, 0)]);
    }

    #[test]
    fn should_ignore_a_registration_when_the_key_is_another_validators() {
        let mut state = heze_state();
        process_validator_pq_registration_request(&mut state, &request(0, [5; 80]));
        // The same first 40 bytes, whatever follows.
        let mut same_key = [5; 80];
        same_key[79] = 9;
        process_validator_pq_registration_request(&mut state, &request(1, same_key));
        assert_eq!(registered(&state), [(0, 0)]);
        // Its own key again is an update, not a second entry.
        process_validator_pq_registration_request(&mut state, &request(0, same_key));
        assert_eq!(registered(&state), [(0, 0)]);
    }

    #[test]
    fn should_record_a_consolidation_only_into_a_validator_registered_for_itself() {
        let mut state = heze_state();
        // Zero material, then the target's public key.
        let mut into_second = [0u8; 80];
        into_second[32..].copy_from_slice(&[2; 48]);
        process_validator_pq_registration_request(&mut state, &request(0, into_second));
        assert_eq!(registered(&state), []);

        process_validator_pq_registration_request(&mut state, &request(1, [5; 80]));
        process_validator_pq_registration_request(&mut state, &request(0, into_second));
        assert_eq!(registered(&state), [(1, 1), (0, 1)]);
    }

    #[test]
    fn should_drop_the_registration_when_the_validator_is_removed() {
        let mut state = heze_state();
        for validator in 0..3 {
            process_validator_pq_registration_request(
                &mut state,
                &request(validator, [validator + 5; 80]),
            );
        }
        // The last takes the removed one's place.
        remove_validator_pq_registration(&mut state, 0);
        assert_eq!(registered(&state), [(2, 2), (1, 1)]);
    }

    #[test]
    fn should_record_nothing_when_the_state_is_a_gloas_one() {
        let mut state = state(1);
        process_validator_pq_registration_request(&mut state, &request(0, [5; 80]));
        remove_validator_pq_registration(&mut state, 0);
        assert!(state.validator_pq_registrations.is_none());
    }
}
