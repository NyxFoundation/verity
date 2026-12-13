//! A genesis state that starts in Heze, for a network that is to cross the upgrade.
//!
//! `create_genesis_state` and `create_signed_genesis_block` of the specification's
//! `test/helpers/genesis.py`, as [`crate::genesis`] transcribes them for PQ, with the
//! validators' keys given by the caller. Beyond the helper, each validator's post-quantum
//! registration is written into the state at slot 0, as if `process_validator_pq_registration_request`
//! had run before genesis: without it `upgrade_to_pq` has no key to give a validator. That
//! choice is Verity's, not the specification's.

use verity_types::{
    preset::*,
    ssz::{ByteVector, hash_tree_root},
};

use super::*;
use crate::{
    error::{Error, Result},
    genesis::{GENESIS_ETH1_BLOCK_HASH, get_sample_genesis_execution_payload},
    heze::{constants::*, types::*},
};

/// A validator of the genesis state.
#[derive(Clone, Debug)]
pub struct GenesisValidator {
    pub pubkey: BLSPubkey,
    /// The 72 bytes the validator registered for the upgrade: its XMSS public key and its
    /// VRF root.
    pub pq_data: Bytes72,
    /// The execution address its `0x01` or `0x02` withdrawal credentials name.
    pub withdrawal_address: ExecutionAddress,
    pub balance: Gwei,
}

/// `build_mock_validator`, with the keys given.
pub fn build_genesis_validator(genesis: &GenesisValidator) -> Validator {
    // Compounding credentials above MIN_ACTIVATION_BALANCE, as the helper chooses. Below it
    // the helper uses a BLS credential; an execution address is given here, so 0x01.
    let prefix = if genesis.balance > MIN_ACTIVATION_BALANCE {
        COMPOUNDING_WITHDRAWAL_PREFIX
    } else {
        ETH1_ADDRESS_WITHDRAWAL_PREFIX
    };
    let mut withdrawal_credentials = [0u8; 32];
    withdrawal_credentials[0] = prefix.0[0];
    withdrawal_credentials[12..].copy_from_slice(&genesis.withdrawal_address.0);
    Validator {
        pubkey: genesis.pubkey,
        withdrawal_credentials: ByteVector(withdrawal_credentials),
        effective_balance: (genesis.balance - genesis.balance % EFFECTIVE_BALANCE_INCREMENT)
            .min(MAX_EFFECTIVE_BALANCE_ELECTRA),
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    }
}

/// `initialize_proposer_lookahead`.
pub fn initialize_proposer_lookahead(state: &BeaconState) -> Result<ProposerLookahead> {
    let current_epoch = get_current_epoch(state);
    let mut lookahead = Vec::new();
    for i in 0..=MIN_SEED_LOOKAHEAD {
        lookahead.extend(
            get_beacon_proposer_indices(state, current_epoch + i)?
                .iter()
                .copied(),
        );
    }
    Ok(ProposerLookahead::try_from(lookahead)?)
}

/// `initialize_ptc_window`.
pub fn initialize_ptc_window(state: &BeaconState) -> Result<PayloadTimelinessCommitteeWindow> {
    let mut ptcs = vec![PayloadTimelinessCommittee::default(); SLOTS_PER_EPOCH as usize];
    let current_epoch = get_current_epoch(state);
    for e in 0..=MIN_SEED_LOOKAHEAD {
        let start_slot = compute_start_slot_at_epoch(current_epoch + e)?;
        for i in 0..SLOTS_PER_EPOCH {
            ptcs.push(compute_ptc(state, start_slot + i)?);
        }
    }
    Ok(PayloadTimelinessCommitteeWindow::try_from(ptcs)?)
}

/// `create_genesis_state`, in Heze: every validator whose effective balance reaches
/// `activation_threshold` is active from the genesis epoch.
pub fn create_genesis_state(
    ctx: Context<'_>,
    genesis_time: u64,
    validators: &[GenesisValidator],
    activation_threshold: Gwei,
) -> Result<BeaconState> {
    let mut state = BeaconState {
        genesis_time,
        fork: Fork {
            previous_version: ctx.config.gloas_fork_version,
            current_version: ctx.config.heze_fork_version,
            epoch: GENESIS_EPOCH,
        },
        randao_mixes: RandaoMixes::try_from(vec![
            ByteVector(GENESIS_ETH1_BLOCK_HASH);
            EPOCHS_PER_HISTORICAL_VECTOR as usize
        ])?,
        ..BeaconState::default()
    };

    state.balances = validators
        .iter()
        .map(|v| v.balance)
        .collect::<Vec<_>>()
        .into();
    let mut registry: Vec<Validator> = validators.iter().map(build_genesis_validator).collect();
    // Process genesis activations
    for validator in &mut registry {
        if validator.effective_balance >= activation_threshold {
            validator.activation_eligibility_epoch = GENESIS_EPOCH;
            validator.activation_epoch = GENESIS_EPOCH;
        }
    }
    if !registry
        .iter()
        .any(|validator| validator.activation_epoch == GENESIS_EPOCH)
    {
        return Err(Error::Assert("a genesis state has an active validator"));
    }
    state.previous_epoch_participation = vec![0u8; registry.len()].into();
    state.current_epoch_participation = vec![0u8; registry.len()].into();
    state.inactivity_scores = vec![0u64; registry.len()].into();
    state.validators = registry.into();
    // Set genesis validators root for domain separation and chain versioning
    state.genesis_validators_root = ByteVector(hash_tree_root(&state.validators)?);

    // Fill in sync committees
    state.current_sync_committee = get_next_sync_committee(&state)?;
    state.next_sync_committee = get_next_sync_committee(&state)?;

    // The sample payload's hash covers no field a fork after Electra added to the payload:
    // it is the same block in Heze as in PQ.
    let genesis_payload = get_sample_genesis_execution_payload(GENESIS_ETH1_BLOCK_HASH)?;
    state.latest_block_hash = genesis_payload.block_hash;
    state.latest_execution_payload_bid = ExecutionPayloadBid {
        // The genesis bid's block hash is the empty hash
        block_hash: Hash32::default(),
        parent_block_hash: genesis_payload.block_hash,
        gas_limit: genesis_payload.gas_limit,
        execution_requests_root: ByteVector(hash_tree_root(&ExecutionRequests::default())?),
        ..ExecutionPayloadBid::default()
    };
    let mut genesis_block_body = BeaconBlockBody::default();
    genesis_block_body.signed_execution_payload_bid.message =
        state.latest_execution_payload_bid.clone();
    state.latest_block_header = BeaconBlockHeader {
        body_root: ByteVector(hash_tree_root(&genesis_block_body)?),
        ..BeaconBlockHeader::default()
    };

    state.earliest_exit_epoch = GENESIS_EPOCH;
    state.execution_payload_availability =
        ExecutionPayloadAvailability::from_bools([true; SLOTS_PER_HISTORICAL_ROOT as usize]);
    state.builder_pending_payments =
        vec![BuilderPendingPayment::default(); 2 * SLOTS_PER_EPOCH as usize].try_into()?;
    state.ptc_window = initialize_ptc_window(&state)?;
    state.proposer_lookahead = initialize_proposer_lookahead(&state)?;

    // Verity's own: the registrations `upgrade_to_pq` reads, written at slot 0.
    state.validator_pq_registrations = validators
        .iter()
        .enumerate()
        .map(|(index, validator)| ValidatorPQRegistration {
            validator_index: index as u64,
            pq_data: validator.pq_data,
            slot: GENESIS_SLOT,
        })
        .collect::<Vec<_>>()
        .into();
    Ok(state)
}

/// `create_signed_genesis_block`.
pub fn create_signed_genesis_block(state: &BeaconState) -> Result<SignedBeaconBlock> {
    let mut genesis_block_body = BeaconBlockBody::default();
    genesis_block_body.signed_execution_payload_bid.message =
        state.latest_execution_payload_bid.clone();
    Ok(SignedBeaconBlock {
        message: BeaconBlock {
            state_root: ByteVector(hash_tree_root(state)?),
            body: genesis_block_body,
            ..BeaconBlock::default()
        },
        ..SignedBeaconBlock::default()
    })
}
