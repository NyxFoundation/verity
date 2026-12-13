//! A genesis state that starts in PQ.
//!
//! The specification defines no genesis for PQ: its only way into the fork is `upgrade_to_pq`.
//! A network that starts at PQ, such as a local one, still needs a first state, so this module
//! transcribes the one the specification's own tests start from, `create_genesis_state` and
//! `create_signed_genesis_block` of `test/helpers/genesis.py`, with the validators' keys given
//! by the caller instead of taken from the test key table. That choice is Verity's, not the
//! specification's.

use verity_types::ssz::{ByteVector, U256, hash_tree_root};
use verity_types::{
    AttestingSet, BeaconBlock, BeaconBlockBody, BeaconBlockHeader, BeaconState, Builder,
    BuilderPendingPayment, ExecutionAddress, ExecutionPayload, ExecutionPayloadAvailability,
    ExecutionPayloadBid, ExecutionRequests, Fork, Gwei, Hash32, PayloadTimelinessCommittee,
    PayloadTimelinessCommitteeWindow, ProposerLookahead, RandaoMixes, Root, SignedBeaconBlock,
    VRFRoot, Validator, XMSSPubkey, constants::*, preset::*,
};

use crate::{
    error::{Error, Result},
    execution_hash::compute_execution_block_hash,
    state_transition::*,
};

/// `GENESIS_ETH1_BLOCK_HASH` of the test helper: the first RANDAO mix.
pub const GENESIS_ETH1_BLOCK_HASH: [u8; 32] = [0xda; 32];

/// A validator of the genesis state.
#[derive(Clone, Debug)]
pub struct GenesisValidator {
    pub pubkey: XMSSPubkey,
    pub vrf_root: VRFRoot,
    /// The execution address its `0x01` or `0x02` withdrawal credentials name.
    pub withdrawal_address: ExecutionAddress,
    pub balance: Gwei,
}

/// A builder of the genesis state.
#[derive(Clone, Debug)]
pub struct GenesisBuilder {
    pub pubkey: XMSSPubkey,
    pub execution_address: ExecutionAddress,
    pub balance: Gwei,
}

/// `build_mock_validator`, with the keys given.
pub fn build_genesis_validator(genesis: &GenesisValidator) -> Validator {
    // Compounding credentials above MIN_ACTIVATION_BALANCE, as the helper chooses. Below it
    // the helper uses a BLS credential, which no PQ validator can have: 0x01 instead.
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
        vrf_root: genesis.vrf_root,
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

/// `get_sample_genesis_execution_payload`.
pub fn get_sample_genesis_execution_payload(eth1_block_hash: [u8; 32]) -> Result<ExecutionPayload> {
    let mut payload = ExecutionPayload {
        parent_hash: ByteVector([0x30; 32]),
        fee_recipient: ByteVector([0x42; 20]),
        state_root: ByteVector([0x20; 32]),
        receipts_root: ByteVector([0x20; 32]),
        logs_bloom: ByteVector([0x35; 256]),
        prev_randao: ByteVector(eth1_block_hash),
        block_number: 0,
        gas_limit: 30_000_000,
        base_fee_per_gas: {
            let mut wei = [0u8; 32];
            wei[..8].copy_from_slice(&1_000_000_000u64.to_le_bytes());
            U256(wei)
        },
        ..ExecutionPayload::default()
    };
    payload.block_hash =
        compute_execution_block_hash(&payload, Root::default(), &ExecutionRequests::default())?;
    Ok(payload)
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

/// `create_genesis_state`, in PQ: every validator whose effective balance reaches
/// `activation_threshold` is active from the genesis epoch.
pub fn create_genesis_state(
    ctx: Context<'_>,
    genesis_time: u64,
    validators: &[GenesisValidator],
    builders: &[GenesisBuilder],
    activation_threshold: Gwei,
) -> Result<BeaconState> {
    let mut state = BeaconState {
        genesis_time,
        fork: Fork {
            previous_version: ctx.config.heze_fork_version,
            current_version: ctx.config.pq_fork_version,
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
    state.previous_epoch_participation = vec![0u8; registry.len()].into();
    state.current_epoch_participation = vec![0u8; registry.len()].into();
    state.inactivity_scores = vec![0u64; registry.len()].into();
    // Every validator active at genesis is in the core of the first two epochs
    let mut core: Vec<u64> = registry
        .iter()
        .enumerate()
        .filter(|(_, validator)| validator.activation_epoch == GENESIS_EPOCH)
        .map(|(index, _)| index as u64)
        .collect();
    if core.is_empty() {
        return Err(Error::Assert("a genesis state has an active validator"));
    }
    state.validators = registry.into();
    // Not the helper's: past `ATTESTING_SET_LIMIT` "every validator active at genesis" is no
    // valid core. There the core is what `compute_core_indices_and_update_churn` makes its
    // target, the top `CORE_SIZE` by `get_core_rank`, in rank order as that function returns
    // it. Below the limit, the helper's core.
    if core.len() as u64 > ATTESTING_SET_LIMIT {
        let mut ranked = core
            .iter()
            .map(|index| Ok((get_core_rank(&state, GENESIS_EPOCH, *index)?, *index)))
            .collect::<Result<Vec<_>>>()?;
        ranked.sort_unstable();
        core = ranked
            .into_iter()
            .take(ctx.config.core_size as usize)
            .map(|(_, index)| index)
            .collect();
    }
    for epoch in [GENESIS_EPOCH, GENESIS_EPOCH + 1] {
        *at_mut(
            state.attesting_sets.as_mut_slice(),
            epoch % ATTESTING_SET_EPOCHS,
        )? = AttestingSet {
            epoch,
            core: core.clone().into(),
            ..AttestingSet::default()
        };
    }
    // Set genesis validators root for domain separation and chain versioning
    state.genesis_validators_root = ByteVector(hash_tree_root(&state.validators)?);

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
    state.builders = builders
        .iter()
        .map(|builder| Builder {
            pubkey: builder.pubkey,
            execution_address: builder.execution_address,
            balance: builder.balance,
            deposit_epoch: 0,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Builder::default()
        })
        .collect::<Vec<_>>()
        .into();
    state.execution_payload_availability =
        ExecutionPayloadAvailability::from_bools([true; SLOTS_PER_HISTORICAL_ROOT as usize]);
    state.builder_pending_payments =
        vec![BuilderPendingPayment::default(); 2 * SLOTS_PER_EPOCH as usize].try_into()?;
    state.ptc_window = initialize_ptc_window(&state)?;
    state.proposer_lookahead = initialize_proposer_lookahead(&state)?;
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
