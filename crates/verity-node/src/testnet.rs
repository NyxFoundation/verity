//! A local network's genesis: its configuration, its validators' keys and its genesis state.
//!
//! The specification defines no genesis for the PQ fork, so a network of this client starts
//! from the state the specification's own test helper builds
//! ([`verity_chain::genesis`]), with every fork active from epoch 0 and validators whose
//! keys are pruned to a range ([`verity_validator::keys`]). Only nodes of this client can
//! be expected to agree on such a genesis.

use verity_chain::{
    Context,
    genesis::{GenesisValidator, create_genesis_state},
};
use verity_crypto::{LeanXmss, hash};
use verity_types::{
    Config,
    preset::MIN_ACTIVATION_BALANCE,
    ssz::{ByteVector, encode},
};
use verity_validator::{KeyFile, ValidatorKey};

/// The configuration overrides of a local network, as the lines of a configuration file:
/// every fork at epoch 0, and the slot duration when one is given.
#[must_use]
pub fn config_overrides(slot_duration_ms: Option<u64>) -> String {
    let mut yaml = String::new();
    for fork in [
        "ALTAIR",
        "BELLATRIX",
        "CAPELLA",
        "DENEB",
        "ELECTRA",
        "FULU",
        "GLOAS",
        "HEZE",
        "PQ",
    ] {
        yaml.push_str(&format!("{fork}_FORK_EPOCH: 0\n"));
    }
    if let Some(slot_duration_ms) = slot_duration_ms {
        yaml.push_str(&format!("SLOT_DURATION_MS: {slot_duration_ms}\n"));
    }
    yaml
}

/// `config` with every fork at epoch 0.
#[must_use]
pub fn all_forks_at_genesis(mut config: Config) -> Config {
    config.altair_fork_epoch = 0;
    config.bellatrix_fork_epoch = 0;
    config.capella_fork_epoch = 0;
    config.deneb_fork_epoch = 0;
    config.electra_fork_epoch = 0;
    config.fulu_fork_epoch = 0;
    config.gloas_fork_epoch = 0;
    config.heze_fork_epoch = 0;
    config.pq_fork_epoch = 0;
    config
}

/// The key file of validator `index` of the network named by `network_seed`. The seeds are
/// derived, not random: whoever knows the network seed knows every key. That is what a
/// throwaway local network wants and nothing else does.
#[must_use]
pub fn key_file(network_seed: &[u8; 32], index: u64, last_leaf: u32, last_slot: u32) -> KeyFile {
    let seed = |tag: &[u8]| {
        let mut input = network_seed.to_vec();
        input.extend_from_slice(tag);
        input.extend_from_slice(&index.to_le_bytes());
        hash(&input)
    };
    KeyFile {
        xmss_seed: seed(b"xmss"),
        vrf_seed: seed(b"vrf"),
        first_leaf: 1,
        last_leaf,
        last_slot,
    }
}

/// The SSZ genesis state of a network whose validators hold `keys`, each with the minimum
/// activation balance and active from genesis.
pub fn genesis_state(
    config: &Config,
    genesis_time: u64,
    keys: &[ValidatorKey],
) -> Result<Vec<u8>, String> {
    let validators: Vec<GenesisValidator> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut address = [0u8; 20];
            address[12..].copy_from_slice(&(index as u64).to_be_bytes());
            GenesisValidator {
                pubkey: key.pubkey(),
                vrf_root: key.vrf_root(),
                withdrawal_address: ByteVector(address),
                balance: MIN_ACTIVATION_BALANCE,
            }
        })
        .collect();
    let state = create_genesis_state(
        Context::new(config, &LeanXmss),
        genesis_time,
        &validators,
        &[],
        MIN_ACTIVATION_BALANCE,
    )
    .map_err(|error| error.to_string())?;
    encode(&state).map_err(|error| error.to_string())
}
