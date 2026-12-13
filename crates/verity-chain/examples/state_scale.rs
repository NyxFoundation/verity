//! What one slot costs on a mainnet-sized state: a genesis state of 1,000,000 validators at
//! the mainnet preset, then `hash_tree_root` of it, `process_slots` over one slot, and over
//! the epoch boundary.
//!
//! `cargo run -p verity-chain --release --example state_scale [VALIDATORS]`

use std::time::Instant;

use verity_chain::{
    Context,
    genesis::{GenesisValidator, create_genesis_state},
    state_transition::{hash_tree_root, process_slots},
};
use verity_crypto::StubXmss;
use verity_types::{
    Config,
    preset::{MIN_ACTIVATION_BALANCE, PRESET_BASE, SLOTS_PER_EPOCH},
    ssz::ByteVector,
};

fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_000_000);
    let config = Config::preset();
    // No signature is checked here.
    let ctx = Context::new(&config, &StubXmss);
    let validators: Vec<GenesisValidator> = (0..count)
        .map(|index| {
            let mut key = [0u8; 36];
            key[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let mut vrf = [1u8; 36];
            vrf[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let mut address = [0u8; 20];
            address[12..].copy_from_slice(&(index as u64).to_be_bytes());
            GenesisValidator {
                pubkey: ByteVector(key),
                vrf_root: ByteVector(vrf),
                withdrawal_address: ByteVector(address),
                balance: MIN_ACTIVATION_BALANCE,
            }
        })
        .collect();
    let started = Instant::now();
    let mut state = create_genesis_state(ctx, 0, &validators, &[], MIN_ACTIVATION_BALANCE)
        .expect("a genesis state");
    drop(validators);
    println!(
        "{PRESET_BASE} preset, {count} validators: genesis state in {:?}",
        started.elapsed()
    );

    for round in 0..3 {
        let started = Instant::now();
        let root = hash_tree_root(&state).expect("a root");
        println!(
            "hash_tree_root #{round}: {:?} ({})",
            started.elapsed(),
            hex(&root.0[..4])
        );
    }

    let started = Instant::now();
    process_slots(ctx, &mut state, 1).expect("one slot");
    println!("process_slots, one slot: {:?}", started.elapsed());

    let started = Instant::now();
    process_slots(ctx, &mut state, SLOTS_PER_EPOCH - 1).expect("to the epoch's last slot");
    let walked = SLOTS_PER_EPOCH - 2;
    println!(
        "process_slots, {walked} more slots: {:?} ({:?} each)",
        started.elapsed(),
        started.elapsed() / walked as u32
    );

    let started = Instant::now();
    process_slots(ctx, &mut state, SLOTS_PER_EPOCH).expect("the epoch boundary");
    println!(
        "process_slots over the epoch boundary: {:?}",
        started.elapsed()
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
