//! ssz-asm beside libssz on the beacon containers: the time of a decode and of a root.
//!
//! `cargo run --release -p verity-types --example beacon_ssz_bench -- <file name>=<raw SSZ> …`
//! where the name is a type's, as in `SignedBeaconBlock=block.ssz`. Without arguments it runs
//! on states it builds itself. Each row is the least of many runs.

use std::hint::black_box;
use std::time::{Duration, Instant};

use libssz::{SszDecode, SszEncode};
use libssz_merkle::Sha2Hasher;
use verity_ssz_sys::root_of_encoding;
use verity_types::beacon::ssz::{self, BeaconSsz};
use verity_types::beacon::{
    AggregateAndProof, AttestationData, BeaconBlock, BeaconBlockBody, BeaconBlockHeader,
    BeaconState, BlsToExecutionChange, ContributionAndProof, DataColumnSidecar,
    ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests, ForkData,
    PayloadAttestationData, PayloadAttestationMessage, ProposerPreferences,
    SignedAggregateAndProof, SignedBeaconBlock, SignedContributionAndProof,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    SingleAttestation, SyncAggregatorSelectionData, SyncCommitteeMessage, Validator, VoluntaryExit,
    Withdrawals,
};

/// The least time of one call, over about 150 ms of batches.
fn least<R>(mut call: impl FnMut() -> R) -> Duration {
    let started = Instant::now();
    black_box(call());
    let once = started.elapsed().max(Duration::from_nanos(20));
    let batch = u32::try_from((200_000 / once.as_nanos()).max(1)).unwrap_or(1);
    let mut best = Duration::MAX;
    let started = Instant::now();
    let mut rounds = 0;
    while rounds < 3 || started.elapsed() < Duration::from_millis(150) {
        let round = Instant::now();
        for _ in 0..batch {
            black_box(call());
        }
        best = best.min(round.elapsed() / batch);
        rounds += 1;
    }
    best
}

fn row<T: BeaconSsz>(label: &str, bytes: &[u8]) {
    let value = T::from_ssz_bytes(bytes).expect("an encoding");
    assert_eq!(value.to_ssz(), bytes);
    assert_eq!(
        ssz::hash_tree_root(&value),
        value.hash_tree_root(&Sha2Hasher)
    );
    let decode = [
        least(|| T::from_ssz_bytes(black_box(bytes))),
        least(|| ssz::decode::<T>(black_box(bytes))),
    ];
    let root = [
        least(|| black_box(&value).hash_tree_root(&Sha2Hasher)),
        least(|| ssz::hash_tree_root(black_box(&value))),
    ];
    let ratio = |[before, after]: [Duration; 2]| after.as_secs_f64() / before.as_secs_f64();
    println!(
        "| {label} | {} | {:?} | {:?} | {:.2} | {:?} | {:?} | {:.2} |",
        bytes.len(),
        decode[0],
        decode[1],
        ratio(decode),
        root[0],
        root[1],
        ratio(root),
    );
}

macro_rules! by_name {
    ($name:expr, $bytes:expr; $($type:ident,)*) => {
        match $name {
            $(stringify!($type) => row::<$type>($name, $bytes),)*
            other => panic!("no such type: {other}"),
        }
    };
}

fn state_with(template: &BeaconState, validators: u32) -> Vec<u8> {
    let mut state = template.clone();
    state.validators = (0..validators)
        .map(|index| {
            let mut pubkey = [7u8; 48];
            pubkey[..4].copy_from_slice(&index.to_le_bytes());
            Validator {
                pubkey,
                withdrawal_credentials: [1; 32],
                effective_balance: 32_000_000_000,
                slashed: false,
                activation_eligibility_epoch: 0,
                activation_epoch: 0,
                exit_epoch: u64::MAX,
                withdrawable_epoch: u64::MAX,
            }
        })
        .collect::<Vec<_>>()
        .into();
    state.balances = vec![32_000_000_001; validators as usize].into();
    state.previous_epoch_participation = vec![7; validators as usize].into();
    state.current_epoch_participation = vec![3; validators as usize].into();
    state.inactivity_scores = vec![0; validators as usize].into();
    state.to_ssz()
}

/// The root of a state that follows the last one hashed: `edit` is applied before each call,
/// outside of the time.
fn following(label: &str, state: &mut BeaconState, mut edit: impl FnMut(&mut BeaconState, usize)) {
    let schema = state.declaration().expect("a declaration");
    let (mut kept, mut whole) = (Duration::MAX, Duration::MAX);
    for round in 0..12 {
        edit(state, round);
        let started = Instant::now();
        let root = ssz::hash_tree_root(state);
        // The first call finds the trees of another state, or none.
        if round > 0 {
            kept = kept.min(started.elapsed());
        }
        let started = Instant::now();
        let expected = root_of_encoding(schema, &state.to_ssz());
        whole = whole.min(started.elapsed());
        assert_eq!(Ok(root), expected);
    }
    println!("| {label} | {whole:?} | {kept:?} |");
}

fn updates(template: &BeaconState) {
    println!("| update of a state | root, whole | trees kept |");
    println!("|---|---|---|");
    for validators in [1_000, 100_000, 1_000_000] {
        let bytes = state_with(template, validators);
        let mut state = BeaconState::from_ssz_bytes(&bytes).expect("a state");
        let count = validators as usize;
        following(
            &format!("{validators} validators, a block"),
            &mut state,
            |state, round| {
                let mut balances = state.balances.clone().into_inner();
                // A sync committee's rewards, and two validators changed.
                for at in 0..512 {
                    balances[(at * 7919 + round) % count] += 1;
                }
                state.balances = balances.into();
                let mut list = state.validators.clone().into_inner();
                list[round].effective_balance += 1;
                list[count - 1 - round].slashed ^= true;
                state.validators = list.into();
            },
        );
        following(
            &format!("{validators} validators, every balance"),
            &mut state,
            |state, _| {
                let mut balances = state.balances.clone().into_inner();
                balances.iter_mut().for_each(|balance| *balance += 1);
                state.balances = balances.into();
            },
        );
    }
}

fn main() {
    println!("| type | bytes | decode libssz | ssz-asm | ratio | root libssz | ssz-asm | ratio |");
    println!("|---|---|---|---|---|---|---|---|");
    for argument in std::env::args().skip(1) {
        let (name, path) = argument.split_once('=').expect("Type=file");
        let bytes = std::fs::read(path).expect("a readable file");
        by_name!(name, &bytes;
            AggregateAndProof, AttestationData, BeaconBlock, BeaconBlockBody, BeaconBlockHeader,
            BeaconState, BlsToExecutionChange, ContributionAndProof,
            DataColumnSidecar, ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests,
            ForkData, PayloadAttestationData, PayloadAttestationMessage, ProposerPreferences,
            SignedAggregateAndProof, SignedBeaconBlock, SignedContributionAndProof,
            SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
            SingleAttestation, SyncAggregatorSelectionData, SyncCommitteeMessage,
            VoluntaryExit, Withdrawals,
        );
        if name == "BeaconState" {
            let template = BeaconState::from_ssz_bytes(&bytes).expect("a state");
            for validators in [1_000, 100_000, 1_000_000] {
                row::<BeaconState>(
                    &format!("BeaconState, {validators} validators"),
                    &state_with(&template, validators),
                );
            }
            updates(&template);
        }
    }
}
