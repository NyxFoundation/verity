//! How long leanXMSS verification takes on this machine: one signature, and the
//! `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` = 1,024 distinct signatures a block of the mainnet
//! preset can carry, one after another and spread over threads.
//!
//! The scheme has one parameter set, leanVM's `lean_xmss` (Keccak-256 tweakable hash, n = 18
//! bytes, w = 2, v = 72 chains, target sum 147, tree height 32, 1,894-byte signatures); the
//! preset does not change it, so this is the mainnet cost. Signatures are made by pruned keys,
//! whose authentication path is as long as a full key's: verification does the same work.
//!
//! `cargo run -p verity-crypto --release --example xmss_time`

use std::time::{Duration, Instant};

use verity_crypto::xmss::{XmssSecretKey, xmss_verify};

const SIGNATURES: usize = 1024;
const KEYS: usize = 32;

fn main() {
    let leaves = (SIGNATURES / KEYS) as u32;
    let started = Instant::now();
    let mut signed = Vec::with_capacity(SIGNATURES);
    for k in 0..KEYS {
        let key = XmssSecretKey::pruned([k as u8 + 1; 32], 1..=leaves).expect("a key");
        let pubkey = key.pubkey();
        for leaf in 1..=leaves {
            let mut message = [0u8; 36];
            message[..8].copy_from_slice(&(k as u64).to_le_bytes());
            message[8..12].copy_from_slice(&leaf.to_le_bytes());
            let signature = key
                .xmss_sign(u64::from(leaf), &message)
                .expect("a signature");
            signed.push((pubkey, message, signature));
        }
    }
    println!(
        "{SIGNATURES} signatures by {KEYS} keys made in {:?}",
        started.elapsed()
    );
    let mut wrong = signed[0].2;
    wrong[100] ^= 1;
    assert!(!xmss_verify(&signed[0].0, &signed[0].1, &wrong));

    // One signature, repeated: the figure measured before.
    let (pubkey, message, signature) = &signed[0];
    let rounds = 2000u32;
    let start = Instant::now();
    for _ in 0..rounds {
        assert!(xmss_verify(pubkey, message, signature));
    }
    println!(
        "one signature, {rounds} times: {:?} each",
        start.elapsed() / rounds
    );

    // 1,024 distinct signatures, in order; best of five.
    let mut best = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let valid = signed
            .iter()
            .filter(|(pubkey, message, signature)| xmss_verify(pubkey, message, signature))
            .count();
        best = best.min(start.elapsed());
        assert_eq!(valid, SIGNATURES);
    }
    println!(
        "{SIGNATURES} distinct signatures, one thread: {best:?} ({:?} each)",
        best / SIGNATURES as u32
    );

    // The same over threads. Each verification is independent; the verdicts are gathered by
    // index, so the result does not depend on which thread finishes first.
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut best = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let mut verdicts = vec![false; SIGNATURES];
        let chunk = SIGNATURES.div_ceil(threads);
        std::thread::scope(|scope| {
            for (signed, verdicts) in signed.chunks(chunk).zip(verdicts.chunks_mut(chunk)) {
                scope.spawn(move || {
                    for ((pubkey, message, signature), verdict) in signed.iter().zip(verdicts) {
                        *verdict = xmss_verify(pubkey, message, signature);
                    }
                });
            }
        });
        best = best.min(start.elapsed());
        assert!(verdicts.iter().all(|valid| *valid));
    }
    println!("{SIGNATURES} distinct signatures, {threads} threads: {best:?}");
}
