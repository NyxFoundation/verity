//! How long one leanXMSS verification takes on this machine.
use std::time::Instant;
use verity_crypto::xmss::{XmssSecretKey, xmss_verify};

fn main() {
    let key = XmssSecretKey::pruned([7; 32], 1..=64).expect("a key");
    let pubkey = key.pubkey();
    let message = [9u8; 36];
    let signature = key.xmss_sign(1, &message).expect("a signature");
    let mut wrong = signature;
    wrong[100] ^= 1;
    assert!(xmss_verify(&pubkey, &message, &signature));
    assert!(!xmss_verify(&pubkey, &message, &wrong));
    let rounds = 2000u32;
    let start = Instant::now();
    for _ in 0..rounds {
        assert!(xmss_verify(&pubkey, &message, &signature));
    }
    println!("xmss_verify: {:?} each", start.elapsed() / rounds);
}
