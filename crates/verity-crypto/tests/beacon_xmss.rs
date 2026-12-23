//! The beacon chain's leanXMSS proofs, end to end through `lean-vm`: signatures proved
//! together, proofs merged, and the merged proof verified against the pairs of both.
//!
//! Proving takes seconds in a release build and far longer without optimization, so the
//! test is ignored by default: `cargo test --release -p verity-crypto --test beacon_xmss
//! -- --ignored`.

use verity_crypto::xmss::{self, Message, PublicKeyBytes, SecretKey, SignatureBytes};

fn signed(seed: u8, message: Message) -> (PublicKeyBytes, Message, SignatureBytes) {
    let key = SecretKey::pruned([seed; 32], 0..=7).expect("a range of leaves");
    let signature = key.sign(&message, 0).expect("a leaf in range");
    (key.public_key(), message, signature)
}

fn pairs(signed: &[(PublicKeyBytes, Message, SignatureBytes)]) -> Vec<(PublicKeyBytes, Message)> {
    signed
        .iter()
        .map(|(key, message, _)| (*key, *message))
        .collect()
}

#[test]
#[ignore = "proves: run in a release build"]
fn should_verify_a_merged_proof_against_the_pairs_of_its_parts() {
    let first: Vec<_> = (1..=3).map(|seed| signed(seed, [1; 40])).collect();
    let second: Vec<_> = (4..=6).map(|seed| signed(seed, [2; 40])).collect();
    let alone = [signed(7, [3; 40])];

    let started = std::time::Instant::now();
    let first_proof = xmss::aggregate(&first).expect("the first proof");
    let second_proof = xmss::aggregate(&second).expect("the second proof");
    let proved = started.elapsed();

    let started = std::time::Instant::now();
    let children = [
        (pairs(&first), first_proof.clone()),
        (pairs(&second), second_proof),
    ];
    let merged = xmss::merge(&children, &alone).expect("the merged proof");
    println!(
        "two proofs of three: {proved:?}; merged with one signature: {:?}",
        started.elapsed()
    );

    let mut all = pairs(&first);
    all.extend(pairs(&second));
    all.extend(pairs(&alone));
    assert!(xmss::verify_aggregate(&all, &merged));
    // Not a proof of less, nor of something else.
    assert!(!xmss::verify_aggregate(&all[..6], &merged));
    assert!(!xmss::verify_aggregate(&pairs(&first), &merged));

    // A child that does not prove its pairs is no part of a merge.
    let wrong = [(pairs(&second), first_proof)];
    assert!(xmss::merge(&wrong, &[]).is_none());
}
