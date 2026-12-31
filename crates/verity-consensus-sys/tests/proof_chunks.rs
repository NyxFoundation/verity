use verity_consensus_sys::{MAX_PROOF_BYTES, PROOF_CHUNKS, ProofChunksError, compute_proof_chunks};

fn rust_reference(proof: &[u8]) -> Vec<&[u8]> {
    let size = proof.len().div_ceil(PROOF_CHUNKS);
    (0..PROOF_CHUNKS)
        .map(|index| {
            let start = (index * size).min(proof.len());
            &proof[start..(start + size).min(proof.len())]
        })
        .collect()
}

#[test]
fn should_match_original_rust_slices_when_lengths_cover_boundaries_and_random_cases() {
    let proof: Vec<u8> = (0..MAX_PROOF_BYTES).map(|i| (i % 251) as u8).collect();
    let lengths = [0, 1, 63, 64, 65, MAX_PROOF_BYTES - 1, MAX_PROOF_BYTES]
        .into_iter()
        .chain((0..5000).map(|i| ((i + 8529) * 48271) % (MAX_PROOF_BYTES + 1)));
    for length in lengths {
        let input = &proof[..length];
        let chunks = compute_proof_chunks(input).unwrap();
        let expected = rust_reference(input);
        assert_eq!(chunks.as_slice(), expected);
        for (actual, reference) in chunks.iter().zip(expected) {
            assert_eq!(actual.as_ptr(), reference.as_ptr());
        }
        assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), length);
    }
}

#[test]
fn should_reject_oversized_proofs_when_the_limit_is_exceeded() {
    assert_eq!(
        compute_proof_chunks(&vec![0; MAX_PROOF_BYTES + 1]),
        Err(ProofChunksError::ProofTooLarge)
    );
}

#[test]
fn should_borrow_the_input_when_returning_nonempty_views() {
    let proof = [42; 65];
    let chunks = compute_proof_chunks(&proof).unwrap();
    assert_eq!(chunks[0].as_ptr(), proof.as_ptr());
    assert_eq!(chunks[32], &[42]);
    assert!(chunks[33..].iter().all(|chunk| chunk.is_empty()));
}

#[test]
fn should_expose_stable_error_messages_when_computation_fails() {
    for (error, message) in [
        (
            ProofChunksError::ProofTooLarge,
            "proof exceeds the WOOF size limit",
        ),
        (
            ProofChunksError::AbiRejected,
            "WOOF descriptor computation was rejected",
        ),
        (
            ProofChunksError::InvalidOutput,
            "WOOF descriptor output is invalid",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        assert!(std::error::Error::source(&error).is_none());
    }
}
