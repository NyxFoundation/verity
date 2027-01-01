//! WOOF (EIP-8529): the chunks of an aggregate's proof, the Merkle tree over them, and the
//! header an aggregator signs in place of the proof.
//!
//! Transcribed from the draft EIP, `ethereum/EIPs` pull request 12792 at commit
//! `2d8a5963` ("Commitment", "Chunking"). What a node does with a header it receives is
//! gossip validation and sits there ([`super::gossip::on_aggregate_header`]); how chunks
//! travel between peers is the node's.
//!
//! In memory an aggregate stays the fork's `SignedAggregateAndProof` — the proof whole,
//! the leanXMSS signature beside it — and the signature is over the header that
//! [`header`] derives from it. A proof split any other way than [`chunks`] splits it
//! therefore fails the signature check, which is the specification's check of
//! `proof_chunks_root` after reconstruction.

use libssz_types::{SszList, SszVector};
pub use verity_consensus_sys::ProofChunksError;
use verity_types::Bytes32;
use verity_types::beacon::woof::{
    AggregateHeader, AggregateId, PROOF_CHUNK_INCLUSION_PROOF_DEPTH, ProofChunk,
    SignedAggregateHeader, TOTAL_PROOF_CHUNKS,
};
use verity_types::beacon::{
    AggregateAndProof, AttestationProof, Pq, SignedAggregateAndProof, XmssSignature,
};

use super::helpers::{self, sha256};

// A consensus limit change must update the verified ABI before it reaches callers.
const _: () = assert!(
    verity_consensus_sys::MAX_PROOF_BYTES == verity_types::beacon::preset::MAX_STARK_PROOF_SIZE
);

/// `compute_proof_chunks`: `TOTAL_PROOF_CHUNKS` contiguous slices of the proof, unpadded —
/// the last non-empty one may be shorter and trailing ones empty.
fn slices(proof: &[u8]) -> Result<[&[u8]; TOTAL_PROOF_CHUNKS], ProofChunksError> {
    verity_consensus_sys::compute_proof_chunks(proof)
}

/// The Merkle tree over the chunks' hashes, leaves first and the root last.
fn tree(chunks: &[&[u8]; TOTAL_PROOF_CHUNKS]) -> Vec<Vec<Bytes32>> {
    let mut levels = vec![
        chunks
            .iter()
            .map(|chunk| sha256(&[chunk]))
            .collect::<Vec<_>>(),
    ];
    for depth in 0..PROOF_CHUNK_INCLUSION_PROOF_DEPTH {
        let next = levels[depth]
            .chunks_exact(2)
            .map(|pair| sha256(&[&pair[0], &pair[1]]))
            .collect();
        levels.push(next);
    }
    levels
}

/// `compute_proof_chunks_root`.
pub fn proof_chunks_root(proof: &[u8]) -> Result<Bytes32, ProofChunksError> {
    Ok(tree(&slices(proof)?)[PROOF_CHUNK_INCLUSION_PROOF_DEPTH][0])
}

/// The proof as the `ProofChunk`s it is disseminated in, each with its branch.
pub fn chunks(proof: &[u8]) -> Result<Vec<ProofChunk>, ProofChunksError> {
    let chunks = slices(proof)?;
    let levels = tree(&chunks);
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            let branch: Vec<Bytes32> = (0..PROOF_CHUNK_INCLUSION_PROOF_DEPTH)
                .map(|depth| levels[depth][(index >> depth) ^ 1])
                .collect();
            Ok(ProofChunk {
                index: u8::try_from(index).map_err(|_| ProofChunksError::InvalidOutput)?,
                chunk: SszList::try_from(chunk.to_vec())
                    .map_err(|_| ProofChunksError::InvalidOutput)?,
                chunk_inclusion_proof: SszVector::try_from(branch)
                    .map_err(|_| ProofChunksError::InvalidOutput)?,
            })
        })
        .collect()
}

/// `verify_proof_chunk_inclusion_proof`, with the bound on the index it relies on: the
/// branch reads only the index's low bits, so an unbounded one would verify again at
/// `index + TOTAL_PROOF_CHUNKS`.
#[must_use]
pub fn is_valid_chunk(chunk: &ProofChunk, proof_chunks_root: &Bytes32) -> bool {
    let index = usize::from(chunk.index);
    if index >= TOTAL_PROOF_CHUNKS {
        return false;
    }
    let mut node = sha256(&[&chunk.chunk]);
    for (depth, sibling) in chunk.chunk_inclusion_proof.iter().enumerate() {
        node = if (index >> depth) & 1 == 1 {
            sha256(&[sibling, &node])
        } else {
            sha256(&[&node, sibling])
        };
    }
    node == *proof_chunks_root
}

/// `get_aggregate_header`: what the aggregator of `message` signs.
pub fn header(message: &AggregateAndProof) -> Result<AggregateHeader, ProofChunksError> {
    Ok(AggregateHeader {
        aggregator_index: message.aggregator_index,
        aggregate: Pq(message.aggregate.clone()),
        proof_chunks_root: proof_chunks_root(message.proof.as_deref().unwrap_or_default())?,
    })
}

/// The Waggle object ID of the aggregate `header` is of.
#[must_use]
pub fn id(header: &AggregateHeader) -> AggregateId {
    AggregateId {
        slot: header.aggregate.0.data.slot,
        aggregator_index: header.aggregator_index,
        header_root: helpers::root(header),
    }
}

/// An aggregate as it is broadcast: its signed header and the chunks of its proof. `None`
/// for one that is not of the fork — no proof, or no leanXMSS signature.
pub fn split(
    signed: &SignedAggregateAndProof,
) -> Result<Option<(SignedAggregateHeader, Vec<ProofChunk>)>, ProofChunksError> {
    let (Some(proof), Some(signature)) = (&signed.message.proof, &signed.xmss_signature) else {
        return Ok(None);
    };
    let header = SignedAggregateHeader {
        message: header(&signed.message)?,
        signature: signature.clone(),
    };
    Ok(Some((header, chunks(proof)?)))
}

/// The aggregate a header and every chunk of its proof, in order, reconstruct. `None`
/// when the chunks together exceed a proof's limit.
#[must_use]
pub fn join<'a>(
    header: &SignedAggregateHeader,
    chunks: impl Iterator<Item = &'a ProofChunk>,
) -> Option<SignedAggregateAndProof> {
    let proof: Vec<u8> = chunks
        .flat_map(|chunk| chunk.chunk.iter().copied())
        .collect();
    Some(SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: header.message.aggregator_index,
            aggregate: header.message.aggregate.0.clone(),
            selection_proof: [0; 96],
            proof: Some(AttestationProof::try_from(proof).ok()?),
        },
        signature: [0; 96],
        xmss_signature: Some(XmssSignature::clone(&header.signature)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(len: usize) -> Vec<u8> {
        (0..len).map(|byte| (byte % 251) as u8).collect()
    }

    #[test]
    fn should_split_a_proof_into_chunks_that_each_verify_and_join_back() {
        for len in [0, 1, 63, 64, 65, 200_000, 1 << 20] {
            let proof = proof(len);
            let root = proof_chunks_root(&proof).unwrap();
            let chunks = chunks(&proof).unwrap();
            assert_eq!(chunks.len(), TOTAL_PROOF_CHUNKS);
            assert!(chunks.iter().all(|chunk| is_valid_chunk(chunk, &root)));
            let joined: Vec<u8> = chunks
                .iter()
                .flat_map(|c| c.chunk.iter().copied())
                .collect();
            assert_eq!(joined, proof);
        }
    }

    #[test]
    fn should_leave_the_last_chunk_short_and_trailing_chunks_empty() {
        // 65 bytes: chunks of two bytes, the thirty-third of one, the rest empty.
        let chunks = chunks(&proof(65)).unwrap();
        assert_eq!(chunks[31].chunk.len(), 2);
        assert_eq!(chunks[32].chunk.len(), 1);
        assert!(chunks[33..].iter().all(|chunk| chunk.chunk.is_empty()));
    }

    #[test]
    fn should_refuse_a_chunk_at_another_index_or_past_the_last() {
        let proof = proof(6400);
        let root = proof_chunks_root(&proof).unwrap();
        let mut chunk = chunks(&proof).unwrap().swap_remove(3);
        chunk.index = 4;
        assert!(!is_valid_chunk(&chunk, &root));
        chunk.index = 3 + 64;
        assert!(!is_valid_chunk(&chunk, &root));
        chunk.index = 3;
        assert!(is_valid_chunk(&chunk, &root));
    }

    #[test]
    fn should_match_the_root_of_the_vector_of_chunk_hashes() {
        // `hash_tree_root(Vector[Bytes32, TOTAL_PROOF_CHUNKS])`, as the EIP defines it.
        let proof = proof(10_000);
        let leaves: Vec<Bytes32> = slices(&proof)
            .unwrap()
            .into_iter()
            .map(|chunk| sha256(&[chunk]))
            .collect();
        let vector = SszVector::<Bytes32, TOTAL_PROOF_CHUNKS>::try_from(leaves).unwrap();
        assert_eq!(proof_chunks_root(&proof).unwrap(), helpers::root(&vector));
    }

    #[test]
    fn should_reject_the_whole_proof_when_its_length_exceeds_the_bound() {
        let proof = proof(verity_consensus_sys::MAX_PROOF_BYTES + 1);
        assert_eq!(chunks(&proof), Err(ProofChunksError::ProofTooLarge));
        assert_eq!(
            proof_chunks_root(&proof),
            Err(ProofChunksError::ProofTooLarge)
        );
    }

    #[test]
    fn should_match_original_rust_chunks_when_using_the_assembly_backend() {
        for length in [0, 1, 63, 64, 65, 129, 200_000, 1 << 20] {
            let proof = proof(length);
            let width = length.div_ceil(TOTAL_PROOF_CHUNKS);
            let original: Vec<&[u8]> = (0..TOTAL_PROOF_CHUNKS)
                .map(|i| {
                    let start = (i * width).min(length);
                    &proof[start..(start + width).min(length)]
                })
                .collect();
            assert_eq!(slices(&proof).unwrap().as_slice(), original);
            let produced = chunks(&proof).unwrap();
            for (chunk, expected) in produced.iter().zip(original) {
                assert_eq!(&chunk.chunk[..], expected);
            }
        }
    }
}
