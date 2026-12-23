//! WOOF (EIP-8529): an aggregate's STARK proof travels in chunks, and the aggregator
//! signs a header that holds the root of a Merkle tree over them in place of the proof.
//!
//! Transcribed from the draft EIP, `ethereum/EIPs` pull request 12792 at commit
//! `2d8a5963`. Two things here are that text's and one is not:
//!
//! - The signed container is the `AggregateAndProof` of the fork with
//!   `proof_chunks_root` where the proof was; the rest is what peers exchange about one
//!   aggregate over Waggle, and none of it is hashed.
//! - **The signature is this repository's `XmssSignature`** (2,264 bytes, leanVM 0.24),
//!   not the 2,404 bytes the draft names: it is the signature the rest of the fork's
//!   containers carry here, and the one the devnet's other client sends.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{SszList, SszVector};

use super::layout::Pq;
use super::operations::Attestation;
use super::preset::MAX_STARK_PROOF_SIZE;
use super::xmss::XmssSignature;
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// `TOTAL_PROOF_CHUNKS`.
pub const TOTAL_PROOF_CHUNKS: usize = 64;
/// `PROOF_CHUNK_INCLUSION_PROOF_DEPTH`.
pub const PROOF_CHUNK_INCLUSION_PROOF_DEPTH: usize = 6;
/// `MAX_PROOF_CHUNK_SIZE`.
pub const MAX_PROOF_CHUNK_SIZE: usize = MAX_STARK_PROOF_SIZE / TOTAL_PROOF_CHUNKS;

/// `AggregateHeader`: what an aggregator signs.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct AggregateHeader {
    pub aggregator_index: ValidatorIndex,
    pub aggregate: Pq<Attestation>,
    pub proof_chunks_root: Bytes32,
}

/// `SignedAggregateHeader`.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode)]
pub struct SignedAggregateHeader {
    pub message: AggregateHeader,
    pub signature: XmssSignature,
}

/// `AggregateID`: the Waggle object ID of an aggregate, 48 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, SszEncode, SszDecode)]
pub struct AggregateId {
    pub slot: Slot,
    pub aggregator_index: ValidatorIndex,
    pub header_root: Bytes32,
}

/// `ProofChunkMetadata`: the chunks the sender holds and those it asks for. Each is a
/// `Bitvector[TOTAL_PROOF_CHUNKS]`, whose serialization is that of a `uint64` with chunk
/// `i` at bit `i` — which is how it is held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode)]
pub struct ProofChunkMetadata {
    pub have: u64,
    pub request: u64,
}

/// `ProofChunk`: one slice of the serialized proof and its branch to `proof_chunks_root`.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode)]
pub struct ProofChunk {
    pub index: u8,
    pub chunk: SszList<u8, MAX_PROOF_CHUNK_SIZE>,
    pub chunk_inclusion_proof: SszVector<Bytes32, PROOF_CHUNK_INCLUSION_PROOF_DEPTH>,
}

/// `AggregatePiece`: a chunk, with the header for a peer that may not hold it yet.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode)]
pub struct AggregatePiece {
    pub signed_header: SszList<SignedAggregateHeader, 1>,
    pub chunk: ProofChunk,
}
