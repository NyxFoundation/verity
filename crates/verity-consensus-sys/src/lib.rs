//! Safe boundaries to the proved WOOF assembly. Cargo never invokes Lean.

#[allow(unsafe_code)]
mod ffi;
mod objects;
mod subscription;
mod topic_encoding;
mod varint;

pub use objects::{
    ObjectPiecesError, ObjectPiecesRef, decode_object_pieces, encode_object_pieces,
    object_pieces_encoded_len,
};
pub use varint::varint_encoded_len;

pub use subscription::{TopicSubscriptionError, decode_topic_subscription};
pub use topic_encoding::{
    TopicEncodingError, encode_topic_subscription, topic_subscription_encoded_len,
};

pub const PROOF_CHUNKS: usize = 64;
pub const MAX_PROOF_BYTES: usize = 1 << 20;

/// Failures are explicit; no Rust chunker substitutes for a rejected assembly call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofChunksError {
    ProofTooLarge,
    AbiRejected,
    InvalidOutput,
}

impl std::fmt::Display for ProofChunksError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ProofTooLarge => "proof exceeds the WOOF size limit",
            Self::AbiRejected => "WOOF descriptor computation was rejected",
            Self::InvalidOutput => "WOOF descriptor output is invalid",
        })
    }
}

impl std::error::Error for ProofChunksError {}

/// Return exactly 64 borrowed slices, with short and empty tails preserved.
///
/// # Errors
/// Rejects proofs over 1 MiB, ABI rejection, or inconsistent output descriptors.
pub fn compute_proof_chunks(proof: &[u8]) -> Result<[&[u8]; PROOF_CHUNKS], ProofChunksError> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(ProofChunksError::ProofTooLarge);
    }
    let spans = ffi::compute(proof)?;
    let mut chunks = [&[][..]; PROOF_CHUNKS];
    let mut next = 0;
    for (chunk, span) in chunks.iter_mut().zip(spans) {
        let start = usize::try_from(span.offset).map_err(|_| ProofChunksError::InvalidOutput)?;
        let length = usize::try_from(span.length).map_err(|_| ProofChunksError::InvalidOutput)?;
        let end = start
            .checked_add(length)
            .ok_or(ProofChunksError::InvalidOutput)?;
        if start != next || length > proof.len().div_ceil(PROOF_CHUNKS) {
            return Err(ProofChunksError::InvalidOutput);
        }
        *chunk = proof
            .get(start..end)
            .ok_or(ProofChunksError::InvalidOutput)?;
        next = end;
    }
    if next != proof.len() {
        return Err(ProofChunksError::InvalidOutput);
    }
    Ok(chunks)
}
