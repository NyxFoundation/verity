//! The only unsafe code in the WOOF integration.

use super::{PROOF_CHUNKS, ProofChunksError};

#[repr(C)]
struct Context {
    words: [u64; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Span {
    pub offset: u64,
    pub length: u64,
}

const OUTPUT_BYTES: usize = size_of::<[Span; PROOF_CHUNKS]>();
const _: () = assert!(size_of::<Context>() == 256 && align_of::<Context>() == 8);
const _: () = assert!(size_of::<Span>() == 16 && align_of::<Span>() == 8);
const _: () = assert!(OUTPUT_BYTES == 1024);

unsafe extern "C" {
    fn nyx_woof_v1_compute_proof_chunks(context: *mut Context) -> u64;
}

pub(super) fn compute(proof: &[u8]) -> Result<[Span; PROOF_CHUNKS], ProofChunksError> {
    let mut spans = [Span::default(); PROOF_CHUNKS];
    let mut context = Context { words: [0; 32] };
    context.words[0] = 1;
    context.words[10] = proof.as_ptr() as u64;
    context.words[11] = proof.len() as u64;
    context.words[12] = spans.as_mut_ptr() as u64;
    context.words[13] = OUTPUT_BYTES as u64;
    // SAFETY: Context and spans have the exact C layout, alignment, and writable
    // capacity. They are disjoint live local allocations, separate from the borrowed
    // proof. Reserved words are zero. The Linux x86-64 leaf reads only Context,
    // writes its result words and at most OUTPUT_BYTES to spans, and retains no
    // pointers. The linked artifact's provenance/checksum are enforced by CI.
    let status = unsafe { nyx_woof_v1_compute_proof_chunks(&mut context) };
    validate_result(&context, status, proof.len())?;
    Ok(spans)
}

fn validate_result(context: &Context, status: u64, length: usize) -> Result<(), ProofChunksError> {
    if context.words[10] != status {
        return Err(ProofChunksError::InvalidOutput);
    }
    match status {
        0 if context.words[11] == PROOF_CHUNKS as u64
            && context.words[12] == length.div_ceil(PROOF_CHUNKS) as u64 =>
        {
            Ok(())
        }
        0 => Err(ProofChunksError::InvalidOutput),
        1 => Err(ProofChunksError::ProofTooLarge),
        _ => Err(ProofChunksError::AbiRejected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_report_the_native_length_error_when_the_raw_call_is_oversized() {
        assert!(matches!(
            compute(&vec![0; super::super::MAX_PROOF_BYTES + 1]),
            Err(ProofChunksError::ProofTooLarge)
        ));
    }

    #[test]
    fn should_report_native_rejection_when_the_context_version_is_invalid() {
        let mut context = Context { words: [0; 32] };
        // SAFETY: The invalid version is rejected before any data pointer is used.
        // Context is a separate writable allocation with the required C layout.
        let status = unsafe { nyx_woof_v1_compute_proof_chunks(&mut context) };
        assert_eq!(
            validate_result(&context, status, 0),
            Err(ProofChunksError::AbiRejected)
        );
        assert_eq!(context.words[11..13], [0, 0]);
    }

    #[test]
    fn should_reject_inconsistent_result_words_when_the_abi_contract_is_not_met() {
        for (status, count, width) in [(1, 64, 2), (0, 63, 2), (0, 64, 1)] {
            let mut context = Context { words: [0; 32] };
            context.words[11] = count;
            context.words[12] = width;
            assert_eq!(
                validate_result(&context, status, 65),
                Err(ProofChunksError::InvalidOutput)
            );
        }
    }
}
