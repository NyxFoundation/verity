//! The only unsafe code in the WOOF integration.

use super::{PROOF_CHUNKS, ProofChunksError, TopicEncodingError, TopicSubscriptionError};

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
const SUBSCRIPTION_SCRATCH_WORDS: usize = 102;
const _: () = assert!(size_of::<[u64; SUBSCRIPTION_SCRATCH_WORDS]>() == 816);

unsafe extern "C" {
    fn nyx_woof_v1_compute_proof_chunks(context: *mut Context) -> u64;
    fn nyx_woof_v1_decode_topic_subscription(context: *mut Context) -> u64;
    fn nyx_woof_v1_encode_topic_subscription(context: *mut Context) -> u64;
}

pub(super) fn encode_subscription(
    bytes: &[u8],
    output: &mut [u8],
) -> Result<(), TopicEncodingError> {
    let mut context = Context { words: [0; 32] };
    context.words[0] = 1;
    context.words[10] = bytes.as_ptr() as u64;
    context.words[11] = bytes.len() as u64;
    context.words[12] = output.as_mut_ptr() as u64;
    context.words[13] = output.len() as u64;
    // SAFETY: Rust borrows provide disjoint live readable input and writable
    // output, separate from the aligned C-layout context and return cell.
    // Reserved words are zero. The proved leaf validates lengths/capacity before
    // data access, preserves input and rejected output, and retains no pointer.
    let status = unsafe { nyx_woof_v1_encode_topic_subscription(&mut context) };
    validate_encoding_result(&context, status, bytes.len(), output.len())
}

fn validate_encoding_result(
    context: &Context,
    status: u64,
    input_length: usize,
    output_length: usize,
) -> Result<(), TopicEncodingError> {
    if context.words[10] != status || (status != 0 && context.words[11..13] != [0, 0]) {
        return Err(TopicEncodingError::InvalidOutput);
    }
    match status {
        0 if context.words[11..13] == [output_length as u64, input_length as u64] => Ok(()),
        1 => Err(TopicEncodingError::MessageTooLarge),
        2 | 4 | 5 => Err(TopicEncodingError::AbiRejected),
        _ => Err(TopicEncodingError::InvalidOutput),
    }
}

pub(super) fn decode_subscription(bytes: &[u8]) -> Result<Span, TopicSubscriptionError> {
    let mut scratch = [0_u64; SUBSCRIPTION_SCRATCH_WORDS];
    let mut span = Span::default();
    let mut context = Context { words: [0; 32] };
    context.words[0] = 1;
    context.words[2] = scratch.as_mut_ptr() as u64;
    context.words[3] = size_of_val(&scratch) as u64;
    context.words[10] = bytes.as_ptr() as u64;
    context.words[11] = bytes.len() as u64;
    context.words[12] = (&raw mut span) as u64;
    context.words[13] = size_of::<Span>() as u64;
    // SAFETY: The context, span and fixed scratch are disjoint live writable
    // allocations with the required 8-byte alignment and C layout. The borrowed
    // input remains readable for its declared length. Reserved words are zero.
    // The verified leaf writes only context words 10..12, scratch, and the span
    // on success; it retains no pointer. CI verifies the linked artifact's pin.
    let status = unsafe { nyx_woof_v1_decode_topic_subscription(&mut context) };
    validate_subscription_result(&context, status, &span)?;
    Ok(span)
}

fn validate_subscription_result(
    context: &Context,
    status: u64,
    span: &Span,
) -> Result<(), TopicSubscriptionError> {
    if context.words[10] != status
        || (status != 0
            && (context.words[11..13] != [0, 0] || span.offset != 0 || span.length != 0))
    {
        return Err(TopicSubscriptionError::InvalidOutput);
    }
    match status {
        0 if context.words[11] == span.offset && context.words[12] == span.length => Ok(()),
        1 => Err(TopicSubscriptionError::MessageTooLarge),
        2 | 4 | 5 => Err(TopicSubscriptionError::AbiRejected),
        6 => Err(TopicSubscriptionError::Malformed),
        7 => Err(TopicSubscriptionError::MissingTopic),
        8 => Err(TopicSubscriptionError::ResourceLimit),
        _ => Err(TopicSubscriptionError::InvalidOutput),
    }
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
    fn should_preserve_output_when_the_encoder_rejects_insufficient_capacity() {
        let mut output = [0xA5; 3];
        assert_eq!(
            encode_subscription(b"ok", &mut output),
            Err(TopicEncodingError::AbiRejected)
        );
        assert_eq!(output, [0xA5; 3]);
    }

    #[test]
    fn should_reject_encoder_guard_failures_before_accessing_data_pointers() {
        for (version, length, capacity, expected) in
            [(0, 0, 0, 2), (1, 2_147_483_642, 0, 1), (1, 2, 3, 5)]
        {
            let mut context = Context { words: [0; 32] };
            context.words[0] = version;
            context.words[11] = length;
            context.words[13] = capacity;
            // SAFETY: These failures precede every data access; only the valid,
            // writable context is needed, and the null data pointers are unused.
            let status = unsafe { nyx_woof_v1_encode_topic_subscription(&mut context) };
            assert_eq!(status, expected);
            assert_eq!(context.words[10..13], [expected, 0, 0]);
        }
    }

    #[test]
    fn should_reject_inconsistent_encoder_metadata_when_the_abi_is_not_met() {
        for (status, saved, written, length) in [
            (0, 1, 4, 2),
            (0, 0, 3, 2),
            (0, 0, 4, 1),
            (5, 5, 1, 0),
            (5, 5, 0, 1),
            (9, 9, 0, 0),
        ] {
            let mut context = Context { words: [0; 32] };
            context.words[10..13].copy_from_slice(&[saved, written, length]);
            assert_eq!(
                validate_encoding_result(&context, status, 2, 4),
                Err(TopicEncodingError::InvalidOutput)
            );
        }
    }

    #[test]
    fn should_reject_subscription_abi_errors_before_accessing_data_pointers() {
        for (version, length, output_capacity, scratch_capacity, expected) in [
            (0, 0, 0, 0, 2),
            (1, 1 << 31, 0, 0, 1),
            (1, 0, 15, 816, 5),
            (1, 0, 16, 815, 5),
        ] {
            let mut context = Context { words: [0; 32] };
            context.words[0] = version;
            context.words[3] = scratch_capacity;
            context.words[11] = length;
            context.words[13] = output_capacity;
            // SAFETY: These guard failures precede any input/output/scratch
            // access. Only the writable C-layout context is required.
            let status = unsafe { nyx_woof_v1_decode_topic_subscription(&mut context) };
            assert_eq!(status, expected);
            assert_eq!(context.words[10..13], [expected, 0, 0]);
        }
    }

    #[test]
    fn should_reject_inconsistent_subscription_metadata_when_the_abi_is_not_met() {
        for (status, saved_status, offset, length, span_offset, span_length) in [
            (0, 1, 0, 0, 0, 0),
            (0, 0, 2, 3, 3, 3),
            (0, 0, 2, 3, 2, 4),
            (6, 6, 1, 0, 0, 0),
            (6, 6, 0, 1, 0, 0),
            (6, 6, 0, 0, 1, 0),
            (6, 6, 0, 0, 0, 1),
            (9, 9, 0, 0, 0, 0),
        ] {
            let mut context = Context { words: [0; 32] };
            context.words[10..13].copy_from_slice(&[saved_status, offset, length]);
            let span = Span {
                offset: span_offset,
                length: span_length,
            };
            assert_eq!(
                validate_subscription_result(&context, status, &span),
                Err(TopicSubscriptionError::InvalidOutput)
            );
        }
    }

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
