//! The complete unsafe boundary; no pointer escapes a call.

use crate::NativeResult;

#[repr(C)]
struct Context {
    words: [u64; 32],
}

const _: () = assert!(size_of::<Context>() == 256 && align_of::<Context>() == 8);

unsafe extern "C" {
    fn nyx_snappy_v1_read_u24_le(context: *mut Context) -> u64;
    fn nyx_snappy_v1_masked_crc32c(context: *mut Context) -> u64;
    fn nyx_snappy_v1_block_length(context: *mut Context) -> u64;
    fn nyx_snappy_v1_decompress_block(context: *mut Context) -> u64;
}

fn input_call(bytes: &[u8], entry: unsafe extern "C" fn(*mut Context) -> u64) -> NativeResult {
    let mut context = Context { words: [0; 32] };
    context.words[10] = bytes.as_ptr() as u64;
    context.words[11] = bytes.len() as u64;
    // SAFETY: All callers select a read-only leaf for this readable slice. The
    // fixed u24 caller supplies exactly three bytes. The local aligned context
    // and live return address are disjoint from the input. No pointer is retained.
    // CRC's private read-only table is disjoint from Rust allocations and stacks;
    // its exact bytes and RIP-relative link address are checked by producer and
    // consumer CI. The leaves preserve input, caller memory and SysV state.
    let status = unsafe { entry(&mut context) };
    NativeResult {
        status,
        words: [context.words[10], context.words[11], context.words[12]],
    }
}

pub(super) fn read_u24(bytes: &[u8; 3]) -> NativeResult {
    input_call(bytes, nyx_snappy_v1_read_u24_le)
}

pub(super) fn crc(bytes: &[u8]) -> NativeResult {
    input_call(bytes, nyx_snappy_v1_masked_crc32c)
}

pub(super) fn length(bytes: &[u8]) -> NativeResult {
    input_call(bytes, nyx_snappy_v1_block_length)
}

pub(super) fn decode(bytes: &[u8], output: &mut [u8]) -> NativeResult {
    let mut context = Context { words: [0; 32] };
    context.words[10] = bytes.as_ptr() as u64;
    context.words[11] = bytes.len() as u64;
    context.words[12] = output.as_mut_ptr() as u64;
    context.words[13] = output.len() as u64;
    // SAFETY: Rust's shared input and exclusive initialized output establish
    // valid nonwrapping, disjoint spans, also disjoint from this local context
    // and the return address. Empty spans need no readable/writable byte. The
    // proved leaf writes only completed output and result words, preserves all
    // other owned/caller memory and SysV state, and retains no pointer.
    let status = unsafe { nyx_snappy_v1_decompress_block(&mut context) };
    NativeResult {
        status,
        words: [context.words[10], context.words[11], context.words[12]],
    }
}
