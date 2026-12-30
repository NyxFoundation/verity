//! The only unsafe code in the non-PQ p2p assembly integration.

#[repr(C)]
struct Context {
    words: [u64; 32],
}

const _: () = assert!(size_of::<Context>() == 256 && align_of::<Context>() == 8);

unsafe extern "C" {
    fn nyx_p2p_v1_decode_varint(context: *mut Context) -> u64;
}

pub(super) fn decode(bytes: &[u8]) -> (u64, [u64; 3]) {
    let mut context = Context { words: [0; 32] };
    context.words[10] = bytes.as_ptr() as u64;
    context.words[11] = bytes.len() as u64;
    // SAFETY: Context has the exact C layout, alignment and writable capacity.
    // The borrowed input is readable for its full length, nonwrapping and disjoint
    // from this local context and the live return address. An empty slice needs no
    // readable byte. The proven leaf writes only words 10..=12, preserves the input
    // and SysV state, and retains no pointer. CI checks the pinned producer bytes.
    let status = unsafe { nyx_p2p_v1_decode_varint(&mut context) };
    (
        status,
        [context.words[10], context.words[11], context.words[12]],
    )
}
