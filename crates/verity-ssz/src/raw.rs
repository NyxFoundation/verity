//! The asm-ssz calls, and nothing else: the only `unsafe` in the workspace's SSZ path.
//!
//! Every buffer asm-ssz reads or writes starts at a multiple of 8, so each one here is a
//! `Vec<u64>`. Contracts are asm-ssz's `docs/reference/{serialization,merkleization}.md`.

#![allow(unsafe_code)]

use crate::{descriptor::Descriptor, error::Status};

/// `ByteList` header: `size`, `offset`, `count`.
const BYTES_FIXED: usize = 24;

unsafe extern "C" {
    fn ssz_serialize(ty: *const u64, value: *const u64, scratch: *mut u64, out: *mut u64) -> u64;
    fn ssz_serialize_size(
        ty: *const u64,
        value: *const u64,
        scratch: *mut u64,
        size: *mut u64,
    ) -> u64;
    fn ssz_deserialize(
        ty: *const u64,
        serialized: *const u64,
        scratch: *mut u64,
        value: *mut u64,
    ) -> u64;
    fn ssz_deserialize_size(
        ty: *const u64,
        serialized: *const u64,
        scratch: *mut u64,
        size: *mut u64,
    ) -> u64;
    fn ssz_hash_tree_root(
        ty: *const u64,
        value: *const u64,
        scratch: *mut u64,
        root: *mut u64,
    ) -> u64;
}

fn words(bytes: u64) -> usize {
    usize::try_from(bytes.div_ceil(8)).expect("a buffer size fits in usize")
}

fn scratch(descriptor: &Descriptor) -> Vec<u64> {
    let mut scratch = vec![0u64; words(descriptor.scratch)];
    scratch[0] = descriptor.scratch;
    scratch
}

fn check(status: u64) -> Result<(), Status> {
    if status == 0 {
        Ok(())
    } else {
        Err(Status(status))
    }
}

/// View a word buffer as bytes.
pub(crate) fn as_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: `u8` has alignment 1 and no invalid bit patterns; the length is the buffer's
    // size in bytes, so the view covers exactly the allocation behind `words`.
    unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) }
}

/// View a word buffer as mutable bytes.
pub(crate) fn as_bytes_mut(words: &mut [u64]) -> &mut [u8] {
    // SAFETY: as in `as_bytes`; the exclusive borrow of `words` is carried by the result.
    unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8) }
}

/// A `ByteList` buffer holding `bytes`.
fn byte_list(bytes: &[u8]) -> Vec<u64> {
    let size = BYTES_FIXED + bytes.len();
    let mut buffer = vec![0u64; size.div_ceil(8)];
    buffer[0] = (buffer.len() * 8) as u64;
    buffer[1] = BYTES_FIXED as u64;
    buffer[2] = bytes.len() as u64;
    as_bytes_mut(&mut buffer)[BYTES_FIXED..size].copy_from_slice(bytes);
    buffer
}

/// Decode `bytes` into a value of the described type.
///
/// The value is valid for the type on `Ok`: asm-ssz accepts exactly the encodings the SSZ
/// specification accepts.
pub(crate) fn deserialize(descriptor: &Descriptor, bytes: &[u8]) -> Result<Vec<u64>, Status> {
    let serialized = byte_list(bytes);
    let mut scratch = scratch(descriptor);
    let mut size = 0u64;
    // SAFETY: `descriptor` was produced by `descriptor::build`, which establishes every rule
    // asm-ssz states for a `TypeDescriptor`. `serialized` is a valid `ByteList`, `scratch`
    // carries its size in its first word, and the four buffers are distinct allocations.
    check(unsafe {
        ssz_deserialize_size(
            descriptor.as_ptr(),
            serialized.as_ptr(),
            scratch.as_mut_ptr(),
            &mut size,
        )
    })?;
    let mut value = vec![0u64; words(size).max(1)];
    if descriptor.ssz_size == 0 {
        value[0] = (value.len() * 8) as u64;
    }
    // SAFETY: as above; `value` has the size `ssz_deserialize_size` gave for this encoding,
    // and for a variable size type its first word holds that buffer size.
    check(unsafe {
        ssz_deserialize(
            descriptor.as_ptr(),
            serialized.as_ptr(),
            scratch.as_mut_ptr(),
            value.as_mut_ptr(),
        )
    })?;
    Ok(value)
}

/// Encode a value of the described type.
///
/// `value` must be a valid `Value` of the type; the callers in this crate build it with
/// [`crate::value::Writer`] or take it from [`deserialize`].
pub(crate) fn serialize(descriptor: &Descriptor, value: &[u64]) -> Result<Vec<u8>, Status> {
    let mut scratch = scratch(descriptor);
    let mut size = 0u64;
    // SAFETY: `descriptor` is valid (see `deserialize`); `value` is a valid `Value` of the
    // type by this function's contract; the buffers are distinct allocations.
    check(unsafe {
        ssz_serialize_size(
            descriptor.as_ptr(),
            value.as_ptr(),
            scratch.as_mut_ptr(),
            &mut size,
        )
    })?;
    let mut out = vec![0u64; words(size)];
    out[0] = (out.len() * 8) as u64;
    // SAFETY: as above; `out` has at least the size `ssz_serialize_size` gave and carries
    // its buffer size in its first word.
    check(unsafe {
        ssz_serialize(
            descriptor.as_ptr(),
            value.as_ptr(),
            scratch.as_mut_ptr(),
            out.as_mut_ptr(),
        )
    })?;
    let (offset, count) = (out[1] as usize, out[2] as usize);
    Ok(as_bytes(&out)[offset..offset + count].to_vec())
}

/// The hash tree root of a value of the described type. Same contract on `value` as
/// [`serialize`].
pub(crate) fn hash_tree_root(descriptor: &Descriptor, value: &[u64]) -> Result<[u8; 32], Status> {
    let mut scratch = scratch(descriptor);
    let mut root = [0u64; 4];
    // SAFETY: `descriptor` is valid (see `deserialize`); `value` is a valid `Value` of the
    // type by this function's contract; `root` is 32 bytes at a multiple of 8; the buffers
    // are distinct.
    check(unsafe {
        ssz_hash_tree_root(
            descriptor.as_ptr(),
            value.as_ptr(),
            scratch.as_mut_ptr(),
            root.as_mut_ptr(),
        )
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(as_bytes(&root));
    Ok(out)
}
