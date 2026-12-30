//! Bounded Snappy receive primitives and framing, independent of the network stack.
//!
//! All native entries come from the pinned, proved snappy-asm producer. Rust
//! owns allocation, asynchronous I/O, frame accounting and result validation.
//! Errors never expose partially decoded output. Compression is not provided.

use std::io;

#[allow(unsafe_code)]
mod ffi;
mod frame;
mod validate;

pub use frame::{FrameLimits, read_framed};

#[derive(Clone, Copy)]
struct NativeResult {
    status: u64,
    words: [u64; 3],
}

fn malformed(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn allocate(length: usize) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    output.try_reserve_exact(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "Snappy output allocation failed",
        )
    })?;
    output.resize(length, 0);
    Ok(output)
}

/// Reads exactly three little-endian length bytes using the proved primitive.
pub fn read_u24_le(bytes: &[u8; 3]) -> io::Result<usize> {
    validate::scalar(ffi::read_u24(bytes), 3, 0xff_ffff).map(|value| value as usize)
}

/// Computes Snappy's masked CRC-32C, including for empty input.
pub fn masked_crc32c(bytes: &[u8]) -> io::Result<u32> {
    validate::scalar(ffi::crc(bytes), bytes.len(), u32::MAX.into()).map(|value| value as u32)
}

/// Queries the raw u32 decoded length before allocating; rejects empty input.
pub fn block_length(bytes: &[u8]) -> io::Result<usize> {
    validate::length(ffi::length(bytes), bytes.len())
}

/// Decodes one complete raw block, checking its declared length before allocation.
///
/// Rejects trailing input and invalid tags. No output is returned on any error.
pub fn decompress_block(bytes: &[u8], max: usize) -> io::Result<Vec<u8>> {
    let length = block_length(bytes)?;
    if length > max {
        return Err(malformed("Snappy block exceeds the payload cap"));
    }
    let mut output = allocate(length)?;
    decompress_into(bytes, &mut output)?;
    Ok(output)
}

// Private: public APIs must discard every error output, even completed tags.
fn decompress_into(bytes: &[u8], output: &mut [u8]) -> io::Result<()> {
    validate::decoded(ffi::decode(bytes, output), bytes.len(), output.len())
}

#[cfg(test)]
mod tests;
