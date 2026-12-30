//! Proven u64 LEB128 decoding for network length prefixes.
//!
//! The assembly uses the pinned codec-asm protobuf uint64 specification: bounded
//! nonminimal encodings are accepted and a tenth byte must be zero or one.
//! Rust owns slice lifetime and result validation. No Lean runtime is linked.

use std::io;

#[allow(unsafe_code)]
mod ffi;

/// Maximum encoded length of a u64 varint.
pub const MAX_VARINT_LEN: usize = 10;

/// Decodes one prefix, returning its value and consumed byte count.
///
/// Returns `UnexpectedEof` for a truncated prefix and `InvalidData` for overflow
/// or an encoding longer than ten bytes. Bytes after the first terminator are ignored.
pub fn decode_varint(bytes: &[u8]) -> io::Result<(u64, usize)> {
    let (status, result) = ffi::decode(bytes);
    validate_result(bytes, status, result)
}

fn validate_result(bytes: &[u8], status: u64, result: [u64; 3]) -> io::Result<(u64, usize)> {
    let [reported, value, count] = result;
    if reported != status {
        return Err(io::Error::other("invalid varint decoder result"));
    }
    match status {
        0 if (1..=bytes.len().min(MAX_VARINT_LEN) as u64).contains(&count)
            && bytes[count as usize - 1] & 0x80 == 0 =>
        {
            Ok((value, count as usize))
        }
        1 if value == 0 && count == 0 => {
            let kind = if bytes.len() < MAX_VARINT_LEN {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            };
            Err(io::Error::new(kind, "truncated or overflowing u64 varint"))
        }
        _ => Err(io::Error::other("invalid varint decoder result")),
    }
}

#[cfg(test)]
mod tests;
