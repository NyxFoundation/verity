//! Proven u64 LEB128 encoding and decoding for network length prefixes.
//!
//! The decoder uses the pinned codec-asm protobuf uint64 specification: bounded
//! nonminimal encodings are accepted and a tenth byte must be zero or one.
//! The encoder specializes its bounded LEB128 loop to all u64 values and emits
//! the shortest representation.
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

/// Writes the minimal encoding into `out`, returning its length in `1..=10`.
///
/// Bytes after the encoding remain unchanged. The fixed-size output establishes
/// the native capacity precondition; every u64 has a valid encoding.
pub fn encode_varint(value: u64, out: &mut [u8; MAX_VARINT_LEN]) -> io::Result<usize> {
    let (status, result) = ffi::encode(value, out);
    validate_encoded_result(out, status, result)
}

fn validate_encoded_result(
    bytes: &[u8; MAX_VARINT_LEN],
    status: u64,
    result: [u64; 3],
) -> io::Result<usize> {
    let [reported, count, reserved] = result;
    if status != 0
        || reported != status
        || reserved != 0
        || !(1..=MAX_VARINT_LEN as u64).contains(&count)
    {
        return Err(io::Error::other("invalid varint encoder result"));
    }
    let count = count as usize;
    if bytes[count - 1] & 0x80 != 0
        || bytes[..count - 1].iter().any(|byte| byte & 0x80 == 0)
        || (count > 1 && bytes[count - 1] == 0)
        || (count == MAX_VARINT_LEN && bytes[count - 1] > 1)
    {
        return Err(io::Error::other("invalid varint encoder result"));
    }
    Ok(count)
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

#[cfg(test)]
mod encode_tests;

#[cfg(kani)]
mod harnesses {
    use super::*;

    // Proves the real Rust validator accepts every canonical producer result.
    // This does not substitute for, or execute, the native assembly.
    #[kani::proof]
    #[kani::unwind(12)]
    fn every_canonical_encoding_is_accepted() {
        let value: u64 = kani::any();
        let mut bytes: [u8; MAX_VARINT_LEN] = kani::any();
        let (mut rest, mut count) = (value, 0_usize);
        loop {
            let digit = (rest & 0x7f) as u8;
            rest >>= 7;
            bytes[count] = if rest == 0 { digit } else { digit | 0x80 };
            count += 1;
            if rest == 0 {
                break;
            }
        }
        assert!(matches!(
            validate_encoded_result(&bytes, 0, [0, count as u64, 0]),
            Ok(n) if n == count
        ));
    }
}
