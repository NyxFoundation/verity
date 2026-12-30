//! Unsigned LEB128 varints, as leanSpec `node/networking/varint.py` defines them.
//!
//! A `u64` occupies at most [`MAX_VARINT_LEN`] bytes; a tenth byte may only contribute the
//! single remaining bit. Reads are strict about both bounds because a varint prefixes every
//! req/resp chunk: a decoder lenient here would let a peer smuggle an unbounded length claim
//! past the payload caps.

use std::io;

use futures::{AsyncRead, AsyncReadExt};

pub use verity_p2p_sys::{MAX_VARINT_LEN, decode_varint};

/// Appends the LEB128 encoding of `value` to `out`.
pub fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Reads one varint from an async stream, one byte at a time.
///
/// Errors on end-of-stream mid-varint, on an encoding longer than [`MAX_VARINT_LEN`]
/// bytes, and on a tenth byte carrying more than the one bit a `u64` has left.
pub async fn read_varint<T>(io: &mut T) -> io::Result<u64>
where
    T: AsyncRead + Unpin + Send,
{
    let mut bytes = [0_u8; MAX_VARINT_LEN];
    for index in 0..MAX_VARINT_LEN {
        io.read_exact(&mut bytes[index..=index]).await?;
        // Rust collects exactly one prefix. Assembly performs all value decoding
        // and rejects overflow, including a continuation bit in the tenth byte.
        if bytes[index] & 0x80 == 0 {
            return decode_varint(&bytes[..=index]).map(|(value, _)| value);
        }
    }
    decode_varint(&bytes).map(|(value, _)| value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_round_trip_boundary_values_when_encoded_and_decoded() {
        for value in [0u64, 1, 127, 128, 300, 16383, 16384, u64::MAX - 1, u64::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, value);
            let (decoded, consumed) = decode_varint(&buf).expect("round trip");
            assert_eq!(decoded, value);
            assert_eq!(consumed, buf.len());
        }
    }

    #[test]
    fn should_reject_encoding_when_it_overflows_u64() {
        // Ten continuation groups followed by a value the tenth byte cannot hold.
        let bytes = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert!(decode_varint(&bytes).is_err());
    }

    #[test]
    fn should_reject_encoding_when_longer_than_ten_bytes() {
        let bytes = [0x80u8; 11];
        assert!(decode_varint(&bytes).is_err());
    }

    #[test]
    fn should_report_eof_when_the_final_byte_is_missing() {
        let err = decode_varint(&[0x80]).expect_err("truncated");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn should_leave_the_payload_unread_when_an_async_prefix_terminates() {
        futures::executor::block_on(async {
            for value in [0, 1, 127, 128, 300, u64::MAX] {
                let mut bytes = Vec::new();
                write_varint(&mut bytes, value);
                let prefix_len = bytes.len();
                bytes.extend([0xff, 0xaa]);
                let mut reader = futures::io::Cursor::new(bytes);
                assert_eq!(read_varint(&mut reader).await.unwrap(), value);
                assert_eq!(reader.position(), prefix_len as u64);
                let mut next = [0; 2];
                reader.read_exact(&mut next).await.unwrap();
                assert_eq!(next, [0xff, 0xaa]);
            }
        });
    }

    #[test]
    fn should_preserve_error_kinds_and_read_bounds_when_async_prefixes_are_invalid() {
        futures::executor::block_on(async {
            for length in 0..10 {
                let mut reader = futures::io::Cursor::new(vec![0x80; length]);
                assert_eq!(
                    read_varint(&mut reader).await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
                assert_eq!(reader.position(), length as u64);
            }
            for last in [2, 127, 128, 129, 255] {
                let mut bytes = vec![0xff; 9];
                bytes.extend([last, 0x42]);
                let mut reader = futures::io::Cursor::new(bytes);
                assert_eq!(
                    read_varint(&mut reader).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(reader.position(), 10);
            }
        });
    }

    #[test]
    fn should_accept_nonminimal_prefixes_when_reading_from_an_async_stream() {
        futures::executor::block_on(async {
            for length in 2..=10 {
                let mut bytes = vec![0x80; length - 1];
                bytes.extend([0, 0x42]);
                let mut reader = futures::io::Cursor::new(bytes);
                assert_eq!(read_varint(&mut reader).await.unwrap(), 0);
                assert_eq!(reader.position(), length as u64);
            }
        });
    }
}

#[cfg(kani)]
mod harnesses {
    use super::{MAX_VARINT_LEN, write_varint};

    /// The Rust encoder remains bounded. Decoder correctness is now covered by
    /// p2p-asm's `decodeVarint_spec`; Kani cannot execute the native assembly FFI.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_encoded_value_is_bounded() {
        let value: u64 = kani::any();
        let mut encoded = Vec::new();
        write_varint(&mut encoded, value);
        assert!(!encoded.is_empty());
        assert!(encoded.len() <= MAX_VARINT_LEN);
        assert!(encoded[encoded.len() - 1] & 0x80 == 0);
    }

    /// The production Rust encoder preserves every u64 value. This local
    /// mathematical readback checks the encoder, not the native decoder FFI.
    // Lean overlap: length-prefix portion of NET-2; native decoding is covered
    // separately by p2p-asm's total `decodeVarint_spec` machine theorem.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_encoded_value_decodes_back() {
        let value: u64 = kani::any();
        let mut encoded = Vec::new();
        write_varint(&mut encoded, value);
        let mut decoded = 0_u64;
        for (index, byte) in encoded.iter().enumerate() {
            decoded |= u64::from(byte & 0x7f) << (7 * index);
            assert!((byte & 0x80 == 0) == (index + 1 == encoded.len()));
        }
        assert!(decoded == value);
    }
}
