//! Snappy, in the two formats the lean wire protocol uses.
//!
//! Gossip payloads use the **raw block** format. Req/resp chunks use the **framed** format
//! (CRC-checked frames per google/snappy's `framing_format.txt`). The two are not
//! interchangeable: a raw block has no frame headers, and a framed stream is unreadable as
//! a raw block. leanSpec `node/networking/client/event_source/live.py` states the split;
//! this module keeps both behind names that say which is which.
//!
//! The framed reader works frame by frame rather than wrapping the stream in a
//! decompressor, because a req/resp response is a *sequence* of chunks on one stream: the
//! reader must consume exactly the frames carrying the declared uncompressed length and
//! leave the next chunk's first byte in place. Frame accounting is the only way to know
//! where to stop without buffering the whole stream.

use std::io::{self, Write};

use futures::AsyncRead;

use crate::config::max_framed_compressed_len;

/// Compresses a gossip payload in the raw block format.
#[must_use]
pub fn compress_block(payload: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new()
        .compress_vec(payload)
        // Raw-block compression of an in-memory slice has no failure mode: every input
        // is compressible and the output buffer is sized by the encoder itself.
        .unwrap_or_default()
}

/// Decompresses a raw-block gossip payload, refusing any declared length above `max`.
pub fn decompress_block(compressed: &[u8], max: usize) -> io::Result<Vec<u8>> {
    verity_snappy_sys::decompress_block(compressed, max)
}

/// Retain the existing Rust pieces decoder while the separate Waggle work is reviewed.
/// This is a dedicated protocol path, never a fallback from native decompression.
pub(crate) fn decompress_waggle_block(compressed: &[u8], max: usize) -> io::Result<Vec<u8>> {
    let declared = snap::raw::decompress_len(compressed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if declared > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snappy block declares a length above the payload cap",
        ));
    }
    snap::raw::Decoder::new()
        .decompress_vec(compressed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The complete stream-identifier frame every framed section begins with.
const STREAM_IDENTIFIER_FRAME: [u8; 10] =
    [0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'];

/// Compresses a req/resp payload in the framed format, stream identifier included.
///
/// An empty payload still carries the identifier — leanSpec's `frame_compress(b"")` is
/// the ten identifier bytes, and a reader consumes them to find the next chunk's first
/// byte. `snap`'s encoder writes its header lazily on the first data byte, so the empty
/// case is spelled out.
pub fn compress_framed(payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.is_empty() {
        return Ok(STREAM_IDENTIFIER_FRAME.to_vec());
    }
    let mut encoder = snap::write::FrameEncoder::new(Vec::new());
    encoder.write_all(payload)?;
    encoder
        .into_inner()
        .map_err(|e| io::Error::other(e.to_string()))
}

/// Reads one bounded section through the common assembly-backed framing adapter.
/// The req/resp caller has already checked its protocol and remaining-response caps.
pub async fn read_framed<T>(io: &mut T, uncompressed_len: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    verity_snappy_sys::read_framed(
        io,
        uncompressed_len,
        verity_snappy_sys::FrameLimits {
            max_output: uncompressed_len,
            max_compressed: max_framed_compressed_len(uncompressed_len),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use futures::AsyncReadExt;
    use futures::executor::block_on;
    use futures::io::Cursor;

    use crate::config::max_framed_compressed_len;

    use super::*;

    #[test]
    fn should_round_trip_when_block_compressed() {
        let payload = b"lean consensus".repeat(100);
        let compressed = compress_block(&payload);
        let restored = decompress_block(&compressed, payload.len()).expect("round trip");
        assert_eq!(restored, payload);
    }

    #[test]
    fn should_reject_block_when_declared_length_exceeds_cap() {
        let compressed = compress_block(&[0u8; 1024]);
        assert!(decompress_block(&compressed, 1023).is_err());
    }

    #[test]
    fn should_round_trip_when_frame_compressed() {
        let payload = b"status and blocks".repeat(9000);
        let compressed = compress_framed(&payload).expect("compress");
        let restored =
            block_on(read_framed(&mut Cursor::new(compressed), payload.len())).expect("read");
        assert_eq!(restored, payload);
    }

    #[test]
    fn should_leave_following_bytes_unread_when_chunk_ends() {
        let payload = vec![7u8; 500];
        let mut wire = compress_framed(&payload).expect("compress");
        wire.extend_from_slice(b"NEXT");
        let mut cursor = Cursor::new(wire);
        let restored = block_on(read_framed(&mut cursor, payload.len())).expect("read");
        assert_eq!(restored, payload);
        let mut rest = Vec::new();
        block_on(cursor.read_to_end(&mut rest)).expect("rest");
        assert_eq!(rest, b"NEXT");
    }

    #[test]
    fn should_carry_only_the_stream_identifier_when_payload_is_empty() {
        let compressed = compress_framed(&[]).expect("compress");
        assert_eq!(compressed, STREAM_IDENTIFIER_FRAME);

        let mut wire = compressed;
        wire.extend_from_slice(b"XX");
        let mut cursor = Cursor::new(wire);
        let restored = block_on(read_framed(&mut cursor, 0)).expect("read");
        assert!(restored.is_empty());
        let mut rest = Vec::new();
        block_on(cursor.read_to_end(&mut rest)).expect("rest");
        assert_eq!(rest, b"XX");
    }

    #[test]
    fn should_accept_a_lean_spec_framed_stream_with_a_skippable_chunk() {
        // Declared length 1. leanSpec permits 1025 compressed bytes; the raw-block bound
        // is 33 and used to reject this 43-byte stream before its data frame.
        let wire = hex_bytes(
            "ff060000734e6150705980140000505050505050505050505050505050505050505001050000503daa6178",
        );
        let restored = block_on(read_framed(&mut Cursor::new(wire), 1)).expect("read");
        assert_eq!(restored, b"x");
    }

    #[test]
    fn should_reject_frames_when_they_exceed_the_lean_spec_compressed_bound() {
        let mut wire = STREAM_IDENTIFIER_FRAME.to_vec();
        let over = max_framed_compressed_len(1) + 1;
        let padding = over - wire.len() - 4;
        wire.push(0x80);
        wire.extend_from_slice(&(padding as u32).to_le_bytes()[..3]);
        wire.extend(std::iter::repeat_n(0x50, padding));
        let err = block_on(read_framed(&mut Cursor::new(wire), 1)).expect_err("over bound");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn should_reject_frames_when_reserved_unskippable_type_appears() {
        // Stream identifier, then a reserved unskippable frame.
        let mut wire = vec![0xff, 0x06, 0x00, 0x00];
        wire.extend_from_slice(b"sNaPpY");
        wire.extend_from_slice(&[0x02, 0x01, 0x00, 0x00, 0xaa]);
        let err = block_on(read_framed(&mut Cursor::new(wire), 1)).expect_err("reserved");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn should_reject_frames_when_they_decompress_past_declared_length() {
        let compressed = compress_framed(&[1u8; 100]).expect("compress");
        let err = block_on(read_framed(&mut Cursor::new(compressed), 50)).expect_err("overrun");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn should_reject_frames_when_crc_is_corrupted() {
        let payload = vec![3u8; 200];
        let mut wire = compress_framed(&payload).expect("compress");
        // Flip a CRC bit in the first data frame (after the 10-byte stream identifier
        // and the 4-byte frame header).
        wire[14] ^= 0xff;
        assert!(block_on(read_framed(&mut Cursor::new(wire), payload.len())).is_err());
    }
}
