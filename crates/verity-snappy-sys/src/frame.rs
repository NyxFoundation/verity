use std::io;

use futures::{AsyncRead, AsyncReadExt};

use crate::{block_length, decompress_into, malformed, masked_crc32c, read_u24_le};

const MAX_BLOCK: usize = 65_536;
// Preserve snap 1.1.2's framing restriction, including for skippable payloads.
const MAX_FRAME: usize = 76_490;

/// Caller policy, checked before output allocation and before reading each body.
#[derive(Clone, Copy, Debug)]
pub struct FrameLimits {
    pub max_output: usize,
    pub max_compressed: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Identifier,
    Compressed,
    Uncompressed,
    Skip,
}

fn classify(kind: u8, length: usize, first: bool) -> io::Result<Kind> {
    if first && kind != 0xff {
        return Err(malformed("missing Snappy stream identifier"));
    }
    if length > MAX_FRAME {
        return Err(malformed("Snappy frame payload exceeds the frame cap"));
    }
    match kind {
        0xff if length == 6 => Ok(Kind::Identifier),
        0xff => Err(malformed("invalid Snappy stream identifier length")),
        0x00 if length >= 4 => Ok(Kind::Compressed),
        0x01 if (4..=MAX_BLOCK + 4).contains(&length) => Ok(Kind::Uncompressed),
        0x00 | 0x01 => Err(malformed("invalid Snappy data frame length")),
        0x02..=0x7f => Err(malformed("reserved unskippable Snappy frame")),
        _ => Ok(Kind::Skip),
    }
}

fn charge(total: usize, length: usize, cap: usize) -> io::Result<usize> {
    total
        .checked_add(4)
        .and_then(|n| n.checked_add(length))
        .filter(|n| *n <= cap)
        .ok_or_else(|| malformed("Snappy frames exceed the compressed cap"))
}

/// Reads one declared-length framed section without reading the following chunk.
///
/// A zero-length section still consumes its ten-byte identifier. On failure or
/// cancellation, discard the stream; no partial output is exposed or resumable.
pub async fn read_framed<T: AsyncRead + Unpin>(
    reader: &mut T,
    declared: usize,
    limits: FrameLimits,
) -> io::Result<Vec<u8>> {
    if declared > limits.max_output {
        return Err(malformed("Snappy section exceeds the output cap"));
    }
    let (mut total, mut first) = (0, true);
    let mut output = Vec::new();
    let mut body = Vec::new();
    while first || output.len() < declared {
        let mut header = [0; 4];
        reader.read_exact(&mut header).await?;
        let length = read_u24_le(&[header[1], header[2], header[3]])?;
        total = charge(total, length, limits.max_compressed)?;
        let kind = classify(header[0], length, first)?;
        match kind {
            Kind::Identifier => identifier(reader).await?,
            Kind::Skip => skip(reader, length, &mut body).await?,
            Kind::Compressed | Kind::Uncompressed => {
                read_body(reader, length, &mut body).await?;
                decode_frame(kind, &body, &mut output, declared)?;
            }
        }
        first = false;
    }
    Ok(output)
}

async fn read_body<T: AsyncRead + Unpin>(
    reader: &mut T,
    length: usize,
    body: &mut Vec<u8>,
) -> io::Result<()> {
    body.truncate(length);
    let mut read = 0;
    while read < length {
        let end = read.saturating_add(8192).min(length);
        if end > body.capacity() {
            let capacity = body.capacity().saturating_mul(2).max(end).min(length);
            body.try_reserve_exact(capacity - body.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::OutOfMemory, "Snappy frame allocation failed")
            })?;
        }
        if end > body.len() {
            body.resize(end, 0);
        }
        reader.read_exact(&mut body[read..end]).await?;
        read = end;
    }
    Ok(())
}

async fn identifier<T: AsyncRead + Unpin>(reader: &mut T) -> io::Result<()> {
    let mut bytes = [0; 6];
    reader.read_exact(&mut bytes).await?;
    if &bytes != b"sNaPpY" {
        return Err(malformed("invalid Snappy stream identifier"));
    }
    Ok(())
}

async fn skip<T: AsyncRead + Unpin>(
    reader: &mut T,
    mut length: usize,
    body: &mut Vec<u8>,
) -> io::Result<()> {
    while length != 0 {
        let count = length.min(4096);
        read_body(reader, count, body).await?;
        length -= count;
    }
    Ok(())
}

fn extend_output(output: &mut Vec<u8>, count: usize, declared: usize) -> io::Result<&mut [u8]> {
    let start = output.len();
    if count > MAX_BLOCK || start > declared || count > declared - start {
        return Err(malformed("Snappy data frame exceeds the decoded limit"));
    }
    let end = start + count;
    if end > output.capacity() {
        let capacity = output.capacity().saturating_mul(2).max(end).min(declared);
        output.try_reserve_exact(capacity - start).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "Snappy output allocation failed",
            )
        })?;
    }
    output.resize(end, 0);
    Ok(&mut output[start..])
}

fn decode_frame(kind: Kind, body: &[u8], output: &mut Vec<u8>, declared: usize) -> io::Result<()> {
    // classify admitted only data frames of at least four bytes.
    let expected = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let data = &body[4..];
    let count = if kind == Kind::Compressed {
        block_length(data)?
    } else {
        data.len()
    };
    // No await occurs between extending this complete frame and verifying its CRC.
    let target = extend_output(output, count, declared)?;
    if kind == Kind::Compressed {
        decompress_into(data, target)?;
    } else {
        target.copy_from_slice(data);
    }
    if masked_crc32c(target)? != expected {
        return Err(malformed("Snappy frame checksum mismatch"));
    }
    Ok(())
}

#[cfg(kani)]
mod harnesses {
    use super::*;

    // Lean overlap: NET-2 framed-size accounting. Native calls are not modeled.
    #[kani::proof]
    fn frames_are_classified_without_overrunning_the_payload() {
        let kind: u8 = kani::any();
        let length: usize = kani::any();
        let first: bool = kani::any();
        let valid_type = match kind {
            0xff => length == 6,
            0x00 => length >= 4,
            0x01 => (4..=MAX_BLOCK + 4).contains(&length),
            0x02..=0x7f => false,
            _ => true,
        };
        assert!(
            classify(kind, length, first).is_ok()
                == (valid_type && length <= MAX_FRAME && (!first || kind == 0xff))
        );
        if let Ok(result) = classify(kind, length, first) {
            assert!(length <= MAX_FRAME && (!first || result == Kind::Identifier));
            match result {
                Kind::Identifier => assert!(kind == 0xff && length == 6),
                Kind::Compressed => assert!(kind == 0 && length >= 4),
                Kind::Uncompressed => assert!(kind == 1 && (4..=MAX_BLOCK + 4).contains(&length)),
                Kind::Skip => assert!((0x80..=0xfe).contains(&kind)),
            }
        }
    }

    #[kani::proof]
    fn compressed_accounting_never_wraps_or_exceeds_the_cap() {
        let total: usize = kani::any();
        let length: usize = kani::any();
        let cap: usize = kani::any();
        if let Ok(next) = charge(total, length, cap) {
            assert!(next <= cap && next >= total);
            assert!(next - total >= 4 && next - total - 4 == length);
        }
    }
}
