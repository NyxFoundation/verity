#![allow(dead_code)]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::AsyncRead;
use verity_snappy_sys::FrameLimits;

pub mod legacy;
pub mod tags;

pub const IDENTIFIER: &[u8] = b"\xff\x06\0\0sNaPpY";

pub fn max_framed_compressed_len(n: usize) -> usize {
    n.saturating_add(n / 6).saturating_add(1024)
}

pub fn limits(n: usize) -> FrameLimits {
    FrameLimits {
        max_output: n,
        max_compressed: max_framed_compressed_len(n),
    }
}

pub fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut wire = vec![kind];
    wire.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
    wire.extend_from_slice(body);
    wire
}

pub fn crc(data: &[u8]) -> u32 {
    let mut state = u32::MAX;
    for byte in data {
        state ^= u32::from(*byte);
        for _ in 0..8 {
            state = (state >> 1) ^ (0x82f63b78 & 0_u32.wrapping_sub(state & 1));
        }
    }
    (!state).rotate_right(15).wrapping_add(0xa282ead8)
}

pub fn data_frame(data: &[u8], compressed: bool) -> Vec<u8> {
    let mut body = crc(data).to_le_bytes().to_vec();
    body.extend(if compressed {
        legacy::compress_block(data)
    } else {
        data.to_vec()
    });
    frame(u8::from(!compressed), &body)
}

pub fn stream(data: &[u8], compressed: bool) -> Vec<u8> {
    let mut bytes = IDENTIFIER.to_vec();
    for block in data.chunks(65536) {
        bytes.extend(data_frame(block, compressed));
    }
    bytes
}

pub struct Reader {
    pub bytes: Vec<u8>,
    pub position: usize,
    pub fragment: usize,
    pub pending: bool,
    pub fault: Option<usize>,
    tick: bool,
}

impl Reader {
    pub fn new(bytes: Vec<u8>, fragment: usize, pending: bool) -> Self {
        Self {
            bytes,
            position: 0,
            fragment,
            pending,
            fault: None,
            tick: false,
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.tick = !self.tick;
        if self.pending && self.tick {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let fault = self.fault.unwrap_or(usize::MAX);
        if self.position >= fault {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        let count = out
            .len()
            .min(self.fragment)
            .min(self.bytes.len() - self.position)
            .min(fault - self.position);
        out[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
        self.position += count;
        Poll::Ready(Ok(count))
    }
}

pub struct Random(pub u64);
impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }
}
