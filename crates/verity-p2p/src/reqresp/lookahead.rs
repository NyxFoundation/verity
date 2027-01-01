//! Reading a req/resp stream one message at a time, where a message may be empty.
//!
//! A message of length 0 comes in two forms. Lighthouse, Prysm and every writer built on a
//! stock framing library send the length alone, `00`: there are no bytes to frame. leanSpec
//! and this node add the ten bytes of the Snappy stream identifier. Both are read here,
//! outside of the reader of a framed payload, which never sees a length of 0.
//!
//! What may follow an empty message decides how the two are told apart. A request ends with
//! the stream. In a chunked response the next chunk follows, and its response code may be
//! `ff` like the identifier's first byte. The third byte settles it: the identifier starts
//! `ff 06 00`, while an error chunk of code 255 with six bytes of text starts `ff 06 ff`,
//! the last being its own identifier. So bytes are looked at before they are taken.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::{AsyncRead, AsyncReadExt};

use crate::config::FrameLimit;
use crate::reqresp::codec::read_chunk_payload_with_total;
use crate::wire::snappy::STREAM_IDENTIFIER_FRAME;

/// A stream whose next bytes can be looked at before they are read. It asks the stream for
/// one byte at a time, so nothing behind the byte looked at is taken.
pub(crate) struct Lookahead<'a, T> {
    io: &'a mut T,
    /// Bytes read off `io` and not yet off this, in `ahead[start..end]`.
    ahead: [u8; STREAM_IDENTIFIER_FRAME.len()],
    start: usize,
    end: usize,
}

impl<'a, T> Lookahead<'a, T>
where
    T: AsyncRead + Unpin + Send,
{
    pub(crate) const fn new(io: &'a mut T) -> Self {
        Self {
            io,
            ahead: [0; STREAM_IDENTIFIER_FRAME.len()],
            start: 0,
            end: 0,
        }
    }

    /// Reads one length-prefixed payload: nothing behind the length when that is 0, and
    /// the frames it takes otherwise.
    pub(crate) async fn read_payload(
        &mut self,
        max_chunk: usize,
        remaining_total: usize,
        frames: FrameLimit,
    ) -> io::Result<Vec<u8>> {
        if self.peek(0).await? == Some(0) {
            self.start += 1;
            return Ok(Vec::new());
        }
        read_chunk_payload_with_total(self, max_chunk, remaining_total, frames).await
    }

    /// Reads the payload of a request, which the end of the stream has to follow.
    pub(crate) async fn read_request(
        mut self,
        max: usize,
        frames: FrameLimit,
    ) -> io::Result<Vec<u8>> {
        let payload = self.read_payload(max, max, frames).await?;
        if payload.is_empty() {
            self.skip_identifier().await?;
        }
        self.expect_end().await?;
        Ok(payload)
    }

    /// Reads past the stream identifier behind an empty message, if there is one. Any other
    /// byte stays for the next read.
    pub(crate) async fn skip_identifier(&mut self) -> io::Result<()> {
        for (index, byte) in STREAM_IDENTIFIER_FRAME.into_iter().enumerate() {
            if self.peek(index).await? != Some(byte) {
                return Ok(());
            }
        }
        self.start = self.end;
        Ok(())
    }

    /// Refuses a stream that has not ended. The requester closes its side once the request
    /// is written, so this waits for no peer that does.
    pub(crate) async fn expect_end(&mut self) -> io::Result<()> {
        match self.peek(0).await? {
            None => Ok(()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bytes after the request",
            )),
        }
    }

    /// The byte `index` places ahead, or `None` when the stream ends before it. The bytes
    /// between have been looked at already.
    async fn peek(&mut self, index: usize) -> io::Result<Option<u8>> {
        if self.start == self.end {
            (self.start, self.end) = (0, 0);
        }
        if self.end - self.start == index {
            self.ahead.copy_within(self.start..self.end, 0);
            (self.start, self.end) = (0, index);
            self.end += self.io.read(&mut self.ahead[index..=index]).await?;
        }
        Ok(self.ahead[self.start..self.end].get(index).copied())
    }
}

impl<T> AsyncRead for Lookahead<'_, T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.start == self.end {
            return Pin::new(&mut *self.io).poll_read(cx, buf);
        }
        let len = buf.len().min(self.end - self.start);
        buf[..len].copy_from_slice(&self.ahead[self.start..self.start + len]);
        self.start += len;
        Poll::Ready(Ok(len))
    }
}
