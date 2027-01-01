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
use crate::wire::varint::MAX_VARINT_LEN;

/// The most that is looked at: a whole stream identifier, or a whole length.
const AHEAD: usize = STREAM_IDENTIFIER_FRAME.len();
const _: () = assert!(AHEAD >= MAX_VARINT_LEN);

/// A stream whose next bytes can be looked at before they are read. It asks the stream for
/// one byte at a time, so nothing behind the byte looked at is taken.
pub(crate) struct Lookahead<'a, T> {
    io: &'a mut T,
    /// Bytes read off `io` and not yet off this, in `ahead[start..end]`.
    ahead: [u8; AHEAD],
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
            ahead: [0; AHEAD],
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
        if self.skip_length_of_zero().await? {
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

    /// Reads past the length if it is 0, and says whether it was. Any other length stays for
    /// the next read. Zero takes more than one byte when a writer does not use the fewest:
    /// `80 00` is valid too.
    async fn skip_length_of_zero(&mut self) -> io::Result<bool> {
        for index in 0..MAX_VARINT_LEN {
            match self.peek(index).await? {
                Some(0x80) => {}
                Some(0) => {
                    self.start += index + 1;
                    return Ok(true);
                }
                Some(_) | None => break,
            }
        }
        Ok(false)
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

#[cfg(test)]
mod tests {
    use futures::FutureExt;
    use futures::executor::block_on;
    use futures::io::Cursor;
    use libp2p::request_response::Codec;

    use super::*;
    use crate::reqresp::messages::ErrorCode;
    use crate::{beacon, reqresp};

    /// A stream whose other side writes `.0` and then nothing, without closing it.
    struct LeftOpen<'a>(&'a [u8]);

    impl AsyncRead for LeftOpen<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.0.is_empty() {
                return Poll::Pending;
            }
            let len = buf.len().min(self.0.len());
            buf[..len].copy_from_slice(&self.0[..len]);
            self.0 = &self.0[len..];
            Poll::Ready(Ok(len))
        }
    }

    #[test]
    fn should_not_wait_for_more_when_an_error_has_no_text() {
        // The requester has its answer, whether or not the responder closes the stream.
        let wire = [3, 0];
        let code = ErrorCode::ResourceUnavailable;
        for protocol in [
            beacon::Protocol::Status,
            beacon::Protocol::Ping,
            beacon::Protocol::MetaData,
            beacon::Protocol::MetaDataV4,
            beacon::Protocol::BlocksByRange,
        ] {
            let response = beacon::codec::Codec
                .read_response(&protocol, &mut LeftOpen(&wire))
                .now_or_never()
                .expect("no wait")
                .expect("read");
            let message = String::new();
            assert_eq!(response, beacon::Response::Error { code, message });
        }
        for protocol in [
            reqresp::messages::Protocol::Status,
            reqresp::messages::Protocol::BlocksByRoot,
            reqresp::messages::Protocol::BlocksByRange,
        ] {
            let response = reqresp::codec::Codec
                .read_response(&protocol, &mut LeftOpen(&wire))
                .now_or_never()
                .expect("no wait")
                .expect("read");
            let message = String::new();
            assert_eq!(
                response,
                reqresp::messages::Response::Error { code, message }
            );
        }
    }

    #[test]
    fn should_read_a_length_of_zero_however_many_bytes_it_takes() {
        // The length SHOULD be written in the fewest bytes, so a longer one is valid. Ten
        // is the most a length may take.
        for len in 1..=10 {
            let mut length = vec![0x80; len];
            length[len - 1] = 0;
            for form in [&[][..], &STREAM_IDENTIFIER_FRAME] {
                let wire = [&length, form].concat();
                let request = Lookahead::new(&mut Cursor::new(&wire))
                    .read_request(32, FrameLimit::ConsensusSpecs)
                    .now_or_never()
                    .expect("no wait")
                    .expect("read");
                assert!(request.is_empty());
            }
        }
    }

    #[test]
    fn should_hand_on_a_length_that_only_starts_like_zero() {
        let frames = crate::wire::snappy::compress_framed(&[7; 128]).expect("compress");
        // 128 is `80 01`, and two bytes longer `80 81 80 00`.
        for length in [&[0x80, 0x01][..], &[0x80, 0x81, 0x80, 0x00]] {
            let wire = [length, &frames].concat();
            let payload = block_on(
                Lookahead::new(&mut Cursor::new(&wire))
                    .read_request(128, FrameLimit::ConsensusSpecs),
            );
            assert_eq!(payload.expect("read"), [7; 128]);
        }
        // Ten bytes that do not end the length, and a stream that ends inside it.
        for wire in [&[0x80; 11][..], &[0x80, 0x80]] {
            let refused = block_on(
                Lookahead::new(&mut Cursor::new(wire)).read_request(32, FrameLimit::ConsensusSpecs),
            );
            assert!(refused.is_err());
        }
    }
}
