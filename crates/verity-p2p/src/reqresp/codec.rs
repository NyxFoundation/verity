//! The req/resp stream codec: varint-prefixed, snappy-framed SSZ chunks.
//!
//! Wire shapes, from leanSpec `node/networking/reqresp/codec.py`:
//!
//! ```text
//! request        := [varint: uncompressed length][snappy-framed SSZ payload]
//! response chunk := [response code: 1 byte][varint: uncompressed length][snappy-framed payload]
//! ```
//!
//! A `Status` response is exactly one chunk. A blocks response is zero or more `SUCCESS`
//! chunks — one raw SSZ `SignedBlock` each — terminated by the end of the stream, or cut
//! short by a single error chunk. Every declared length is capped before any allocation:
//! the caps are what stand between a hostile length claim and memory.
//!
//! A request that cannot be read is an `Ok` holding the error, and the service answers it
//! with `INVALID_REQUEST`. An `Err` of the codec would drop the stream without a word.

use std::io;
use std::sync::LazyLock;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use libssz::{SszDecode, SszEncode};
#[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
use snappy_asm::Clmul;

use crate::config::{
    FrameLimit, MAX_BLOCKS_RESPONSE_SIZE, MAX_ERROR_MESSAGE_SIZE, MAX_PAYLOAD_SIZE,
    MAX_REQUEST_BLOCKS,
};
use crate::reqresp::lookahead::Lookahead;
use crate::reqresp::messages::{ErrorCode, Protocol, RESPONSE_CODE_SUCCESS, Request, Response};
use crate::wire::snappy::{compress_framed, read_framed};
use crate::wire::varint::{read_varint, write_varint};

/// Largest legal SSZ encoding of each request, used as the read cap: 80 bytes of
/// `Status`, a 4-byte offset plus 32 bytes per root for `BlocksByRootRequest`, and two
/// fixed `uint64` fields for `BlocksByRangeRequest`.
const fn max_request_len(protocol: Protocol) -> usize {
    match protocol {
        Protocol::Status => 80,
        Protocol::BlocksByRoot => 4 + 32 * MAX_REQUEST_BLOCKS,
        Protocol::BlocksByRange => 16,
    }
}

/// leanSpec's limit for the frames of a payload.
const FRAMES: FrameLimit = FrameLimit::LeanSpec;

/// The stream codec shared by the three per-protocol behaviours; the negotiated protocol
/// arrives as an argument and selects the envelope type.
#[derive(Debug, Clone, Default)]
pub struct Codec;

impl request_response::Codec for Codec {
    type Protocol = Protocol;
    type Request = io::Result<Request>;
    type Response = Response;

    async fn read_request<T>(
        &mut self,
        protocol: &Protocol,
        io: &mut T,
    ) -> io::Result<io::Result<Request>>
    where
        T: AsyncRead + Unpin + Send,
    {
        Ok(read_request(*protocol, io).await)
    }

    async fn read_response<T>(&mut self, protocol: &Protocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        match protocol {
            Protocol::Status => read_status_response(io).await,
            Protocol::BlocksByRoot | Protocol::BlocksByRange => read_blocks_response(io).await,
        }
    }

    async fn write_request<T>(
        &mut self,
        protocol: &Protocol,
        io: &mut T,
        request: io::Result<Request>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let request = request?;
        if request.protocol() != *protocol {
            return Err(io::Error::other("request variant does not match protocol"));
        }
        let ssz = match &request {
            Request::Status(status) => status.to_ssz(),
            Request::BlocksByRoot(roots) => roots.to_ssz(),
            Request::BlocksByRange(range) => range.to_ssz(),
        };
        io.write_all(&encode_chunk_payload(&ssz)?).await
    }

    async fn write_response<T>(
        &mut self,
        protocol: &Protocol,
        io: &mut T,
        response: Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let wire = encode_response(*protocol, &response)?;
        io.write_all(&wire).await
    }
}

/// Encodes one chunk payload: varint of the uncompressed length, then the framed bytes.
pub(crate) fn encode_chunk_payload(payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut wire = Vec::new();
    write_varint(&mut wire, payload.len() as u64);
    wire.extend_from_slice(&compress_framed(payload)?);
    Ok(wire)
}

/// Narrows a peer-declared length only when it is inside the protocol cap.
const fn checked_declared_len(declared: u64, max: usize) -> Option<usize> {
    if declared > max as u64 {
        return None;
    }
    Some(declared as usize)
}

async fn read_request<T>(protocol: Protocol, io: &mut T) -> io::Result<Request>
where
    T: AsyncRead + Unpin + Send,
{
    let payload = Lookahead::new(io)
        .read_request(max_request_len(protocol), FRAMES)
        .await?;
    match protocol {
        Protocol::Status => Ok(Request::Status(decode_ssz(&payload)?)),
        Protocol::BlocksByRoot => Ok(Request::BlocksByRoot(decode_ssz(&payload)?)),
        Protocol::BlocksByRange => Ok(Request::BlocksByRange(decode_ssz(&payload)?)),
    }
}

/// Reads one chunk while enforcing both its own cap and the bytes remaining in the complete
/// response. Both checks happen on the declared length before framed decompression allocates.
///
/// A payload of length 0 is not read here: [`Lookahead::read_payload`] is the way in.
pub(crate) async fn read_chunk_payload_with_total<T>(
    io: &mut T,
    max_chunk: usize,
    remaining_total: usize,
    frames: FrameLimit,
) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    match *READER {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
        Reader::Proved(cpu) => read_proved(cpu, io, max_chunk.min(remaining_total), frames).await,
        Reader::Rust => read_in_rust(io, max_chunk, remaining_total, frames).await,
    }
}

/// What reads the length and the frames of a message on this machine.
#[derive(Debug, Clone, Copy)]
enum Reader {
    /// The proved step, on a CPU with the instructions it uses (SSE2 and PCLMULQDQ).
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    Proved(Clmul),
    Rust,
}

static READER: LazyLock<Reader> = LazyLock::new(|| {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    if let Some(cpu) = Clmul::detect() {
        return Reader::Proved(cpu);
    }
    Reader::Rust
});

/// The reader of req/resp messages on this machine, for the log: `proved` or `rust`. A
/// virtual machine that hides PCLMULQDQ gets `rust` without any other sign of it.
#[must_use]
pub fn reader_name() -> &'static str {
    match *READER {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
        Reader::Proved(_) => "proved",
        Reader::Rust => "rust",
    }
}

/// Reads the length and the frames through the proved step of `snappy-asm`. It takes the
/// same bytes off the stream as [`read_in_rust`] and accepts the same messages.
#[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
async fn read_proved<T>(
    cpu: Clmul,
    io: &mut T,
    max: usize,
    frames: FrameLimit,
) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let incoming = cpu.receive_length(io, max).await?;
    let max_compressed = frames.max_compressed(incoming.length());
    incoming.receive(io, max_compressed).await
}

/// The reader for every other machine.
async fn read_in_rust<T>(
    io: &mut T,
    max_chunk: usize,
    remaining_total: usize,
    frames: FrameLimit,
) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let declared = read_varint(io).await?;
    let declared = checked_declared_len(declared, max_chunk).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk declares a length above the protocol cap",
        )
    })?;
    if declared > remaining_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response declares more bytes than the total response cap",
        ));
    }
    read_framed(io, declared, frames.max_compressed(declared)).await
}

/// Reads the single chunk of a `Status` response.
async fn read_status_response<T>(io: &mut T) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    let mut io = Lookahead::new(io);
    let mut code = [0u8; 1];
    io.read_exact(&mut code).await?;
    match ErrorCode::from_byte(code[0]) {
        None => {
            let max = max_request_len(Protocol::Status);
            let payload = io.read_payload(max, max, FRAMES).await?;
            Ok(Response::Status(decode_ssz(&payload)?))
        }
        Some(code) => read_error_chunk(&mut io, code, FRAMES).await,
    }
}

/// Reads a blocks response: `SUCCESS` chunks until end-of-stream, or one error chunk.
async fn read_blocks_response<T>(io: &mut T) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    read_blocks_response_with_limit(io, MAX_BLOCKS_RESPONSE_SIZE).await
}

async fn read_blocks_response_with_limit<T>(io: &mut T, max_total: usize) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    let mut io = Lookahead::new(io);
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    loop {
        let mut code = [0u8; 1];
        if io.read(&mut code).await? == 0 {
            return Ok(Response::Blocks(chunks));
        }
        match ErrorCode::from_byte(code[0]) {
            None => {
                if chunks.len() == MAX_REQUEST_BLOCKS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "more response chunks than MAX_REQUEST_BLOCKS",
                    ));
                }
                let remaining = max_total.saturating_sub(total);
                let chunk = io.read_payload(MAX_PAYLOAD_SIZE, remaining, FRAMES).await?;
                if chunk.is_empty() {
                    io.skip_identifier().await?;
                }
                total += chunk.len();
                chunks.push(chunk);
            }
            Some(code) => return read_error_chunk(&mut io, code, FRAMES).await,
        }
    }
}

/// Reads the message chunk of an error response. It is the last one, so what an empty
/// message leaves behind its length is not looked at.
pub(crate) async fn read_error_chunk<T>(
    io: &mut Lookahead<'_, T>,
    code: ErrorCode,
    frames: FrameLimit,
) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    let payload = io
        .read_payload(MAX_ERROR_MESSAGE_SIZE, MAX_ERROR_MESSAGE_SIZE, frames)
        .await?;
    Ok(Response::Error {
        code,
        // Untrusted peer text destined for logs: lossy decoding cannot fail and cannot
        // grow past the already-enforced byte cap.
        message: String::from_utf8_lossy(&payload).into_owned(),
    })
}

/// Encodes a whole response for the stream, enforcing protocol/variant coherence and the
/// responder-side caps.
fn encode_response(protocol: Protocol, response: &Response) -> io::Result<Vec<u8>> {
    match (protocol, response) {
        (Protocol::Status, Response::Status(status)) => {
            let mut wire = vec![RESPONSE_CODE_SUCCESS];
            wire.extend_from_slice(&encode_chunk_payload(&status.to_ssz())?);
            Ok(wire)
        }
        (Protocol::BlocksByRoot | Protocol::BlocksByRange, Response::Blocks(chunks)) => {
            if chunks.len() > MAX_REQUEST_BLOCKS {
                return Err(io::Error::other(
                    "more block chunks than MAX_REQUEST_BLOCKS",
                ));
            }
            let total = chunks.iter().try_fold(0usize, |total, chunk| {
                if chunk.len() > MAX_PAYLOAD_SIZE {
                    return Err(io::Error::other("block chunk above the payload cap"));
                }
                total
                    .checked_add(chunk.len())
                    .filter(|total| *total <= MAX_BLOCKS_RESPONSE_SIZE)
                    .ok_or_else(|| io::Error::other("blocks response above the total size cap"))
            })?;
            let mut wire = Vec::with_capacity(total);
            for chunk in chunks {
                wire.push(RESPONSE_CODE_SUCCESS);
                wire.extend_from_slice(&encode_chunk_payload(chunk)?);
            }
            Ok(wire)
        }
        (_, Response::Error { code, message }) => {
            if message.len() > MAX_ERROR_MESSAGE_SIZE {
                return Err(io::Error::other("error message above the message cap"));
            }
            let mut wire = vec![code.as_byte()];
            wire.extend_from_slice(&encode_chunk_payload(message.as_bytes())?);
            Ok(wire)
        }
        (Protocol::Status, Response::Blocks(_))
        | (Protocol::BlocksByRoot | Protocol::BlocksByRange, Response::Status(_)) => {
            Err(io::Error::other("response variant does not match protocol"))
        }
    }
}

/// Decodes an SSZ payload, mapping the failure onto the codec's error space.
pub(crate) fn decode_ssz<V: SszDecode>(payload: &[u8]) -> io::Result<V> {
    V::from_ssz_bytes(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ssz: {e:?}")))
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use futures::io::Cursor;
    use libssz_types::SszList;
    use request_response::Codec as _;
    use verity_types::{Checkpoint, Slot};

    use super::*;
    use crate::reqresp::messages::{BlocksByRangeRequest, BlocksByRootRequest, Status};

    fn sample_status() -> Status {
        Status {
            finalized: Checkpoint {
                root: [3u8; 32],
                slot: Slot(100),
            },
            head: Checkpoint {
                root: [4u8; 32],
                slot: Slot(140),
            },
        }
    }

    fn round_trip_request(protocol: Protocol, request: Request) -> Request {
        block_on(async {
            let mut wire = Cursor::new(Vec::new());
            Codec
                .write_request(&protocol, &mut wire, Ok(request))
                .await
                .expect("write");
            let mut wire = Cursor::new(wire.into_inner());
            Codec
                .read_request(&protocol, &mut wire)
                .await
                .expect("a request or why not")
                .expect("read")
        })
    }

    fn round_trip_response(protocol: Protocol, response: Response) -> Response {
        block_on(async {
            let mut wire = Cursor::new(Vec::new());
            Codec
                .write_response(&protocol, &mut wire, response)
                .await
                .expect("write");
            let mut wire = Cursor::new(wire.into_inner());
            Codec
                .read_response(&protocol, &mut wire)
                .await
                .expect("read")
        })
    }

    #[test]
    fn should_round_trip_every_request_kind() {
        let status = Request::Status(sample_status());
        assert_eq!(round_trip_request(Protocol::Status, status.clone()), status);

        let roots = Request::BlocksByRoot(BlocksByRootRequest {
            roots: SszList::try_from(vec![[7u8; 32], [8u8; 32]]).expect("within limit"),
        });
        assert_eq!(
            round_trip_request(Protocol::BlocksByRoot, roots.clone()),
            roots
        );

        let range = Request::BlocksByRange(BlocksByRangeRequest {
            start_slot: Slot(42),
            count: 512,
        });
        assert_eq!(
            round_trip_request(Protocol::BlocksByRange, range.clone()),
            range
        );
    }

    #[test]
    fn should_round_trip_status_and_blocks_responses() {
        let status = Response::Status(sample_status());
        assert_eq!(
            round_trip_response(Protocol::Status, status.clone()),
            status
        );

        let blocks = Response::Blocks(vec![vec![1u8; 300], vec![2u8; 4096], Vec::new()]);
        assert_eq!(
            round_trip_response(Protocol::BlocksByRange, blocks.clone()),
            blocks
        );

        let empty = Response::Blocks(Vec::new());
        assert_eq!(
            round_trip_response(Protocol::BlocksByRoot, empty.clone()),
            empty
        );
    }

    #[test]
    fn should_round_trip_error_responses_on_every_protocol() {
        for protocol in [
            Protocol::Status,
            Protocol::BlocksByRoot,
            Protocol::BlocksByRange,
        ] {
            let error = Response::Error {
                code: ErrorCode::ResourceUnavailable,
                message: "below the serving window".to_string(),
            };
            assert_eq!(round_trip_response(protocol, error.clone()), error);
        }
    }

    #[test]
    fn should_reject_write_when_variant_does_not_match_protocol() {
        block_on(async {
            let mut wire = Cursor::new(Vec::new());
            let result = Codec
                .write_request(
                    &Protocol::Status,
                    &mut wire,
                    Ok(Request::BlocksByRange(BlocksByRangeRequest::default())),
                )
                .await;
            assert!(result.is_err());

            let mut wire = Cursor::new(Vec::new());
            let result = Codec
                .write_response(&Protocol::Status, &mut wire, Response::Blocks(Vec::new()))
                .await;
            assert!(result.is_err());
        });
    }

    #[test]
    fn should_reject_request_when_declared_length_exceeds_protocol_cap() {
        block_on(async {
            // A Status request claiming 81 bytes: over the 80-byte cap, refused before
            // any frame is read.
            let mut wire = Vec::new();
            write_varint(&mut wire, 81);
            let mut wire = Cursor::new(wire);
            let err = Codec
                .read_request(&Protocol::Status, &mut wire)
                .await
                .expect("a request or why not")
                .expect_err("over cap");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn should_degrade_unknown_error_codes_when_reading_responses() {
        block_on(async {
            let mut wire = vec![0x7f]; // unknown code in the server-error range
            wire.extend_from_slice(&encode_chunk_payload(b"boom").expect("encode"));
            let mut wire = Cursor::new(wire);
            let response = Codec
                .read_response(&Protocol::Status, &mut wire)
                .await
                .expect("read");
            assert_eq!(
                response,
                Response::Error {
                    code: ErrorCode::ServerError,
                    message: "boom".to_string(),
                }
            );
        });
    }

    #[test]
    fn should_reject_blocks_when_the_complete_response_exceeds_its_cap() {
        block_on(async {
            let mut wire = vec![RESPONSE_CODE_SUCCESS];
            wire.extend_from_slice(&encode_chunk_payload(b"abc").expect("encode first chunk"));
            wire.push(RESPONSE_CODE_SUCCESS);
            wire.extend_from_slice(&encode_chunk_payload(b"def").expect("encode second chunk"));
            let mut wire = Cursor::new(wire);

            let error = read_blocks_response_with_limit(&mut wire, 5)
                .await
                .expect_err("six bytes exceed the five-byte response cap");

            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn should_stop_at_error_chunk_when_blocks_stream_fails_midway() {
        block_on(async {
            let mut wire = vec![RESPONSE_CODE_SUCCESS];
            wire.extend_from_slice(&encode_chunk_payload(&[9u8; 64]).expect("encode"));
            wire.push(ErrorCode::ServerError.as_byte());
            wire.extend_from_slice(&encode_chunk_payload(b"lost the database").expect("encode"));
            let mut wire = Cursor::new(wire);
            let response = Codec
                .read_response(&Protocol::BlocksByRange, &mut wire)
                .await
                .expect("read");
            assert_eq!(
                response,
                Response::Error {
                    code: ErrorCode::ServerError,
                    message: "lost the database".to_string(),
                }
            );
        });
    }

    /// The ten bytes that open a framed section.
    const IDENTIFIER: &[u8] = b"\xff\x06\x00\x00sNaPpY";

    fn read_request(protocol: Protocol, wire: &[u8]) -> io::Result<Request> {
        block_on(Codec.read_request(&protocol, &mut Cursor::new(wire)))
            .expect("a request or why not")
    }

    fn read_response(protocol: Protocol, wire: &[u8]) -> io::Result<Response> {
        block_on(Codec.read_response(&protocol, &mut Cursor::new(wire)))
    }

    #[test]
    fn should_read_empty_messages_in_both_forms_in_use() {
        // leanSpec writes the identifier after a length of 0, a client on a stock framing
        // library the length alone.
        for form in [&[][..], IDENTIFIER] {
            for protocol in [Protocol::Status, Protocol::BlocksByRoot] {
                assert_eq!(
                    read_response(protocol, &[&[3, 0], form].concat()).expect("read"),
                    Response::Error {
                        code: ErrorCode::ResourceUnavailable,
                        message: String::new(),
                    }
                );
            }
            let full = encode_chunk_payload(b"block").expect("encode");
            let wire = [&[0, 0], form, &[0], &full, &[0, 0], form].concat();
            assert_eq!(
                read_response(Protocol::BlocksByRange, &wire).expect("read"),
                Response::Blocks(vec![Vec::new(), b"block".to_vec(), Vec::new()])
            );
        }
    }

    #[test]
    fn should_refuse_a_request_when_bytes_follow_it() {
        for request in [
            Request::Status(sample_status()),
            Request::BlocksByRoot(BlocksByRootRequest::default()),
            Request::BlocksByRange(BlocksByRangeRequest::default()),
        ] {
            let protocol = request.protocol();
            let mut wire = Cursor::new(Vec::new());
            block_on(Codec.write_request(&protocol, &mut wire, Ok(request.clone())))
                .expect("write");
            let mut wire = wire.into_inner();
            assert_eq!(read_request(protocol, &wire).expect("read"), request);
            wire.push(0);
            let error = read_request(protocol, &wire).expect_err("a byte after the request");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn should_hold_the_frames_to_the_limit_of_lean_spec() {
        // 1,024 bytes over the payload and its sixth, more than consensus-specs allows.
        let range = BlocksByRangeRequest::default();
        let encoded = encode_chunk_payload(&range.to_ssz()).expect("encode");
        let with_skipped = |len: usize| {
            let skipped = [&[0xfe, len as u8, (len >> 8) as u8, 0][..], &vec![0; len]].concat();
            [&encoded[..11], &skipped, &encoded[11..]].concat()
        };
        let most = 16 + 16 / 6 + 1024 - (encoded.len() - 1) - 4;
        assert_eq!(
            read_request(Protocol::BlocksByRange, &with_skipped(most)).expect("at the limit"),
            Request::BlocksByRange(range)
        );
        let error = read_request(Protocol::BlocksByRange, &with_skipped(most + 1))
            .expect_err("over the limit");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn should_reject_a_block_above_the_payload_cap_with_room_left_in_the_response() {
        let response = |size: usize| {
            let mut wire = vec![RESPONSE_CODE_SUCCESS];
            wire.extend(encode_chunk_payload(&vec![0; size]).expect("encode"));
            read_response(Protocol::BlocksByRange, &wire)
        };
        let Response::Blocks(blocks) = response(MAX_PAYLOAD_SIZE).expect("at the cap") else {
            panic!("blocks expected");
        };
        assert_eq!(blocks[0].len(), MAX_PAYLOAD_SIZE);
        let error = response(MAX_PAYLOAD_SIZE + 1).expect_err("over the cap");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn should_hold_a_chunk_to_both_caps_with_either_reader() {
        for (max_chunk, remaining) in [(80, 1000), (1000, 80)] {
            for (size, accepted) in [(80, true), (81, false)] {
                let wire = encode_chunk_payload(&vec![7; size]).expect("encode");
                let (mut chosen, mut rust) = (Cursor::new(&wire), Cursor::new(&wire));
                let outcomes = [
                    block_on(read_chunk_payload_with_total(
                        &mut chosen,
                        max_chunk,
                        remaining,
                        FRAMES,
                    )),
                    block_on(read_in_rust(&mut rust, max_chunk, remaining, FRAMES)),
                ];
                assert!(outcomes.iter().all(|read| read.is_ok() == accepted));
            }
        }
    }

    /// The two readers refuse a wrong checksum with different kinds of error, which shows
    /// the one a message really went through.
    #[test]
    fn should_read_with_the_reader_it_names() {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
        let proved = std::arch::is_x86_feature_detected!("pclmulqdq");
        #[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
        let proved = false;
        let (name, kind) = if proved {
            ("proved", io::ErrorKind::InvalidData)
        } else {
            ("rust", io::ErrorKind::Other)
        };
        assert_eq!(reader_name(), name);
        let mut wire = encode_chunk_payload(b"block").expect("encode");
        // The first byte of the checksum: behind the length, the identifier and a header.
        wire[1 + 10 + 4] ^= 1;
        let mut wire = Cursor::new(&wire);
        let read = read_chunk_payload_with_total(&mut wire, 80, 80, FRAMES);
        assert_eq!(block_on(read).expect_err("a wrong checksum").kind(), kind);
    }

    /// What a reader makes of `wire`, and how many bytes it took when it accepts.
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    fn outcomes(wire: &[u8], max: usize, frames: FrameLimit) -> [Option<(Vec<u8>, u64)>; 2] {
        let Reader::Proved(cpu) = *READER else {
            panic!("the tests run on a CPU with PCLMULQDQ");
        };
        let (mut proved, mut rust) = (Cursor::new(wire), Cursor::new(wire));
        let accepted = [
            block_on(read_proved(cpu, &mut proved, max, frames)),
            block_on(read_in_rust(&mut rust, max, max, frames)),
        ];
        let [a, b] = accepted.map(Result::ok);
        [
            a.map(|data| (data, proved.position())),
            b.map(|data| (data, rust.position())),
        ]
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    #[test]
    fn should_read_the_same_with_the_proved_reader_and_the_rust_one() {
        let text = |size: usize| -> Vec<u8> { (0..size).map(|i| (i * i / 7) as u8).collect() };
        for limit in [FrameLimit::ConsensusSpecs, FrameLimit::LeanSpec] {
            for size in [1, 80, 700, 65_536, 65_537, 200_000] {
                for payload in [text(size), vec![7; size]] {
                    let mut wire = encode_chunk_payload(&payload).expect("encode");
                    let end = wire.len() as u64;
                    wire.extend_from_slice(b"next");
                    let [proved, rust] = outcomes(&wire, size, limit);
                    assert_eq!(proved, Some((payload, end)));
                    assert_eq!(proved, rust);
                    assert_eq!(outcomes(&wire, size - 1, limit), [None, None]);
                    assert_eq!(
                        outcomes(&wire[..end as usize - 1], size, limit),
                        [None, None]
                    );
                }
            }
            // Every byte of a message changed, and a skipped frame that fills each limit.
            let payload = text(300);
            let wire = encode_chunk_payload(&payload).expect("encode");
            for at in 0..wire.len() {
                for change in [1, 2, 0x80, 0xff] {
                    let mut changed = wire.clone();
                    changed[at] ^= change;
                    let [proved, rust] = outcomes(&changed, 1000, limit);
                    assert_eq!(proved, rust, "byte {at} changed by {change}");
                }
            }
            let prefix = 2;
            let most = limit.max_compressed(300) - (wire.len() - prefix) - 4;
            for (skipped, accepted) in [(most, true), (most + 1, false)] {
                let frame = [
                    &[0xfe, skipped as u8, (skipped >> 8) as u8, 0][..],
                    &vec![0; skipped],
                ]
                .concat();
                let padded = [&wire[..prefix + 10], &frame, &wire[prefix + 10..]].concat();
                let [proved, rust] = outcomes(&padded, 300, limit);
                assert_eq!(proved.is_some(), accepted);
                assert_eq!(proved, rust);
            }
        }
    }
}

#[cfg(kani)]
mod harnesses {
    use super::{MAX_PAYLOAD_SIZE, checked_declared_len};

    /// A peer-controlled length is accepted exactly inside the payload cap, and successful
    /// narrowing preserves its value.
    // Lean overlap: payload-cap portion of NET-2. Future Lean-adoption deletion candidate.
    #[kani::proof]
    fn declared_payload_lengths_are_capped_before_allocation() {
        let declared: u64 = kani::any();
        match checked_declared_len(declared, MAX_PAYLOAD_SIZE) {
            Some(length) => {
                assert!(declared <= MAX_PAYLOAD_SIZE as u64);
                assert!(length as u64 == declared);
            }
            None => {
                assert!(declared > MAX_PAYLOAD_SIZE as u64);
            }
        }
    }
}
