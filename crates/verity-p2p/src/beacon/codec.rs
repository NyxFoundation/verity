//! The req/resp stream codec for the beacon protocols.
//!
//! The framing is the lean codec's — which was taken from here — with one addition: a
//! response chunk of a protocol that carries fork-typed data is prefixed with four context
//! bytes, the digest of the fork that types it.
//!
//! ```text
//! request        := [varint: uncompressed length][snappy-framed SSZ]
//! response chunk := [code: 1 byte]([context: 4 bytes])[varint][snappy-framed SSZ]
//! ```
//!
//! Two protocols depart from "one request, one response": `MetaData`'s request is empty,
//! and `Goodbye` has no response at all.

use std::io;

use async_trait::async_trait;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use libssz::SszEncode;

use super::MAX_REQUEST_BLOCKS;
use super::messages::{
    Chunk, MAX_COLUMN_BLOCKS, MAX_COLUMNS, MAX_REQUEST_ROOTS, Protocol, Request, Response,
};
use crate::config::{MAX_BLOCKS_RESPONSE_SIZE, MAX_ERROR_MESSAGE_SIZE, MAX_PAYLOAD_SIZE};
use crate::reqresp::codec::{
    decode_ssz, encode_chunk_payload, read_chunk_payload, read_chunk_payload_with_total,
    read_error_chunk,
};
use crate::reqresp::messages::{ErrorCode, RESPONSE_CODE_SUCCESS};

/// SSZ length of a `Status`.
const STATUS_LEN: usize = 92;
/// SSZ length of a `MetaData`.
const METADATA_LEN: usize = 25;
/// Where `syncnets`, one byte, sits in it: after `seq_number` and `attnets`. Version 4
/// of the protocol is version 3 without that byte.
const METADATA_SYNCNETS_OFFSET: usize = 16;
/// SSZ length of a bare `uint64` (`Ping`, `Goodbye`).
const UINT64_LEN: usize = 8;

/// Largest legal SSZ encoding of each request, used as the read cap.
const fn max_request_len(protocol: Protocol) -> usize {
    match protocol {
        Protocol::Status => STATUS_LEN,
        Protocol::Goodbye | Protocol::Ping => UINT64_LEN,
        Protocol::MetaData | Protocol::MetaDataV4 => 0,
        Protocol::BlocksByRange => 24,
        Protocol::EnvelopesByRange => 16,
        Protocol::BlocksByRoot | Protocol::EnvelopesByRoot => 32 * MAX_REQUEST_ROOTS,
        // Two `uint64`, an offset, and every column.
        Protocol::ColumnsByRange => 20 + 8 * MAX_COLUMNS,
        // Per block: an offset into the list, a root, an offset, and every column.
        Protocol::ColumnsByRoot => MAX_COLUMN_BLOCKS * (40 + 8 * MAX_COLUMNS),
    }
}

/// The most chunks a response may hold: one per block, or — for the column protocols —
/// one per block and column (`MAX_REQUEST_DATA_COLUMN_SIDECARS`).
const fn max_chunks(protocol: Protocol) -> u64 {
    match protocol {
        Protocol::ColumnsByRange | Protocol::ColumnsByRoot => {
            MAX_REQUEST_BLOCKS * MAX_COLUMNS as u64
        }
        _ => MAX_REQUEST_BLOCKS,
    }
}

/// The stream codec shared by the per-protocol behaviours.
#[derive(Debug, Clone, Default)]
pub struct Codec;

#[async_trait]
impl request_response::Codec for Codec {
    type Protocol = Protocol;
    type Request = Request;
    type Response = Response;

    async fn read_request<T>(&mut self, protocol: &Protocol, io: &mut T) -> io::Result<Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        if matches!(protocol, Protocol::MetaData | Protocol::MetaDataV4) {
            return Ok(Request::MetaData);
        }
        let payload = read_chunk_payload(io, max_request_len(*protocol)).await?;
        match protocol {
            Protocol::Status => Ok(Request::Status(decode_ssz(&payload)?)),
            Protocol::Goodbye => Ok(Request::Goodbye(decode_ssz(&payload)?)),
            Protocol::Ping => Ok(Request::Ping(decode_ssz(&payload)?)),
            Protocol::MetaData | Protocol::MetaDataV4 => Ok(Request::MetaData),
            Protocol::BlocksByRange => Ok(Request::BlocksByRange(decode_ssz(&payload)?)),
            Protocol::BlocksByRoot => Ok(Request::BlocksByRoot(decode_ssz(&payload)?)),
            Protocol::EnvelopesByRange => Ok(Request::EnvelopesByRange(decode_ssz(&payload)?)),
            Protocol::EnvelopesByRoot => Ok(Request::EnvelopesByRoot(decode_ssz(&payload)?)),
            Protocol::ColumnsByRange => Ok(Request::ColumnsByRange(decode_ssz(&payload)?)),
            Protocol::ColumnsByRoot => Ok(Request::ColumnsByRoot(decode_ssz(&payload)?)),
        }
    }

    async fn read_response<T>(&mut self, protocol: &Protocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        match protocol {
            Protocol::Status => match read_single(io, STATUS_LEN).await? {
                Ok(payload) => Ok(Response::Status(decode_ssz(&payload)?)),
                Err(error) => Ok(error),
            },
            Protocol::Ping => match read_single(io, UINT64_LEN).await? {
                Ok(payload) => Ok(Response::Pong(decode_ssz(&payload)?)),
                Err(error) => Ok(error),
            },
            Protocol::MetaData => match read_single(io, METADATA_LEN).await? {
                Ok(payload) => Ok(Response::MetaData(decode_ssz(&payload)?)),
                Err(error) => Ok(error),
            },
            Protocol::MetaDataV4 => match read_single(io, METADATA_LEN - 1).await? {
                Ok(mut payload) if payload.len() == METADATA_LEN - 1 => {
                    payload.insert(METADATA_SYNCNETS_OFFSET, 0);
                    Ok(Response::MetaData(decode_ssz(&payload)?))
                }
                Ok(_) => Err(io::Error::other("metadata of the wrong length")),
                Err(error) => Ok(error),
            },
            Protocol::Goodbye => Ok(Response::None),
            Protocol::BlocksByRange
            | Protocol::BlocksByRoot
            | Protocol::EnvelopesByRange
            | Protocol::EnvelopesByRoot
            | Protocol::ColumnsByRange
            | Protocol::ColumnsByRoot => read_chunks(io, max_chunks(*protocol)).await,
        }
    }

    async fn write_request<T>(
        &mut self,
        protocol: &Protocol,
        io: &mut T,
        request: Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // A `MetaData` request is the same empty request in either version.
        let either_metadata = matches!(request, Request::MetaData)
            && matches!(protocol, Protocol::MetaData | Protocol::MetaDataV4);
        if request.protocol() != *protocol && !either_metadata {
            return Err(io::Error::other("request variant does not match protocol"));
        }
        let ssz = match &request {
            Request::Status(status) => status.to_ssz(),
            Request::Goodbye(value) | Request::Ping(value) => value.to_ssz(),
            Request::MetaData => return Ok(()),
            Request::BlocksByRange(range) => range.to_ssz(),
            Request::EnvelopesByRange(range) => range.to_ssz(),
            Request::BlocksByRoot(roots) | Request::EnvelopesByRoot(roots) => roots.to_ssz(),
            Request::ColumnsByRange(range) => range.to_ssz(),
            Request::ColumnsByRoot(identifiers) => identifiers.to_ssz(),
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

/// Reads the single chunk of a one-chunk response. The inner `Err` is the peer's error
/// response, which is a legal answer rather than a stream failure.
async fn read_single<T>(io: &mut T, max: usize) -> io::Result<Result<Vec<u8>, Response>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut code = [0u8; 1];
    io.read_exact(&mut code).await?;
    match ErrorCode::from_byte(code[0]) {
        None => Ok(Ok(read_chunk_payload(io, max).await?)),
        Some(code) => Ok(Err(lean_error(read_error_chunk(io, code).await?))),
    }
}

/// Reads a chunked response: at most `max_chunks` context-prefixed `SUCCESS` chunks until
/// end-of-stream, or one error chunk.
async fn read_chunks<T>(io: &mut T, max_chunks: u64) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut total = 0usize;
    loop {
        let mut code = [0u8; 1];
        if io.read(&mut code).await? == 0 {
            return Ok(Response::Chunks(chunks));
        }
        match ErrorCode::from_byte(code[0]) {
            None => {
                if chunks.len() as u64 == max_chunks {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "more response chunks than the protocol allows",
                    ));
                }
                let mut fork_digest = [0u8; 4];
                io.read_exact(&mut fork_digest).await?;
                let remaining = MAX_BLOCKS_RESPONSE_SIZE.saturating_sub(total);
                let payload =
                    read_chunk_payload_with_total(io, MAX_PAYLOAD_SIZE, remaining).await?;
                total += payload.len();
                chunks.push(Chunk {
                    fork_digest,
                    payload,
                });
            }
            Some(code) => return Ok(lean_error(read_error_chunk(io, code).await?)),
        }
    }
}

/// The shared error-chunk reader returns the lean response type; the error variant is the
/// only one it produces, and it carries over unchanged.
fn lean_error(response: crate::reqresp::messages::Response) -> Response {
    match response {
        crate::reqresp::messages::Response::Error { code, message } => {
            Response::Error { code, message }
        }
        crate::reqresp::messages::Response::Status(_)
        | crate::reqresp::messages::Response::Blocks(_) => Response::Error {
            code: ErrorCode::ServerError,
            message: String::new(),
        },
    }
}

/// Encodes a whole response for the stream, enforcing protocol/variant coherence.
fn encode_response(protocol: Protocol, response: &Response) -> io::Result<Vec<u8>> {
    let single = |ssz: Vec<u8>| -> io::Result<Vec<u8>> {
        let mut wire = vec![RESPONSE_CODE_SUCCESS];
        wire.extend_from_slice(&encode_chunk_payload(&ssz)?);
        Ok(wire)
    };
    match (protocol, response) {
        (Protocol::Status, Response::Status(status)) => single(status.to_ssz()),
        (Protocol::Ping, Response::Pong(seq_number)) => single(seq_number.to_ssz()),
        (Protocol::MetaData, Response::MetaData(metadata)) => single(metadata.to_ssz()),
        (Protocol::MetaDataV4, Response::MetaData(metadata)) => {
            let mut ssz = metadata.to_ssz();
            ssz.remove(METADATA_SYNCNETS_OFFSET);
            single(ssz)
        }
        (Protocol::Goodbye, Response::None) => Ok(Vec::new()),
        (
            Protocol::BlocksByRange
            | Protocol::BlocksByRoot
            | Protocol::EnvelopesByRange
            | Protocol::EnvelopesByRoot
            | Protocol::ColumnsByRange
            | Protocol::ColumnsByRoot,
            Response::Chunks(chunks),
        ) => {
            let mut wire = Vec::new();
            for chunk in chunks {
                if chunk.payload.len() > MAX_PAYLOAD_SIZE {
                    return Err(io::Error::other("chunk above the payload cap"));
                }
                wire.push(RESPONSE_CODE_SUCCESS);
                wire.extend_from_slice(&chunk.fork_digest);
                wire.extend_from_slice(&encode_chunk_payload(&chunk.payload)?);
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
        (
            Protocol::Status
            | Protocol::Goodbye
            | Protocol::Ping
            | Protocol::MetaData
            | Protocol::MetaDataV4
            | Protocol::BlocksByRange
            | Protocol::BlocksByRoot
            | Protocol::EnvelopesByRange
            | Protocol::EnvelopesByRoot
            | Protocol::ColumnsByRange
            | Protocol::ColumnsByRoot,
            Response::Status(_)
            | Response::Pong(_)
            | Response::MetaData(_)
            | Response::Chunks(_)
            | Response::None,
        ) => Err(io::Error::other("response variant does not match protocol")),
    }
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use futures::io::Cursor;
    use request_response::Codec as _;
    use verity_types::Slot;

    use super::*;
    use crate::beacon::messages::{
        BlocksByRangeRequest, ColumnsByRangeRequest, ColumnsByRootIdentifier,
        EnvelopesByRangeRequest, MetaData, Status,
    };

    fn request_wire(protocol: Protocol, request: Request) -> Vec<u8> {
        block_on(async {
            let mut wire = Cursor::new(Vec::new());
            Codec
                .write_request(&protocol, &mut wire, request)
                .await
                .expect("write");
            wire.into_inner()
        })
    }

    fn round_trip_request(protocol: Protocol, request: Request) -> Request {
        let wire = request_wire(protocol, request);
        block_on(async {
            Codec
                .read_request(&protocol, &mut Cursor::new(wire))
                .await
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
            Codec
                .read_response(&protocol, &mut Cursor::new(wire.into_inner()))
                .await
                .expect("read")
        })
    }

    #[test]
    fn should_round_trip_every_request() {
        let status = Status {
            fork_digest: [1, 2, 3, 4],
            head_slot: Slot(9),
            ..Status::default()
        };
        for request in [
            Request::Status(status),
            Request::Goodbye(2),
            Request::Ping(5),
            Request::MetaData,
            Request::BlocksByRange(BlocksByRangeRequest {
                start_slot: Slot(1),
                count: 64,
                step: 1,
            }),
            Request::BlocksByRoot(vec![[7; 32], [8; 32]].try_into().expect("within the limit")),
            Request::EnvelopesByRange(EnvelopesByRangeRequest {
                start_slot: Slot(1),
                count: 64,
            }),
            Request::EnvelopesByRoot(vec![[9; 32]; 128].try_into().expect("within the limit")),
            Request::ColumnsByRange(ColumnsByRangeRequest {
                start_slot: Slot(1),
                count: 32,
                columns: vec![3, 77, 127].try_into().expect("within the limit"),
            }),
            Request::ColumnsByRoot(
                vec![
                    ColumnsByRootIdentifier {
                        block_root: [7; 32],
                        columns: vec![0, 5].try_into().expect("within the limit"),
                    },
                    ColumnsByRootIdentifier {
                        block_root: [8; 32],
                        columns: (0..128).collect::<Vec<u64>>().try_into().expect("all"),
                    },
                ]
                .try_into()
                .expect("within the limit"),
            ),
        ] {
            assert_eq!(
                round_trip_request(request.protocol(), request.clone()),
                request
            );
        }
    }

    #[test]
    fn should_write_nothing_when_requesting_metadata() {
        assert!(request_wire(Protocol::MetaData, Request::MetaData).is_empty());
        assert!(request_wire(Protocol::MetaDataV4, Request::MetaData).is_empty());
    }

    #[test]
    fn should_round_trip_the_single_chunk_responses() {
        for (protocol, response) in [
            (Protocol::Status, Response::Status(Status::default())),
            (Protocol::Ping, Response::Pong(3)),
            (Protocol::MetaData, Response::MetaData(MetaData::default())),
            // Version 4 has no `syncnets` to carry; the default has none set.
            (
                Protocol::MetaDataV4,
                Response::MetaData(MetaData::default()),
            ),
        ] {
            assert_eq!(round_trip_response(protocol, response.clone()), response);
        }
    }

    #[test]
    fn should_carry_the_fork_digest_when_chunks_are_round_tripped() {
        let response = Response::Chunks(vec![
            Chunk {
                fork_digest: [0x25, 0x4f, 0xa0, 0xbf],
                payload: vec![7u8; 300],
            },
            Chunk {
                fork_digest: [0x25, 0x4f, 0xa0, 0xbf],
                payload: Vec::new(),
            },
        ]);
        assert_eq!(
            round_trip_response(Protocol::BlocksByRange, response.clone()),
            response
        );
    }

    #[test]
    fn should_read_an_empty_stream_as_no_chunks() {
        assert_eq!(
            round_trip_response(Protocol::EnvelopesByRange, Response::Chunks(Vec::new())),
            Response::Chunks(Vec::new())
        );
    }

    #[test]
    fn should_surface_the_peers_error_when_a_range_is_refused() {
        let refusal = Response::Error {
            code: ErrorCode::ResourceUnavailable,
            message: "pruned".to_string(),
        };
        assert_eq!(
            round_trip_response(Protocol::BlocksByRange, refusal.clone()),
            refusal
        );
    }

    #[test]
    fn should_refuse_a_response_that_belongs_to_another_protocol() {
        assert!(encode_response(Protocol::Ping, &Response::Status(Status::default())).is_err());
    }
}
