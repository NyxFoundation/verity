//! The req/resp domain: protocol identifiers, the limits of each protocol, and the
//! `ssz_snappy` framing of requests and response chunks.
//!
//! A request is `varint(length) ‖ snappy-frames(ssz)`. A response is a sequence of chunks,
//! each `result ‖ [context] ‖ varint(length) ‖ snappy-frames(ssz)`, where `context` is the
//! four-byte fork digest that says which fork's type the chunk holds, for the protocols that
//! return blocks or envelopes. Every length is checked against the protocol's limit before
//! a byte of the body is read.

use std::io;

use async_trait::async_trait;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, ProtocolSupport};

use crate::boundary::*;
use crate::config::{
    MAX_ERROR_MESSAGE_SIZE, MAX_PAYLOAD_SIZE, MAX_REQUEST_BLOCKS_DENEB, RESP_TIMEOUT,
};
use crate::wire::snappy::{compress_framed, read_framed};
use crate::wire::varint::{read_varint, write_varint};

/// The protocols of the PQ fork that this client speaks. The blob and data column sidecar
/// protocols are not here: a client that does not hold the sidecars cannot serve them, and
/// does not advertise that it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Status,
    Goodbye,
    Ping,
    MetaData,
    /// GetMetaData v3, of the chain before PQ: the MetaData with `syncnets`.
    MetaDataV3,
    BeaconBlocksByRange,
    BeaconBlocksByRoot,
    BeaconBlocksByHead,
    ExecutionPayloadEnvelopesByRange,
    ExecutionPayloadEnvelopesByRoot,
}

/// Every protocol, in the order the behaviours are built.
pub const PROTOCOLS: [Protocol; 10] = [
    Protocol::Status,
    Protocol::Goodbye,
    Protocol::Ping,
    Protocol::MetaData,
    Protocol::MetaDataV3,
    Protocol::BeaconBlocksByRange,
    Protocol::BeaconBlocksByRoot,
    Protocol::BeaconBlocksByHead,
    Protocol::ExecutionPayloadEnvelopesByRange,
    Protocol::ExecutionPayloadEnvelopesByRoot,
];

impl AsRef<str> for Protocol {
    fn as_ref(&self) -> &str {
        match self {
            Self::Status => "/eth2/beacon_chain/req/status/2/ssz_snappy",
            Self::Goodbye => "/eth2/beacon_chain/req/goodbye/1/ssz_snappy",
            Self::Ping => "/eth2/beacon_chain/req/ping/1/ssz_snappy",
            Self::MetaData => "/eth2/beacon_chain/req/metadata/4/ssz_snappy",
            Self::MetaDataV3 => "/eth2/beacon_chain/req/metadata/3/ssz_snappy",
            Self::BeaconBlocksByRange => {
                "/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy"
            }
            Self::BeaconBlocksByRoot => "/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy",
            Self::BeaconBlocksByHead => "/eth2/beacon_chain/req/beacon_blocks_by_head/1/ssz_snappy",
            Self::ExecutionPayloadEnvelopesByRange => {
                "/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy"
            }
            Self::ExecutionPayloadEnvelopesByRoot => {
                "/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy"
            }
        }
    }
}

impl Protocol {
    /// The protocol of a `NET_PROTOCOL_*`.
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            NET_PROTOCOL_STATUS => Some(Self::Status),
            NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE => Some(Self::BeaconBlocksByRange),
            NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT => Some(Self::BeaconBlocksByRoot),
            NET_PROTOCOL_BEACON_BLOCKS_BY_HEAD => Some(Self::BeaconBlocksByHead),
            NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE => {
                Some(Self::ExecutionPayloadEnvelopesByRange)
            }
            NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT => {
                Some(Self::ExecutionPayloadEnvelopesByRoot)
            }
            _ => None,
        }
    }

    /// The `NET_PROTOCOL_*` of a protocol the node sees; 0 for those answered here.
    #[must_use]
    pub fn id(self) -> u32 {
        match self {
            Self::Status => NET_PROTOCOL_STATUS,
            Self::BeaconBlocksByRange => NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE,
            Self::BeaconBlocksByRoot => NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT,
            Self::BeaconBlocksByHead => NET_PROTOCOL_BEACON_BLOCKS_BY_HEAD,
            Self::ExecutionPayloadEnvelopesByRange => {
                NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE
            }
            Self::ExecutionPayloadEnvelopesByRoot => {
                NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT
            }
            Self::Goodbye | Self::Ping | Self::MetaData | Self::MetaDataV3 => 0,
        }
    }

    /// The exact or the most bytes of the request's SSZ.
    #[must_use]
    pub const fn max_request_len(self) -> usize {
        match self {
            // fork_digest, finalized_root, finalized_epoch, head_root, head_slot,
            // earliest_available_slot
            Self::Status => 4 + 32 + 8 + 32 + 8 + 8,
            Self::Goodbye | Self::Ping => 8,
            Self::MetaData | Self::MetaDataV3 => 0,
            // start_slot, count, step
            Self::BeaconBlocksByRange => 24,
            // List[Root, MAX_REQUEST_BLOCKS_DENEB] / List[Root, MAX_REQUEST_PAYLOADS]
            Self::BeaconBlocksByRoot | Self::ExecutionPayloadEnvelopesByRoot => {
                32 * MAX_REQUEST_BLOCKS_DENEB
            }
            // beacon_root, count
            Self::BeaconBlocksByHead => 40,
            // start_slot, count
            Self::ExecutionPayloadEnvelopesByRange => 16,
        }
    }

    /// The most bytes of one successful response chunk's SSZ.
    #[must_use]
    pub const fn max_chunk_len(self) -> usize {
        match self {
            Self::Status => 92,
            Self::Goodbye => 0,
            Self::Ping => 8,
            // seq_number, attnets, custody_group_count
            Self::MetaData => 24,
            // seq_number, attnets, syncnets, custody_group_count
            Self::MetaDataV3 => 25,
            Self::BeaconBlocksByRange
            | Self::BeaconBlocksByRoot
            | Self::BeaconBlocksByHead
            | Self::ExecutionPayloadEnvelopesByRange
            | Self::ExecutionPayloadEnvelopesByRoot => MAX_PAYLOAD_SIZE,
        }
    }

    /// The most successful chunks of a response.
    #[must_use]
    pub const fn max_chunks(self) -> usize {
        match self {
            Self::Goodbye => 0,
            Self::Status | Self::Ping | Self::MetaData | Self::MetaDataV3 => 1,
            Self::BeaconBlocksByRange
            | Self::BeaconBlocksByRoot
            | Self::BeaconBlocksByHead
            | Self::ExecutionPayloadEnvelopesByRange
            | Self::ExecutionPayloadEnvelopesByRoot => MAX_REQUEST_BLOCKS_DENEB,
        }
    }

    /// Whether a successful chunk carries the fork digest context.
    #[must_use]
    pub const fn has_context(self) -> bool {
        self.max_chunks() > 1
    }
}

/// A response: its successful chunks, then how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// The fork digest context (zero where the protocol has none) and SSZ of each chunk.
    pub chunks: Vec<([u8; 4], Vec<u8>)>,
    /// The error chunk that ended it: a wire result code (1..=255) and its message.
    pub error: Option<(u8, Vec<u8>)>,
}

/// One behaviour per protocol: rust-libp2p's request-response keeps the protocol out of its
/// events, so a behaviour that spoke several could not say which one a response belongs to.
pub fn build_behaviour(protocol: Protocol) -> request_response::Behaviour<Codec> {
    request_response::Behaviour::with_codec(
        Codec,
        [(protocol, ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(RESP_TIMEOUT),
    )
}

/// The `ssz_snappy` codec. Requests and chunks stay SSZ bytes: their meaning is the node's.
#[derive(Debug, Clone, Default)]
pub struct Codec;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn encode_payload(wire: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
    write_varint(wire, payload.len() as u64);
    wire.extend_from_slice(&compress_framed(payload)?);
    Ok(())
}

async fn read_payload<T>(io: &mut T, max: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let declared = read_varint(io).await?;
    if declared > max as u64 {
        return Err(invalid("a length above the protocol's limit"));
    }
    read_framed(io, declared as usize).await
}

/// The wire form of a request.
pub fn encode_request(protocol: Protocol, request: &[u8]) -> io::Result<Vec<u8>> {
    if request.len() > protocol.max_request_len() {
        return Err(invalid("a request above the protocol's limit"));
    }
    let mut wire = Vec::new();
    // GetMetaData has no request content: nothing is written at all.
    if protocol.max_request_len() > 0 {
        encode_payload(&mut wire, request)?;
    }
    Ok(wire)
}

/// The wire form of a response.
pub fn encode_response(protocol: Protocol, response: &Response) -> io::Result<Vec<u8>> {
    if response.chunks.len() > protocol.max_chunks() {
        return Err(invalid("more chunks than the protocol allows"));
    }
    let mut wire = Vec::new();
    for (context, chunk) in &response.chunks {
        if chunk.len() > protocol.max_chunk_len() {
            return Err(invalid("a chunk above the protocol's limit"));
        }
        wire.push(0);
        if protocol.has_context() {
            wire.extend_from_slice(context);
        }
        encode_payload(&mut wire, chunk)?;
    }
    if let Some((code, message)) = &response.error {
        if *code == 0 || message.len() > MAX_ERROR_MESSAGE_SIZE {
            return Err(invalid("an error chunk that is not one"));
        }
        wire.push(*code);
        encode_payload(&mut wire, message)?;
    }
    Ok(wire)
}

#[async_trait]
impl request_response::Codec for Codec {
    type Protocol = Protocol;
    type Request = Vec<u8>;
    type Response = Response;

    async fn read_request<T>(&mut self, protocol: &Protocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        if protocol.max_request_len() == 0 {
            return Ok(Vec::new());
        }
        read_payload(io, protocol.max_request_len()).await
    }

    async fn read_response<T>(&mut self, protocol: &Protocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut response = Response::default();
        loop {
            let mut result = [0u8; 1];
            if io.read(&mut result).await? == 0 {
                return Ok(response);
            }
            if result[0] != 0 {
                let message = read_payload(io, MAX_ERROR_MESSAGE_SIZE).await?;
                response.error = Some((result[0], message));
                return Ok(response);
            }
            if response.chunks.len() == protocol.max_chunks() {
                return Err(invalid("more chunks than the protocol allows"));
            }
            let mut context = [0u8; 4];
            if protocol.has_context() {
                io.read_exact(&mut context).await?;
            }
            let chunk = read_payload(io, protocol.max_chunk_len()).await?;
            response.chunks.push((context, chunk));
        }
    }

    async fn write_request<T>(
        &mut self,
        protocol: &Protocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&encode_request(*protocol, &request)?).await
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
        io.write_all(&encode_response(*protocol, &response)?).await
    }
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use futures::io::Cursor;
    use request_response::Codec as _;

    use super::*;

    fn read(protocol: Protocol, wire: Vec<u8>) -> io::Result<Response> {
        block_on(Codec.read_response(&protocol, &mut Cursor::new(wire)))
    }

    #[test]
    fn a_block_response_round_trips_with_its_context() {
        let response = Response {
            chunks: vec![([1, 2, 3, 4], vec![7; 300]), ([1, 2, 3, 4], vec![])],
            error: Some((3, b"pruned".to_vec())),
        };
        let wire = encode_response(Protocol::BeaconBlocksByRange, &response).expect("encode");
        assert_eq!(&wire[..5], &[0, 1, 2, 3, 4]);
        assert_eq!(
            read(Protocol::BeaconBlocksByRange, wire).expect("decode"),
            response
        );
    }

    #[test]
    fn a_status_response_has_no_context_and_one_chunk() {
        let response = Response {
            chunks: vec![([0; 4], vec![9; 92])],
            error: None,
        };
        let wire = encode_response(Protocol::Status, &response).expect("encode");
        assert_eq!(
            read(Protocol::Status, wire.clone()).expect("decode"),
            response
        );
        let mut twice = wire.clone();
        twice.extend_from_slice(&wire);
        assert!(read(Protocol::Status, twice).is_err());
        let long = Response {
            chunks: vec![([0; 4], vec![9; 93])],
            error: None,
        };
        assert!(encode_response(Protocol::Status, &long).is_err());
    }

    #[test]
    fn a_declared_length_above_the_limit_is_refused_before_the_body() {
        let mut wire = vec![0];
        write_varint(&mut wire, 93);
        assert!(read(Protocol::Status, wire).is_err());
        let mut request = Vec::new();
        write_varint(&mut request, 9);
        let read = block_on(Codec.read_request(&Protocol::Ping, &mut Cursor::new(request)));
        assert!(read.is_err());
    }

    #[test]
    fn requests_round_trip_and_metadata_has_none() {
        let wire = encode_request(Protocol::Ping, &7u64.to_le_bytes()).expect("encode");
        let request = block_on(Codec.read_request(&Protocol::Ping, &mut Cursor::new(wire)));
        assert_eq!(request.expect("decode"), 7u64.to_le_bytes());
        assert!(
            encode_request(Protocol::MetaData, &[])
                .expect("encode")
                .is_empty()
        );
        assert!(encode_request(Protocol::Ping, &[0; 9]).is_err());
    }
}
