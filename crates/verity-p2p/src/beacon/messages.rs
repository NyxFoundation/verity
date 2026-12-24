//! The req/resp envelope types: protocol IDs, request containers, and response shapes.
//!
//! Containers transcribe `specs/phase0/p2p-interface.md` as amended by Fulu (`Status` v2,
//! `MetaData` v3, the data-column protocols) and Gloas (the payload-envelope protocols),
//! field for field.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{SszBitvector, SszList};
use verity_types::beacon::{Epoch, ForkDigest};
use verity_types::{Bytes32, Slot};

use crate::reqresp::messages::ErrorCode;

/// `Goodbye` reason: the node is shutting down.
pub const GOODBYE_CLIENT_SHUTDOWN: u64 = 1;
/// `Goodbye` reason: the peer is on another network or fork.
pub const GOODBYE_IRRELEVANT_NETWORK: u64 = 2;

/// The fewest data-column custody groups a node may advertise (`CUSTODY_REQUIREMENT`,
/// `specs/fulu/das-core.md`).
pub const CUSTODY_REQUIREMENT: u64 = 4;

/// The req/resp protocols spoken, each negotiated by its own behaviour instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// The status handshake, version 2 (Fulu: adds `earliest_available_slot`).
    Status,
    /// A parting reason. The one protocol with no response.
    Goodbye,
    /// Liveness, and the cue to re-fetch `MetaData` when the sequence number moved.
    Ping,
    /// The peer's subnets and custody, version 3 (Fulu: adds `custody_group_count`).
    MetaData,
    /// The same, version 4 (Izar, EIP-8390: without `syncnets`, there being no sync
    /// committee).
    MetaDataV4,
    /// Blocks by slot range, version 2 (fork-digest context per chunk).
    BlocksByRange,
    /// Blocks by root, version 2.
    BlocksByRoot,
    /// Execution payload envelopes by slot range (Gloas).
    EnvelopesByRange,
    /// Execution payload envelopes by the root of their block (Gloas).
    EnvelopesByRoot,
    /// Data-column sidecars by slot range and column (Fulu).
    ColumnsByRange,
    /// Data-column sidecars by block root and column (Fulu).
    ColumnsByRoot,
}

impl AsRef<str> for Protocol {
    fn as_ref(&self) -> &str {
        match self {
            Self::Status => "/eth2/beacon_chain/req/status/2/ssz_snappy",
            Self::Goodbye => "/eth2/beacon_chain/req/goodbye/1/ssz_snappy",
            Self::Ping => "/eth2/beacon_chain/req/ping/1/ssz_snappy",
            Self::MetaData => "/eth2/beacon_chain/req/metadata/3/ssz_snappy",
            Self::MetaDataV4 => "/eth2/beacon_chain/req/metadata/4/ssz_snappy",
            Self::BlocksByRange => "/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy",
            Self::BlocksByRoot => "/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy",
            Self::EnvelopesByRange => {
                "/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy"
            }
            Self::EnvelopesByRoot => {
                "/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy"
            }
            Self::ColumnsByRange => {
                "/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy"
            }
            Self::ColumnsByRoot => {
                "/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy"
            }
        }
    }
}

/// The status handshake payload. 92 bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Status {
    /// The digest of the fork the sender is on. A mismatch ends the conversation.
    pub fork_digest: ForkDigest,
    /// The sender's finalized checkpoint root; zero while nothing past genesis is finalized.
    pub finalized_root: Bytes32,
    /// The sender's finalized epoch.
    pub finalized_epoch: Epoch,
    /// The sender's head block root.
    pub head_root: Bytes32,
    /// The sender's head slot.
    pub head_slot: Slot,
    /// The earliest slot the sender can serve blocks from.
    pub earliest_available_slot: Slot,
}

/// What a node advertises about its subnets and custody. 25 bytes.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct MetaData {
    /// Bumped whenever the rest changes; `Ping` carries it.
    pub seq_number: u64,
    /// Attestation subnets subscribed long-term.
    pub attnets: SszBitvector<64>,
    /// Sync-committee subnets subscribed.
    pub syncnets: SszBitvector<4>,
    /// How many data-column custody groups the node holds.
    pub custody_group_count: u64,
}

impl Default for MetaData {
    /// A node on no subnets, advertising the smallest custody the protocol admits:
    /// `CUSTODY_REQUIREMENT` is a floor every node MUST meet, and Lighthouse answers a
    /// count below it with a `Goodbye` and a ban. What a node really joins and keeps is
    /// for its caller to say.
    fn default() -> Self {
        Self {
            seq_number: 0,
            attnets: SszBitvector::new(),
            syncnets: SszBitvector::new(),
            custody_group_count: CUSTODY_REQUIREMENT,
        }
    }
}

/// Request for the blocks in `[start_slot, start_slot + count)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BlocksByRangeRequest {
    /// First slot of the range.
    pub start_slot: Slot,
    /// Number of slots covered.
    pub count: u64,
    /// Deprecated stride; always 1.
    pub step: u64,
}

/// Request for the payload envelopes of the blocks in `[start_slot, start_slot + count)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct EnvelopesByRangeRequest {
    /// First slot of the range.
    pub start_slot: Slot,
    /// Number of slots covered.
    pub count: u64,
}

/// The most roots a `BeaconBlocksByRoot` or `ExecutionPayloadEnvelopesByRoot` request may
/// name (`MAX_REQUEST_BLOCKS_DENEB`, `MAX_REQUEST_PAYLOADS`: the same number).
pub const MAX_REQUEST_ROOTS: usize = 128;

/// The most columns one request may name (`NUMBER_OF_COLUMNS`).
pub const MAX_COLUMNS: usize = 128;

/// Request for the sidecars of `columns` of the blocks in `[start_slot, start_slot + count)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ColumnsByRangeRequest {
    /// First slot of the range.
    pub start_slot: Slot,
    /// Number of slots covered.
    pub count: u64,
    /// The columns asked for.
    pub columns: SszList<u64, MAX_COLUMNS>,
}

/// `DataColumnsByRootIdentifier`: columns of one block.
#[derive(Debug, Clone, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ColumnsByRootIdentifier {
    /// The block.
    pub block_root: Bytes32,
    /// The columns asked for.
    pub columns: SszList<u64, MAX_COLUMNS>,
}

/// The most blocks a `DataColumnSidecarsByRoot` request may name
/// (`MAX_REQUEST_BLOCKS_DENEB`).
pub const MAX_COLUMN_BLOCKS: usize = 128;

/// An outbound or inbound request, tagged by protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A status handshake.
    Status(Status),
    /// A parting reason code.
    Goodbye(u64),
    /// The sender's `MetaData` sequence number.
    Ping(u64),
    /// A request for the peer's `MetaData`. It has no body.
    MetaData,
    /// Blocks by range.
    BlocksByRange(BlocksByRangeRequest),
    /// Blocks by root. The request is the list itself.
    BlocksByRoot(SszList<Bytes32, MAX_REQUEST_ROOTS>),
    /// Payload envelopes by range.
    EnvelopesByRange(EnvelopesByRangeRequest),
    /// Payload envelopes by the root of their block (`ExecutionPayloadEnvelopeRoots`).
    EnvelopesByRoot(SszList<Bytes32, MAX_REQUEST_ROOTS>),
    /// Data-column sidecars by range.
    ColumnsByRange(ColumnsByRangeRequest),
    /// Data-column sidecars by root. The request is the list itself.
    ColumnsByRoot(SszList<ColumnsByRootIdentifier, MAX_COLUMN_BLOCKS>),
}

impl Request {
    /// The protocol this request travels on, hence the behaviour that must send it.
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Status(_) => Protocol::Status,
            Self::Goodbye(_) => Protocol::Goodbye,
            Self::Ping(_) => Protocol::Ping,
            Self::MetaData => Protocol::MetaData,
            Self::BlocksByRange(_) => Protocol::BlocksByRange,
            Self::BlocksByRoot(_) => Protocol::BlocksByRoot,
            Self::EnvelopesByRange(_) => Protocol::EnvelopesByRange,
            Self::EnvelopesByRoot(_) => Protocol::EnvelopesByRoot,
            Self::ColumnsByRange(_) => Protocol::ColumnsByRange,
            Self::ColumnsByRoot(_) => Protocol::ColumnsByRoot,
        }
    }
}

/// One chunk of a by-range or by-root response: raw SSZ, and the digest of the fork that types it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// The chunk's context bytes. The payload's SSZ type is the one that fork defines.
    pub fork_digest: ForkDigest,
    /// The uncompressed SSZ bytes.
    pub payload: Vec<u8>,
}

/// A response, either the protocol's success payload or the peer's error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// The responder's status.
    Status(Status),
    /// The responder's `MetaData` sequence number, answering a `Ping`.
    Pong(u64),
    /// The responder's `MetaData`.
    MetaData(MetaData),
    /// Chunks answering a by-range or by-root request, in the order sent. Possibly empty.
    Chunks(Vec<Chunk>),
    /// What a `Goodbye` is answered with: nothing.
    None,
    /// The peer refused or failed the request.
    Error {
        /// The response code, never `SUCCESS`.
        code: ErrorCode,
        /// The peer's explanation. Bounded, untrusted, for logs only.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use libssz::{SszDecode, SszEncode};

    use super::*;

    #[test]
    fn should_encode_status_as_ninety_two_bytes() {
        let status = Status {
            fork_digest: [0x25, 0x4f, 0xa0, 0xbf],
            finalized_root: [1u8; 32],
            finalized_epoch: 3,
            head_root: [2u8; 32],
            head_slot: Slot(140),
            earliest_available_slot: Slot(96),
        };
        let bytes = status.to_ssz();
        assert_eq!(bytes.len(), 92);
        assert_eq!(&bytes[..4], &[0x25, 0x4f, 0xa0, 0xbf]);
        assert_eq!(Status::from_ssz_bytes(&bytes).expect("round trip"), status);
    }

    #[test]
    fn should_encode_metadata_as_twenty_five_bytes() {
        let metadata = MetaData {
            seq_number: 7,
            ..MetaData::default()
        };
        let bytes = metadata.to_ssz();
        assert_eq!(bytes.len(), 25);
        assert_eq!(
            MetaData::from_ssz_bytes(&bytes).expect("round trip"),
            metadata
        );
    }
}
