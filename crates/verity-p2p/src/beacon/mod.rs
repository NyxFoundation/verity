//! The beacon chain's wire protocol, as a Gloas node speaks it.
//!
//! # What belongs here
//!
//! The same job the rest of this crate does for the lean network, for the network
//! Lighthouse and the other beacon clients are on: the topic grammar, the req/resp protocols
//! and their framing, and the one task that drives the swarm. Payload meaning is still
//! absent — gossip and response chunks leave as raw SSZ bytes for the caller to decode.
//!
//! The two wires are close relatives (the lean one was derived from this one), so the
//! snappy codecs, the varint, the chunk framing, the response codes and the gossip
//! message-ID function are shared with the lean modules rather than repeated. What differs
//! is stated here once:
//!
//! | | lean | beacon |
//! |---|---|---|
//! | Transport | QUIC | TCP (noise + yamux) and QUIC |
//! | Topic | `/leanconsensus/{name}/{kind}/ssz_snappy` | `/eth2/{fork digest}/{kind}/ssz_snappy` |
//! | Protocol ID | `/leanconsensus/req/{name}/1/ssz_snappy` | `/eth2/beacon_chain/req/{name}/{version}/ssz_snappy` |
//! | Handshake | `Status` only | `Status`, then `Ping` and `MetaData` |
//! | Block chunks | bare | prefixed with the chunk's fork digest |
//! | Gossip relay | forwarded unvalidated | forwarded on the caller's verdict (see below) |
//!
//! # Relay follows validation
//!
//! Gossipsub forwards a message once the application accepts it, and accepting means the
//! message passed the specification's gossip validation. That validation needs the chain,
//! which this crate does not have: a received message leaves as [`BeaconEvent::Gossip`]
//! with its message ID, and is held until the caller reports a verdict
//! ([`BeaconHandle::report`]). A node that relayed what it has not validated would be
//! scored down by its peers for the invalid messages it carried, and would deserve it.
//!
//! The verdict is accept or ignore. The specification's third, `REJECT`, differs from
//! ignoring only in scoring the sender down, and no peer scoring is configured here — a
//! peer that sends invalid messages is not forwarded and not penalized.
//!
//! What the node originates is published ([`BeaconHandle::publish`]), on the subnets as
//! well as the global topics.
//!
//! # Waggle
//!
//! From the fork that has leanXMSS on, aggregates are not on gossipsub: EIP-8529 moves
//! `beacon_aggregate_and_proof` to a Waggle topic of the same name ([`waggle`]). This
//! crate carries its messages and knows nothing of what they say.
//!
//! # What is not here yet
//!
//! Peer discovery lives beside this wire, not in it (the caller dials what it finds).
//! Peer scoring is absent, and so is any limit on how often a peer may ask: both are
//! named so their absence is a decision rather than an oversight. The by-root protocol
//! for blocks is answered and never asked — a node that misses a block re-syncs by range.
//! One that misses a payload asks for it by root.
//!
//! # Source
//!
//! `ethereum/consensus-specs` `specs/{phase0,altair,fulu,gloas}/p2p-interface.md` at tag
//! `v1.7.0`; checked against Lighthouse `v8.4.0-rc.2` on a local Gloas devnet at
//! `v1.7.0-beta.5`.

pub mod behaviour;
pub mod codec;
pub mod messages;
pub mod service;
pub mod topic;
pub mod waggle;

use std::time::Duration;

use libp2p::{Multiaddr, identity::Keypair};
use verity_types::beacon::ForkDigest;

pub use libp2p::gossipsub::MessageId;
pub use messages::{
    BlocksByRangeRequest, Chunk, ColumnsByRangeRequest, ColumnsByRootIdentifier,
    EnvelopesByRangeRequest, GOODBYE_CLIENT_SHUTDOWN, GOODBYE_IRRELEVANT_NETWORK, MetaData,
    Protocol, Request, Response, Status,
};
pub use service::{BeaconEvent, BeaconEvents, BeaconHandle, StatusChannel, spawn};
pub use topic::{GossipKind, GossipTopic};
pub use waggle::ObjectPieces;

/// Maximum number of blocks, or of payload envelopes, in one by-range request
/// (`MAX_REQUEST_BLOCKS_DENEB`, `MAX_REQUEST_PAYLOADS`).
pub const MAX_REQUEST_BLOCKS: u64 = 128;

/// How long a gossip message ID is remembered: `SECONDS_PER_SLOT * SLOTS_PER_EPOCH * 2`
/// at the mainnet values.
pub const SEEN_TTL: Duration = Duration::from_secs(12 * 32 * 2);

/// How long after a gossip message arrives a verdict on it is still worth reporting.
/// Gossipsub holds a message awaiting validation only while it is in its message cache —
/// `history_length` heartbeats, less the part of one already spent — and warns about a
/// verdict for a message that has left it.
pub const VERDICT_WINDOW: Duration = Duration::from_secs(3);

/// Configuration for [`spawn`].
pub struct BeaconConfig {
    /// The node's libp2p identity. Beacon nodes use secp256k1.
    pub keypair: Keypair,
    /// Addresses to listen on, e.g. `/ip4/0.0.0.0/tcp/9000` and `/ip4/0.0.0.0/udp/9001/quic-v1`.
    pub listen: Vec<Multiaddr>,
    /// The digest in force: of the Waggle topics joined, the one insisted on (`waggle`).
    pub fork_digest: ForkDigest,
    /// Peers to dial at startup.
    pub peers: Vec<Multiaddr>,
    /// The gossip topics to join: [`GossipKind::ALL`], and whichever subnets the node
    /// serves. They may be of other digests than `fork_digest`.
    pub topics: Vec<GossipTopic>,
    /// The topics to join over Waggle, whose channels are not on gossipsub (`waggle`). They
    /// may be of other digests than `fork_digest`.
    pub waggle: Vec<GossipTopic>,
    /// What the node answers a `MetaData` request with.
    pub metadata: MetaData,
    /// Capacity of the command channel into the network task.
    pub command_buffer: usize,
    /// Capacity of the lossy event channel out of it.
    pub event_buffer: usize,
}

impl BeaconConfig {
    /// A configuration on the global topics of `fork_digest`, with the tunables at their
    /// defaults.
    #[must_use]
    pub fn new(keypair: Keypair, listen: Vec<Multiaddr>, fork_digest: ForkDigest) -> Self {
        Self {
            keypair,
            listen,
            fork_digest,
            peers: Vec::new(),
            topics: GossipKind::ALL
                .map(|kind| GossipTopic::new(kind, fork_digest))
                .to_vec(),
            waggle: Vec::new(),
            metadata: MetaData::default(),
            command_buffer: 64,
            event_buffer: 512,
        }
    }
}
