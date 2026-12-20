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
//! | Gossip relay | forwarded unvalidated | **not forwarded** (see below) |
//!
//! # Nothing is relayed, deliberately
//!
//! Gossipsub forwards a message once the application accepts it. Accepting means the
//! message passed the specification's gossip validation, and the node behind this wire
//! runs the state transition and fork choice on what it receives, not the per-topic
//! gossip rules (first-seen, timing windows, the IGNORE/REJECT split). So every received
//! message is reported as *ignored*: it is delivered to the caller and goes no further.
//! A node that relayed what it has not gossip-validated would be scored down by its peers
//! for the invalid messages it carried, and would deserve it.
//!
//! What the node originates is another matter: a validator's own block, payload envelope
//! and votes are published ([`BeaconHandle::publish`]), on the attestation and
//! sync-committee subnets as well as the global topics.
//!
//! # What is not here yet
//!
//! Discovery (peers are dialed by multiaddr, so a subnet with no subscribed peer among
//! them cannot be published to), serving blocks, the by-root protocols, subscribing to
//! attestation subnets, and data-column sidecars. Each is named so its absence is a
//! decision rather than an oversight.
//!
//! # Source
//!
//! `ethereum/consensus-specs` `specs/{phase0,altair,fulu,gloas}/p2p-interface.md` at tag
//! `v1.7.0-beta.5`, checked against Lighthouse `v8.4.0-rc.2` on a local Gloas devnet.

pub mod behaviour;
pub mod codec;
pub mod messages;
pub mod service;
pub mod topic;

use std::time::Duration;

use libp2p::{Multiaddr, identity::Keypair};
use verity_types::gloas::ForkDigest;

pub use messages::{
    BlocksByRangeRequest, Chunk, EnvelopesByRangeRequest, GOODBYE_CLIENT_SHUTDOWN,
    GOODBYE_IRRELEVANT_NETWORK, MetaData, Protocol, Request, Response, Status,
};
pub use service::{BeaconEvent, BeaconEvents, BeaconHandle, spawn};
pub use topic::{GossipKind, GossipTopic};

/// Maximum number of blocks, or of payload envelopes, in one by-range request
/// (`MAX_REQUEST_BLOCKS_DENEB`, `MAX_REQUEST_PAYLOADS`).
pub const MAX_REQUEST_BLOCKS: u64 = 128;

/// How long a gossip message ID is remembered: `SECONDS_PER_SLOT * SLOTS_PER_EPOCH * 2`
/// at the mainnet values.
pub const SEEN_TTL: Duration = Duration::from_secs(12 * 32 * 2);

/// Configuration for [`spawn`].
pub struct BeaconConfig {
    /// The node's libp2p identity. Beacon nodes use secp256k1.
    pub keypair: Keypair,
    /// Addresses to listen on, e.g. `/ip4/0.0.0.0/tcp/9000` and `/ip4/0.0.0.0/udp/9001/quic-v1`.
    pub listen: Vec<Multiaddr>,
    /// The digest of the fork the node is on: the topic segment, and the context of every
    /// block chunk it expects.
    pub fork_digest: ForkDigest,
    /// Peers to dial at startup.
    pub peers: Vec<Multiaddr>,
    /// What the node answers a `MetaData` request with.
    pub metadata: MetaData,
    /// Capacity of the command channel into the network task.
    pub command_buffer: usize,
    /// Capacity of the lossy event channel out of it.
    pub event_buffer: usize,
}

impl BeaconConfig {
    /// A configuration with the tunables at their defaults.
    #[must_use]
    pub fn new(keypair: Keypair, listen: Vec<Multiaddr>, fork_digest: ForkDigest) -> Self {
        Self {
            keypair,
            listen,
            fork_digest,
            peers: Vec::new(),
            metadata: MetaData::default(),
            command_buffer: 64,
            event_buffer: 512,
        }
    }
}
