//! Wire constants and the network service configuration.
//!
//! Every constant here transcribes leanSpec `src/lean_spec/node/networking/config.py` (and
//! the gossip parameters in `gossipsub/parameters.py`), read at commit
//! `0588c2d215a955a516378677a92db2a5666802f3`. Values the spec leaves free — channel
//! capacities above all — are fields on [`NetworkConfig`] instead, per
//! `docs/design/concurrency.md` "Deliberately deferred to implementation".

use std::time::Duration;

use libp2p::{Multiaddr, identity::Keypair};
use verity_types::SubnetId;

/// Maximum number of blocks in one `BlocksByRoot` or `BlocksByRange` request, and the
/// maximum number of response chunks a requester accepts.
pub const MAX_REQUEST_BLOCKS: usize = 1024;

/// Maximum uncompressed payload size, in bytes, for both gossip messages and req/resp
/// chunks (10 MiB).
pub const MAX_PAYLOAD_SIZE: usize = 10 * 1024 * 1024;

/// Maximum total uncompressed bytes in one blocks response (256 MiB).
///
/// Production-scheme aggregate blocks measure at most about 236 KiB in the pinned fixtures,
/// so this holds a full 1,024-block response with headroom while preventing a peer from
/// combining the per-chunk cap into a multi-gigabyte allocation.
pub const MAX_BLOCKS_RESPONSE_SIZE: usize = 256 * 1024 * 1024;

/// Maximum byte length of the UTF-8 message carried by an error response.
pub const MAX_ERROR_MESSAGE_SIZE: usize = 256;

/// The sliding history window, in slots, a `BlocksByRange` responder MUST serve. A request
/// whose `start_slot` falls below `current_slot - MIN_SLOTS_FOR_BLOCK_REQUESTS` is answered
/// with `RESOURCE_UNAVAILABLE`. Enforcing this is the responder's policy, not this crate's;
/// the constant lives here because it is part of the wire contract.
pub const MIN_SLOTS_FOR_BLOCK_REQUESTS: u64 = 3600;

/// Per-request timeout for req/resp, both as requester and as responder.
pub const RESP_TIMEOUT: Duration = Duration::from_secs(10);

/// Message-ID domain prefix for a gossip payload whose snappy decompression succeeded.
pub const MESSAGE_DOMAIN_VALID_SNAPPY: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

/// Message-ID domain prefix for a gossip payload whose snappy decompression failed.
pub const MESSAGE_DOMAIN_INVALID_SNAPPY: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// Worst-case size of a raw-block Snappy payload, matching snap's `max_compress_len`.
///
/// This bounds gossip, which uses the raw block format, and on a beacon network the frames
/// of a req/resp payload too. The lean network's req/resp has [`max_framed_compressed_len`].
#[must_use]
pub const fn max_compressed_len(uncompressed: usize) -> usize {
    32 + uncompressed + uncompressed / 6
}

/// Worst-case size of a framed req/resp Snappy stream for `uncompressed` bytes.
///
/// leanSpec `networking/reqresp/handler.py` permits `n + n/6 + 1024`, which covers
/// Snappy's expansion plus reserved skippable chunks. A tighter raw-block bound rejects
/// streams the reference node accepts. Inputs beyond the protocol cap saturate instead
/// of wrapping the public size calculation.
#[must_use]
pub const fn max_framed_compressed_len(uncompressed: usize) -> usize {
    uncompressed
        .saturating_add(uncompressed / 6)
        .saturating_add(1024)
}

/// How many bytes the frames of one req/resp payload may take.
///
/// The two networks share the framing and not its limit, so each codec names its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameLimit {
    /// [`max_compressed_len`]: consensus-specs, phase0 p2p-interface, "SSZ-snappy encoding
    /// strategy".
    ConsensusSpecs,
    /// [`max_framed_compressed_len`]: leanSpec.
    LeanSpec,
}

impl FrameLimit {
    /// The limit for a payload of `uncompressed` bytes, every byte of every frame counted.
    #[must_use]
    pub const fn max_compressed(self, uncompressed: usize) -> usize {
        match self {
            Self::ConsensusSpecs => max_compressed_len(uncompressed),
            Self::LeanSpec => max_framed_compressed_len(uncompressed),
        }
    }
}

/// Configuration for [`crate::service::spawn`].
///
/// The buffer capacities are the tunables `docs/design/concurrency.md` defers to
/// implementation: every buffer is bounded, gossip is dropped (never awaited) when the
/// event buffer is full, and the defaults are sized against per-slot gossip volume
/// (order hundreds).
pub struct NetworkConfig {
    /// The node's libp2p identity. The lean network convention is secp256k1.
    pub keypair: Keypair,
    /// Address to listen on, e.g. `/ip4/0.0.0.0/udp/9000/quic-v1`.
    pub listen: Multiaddr,
    /// The fork-digest segment of topic names, e.g. `12345678`. Opaque to this crate:
    /// leanSpec treats it as a caller-supplied string, and so does Verity.
    pub network_name: String,
    /// Peers to dial at startup, e.g. `/ip4/10.0.0.1/udp/9000/quic-v1/p2p/16Uiu2HAm...`.
    pub bootnodes: Vec<Multiaddr>,
    /// Attestation subnets to subscribe to, in addition to the block and aggregation
    /// topics which are always subscribed.
    pub attestation_subnets: Vec<SubnetId>,
    /// Capacity of the command channel into the network task.
    pub command_buffer: usize,
    /// Capacity of the bounded lossy event channel out of the network task — the single
    /// drop point of the inbound pipeline. Lifecycle control events use a separate queue.
    pub event_buffer: usize,
}

impl NetworkConfig {
    /// A configuration with the deferred tunables at their defaults; the caller supplies
    /// everything the spec or the operator fixes.
    #[must_use]
    pub fn new(keypair: Keypair, listen: Multiaddr, network_name: String) -> Self {
        Self {
            keypair,
            listen,
            network_name,
            bootnodes: Vec::new(),
            attestation_subnets: vec![SubnetId(0)],
            command_buffer: 64,
            event_buffer: 512,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_PAYLOAD_SIZE, max_compressed_len, max_framed_compressed_len};

    #[test]
    fn should_match_the_lean_spec_framed_bound_at_the_payload_cap() {
        assert_eq!(max_framed_compressed_len(0), 1024);
        assert_eq!(max_framed_compressed_len(1), 1025);
        assert_eq!(max_framed_compressed_len(MAX_PAYLOAD_SIZE), 12_234_410);
        assert!(max_framed_compressed_len(1) > max_compressed_len(1));
    }

    #[test]
    fn should_saturate_the_framed_bound_when_input_exceeds_the_protocol_cap() {
        assert_eq!(max_framed_compressed_len(usize::MAX), usize::MAX);
    }
}

#[cfg(kani)]
mod harnesses {
    use super::{MAX_PAYLOAD_SIZE, max_compressed_len};

    /// Below the payload cap, which every caller checks first, the bound neither overflows
    /// nor falls short of the payload it bounds.
    // Lean overlap: compressed-size portion of NET-2. Future Lean-adoption deletion candidate.
    #[kani::proof]
    fn the_compressed_bound_covers_every_capped_payload() {
        let uncompressed: usize = kani::any();
        kani::assume(uncompressed <= MAX_PAYLOAD_SIZE);
        let bound = max_compressed_len(uncompressed);
        assert!(bound >= uncompressed);
        assert!(bound >= 32);
    }
}
