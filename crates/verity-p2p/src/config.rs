//! Wire constants of the beacon chain's networking specification, and the configuration of a
//! network. The values that a network's `config.yaml` can change arrive in [`NetworkConfig`];
//! the rest are the specification's constants.

use std::time::Duration;

/// `MAX_PAYLOAD_SIZE`: the most bytes of an uncompressed gossip message or req/resp chunk.
pub const MAX_PAYLOAD_SIZE: usize = 10 * 1024 * 1024;
/// The most bytes of the error message of a response chunk (`ErrorMessage`, `List[byte, 256]`).
pub const MAX_ERROR_MESSAGE_SIZE: usize = 256;
/// `MAX_REQUEST_BLOCKS_DENEB`: the most chunks of a block or envelope response.
pub const MAX_REQUEST_BLOCKS_DENEB: usize = 128;
/// `RESP_TIMEOUT`: how long a whole response may take.
pub const RESP_TIMEOUT: Duration = Duration::from_secs(10);
/// `MESSAGE_DOMAIN_VALID_SNAPPY`.
pub const MESSAGE_DOMAIN_VALID_SNAPPY: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
/// `MESSAGE_DOMAIN_INVALID_SNAPPY`.
pub const MESSAGE_DOMAIN_INVALID_SNAPPY: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
/// How often a connected peer is pinged. The specification asks for periodic pings and names
/// no period.
pub const PING_INTERVAL: Duration = Duration::from_secs(15);
/// `ATTESTATION_SUBNET_COUNT`: the length of `attnets`, which PQ keeps.
pub const ATTESTATION_SUBNET_COUNT: usize = 64;

/// `SYNC_COMMITTEE_SUBNET_COUNT`: the length of `syncnets`.
pub const SYNC_COMMITTEE_SUBNET_COUNT: usize = 4;

/// The specification's `max_compressed_len(n)`: the most bytes a snappy block of `n`
/// uncompressed bytes can take.
#[must_use]
pub const fn max_compressed_len(uncompressed: usize) -> usize {
    32 + uncompressed + uncompressed / 6
}

/// The most bytes the snappy *frame* format can take for `uncompressed` bytes: the block
/// bound and the stream and chunk headers.
#[must_use]
pub const fn max_framed_compressed_len(uncompressed: usize) -> usize {
    uncompressed
        .saturating_add(uncompressed / 6)
        .saturating_add(1024)
}

/// The specification's `max_message_size()`: the most bytes of a gossip RPC.
#[must_use]
pub const fn max_message_size() -> usize {
    let compressed = max_compressed_len(MAX_PAYLOAD_SIZE) + 1024;
    if compressed > 1024 * 1024 {
        compressed
    } else {
        1024 * 1024
    }
}

/// What a network is started with. Every field is bytes, text or a fixed-width integer: the
/// boundary's other half.
#[derive(Clone, Debug)]
pub struct NetworkConfig {
    /// The node's secp256k1 secret key, which is its libp2p identity and signs its ENR.
    pub secret_key: [u8; 32],
    /// The address to listen on, as text: an IPv4 or IPv6 address.
    pub listen_address: String,
    /// The TCP port to listen on; 0 lets the system choose.
    pub tcp_port: u16,
    /// The UDP port QUIC listens on; 0 lets the system choose.
    pub quic_port: u16,
    /// Whether the node listens and dials over TCP, and over QUIC. At least one must be set.
    pub tcp: bool,
    pub quic: bool,
    /// The UDP port discv5 listens on; 0 leaves discovery off.
    pub discovery_port: u16,
    /// `compute_fork_digest(genesis_validators_root, current_epoch)`: the fork the network
    /// starts in. `NET_ACTION_ENTER_FORK` moves it on.
    pub fork_digest: [u8; 4],
    /// Whether that fork is before PQ: Heze's topics, and `syncnets` in the MetaData and the
    /// ENR.
    pub heze: bool,
    /// The digest of the next scheduled fork, the ENR's `nfd`; zeros when there is none.
    pub next_fork_digest: [u8; 4],
    /// `next_fork_version` and `next_fork_epoch` of the `eth2` ENR field.
    pub next_fork_version: [u8; 4],
    pub next_fork_epoch: u64,
    /// The attestation subnets to subscribe to and to set in `attnets`.
    pub attestation_subnets: Vec<u64>,
    /// `custody_group_count`, the `cgc` of the MetaData and the ENR.
    pub custody_group_count: u64,
    /// The gossip duplicate cache's lifetime: `SLOT_DURATION_MS * SLOTS_PER_EPOCH * 2`.
    pub seen_ttl_ms: u64,
    /// Peers to dial at start, as multiaddr text or `enr:` records.
    pub bootnodes: Vec<String>,
    /// The most peers to keep connected.
    pub max_peers: usize,
    /// How many events wait for the node before gossip is dropped.
    pub event_buffer: usize,
}

impl NetworkConfig {
    /// A configuration that listens on the loopback address at ports the system chooses,
    /// without discovery.
    #[must_use]
    pub fn local(secret_key: [u8; 32], fork_digest: [u8; 4]) -> Self {
        Self {
            secret_key,
            listen_address: "127.0.0.1".to_string(),
            tcp_port: 0,
            quic_port: 0,
            tcp: true,
            quic: true,
            discovery_port: 0,
            fork_digest,
            heze: false,
            next_fork_digest: [0; 4],
            next_fork_version: [0; 4],
            next_fork_epoch: u64::MAX,
            attestation_subnets: vec![0],
            custody_group_count: 0,
            seen_ttl_ms: 6_000 * 8 * 2,
            bootnodes: Vec::new(),
            max_peers: 64,
            event_buffer: 4096,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_framed_bound_covers_the_block_bound() {
        assert_eq!(max_framed_compressed_len(0), 1024);
        assert!(max_framed_compressed_len(1) > max_compressed_len(1));
        assert_eq!(max_framed_compressed_len(usize::MAX), usize::MAX);
        assert_eq!(
            max_message_size(),
            max_compressed_len(MAX_PAYLOAD_SIZE) + 1024
        );
    }
}
