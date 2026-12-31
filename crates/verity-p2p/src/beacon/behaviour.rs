//! The composed libp2p behaviour for the beacon network.

use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::NetworkBehaviour;
use libp2p::{gossipsub, identify, identity};

use super::SEEN_TTL;
use super::codec::Codec;
use super::messages::Protocol;
use super::topic::TOPIC_PREFIX;
use crate::config::{MAX_PAYLOAD_SIZE, RESP_TIMEOUT, max_compressed_len};
use crate::gossip::limits::{Gossipsub, anonymous_behaviour};
use crate::gossip::message_id::compute_message_id;
use crate::liveness;

/// Identify protocol-version string, as the beacon clients send it.
const IDENTIFY_PROTOCOL_VERSION: &str = "eth2/1.0.0";

/// Everything the swarm speaks. One req/resp behaviour per protocol, for the reason
/// [`crate::reqresp::build_behaviour`] gives.
#[derive(NetworkBehaviour)]
pub struct Behaviour {
    /// Peer identification. Its one consumed event is the peer's agent string.
    pub identify: identify::Behaviour,
    /// Gossip, with the application's validation gating every forward.
    pub gossipsub: Gossipsub,
    /// Whether an older connection to a peer still answers.
    pub liveness: liveness::Behaviour,
    /// The status handshake.
    pub status: request_response::Behaviour<Codec>,
    /// Parting reasons.
    pub goodbye: request_response::Behaviour<Codec>,
    /// Liveness.
    pub ping: request_response::Behaviour<Codec>,
    /// Subnets and custody.
    pub metadata: request_response::Behaviour<Codec>,
    /// Blocks by slot range. Requested and served.
    pub blocks_by_range: request_response::Behaviour<Codec>,
    /// Blocks by root. Served; this node's own sync asks by range only.
    pub blocks_by_root: request_response::Behaviour<Codec>,
    /// Payload envelopes by slot range. Requested and served.
    pub envelopes_by_range: request_response::Behaviour<Codec>,
    /// Payload envelopes by block root. Served; likewise never asked by this node.
    pub envelopes_by_root: request_response::Behaviour<Codec>,
    /// Data-column sidecars by slot range. Requested and served.
    pub columns_by_range: request_response::Behaviour<Codec>,
    /// Data-column sidecars by block root. Requested and served.
    pub columns_by_root: request_response::Behaviour<Codec>,
    /// The streams Waggle runs on (`super::waggle`).
    pub waggle: libp2p_stream::Behaviour,
}

impl Behaviour {
    /// Assembles the behaviour for a node identified by `local_public_key`.
    pub fn new(local_public_key: identity::PublicKey) -> Result<Self, &'static str> {
        Ok(Self {
            identify: identify::Behaviour::new(
                identify::Config::new(IDENTIFY_PROTOCOL_VERSION.to_string(), local_public_key)
                    .with_agent_version(format!("verity/{}", env!("CARGO_PKG_VERSION"))),
            ),
            gossipsub: build_gossipsub()?,
            liveness: liveness::Behaviour::default(),
            status: build_reqresp(Protocol::Status, ProtocolSupport::Full),
            goodbye: build_reqresp(Protocol::Goodbye, ProtocolSupport::Full),
            ping: build_reqresp(Protocol::Ping, ProtocolSupport::Full),
            // Both versions on one behaviour: a request goes out as the first the peer
            // speaks, and version 4 is the only one a node without sync committees has.
            metadata: request_response::Behaviour::with_codec(
                Codec,
                [Protocol::MetaDataV4, Protocol::MetaData].map(|p| (p, ProtocolSupport::Full)),
                request_response::Config::default().with_request_timeout(RESP_TIMEOUT),
            ),
            // Served as far as the caller holds them: a peer that missed a block on gossip
            // asks for it by root, and one that is behind asks by range.
            blocks_by_range: build_reqresp(Protocol::BlocksByRange, ProtocolSupport::Full),
            blocks_by_root: build_reqresp(Protocol::BlocksByRoot, ProtocolSupport::Full),
            envelopes_by_range: build_reqresp(Protocol::EnvelopesByRange, ProtocolSupport::Full),
            envelopes_by_root: build_reqresp(Protocol::EnvelopesByRoot, ProtocolSupport::Full),
            // Served: a node that advertises custody of a column answers for it.
            columns_by_range: build_reqresp(Protocol::ColumnsByRange, ProtocolSupport::Full),
            columns_by_root: build_reqresp(Protocol::ColumnsByRoot, ProtocolSupport::Full),
            waggle: libp2p_stream::Behaviour::new(),
        })
    }
}

fn build_reqresp(
    protocol: Protocol,
    support: ProtocolSupport,
) -> request_response::Behaviour<Codec> {
    request_response::Behaviour::with_codec(
        Codec,
        [(protocol, support)],
        request_response::Config::default().with_request_timeout(RESP_TIMEOUT),
    )
}

/// Gossipsub at the specification's parameters (`specs/phase0/p2p-interface.md`, "The gossip
/// domain"), unsigned and anonymous (`StrictNoSign`).
///
/// `validate_messages` is what ties relaying to validation: a received message is held
/// until the application reports a verdict, and forwarded only on an accepting one
/// (`super`, "Relay follows validation").
fn build_gossipsub() -> Result<Gossipsub, &'static str> {
    let mut config = gossipsub::ConfigBuilder::default();
    config
        .mesh_n(8)
        .mesh_n_low(6)
        .mesh_n_high(12)
        .gossip_lazy(6)
        .heartbeat_interval(std::time::Duration::from_millis(700))
        .fanout_ttl(std::time::Duration::from_secs(60))
        .history_length(6)
        .history_gossip(3)
        .duplicate_cache_time(SEEN_TTL)
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .validate_messages()
        .message_id_fn(|message| compute_message_id(message.topic.as_str(), &message.data))
        .max_transmit_size(max_compressed_len(MAX_PAYLOAD_SIZE));
    anonymous_behaviour(&mut config, TOPIC_PREFIX)
}
