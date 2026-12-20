//! The composed libp2p behaviour for the beacon network.

use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::NetworkBehaviour;
use libp2p::{gossipsub, identify, identity};

use super::SEEN_TTL;
use super::codec::Codec;
use super::messages::Protocol;
use crate::config::{MAX_PAYLOAD_SIZE, RESP_TIMEOUT, max_compressed_len};
use crate::gossip::message_id::compute_message_id;

/// Identify protocol-version string, as the beacon clients send it.
const IDENTIFY_PROTOCOL_VERSION: &str = "eth2/1.0.0";

/// Everything the swarm speaks. One req/resp behaviour per protocol, for the reason
/// [`crate::reqresp::build_behaviour`] gives.
#[derive(NetworkBehaviour)]
pub struct Behaviour {
    /// Peer identification. Its one consumed event is the peer's agent string.
    pub identify: identify::Behaviour,
    /// Gossip, with application validation gating every forward.
    pub gossipsub: gossipsub::Behaviour,
    /// The status handshake.
    pub status: request_response::Behaviour<Codec>,
    /// Parting reasons.
    pub goodbye: request_response::Behaviour<Codec>,
    /// Liveness.
    pub ping: request_response::Behaviour<Codec>,
    /// Subnets and custody.
    pub metadata: request_response::Behaviour<Codec>,
    /// Blocks by slot range. Requested, never served.
    pub blocks_by_range: request_response::Behaviour<Codec>,
    /// Payload envelopes by slot range. Requested, never served.
    pub envelopes_by_range: request_response::Behaviour<Codec>,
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
            status: build_reqresp(Protocol::Status, ProtocolSupport::Full),
            goodbye: build_reqresp(Protocol::Goodbye, ProtocolSupport::Full),
            ping: build_reqresp(Protocol::Ping, ProtocolSupport::Full),
            metadata: build_reqresp(Protocol::MetaData, ProtocolSupport::Full),
            // Outbound only: a protocol offered inbound is a promise to answer it, and a
            // node that imports no blocks has nothing to answer with.
            blocks_by_range: build_reqresp(Protocol::BlocksByRange, ProtocolSupport::Outbound),
            envelopes_by_range: build_reqresp(
                Protocol::EnvelopesByRange,
                ProtocolSupport::Outbound,
            ),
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
/// `validate_messages` is what keeps this node from relaying: a received message is held
/// until the application reports a verdict, and the service reports `Ignore` for all of
/// them (`super`, "Nothing is relayed, deliberately").
fn build_gossipsub() -> Result<gossipsub::Behaviour, &'static str> {
    let config = gossipsub::ConfigBuilder::default()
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
        .max_transmit_size(max_compressed_len(MAX_PAYLOAD_SIZE))
        .max_messages_per_rpc(Some(500))
        .build()
        .map_err(|_| "invalid gossipsub configuration")?;
    gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, config)
}
