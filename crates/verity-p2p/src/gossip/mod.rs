//! Gossip: the topic grammar, the message-ID function, and the gossipsub behaviour
//! configured to leanSpec's parameters.

pub mod message_id;
pub mod topic;

use std::time::Duration;

use libp2p::gossipsub;
use verity_types::config::{JUSTIFICATION_LOOKBACK_SLOTS, SECONDS_PER_SLOT};

use crate::config::{MAX_PAYLOAD_SIZE, max_compressed_len};
use crate::gossip::message_id::compute_message_id;

/// The most messages one gossip RPC may publish. Not a parameter of either specification: a
/// defensive bound, so a single peer cannot make one frame arbitrarily expensive. An RPC
/// over it closes the peer's stream.
pub(crate) const MAX_PUBLISH_MESSAGES: usize = 500;

/// The most bytes of subscriptions and control messages one gossip RPC may carry; an RPC
/// over it closes the peer's stream.
///
/// libp2p's default is 16 KiB, which is less than a well-behaved peer may send: an `IHAVE`
/// names up to 5,000 messages of one topic, 22 bytes each with this network's 20-byte IDs
/// (110 KB), and one RPC may carry the lists of several topics. 1 MiB holds nine full ones.
pub(crate) const MAX_CONTROL_MESSAGE_SIZE: usize = 1024 * 1024;

/// The most topics one peer may be subscribed to, and may name in one RPC. An RPC that goes
/// over it is ignored whole, so a peer whose first one does counts as subscribed to nothing.
///
/// libp2p's default is 100. A beacon node that keeps every data column is on some 210 topics
/// — 128 column, 64 attestation and 4 sync-committee subnets, and the global ones — and on
/// twice that around a fork, when it joins the next digest's topics before it leaves this
/// one's.
pub(crate) const MAX_PEER_TOPICS: usize = 512;

/// Builds an unsigned gossipsub behaviour from `config`, holding peers to
/// [`MAX_PEER_TOPICS`].
pub(crate) fn anonymous_behaviour(
    config: gossipsub::Config,
) -> Result<gossipsub::Behaviour, &'static str> {
    gossipsub::Behaviour::new_with_subscription_filter(
        gossipsub::MessageAuthenticity::Anonymous,
        config,
        gossipsub::MaxCountSubscriptionFilter {
            filter: gossipsub::AllowAllSubscriptionFilter {},
            max_subscribed_topics: MAX_PEER_TOPICS,
            max_subscriptions_per_request: MAX_PEER_TOPICS,
        },
    )
}

/// Builds the gossipsub behaviour with leanSpec's mesh and cache parameters
/// (`gossipsub/parameters.py` at the pinned revision).
///
/// Messages are unsigned and anonymous — the lean protocol authenticates content by XMSS
/// signature inside the payload, never by libp2p envelope. Message validation gating
/// (`validate_messages`) is deliberately NOT enabled: the current spec forwards before any
/// application-level verification, and `docs/design/concurrency.md` Decision 2 keeps
/// Verity on that behavior.
pub fn build_behaviour() -> Result<gossipsub::Behaviour, &'static str> {
    let config = gossipsub::ConfigBuilder::default()
        .mesh_n(8)
        .mesh_n_low(6)
        .mesh_n_high(12)
        .gossip_lazy(6)
        .heartbeat_interval(Duration::from_millis(700))
        .fanout_ttl(Duration::from_secs(60))
        .history_length(6)
        .history_gossip(3)
        // seen_ttl = SECONDS_PER_SLOT * JUSTIFICATION_LOOKBACK_SLOTS * 2.
        .duplicate_cache_time(Duration::from_secs(
            SECONDS_PER_SLOT * JUSTIFICATION_LOOKBACK_SLOTS * 2,
        ))
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(|message| compute_message_id(message.topic.as_str(), &message.data))
        .max_transmit_size(max_compressed_len(MAX_PAYLOAD_SIZE))
        .max_publish_messages(MAX_PUBLISH_MESSAGES)
        .max_control_message_size(MAX_CONTROL_MESSAGE_SIZE)
        .idontwant_message_size_threshold(1024)
        .build()
        .map_err(|_| "invalid gossipsub configuration")?;
    anonymous_behaviour(config)
}

#[cfg(test)]
mod tests {
    use super::{MAX_CONTROL_MESSAGE_SIZE, MAX_PEER_TOPICS};
    use crate::beacon::topic::{
        ATTESTATION_SUBNET_COUNT, DATA_COLUMN_SIDECAR_SUBNET_COUNT, GossipKind,
        SYNC_COMMITTEE_SUBNET_COUNT,
    };
    use crate::gossip::message_id::MESSAGE_ID_LEN;

    #[test]
    fn should_admit_a_peer_on_every_beacon_topic_of_two_forks() {
        let subnets = usize::from(ATTESTATION_SUBNET_COUNT)
            + usize::from(SYNC_COMMITTEE_SUBNET_COUNT)
            + usize::from(DATA_COLUMN_SIDECAR_SUBNET_COUNT);
        assert!(MAX_PEER_TOPICS >= 2 * (GossipKind::ALL.len() + subnets));
    }

    #[test]
    fn should_admit_full_ihave_lists_of_several_topics_in_one_rpc() {
        // What libp2p itself puts in one `IHAVE` at most.
        let ids = libp2p::gossipsub::Config::default().max_control_messages_sent();
        // Two bytes of protobuf framing per ID.
        assert!(MAX_CONTROL_MESSAGE_SIZE >= 4 * ids * (MESSAGE_ID_LEN + 2));
    }
}
