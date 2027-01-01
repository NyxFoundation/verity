//! What one peer may make this node hold or process over gossip, on either network.
//!
//! None of these is a parameter of a specification. Gossipsub 0.50 enforces limits of its
//! own whose defaults a beacon network exceeds. An RPC over one of its size limits closes
//! the stream, and gossip from that peer may then stay silent until it reconnects. So every
//! value here is above what this node asks for and what a well-behaved peer sends, and
//! [`anonymous_behaviour`] is the one way to a behaviour.

use libp2p::gossipsub::{
    Behaviour, ConfigBuilder, IdentityTransform, MaxCountSubscriptionFilter, MessageAuthenticity,
    TopicHash, TopicSubscriptionFilter,
};

/// The most messages one gossip RPC may publish; an RPC over it closes the peer's stream.
///
/// This node asks for up to 5,000 messages in one `IWANT`
/// (`Config::max_control_messages_sent`), and go-libp2p-pubsub answers with all of them in
/// one RPC, so a lower value cuts a peer off for an answer this node asked for.
/// `max_transmit_size` bounds the RPC as a whole.
pub const MAX_PUBLISH_MESSAGES: usize = 5_000;

/// The most bytes of subscriptions and control messages one gossip RPC may carry; an RPC
/// over it closes the peer's stream.
///
/// libp2p's default is 16 KiB, which is less than a well-behaved peer may send: an `IHAVE`
/// names up to 5,000 messages of one topic, 22 bytes each with this network's 20-byte IDs
/// (110 KB), and one RPC may carry the lists of several topics. 1 MiB holds nine full ones.
const MAX_CONTROL_MESSAGE_SIZE: usize = 1024 * 1024;

/// The most topics one peer may be subscribed to, and may name in one RPC. An RPC that goes
/// over it is ignored whole, so a peer whose first one does counts as subscribed to nothing.
///
/// libp2p's default is 100. A beacon node that keeps every data column is on some 210 topics
/// — 128 column, 64 attestation and 4 sync-committee subnets, and the global ones — and on
/// twice that around a fork, when it joins the next digest's topics before it leaves this
/// one's.
const MAX_PEER_TOPICS: usize = 512;

/// The longest topic name a peer's subscription is kept for. The longest of the beacon
/// network has 63 bytes; a lean one leaves its network name some 70.
const MAX_TOPIC_LEN: usize = 128;

/// The most messages waiting to be sent to one peer; one more is dropped. It bounds the work
/// and the memory a peer that falls behind costs; libp2p's default is 5,000.
///
/// A slot has to fit: a thirty-second of the validators vote in it, beside the 128 columns,
/// the block and the envelope of a proposal. Measured with 512 votes and a proposal sent at
/// once, to 4 peers over 50 Mbit/s and 12 over 1 Gbit/s: 512 drops some, 1,024 none. It is
/// the votes of some 32,000 validators; with more, a peer that falls behind loses some.
///
/// What travels over Waggle does not wait here (`crate::beacon::waggle`): it has streams and
/// queues of its own.
///
/// The answer to an `IWANT` waits here too, so one brings a peer 1,024 messages at most and
/// the rest is dropped. Raise this again with the gossipsub release after 0.50.1, whose work
/// per peer no longer grows with the queue in the same way.
const SEND_QUEUE_LEN: usize = 1024;

/// The gossipsub behaviour of both networks.
pub type Gossipsub = Behaviour<IdentityTransform, MaxCountSubscriptionFilter<TopicFilter>>;

/// Keeps a subscription only when it names a topic of this network, `/{prefix}/…`, in at
/// most [`MAX_TOPIC_LEN`] bytes. The others in the same RPC are kept: a peer may be on
/// topics this node does not know.
#[derive(Debug, Clone, Copy)]
pub struct TopicFilter {
    prefix: &'static str,
}

impl TopicSubscriptionFilter for TopicFilter {
    fn can_subscribe(&mut self, topic: &TopicHash) -> bool {
        let name = topic.as_str();
        name.len() <= MAX_TOPIC_LEN
            && name
                .strip_prefix('/')
                .and_then(|rest| rest.strip_prefix(self.prefix))
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Builds an unsigned gossipsub behaviour from `config`, for a network whose topics start
/// with `/{prefix}/`, under the limits above.
pub(crate) fn anonymous_behaviour(
    config: &mut ConfigBuilder,
    prefix: &'static str,
) -> Result<Gossipsub, &'static str> {
    let config = limited(config)
        .build()
        .map_err(|_| "invalid gossipsub configuration")?;
    Behaviour::new_with_subscription_filter(
        MessageAuthenticity::Anonymous,
        config,
        MaxCountSubscriptionFilter {
            filter: TopicFilter { prefix },
            max_subscribed_topics: MAX_PEER_TOPICS,
            max_subscriptions_per_request: MAX_PEER_TOPICS,
        },
    )
}

fn limited(config: &mut ConfigBuilder) -> &mut ConfigBuilder {
    config
        .max_publish_messages(MAX_PUBLISH_MESSAGES)
        .max_control_message_size(MAX_CONTROL_MESSAGE_SIZE)
        .connection_handler_queue_len(SEND_QUEUE_LEN)
}

#[cfg(test)]
mod tests {
    use libp2p::gossipsub::{ConfigBuilder, TopicHash, TopicSubscriptionFilter as _};
    use verity_types::SubnetId;
    use verity_types::config::GOSSIP_DIGEST;

    use super::{MAX_PEER_TOPICS, MAX_TOPIC_LEN, TopicFilter, limited};
    use crate::beacon::topic as beacon;
    use crate::gossip::message_id::MESSAGE_ID_LEN;
    use crate::gossip::topic as lean;

    fn every_beacon_topic() -> Vec<String> {
        beacon::GossipKind::ALL
            .into_iter()
            .chain((0..beacon::ATTESTATION_SUBNET_COUNT).map(beacon::GossipKind::Attestation))
            .chain((0..beacon::SYNC_COMMITTEE_SUBNET_COUNT).map(beacon::GossipKind::SyncCommittee))
            .chain(
                (0..beacon::DATA_COLUMN_SIDECAR_SUBNET_COUNT)
                    .map(beacon::GossipKind::DataColumnSidecar),
            )
            .map(|kind| beacon::GossipTopic::new(kind, [0xff; 4]).to_string())
            .collect()
    }

    fn allows(prefix: &'static str, topic: &str) -> bool {
        TopicFilter { prefix }.can_subscribe(&TopicHash::from_raw(topic))
    }

    #[test]
    fn should_accept_in_one_rpc_as_many_messages_as_one_iwant_asks_for() {
        let config = limited(&mut ConfigBuilder::default())
            .build()
            .expect("valid limits");
        assert!(config.max_publish_messages() >= config.max_control_messages_sent());
    }

    #[test]
    fn should_admit_full_ihave_lists_of_several_topics_in_one_rpc() {
        let config = limited(&mut ConfigBuilder::default())
            .build()
            .expect("valid limits");
        // Two bytes of protobuf framing per ID.
        let list = config.max_control_messages_sent() * (MESSAGE_ID_LEN + 2);
        assert!(config.max_control_message_size() >= 4 * list);
    }

    #[test]
    fn should_admit_a_peer_on_every_beacon_topic_of_two_forks() {
        assert!(MAX_PEER_TOPICS >= 2 * every_beacon_topic().len());
    }

    #[test]
    fn should_allow_every_topic_this_node_knows() {
        for topic in every_beacon_topic() {
            assert!(allows(beacon::TOPIC_PREFIX, &topic), "{topic}");
        }
        for kind in [
            lean::GossipKind::Block,
            lean::GossipKind::Aggregation,
            lean::GossipKind::Attestation(SubnetId(0)),
            lean::GossipKind::Attestation(SubnetId(u64::MAX)),
        ] {
            let topic = lean::GossipTopic::new(kind, GOSSIP_DIGEST).to_string();
            assert!(allows(lean::TOPIC_PREFIX, &topic), "{topic}");
        }
    }

    /// Topics of the specification this node does not join and other clients do.
    #[test]
    fn should_allow_the_beacon_topics_only_other_clients_join() {
        for name in [
            "voluntary_exit",
            "proposer_slashing",
            "attester_slashing",
            "bls_to_execution_change",
            "light_client_finality_update",
            "light_client_optimistic_update",
            "blob_sidecar_5",
        ] {
            let topic = format!("/eth2/ffffffff/{name}/ssz_snappy");
            assert!(allows(beacon::TOPIC_PREFIX, &topic), "{topic}");
        }
    }

    #[test]
    fn should_refuse_a_topic_of_another_network_or_an_overlong_name() {
        let longest = format!("/eth2/{}", "a".repeat(MAX_TOPIC_LEN - 6));
        assert!(allows("eth2", &longest));
        assert!(!allows("eth2", &format!("{longest}a")));
        for topic in ["", "eth2/x", "/eth2", "/eth22/x", "/leanconsensus/x"] {
            assert!(!allows("eth2", topic), "{topic}");
        }
    }
}
