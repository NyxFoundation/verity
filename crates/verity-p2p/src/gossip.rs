//! The gossip domain: topic names, the message-id function and the gossipsub parameters, as
//! the phase0 and Altair networking specifications state them and PQ keeps them.

use std::time::Duration;

use libp2p::gossipsub::{self, MessageId};

use crate::boundary::*;
use crate::config::{
    MAX_PAYLOAD_SIZE, MESSAGE_DOMAIN_INVALID_SNAPPY, MESSAGE_DOMAIN_VALID_SNAPPY, max_message_size,
};
use crate::wire::snappy::decompress_block;

/// Bytes of a message id.
pub const MESSAGE_ID_LEN: usize = 20;

/// `/eth2/<fork digest>/<name>/ssz_snappy` for a `NET_TOPIC_*` and a subnet.
#[must_use]
pub fn topic_string(fork_digest: [u8; 4], topic: u32, subnet: u64) -> Option<String> {
    let name = match topic {
        NET_TOPIC_BEACON_BLOCK => "beacon_block".to_string(),
        NET_TOPIC_BEACON_ATTESTATION => format!("beacon_attestation_{subnet}"),
        NET_TOPIC_ATTESTER_SLASHING => "attester_slashing".to_string(),
        NET_TOPIC_PROPOSER_SLASHING => "proposer_slashing".to_string(),
        NET_TOPIC_EXECUTION_PAYLOAD => "execution_payload".to_string(),
        NET_TOPIC_EXECUTION_PAYLOAD_BID => "execution_payload_bid".to_string(),
        NET_TOPIC_PAYLOAD_ATTESTATION_MESSAGE => "payload_attestation_message".to_string(),
        NET_TOPIC_PROPOSER_PREFERENCES => "proposer_preferences".to_string(),
        _ => return None,
    };
    let digest: String = fork_digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!("/eth2/{digest}/{name}/ssz_snappy"))
}

/// The `NET_TOPIC_*` and subnet of a topic string of this fork digest.
#[must_use]
pub fn parse_topic(fork_digest: [u8; 4], topic: &str) -> Option<(u32, u64)> {
    let mut segments = topic.strip_prefix('/')?.split('/');
    let (prefix, digest, name, encoding) = (
        segments.next()?,
        segments.next()?,
        segments.next()?,
        segments.next()?,
    );
    let expected: String = fork_digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if segments.next().is_some()
        || prefix != "eth2"
        || digest != expected
        || encoding != "ssz_snappy"
    {
        return None;
    }
    if let Some(subnet) = name.strip_prefix("beacon_attestation_") {
        // Canonical decimal only: one subnet has one topic string.
        if subnet.is_empty() || (subnet.len() > 1 && subnet.starts_with('0')) {
            return None;
        }
        return Some((NET_TOPIC_BEACON_ATTESTATION, subnet.parse().ok()?));
    }
    let topic = match name {
        "beacon_block" => NET_TOPIC_BEACON_BLOCK,
        "attester_slashing" => NET_TOPIC_ATTESTER_SLASHING,
        "proposer_slashing" => NET_TOPIC_PROPOSER_SLASHING,
        "execution_payload" => NET_TOPIC_EXECUTION_PAYLOAD,
        "execution_payload_bid" => NET_TOPIC_EXECUTION_PAYLOAD_BID,
        "payload_attestation_message" => NET_TOPIC_PAYLOAD_ATTESTATION_MESSAGE,
        "proposer_preferences" => NET_TOPIC_PROPOSER_PREFERENCES,
        _ => return None,
    };
    Some((topic, 0))
}

/// `SHA256(domain + uint_to_bytes(uint64(len(topic))) + topic + data)[:20]`.
#[must_use]
pub fn message_id_with_domain(domain: [u8; 4], topic: &[u8], data: &[u8]) -> [u8; MESSAGE_ID_LEN] {
    let mut input = Vec::with_capacity(12 + topic.len() + data.len());
    input.extend_from_slice(&domain);
    input.extend_from_slice(&(topic.len() as u64).to_le_bytes());
    input.extend_from_slice(topic);
    input.extend_from_slice(data);
    let mut id = [0u8; MESSAGE_ID_LEN];
    id.copy_from_slice(&verity_crypto::hash(&input)[..MESSAGE_ID_LEN]);
    id
}

/// The message id of the transmitted (compressed) `data` on `topic`: over the decompressed
/// bytes when `data` is valid snappy within the size limit, over `data` itself otherwise.
#[must_use]
pub fn compute_message_id(topic: &str, data: &[u8]) -> MessageId {
    let id = match decompress_block(data, MAX_PAYLOAD_SIZE) {
        Ok(decompressed) => {
            message_id_with_domain(MESSAGE_DOMAIN_VALID_SNAPPY, topic.as_bytes(), &decompressed)
        }
        Err(_) => message_id_with_domain(MESSAGE_DOMAIN_INVALID_SNAPPY, topic.as_bytes(), data),
    };
    MessageId::new(&id)
}

/// Gossipsub at the specification's parameters. Messages are unsigned (`StrictNoSign`), and
/// none is forwarded before the node returns its verdict.
pub fn build_behaviour(seen_ttl_ms: u64) -> Result<gossipsub::Behaviour, String> {
    let config = gossipsub::ConfigBuilder::default()
        .mesh_n(8)
        .mesh_n_low(6)
        .mesh_n_high(12)
        .gossip_lazy(6)
        .heartbeat_interval(Duration::from_millis(700))
        .fanout_ttl(Duration::from_secs(60))
        .history_length(6)
        .history_gossip(3)
        .duplicate_cache_time(Duration::from_millis(seen_ttl_ms))
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .validate_messages()
        .message_id_fn(|message| compute_message_id(message.topic.as_str(), &message.data))
        .max_transmit_size(max_message_size())
        .build()
        .map_err(|error| format!("gossipsub configuration: {error}"))?;
    gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, config)
        .map_err(|error| format!("gossipsub: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::snappy::compress_block;

    #[test]
    fn topics_round_trip() {
        let digest = [0xde, 0xad, 0xbe, 0xef];
        assert_eq!(
            topic_string(digest, NET_TOPIC_BEACON_BLOCK, 0).as_deref(),
            Some("/eth2/deadbeef/beacon_block/ssz_snappy")
        );
        for topic in 0..8 {
            let text = topic_string(digest, topic, 0).expect("a topic");
            assert_eq!(parse_topic(digest, &text), Some((topic, 0)));
        }
        assert_eq!(
            parse_topic(digest, "/eth2/deadbeef/beacon_attestation_7/ssz_snappy"),
            Some((NET_TOPIC_BEACON_ATTESTATION, 7))
        );
        assert_eq!(
            parse_topic(digest, "/eth2/deadbeef/beacon_attestation_07/ssz_snappy"),
            None
        );
        assert_eq!(
            parse_topic(digest, "/eth2/00000000/beacon_block/ssz_snappy"),
            None
        );
        assert_eq!(
            parse_topic(digest, "/eth2/deadbeef/data_column_sidecar_0/ssz_snappy"),
            None
        );
        assert_eq!(topic_string(digest, 99, 0), None);
    }

    #[test]
    fn the_message_id_domain_follows_the_snappy_validity() {
        let topic = "/eth2/deadbeef/beacon_block/ssz_snappy";
        let valid = compress_block(b"payload");
        assert_eq!(
            compute_message_id(topic, &valid),
            MessageId::new(&message_id_with_domain(
                MESSAGE_DOMAIN_VALID_SNAPPY,
                topic.as_bytes(),
                b"payload"
            ))
        );
        let invalid = [0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            compute_message_id(topic, &invalid),
            MessageId::new(&message_id_with_domain(
                MESSAGE_DOMAIN_INVALID_SNAPPY,
                topic.as_bytes(),
                &invalid
            ))
        );
    }
}
