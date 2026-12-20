//! The gossip topic grammar: `/eth2/{fork_digest}/{name}/ssz_snappy`.
//!
//! The fork digest is rendered as eight lowercase hex digits with no `0x`. The global topics
//! a node needs to follow a Gloas chain and to fill a block are subscribed
//! ([`GossipKind::ALL`]). The attestation and sync-committee subnets are named so that a
//! validator can publish its own messages on them; they are not subscribed, and
//! data-column subnets are not named at all (`super`, "What is not here yet").

use std::fmt;

use verity_types::gloas::ForkDigest;

/// First segment of every beacon gossip topic.
pub const TOPIC_PREFIX: &str = "eth2";
/// Last segment: SSZ payloads, raw-snappy compressed.
pub const ENCODING_POSTFIX: &str = "ssz_snappy";

/// A gossip channel, independent of the fork it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GossipKind {
    /// `SignedBeaconBlock`.
    BeaconBlock,
    /// `SignedExecutionPayloadEnvelope` — the payload a block's bid committed to.
    ExecutionPayload,
    /// `SignedExecutionPayloadBid` — a builder's offer for a slot.
    ExecutionPayloadBid,
    /// `PayloadAttestationMessage` — one PTC member's timeliness vote.
    PayloadAttestationMessage,
    /// `SignedAggregateAndProof`.
    AggregateAndProof,
    /// `SignedContributionAndProof` — a sync subcommittee's aggregated messages.
    SyncContribution,
    /// `SingleAttestation` on `beacon_attestation_{subnet_id}`. Publish-only.
    Attestation(u8),
    /// `SyncCommitteeMessage` on `sync_committee_{subnet_id}`. Publish-only.
    SyncCommittee(u8),
}

impl GossipKind {
    /// Every subscribed kind, in subscription order.
    pub const ALL: [Self; 6] = [
        Self::BeaconBlock,
        Self::ExecutionPayload,
        Self::ExecutionPayloadBid,
        Self::PayloadAttestationMessage,
        Self::AggregateAndProof,
        Self::SyncContribution,
    ];

    /// The `name` segment.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::BeaconBlock => "beacon_block".to_string(),
            Self::ExecutionPayload => "execution_payload".to_string(),
            Self::ExecutionPayloadBid => "execution_payload_bid".to_string(),
            Self::PayloadAttestationMessage => "payload_attestation_message".to_string(),
            Self::AggregateAndProof => "beacon_aggregate_and_proof".to_string(),
            Self::SyncContribution => "sync_committee_contribution_and_proof".to_string(),
            Self::Attestation(subnet) => format!("beacon_attestation_{subnet}"),
            Self::SyncCommittee(subnet) => format!("sync_committee_{subnet}"),
        }
    }

    /// Only the subscribed kinds parse: nothing arrives on a topic that was never joined.
    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

/// A fully-qualified gossip topic on one fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GossipTopic {
    /// The channel.
    pub kind: GossipKind,
    /// The fork it is on.
    pub fork_digest: ForkDigest,
}

impl GossipTopic {
    /// The topic for `kind` on the fork named by `fork_digest`.
    #[must_use]
    pub const fn new(kind: GossipKind, fork_digest: ForkDigest) -> Self {
        Self { kind, fork_digest }
    }

    /// Parses a topic string. `None` for anything that is not one of the topics above —
    /// including a known topic whose digest is not eight lowercase hex digits.
    #[must_use]
    pub fn parse(topic: &str) -> Option<Self> {
        let mut segments = topic.strip_prefix('/')?.split('/');
        let prefix = segments.next()?;
        let digest = segments.next()?;
        let name = segments.next()?;
        let encoding = segments.next()?;
        if segments.next().is_some() || prefix != TOPIC_PREFIX || encoding != ENCODING_POSTFIX {
            return None;
        }
        Some(Self {
            kind: GossipKind::from_name(name)?,
            fork_digest: parse_digest(digest)?,
        })
    }
}

/// Eight lowercase hex digits, and nothing else: one spelling per digest.
fn parse_digest(text: &str) -> Option<ForkDigest> {
    let bytes = text.as_bytes();
    if bytes.len() != 8 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut digest = [0u8; 4];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        digest[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(digest)
}

impl fmt::Display for GossipTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.fork_digest;
        write!(
            f,
            "/{TOPIC_PREFIX}/{a:02x}{b:02x}{c:02x}{d:02x}/{}/{ENCODING_POSTFIX}",
            self.kind.name()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: ForkDigest = [0x25, 0x4f, 0xa0, 0xbf];

    #[test]
    fn should_format_topics_as_lighthouse_names_them() {
        assert_eq!(
            GossipTopic::new(GossipKind::BeaconBlock, DIGEST).to_string(),
            "/eth2/254fa0bf/beacon_block/ssz_snappy"
        );
        assert_eq!(
            GossipTopic::new(GossipKind::ExecutionPayload, DIGEST).to_string(),
            "/eth2/254fa0bf/execution_payload/ssz_snappy"
        );
        assert_eq!(
            GossipTopic::new(GossipKind::Attestation(17), DIGEST).to_string(),
            "/eth2/254fa0bf/beacon_attestation_17/ssz_snappy"
        );
        assert_eq!(
            GossipTopic::new(GossipKind::SyncCommittee(3), DIGEST).to_string(),
            "/eth2/254fa0bf/sync_committee_3/ssz_snappy"
        );
    }

    #[test]
    fn should_round_trip_when_parsing_formatted_topics() {
        for kind in GossipKind::ALL {
            let topic = GossipTopic::new(kind, DIGEST);
            assert_eq!(GossipTopic::parse(&topic.to_string()), Some(topic));
        }
    }

    #[test]
    fn should_reject_topics_when_grammar_is_violated() {
        for bad in [
            "eth2/254fa0bf/beacon_block/ssz_snappy", // missing leading slash
            "/leanconsensus/254fa0bf/beacon_block/ssz_snappy", // the other network's prefix
            "/eth2/254fa0bf/beacon_block/ssz",       // wrong encoding
            "/eth2/254fa0bf/block/ssz_snappy",       // unknown name
            "/eth2/254fa0bf/beacon_block/ssz_snappy/x", // trailing segment
            "/eth2/254FA0BF/beacon_block/ssz_snappy", // uppercase digest
            "/eth2/0x254fa0/beacon_block/ssz_snappy", // prefixed digest
            "/eth2/254fa0b/beacon_block/ssz_snappy", // short digest
        ] {
            assert!(GossipTopic::parse(bad).is_none(), "accepted: {bad}");
        }
    }
}
