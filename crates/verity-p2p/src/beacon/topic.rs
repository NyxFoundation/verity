//! The gossip topic grammar: `/eth2/{fork_digest}/{name}/ssz_snappy`.
//!
//! The fork digest is rendered as eight lowercase hex digits with no `0x`. The global topics
//! ([`GossipKind::ALL`]) are what every node joins; which attestation, sync-committee and
//! data-column subnets it joins besides is the caller's choice (`BeaconConfig::topics`).

use std::fmt;

use verity_types::beacon::ForkDigest;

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
    /// `SignedProposerPreferences` — what a coming slot's proposer asks of builders.
    ProposerPreferences,
    /// `ProposerSlashing`.
    ProposerSlashing,
    /// `AttesterSlashing`.
    AttesterSlashing,
    /// `SingleAttestation` on `beacon_attestation_{subnet_id}`.
    Attestation(u8),
    /// `SyncCommitteeMessage` on `sync_committee_{subnet_id}`.
    SyncCommittee(u8),
    /// `DataColumnSidecar` on `data_column_sidecar_{subnet_id}`.
    DataColumnSidecar(u8),
}

/// `ATTESTATION_SUBNET_COUNT`.
pub const ATTESTATION_SUBNET_COUNT: u8 = 64;
/// `SYNC_COMMITTEE_SUBNET_COUNT`.
pub const SYNC_COMMITTEE_SUBNET_COUNT: u8 = 4;
/// `DATA_COLUMN_SIDECAR_SUBNET_COUNT`.
pub const DATA_COLUMN_SIDECAR_SUBNET_COUNT: u8 = 128;

impl GossipKind {
    /// Every global kind, in subscription order.
    pub const ALL: [Self; 9] = [
        Self::BeaconBlock,
        Self::ExecutionPayload,
        Self::ExecutionPayloadBid,
        Self::PayloadAttestationMessage,
        Self::AggregateAndProof,
        Self::SyncContribution,
        Self::ProposerPreferences,
        Self::ProposerSlashing,
        Self::AttesterSlashing,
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
            Self::ProposerPreferences => "proposer_preferences".to_string(),
            Self::ProposerSlashing => "proposer_slashing".to_string(),
            Self::AttesterSlashing => "attester_slashing".to_string(),
            Self::Attestation(subnet) => format!("beacon_attestation_{subnet}"),
            Self::SyncCommittee(subnet) => format!("sync_committee_{subnet}"),
            Self::DataColumnSidecar(subnet) => format!("data_column_sidecar_{subnet}"),
        }
    }

    /// A global kind by its name, or a subnet kind by its prefix and a subnet that exists,
    /// spelled the one way [`name`](Self::name) spells it.
    fn from_name(name: &str) -> Option<Self> {
        if let Some(kind) = Self::ALL.into_iter().find(|kind| kind.name() == name) {
            return Some(kind);
        }
        let (prefix, subnet) = name.rsplit_once('_')?;
        let subnet: u8 = subnet.parse().ok()?;
        let (kind, count) = match prefix {
            "beacon_attestation" => (Self::Attestation(subnet), ATTESTATION_SUBNET_COUNT),
            "sync_committee" => (Self::SyncCommittee(subnet), SYNC_COMMITTEE_SUBNET_COUNT),
            "data_column_sidecar" => (
                Self::DataColumnSidecar(subnet),
                DATA_COLUMN_SIDECAR_SUBNET_COUNT,
            ),
            _ => return None,
        };
        (subnet < count && kind.name() == name).then_some(kind)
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
        let subnets = [
            GossipKind::Attestation(0),
            GossipKind::Attestation(63),
            GossipKind::SyncCommittee(3),
            GossipKind::DataColumnSidecar(127),
        ];
        for kind in GossipKind::ALL.into_iter().chain(subnets) {
            let topic = GossipTopic::new(kind, DIGEST);
            assert_eq!(GossipTopic::parse(&topic.to_string()), Some(topic));
        }
        assert_eq!(
            GossipTopic::new(GossipKind::ProposerPreferences, DIGEST).to_string(),
            "/eth2/254fa0bf/proposer_preferences/ssz_snappy"
        );
        assert_eq!(
            GossipTopic::new(GossipKind::DataColumnSidecar(5), DIGEST).to_string(),
            "/eth2/254fa0bf/data_column_sidecar_5/ssz_snappy"
        );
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
            "/eth2/254fa0bf/beacon_attestation_64/ssz_snappy", // a subnet that does not exist
            "/eth2/254fa0bf/sync_committee_4/ssz_snappy",
            "/eth2/254fa0bf/data_column_sidecar_128/ssz_snappy",
            "/eth2/254fa0bf/beacon_attestation_07/ssz_snappy", // a second spelling of 7
            "/eth2/254fa0bf/beacon_attestation_/ssz_snappy",
        ] {
            assert!(GossipTopic::parse(bad).is_none(), "accepted: {bad}");
        }
    }
}
