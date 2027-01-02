//! What a node is on at an epoch: its fork digest, its gossip topics, its `MetaData` and
//! what its record says of them.
//!
//! All of it follows from the network's configuration and the clock, so a node moves with
//! the epoch and nothing has to tell it to. Around a change of digest — a fork, or a
//! `BLOB_SCHEDULE` entry — it is on the topics of both digests, as
//! `specs/altair/p2p-interface.md`, "Transitioning the gossip", asks: what a peer publishes
//! on the new ones at the first moment is then heard, whoever's clock is ahead.

use verity_chain::beacon::validator::subscribed_subnets;
use verity_p2p::beacon::topic::SYNC_COMMITTEE_SUBNET_COUNT;
use verity_p2p::beacon::{GossipKind, GossipTopic, MetaData};
use verity_types::Bytes32;
use verity_types::beacon::{Epoch, ForkDigest};

use super::config::NetworkSpec;
use super::enr::RecordFields;

/// How many epochs before a change of digest the topics of the next are joined.
pub const JOIN_AHEAD: Epoch = 1;
/// How many epochs after it those of the former are left.
pub const STAY_AFTER: Epoch = 2;

/// What decides the fork and the subnets a node is on at an epoch.
pub struct Wire {
    /// The network.
    pub spec: NetworkSpec,
    /// The chain's `genesis_validators_root`.
    pub genesis_validators_root: Bytes32,
    /// The record's identifier: the long-lived attestation subnets follow from it.
    pub node_id: Bytes32,
    /// Whether the node performs duties. An attester's committee and its subnet change
    /// with every slot and an aggregator must hear its own, so a validating node joins
    /// every attestation subnet — and before PQ every sync-committee one — where the
    /// specification has it join each for the length of a duty.
    pub validating: bool,
    /// The data columns kept, whose subnets are joined.
    pub custody: Vec<u64>,
    /// How many custody groups they are of.
    pub custody_group_count: u64,
}

/// The fork and the channels a node is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    /// The digest in force.
    pub fork_digest: ForkDigest,
    /// The gossip topics joined, those of a digest to come or gone included.
    pub topics: Vec<GossipTopic>,
    /// The topics joined over Waggle instead, likewise.
    pub waggle: Vec<GossipTopic>,
    /// What the node answers a `MetaData` request with.
    pub metadata: MetaData,
}

impl Wire {
    /// What the node is on at `epoch`, its `MetaData` numbered `seq_number`.
    #[must_use]
    pub fn at(&self, epoch: Epoch, seq_number: u64) -> Joined {
        let mut metadata = MetaData {
            seq_number,
            custody_group_count: self.custody_group_count,
            ..MetaData::default()
        };
        for kind in self.kinds(epoch) {
            let _ = match kind {
                GossipKind::Attestation(subnet) => metadata.attnets.set(subnet.into(), true),
                GossipKind::SyncCommittee(subnet) => metadata.syncnets.set(subnet.into(), true),
                _ => continue,
            };
        }
        Joined {
            fork_digest: self.fork_digest(epoch),
            topics: self.topics(epoch),
            waggle: self.waggle_topics(epoch),
            metadata,
        }
    }

    fn fork_digest(&self, epoch: Epoch) -> ForkDigest {
        self.spec.fork_digest(self.genesis_validators_root, epoch)
    }

    /// The gossip channels the node is on at `epoch`, of the fork in force then.
    fn kinds(&self, epoch: Epoch) -> Vec<GossipKind> {
        // [Modified in PQ:EIP8390:EIP8530] `ATTESTATION_SUBNET_COUNT_PQ` attestation
        // subnets and no sync committee, on the wire as in the state.
        let pq = self.spec.is_pq(epoch);
        let chain = &self.spec.chain;
        let attestation_subnets = if self.validating {
            (0..chain.attestation_subnets(pq) as u8).collect()
        } else {
            subscribed_subnets(chain, &self.node_id, epoch, pq)
        };
        let sync_subnets = if self.validating && !pq {
            SYNC_COMMITTEE_SUBNET_COUNT
        } else {
            0
        };
        let columns = self.custody.iter();
        GossipKind::ALL
            .into_iter()
            // [Modified in PQ:EIP8529] Aggregates are on a Waggle topic of the same name,
            // and the gossipsub one is neither joined nor published on.
            .filter(|kind| {
                !pq || !matches!(
                    kind,
                    GossipKind::SyncContribution | GossipKind::AggregateAndProof
                )
            })
            .chain(attestation_subnets.into_iter().map(GossipKind::Attestation))
            .chain((0..sync_subnets).map(GossipKind::SyncCommittee))
            .chain(columns.map(|column| GossipKind::DataColumnSidecar(*column as u8)))
            .collect()
    }

    /// The epochs whose topics the node is on at `epoch`, oldest first: that of each digest
    /// in force from [`STAY_AFTER`] before it to [`JOIN_AHEAD`] after it, and for the one in
    /// force now `epoch` itself. The long-lived attestation subnets move within a digest
    /// too, and the node is on the present ones alone.
    fn near(&self, epoch: Epoch) -> Vec<Epoch> {
        let mut near: Vec<Epoch> = Vec::new();
        for other in epoch.saturating_sub(STAY_AFTER)..=epoch.saturating_add(JOIN_AHEAD) {
            let digest = self.fork_digest(other);
            match near
                .iter_mut()
                .find(|seen| self.fork_digest(**seen) == digest)
            {
                Some(seen) if other <= epoch => *seen = other,
                Some(_) => {}
                None => near.push(other),
            }
        }
        near
    }

    fn topics(&self, epoch: Epoch) -> Vec<GossipTopic> {
        let on = |near| {
            let digest = self.fork_digest(near);
            self.kinds(near)
                .into_iter()
                .map(move |kind| GossipTopic::new(kind, digest))
        };
        self.near(epoch).into_iter().flat_map(on).collect()
    }

    /// EIP-8529 refers to the same passage for its topic. Before PQ there is none.
    fn waggle_topics(&self, epoch: Epoch) -> Vec<GossipTopic> {
        self.near(epoch)
            .into_iter()
            .filter(|near| self.spec.is_pq(*near))
            .map(|near| GossipTopic::new(GossipKind::AggregateAndProof, self.fork_digest(near)))
            .collect()
    }

    /// `fields` as a record made at `epoch` on `joined` has them: the fork, the next one,
    /// and the subnets. Addresses and ports are kept.
    #[must_use]
    pub fn record_fields(
        &self,
        joined: &Joined,
        epoch: Epoch,
        fields: RecordFields,
    ) -> RecordFields {
        let mut attnets = [0u8; 8];
        attnets.copy_from_slice(joined.metadata.attnets.as_bytes());
        let syncnets = joined.metadata.syncnets.as_bytes()[0];
        RecordFields {
            epoch,
            fork_digest: joined.fork_digest,
            next_fork_digest: self
                .spec
                .next_fork_digest(self.genesis_validators_root, epoch),
            attnets,
            syncnets: (!self.spec.is_pq(epoch)).then_some(syncnets),
            ..fields
        }
    }
}

#[cfg(test)]
mod tests {
    use verity_p2p::beacon::topic::ATTESTATION_SUBNET_COUNT;

    use super::*;

    fn wire(validating: bool) -> Wire {
        Wire {
            spec: NetworkSpec {
                pq_fork_epoch: 5,
                pq_fork_version: Some([0xe0, 0, 0, 0x38]),
                gloas_fork_version: [0x80, 0, 0, 0x38],
                gloas_fork_epoch: 0,
                next_fork_version: Some([0x90, 0, 0, 0x38]),
                next_fork_epoch: 1,
                blob_schedule: Vec::new(),
                electra_blob_parameters: verity_types::beacon::BlobParameters {
                    epoch: 0,
                    max_blobs_per_block: 9,
                },
                slot_duration_ms: 12_000,
                chain: verity_chain::beacon::ChainConfig::default(),
            },
            genesis_validators_root: [7; 32],
            node_id: [0xb4; 32],
            validating,
            custody: vec![3, 9],
            custody_group_count: 8,
        }
    }

    /// Whether the node is on `kind` of the digest in force.
    fn on(joined: &Joined, kind: GossipKind) -> bool {
        joined
            .topics
            .contains(&GossipTopic::new(kind, joined.fork_digest))
    }

    fn attestation_subnets(joined: &Joined) -> usize {
        (0..ATTESTATION_SUBNET_COUNT)
            .filter(|subnet| on(joined, GossipKind::Attestation(*subnet)))
            .count()
    }

    #[test]
    fn should_move_to_each_fork_s_digest_and_channels_at_its_epoch() {
        let wire = wire(true);
        let (gloas, heze, pq) = (wire.at(0, 1), wire.at(1, 1), wire.at(5, 1));
        assert_ne!(gloas.fork_digest, heze.fork_digest);
        assert_ne!(heze.fork_digest, pq.fork_digest);
        assert_eq!(wire.at(4, 1).fork_digest, heze.fork_digest);

        // A validating node hears every subnet of its fork: 64 and four, then sixteen and
        // no sync committee at all.
        assert_eq!(attestation_subnets(&heze), 64);
        assert!(on(&heze, GossipKind::SyncCommittee(3)));
        assert!(on(&heze, GossipKind::SyncContribution));
        assert_eq!(attestation_subnets(&pq), 16);
        assert!(!on(&pq, GossipKind::SyncCommittee(0)));
        assert!(!on(&pq, GossipKind::SyncContribution));
        assert!(on(&pq, GossipKind::AttesterSlashing));
        assert!(on(&pq, GossipKind::DataColumnSidecar(9)));
        assert_eq!(pq.metadata.syncnets.count_ones(), 0);

        let fields = RecordFields {
            address: None,
            tcp_port: 9000,
            udp_port: 9000,
            quic_port: 9001,
            epoch: 0,
            fork_digest: [0; 4],
            next_fork_digest: [0; 4],
            custody_group_count: 8,
            attnets: [0; 8],
            syncnets: None,
        };
        let before = wire.record_fields(&heze, 4, fields);
        assert_eq!(before.syncnets, Some(0x0f));
        assert_eq!(before.attnets, [0xff; 8]);
        assert_eq!(before.next_fork_digest, pq.fork_digest);
        let after = wire.record_fields(&pq, 5, before);
        assert_eq!(after.syncnets, None);
        assert_eq!(after.attnets, [0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        assert_eq!(after.fork_digest, pq.fork_digest);
    }

    #[test]
    fn should_be_on_the_next_topics_an_epoch_ahead_and_on_the_former_two_epochs_more() {
        let mut wire = wire(true);
        wire.spec.blob_schedule = vec![verity_types::beacon::BlobParameters {
            epoch: 20,
            max_blobs_per_block: 15,
        }];
        let topic = |epoch| {
            let digest = wire.at(epoch, 1).fork_digest;
            GossipTopic::new(GossipKind::AggregateAndProof, digest)
        };
        // Before this fork there is no such topic, and its first one is joined ahead of it.
        let (pq, blobs) = (topic(5), topic(20));
        assert_ne!(pq, blobs);
        for (epoch, expected) in [
            (3, vec![]),
            (4, vec![pq]),
            (5, vec![pq]),
            (18, vec![pq]),
            (19, vec![pq, blobs]),
            (20, vec![pq, blobs]),
            (21, vec![pq, blobs]),
            (22, vec![blobs]),
        ] {
            assert_eq!(wire.at(epoch, 1).waggle, expected, "epoch {epoch}");
        }
        // Over gossip likewise, and from the first digest on.
        let blocks = |epoch| -> Vec<Epoch> {
            let topics = wire.at(epoch, 1).topics;
            [0, 1, 5, 20]
                .into_iter()
                .filter(|of| {
                    topics.contains(&GossipTopic::new(
                        GossipKind::BeaconBlock,
                        wire.fork_digest(*of),
                    ))
                })
                .collect()
        };
        for (epoch, expected) in [
            (0, vec![0, 1]),
            (2, vec![0, 1]),
            (3, vec![1]),
            (4, vec![1, 5]),
            (6, vec![1, 5]),
            (7, vec![5]),
            (19, vec![5, 20]),
            (21, vec![5, 20]),
            (22, vec![20]),
        ] {
            assert_eq!(blocks(epoch), expected, "epoch {epoch}");
        }
    }

    #[test]
    fn should_keep_a_follower_on_its_long_lived_subnets_only() {
        let wire = wire(false);
        let (heze, pq) = (wire.at(1, 1), wire.at(5, 1));
        assert_eq!(attestation_subnets(&heze), 2);
        assert_eq!(heze.metadata.attnets.count_ones(), 2);
        assert!(!on(&heze, GossipKind::SyncCommittee(0)));
        assert_eq!(attestation_subnets(&pq), 1);
        assert_eq!(pq.metadata.attnets.count_ones(), 1);
    }

    /// As `orb-devnet-0` had it.
    #[test]
    fn should_be_on_the_one_attestation_subnet_of_a_network_that_has_no_more() {
        for validating in [true, false] {
            let mut wire = wire(validating);
            wire.spec.chain.attestation_subnet_count_pq = 1;
            let (heze, pq) = (wire.at(1, 1), wire.at(5, 1));
            assert_eq!(attestation_subnets(&heze), if validating { 64 } else { 2 });
            assert_eq!(attestation_subnets(&pq), 1);
            assert!(on(&pq, GossipKind::Attestation(0)));
            assert_eq!(pq.metadata.attnets.as_bytes(), [1, 0, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn should_be_on_the_channels_of_each_topic_s_own_fork() {
        let wire = wire(true);
        // The last epoch of Heze: its own channels, and those of the fork after it.
        let joined = wire.at(4, 1);
        let on = |epoch, kind| {
            joined
                .topics
                .contains(&GossipTopic::new(kind, wire.fork_digest(epoch)))
        };
        for kind in [
            GossipKind::AggregateAndProof,
            GossipKind::SyncContribution,
            GossipKind::SyncCommittee(3),
            GossipKind::Attestation(63),
        ] {
            assert!(on(4, kind) && !on(5, kind), "{kind:?}");
        }
        for kind in [
            GossipKind::Attestation(15),
            GossipKind::DataColumnSidecar(9),
        ] {
            assert!(on(4, kind) && on(5, kind), "{kind:?}");
        }
        // `MetaData` is of the fork in force.
        assert_eq!(joined.metadata.attnets.count_ones(), 64);
    }

    #[test]
    fn should_be_on_the_present_subnets_alone_when_they_move_within_a_digest() {
        let wire = wire(false);
        let subnets = |epoch| subscribed_subnets(&wire.spec.chain, &wire.node_id, epoch, true);
        let moves = (30..1000)
            .find(|epoch| subnets(*epoch) != subnets(epoch - 1))
            .expect("they move every 256 epochs");
        for epoch in [moves - 1, moves, moves + 1] {
            let joined: Vec<u8> = wire
                .at(epoch, 1)
                .topics
                .iter()
                .filter_map(|topic| match topic.kind {
                    GossipKind::Attestation(subnet) => Some(subnet),
                    _ => None,
                })
                .collect();
            assert_eq!(joined, subnets(epoch), "epoch {epoch}");
        }
    }
}
