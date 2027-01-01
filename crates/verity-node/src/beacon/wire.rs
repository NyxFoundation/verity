//! What a node is on at an epoch: its fork digest, its gossip topics, its `MetaData` and
//! what its record says of them.
//!
//! All of it follows from the network's configuration and the clock, so a node moves with
//! the epoch and nothing has to tell it to. Around a change of digest — a fork, or a
//! `BLOB_SCHEDULE` entry — it is on the topics of both digests, as
//! `specs/altair/p2p-interface.md`, "Transitioning the gossip", asks: what a peer publishes
//! on the new ones at the first moment is then heard, whoever's clock is ahead.

use verity_p2p::beacon::topic::{ATTESTATION_SUBNET_COUNT, SYNC_COMMITTEE_SUBNET_COUNT};
use verity_p2p::beacon::{GossipKind, GossipTopic, MetaData};
use verity_types::Bytes32;
use verity_types::beacon::{Epoch, ForkDigest};

use super::config::NetworkSpec;
use super::enr::RecordFields;

/// How many epochs before a change of digest the topics of the next are joined.
pub const JOIN_AHEAD: Epoch = 1;
/// How many epochs after it those of the former are left.
pub const STAY_AFTER: Epoch = 2;

/// What decides the fork and the channels a node is on at an epoch.
pub struct Wire {
    /// The network.
    pub spec: NetworkSpec,
    /// The chain's `genesis_validators_root`.
    pub genesis_validators_root: Bytes32,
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
    /// The topics joined, those of a digest to come or gone included.
    pub topics: Vec<GossipTopic>,
    /// What the node answers a `MetaData` request with.
    pub metadata: MetaData,
}

impl Wire {
    /// What the node is on at `epoch`, its `MetaData` numbered `seq_number`.
    #[must_use]
    pub fn at(&self, epoch: Epoch, seq_number: u64) -> Joined {
        let (attestation_subnets, sync_subnets) = self.subnets(epoch);
        let mut metadata = MetaData {
            seq_number,
            custody_group_count: self.custody_group_count,
            ..MetaData::default()
        };
        for subnet in 0..usize::from(attestation_subnets) {
            let _ = metadata.attnets.set(subnet, true);
        }
        for subnet in 0..usize::from(sync_subnets) {
            let _ = metadata.syncnets.set(subnet, true);
        }
        Joined {
            fork_digest: self.fork_digest(epoch),
            topics: self.topics(epoch),
            metadata,
        }
    }

    fn fork_digest(&self, epoch: Epoch) -> ForkDigest {
        self.spec.fork_digest(self.genesis_validators_root, epoch)
    }

    /// How many attestation and sync-committee subnets there are at `epoch`. The node joins
    /// every one: it is what an aggregator needs to hear, and at devnet scale no burden.
    fn subnets(&self, epoch: Epoch) -> (u8, u8) {
        // [Modified in Izar:EIP8390:EIP8530:EIP8558] One attestation subnet, no aggregate
        // and no sync committee, on the wire as in the state.
        if self.spec.is_izar(epoch) {
            (1, 0)
        } else {
            (ATTESTATION_SUBNET_COUNT, SYNC_COMMITTEE_SUBNET_COUNT)
        }
    }

    /// The channels of the fork in force at `epoch`.
    fn kinds(&self, epoch: Epoch) -> impl Iterator<Item = GossipKind> {
        let izar = self.spec.is_izar(epoch);
        let (attestation_subnets, sync_subnets) = self.subnets(epoch);
        GossipKind::ALL
            .into_iter()
            .filter(move |kind| {
                !izar
                    || !matches!(
                        kind,
                        GossipKind::AggregateAndProof | GossipKind::SyncContribution
                    )
            })
            .chain((0..attestation_subnets).map(GossipKind::Attestation))
            .chain((0..sync_subnets).map(GossipKind::SyncCommittee))
            .chain(
                self.custody
                    .iter()
                    .map(|column| GossipKind::DataColumnSidecar(*column as u8)),
            )
    }

    /// The topics to be on at `epoch`: those of the digest in force, the next one's from
    /// [`JOIN_AHEAD`] before it is, and a former one's for [`STAY_AFTER`] after it was.
    fn topics(&self, epoch: Epoch) -> Vec<GossipTopic> {
        let mut topics: Vec<GossipTopic> = Vec::new();
        for near in epoch.saturating_sub(STAY_AFTER)..=epoch.saturating_add(JOIN_AHEAD) {
            let digest = self.fork_digest(near);
            if topics.iter().all(|topic| topic.fork_digest != digest) {
                topics.extend(self.kinds(near).map(|kind| GossipTopic::new(kind, digest)));
            }
        }
        topics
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
            syncnets: (!self.spec.is_izar(epoch)).then_some(syncnets),
            ..fields
        }
    }
}

#[cfg(test)]
mod tests {
    use verity_types::beacon::BlobParameters;

    use super::*;

    /// Gloas, Heze from epoch 1, Izar from epoch 5, and a blob-parameter change at 20.
    fn wire() -> Wire {
        Wire {
            spec: NetworkSpec {
                gloas_fork_version: [0x80, 0, 0, 0x38],
                gloas_fork_epoch: 0,
                next_fork_version: Some([0x90, 0, 0, 0x38]),
                next_fork_epoch: 1,
                izar_fork_version: Some([0xa0, 0, 0, 0x38]),
                izar_fork_epoch: 5,
                blob_schedule: vec![BlobParameters {
                    epoch: 20,
                    max_blobs_per_block: 15,
                }],
                electra_blob_parameters: BlobParameters {
                    epoch: 0,
                    max_blobs_per_block: 9,
                },
                slot_duration_ms: 12_000,
                chain: verity_chain::beacon::ChainConfig::default(),
            },
            genesis_validators_root: [7; 32],
            custody: vec![3, 9],
            custody_group_count: 8,
        }
    }

    #[test]
    fn should_be_on_the_next_topics_an_epoch_ahead_and_on_the_former_two_epochs_more() {
        let wire = wire();
        let block = |epoch| GossipTopic::new(GossipKind::BeaconBlock, wire.fork_digest(epoch));
        let (gloas, heze, izar, blobs) = (block(0), block(1), block(5), block(20));
        for (epoch, expected) in [
            (0, vec![gloas, heze]),
            (2, vec![gloas, heze]),
            (3, vec![heze]),
            (4, vec![heze, izar]),
            (6, vec![heze, izar]),
            (7, vec![izar]),
            (18, vec![izar]),
            (19, vec![izar, blobs]),
            (21, vec![izar, blobs]),
            (22, vec![blobs]),
        ] {
            let joined: Vec<_> = wire
                .at(epoch, 1)
                .topics
                .into_iter()
                .filter(|topic| topic.kind == GossipKind::BeaconBlock)
                .collect();
            assert_eq!(joined, expected, "epoch {epoch}");
        }
    }

    #[test]
    fn should_be_on_the_channels_of_each_topic_s_own_fork() {
        let wire = wire();
        // The last epoch of Heze: its own channels, and Izar's.
        let joined = wire.at(4, 1);
        assert_eq!(joined.fork_digest, wire.fork_digest(1));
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
            assert!(on(1, kind) && !on(5, kind), "{kind:?}");
        }
        for kind in [GossipKind::Attestation(0), GossipKind::DataColumnSidecar(9)] {
            assert!(on(1, kind) && on(5, kind), "{kind:?}");
        }
        // `MetaData` is of the fork in force.
        assert_eq!(joined.metadata.attnets.count_ones(), 64);
        let izar = wire.at(5, 1);
        assert_eq!(izar.metadata.attnets.count_ones(), 1);
        assert_eq!(izar.metadata.syncnets.count_ones(), 0);
    }

    #[test]
    fn should_make_the_record_of_the_fork_in_force() {
        let wire = wire();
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
        let before = wire.record_fields(&wire.at(4, 1), 4, fields);
        assert_eq!(before.fork_digest, wire.fork_digest(4));
        assert_eq!(before.next_fork_digest, wire.fork_digest(5));
        assert_eq!((before.attnets, before.syncnets), ([0xff; 8], Some(0x0f)));
        let after = wire.record_fields(&wire.at(5, 1), 5, before);
        assert_eq!(after.fork_digest, wire.fork_digest(5));
        assert_eq!(after.attnets, [1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(after.syncnets, None);
        assert_eq!(after.tcp_port, 9000);
    }
}
