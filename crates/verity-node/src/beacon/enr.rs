//! This node's own ENR: how other beacon nodes find it and learn what it serves.
//!
//! The record is what discovery hands out (`super::discovery`), and the form other clients
//! take a peer in — Lighthouse's `POST /lighthouse/add_peer` and `--boot-nodes`, for
//! instance.
//!
//! It carries what a dialer reads — `ip`, `tcp`, `udp` (discovery), `quic`, and the
//! secp256k1 key the libp2p identity is derived from — and what a peer checks before
//! spending a connection (`specs/phase0/p2p-interface.md`, "ENR structure", as amended by
//! Altair and Fulu): `eth2`, the `ENRForkID`; `nfd`, the next fork's digest; `attnets` and
//! `syncnets`, the subnets joined; and `cgc`, the custody group count.

use std::net::Ipv4Addr;

use discv5::enr::CombinedKey;
use verity_p2p::identity::Keypair;
use verity_types::beacon::ForkDigest;

use super::config::NetworkSpec;

/// `FAR_FUTURE_EPOCH`: the `next_fork_epoch` of a node that knows of no next fork.
const FAR_FUTURE_EPOCH: u64 = u64::MAX;

/// What the record says besides the key.
#[derive(Debug, Clone, Copy)]
pub struct RecordFields {
    /// The IPv4 address peers reach this node at, when known. Without it discovery fills
    /// it in from what peers report.
    pub address: Option<Ipv4Addr>,
    /// The libp2p TCP port.
    pub tcp_port: u16,
    /// The discovery UDP port.
    pub udp_port: u16,
    /// The libp2p QUIC port.
    pub quic_port: u16,
    /// The epoch the record is made in: it decides whether the fork after Gloas is still
    /// the next one.
    pub epoch: u64,
    /// The digest of the fork the node is on.
    pub fork_digest: ForkDigest,
    /// The digest of the next scheduled fork; zero when there is none.
    pub next_fork_digest: ForkDigest,
    /// How many custody groups the node keeps.
    pub custody_group_count: u64,
    /// `attnets`: the attestation subnets joined, a `Bitvector[64]` as SSZ.
    pub attnets: [u8; 8],
    /// `syncnets`: the sync-committee subnets joined, a `Bitvector[4]` as SSZ. `None` on
    /// the fork without sync committees (EIP-8390), whose records have no such entry.
    pub syncnets: Option<u8>,
}

/// The key that signs this node's record: its libp2p identity's.
///
/// # Errors
///
/// A rendered reason when the identity is not secp256k1.
pub fn record_key(keypair: &Keypair) -> Result<CombinedKey, String> {
    let mut secret = keypair
        .clone()
        .try_into_secp256k1()
        .map_err(|error| format!("the node identity is not secp256k1: {error}"))?
        .secret()
        .to_bytes();
    CombinedKey::secp256k1_from_bytes(&mut secret)
        .map_err(|error| format!("the node key cannot sign a record: {error}"))
}

/// Builds and signs the record, and returns it with the key that signs its updates.
///
/// # Errors
///
/// A rendered reason when the identity is not secp256k1 or the record cannot be signed.
pub fn local_record(
    keypair: &Keypair,
    fields: &RecordFields,
    spec: &NetworkSpec,
) -> Result<(discv5::Enr, CombinedKey), String> {
    let key = record_key(keypair)?;

    let mut builder = discv5::Enr::builder();
    if let Some(address) = fields.address {
        builder.ip4(address);
    }
    builder
        .tcp4(fields.tcp_port)
        .udp4(fields.udp_port)
        .add_value("quic", &fields.quic_port)
        .add_value("eth2", &enr_fork_id(fields.fork_digest, fields.epoch, spec))
        .add_value("nfd", &fields.next_fork_digest)
        // `Bitvector[64]` and `Bitvector[4]`, as SSZ.
        .add_value("attnets", &fields.attnets);
    if let Some(syncnets) = fields.syncnets {
        builder.add_value("syncnets", &[syncnets; 1]);
    }
    let record = builder
        .add_value("cgc", &fields.custody_group_count)
        .build(&key)
        .map_err(|error| format!("cannot build the record: {error}"))?;
    Ok((record, key))
}

/// Brings a record this node already serves to what `fields` say of the fork and the
/// subnets: `eth2`, `nfd`, `attnets`, and `syncnets` — removed when the fork has none.
/// The addresses and ports stay as they are.
///
/// # Errors
///
/// A rendered reason when the record cannot be signed again.
pub fn refresh(
    record: &mut discv5::Enr,
    key: &CombinedKey,
    fields: &RecordFields,
    spec: &NetworkSpec,
) -> Result<(), String> {
    let failed = |error| format!("cannot update the record: {error}");
    record
        .insert(
            "eth2",
            &enr_fork_id(fields.fork_digest, fields.epoch, spec),
            key,
        )
        .map_err(failed)?;
    record
        .insert("nfd", &fields.next_fork_digest, key)
        .map_err(failed)?;
    record
        .insert("attnets", &fields.attnets, key)
        .map_err(failed)?;
    match fields.syncnets {
        Some(syncnets) => record
            .insert("syncnets", &[syncnets; 1], key)
            .map(|_| ())
            .map_err(failed),
        None => record.remove_key("syncnets", key).map_err(failed),
    }
}

/// `ENRForkID` as SSZ: the current digest, then the next fork's version and epoch — or the
/// current version and the far-future epoch when none is scheduled.
fn enr_fork_id(fork_digest: ForkDigest, epoch: u64, spec: &NetworkSpec) -> [u8; 16] {
    let (next_version, next_epoch) = spec
        .next_fork(epoch)
        .unwrap_or((spec.fork_version(epoch), FAR_FUTURE_EPOCH));
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&fork_digest);
    id[4..8].copy_from_slice(&next_version);
    id[8..].copy_from_slice(&next_epoch.to_le_bytes());
    id
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::bootstrap::parse_bootnode;

    fn spec() -> NetworkSpec {
        NetworkSpec {
            pq_fork_epoch: u64::MAX,
            pq_fork_version: None,
            gloas_fork_version: [0x80, 0, 0, 0x38],
            gloas_fork_epoch: 0,
            next_fork_version: Some([0x90, 0, 0, 0x38]),
            next_fork_epoch: u64::MAX,
            blob_schedule: Vec::new(),
            electra_blob_parameters: verity_types::beacon::BlobParameters {
                epoch: 0,
                max_blobs_per_block: 9,
            },
            slot_duration_ms: 12_000,
            chain: verity_chain::beacon::ChainConfig::default(),
        }
    }

    #[test]
    fn should_move_a_record_to_the_fork_without_sync_committees() {
        let keypair = Keypair::generate_secp256k1();
        let before = RecordFields {
            address: Some(Ipv4Addr::new(10, 0, 0, 7)),
            tcp_port: 9000,
            udp_port: 9000,
            quic_port: 9001,
            epoch: 0,
            fork_digest: [1, 2, 3, 4],
            next_fork_digest: [5, 6, 7, 8],
            custody_group_count: 8,
            attnets: [0xff; 8],
            syncnets: Some(0x0f),
        };
        let (mut record, key) = local_record(&keypair, &before, &spec()).expect("a record");
        let sequence = record.seq();

        let after = RecordFields {
            epoch: 5,
            fork_digest: [5, 6, 7, 8],
            next_fork_digest: [0; 4],
            attnets: [0x04, 0, 0, 0, 0, 0, 0, 0],
            syncnets: None,
            ..before
        };
        refresh(&mut record, &key, &after, &spec()).expect("the record is signed again");

        assert!(record.verify());
        assert!(record.seq() > sequence);
        let eth2 = record.get_decodable::<[u8; 16]>("eth2").expect("eth2");
        assert_eq!(eth2.expect("decodes")[..4], [5, 6, 7, 8]);
        assert_eq!(record.get_decodable::<[u8; 4]>("nfd"), Some(Ok([0; 4])));
        assert_eq!(
            record.get_decodable::<[u8; 8]>("attnets"),
            Some(Ok([0x04, 0, 0, 0, 0, 0, 0, 0]))
        );
        assert!(record.get_decodable::<[u8; 1]>("syncnets").is_none());
        // Where the node is reached does not move with the fork.
        assert_eq!(record.ip4(), Some(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(record.tcp4(), Some(9000));
    }

    #[test]
    fn should_sign_a_record_that_names_this_node_and_its_ports() {
        let keypair = Keypair::generate_secp256k1();
        let fields = RecordFields {
            address: Some(Ipv4Addr::new(10, 0, 0, 7)),
            tcp_port: 9000,
            udp_port: 9000,
            quic_port: 9001,
            epoch: 0,
            fork_digest: [0x25, 0x4f, 0xa0, 0xbf],
            next_fork_digest: [0; 4],
            custody_group_count: 8,
            attnets: [0xff; 8],
            syncnets: Some(0x0f),
        };
        let (record, _) = local_record(&keypair, &fields, &spec()).expect("a record");
        let text = record.to_base64();

        let record = discv5::Enr::from_str(&text).expect("the text form parses back");
        assert!(record.verify());
        assert_eq!(record.ip4(), Some(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(record.tcp4(), Some(9000));
        assert_eq!(record.udp4(), Some(9000));
        // What a peer reads before dialing: custody as a minimal big-endian integer, the
        // subnets as SSZ bitvectors.
        assert_eq!(record.get_decodable::<u64>("cgc"), Some(Ok(8)));
        assert_eq!(
            record.get_decodable::<[u8; 8]>("attnets"),
            Some(Ok([0xff; 8]))
        );
        assert_eq!(
            record.get_decodable::<[u8; 1]>("syncnets"),
            Some(Ok([0x0f]))
        );
        assert_eq!(record.get_decodable::<[u8; 4]>("nfd"), Some(Ok([0; 4])));

        // The reader every bootnode goes through resolves it to this node's own identity.
        let dialable = parse_bootnode(&text).expect("a dialable address");
        assert_eq!(
            dialable.to_string(),
            format!(
                "/ip4/10.0.0.7/udp/9001/quic-v1/p2p/{}",
                keypair.public().to_peer_id()
            )
        );
    }

    #[test]
    fn should_advertise_no_next_fork_when_none_is_scheduled() {
        let id = enr_fork_id([1, 2, 3, 4], 0, &spec());
        assert_eq!(&id[..4], &[1, 2, 3, 4]);
        assert_eq!(&id[4..8], &[0x80, 0, 0, 0x38]);
        assert_eq!(&id[8..], &u64::MAX.to_le_bytes());
    }

    #[test]
    fn should_advertise_the_next_fork_when_one_is_scheduled() {
        let mut spec = spec();
        spec.next_fork_epoch = 512;
        let id = enr_fork_id([1, 2, 3, 4], 0, &spec);
        assert_eq!(&id[4..8], &[0x90, 0, 0, 0x38]);
        assert_eq!(&id[8..], &512u64.to_le_bytes());
    }

    #[test]
    fn should_advertise_the_fork_it_is_on_when_the_scheduled_one_has_come() {
        let mut spec = spec();
        spec.next_fork_epoch = 512;
        let id = enr_fork_id([1, 2, 3, 4], 512, &spec);
        assert_eq!(&id[4..8], &[0x90, 0, 0, 0x38]);
        assert_eq!(&id[8..], &u64::MAX.to_le_bytes());
    }
}
