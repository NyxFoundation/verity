//! This node's own ENR: how a beacon client is told where to dial it.
//!
//! Verity runs no discovery, so the record is never gossiped. It exists because a record is
//! the form other clients take a peer in — Lighthouse's `POST /lighthouse/add_peer` and
//! `--boot-nodes`, for instance — and a node that can only dial is half of an interop test.
//!
//! The record carries what a dialer reads: `ip`, `tcp`, `quic`, the secp256k1 key the libp2p
//! identity is derived from, and `eth2`, the `ENRForkID` a peer checks before spending a
//! connection (`specs/phase0/p2p-interface.md`, "ENR structure").

use std::net::Ipv4Addr;

use verity_p2p::identity::Keypair;
use verity_types::gloas::ForkDigest;

use super::config::NetworkSpec;

/// `FAR_FUTURE_EPOCH`: the `next_fork_epoch` of a node that knows of no next fork.
const FAR_FUTURE_EPOCH: u64 = u64::MAX;

type Record = enr::Enr<enr::k256::ecdsa::SigningKey>;

/// Builds and signs the record, returned in its `enr:` text form.
///
/// # Errors
///
/// A rendered reason when the identity is not secp256k1 or the record cannot be signed.
pub fn local_enr(
    keypair: &Keypair,
    address: Ipv4Addr,
    tcp_port: u16,
    quic_port: u16,
    fork_digest: ForkDigest,
    spec: &NetworkSpec,
) -> Result<String, String> {
    let secret = keypair
        .clone()
        .try_into_secp256k1()
        .map_err(|error| format!("the node identity is not secp256k1: {error}"))?
        .secret()
        .to_bytes();
    let key = enr::k256::ecdsa::SigningKey::from_slice(&secret)
        .map_err(|error| format!("the node key cannot sign a record: {error}"))?;

    let record = Record::builder()
        .ip4(address)
        .tcp4(tcp_port)
        .add_value("quic", &quic_port)
        .add_value("eth2", &enr_fork_id(fork_digest, spec))
        .build(&key)
        .map_err(|error| format!("cannot build the record: {error}"))?;
    Ok(record.to_base64())
}

/// `ENRForkID` as SSZ: the current digest, then the next fork's version and epoch — or the
/// current version and the far-future epoch when none is scheduled.
fn enr_fork_id(fork_digest: ForkDigest, spec: &NetworkSpec) -> [u8; 16] {
    let (next_version, next_epoch) = match spec.next_fork_version {
        Some(version) if spec.next_fork_epoch != FAR_FUTURE_EPOCH => {
            (version, spec.next_fork_epoch)
        }
        Some(_) | None => (spec.gloas_fork_version, FAR_FUTURE_EPOCH),
    };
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
            gloas_fork_version: [0x80, 0, 0, 0x38],
            gloas_fork_epoch: 0,
            next_fork_version: Some([0x90, 0, 0, 0x38]),
            next_fork_epoch: u64::MAX,
            blob_schedule: Vec::new(),
            electra_blob_parameters: verity_types::gloas::BlobParameters {
                epoch: 0,
                max_blobs_per_block: 9,
            },
            slot_duration_ms: 12_000,
            chain: verity_chain::gloas::ChainConfig::default(),
        }
    }

    #[test]
    fn should_sign_a_record_that_names_this_node_and_its_ports() {
        let keypair = Keypair::generate_secp256k1();
        let text = local_enr(
            &keypair,
            Ipv4Addr::new(10, 0, 0, 7),
            9000,
            9001,
            [0x25, 0x4f, 0xa0, 0xbf],
            &spec(),
        )
        .expect("a record");

        let record = Record::from_str(&text).expect("the text form parses back");
        assert!(record.verify());
        assert_eq!(record.ip4(), Some(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(record.tcp4(), Some(9000));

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
        let id = enr_fork_id([1, 2, 3, 4], &spec());
        assert_eq!(&id[..4], &[1, 2, 3, 4]);
        assert_eq!(&id[4..8], &[0x80, 0, 0, 0x38]);
        assert_eq!(&id[8..], &u64::MAX.to_le_bytes());
    }

    #[test]
    fn should_advertise_the_next_fork_when_one_is_scheduled() {
        let mut spec = spec();
        spec.next_fork_epoch = 512;
        let id = enr_fork_id([1, 2, 3, 4], &spec);
        assert_eq!(&id[4..8], &[0x90, 0, 0, 0x38]);
        assert_eq!(&id[8..], &512u64.to_le_bytes());
    }
}
