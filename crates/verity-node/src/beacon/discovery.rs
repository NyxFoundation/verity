//! Peer discovery: discv5, the way beacon nodes find each other.
//!
//! The node serves its own record (`super::enr`) on UDP and walks the network's table
//! from the bootnodes it was given. What a walk finds is filtered to peers worth a
//! connection — on this node's fork digest, with an address to dial — and handed back as
//! multiaddrs; dialing, the handshake and everything after stay the peer task's.
//!
//! Nothing here chooses peers by what they serve: the subnets and custody a record
//! advertises (`attnets`, `syncnets`, `cgc`) are not read. At devnet scale every node
//! found is dialed, up to the peer task's target.
//!
//! Source: `specs/phase0/p2p-interface.md`, "The discovery domain: discv5".

use std::net::Ipv4Addr;
use std::str::FromStr;

use discv5::{ConfigBuilder, Discv5, ListenConfig};
use enr::{CombinedKey, EnrPublicKey as _, NodeId};
use verity_p2p::{Multiaddr, PeerId, identity};
use verity_types::beacon::ForkDigest;

/// The running discovery service.
pub struct Discovery {
    discv5: Discv5,
    /// Signs the record when the fork or the subnets in it change.
    key: CombinedKey,
}

impl Discovery {
    /// Binds UDP `port` on every interface, serves `record`, and seeds the table with
    /// `bootnodes`. Both keys are the record's: discv5 keeps the first to itself.
    ///
    /// # Errors
    ///
    /// A rendered reason when a bootnode is not a record or the socket cannot be bound.
    pub async fn start(
        record: discv5::Enr,
        key: CombinedKey,
        port: u16,
        bootnodes: &[String],
        update_key: CombinedKey,
    ) -> Result<Self, String> {
        let listen = ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port,
        };
        let mut discv5 = Discv5::new(record, key, ConfigBuilder::new(listen).build())
            .map_err(|error| format!("cannot set up discovery: {error}"))?;
        for text in bootnodes {
            let bootnode = discv5::Enr::from_str(text.trim())
                .map_err(|error| format!("bootnode is not an ENR: {error}"))?;
            discv5
                .add_enr(bootnode)
                .map_err(|error| format!("bootnode refused: {error}"))?;
        }
        discv5
            .start()
            .await
            .map_err(|error| format!("cannot start discovery on UDP port {port}: {error}"))?;
        Ok(Self {
            discv5,
            key: update_key,
        })
    }

    /// Moves the record to the fork and subnets of `fields`.
    ///
    /// # Errors
    ///
    /// A rendered reason when the record cannot be signed again; it is then unchanged.
    pub fn rejoin(
        &mut self,
        fields: &super::enr::RecordFields,
        spec: &super::NetworkSpec,
    ) -> Result<(), String> {
        let record = self.discv5.external_enr();
        super::enr::refresh(&mut record.write(), &self.key, fields, spec)
    }

    /// This node's record as it stands: discovery updates the address in it from what
    /// peers report.
    #[must_use]
    pub fn record(&self) -> String {
        self.discv5.local_enr().to_base64()
    }

    /// The peers known now that are worth dialing: on one of `fork_digests`, with an
    /// address.
    #[must_use]
    pub fn known(&self, fork_digests: &[ForkDigest]) -> Vec<(PeerId, Multiaddr)> {
        self.discv5
            .table_entries_enr()
            .iter()
            .filter_map(|record| dialable(record, fork_digests))
            .collect()
    }

    /// One walk toward a random identifier, which is how the table grows: what it finds
    /// is then among [`Self::known`].
    pub fn walk(&self) -> impl Future<Output = ()> + Send + 'static {
        let query = self.discv5.find_node(NodeId::random());
        async move {
            let _ = query.await;
        }
    }
}

/// The libp2p identity and address of a record on one of `fork_digests`; `None` for a
/// record on another fork, without `eth2`, without an IPv4 address and a port, or with a key that
/// is not secp256k1.
///
/// The address is the QUIC one when the record has a `quic` port, and the TCP one
/// otherwise. Lodestar refuses `/yamux/1.0.0` on a TCP connection it did not dial and
/// closes it; over QUIC, which needs no multiplexer, it stays.
fn dialable(record: &discv5::Enr, fork_digests: &[ForkDigest]) -> Option<(PeerId, Multiaddr)> {
    // `ENRForkID`: the digest, then the next fork's version and epoch.
    let eth2 = record.get_decodable::<[u8; 16]>("eth2")?.ok()?;
    if fork_digests.iter().all(|digest| eth2[..4] != *digest) {
        return None;
    }
    let ip = record.ip4()?;
    let transport = match record.get_decodable::<u16>("quic") {
        Some(Ok(port)) => format!("udp/{port}/quic-v1"),
        _ => format!("tcp/{}", record.tcp4()?),
    };
    let public =
        identity::secp256k1::PublicKey::try_from_bytes(record.public_key().encode().as_ref())
            .ok()?;
    let peer = identity::PublicKey::from(public).to_peer_id();
    let address = Multiaddr::from_str(&format!("/ip4/{ip}/{transport}/p2p/{peer}")).ok()?;
    Some((peer, address))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::enr::{RecordFields, local_record};
    use verity_p2p::identity::Keypair;

    const DIGEST: ForkDigest = [0x25, 0x4f, 0xa0, 0xbf];

    fn spec() -> crate::beacon::NetworkSpec {
        crate::beacon::NetworkSpec {
            gloas_fork_version: [0x80, 0, 0, 0x38],
            gloas_fork_epoch: 0,
            next_fork_version: None,
            next_fork_epoch: u64::MAX,
            izar_fork_version: None,
            izar_fork_epoch: u64::MAX,
            blob_schedule: Vec::new(),
            electra_blob_parameters: verity_types::beacon::BlobParameters {
                epoch: 0,
                max_blobs_per_block: 9,
            },
            slot_duration_ms: 12_000,
            chain: verity_chain::beacon::ChainConfig::default(),
        }
    }

    fn fields(address: Option<Ipv4Addr>, port: u16) -> RecordFields {
        RecordFields {
            address,
            tcp_port: port,
            udp_port: port,
            quic_port: port + 1,
            epoch: 0,
            fork_digest: DIGEST,
            next_fork_digest: [0; 4],
            custody_group_count: 8,
            attnets: [0xff; 8],
            syncnets: Some(0x0f),
        }
    }

    #[test]
    fn should_dial_a_record_on_this_fork_at_its_quic_address() {
        let keypair = Keypair::generate_secp256k1();
        let address = Some(Ipv4Addr::new(10, 0, 0, 7));
        let (record, _) = local_record(&keypair, &fields(address, 9000), &spec()).expect("record");

        let (peer, dial) = dialable(&record, &[[0, 0, 0, 1], DIGEST]).expect("dialable");
        assert_eq!(peer, keypair.public().to_peer_id());
        assert_eq!(
            dial.to_string(),
            format!("/ip4/10.0.0.7/udp/9001/quic-v1/p2p/{peer}")
        );

        // A record without a QUIC port is dialled over TCP.
        let eth2 = record
            .get_decodable::<[u8; 16]>("eth2")
            .expect("eth2")
            .expect("sixteen bytes");
        let tcp_only = discv5::Enr::builder()
            .ip4(Ipv4Addr::new(10, 0, 0, 7))
            .tcp4(9000)
            .add_value("eth2", &eth2)
            .build(&enr::CombinedKey::generate_secp256k1())
            .expect("a record");
        let (peer, dial) = dialable(&tcp_only, &[DIGEST]).expect("dialable");
        assert_eq!(
            dial.to_string(),
            format!("/ip4/10.0.0.7/tcp/9000/p2p/{peer}")
        );

        // Another fork, or nowhere to dial: not a peer.
        assert!(dialable(&record, &[[0, 0, 0, 1]]).is_none());
        let (unaddressed, _) =
            local_record(&keypair, &fields(None, 9000), &spec()).expect("record");
        assert!(dialable(&unaddressed, &[DIGEST]).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn should_find_a_node_through_the_bootnode_it_was_given() {
        let loopback = Some(Ipv4Addr::LOCALHOST);
        let free_port = || {
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .and_then(|socket| socket.local_addr())
                .map(|address| address.port())
                .expect("a free UDP port")
        };
        let start = async |port: u16, bootnodes: &[String]| {
            let keypair = Keypair::generate_secp256k1();
            let (record, key) =
                local_record(&keypair, &fields(loopback, port), &spec()).expect("record");
            let update_key = crate::beacon::enr::record_key(&keypair).expect("a key");
            let discovery = Discovery::start(record, key, port, bootnodes, update_key)
                .await
                .expect("discovery starts");
            (keypair.public().to_peer_id(), discovery)
        };

        let (boot_peer, boot) = start(free_port(), &[]).await;
        let (_, joiner) = start(free_port(), &[boot.record()]).await;

        // The bootnode is in the table from the start; a walk reaches it and changes
        // nothing about that.
        joiner.walk().await;
        let known = joiner.known(&[DIGEST]);
        assert!(
            known.iter().any(|(peer, _)| *peer == boot_peer),
            "{known:?}"
        );
    }
}
