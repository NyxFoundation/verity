//! The discovery domain: discv5 and the node's ENR.
//!
//! The record carries what the specification asks for: `eth2` (the `ENRForkID`), `attnets`,
//! `cgc` and `nfd`, with the node's IP address and its `tcp`, `quic` and `udp` ports. PQ has
//! no sync committees, so there is no `syncnets`. A discovered record is dialed only when
//! its `eth2` fork digest is this network's.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use discv5::enr::{CombinedKey, EnrPublicKey, NodeId};
use discv5::{ConfigBuilder, Discv5, Enr, ListenConfig};
use libp2p::{Multiaddr, PeerId, identity};
use tokio::sync::mpsc;

use crate::config::{ATTESTATION_SUBNET_COUNT, NetworkConfig};

/// How often a random node is looked up.
const LOOKUP_INTERVAL: Duration = Duration::from_secs(10);

/// An RLP byte string.
fn rlp_string(bytes: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(bytes.len() + 2);
    match bytes {
        [byte] if *byte < 0x80 => out.push(*byte),
        _ if bytes.len() < 56 => {
            out.push(0x80 + bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        _ => {
            // No ENR field of this client is this long: the whole record is at most 300 bytes.
            out.push(0xb8);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    Bytes::from(out)
}

/// The bytes of an RLP byte string under 56 bytes, which every field read here is.
fn rlp_bytes(rlp: &[u8]) -> Option<&[u8]> {
    match rlp {
        [byte] if *byte < 0x80 => Some(rlp),
        [prefix, rest @ ..] if (0x80..0xb8).contains(prefix) => {
            (rest.len() == usize::from(prefix - 0x80)).then_some(rest)
        }
        _ => None,
    }
}

/// `ENRForkID`, SSZ: `fork_digest`, `next_fork_version`, `next_fork_epoch`.
#[must_use]
pub fn enr_fork_id(config: &NetworkConfig) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&config.fork_digest);
    id[4..8].copy_from_slice(&config.next_fork_version);
    id[8..].copy_from_slice(&config.next_fork_epoch.to_le_bytes());
    id
}

/// `syncnets`, a `Bitvector[SYNC_COMMITTEE_SUBNET_COUNT]`: every subnet before PQ, where
/// this node subscribes to all four, and none from PQ on.
#[must_use]
pub fn syncnets(config: &NetworkConfig) -> u8 {
    if config.heze {
        (1 << crate::config::SYNC_COMMITTEE_SUBNET_COUNT) - 1
    } else {
        0
    }
}

fn attnets(config: &NetworkConfig) -> [u8; ATTESTATION_SUBNET_COUNT / 8] {
    let mut attnets = [0u8; ATTESTATION_SUBNET_COUNT / 8];
    for subnet in &config.attestation_subnets {
        if *subnet < ATTESTATION_SUBNET_COUNT as u64 {
            attnets[(*subnet / 8) as usize] |= 1 << (*subnet % 8);
        }
    }
    attnets
}

/// The fork digest of a record's `eth2` field.
#[must_use]
pub fn enr_fork_digest(enr: &Enr) -> Option<[u8; 4]> {
    let eth2 = rlp_bytes(enr.get_raw_rlp("eth2")?)?;
    (eth2.len() == 16).then(|| [eth2[0], eth2[1], eth2[2], eth2[3]])
}

fn quic_port(enr: &Enr) -> Option<u16> {
    let bytes = rlp_bytes(enr.get_raw_rlp("quic")?)?;
    match bytes {
        [] => Some(0),
        [low] => Some(u16::from(*low)),
        [high, low] => Some(u16::from_be_bytes([*high, *low])),
        _ => None,
    }
}

/// The libp2p addresses of a record, QUIC first: `/ip4/<ip>/udp/<quic>/quic-v1/p2p/<id>` and
/// `/ip4/<ip>/tcp/<tcp>/p2p/<id>`. The peer id is that of the record's secp256k1 key, which
/// is the key a beacon node's libp2p identity is made from.
#[must_use]
pub fn multiaddrs(enr: &Enr) -> Vec<Multiaddr> {
    let Some(peer) = peer_id(enr) else {
        return Vec::new();
    };
    let Some(ip) = enr.ip4() else {
        return Vec::new();
    };
    let mut addresses = Vec::new();
    if let Some(port) = quic_port(enr).filter(|port| *port != 0) {
        addresses.push(format!("/ip4/{ip}/udp/{port}/quic-v1/p2p/{peer}"));
    }
    if let Some(port) = enr.tcp4() {
        addresses.push(format!("/ip4/{ip}/tcp/{port}/p2p/{peer}"));
    }
    addresses
        .into_iter()
        .filter_map(|address| address.parse().ok())
        .collect()
}

/// The libp2p peer id of a record: that of its secp256k1 key.
#[must_use]
pub fn peer_id(enr: &Enr) -> Option<PeerId> {
    let public = identity::secp256k1::PublicKey::try_from_bytes(&enr.public_key().encode()).ok()?;
    Some(PeerId::from_public_key(&identity::PublicKey::from(public)))
}

/// The libp2p addresses of an `enr:` record given as text.
pub fn enr_multiaddrs(text: &str) -> Result<Vec<Multiaddr>, String> {
    let enr: Enr = text.parse().map_err(|error| format!("ENR: {error}"))?;
    Ok(multiaddrs(&enr))
}

/// The node's record.
pub fn build_enr(
    config: &NetworkConfig,
    tcp_port: u16,
    quic_port: u16,
) -> Result<(Enr, CombinedKey), String> {
    let mut secret = config.secret_key;
    let key = CombinedKey::secp256k1_from_bytes(&mut secret)
        .map_err(|error| format!("node key: {error}"))?;
    let ip: IpAddr = config
        .listen_address
        .parse()
        .map_err(|error| format!("listen address: {error}"))?;
    let attnets = attnets(config);
    // `cgc`: big endian with no leading zero bytes; 0 is the empty string.
    let cgc = config.custody_group_count.to_be_bytes();
    let cgc = &cgc[cgc.iter().take_while(|byte| **byte == 0).count()..];
    let quic = quic_port.to_be_bytes();
    let quic = &quic[quic.iter().take_while(|byte| **byte == 0).count()..];
    let mut builder = Enr::builder();
    // An unspecified address says nothing about where the node is; discv5 fills the field in
    // from what its peers see.
    if !ip.is_unspecified() {
        builder.ip(ip);
    }
    if config.tcp {
        builder.tcp4(tcp_port);
    }
    if config.quic {
        builder.add_value_rlp("quic", rlp_string(quic));
    }
    builder
        .udp4(config.discovery_port)
        .add_value_rlp("eth2", rlp_string(&enr_fork_id(config)))
        .add_value_rlp("attnets", rlp_string(&attnets))
        .add_value_rlp("cgc", rlp_string(cgc))
        // The digest of the next scheduled fork, or the default value of the type.
        .add_value_rlp("nfd", rlp_string(&config.next_fork_digest));
    if config.heze {
        // "Nodes no longer include the `syncnets` field in their ENR after `PQ_FORK_EPOCH`."
        builder.add_value_rlp("syncnets", rlp_string(&[syncnets(config)]));
    }
    let enr = builder
        .build(&key)
        .map_err(|error| format!("ENR: {error}"))?;
    Ok((enr, key))
}

/// discv5, looking up random nodes and reporting those of this network.
pub struct Discovery {
    discv5: Arc<Discv5>,
    /// The fork digest a discovered record must name.
    fork_digest: Arc<Mutex<[u8; 4]>>,
    found: mpsc::Receiver<(PeerId, Vec<Multiaddr>)>,
}

impl Discovery {
    /// Start discv5 on the configured port, with the `enr:` bootnodes of the configuration.
    pub async fn start(config: &NetworkConfig) -> Result<Self, String> {
        let (enr, key) = build_enr(config, config.tcp_port, config.quic_port)?;
        let ip: IpAddr = config
            .listen_address
            .parse()
            .map_err(|error| format!("listen address: {error}"))?;
        let listen = match ip {
            IpAddr::V4(ip) => ListenConfig::Ipv4 {
                ip,
                port: config.discovery_port,
            },
            IpAddr::V6(ip) => ListenConfig::Ipv6 {
                ip,
                port: config.discovery_port,
            },
        };
        let mut discv5: Discv5 = Discv5::new(enr, key, ConfigBuilder::new(listen).build())
            .map_err(|error| format!("discv5: {error}"))?;
        for bootnode in &config.bootnodes {
            if let Ok(bootnode) = bootnode.parse::<Enr>() {
                // A record that is not of this network is not a bootnode of it.
                if enr_fork_digest(&bootnode) == Some(config.fork_digest) {
                    let _ = discv5.add_enr(bootnode);
                }
            }
        }
        discv5
            .start()
            .await
            .map_err(|error| format!("discv5: {error}"))?;
        let (sender, found) = mpsc::channel(16);
        let discv5 = Arc::new(discv5);
        let fork_digest = Arc::new(Mutex::new(config.fork_digest));
        let (lookups, wanted) = (discv5.clone(), fork_digest.clone());
        tokio::spawn(async move {
            let discv5 = lookups;
            let mut interval = tokio::time::interval(LOOKUP_INTERVAL);
            loop {
                interval.tick().await;
                let Ok(records) = discv5.find_node(NodeId::random()).await else {
                    continue;
                };
                let fork_digest = *wanted
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for record in records {
                    if enr_fork_digest(&record) != Some(fork_digest) {
                        continue;
                    }
                    let (Some(peer), addresses) = (peer_id(&record), multiaddrs(&record)) else {
                        continue;
                    };
                    if !addresses.is_empty() && sender.send((peer, addresses)).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(Self {
            discv5,
            fork_digest,
            found,
        })
    }

    /// The node's record, as text.
    #[must_use]
    pub fn local_enr(&self) -> String {
        self.discv5.local_enr().to_base64()
    }

    /// The node entered the fork `config` now describes: the record's `eth2`, `nfd`,
    /// `attnets` and `syncnets` follow, and so does the digest discovery looks for. The new
    /// record, as text.
    pub fn enter_fork(&self, config: &NetworkConfig) -> String {
        // A field that does not fit leaves the record as it was; these replace values of
        // their own size.
        let insert = |key: &str, value: &[u8]| {
            let _ = self.discv5.enr_insert(key, &Bytes::copy_from_slice(value));
        };
        insert("eth2", &enr_fork_id(config));
        insert("nfd", &config.next_fork_digest);
        insert("attnets", &attnets(config));
        // discv5 offers no removal: from PQ on the field stays and is empty.
        if self.discv5.local_enr().get_raw_rlp("syncnets").is_some() {
            insert("syncnets", &[syncnets(config)]);
        }
        *self
            .fork_digest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = config.fork_digest;
        self.local_enr()
    }

    /// The next discovered node of this network and its addresses.
    pub async fn next(&mut self) -> (PeerId, Vec<Multiaddr>) {
        match self.found.recv().await {
            Some(found) => found,
            None => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_carries_the_fields_of_the_specification() {
        let mut config = NetworkConfig::local([7; 32], [0xaa, 0xbb, 0xcc, 0xdd]);
        config.discovery_port = 9000;
        config.custody_group_count = 4;
        let (enr, _) = build_enr(&config, 9001, 9002).expect("a record");
        assert_eq!(enr_fork_digest(&enr), Some([0xaa, 0xbb, 0xcc, 0xdd]));
        assert_eq!(
            rlp_bytes(enr.get_raw_rlp("attnets").expect("attnets")),
            Some(&[1, 0, 0, 0, 0, 0, 0, 0][..])
        );
        assert_eq!(
            rlp_bytes(enr.get_raw_rlp("cgc").expect("cgc")),
            Some(&[4][..])
        );
        assert_eq!(
            rlp_bytes(enr.get_raw_rlp("nfd").expect("nfd")),
            Some(&[0, 0, 0, 0][..])
        );
        assert!(enr.get_raw_rlp("syncnets").is_none());
        assert_eq!(enr.udp4(), Some(9000));
        let addresses = enr_multiaddrs(&enr.to_base64()).expect("addresses");
        assert_eq!(addresses.len(), 2);
        assert!(
            addresses[0]
                .to_string()
                .starts_with("/ip4/127.0.0.1/udp/9002/quic-v1/p2p/")
        );
        assert!(
            addresses[1]
                .to_string()
                .starts_with("/ip4/127.0.0.1/tcp/9001/p2p/")
        );
    }

    #[test]
    fn a_zero_custody_group_count_is_the_empty_string() {
        let mut config = NetworkConfig::local([7; 32], [0; 4]);
        config.discovery_port = 9000;
        let (enr, _) = build_enr(&config, 1, 2).expect("a record");
        assert_eq!(
            rlp_bytes(enr.get_raw_rlp("cgc").expect("cgc")),
            Some(&[][..])
        );
    }
}
