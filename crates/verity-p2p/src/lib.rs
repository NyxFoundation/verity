//! The network, behind the [`Network`] boundary.
//!
//! The node sees only [`boundary`]: events and actions made of bytes and fixed-width
//! integers. Behind it this crate speaks the beacon chain's networking specification as the
//! PQ fork has it: gossipsub topics under `/eth2/<fork digest>/`, the `ssz_snappy` req/resp
//! protocols, and discv5 with the `eth2`, `attnets`, `cgc` and `nfd` ENR fields, over QUIC
//! and TCP. [`RustNetwork`] does so with rust-libp2p and is the default; [`new_network`]
//! chooses the implementation from configuration.
//!
//! What the network does not do: decode a consensus container, verify a signature, or decide
//! whether a gossip message is valid. A gossip message is handed to the node and forwarded
//! only after the node's verdict. A request for chain data is handed to the node and
//! answered with the chunks the node submits. Ping, GetMetaData and Goodbye are answered
//! here, because the MetaData is the network's own; the network also pings each peer and asks
//! for its MetaData, and tells the node of each such exchange so that it can be counted.
//!
//! Not spoken: the blob and data column sidecar topics and protocols. They come with data
//! column custody, which this client does not have yet.

pub mod boundary;
pub mod config;
pub mod discovery;
pub mod gossip;
pub mod reqresp;
pub mod rust;
pub mod wire;

pub use boundary::*;
pub use config::NetworkConfig;
pub use rust::RustNetwork;

/// Start the network implementation `kind` names.
pub fn new_network(kind: NetworkKind, config: NetworkConfig) -> Result<Box<dyn Network>, String> {
    match kind {
        NetworkKind::Rust => Ok(Box::new(RustNetwork::start(config)?)),
        NetworkKind::P2pAsm => Err("the p2p-asm network is not linked into this build".to_string()),
    }
}
