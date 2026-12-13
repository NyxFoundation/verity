//! A test peer that feeds a running network invalid gossip and watches whether it spreads.
//!
//! It is two peers. The *injector* connects to one node and publishes what no node may
//! accept; the *observer* connects to another node and listens. A message the first node
//! forwarded would reach the observer through the second. Both are subscribed like any node
//! and return `IGNORE` for everything they hear, so they forward nothing themselves.
//!
//! What is injected is made from the network's own traffic: a block and an attestation heard
//! on gossip, with one thing wrong each. The tool holds no key and can sign nothing.
//!
//! ```text
//! cargo run --release -p verity --features minimal --example inject -- \
//!     --fork-digest 0x… --inject-to <multiaddr> --observe-at <multiaddr>
//! ```
//!
//! It prints one line per case, `case=<name> forwarded=<bool>`, then `result=ok` or
//! `result=failed`, and exits accordingly.

use std::time::{Duration, Instant};

use verity_p2p::{RustNetwork, boundary::*, config::NetworkConfig};
use verity_types::{
    SignedBeaconBlock, SingleAttestation,
    ssz::{decode, encode},
};

/// How long the tool waits to hear the network's traffic on both peers.
const WARM_UP: Duration = Duration::from_secs(60);

struct Peer {
    network: RustNetwork,
    name: &'static str,
    connected: bool,
    /// Gossip heard: topic and payload.
    heard: Vec<(u32, Vec<u8>)>,
}

impl Peer {
    fn start(
        name: &'static str,
        key: u8,
        fork_digest: [u8; 4],
        target: &str,
    ) -> Result<Self, String> {
        let mut secret = [0u8; 32];
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |since| since.as_nanos());
        secret[8..24].copy_from_slice(&nanos.to_le_bytes());
        secret[31] = key;
        let mut config = NetworkConfig::local(secret, fork_digest);
        config.bootnodes = vec![target.to_string()];
        Ok(Self {
            network: RustNetwork::start(config)?,
            name,
            connected: false,
            heard: Vec::new(),
        })
    }

    /// Take the events that are waiting.
    fn drain(&mut self) -> Result<(), String> {
        loop {
            let event = match poll_owned(&mut self.network, 20) {
                Ok(Some(event)) => event,
                Ok(None) => return Ok(()),
                Err(code) => return Err(format!("{}: the network stopped ({code})", self.name)),
            };
            let header = event.event;
            match header.kind {
                NET_EVENT_PEER_CONNECTED => self.connected = true,
                NET_EVENT_PEER_DISCONNECTED => self.connected = false,
                NET_EVENT_GOSSIP => {
                    self.heard.push((header.a, event.payload));
                    let verdict = NetAction {
                        kind: NET_ACTION_GOSSIP_VERDICT,
                        a: NET_VERDICT_IGNORE,
                        id: header.id,
                        ..NetAction::default()
                    };
                    self.network.submit(&verdict, &[]);
                }
                NET_EVENT_REQUEST => {
                    // A Status is answered with the asker's own: this peer claims nothing
                    // the node does not already have. Nothing else is served.
                    let status = header.a == NET_PROTOCOL_STATUS;
                    if status {
                        let chunk = NetAction {
                            kind: NET_ACTION_RESPONSE_CHUNK,
                            id: header.id,
                            ..NetAction::default()
                        };
                        self.network.submit(&chunk, &event.payload);
                    }
                    let end = NetAction {
                        kind: NET_ACTION_RESPONSE_END,
                        a: if status {
                            NET_RESPONSE_SUCCESS
                        } else {
                            NET_RESPONSE_RESOURCE_UNAVAILABLE
                        },
                        id: header.id,
                        ..NetAction::default()
                    };
                    self.network.submit(&end, &[]);
                }
                _ => {}
            }
        }
    }

    fn last(&self, topic: u32) -> Option<&[u8]> {
        self.heard
            .iter()
            .rev()
            .find(|(heard, _)| *heard == topic)
            .map(|(_, payload)| payload.as_slice())
    }
}

fn argument(name: &str) -> Result<String, String> {
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == name {
            return arguments.next().ok_or(format!("{name} needs a value"));
        }
    }
    Err(format!("{name} is required"))
}

/// An invalid message: a name, a topic and the bytes.
type Case = (&'static str, u32, Vec<u8>);

/// The invalid messages.
fn cases(block: &[u8], attestation: Option<&[u8]>) -> Result<Vec<Case>, String> {
    let text = |error: verity_types::ssz::Error| error.to_string();
    let mut cases = vec![
        ("block_undecodable", NET_TOPIC_BEACON_BLOCK, vec![0xab; 300]),
        (
            "attestation_undecodable",
            NET_TOPIC_BEACON_ATTESTATION,
            vec![0xcd; 300],
        ),
    ];
    let signed: SignedBeaconBlock = decode(block).map_err(text)?;
    let mut altered = signed.clone();
    altered.signature.0[100] ^= 1;
    cases.push((
        "block_signature_altered",
        NET_TOPIC_BEACON_BLOCK,
        encode(&altered).map_err(text)?,
    ));
    // A block nobody signed: the heard block's contents under another state root.
    let mut altered = signed.clone();
    altered.message.state_root.0[0] ^= 1;
    cases.push((
        "block_contents_altered",
        NET_TOPIC_BEACON_BLOCK,
        encode(&altered).map_err(text)?,
    ));
    let mut future = signed;
    future.message.slot += 1000;
    cases.push((
        "block_future_slot",
        NET_TOPIC_BEACON_BLOCK,
        encode(&future).map_err(text)?,
    ));
    if let Some(attestation) = attestation {
        let single: SingleAttestation = decode(attestation).map_err(text)?;
        let mut altered = single.clone();
        altered.signature.0[100] ^= 1;
        cases.push((
            "attestation_signature_altered",
            NET_TOPIC_BEACON_ATTESTATION,
            encode(&altered).map_err(text)?,
        ));
        let mut future = single;
        future.data.slot += 1000;
        cases.push((
            "attestation_future_slot",
            NET_TOPIC_BEACON_ATTESTATION,
            encode(&future).map_err(text)?,
        ));
    }
    Ok(cases)
}

fn run() -> Result<bool, String> {
    let mut fork_digest = [0u8; 4];
    hex::decode_to_slice(
        argument("--fork-digest")?.trim_start_matches("0x"),
        &mut fork_digest,
    )
    .map_err(|_| "--fork-digest: 4 bytes of hex".to_string())?;
    let watch = Duration::from_secs(
        argument("--watch-seconds")
            .map_or(Ok(8), |seconds| seconds.parse())
            .map_err(|_| "--watch-seconds")?,
    );
    let mut injector = Peer::start("injector", 1, fork_digest, &argument("--inject-to")?)?;
    let mut observer = Peer::start("observer", 2, fork_digest, &argument("--observe-at")?)?;

    // Both peers must hear the network before a silence means anything.
    let started = Instant::now();
    loop {
        injector.drain()?;
        observer.drain()?;
        if injector.last(NET_TOPIC_BEACON_BLOCK).is_some()
            && injector.last(NET_TOPIC_BEACON_ATTESTATION).is_some()
            && observer.last(NET_TOPIC_BEACON_BLOCK).is_some()
        {
            break;
        }
        if started.elapsed() > WARM_UP {
            return Err(format!(
                "no traffic: injector connected={} heard={}, observer connected={} heard={}",
                injector.connected,
                injector.heard.len(),
                observer.connected,
                observer.heard.len()
            ));
        }
    }

    let block = injector
        .last(NET_TOPIC_BEACON_BLOCK)
        .ok_or("no block")?
        .to_vec();
    let attestation = injector
        .last(NET_TOPIC_BEACON_ATTESTATION)
        .map(<[u8]>::to_vec);
    let cases = cases(&block, attestation.as_deref())?;
    for (name, topic, bytes) in &cases {
        let action = NetAction {
            kind: NET_ACTION_PUBLISH,
            a: *topic,
            ..NetAction::default()
        };
        let code = injector.network.submit(&action, bytes);
        if code != NET_OK {
            return Err(format!("{name}: not published ({code})"));
        }
    }

    let heard_before = observer.heard.len();
    let started = Instant::now();
    while started.elapsed() < watch {
        injector.drain()?;
        observer.drain()?;
    }
    let mut ok = true;
    for (name, topic, bytes) in &cases {
        let forwarded = observer
            .heard
            .iter()
            .any(|(heard, payload)| heard == topic && payload == bytes);
        println!("case={name} forwarded={forwarded}");
        ok &= !forwarded;
    }
    // The observer kept hearing the network while it watched: the path was open.
    let blocks_after = observer.heard[heard_before..]
        .iter()
        .filter(|(topic, _)| *topic == NET_TOPIC_BEACON_BLOCK)
        .count();
    println!("observer_blocks_while_watching={blocks_after}");
    println!("injector_still_connected={}", injector.connected);
    Ok(ok && blocks_after > 0)
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => {
            println!("result=ok");
            std::process::ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("result=failed");
            std::process::ExitCode::FAILURE
        }
        Err(error) => {
            println!("result=failed error={error}");
            std::process::ExitCode::FAILURE
        }
    }
}
