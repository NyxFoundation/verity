//! What a requester gets from a running node for a request that cannot be read.
//!
//! The requester is a bare libp2p swarm that writes the bytes it is given and returns every
//! byte of the answer, so the test sees the wire and not this crate's reading of it.

use std::io;
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::request_response::{self, Message, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, StreamProtocol, SwarmBuilder, identity};
use tokio::time::timeout;
use verity_p2p::beacon::{BeaconConfig, BeaconEvent};
use verity_p2p::{NetworkConfig, NetworkEvent};

const STAGE_TIMEOUT: Duration = Duration::from_secs(30);
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
/// A framed `uint64`, the body of a ping.
const PING: &[u8] = b"\x08\xff\x06\x00\x00sNaPpY\x01\x0c\x00\x00\x29\x03\x98\x07\0\0\0\0\0\0\0\0";

/// Writes the request as it is, and reads to the end of the stream.
#[derive(Clone, Default)]
struct Raw;

impl request_response::Codec for Raw {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &StreamProtocol, _: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut response = Vec::new();
        io.read_to_end(&mut response).await?;
        Ok(response)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&request).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Sends `request` to the node at `address` and returns the bytes of its answer.
async fn ask(address: &Multiaddr, protocol: &'static str, request: &[u8]) -> Vec<u8> {
    let protocol = StreamProtocol::new(protocol);
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| {
            request_response::Behaviour::<Raw>::new(
                [(protocol, ProtocolSupport::Outbound)],
                request_response::Config::default(),
            )
        })
        .expect("a behaviour")
        .build();
    swarm.dial(address.clone()).expect("a dial");
    timeout(STAGE_TIMEOUT, async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    swarm
                        .behaviour_mut()
                        .send_request(&peer_id, request.to_vec());
                }
                SwarmEvent::Behaviour(request_response::Event::Message {
                    message: Message::Response { response, .. },
                    ..
                }) => return response,
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                    error, ..
                }) => panic!("no answer: {error}"),
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for an answer")
}

/// The answer is an error of code 1, `InvalidRequest`, with a text.
fn assert_refused(response: &[u8]) {
    assert_eq!(response.first(), Some(&1), "{response:02x?}");
    assert_ne!(response.get(1), Some(&0), "{response:02x?}");
}

#[tokio::test]
async fn should_answer_invalid_request_when_a_beacon_request_cannot_be_read() {
    let (handle, mut events, _task) = verity_p2p::beacon::spawn(BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![QUIC.parse().expect("multiaddr")],
        [0x25, 0x4f, 0xa0, 0xbf],
    ))
    .await
    .expect("a node");
    let address = loop {
        if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
            break address;
        }
    };
    let ping = "/eth2/beacon_chain/req/ping/1/ssz_snappy";
    let metadata = "/eth2/beacon_chain/req/metadata/3/ssz_snappy";

    assert_eq!(ask(&address, ping, PING).await.first(), Some(&0));
    assert_eq!(ask(&address, metadata, b"").await.first(), Some(&0));
    assert_refused(&ask(&address, ping, &[PING, b"xyz"].concat()).await);
    assert_refused(&ask(&address, metadata, b"x").await);
    // A request that ends early, and one over the length the protocol allows.
    assert_refused(&ask(&address, ping, &PING[..PING.len() - 1]).await);
    assert_refused(&ask(&address, ping, &[9]).await);
    drop(handle);
}

#[tokio::test]
async fn should_answer_invalid_request_when_a_lean_request_cannot_be_read() {
    let (handle, mut events, _task) = verity_p2p::spawn(NetworkConfig::new(
        identity::Keypair::generate_secp256k1(),
        QUIC.parse().expect("multiaddr"),
        "0badf00d".to_string(),
    ))
    .await
    .expect("a node");
    let address = loop {
        if let Some(NetworkEvent::NewListenAddr(address)) = events.recv().await {
            break address;
        }
    };
    let range = "/leanconsensus/req/blocks_by_range/1/ssz_snappy";
    // Sixteen zero bytes: a range from slot 0 of no blocks. The node's caller, who would
    // answer it, never hears of one with a byte behind it.
    let request = {
        let mut wire = vec![16];
        wire.extend(verity_p2p::wire::snappy::compress_framed(&[0; 16]).expect("compress"));
        wire
    };
    assert_refused(&ask(&address, range, &[&request[..], b"x"].concat()).await);
    drop(handle);
}
