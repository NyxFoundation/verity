//! Loopback-only regression fixture for forty peers holding one hundred streams each.
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::request_response::{self as rr, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, StreamProtocol, SwarmBuilder};
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{BeaconConfig, BeaconEvent};

const CONNECTIONS: usize = 40;
const STREAMS: usize = 100;
const PROTOCOL: &str = "/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy";
// Canonical varint(136192), then only the stream identifier; never a data frame.
const PREFIX: &[u8] = b"\x80\xa8\x08\xff\x06\0\0sNaPpY";

#[derive(Clone)]
struct StallingCodec(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl rr::Codec for StallingCodec {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "outbound-only test codec",
        ))
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<()> {
        let mut bytes = Vec::new();
        io.read_to_end(&mut bytes).await.map(|_| ())
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        _: (),
    ) -> io::Result<()> {
        io.write_all(PREFIX).await?;
        io.flush().await?;
        self.0.fetch_add(1, Ordering::SeqCst);
        futures::future::pending().await
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: (),
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "outbound-only test codec",
        ))
    }
}

async fn serve() {
    let config = BeaconConfig::new(
        verity_p2p::identity::Keypair::generate_secp256k1(),
        vec!["/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap()],
        [0x25, 0x4f, 0xa0, 0xbf],
    );
    let (_handle, mut events, _task) = verity_p2p::beacon::spawn(config).await.unwrap();
    while let Some(event) = events.recv().await {
        if let BeaconEvent::NewListenAddr(address) = event {
            println!("{address}");
            std::io::stdout().flush().unwrap();
        }
    }
}

async fn connection(address: Multiaddr, written: Arc<AtomicUsize>) {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| {
            rr::Behaviour::with_codec(
                StallingCodec(written),
                [(StreamProtocol::new(PROTOCOL), ProtocolSupport::Outbound)],
                rr::Config::default().with_request_timeout(Duration::from_secs(30)),
            )
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    swarm.dial(address).unwrap();
    let mut sent = false;
    loop {
        if let SwarmEvent::ConnectionEstablished { peer_id, .. } = swarm.select_next_some().await
            && !sent
        {
            for _ in 0..STREAMS {
                swarm.behaviour_mut().send_request(&peer_id, ());
            }
            sent = true;
        }
    }
}

async fn stall(address: Multiaddr) {
    assert!(address.to_string().starts_with("/ip4/127.0.0.1/"));
    let written = Arc::new(AtomicUsize::new(0));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..CONNECTIONS {
        tasks.spawn(connection(address.clone(), written.clone()));
    }
    timeout(Duration::from_secs(8), async {
        while written.load(Ordering::SeqCst) < CONNECTIONS * STREAMS {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    println!("streams_written={}", written.load(Ordering::SeqCst));
    std::io::stdout().flush().unwrap();
    sleep(Duration::from_secs(5)).await;
    tasks.abort_all();
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("serve") => serve().await,
        Some("stall") => stall(arguments[2].parse().unwrap()).await,
        _ => panic!("usage: snappy_stall serve|stall [loopback address]"),
    }
}
