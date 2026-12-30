//! Subprocess fixture compiled unchanged against the old and new p2p crates.
//! Only public service APIs are used; TCP/QUIC carry real protocol messages.
use std::io::Write;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, BlocksByRangeRequest, Chunk, GossipKind,
    MetaData, Request, Response, Status,
};
use verity_p2p::{Multiaddr, PeerId, PublishError, identity};
use verity_types::Slot;

const FORK: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];
const DEADLINE: Duration = Duration::from_secs(60);
const SIZES: [usize; 8] = [0, 1, 80, 65535, 65536, 65537, 2097152, 10485760];

fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|index| (index % 251) as u8).collect()
}

fn status() -> Status {
    Status {
        fork_digest: FORK,
        finalized_root: [1; 32],
        finalized_epoch: 3,
        head_root: [2; 32],
        head_slot: Slot(128),
        earliest_available_slot: Slot(96),
    }
}

async fn node(transport: &str) -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let listen = match transport {
        "tcp" => "/ip4/127.0.0.1/tcp/0",
        "quic" => "/ip4/127.0.0.1/udp/0/quic-v1",
        _ => panic!("expected tcp or quic"),
    };
    let config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![listen.parse().unwrap()],
        FORK,
    );
    let (handle, mut events, _task) = verity_p2p::beacon::spawn(config).await.unwrap();
    let address = timeout(DEADLINE, async {
        loop {
            if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
                break address;
            }
        }
    })
    .await
    .unwrap();
    (handle, events, address)
}

async fn serve(handle: BeaconHandle, mut events: BeaconEvents) {
    while let Some(event) = events.recv().await {
        match event {
            BeaconEvent::StatusRequest { channel, .. } => {
                handle.respond_status(channel, status()).await.unwrap();
            }
            BeaconEvent::DataRequest { channel, .. } => {
                let chunks = SIZES
                    .iter()
                    .map(|size| Chunk {
                        fork_digest: FORK,
                        payload: payload(*size),
                    })
                    .collect();
                handle
                    .respond(channel, Response::Chunks(chunks))
                    .await
                    .unwrap();
            }
            BeaconEvent::Gossip {
                source,
                id,
                kind,
                mut payload,
            } => {
                handle.report(id, source, true).await.unwrap();
                payload[0] ^= 0x80;
                handle.publish(kind, payload).await.unwrap();
            }
            _ => {}
        }
    }
}

async fn connect(handle: &BeaconHandle, events: &mut BeaconEvents, address: Multiaddr) -> PeerId {
    handle.dial(address).await.unwrap();
    timeout(DEADLINE, async {
        loop {
            if let Some(BeaconEvent::PeerConnected { peer, .. }) = events.recv().await {
                break peer;
            }
        }
    })
    .await
    .unwrap()
}

async fn requests(handle: &BeaconHandle, peer: PeerId) {
    assert_eq!(
        handle
            .request(peer, Request::Status(status()))
            .await
            .unwrap(),
        Response::Status(status())
    );
    assert_eq!(
        handle.request(peer, Request::Ping(7)).await.unwrap(),
        Response::Pong(MetaData::default().seq_number)
    );
    assert_eq!(
        handle.request(peer, Request::MetaData).await.unwrap(),
        Response::MetaData(MetaData::default())
    );
    let request = Request::BlocksByRange(BlocksByRangeRequest {
        start_slot: Slot(1),
        count: 8,
        step: 1,
    });
    let response = handle.request(peer, request).await.unwrap();
    let Response::Chunks(chunks) = response else {
        panic!("expected chunks")
    };
    assert_eq!(chunks.len(), SIZES.len());
    for (chunk, size) in chunks.into_iter().zip(SIZES) {
        assert_eq!(chunk.fork_digest, FORK);
        assert_eq!(chunk.payload, payload(size));
    }
}

async fn publish(handle: &BeaconHandle, data: Vec<u8>) {
    loop {
        match handle.publish(GossipKind::BeaconBlock, data.clone()).await {
            Ok(()) => return,
            Err(PublishError::InsufficientPeers) => sleep(Duration::from_millis(100)).await,
            Err(error) => panic!("unexpected publish failure: {error}"),
        }
    }
}

async fn check(handle: BeaconHandle, mut events: BeaconEvents, address: Multiaddr) {
    let peer = connect(&handle, &mut events, address).await;
    let (tx, mut rx) = mpsc::channel(8);
    let report = handle.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            if let BeaconEvent::Gossip {
                payload,
                source,
                id,
                ..
            } = event
            {
                report.report(id, source, true).await.unwrap();
                tx.send(payload).await.unwrap();
            }
        }
    });
    let start = Instant::now();
    requests(&handle, peer).await;
    println!("reqresp_seconds={}", start.elapsed().as_secs_f64());
    for size in [1, 65536, 1048576, 10485760] {
        let mut data = payload(size);
        timeout(DEADLINE, publish(&handle, data.clone()))
            .await
            .unwrap();
        data[0] ^= 0x80;
        assert_eq!(timeout(DEADLINE, rx.recv()).await.unwrap().unwrap(), data);
    }
    assert!(
        handle
            .publish(GossipKind::BeaconBlock, vec![0; 10485761])
            .await
            .is_err()
    );
    println!("reqresp_and_gossip_passed");
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    assert!(
        arguments.len() >= 3,
        "usage: snappy_peer serve|check tcp|quic [address]"
    );
    let (handle, events, address) = node(&arguments[2]).await;
    if arguments[1] == "serve" {
        println!("{address}");
        std::io::stdout().flush().unwrap();
        serve(handle, events).await;
    } else {
        let remote = arguments[3].parse().unwrap();
        timeout(DEADLINE, check(handle, events, remote))
            .await
            .unwrap();
    }
}
