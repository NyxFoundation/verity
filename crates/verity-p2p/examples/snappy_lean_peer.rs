//! Public-API lean network fixture, compiled unchanged before and after replacement.
use std::io::Write;
use std::time::Duration;

use tokio::time::{sleep, timeout};
use verity_p2p::{
    BlocksByRangeRequest, BlocksByRootRequest, ErrorCode, GossipKind, Multiaddr, NetworkConfig,
    NetworkEvent, NetworkEvents, NetworkHandle, PeerId, PublishError, Request, Response, Status,
    identity,
};
use verity_types::Slot;

const DEADLINE: Duration = Duration::from_secs(60);
const SIZES: [usize; 7] = [0, 1, 65535, 65536, 65537, 236000, 10 << 20];

fn payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| ((i * i) >> 7) as u8 ^ (i % 253) as u8)
        .collect()
}

async fn node(transport: &str) -> (NetworkHandle, NetworkEvents, Multiaddr) {
    let listen = match transport {
        "quic" => "/ip4/127.0.0.1/udp/0/quic-v1",
        _ => panic!("the lean service supports quic"),
    };
    let config = NetworkConfig::new(
        identity::Keypair::generate_secp256k1(),
        listen.parse().unwrap(),
        "0badf00d".into(),
    );
    let (handle, mut events, _task) = verity_p2p::spawn(config).await.unwrap();
    let address = timeout(DEADLINE, async {
        loop {
            if let Some(NetworkEvent::NewListenAddr(address)) = events.recv().await {
                break address.with_p2p(handle.local_peer_id()).unwrap();
            }
        }
    })
    .await
    .unwrap();
    (handle, events, address)
}

async fn serve(handle: NetworkHandle, mut events: NetworkEvents) {
    while let Some(event) = events.recv().await {
        match event {
            NetworkEvent::InboundRequest {
                request, channel, ..
            } => {
                let response = match request {
                    Request::Status(status) => Response::Status(status),
                    Request::BlocksByRange(_) => Response::Blocks(SIZES.map(payload).to_vec()),
                    Request::BlocksByRoot(_) => Response::Error {
                        code: ErrorCode::ResourceUnavailable,
                        message: "pruned".into(),
                    },
                };
                handle.respond(channel, response).await.unwrap();
            }
            NetworkEvent::Gossip { kind, mut payload } => {
                payload[0] ^= 0x80;
                handle.publish(kind, payload).await.unwrap();
            }
            _ => {}
        }
    }
}

async fn connect(handle: &NetworkHandle, events: &mut NetworkEvents, address: Multiaddr) -> PeerId {
    handle.dial(address).await.unwrap();
    timeout(DEADLINE, async {
        loop {
            if let Some(NetworkEvent::PeerConnected { peer, .. }) = events.recv().await {
                break peer;
            }
        }
    })
    .await
    .unwrap()
}

async fn requests(handle: &NetworkHandle, peer: PeerId) {
    let request = Request::Status(Status::default());
    assert_eq!(
        handle.request(peer, request).await.unwrap(),
        Response::Status(Status::default())
    );
    let request = Request::BlocksByRange(BlocksByRangeRequest {
        start_slot: Slot(0),
        count: 7,
    });
    assert_eq!(
        handle.request(peer, request).await.unwrap(),
        Response::Blocks(SIZES.map(payload).to_vec())
    );
    let request = Request::BlocksByRoot(BlocksByRootRequest::default());
    assert_eq!(
        handle.request(peer, request).await.unwrap(),
        Response::Error {
            code: ErrorCode::ResourceUnavailable,
            message: "pruned".into(),
        }
    );
}

async fn publish(handle: &NetworkHandle, data: Vec<u8>) {
    loop {
        match handle.publish(GossipKind::Block, data.clone()).await {
            Ok(()) => return,
            Err(PublishError::InsufficientPeers) => sleep(Duration::from_millis(100)).await,
            Err(error) => panic!("unexpected publish failure: {error}"),
        }
    }
}

async fn check(handle: NetworkHandle, mut events: NetworkEvents, address: Multiaddr) {
    let peer = connect(&handle, &mut events, address).await;
    requests(&handle, peer).await;
    for size in [1, 3112, 65536, 236000, 10 << 20] {
        let mut data = payload(size);
        timeout(DEADLINE, publish(&handle, data.clone()))
            .await
            .unwrap();
        data[0] ^= 0x80;
        let received = timeout(DEADLINE, async {
            loop {
                if let Some(NetworkEvent::Gossip { payload, .. }) = events.recv().await {
                    break payload;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(received, data);
    }
    assert!(
        handle
            .publish(GossipKind::Block, vec![0; (10 << 20) + 1])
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
        "usage: snappy_lean_peer serve|check quic [address]"
    );
    let (handle, events, address) = node(&arguments[2]).await;
    if arguments[1] == "serve" {
        println!("{address}");
        std::io::stdout().flush().unwrap();
        serve(handle, events).await;
    } else {
        timeout(
            DEADLINE,
            check(handle, events, arguments[3].parse().unwrap()),
        )
        .await
        .unwrap();
    }
}
