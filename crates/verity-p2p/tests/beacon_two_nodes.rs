//! Two real beacon services on localhost TCP: the handshake a beacon client expects.
//!
//! The lean sibling of this test (`two_nodes.rs`) covers QUIC and gossip. This one covers
//! what is different on a beacon network: the TCP transport containerized devnets publish,
//! and the four control protocols — `Status`, `Ping`, `MetaData`, `Goodbye` — whose exact
//! shapes decide whether a peer such as Lighthouse keeps the connection. Like its sibling it
//! drives the public service API only.

use std::time::Duration;

use tokio::time::timeout;
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, BlocksByRangeRequest, Chunk,
    GOODBYE_CLIENT_SHUTDOWN, GossipKind, MetaData, ObjectPieces, Request, Response, Status,
};
use verity_p2p::{Direction, Multiaddr, identity};
use verity_types::Slot;

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];

/// Generous per-stage deadline; a local handshake is fast, but CI machines are not.
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);

async fn node() -> (BeaconHandle, BeaconEvents, Multiaddr) {
    node_on(Vec::new()).await
}

/// A node that joins `waggle` over Waggle.
async fn node_on(waggle: Vec<GossipKind>) -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    config.waggle = waggle;
    let (handle, mut events, _task) = verity_p2p::beacon::spawn(config).await.expect("a node");
    let address = wait_for(&mut events, |event| match event {
        BeaconEvent::NewListenAddr(address) => Some(address),
        _ => None,
    })
    .await;
    (handle, events, address)
}

/// Reads events until `select` yields, discarding everything else.
async fn wait_for<T>(
    events: &mut BeaconEvents,
    mut select: impl FnMut(BeaconEvent) -> Option<T>,
) -> T {
    timeout(STAGE_TIMEOUT, async {
        loop {
            let event = events.recv().await.expect("event stream closed");
            if let Some(found) = select(event) {
                return found;
            }
        }
    })
    .await
    .expect("timed out waiting for an event")
}

fn status(head_slot: u64) -> Status {
    Status {
        fork_digest: FORK_DIGEST,
        finalized_root: [0xaa; 32],
        finalized_epoch: 3,
        head_root: [0xbb; 32],
        head_slot: Slot(head_slot),
        earliest_available_slot: Slot(96),
    }
}

#[tokio::test]
async fn should_hold_the_beacon_handshake_over_tcp() {
    let (alice, mut alice_events, _) = node().await;
    let (bob, mut bob_events, bob_address) = node().await;

    alice.dial(bob_address).await.expect("a dial");
    let bob_id = wait_for(&mut alice_events, |event| match event {
        BeaconEvent::PeerConnected {
            peer,
            direction: Direction::Outbound,
        } => Some(peer),
        _ => None,
    })
    .await;
    assert_eq!(bob_id, bob.local_peer_id());

    // Status: Alice asks, Bob is handed the request and answers it himself.
    let asking = {
        let alice = alice.clone();
        tokio::spawn(async move { alice.request(bob_id, Request::Status(status(128))).await })
    };
    let (asker, received, channel) = wait_for(&mut bob_events, |event| match event {
        BeaconEvent::StatusRequest {
            peer,
            status,
            channel,
        } => Some((peer, status, channel)),
        _ => None,
    })
    .await;
    assert_eq!(asker, alice.local_peer_id());
    assert_eq!(received, status(128));
    bob.respond_status(channel, status(200))
        .await
        .expect("a response");
    assert_eq!(
        asking.await.expect("the asking task"),
        Ok(Response::Status(status(200)))
    );

    // Ping and MetaData are answered inside the service, with the configured metadata.
    assert_eq!(
        alice.request(bob_id, Request::Ping(7)).await,
        Ok(Response::Pong(MetaData::default().seq_number))
    );
    assert_eq!(
        alice.request(bob_id, Request::MetaData).await,
        Ok(Response::MetaData(MetaData::default()))
    );

    // Blocks: Bob is handed the request and answers with what his caller holds.
    let by_range = Request::BlocksByRange(BlocksByRangeRequest {
        start_slot: Slot(1),
        count: 1,
        step: 1,
    });
    let asking = {
        let (alice, request) = (alice.clone(), by_range.clone());
        tokio::spawn(async move { alice.request(bob_id, request).await })
    };
    let (received, channel) = wait_for(&mut bob_events, |event| match event {
        BeaconEvent::DataRequest {
            request, channel, ..
        } => Some((request, channel)),
        _ => None,
    })
    .await;
    assert_eq!(received, by_range);
    let served = Response::Chunks(vec![Chunk {
        fork_digest: FORK_DIGEST,
        payload: vec![0x5a; 40],
    }]);
    bob.respond(channel, served.clone())
        .await
        .expect("a response");
    assert_eq!(asking.await.expect("the asking task"), Ok(served));

    // By root is answered too, and a node that holds nothing answers with nothing.
    let by_root = Request::EnvelopesByRoot(vec![[7; 32]].try_into().expect("within the limit"));
    let asking = {
        let (alice, request) = (alice.clone(), by_root.clone());
        tokio::spawn(async move { alice.request(bob_id, request).await })
    };
    let (received, channel) = wait_for(&mut bob_events, |event| match event {
        BeaconEvent::DataRequest {
            request, channel, ..
        } => Some((request, channel)),
        _ => None,
    })
    .await;
    assert_eq!(received, by_root);
    bob.respond(channel, Response::Chunks(Vec::new()))
        .await
        .expect("a response");
    assert_eq!(
        asking.await.expect("the asking task"),
        Ok(Response::Chunks(Vec::new()))
    );

    // Goodbye has no response; it arrives on the other side as an event.
    let _ = alice
        .request(bob_id, Request::Goodbye(GOODBYE_CLIENT_SHUTDOWN))
        .await;
    let (leaver, reason) = wait_for(&mut bob_events, |event| match event {
        BeaconEvent::Goodbye { peer, reason } => Some((peer, reason)),
        _ => None,
    })
    .await;
    assert_eq!(leaver, alice.local_peer_id());
    assert_eq!(reason, GOODBYE_CLIENT_SHUTDOWN);
}

/// Each node subscribes at the other by opening a stream, and what it says to the other
/// travels on the stream the other opened — in both directions, in order.
#[tokio::test]
async fn should_carry_waggle_messages_between_two_subscribed_nodes() {
    let kind = GossipKind::AggregateAndProof;
    let (alice, mut alice_events, _) = node_on(vec![kind]).await;
    let (bob, mut bob_events, bob_address) = node_on(vec![kind]).await;
    alice.dial(bob_address).await.expect("a dial");

    let subscribed = |event| match event {
        BeaconEvent::WaggleSubscription {
            peer,
            subscribed: true,
            ..
        } => Some(peer),
        _ => None,
    };
    assert_eq!(
        wait_for(&mut alice_events, subscribed).await,
        bob.local_peer_id()
    );
    assert_eq!(
        wait_for(&mut bob_events, subscribed).await,
        alice.local_peer_id()
    );

    let said = |object: u8, pieces: Option<Vec<u8>>| ObjectPieces {
        object_id: vec![object; 48],
        metadata: Some(vec![object; 16]),
        pieces,
    };
    let heard = |event| match event {
        BeaconEvent::Waggle {
            source, message, ..
        } => Some((source, message)),
        _ => None,
    };
    for message in [said(1, None), said(2, Some(vec![7; 20_000]))] {
        alice
            .waggle(kind, bob.local_peer_id(), message.clone())
            .await
            .expect("a message");
        assert_eq!(
            wait_for(&mut bob_events, heard).await,
            (alice.local_peer_id(), message)
        );
    }
    bob.waggle(kind, alice.local_peer_id(), said(3, None))
        .await
        .expect("a message");
    assert_eq!(
        wait_for(&mut alice_events, heard).await,
        (bob.local_peer_id(), said(3, None))
    );
}
