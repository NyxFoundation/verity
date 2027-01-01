//! Real beacon services on localhost: the handshake a beacon client expects, gossip and Waggle.
//!
//! The lean sibling of this test (`two_nodes.rs`) covers the lean wire. This one covers
//! what is different on a beacon network: both transports, TCP being the one containerized
//! devnets publish; the four control protocols — `Status`, `Ping`, `MetaData`, `Goodbye` —
//! whose exact shapes decide whether a peer such as Lighthouse keeps the connection; gossip
//! that is relayed on the caller's verdict; and Waggle. Like its sibling it drives the
//! public service API only.

use std::time::Duration;

use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, BlocksByRangeRequest, Chunk,
    GOODBYE_CLIENT_SHUTDOWN, GossipKind, GossipTopic, MetaData, ObjectPieces, Request, Response,
    Status,
};
use verity_p2p::{Direction, Multiaddr, PeerId, PublishError, identity};
use verity_types::Slot;

const FORK_DIGEST: [u8; 4] = [0x25, 0x4f, 0xa0, 0xbf];

/// Generous per-stage deadline; a local handshake is fast, but CI machines are not.
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

/// A node on every topic of the fork, as one that keeps every data column is.
async fn node(listen: &str) -> (BeaconHandle, BeaconEvents, Multiaddr) {
    node_on(listen, Vec::new()).await
}

/// The same node, which also joins `waggle` over Waggle.
async fn node_on(
    listen: &str,
    waggle: Vec<GossipTopic>,
) -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec![listen.parse().expect("multiaddr")],
        FORK_DIGEST,
    );
    config.topics.extend(
        (0..64)
            .map(GossipKind::Attestation)
            .chain((0..4).map(GossipKind::SyncCommittee))
            .chain((0..128).map(GossipKind::DataColumnSidecar))
            .map(|kind| GossipTopic::new(kind, FORK_DIGEST)),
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

/// Waits until the peer has said which client it is, and returns both.
async fn identified(events: &mut BeaconEvents) -> (PeerId, String) {
    wait_for(events, |event| match event {
        BeaconEvent::PeerIdentified { peer, agent } => Some((peer, agent)),
        _ => None,
    })
    .await
}

async fn received(events: &mut BeaconEvents) -> BeaconEvent {
    wait_for(events, |event| {
        matches!(event, BeaconEvent::Gossip { .. }).then_some(event)
    })
    .await
}

/// Alice and Carol know only Bob, so what Alice publishes reaches Carol exactly when Bob's
/// verdict forwards it.
async fn relay_gossip_on_the_verdict(listen: &str) {
    let (alice, mut alice_events, _) = node(listen).await;
    let (bob, mut bob_events, bob_address) = node(listen).await;
    let (carol, mut carol_events, _) = node(listen).await;
    let agent = format!("verity/{}", env!("CARGO_PKG_VERSION"));
    for (dialer, events) in [(&alice, &mut alice_events), (&carol, &mut carol_events)] {
        dialer.dial(bob_address.clone()).await.expect("a dial");
        assert_eq!(
            identified(events).await,
            (bob.local_peer_id(), agent.clone())
        );
    }

    let column = GossipTopic::new(GossipKind::DataColumnSidecar(127), FORK_DIGEST);
    // Bob forwards to his mesh alone, so both have to be in it before anything is sent.
    timeout(STAGE_TIMEOUT, async {
        while bob.counters().mesh_peers() < 2 {
            sleep(Duration::from_millis(100)).await;
        }
        for payload in [vec![1; 64], vec![2; 2048]] {
            while let Err(error) = alice.publish(column, payload.clone()).await {
                assert_eq!(error, PublishError::InsufficientPeers);
                sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("the mesh never formed");

    // Bob refuses the first message and accepts the second: Carol hears only the second.
    for _ in 0..2 {
        let BeaconEvent::Gossip {
            source,
            id,
            payload,
            ..
        } = received(&mut bob_events).await
        else {
            unreachable!("only gossip is selected");
        };
        assert_eq!(source, alice.local_peer_id());
        bob.report(id, source, payload.len() == 2048)
            .await
            .expect("a report");
    }
    let BeaconEvent::Gossip {
        topic,
        source,
        payload,
        ..
    } = received(&mut carol_events).await
    else {
        unreachable!("only gossip is selected");
    };
    assert_eq!((topic, source), (column, bob.local_peer_id()));
    assert_eq!(payload, vec![2; 2048]);
}

#[tokio::test]
async fn should_relay_gossip_between_nodes_on_every_topic_over_tcp() {
    relay_gossip_on_the_verdict(TCP).await;
}

#[tokio::test]
async fn should_relay_gossip_between_nodes_on_every_topic_over_quic() {
    relay_gossip_on_the_verdict(QUIC).await;
}

#[tokio::test]
async fn should_hold_the_beacon_handshake_over_tcp() {
    hold_the_beacon_handshake(TCP).await;
}

#[tokio::test]
async fn should_hold_the_beacon_handshake_over_quic() {
    hold_the_beacon_handshake(QUIC).await;
}

async fn hold_the_beacon_handshake(listen: &str) {
    let (alice, mut alice_events, _) = node(listen).await;
    let (bob, mut bob_events, bob_address) = node(listen).await;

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
async fn carry_waggle_messages(listen: &str) {
    let topic = GossipTopic::new(GossipKind::AggregateAndProof, FORK_DIGEST);
    let (alice, mut alice_events, _) = node_on(listen, vec![topic]).await;
    let (bob, mut bob_events, bob_address) = node_on(listen, vec![topic]).await;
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
            .waggle(topic, bob.local_peer_id(), message.clone())
            .await
            .expect("a message");
        assert_eq!(
            wait_for(&mut bob_events, heard).await,
            (alice.local_peer_id(), message)
        );
    }
    bob.waggle(topic, alice.local_peer_id(), said(3, None))
        .await
        .expect("a message");
    assert_eq!(
        wait_for(&mut alice_events, heard).await,
        (bob.local_peer_id(), said(3, None))
    );
}

#[tokio::test]
async fn should_carry_waggle_messages_between_two_subscribed_nodes_over_tcp() {
    carry_waggle_messages(TCP).await;
}

#[tokio::test]
async fn should_carry_waggle_messages_between_two_subscribed_nodes_over_quic() {
    carry_waggle_messages(QUIC).await;
}
