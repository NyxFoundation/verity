//! Moving between gossip topics while peers are connected, as a beacon node does around a
//! change of fork digest: on both digests' topics for a while, and nothing missed on
//! either when it joins the one set and leaves the other.

use std::time::Duration;

use tokio::time::{sleep, timeout};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, GossipKind, GossipTopic, MetaData,
    Request, Response,
};
use verity_p2p::{Multiaddr, PublishError, identity};

const FORMER: [u8; 4] = [1; 4];
const NEXT: [u8; 4] = [2; 4];
const STAGE: Duration = Duration::from_secs(20);

const fn block(digest: [u8; 4]) -> GossipTopic {
    GossipTopic::new(GossipKind::BeaconBlock, digest)
}

fn topics(digests: &[[u8; 4]]) -> Vec<GossipTopic> {
    digests
        .iter()
        .flat_map(|digest| GossipKind::ALL.map(|kind| GossipTopic::new(kind, *digest)))
        .collect()
}

async fn node() -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")],
        FORMER,
    );
    let (handle, mut events, _) = verity_p2p::beacon::spawn(config).await.expect("a node");
    loop {
        if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
            return (handle, events, address);
        }
    }
}

/// Publishes `payload` once somebody is on `topic`.
async fn publish(from: &BeaconHandle, topic: GossipTopic, payload: Vec<u8>) {
    timeout(STAGE, async {
        while let Err(error) = from.publish(topic, payload.clone()).await {
            assert_eq!(error, PublishError::InsufficientPeers);
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("somebody joins the topic");
}

/// The next gossip message, its topic and payload.
async fn heard(events: &mut BeaconEvents) -> (GossipTopic, Vec<u8>) {
    timeout(STAGE, async {
        loop {
            let event = events.recv().await.expect("the node runs");
            if let BeaconEvent::Gossip { topic, payload, .. } = event {
                return (topic, payload);
            }
        }
    })
    .await
    .expect("the message arrives")
}

#[tokio::test]
async fn should_miss_nothing_on_either_digest_while_it_moves_between_them() {
    let (alice, _alice_events, address) = node().await;
    let (bob, mut bob_events, _) = node().await;
    bob.dial(address).await.expect("a dial");
    publish(&alice, block(FORMER), vec![0]).await;
    assert_eq!(heard(&mut bob_events).await, (block(FORMER), vec![0]));

    // Ahead of the change both join the next topics, and are still on the former ones.
    let both = topics(&[FORMER, NEXT]);
    for node in [&alice, &bob] {
        node.rejoin(FORMER, both.clone(), Vec::new(), MetaData::default())
            .await
            .expect("the node runs");
    }
    publish(&alice, block(NEXT), vec![1]).await;
    assert_eq!(heard(&mut bob_events).await, (block(NEXT), vec![1]));
    publish(&alice, block(FORMER), vec![2]).await;
    assert_eq!(heard(&mut bob_events).await, (block(FORMER), vec![2]));

    // Bob leaves the former ones. What was published on the next ones at that very moment
    // arrives, so they were not joined anew.
    let metadata = MetaData {
        seq_number: 7,
        ..MetaData::default()
    };
    bob.rejoin(NEXT, topics(&[NEXT]), Vec::new(), metadata.clone())
        .await
        .expect("the node runs");
    for byte in 3..20 {
        alice
            .publish(block(NEXT), vec![byte])
            .await
            .expect("bob is on the topic all along");
    }
    for byte in 3..20 {
        assert_eq!(heard(&mut bob_events).await, (block(NEXT), vec![byte]));
    }
    // Joined anew they would be without a mesh until the back-off of leaving is over.
    sleep(Duration::from_secs(3)).await;
    assert_eq!(bob.counters().mesh_peers(), 1);
    assert_eq!(
        alice.request(bob.local_peer_id(), Request::MetaData).await,
        Ok(Response::MetaData(metadata))
    );
    // And the former ones are left: nobody is on them any more.
    timeout(STAGE, async {
        let mut byte = 20;
        while alice.publish(block(FORMER), vec![byte]).await.is_ok() {
            byte += 1;
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("bob leaves the former topics");
}
