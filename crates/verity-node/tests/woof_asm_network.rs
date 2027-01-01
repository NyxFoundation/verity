//! The assembled splitter through SSZ, Waggle, two TCP services, and reconstruction.
//! Signature/proof verification is outside this transport fixture.

use std::time::Duration;

use libssz::{SszDecode, SszEncode};
use libssz_types::SszList;
use tokio::time::timeout;
use verity_chain::beacon::validator::{AttesterDuty, single_vote};
use verity_chain::beacon::woof;
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, GossipKind, GossipTopic, ObjectPieces,
};
use verity_p2p::{Multiaddr, PeerId, identity};
use verity_types::beacon::{
    AggregateAndProof, AggregatePiece, AttestationData, AttestationProof, ProofChunk,
    ProofChunkMetadata, SignedAggregateAndProof, SignedAggregateHeader, XmssSignature,
};
use verity_types::{Slot, ValidatorIndex};

/// The aggregates' topic on a digest of no meaning.
const TOPIC: GossipTopic =
    GossipTopic::new(GossipKind::AggregateAndProof, [0x25, 0x4f, 0xa0, 0xbf]);

async fn next<T>(events: &mut BeaconEvents, select: impl Fn(BeaconEvent) -> Option<T>) -> T {
    timeout(Duration::from_secs(30), async {
        loop {
            let event = events.recv().await.expect("network task stopped");
            if let Some(value) = select(event) {
                return value;
            }
        }
    })
    .await
    .expect("network stage timed out")
}

async fn service() -> (BeaconHandle, BeaconEvents, Multiaddr) {
    let mut config = BeaconConfig::new(
        identity::Keypair::generate_secp256k1(),
        vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        TOPIC.fork_digest,
    );
    config.waggle = vec![TOPIC];
    let (handle, mut events, _task) = verity_p2p::beacon::spawn(config).await.unwrap();
    let address = next(&mut events, |event| match event {
        BeaconEvent::NewListenAddr(address) => Some(address),
        _ => None,
    })
    .await;
    (handle, events, address)
}

fn subscription(event: BeaconEvent) -> Option<PeerId> {
    match event {
        BeaconEvent::WaggleSubscription {
            peer,
            subscribed: true,
            ..
        } => Some(peer),
        _ => None,
    }
}

fn fixture(length: usize) -> SignedAggregateAndProof {
    let duty = AttesterDuty {
        validator_index: 7,
        committee_index: 0,
        position: 1,
        committee_len: 6,
        subnet: 0,
        aggregator: Some(0),
    };
    let data = AttestationData {
        slot: Slot(100),
        ..AttestationData::default()
    };
    let proof = (0..length).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: ValidatorIndex(7),
            aggregate: single_vote(&duty, data, [0; 96]),
            selection_proof: [0; 96],
            proof: Some(AttestationProof::try_from(proof).unwrap()),
        },
        signature: [0; 96],
        xmss_signature: Some(XmssSignature::default()),
    }
}

fn message(header: &SignedAggregateHeader, chunk: ProofChunk) -> ObjectPieces {
    let headers = if chunk.index == 0 {
        vec![header.clone()]
    } else {
        Vec::new()
    };
    let piece = AggregatePiece {
        signed_header: SszList::try_from(headers).unwrap(),
        chunk,
    };
    ObjectPieces {
        object_id: woof::id(&header.message).to_ssz(),
        metadata: Some(
            ProofChunkMetadata {
                have: u64::MAX,
                request: 0,
            }
            .to_ssz(),
        ),
        pieces: Some(piece.to_ssz()),
    }
}

async fn transfer(
    sender: &BeaconHandle,
    receiver: &BeaconHandle,
    events: &mut BeaconEvents,
    signed: &SignedAggregateAndProof,
) {
    let (header, chunks) = woof::split(signed).unwrap().unwrap();
    let id = woof::id(&header.message);
    let mut received = Vec::new();
    let mut received_header: Option<SignedAggregateHeader> = None;
    for chunk in chunks {
        sender
            .waggle(TOPIC, receiver.local_peer_id(), message(&header, chunk))
            .await
            .unwrap();
        let arrived = next(events, |event| match event {
            BeaconEvent::Waggle {
                source, message, ..
            } if source == sender.local_peer_id() => Some(message),
            _ => None,
        })
        .await;
        assert_eq!(arrived.object_id, id.to_ssz());
        let piece = AggregatePiece::from_ssz_bytes(arrived.pieces.as_ref().unwrap()).unwrap();
        if let Some(header) = piece.signed_header.first() {
            received_header = Some(header.clone());
        }
        assert_eq!(usize::from(piece.chunk.index), received.len());
        assert!(woof::is_valid_chunk(
            &piece.chunk,
            &header.message.proof_chunks_root
        ));
        received.push(piece.chunk);
    }
    let joined = woof::join(received_header.as_ref().unwrap(), received.iter()).unwrap();
    assert_eq!(joined, *signed);
}

#[tokio::test]
async fn should_reconstruct_asm_chunked_proofs_when_two_waggle_services_exchange_them() {
    let (alice, mut alice_events, _) = service().await;
    let (bob, mut bob_events, address) = service().await;
    alice.dial(address).await.unwrap();
    assert_eq!(
        next(&mut alice_events, subscription).await,
        bob.local_peer_id()
    );
    assert_eq!(
        next(&mut bob_events, subscription).await,
        alice.local_peer_id()
    );
    for length in [0, 65, 1 << 20] {
        let signed = fixture(length);
        transfer(&alice, &bob, &mut bob_events, &signed).await;
        transfer(&bob, &alice, &mut alice_events, &signed).await;
    }
}
