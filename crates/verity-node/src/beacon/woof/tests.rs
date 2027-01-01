//! The tracker by itself: what it says to whom.

use verity_chain::beacon::validator::{AttesterDuty, single_vote};
use verity_types::ValidatorIndex;
use verity_types::beacon::{AggregateAndProof, AttestationData, AttestationProof, XmssSignature};

use super::*;

type Split = (
    SignedAggregateAndProof,
    AggregateId,
    SignedAggregateHeader,
    Vec<ProofChunk>,
);

/// An aggregate of slot 100 with a proof of `len` bytes, whole and split.
fn aggregate(len: usize) -> Split {
    aggregate_of(Slot(100), len)
}

fn aggregate_of(slot: Slot, len: usize) -> Split {
    let proof: Vec<u8> = (0..len).map(|byte| (byte % 251) as u8).collect();
    let duty = AttesterDuty {
        validator_index: 7,
        committee_index: 0,
        position: 1,
        committee_len: 6,
        subnet: 0,
        aggregator: Some(0),
    };
    let data = AttestationData {
        slot,
        ..AttestationData::default()
    };
    let signed = SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: ValidatorIndex(7),
            aggregate: single_vote(&duty, data, [0; 96]),
            selection_proof: [0; 96],
            proof: Some(AttestationProof::try_from(proof).unwrap()),
        },
        signature: [0; 96],
        xmss_signature: Some(XmssSignature::default()),
    };
    let (header, chunks) = woof::split(&signed).unwrap().unwrap();
    (signed, woof::id(&header.message), header, chunks)
}

/// The digest of every slot for a tracker that knows no schedule.
const DIGEST: ForkDigest = [0; 4];

fn peer() -> PeerId {
    PeerId::random()
}

fn decode(message: &ObjectPieces) -> (ProofChunkMetadata, Option<AggregatePiece>) {
    (
        ProofChunkMetadata::from_ssz_bytes(message.metadata.as_ref().unwrap()).unwrap(),
        message
            .pieces
            .as_ref()
            .map(|piece| AggregatePiece::from_ssz_bytes(piece).unwrap()),
    )
}

#[test]
fn should_push_each_chunk_of_its_own_aggregate_to_two_peers_with_the_header_once() {
    let (signed, id, header, _) = aggregate(6400);
    let mut tracker = Tracker::default();
    let peers = [peer(), peer(), peer()];
    for peer in peers {
        tracker.subscription(DIGEST, peer, true);
    }
    let out = tracker.broadcast(&signed);
    assert_eq!(out.len(), TOTAL_PROOF_CHUNKS * PUSH_PEERS);
    for peer in peers {
        let mine: Vec<_> = out.iter().filter(|(to, ..)| *to == peer).collect();
        assert!(mine.len() >= TOTAL_PROOF_CHUNKS * PUSH_PEERS / 3);
        for (position, (_, message, _)) in mine.iter().enumerate() {
            assert_eq!(message.object_id, id.to_ssz());
            let (metadata, piece) = decode(message);
            assert_eq!(
                metadata,
                ProofChunkMetadata {
                    have: ALL,
                    request: 0
                }
            );
            let piece = piece.unwrap();
            // Only the first chunk a peer gets carries the header.
            assert_eq!(piece.signed_header.len(), usize::from(position == 0));
            assert!(woof::is_valid_chunk(
                &piece.chunk,
                &header.message.proof_chunks_root
            ));
        }
    }
    // Everyone was told the whole `have` with a chunk: no round has more to say.
    assert!(tracker.tick(Instant::now(), id.slot).is_empty());
}

#[test]
fn should_serve_a_requested_chunk_once_and_with_the_header_to_a_peer_that_lacks_it() {
    let (signed, id, _, _) = aggregate(6400);
    let mut tracker = Tracker::default();
    tracker.broadcast(&signed);
    let asker = peer();
    tracker.subscription(DIGEST, asker, true);
    let ask = |request| Some(ProofChunkMetadata { have: 0, request });
    let now = Instant::now();
    let (out, _) = tracker.on_message(asker, &id, ask(1 << 5), None, None, now);
    assert_eq!(out.len(), 1);
    let piece = decode(&out[0].1).1.unwrap();
    assert_eq!((piece.chunk.index, piece.signed_header.len()), (5, 1));
    // The same chunk again is not sent; another comes without the header.
    let (out, _) = tracker.on_message(asker, &id, ask(1 << 5 | 1 << 6), None, None, now);
    assert_eq!(out.len(), 1);
    let piece = decode(&out[0].1).1.unwrap();
    assert_eq!((piece.chunk.index, piece.signed_header.len()), (6, 0));
}

#[test]
fn should_fetch_an_announced_aggregate_one_request_a_peer_at_a_time_until_whole() {
    let (signed, id, header, chunks) = aggregate(200_000);
    let mut tracker = Tracker::default();
    let (first, second) = (peer(), peer());
    tracker.subscription(DIGEST, first, true);
    tracker.subscription(DIGEST, second, true);
    let now = Instant::now();
    assert!(tracker.track(&id, id.slot));
    let announce = Some(ProofChunkMetadata {
        have: ALL,
        request: 0,
    });

    // An announcement of an aggregate the node holds nothing of: one request, with
    // an empty `have`.
    let (out, _) = tracker.on_message(first, &id, announce, None, None, now);
    assert_eq!(out.len(), 1);
    let (metadata, _) = decode(&out[0].1);
    assert_eq!((metadata.have, metadata.request.count_ones()), (0, 1));
    // A second announcer is asked for another chunk, and the first not again.
    let (out, _) = tracker.on_message(second, &id, announce, None, None, now);
    assert_eq!(out.len(), 1);
    assert_ne!(decode(&out[0].1).0.request, metadata.request);

    // Each chunk that arrives frees its peer for the next request.
    let mut asked = vec![
        (first, metadata.request),
        (second, decode(&out[0].1).0.request),
    ];
    let mut complete = None;
    let mut carried = Some(header);
    while let Some((from, request)) = asked.pop() {
        let chunk = chunks[request.trailing_zeros() as usize].clone();
        let (out, done) = tracker.on_message(from, &id, None, Some(chunk), carried.take(), now);
        complete = complete.or(done);
        for (to, message, _) in out {
            let (metadata, piece) = decode(&message);
            assert!(piece.is_none());
            assert_eq!(metadata.request.count_ones(), 1);
            assert_eq!(metadata.request & metadata.have, 0);
            asked.push((to, metadata.request));
        }
    }
    assert_eq!(complete, Some(signed));
    // Whole: nothing more is asked.
    assert!(tracker.tick(now, id.slot).is_empty());
}

/// A peer that is not subscribed can still send, on the stream the node subscribed
/// with, but there is no stream to answer it on.
#[test]
fn should_ask_the_subscribed_peer_at_once_when_another_that_is_not_has_the_chunk_too() {
    let (_, id, header, chunks) = aggregate(6400);
    let mut tracker = Tracker::default();
    let (subscribed, silent) = (peer(), peer());
    tracker.subscription(DIGEST, subscribed, true);
    let now = Instant::now();
    assert!(tracker.track(&id, id.slot));
    let holds = |have| Some(ProofChunkMetadata { have, request: 0 });
    let first = Some(chunks[0].clone());
    let (out, _) = tracker.on_message(silent, &id, holds(0b11), first, Some(header), now);
    assert!(out.is_empty(), "nobody can be asked yet");
    let (out, _) = tracker.on_message(subscribed, &id, holds(0b11), None, None, now);
    assert_eq!(out.len(), 1);
    assert_eq!(
        (out[0].0, decode(&out[0].1).0.request),
        (subscribed, 0b10),
        "the one that can answer, without waiting for the other"
    );
}

/// Nothing counts as sent to a peer before it is subscribed.
#[test]
fn should_serve_a_peer_in_full_once_it_subscribes() {
    let (signed, id, _, _) = aggregate(6400);
    let mut tracker = Tracker::default();
    tracker.broadcast(&signed);
    let (asker, now) = (peer(), Instant::now());
    let ask = Some(ProofChunkMetadata {
        have: 0,
        request: 1 << 5,
    });
    let (out, _) = tracker.on_message(asker, &id, ask, None, None, now);
    assert!(out.is_empty(), "there is no stream to send on");
    tracker.subscription(DIGEST, asker, true);
    assert_eq!(tracker.tick(now, id.slot).len(), 1, "told what is held");
    let (out, _) = tracker.on_message(asker, &id, ask, None, None, now);
    let piece = decode(&out[0].1).1.unwrap();
    assert_eq!((piece.chunk.index, piece.signed_header.len()), (5, 1));
}

#[test]
fn should_ignore_a_chunk_without_a_header_and_one_that_does_not_verify() {
    let (_, id, header, chunks) = aggregate(6400);
    let mut tracker = Tracker::default();
    let from = peer();
    let now = Instant::now();
    assert!(tracker.track(&id, id.slot));
    tracker.on_message(from, &id, None, Some(chunks[0].clone()), None, now);
    assert!(!tracker.holds_header(&id));
    let mut wrong = chunks[1].clone();
    wrong.index = 2;
    tracker.on_message(from, &id, None, Some(wrong), Some(header.clone()), now);
    assert!(!tracker.holds_header(&id));
    tracker.on_message(from, &id, None, Some(chunks[1].clone()), Some(header), now);
    assert!(tracker.holds_header(&id));
    assert_eq!(tracker.aggregates[&id].have(), 1 << 1);
}

#[test]
fn should_announce_to_six_peers_a_round_and_request_again_after_the_timeout() {
    let (_, id, header, chunks) = aggregate(6400);
    let mut tracker = Tracker::default();
    let peers: Vec<_> = (0..8).map(|_| peer()).collect();
    for peer in &peers {
        tracker.subscription(DIGEST, *peer, true);
    }
    let now = Instant::now();
    assert!(tracker.track(&id, id.slot));
    let offer = Some(ProofChunkMetadata {
        have: 0b11,
        request: 0,
    });
    let (out, _) = tracker.on_message(
        peers[0],
        &id,
        offer,
        Some(chunks[0].clone()),
        Some(header),
        now,
    );
    // Chunk 1 is requested from the peer that offered it.
    assert_eq!(
        decode(&out[0].1).0,
        ProofChunkMetadata {
            have: 1,
            request: 0b10
        }
    );

    // The other seven are told in two rounds; the first peer was told with the request.
    assert_eq!(tracker.tick(now, id.slot).len(), ANNOUNCE_PEERS);
    assert_eq!(tracker.tick(now, id.slot).len(), 1);
    assert!(tracker.tick(now, id.slot).is_empty());

    // Unanswered, the request is made again once it timed out.
    let out = tracker.tick(now + REQUEST_TIMEOUT, id.slot);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].0, decode(&out[0].1).0.request), (peers[0], 0b10));
}

#[test]
fn should_track_within_the_window_one_aggregate_per_slot_and_aggregator() {
    let (_, id, header, chunks) = aggregate(6400);
    let mut tracker = Tracker::default();
    assert!(!tracker.track(&id, Slot(id.slot.0 - 1)));
    assert!(!tracker.track(&id, Slot(id.slot.0 + TRACKED_SLOTS + 1)));
    assert!(tracker.track(&id, Slot(id.slot.0 + TRACKED_SLOTS)));

    // Until a header is held another aggregate of the same aggregator is tracked too.
    let rival = AggregateId {
        header_root: [9; 32],
        ..id
    };
    assert!(tracker.track(&rival, id.slot));
    tracker.aggregates.remove(&rival);
    tracker.on_message(
        peer(),
        &id,
        None,
        Some(chunks[0].clone()),
        Some(header),
        Instant::now(),
    );
    assert!(!tracker.track(&rival, id.slot));

    // Past the window the state is dropped.
    tracker.tick(Instant::now(), Slot(id.slot.0 + TRACKED_SLOTS + 1));
    assert!(tracker.aggregates.is_empty());
}

/// The digest changes with slot 96 and the aggregates of slot 95 are still tracked after
/// it. Each is a matter of the topic of its own slot.
#[test]
fn should_disseminate_an_aggregate_on_the_topic_of_its_slots_digest_when_that_changed() {
    let (old, new) = ([1; 4], [2; 4]);
    let mut tracker = Tracker {
        digests: ForkDigests::of([(0, old), (3, new)]),
        ..Tracker::default()
    };
    let (on_old, on_both, on_new) = (peer(), peer(), peer());
    for (digest, peer) in [(old, on_old), (old, on_both), (new, on_both), (new, on_new)] {
        tracker.subscription(digest, peer, true);
    }
    for (slot, digest, mut expected) in [
        (Slot(95), old, [on_old, on_both]),
        (Slot(96), new, [on_both, on_new]),
    ] {
        let (signed, id, _, _) = aggregate_of(slot, 6400);
        let out = tracker.broadcast(&signed);
        assert!(out.iter().all(|(.., topic)| *topic == digest), "{slot:?}");
        let mut reached: Vec<_> = out.iter().map(|(to, ..)| *to).collect();
        reached.sort_unstable();
        reached.dedup();
        expected.sort_unstable();
        assert_eq!(reached, expected, "{slot:?}");

        // A peer on another topic is not answered.
        let ask = Some(ProofChunkMetadata {
            have: 0,
            request: ALL,
        });
        let stranger = if digest == old { on_new } else { on_old };
        let (out, _) = tracker.on_message(stranger, &id, ask, None, None, Instant::now());
        assert!(out.is_empty(), "{slot:?}");
    }

    // Leaving the old topic does not touch what is known of the peer on the new one.
    tracker.subscription(old, on_both, false);
    let knows = |tracker: &Tracker, slot| {
        let mut of_slot = tracker.aggregates.iter().filter(|(id, _)| id.slot == slot);
        of_slot.any(|(_, aggregate)| aggregate.peers.contains_key(&on_both))
    };
    assert!(!knows(&tracker, Slot(95)));
    assert!(knows(&tracker, Slot(96)));
}

#[test]
fn should_ask_for_a_heard_aggregate_on_the_topic_of_its_slots_digest() {
    let (_, id, _, _) = aggregate_of(Slot(40), 6400);
    let (before, after) = ([1; 4], [2; 4]);
    let mut tracker = Tracker {
        digests: ForkDigests::of([(0, before), (1, after)]),
        ..Tracker::default()
    };
    let (former, next) = (peer(), peer());
    tracker.subscription(before, former, true);
    tracker.subscription(after, next, true);
    assert!(tracker.track(&id, id.slot));
    // Both announce it; only the one on the topic of slot 40 is asked.
    let all = ProofChunkMetadata {
        have: ALL,
        request: 0,
    };
    let now = Instant::now();
    let asked: Vec<PeerId> = [former, next]
        .into_iter()
        .flat_map(|peer| tracker.on_message(peer, &id, Some(all), None, None, now).0)
        .filter(|(_, message, _)| decode(message).0.request != 0)
        .map(|(to, ..)| to)
        .collect();
    assert_eq!(asked, [next]);
}
