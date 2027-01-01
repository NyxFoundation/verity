//! Subscriptions and the two messages.

use futures::{StreamExt, TryStreamExt};

use super::*;

#[test]
fn should_wait_twice_as_long_each_time_until_a_stream_lasted() {
    let short = Duration::from_secs(1);
    let mut waits = vec![next_wait(Duration::ZERO, short)];
    for _ in 0..7 {
        waits.push(next_wait(waits[waits.len() - 1], short));
    }
    let millis: Vec<_> = waits.iter().map(Duration::as_millis).collect();
    let doubled = [500, 1000, 2000, 4000, 8000, 16_000, 32_000, 32_000];
    assert_eq!(millis, doubled);
    assert_eq!(next_wait(RENEW_AFTER_MAX, RENEW_AFTER_MAX), RENEW_AFTER);
}

#[tokio::test(start_paused = true)]
async fn should_give_a_subscription_up_when_it_was_quiet_for_three_and_a_half_slots() {
    let message = ObjectPieces {
        object_id: vec![1],
        metadata: None,
        pieces: None,
    };
    let mut frame = Vec::new();
    write_frame(&mut frame, &message.encode().unwrap())
        .await
        .unwrap();
    let slot = Duration::from_secs(12);
    // Five messages, one every second slot, and then nothing.
    let frames = futures::stream::repeat(frame)
        .take(5)
        .then(async |frame| {
            tokio::time::sleep(2 * slot).await;
            Ok::<_, io::Error>(frame)
        })
        .chain(futures::stream::pending());
    let stream = Box::pin(frames).into_async_read();
    let (events, mut heard) = mpsc::channel(8);
    let kind = GossipKind::AggregateAndProof;
    let started = Instant::now();
    read_pieces(stream, PeerId::random(), kind, events, QUIET).await;
    assert_eq!(
        started.elapsed().as_secs(),
        (5 * 2 * slot + QUIET).as_secs()
    );
    assert_eq!(std::iter::from_fn(|| heard.try_recv().ok()).count(), 5);
}

/// Encoding fails for want of memory at most, which passes like the other reasons a
/// subscription is not made.
#[tokio::test(start_paused = true)]
async fn should_try_again_when_a_subscription_cannot_be_encoded() {
    let control = libp2p_stream::Behaviour::new().new_control();
    let (events, _events) = mpsc::channel(1);
    let tries = Arc::<std::sync::atomic::AtomicUsize>::default();
    let count = Arc::clone(&tries);
    let encode = move || {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(io::Error::other("no memory"))
    };
    let kind = GossipKind::AggregateAndProof;
    let subscribing = subscribe(control, PeerId::random(), kind, encode, events);
    let ended = tokio::time::timeout(Duration::from_secs(10), subscribing).await;
    assert!(ended.is_err(), "gave up");
    // After 0.5, 1, 2 and 4 seconds at the soonest, and twice that at the latest.
    let tries = tries.load(std::sync::atomic::Ordering::Relaxed);
    assert!((3..=5).contains(&tries), "tried {tries} times in 10 s");
}

#[tokio::test]
async fn should_replace_the_subscription_at_a_peer_when_it_is_made_again() {
    let control = libp2p_stream::Behaviour::new().new_control();
    let (events, _events) = mpsc::channel(1);
    let (control_events, _control_events) = mpsc::unbounded_channel();
    let kinds = vec![GossipKind::AggregateAndProof];
    let mut waggle = Waggle::new(control, kinds, [1; 4], events, control_events).unwrap();
    let peer = PeerId::random();
    waggle.open(peer);
    let former = waggle.opened[&peer][0].clone();
    waggle.open(peer);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !former.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the former subscription goes on");
    assert_eq!(waggle.opened[&peer].len(), 1);
    assert!(!waggle.opened[&peer][0].is_finished());
}

#[test]
fn should_encode_the_two_messages_as_the_schema_numbers_their_fields() {
    // message TopicSubscription { required bytes topicID = 1; }
    assert_eq!(encode_subscription(b"ab").unwrap(), [0x0a, 2, b'a', b'b']);
    // message ObjectPieces { bytes objectID = 2; piecesMetadata = 3; pieces = 4; }
    let message = ObjectPieces {
        object_id: vec![7],
        metadata: Some(vec![8, 9]),
        pieces: None,
    };
    assert_eq!(message.encode().unwrap(), [0x12, 1, 7, 0x1a, 2, 8, 9]);
}

#[test]
fn should_round_trip_a_message_with_its_pieces_compressed_on_the_wire() {
    let message = ObjectPieces {
        object_id: vec![1; 48],
        metadata: Some(vec![2; 16]),
        pieces: Some(vec![3; 4000]),
    };
    let encoded = message.encode().unwrap();
    assert!(encoded.len() < 4000);
    assert_eq!(ObjectPieces::decode(&encoded).unwrap(), message);
    assert_eq!(
        decode_subscription(&encode_subscription(b"/eth2/x").unwrap()).unwrap(),
        b"/eth2/x"
    );
}

#[test]
fn should_refuse_a_message_that_is_malformed_or_declares_too_long_a_piece() {
    // No object ID; a field that runs past the end; a varint field.
    assert!(ObjectPieces::decode(&[0x1a, 1, 0]).is_err());
    assert!(ObjectPieces::decode(&[0x12, 5, 0]).is_err());
    assert!(ObjectPieces::decode(&[0x10, 1]).is_err());
    let mut long = Vec::new();
    put(&mut long, OBJECT_ID, &[0]);
    put(
        &mut long,
        PIECES,
        &compress_block(&vec![0; MAX_PIECE_LENGTH + 1]),
    );
    assert!(ObjectPieces::decode(&long).is_err());
}

#[tokio::test]
async fn should_frame_a_message_with_its_length_as_a_varint() {
    let mut wire = Vec::new();
    write_frame(&mut wire, &[5; 300]).await.unwrap();
    assert_eq!(&wire[..2], [0xac, 0x02]);
    assert_eq!(read_frame(&mut &wire[..]).await.unwrap(), vec![5; 300]);
    let mut too_long = Vec::new();
    write_varint(&mut too_long, MAX_MESSAGE_LENGTH as u64 + 1);
    assert!(read_frame(&mut &too_long[..]).await.is_err());
}
