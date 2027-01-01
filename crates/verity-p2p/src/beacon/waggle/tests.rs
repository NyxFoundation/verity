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

/// The topic of the digest `[1; 4]`.
const TOPIC: GossipTopic = GossipTopic::new(GossipKind::AggregateAndProof, [1; 4]);

/// What a subscription to [`TOPIC`] sees while `digest` is in force.
fn in_force(digest: ForkDigest) -> (watch::Sender<ForkDigest>, InForce) {
    let (sender, now) = watch::channel(digest);
    let digest = TOPIC.fork_digest;
    (sender, InForce { now, digest })
}

/// Ahead of its digest and after it nothing comes on a topic.
#[tokio::test(start_paused = true)]
async fn should_mind_silence_only_while_the_digest_is_in_force() {
    let (digest, in_force) = in_force([0; 4]);
    let silent = futures::stream::pending::<io::Result<Vec<u8>>>().into_async_read();
    let (events, _heard) = mpsc::channel(1);
    let reading = read_pieces(silent, PeerId::random(), TOPIC, events, Some(in_force));
    let mut reading = Box::pin(reading);
    let epoch = Duration::from_secs(384);
    let mut goes_on = async |time| tokio::time::timeout(time, &mut reading).await.is_err();
    assert!(goes_on(epoch).await, "ahead of the digest");
    digest.send_replace([1; 4]);
    assert!(
        goes_on(QUIET - Duration::from_secs(1)).await,
        "not for long"
    );
    digest.send_replace([2; 4]);
    assert!(goes_on(2 * epoch).await, "after the digest");
    digest.send_replace([1; 4]);
    assert!(!goes_on(QUIET + Duration::from_secs(1)).await, "in force");
}

/// A topic that is not in force is tried once. When it comes into force it is tried at
/// once, however long the waits would have grown.
#[tokio::test(start_paused = true)]
async fn should_insist_on_the_topic_of_the_digest_in_force_alone() {
    let (digest, in_force) = in_force([0; 4]);
    let control = libp2p_stream::Behaviour::new().new_control();
    let (events, _events) = mpsc::channel(1);
    let tries = Arc::<std::sync::atomic::AtomicUsize>::default();
    let count = Arc::clone(&tries);
    let encode = move || {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(io::Error::other("no memory"))
    };
    tokio::spawn(subscribe(
        control,
        PeerId::random(),
        TOPIC,
        encode,
        events,
        in_force,
    ));
    let tried = || tries.load(std::sync::atomic::Ordering::Relaxed);
    let epoch = Duration::from_secs(384);
    tokio::time::sleep(epoch).await;
    assert_eq!(tried(), 1, "ahead of the digest");
    digest.send_replace([1; 4]);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(tried(), 2, "as it comes into force");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!((5..=7).contains(&tried()), "tried {} times", tried());
    digest.send_replace([2; 4]);
    let last = tried();
    tokio::time::sleep(2 * epoch).await;
    assert_eq!(tried(), last, "after the digest");
}

/// Takes a stream for one `peer` opened for [`TOPIC`], and has the node leave the topic.
fn left_behind(
    waggle: &Waggle,
    peer: PeerId,
    number: u64,
) -> mpsc::UnboundedReceiver<ObjectPieces> {
    let (sender, messages) = mpsc::unbounded_channel();
    {
        let mut subscribers = held(&waggle.subscribers);
        subscribers.topics = vec![TOPIC];
        subscribers.joined.insert((peer, TOPIC), (number, sender));
    }
    waggle.leave(&[]);
    messages
}

/// A stream is held while there is somebody to write on it.
fn is_held(messages: &mpsc::UnboundedReceiver<ObjectPieces>) -> bool {
    !messages.is_closed()
}

fn waggle() -> Waggle {
    let control = libp2p_stream::Behaviour::new().new_control();
    let (events, _) = mpsc::channel(1);
    let (control_events, _) = mpsc::unbounded_channel();
    Waggle::new(
        control,
        vec![TOPIC],
        TOPIC.fork_digest,
        events,
        control_events,
    )
    .unwrap()
}

#[test]
fn should_let_go_of_a_peers_old_stream_when_the_peer_has_disconnected() {
    let mut waggle = waggle();
    let (peer, other) = (PeerId::random(), PeerId::random());
    let gone = left_behind(&waggle, peer, 1);
    let stays = left_behind(&waggle, other, 2);
    assert!(is_held(&gone));
    waggle.disconnected(&peer);
    assert!(!is_held(&gone));
    assert!(is_held(&stays));
}

#[test]
fn should_let_go_of_an_old_stream_when_it_has_ended_and_not_of_the_one_after_it() {
    let waggle = waggle();
    let peer = PeerId::random();
    let messages = left_behind(&waggle, peer, 2);
    let mut subscribers = held(&waggle.subscribers);
    assert!(!subscribers.ended(peer, TOPIC, 1), "an earlier stream");
    assert!(is_held(&messages));
    assert!(!subscribers.ended(peer, TOPIC, 2), "no subscription ends");
    assert!(!is_held(&messages));
}

#[test]
fn should_hold_one_old_stream_for_a_peer_however_often_the_node_moves() {
    let waggle = waggle();
    let peer = PeerId::random();
    let first = left_behind(&waggle, peer, 1);
    let second = left_behind(&waggle, peer, 2);
    assert!(!is_held(&first));
    assert!(is_held(&second));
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
    let (_digest, in_force) = in_force([1; 4]);
    let started = Instant::now();
    read_pieces(stream, PeerId::random(), TOPIC, events, Some(in_force)).await;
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
    let (_digest, in_force) = in_force(TOPIC.fork_digest);
    let subscribing = subscribe(control, PeerId::random(), TOPIC, encode, events, in_force);
    let ended = tokio::time::timeout(Duration::from_secs(10), subscribing).await;
    assert!(ended.is_err(), "gave up");
    // After 0.5, 1, 2 and 4 seconds at the soonest, and twice that at the latest.
    let tries = tries.load(std::sync::atomic::Ordering::Relaxed);
    assert!((3..=5).contains(&tries), "tried {tries} times in 10 s");
}

#[tokio::test]
async fn should_replace_the_subscription_at_a_peer_when_it_is_made_again() {
    let mut waggle = waggle();
    let peer = PeerId::random();
    waggle.open(peer);
    let former = waggle.opened[&peer][0].1.clone();
    waggle.open(peer);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !former.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the former subscription goes on");
    assert_eq!(waggle.opened[&peer].len(), 1);
    assert!(!waggle.opened[&peer][0].1.is_finished());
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
