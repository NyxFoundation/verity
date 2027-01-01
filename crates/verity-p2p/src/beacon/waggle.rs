//! Waggle (`/waggle/1.0`): the publish-subscribe protocol for objects peers reconstruct
//! from pieces, as far as a transport goes.
//!
//! # What belongs here
//!
//! The streams, the framing and the two protobuf messages. Waggle leaves the meaning of
//! an object ID, of piece metadata and of pieces to the application, and neither validates
//! nor forwards by itself; so does this module. A received `ObjectPieces` leaves as
//! [`BeaconEvent::Waggle`] and the caller decides, message by message and peer by peer,
//! what to send ([`BeaconHandle::waggle`](super::BeaconHandle::waggle)). Nothing is cached
//! here.
//!
//! One thing is not opaque: the topic is a beacon topic of this fork
//! (`/eth2/{fork_digest}/{name}/ssz_snappy`), and `pieces` is Snappy block compressed on
//! the wire as EIP-8529 has it — it crosses this crate's API uncompressed, as a gossip
//! payload does.
//!
//! # Which end writes
//!
//! The draft says a peer subscribes by opening a stream that names the topic, and not
//! which end then writes `ObjectPieces` on it; implementations split on it (the
//! discussion of libp2p/specs#732). This node does what the devnet's other client was
//! found to do (`docs/design/xmss.md`), and tolerates the other reading:
//!
//! - it opens one stream per peer and topic, writes `TopicSubscription` on it and
//!   nothing after — a peer of that client resets a stream its subscriber writes more on;
//! - it writes its `ObjectPieces` for a peer on the stream **that peer opened**: a
//!   subscription is a request to be sent the topic's messages, on the stream that made it;
//! - it reads `ObjectPieces` on both;
//! - it opens the stream it subscribes with again when that ends, less and less often while
//!   the peer keeps ending it.
//!
//! A peer counts as subscribed while a stream it opened for the topic is open, and that
//! is exactly while there is a stream to write to it on.
//!
//! # After a move to another fork digest
//!
//! A stream belongs to the topic it was opened for, and a piece "MUST be disseminated
//! through the corresponding topic stream". So the peers that subscribed before the move
//! are no subscribers any more until they open a stream for the new topic, and nothing is
//! written on the old one. It is left open, because to unsubscribe is the peer's to do:
//! one that does not move would only open it again, for the old topic.
//!
//! # Framing
//!
//! Not in the draft either: every message is prefixed with its length as an unsigned
//! varint, as the other libp2p protobuf protocols are and as the implementations do.
//!
//! # Source
//!
//! `libp2p/specs` pull request 732 at commit `9328b68f` (`pubsub/waggle.md`), and for the
//! limits EIP-8529 (`ethereum/EIPs` pull request 12792 at `2d8a5963`, "Messages").

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::{Control, IncomingStreams};
use tokio::sync::mpsc;
use tokio::time::Instant;
use verity_types::beacon::ForkDigest;

use super::service::BeaconEvent;
use super::topic::{GossipKind, GossipTopic};
use crate::config::max_compressed_len;
#[cfg(test)]
use crate::wire::snappy::compress_block;
use crate::wire::snappy::decompress_block;
use crate::wire::varint::{read_varint_with_len, write_varint};

/// The protocol ID.
pub const PROTOCOL: StreamProtocol = StreamProtocol::new("/waggle/1.0");

/// EIP-8529 `max_piece_length` transport budget. The pinned PQ signature is
/// 2264 bytes, so its largest structural SSZ piece is smaller than this budget.
pub const MAX_PIECE_LENGTH: usize = 23_276;

/// EIP-8529's maximum message size, framing included. Verity also applies this
/// budget to subscription handshakes as a local resource policy: Waggle does not
/// specify a subscription or topic-ID length limit.
const MAX_MESSAGE_LENGTH: usize = max_compressed_len(MAX_PIECE_LENGTH) + 1024;

/// How long a peer has to say which topic the stream it opened is for.
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(10);

/// The wait before a subscription that ended is made again, the first time: as long again
/// at most, spread at random. A node moves to a fork within a second of its peers.
const RENEW_AFTER: Duration = Duration::from_millis(500);
/// The longest that wait grows by doubling. A stream that lasted this long starts it over.
const RENEW_AFTER_MAX: Duration = Duration::from_secs(32);

/// How long a subscription may bring nothing before it is made again: three and a half
/// slots. A subscriber is told of an aggregate in nearly every slot, and TCP takes many
/// minutes to find a connection dead.
///
/// Not a whole number of slots: aggregates come at the same time in each, and the new
/// subscription would be missing just when the next one is due.
const QUIET: Duration = Duration::from_secs(42);

/// `ObjectPieces`: what is said about one object. `pieces` is uncompressed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPieces {
    /// `objectID`.
    pub object_id: Vec<u8>,
    /// `piecesMetadata`.
    pub metadata: Option<Vec<u8>>,
    /// `pieces`.
    pub pieces: Option<Vec<u8>>,
}

#[cfg(test)]
const TOPIC_ID: u64 = 1;
#[cfg(test)]
const OBJECT_ID: u64 = 2;
#[cfg(test)]
const PIECES_METADATA: u64 = 3;
#[cfg(test)]
const PIECES: u64 = 4;

/// Test-only copy of the previous Rust encoder for independent wire fixtures.
#[cfg(test)]
fn put(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    write_varint(out, field << 3 | 2);
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// `TopicSubscription`.
fn encode_subscription(topic: &[u8]) -> io::Result<Vec<u8>> {
    let size = verity_consensus_sys::topic_subscription_encoded_len(topic.len())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let framing = verity_consensus_sys::varint_encoded_len(size);
    // Verity's subscription budget includes framing and is checked before
    // allocation. It is an operational policy, not a Waggle topic-size rule.
    if size + framing > MAX_MESSAGE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "waggle subscription too long",
        ));
    }
    verity_consensus_sys::encode_topic_subscription(topic).map_err(io::Error::other)
}

fn decode_subscription(bytes: &[u8]) -> io::Result<&[u8]> {
    verity_consensus_sys::decode_topic_subscription(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Application validation after the generic decoder: only a joined beacon topic
/// is accepted. Empty, malformed, other-fork and unjoined names are rejected here.
fn subscription_kind(bytes: &[u8], topics: &[(GossipKind, Vec<u8>)]) -> io::Result<GossipKind> {
    let topic = decode_subscription(bytes)?;
    topics
        .iter()
        .find(|(_, joined)| joined.as_slice() == topic)
        .map(|(kind, _)| *kind)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unjoined waggle topic"))
}

impl ObjectPieces {
    /// Encode only after the uncompressed and framed EIP-8529 budgets pass.
    /// Snappy and framing remain outside the protobuf assembly proof.
    fn encode(&self) -> io::Result<Vec<u8>> {
        let minimum = verity_consensus_sys::object_pieces_encoded_len(
            self.object_id.len(),
            self.metadata.as_ref().map(Vec::len),
            self.pieces.as_ref().map(|_| 0),
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        check_message_size(minimum, io::ErrorKind::InvalidInput)?;
        let pieces = self.pieces.as_deref().map(encode_pieces).transpose()?;
        let value = verity_consensus_sys::ObjectPiecesRef {
            object_id: &self.object_id,
            metadata: self.metadata.as_deref(),
            pieces: pieces.as_deref(),
        };
        let length = verity_consensus_sys::object_pieces_encoded_len(
            value.object_id.len(),
            value.metadata.map(<[u8]>::len),
            value.pieces.map(<[u8]>::len),
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        check_message_size(length, io::ErrorKind::InvalidInput)?;
        verity_consensus_sys::encode_object_pieces(value).map_err(io::Error::other)
    }

    /// Validate the whole protobuf body before interpreting the selected fields.
    /// Only the last top-level pieces value is Snappy-decoded; overwritten values
    /// remain opaque. The stream reader checks the actual framing prefix first.
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_message_size(bytes.len(), io::ErrorKind::InvalidData)?;
        let value = verity_consensus_sys::decode_object_pieces(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let pieces = value.pieces.map(decode_pieces).transpose()?;
        Ok(Self {
            object_id: value.object_id.to_vec(),
            metadata: value.metadata.map(<[u8]>::to_vec),
            pieces,
        })
    }
}

fn check_message_size(length: usize, kind: io::ErrorKind) -> io::Result<()> {
    let framed = length.checked_add(verity_consensus_sys::varint_encoded_len(length));
    if framed.is_none_or(|size| size > MAX_MESSAGE_LENGTH) {
        return Err(io::Error::new(kind, "waggle message too long"));
    }
    Ok(())
}

fn check_compressed_pieces(bytes: &[u8]) -> io::Result<()> {
    let declared = snap::raw::decompress_len(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if declared > MAX_PIECE_LENGTH || bytes.len() > max_compressed_len(declared) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pieces exceed the EIP-8529 size limits",
        ));
    }
    Ok(())
}

fn encode_pieces(bytes: &[u8]) -> io::Result<Vec<u8>> {
    if bytes.len() > MAX_PIECE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pieces exceed the EIP-8529 size limit",
        ));
    }
    let compressed = snap::raw::Encoder::new()
        .compress_vec(bytes)
        .map_err(io::Error::other)?;
    check_compressed_pieces(&compressed)?;
    Ok(compressed)
}

fn decode_pieces(bytes: &[u8]) -> io::Result<Vec<u8>> {
    // Both compressed and declared sizes are checked before decompression allocates.
    check_compressed_pieces(bytes)?;
    decompress_block(bytes, MAX_PIECE_LENGTH)
}

async fn write_frame<T: AsyncWrite + Unpin>(io: &mut T, body: &[u8]) -> io::Result<()> {
    check_message_size(body.len(), io::ErrorKind::InvalidInput)?;
    let mut frame = Vec::with_capacity(body.len() + 5);
    write_varint(&mut frame, body.len() as u64);
    frame.extend_from_slice(body);
    io.write_all(&frame).await?;
    io.flush().await
}

async fn read_frame<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<Vec<u8>> {
    let (declared, prefix_bytes) = read_varint_with_len(io).await?;
    // Include every received prefix byte, not the canonical encoding's length.
    // Reject before allocating or reading the body.
    let len = usize::try_from(declared)
        .ok()
        .filter(|len| *len <= MAX_MESSAGE_LENGTH - prefix_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "waggle message too long"))?;
    let mut body = vec![0; len];
    io.read_exact(&mut body).await?;
    Ok(body)
}

/// Reads `ObjectPieces` until the stream ends, says something malformed, which ends it, or
/// brings no message for as long as `patience`.
async fn read_pieces<T: AsyncRead + Unpin + Send>(
    mut io: T,
    source: PeerId,
    kind: GossipKind,
    events: mpsc::Sender<BeaconEvent>,
    patience: Duration,
) {
    while let Ok(Ok(body)) = tokio::time::timeout(patience, read_frame(&mut io)).await {
        let Ok(message) = ObjectPieces::decode(&body) else {
            return;
        };
        // A full queue loses the message, as it loses gossip.
        let _ = events.try_send(BeaconEvent::Waggle {
            kind,
            source,
            message,
        });
    }
}

async fn write_pieces<T: AsyncWrite + Unpin>(
    mut write: T,
    mut messages: mpsc::UnboundedReceiver<ObjectPieces>,
    peer: PeerId,
) {
    while let Some(message) = messages.recv().await {
        let body = match message.encode() {
            Ok(body) => body,
            Err(error) => {
                tracing::warn!(%peer, %error, "rejected outgoing Waggle ObjectPieces");
                continue;
            }
        };
        if write_frame(&mut write, &body).await.is_err() {
            break;
        }
    }
}

/// Keeps this node subscribed to `kind` at `peer`: opens a stream, reads it to its end or
/// until it was [`QUIET`], and opens another.
///
/// A stream ends for reasons that pass — its connection closed while another to the peer
/// stays, the peer has not moved to this fork yet, or it dropped the stream because several
/// arrived at once — and for reasons that do not: the peer does not speak Waggle, or resets
/// every stream. The two look the same from here, so the wait covers both: short enough at
/// first to miss little, and longer with each failure, so that a peer that never accepts
/// costs one stream every [`RENEW_AFTER_MAX`] at most. A reset is no fault of the peer's and
/// has no other consequence.
async fn subscribe(
    mut control: Control,
    peer: PeerId,
    kind: GossipKind,
    subscription: impl Fn() -> io::Result<Vec<u8>>,
    events: mpsc::Sender<BeaconEvent>,
) {
    let mut wait = Duration::ZERO;
    loop {
        let started = Instant::now();
        match subscription() {
            Ok(subscription) => {
                if let Ok(mut stream) = control.open_stream(peer, PROTOCOL).await
                    && write_frame(&mut stream, &subscription).await.is_ok()
                {
                    read_pieces(stream, peer, kind, events.clone(), QUIET).await;
                }
            }
            Err(error) => tracing::warn!(%peer, %error, "failed to encode waggle subscription"),
        }
        wait = next_wait(wait, started.elapsed());
        // Spread, so that peers dropped together do not come back together.
        tokio::time::sleep(wait.mul_f64(rand::random_range(1.0..2.0))).await;
    }
}

/// The wait after a stream that `lasted` so long, when the one before it was `former`.
fn next_wait(former: Duration, lasted: Duration) -> Duration {
    if lasted >= RENEW_AFTER_MAX {
        return RENEW_AFTER;
    }
    (former * 2).clamp(RENEW_AFTER, RENEW_AFTER_MAX)
}

/// What is written to peers, by peer and channel, with the number of the stream it goes on.
type Streams = HashMap<(PeerId, GossipKind), (u64, mpsc::UnboundedSender<ObjectPieces>)>;

/// The streams peers opened.
#[derive(Default)]
struct Subscribers {
    /// How often the node moved. A subscription read across a move is to a topic it left.
    moves: u64,
    /// Those to the topics the node is on: the peers that are subscribed.
    joined: Streams,
    /// Those to topics it left. Nothing is written on them, but dropping one closes it.
    left: Streams,
}

impl Subscribers {
    /// Takes stream `number` out once it has ended. Returns whether the peer was subscribed
    /// with it: a later stream that took its place stays.
    fn ended(&mut self, stream: &(PeerId, GossipKind), number: u64) -> bool {
        let remove = |streams: &mut Streams| {
            let held = streams.get(stream).is_some_and(|(held, _)| *held == number);
            held && streams.remove(stream).is_some()
        };
        remove(&mut self.left);
        remove(&mut self.joined)
    }
}

fn held(subscribers: &Mutex<Subscribers>) -> std::sync::MutexGuard<'_, Subscribers> {
    subscribers.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The Waggle half of the network task: the topics joined, the stream opened to each
/// peer, and the streams peers opened.
pub(super) struct Waggle {
    control: Control,
    /// Streams peers open.
    pub(super) incoming: IncomingStreams,
    /// The channels joined over Waggle.
    kinds: Vec<GossipKind>,
    fork_digest: ForkDigest,
    /// The subscriptions made, by the tasks that keep them: ending one unsubscribes.
    opened: HashMap<PeerId, Vec<tokio::task::AbortHandle>>,
    /// The peers that subscribed, shared with the tasks that hold their streams.
    subscribers: Arc<Mutex<Subscribers>>,
    /// How many streams were accepted: what numbers the next.
    accepted: u64,
    events: mpsc::Sender<BeaconEvent>,
    control_events: mpsc::UnboundedSender<BeaconEvent>,
}

impl Waggle {
    pub(super) fn new(
        mut control: Control,
        kinds: Vec<GossipKind>,
        fork_digest: ForkDigest,
        events: mpsc::Sender<BeaconEvent>,
        control_events: mpsc::UnboundedSender<BeaconEvent>,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            incoming: control
                .accept(PROTOCOL)
                .map_err(|_| "waggle is already accepted")?,
            control,
            kinds,
            fork_digest,
            opened: HashMap::new(),
            subscribers: Arc::default(),
            accepted: 0,
            events,
            control_events,
        })
    }

    fn topic(&self, kind: GossipKind) -> Vec<u8> {
        GossipTopic::new(kind, self.fork_digest)
            .to_string()
            .into_bytes()
    }

    /// Subscribes to every joined channel at `peer`, and goes on doing so until the peer is
    /// [`Waggle::disconnected`]. What was subscribed there before is replaced.
    pub(super) fn open(&mut self, peer: PeerId) {
        self.close(&peer);
        let tasks = self.kinds.iter().map(|kind| {
            let topic = self.topic(*kind);
            let subscription = move || encode_subscription(&topic);
            let (control, events) = (self.control.clone(), self.events.clone());
            tokio::spawn(subscribe(control, peer, *kind, subscription, events)).abort_handle()
        });
        let tasks = tasks.collect();
        self.opened.insert(peer, tasks);
    }

    /// Takes a stream `peer` opened: its subscription, then this node's messages for it
    /// one way and whatever it says the other, until either end is done with the stream.
    pub(super) fn accept(&mut self, peer: PeerId, mut stream: Stream) {
        let topics: Vec<_> = self
            .kinds
            .iter()
            .map(|kind| (*kind, self.topic(*kind)))
            .collect();
        let events = self.events.clone();
        let control_events = self.control_events.clone();
        let subscribers = Arc::clone(&self.subscribers);
        let moves = held(&subscribers).moves;
        self.accepted += 1;
        let number = self.accepted;
        tokio::spawn(async move {
            let subscription = tokio::time::timeout(SUBSCRIPTION_TIMEOUT, read_frame(&mut stream));
            let Ok(Ok(body)) = subscription.await else {
                return;
            };
            let Ok(kind) = subscription_kind(&body, &topics) else {
                return;
            };
            let subscription = |subscribed| BeaconEvent::WaggleSubscription {
                kind,
                peer,
                subscribed,
            };
            let (sender, messages) = mpsc::unbounded_channel::<ObjectPieces>();
            {
                let mut subscribers = held(&subscribers);
                if subscribers.moves != moves {
                    return;
                }
                subscribers.left.remove(&(peer, kind));
                subscribers.joined.insert((peer, kind), (number, sender));
                let _ = control_events.send(subscription(true));
            }
            let (read, write) = stream.split();
            let writing = write_pieces(write, messages, peer);
            tokio::select! {
                // A subscriber need not say anything.
                () = read_pieces(read, peer, kind, events, Duration::MAX) => {}
                () = writing => {}
            }
            let mut subscribers = held(&subscribers);
            if subscribers.ended(&(peer, kind), number) {
                let _ = control_events.send(subscription(false));
            }
        });
    }

    /// Queues `message` on the stream `peer` subscribed to `kind` with.
    pub(super) fn send(&self, kind: GossipKind, peer: PeerId, message: ObjectPieces) {
        if let Some((_, subscriber)) = held(&self.subscribers).joined.get(&(peer, kind)) {
            let _ = subscriber.send(message);
        }
    }

    /// Ends the subscriptions at `peer`. After its disconnection that has to come before
    /// their tasks try again: opening a stream to a peer that is gone dials it.
    fn close(&mut self, peer: &PeerId) {
        for task in self.opened.remove(peer).into_iter().flatten() {
            task.abort();
        }
    }

    /// Forgets `peer` once its last connection has closed. The streams it opened are gone
    /// with it, but a connection closed from this side does not end them.
    pub(super) fn disconnected(&mut self, peer: &PeerId) {
        self.close(peer);
        let mut subscribers = held(&self.subscribers);
        subscribers
            .left
            .retain(|(subscriber, _), _| subscriber != peer);
        subscribers.joined.retain(|(subscriber, kind), _| {
            if subscriber == peer {
                self.unsubscribed(*peer, *kind);
            }
            subscriber != peer
        });
    }

    fn unsubscribed(&self, peer: PeerId, kind: GossipKind) {
        let _ = self.control_events.send(BeaconEvent::WaggleSubscription {
            kind,
            peer,
            subscribed: false,
        });
    }

    /// Moves to `kinds` on `fork_digest`: the streams opened are closed, which
    /// unsubscribes, and one is opened to each of `peers` for each channel. The streams
    /// peers opened are theirs to close, and no longer subscribe them.
    pub(super) fn rejoin(
        &mut self,
        kinds: Vec<GossipKind>,
        fork_digest: ForkDigest,
        peers: impl Iterator<Item = PeerId>,
    ) {
        if kinds == self.kinds && fork_digest == self.fork_digest {
            return;
        }
        for tasks in std::mem::take(&mut self.opened).into_values() {
            tasks.iter().for_each(tokio::task::AbortHandle::abort);
        }
        self.leave(|kind| fork_digest != self.fork_digest || !kinds.contains(&kind));
        self.kinds = kinds;
        self.fork_digest = fork_digest;
        for peer in peers {
            self.open(peer);
        }
    }

    /// Ends what peers subscribed to with the channels the node is `leaving`.
    fn leave(&self, leaving: impl Fn(GossipKind) -> bool) {
        let mut subscribers = held(&self.subscribers);
        subscribers.moves += 1;
        let (left, joined): (Streams, Streams) = std::mem::take(&mut subscribers.joined)
            .into_iter()
            .partition(|((_, kind), _)| leaving(*kind));
        subscribers.joined = joined;
        for (stream, writer) in left {
            self.unsubscribed(stream.0, stream.1);
            subscribers.left.insert(stream, writer);
        }
    }
}

#[cfg(test)]
mod framing_tests;

#[cfg(test)]
mod object_tests;

#[cfg(test)]
mod subscription_tests;

#[cfg(test)]
mod tests {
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
}
