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
//! # Around a change of fork digest
//!
//! A stream belongs to the topic it was opened for, and a piece "MUST be disseminated
//! through the corresponding topic stream". The node is on the new topic ahead of the
//! change and stays on the old one for a while after it, so a peer can have a stream for
//! each, and the caller says which topic a message is for.
//!
//! Only the topic of the digest in force is insisted on: a subscription to another is made
//! once, and made again only when its digest comes into force. Nothing comes on it before,
//! so its silence means nothing. And the devnet's other client keeps one subscription for a
//! peer and ends it when it opens another, whatever the digests: insisting on two would
//! have them end each other without an end.
//!
//! What a peer subscribed to on a topic this node has left is no subscription any more, and
//! nothing is written on its stream. It is left open, because to unsubscribe is the peer's
//! to do: one that does not move would only open it again, for the old topic.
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
use std::hash::Hash;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::{Control, IncomingStreams};
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;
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
fn subscription_topic(bytes: &[u8], topics: &[GossipTopic]) -> io::Result<GossipTopic> {
    let topic = decode_subscription(bytes)?;
    topics
        .iter()
        .find(|joined| joined.to_string().as_bytes() == topic)
        .copied()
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

/// The fork digest in force, as a subscription to the topic of one digest sees it.
#[derive(Clone)]
struct InForce {
    now: watch::Receiver<ForkDigest>,
    digest: ForkDigest,
}

impl InForce {
    fn holds(&self) -> bool {
        *self.now.borrow() == self.digest
    }

    /// Waits until the digest is in force. Without an end if it never is again.
    async fn begins(&mut self) {
        let digest = self.digest;
        if self.now.wait_for(|now| *now == digest).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Waits until the digest has been in force for [`QUIET`] from here on.
    async fn lasts(mut self) {
        let digest = self.digest;
        loop {
            self.begins().await;
            tokio::select! {
                () = tokio::time::sleep(QUIET) => return,
                _ = self.now.wait_for(|now| *now != digest) => {}
            }
        }
    }
}

/// Reads `ObjectPieces` until the stream ends or says something malformed, which ends it.
/// With `in_force` also until it brought no message for [`QUIET`] while it should have.
async fn read_pieces<T: AsyncRead + Unpin + Send>(
    mut io: T,
    source: PeerId,
    topic: GossipTopic,
    events: mpsc::Sender<BeaconEvent>,
    in_force: Option<InForce>,
) {
    loop {
        let quiet = async {
            match in_force.clone() {
                Some(in_force) => in_force.lasts().await,
                None => std::future::pending().await,
            }
        };
        let body = tokio::select! {
            body = read_frame(&mut io) => body,
            () = quiet => return,
        };
        let Ok(message) = body.and_then(|body| ObjectPieces::decode(&body)) else {
            return;
        };
        // A full queue loses the message, as it loses gossip.
        let _ = events.try_send(BeaconEvent::Waggle {
            topic,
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

/// Keeps this node subscribed to `topic` at `peer` while its digest is in force: opens a
/// stream, reads it to its end or until it was [`QUIET`], and opens another. Ahead of that
/// and after it the stream is opened once at most.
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
    topic: GossipTopic,
    subscription: impl Fn() -> io::Result<Vec<u8>>,
    events: mpsc::Sender<BeaconEvent>,
    mut in_force: InForce,
) {
    let mut wait = Duration::ZERO;
    loop {
        let started = Instant::now();
        match subscription() {
            Ok(subscription) => {
                if let Ok(mut stream) = control.open_stream(peer, PROTOCOL).await
                    && write_frame(&mut stream, &subscription).await.is_ok()
                {
                    read_pieces(stream, peer, topic, events.clone(), Some(in_force.clone())).await;
                }
            }
            Err(error) => tracing::warn!(%peer, %error, "failed to encode waggle subscription"),
        }
        if in_force.holds() {
            wait = next_wait(wait, started.elapsed());
            // Spread, so that peers dropped together do not come back together.
            tokio::time::sleep(wait.mul_f64(rand::random_range(1.0..2.0))).await;
        }
        if !in_force.holds() {
            in_force.begins().await;
            wait = Duration::ZERO;
        }
    }
}

/// The wait after a stream that `lasted` so long, when the one before it was `former`.
fn next_wait(former: Duration, lasted: Duration) -> Duration {
    if lasted >= RENEW_AFTER_MAX {
        return RENEW_AFTER;
    }
    (former * 2).clamp(RENEW_AFTER, RENEW_AFTER_MAX)
}

/// What is written to peers, with the number of the stream it goes on.
type Streams<K> = HashMap<(PeerId, K), (u64, mpsc::UnboundedSender<ObjectPieces>)>;

/// Takes stream `number` out if it is the one held. Returns whether it was.
fn take<K: Eq + Hash>(streams: &mut Streams<K>, stream: &(PeerId, K), number: u64) -> bool {
    let held = streams.get(stream).is_some_and(|(held, _)| *held == number);
    held && streams.remove(stream).is_some()
}

/// The streams peers opened.
#[derive(Default)]
struct Subscribers {
    /// The topics the node is on.
    topics: Vec<GossipTopic>,
    /// The streams to those: the peers that are subscribed.
    joined: Streams<GossipTopic>,
    /// Those to topics it left, the last one of each channel. Nothing is written on them,
    /// but dropping one closes it.
    left: Streams<GossipKind>,
}

impl Subscribers {
    /// Takes stream `number` out once it has ended. Returns whether the peer was subscribed
    /// with it: a later stream that took its place stays.
    fn ended(&mut self, peer: PeerId, topic: GossipTopic, number: u64) -> bool {
        take(&mut self.left, &(peer, topic.kind), number);
        take(&mut self.joined, &(peer, topic), number)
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
    /// The digest in force, for the tasks that subscribe.
    in_force: watch::Sender<ForkDigest>,
    /// The subscriptions made, by the tasks that keep them: ending one unsubscribes.
    opened: HashMap<PeerId, Vec<(GossipTopic, AbortHandle)>>,
    /// The topics joined and the peers that subscribed, shared with the tasks that hold
    /// their streams.
    subscribers: Arc<Mutex<Subscribers>>,
    /// How many streams were accepted: what numbers the next.
    accepted: u64,
    events: mpsc::Sender<BeaconEvent>,
    control_events: mpsc::UnboundedSender<BeaconEvent>,
}

impl Waggle {
    pub(super) fn new(
        mut control: Control,
        topics: Vec<GossipTopic>,
        fork_digest: ForkDigest,
        events: mpsc::Sender<BeaconEvent>,
        control_events: mpsc::UnboundedSender<BeaconEvent>,
    ) -> Result<Self, &'static str> {
        let subscribers = Subscribers {
            topics,
            ..Subscribers::default()
        };
        Ok(Self {
            incoming: control
                .accept(PROTOCOL)
                .map_err(|_| "waggle is already accepted")?,
            control,
            in_force: watch::Sender::new(fork_digest),
            opened: HashMap::new(),
            subscribers: Arc::new(Mutex::new(subscribers)),
            accepted: 0,
            events,
            control_events,
        })
    }

    /// Subscribes to every joined topic at `peer`, and goes on doing so until the peer is
    /// [`Waggle::disconnected`]. What was subscribed there before is replaced.
    pub(super) fn open(&mut self, peer: PeerId) {
        self.close(&peer);
        let topics = held(&self.subscribers).topics.clone();
        self.join(peer, &topics);
    }

    fn join(&mut self, peer: PeerId, topics: &[GossipTopic]) {
        let tasks = topics.iter().map(|topic| {
            let name = topic.to_string();
            let subscription = move || encode_subscription(name.as_bytes());
            let (control, events) = (self.control.clone(), self.events.clone());
            let in_force = InForce {
                now: self.in_force.subscribe(),
                digest: topic.fork_digest,
            };
            let task = subscribe(control, peer, *topic, subscription, events, in_force);
            (*topic, tokio::spawn(task).abort_handle())
        });
        let tasks: Vec<_> = tasks.collect();
        self.opened.entry(peer).or_default().extend(tasks);
    }

    /// Takes a stream `peer` opened: its subscription, then this node's messages for it
    /// one way and whatever it says the other, until either end is done with the stream.
    pub(super) fn accept(&mut self, peer: PeerId, mut stream: Stream) {
        let events = self.events.clone();
        let control_events = self.control_events.clone();
        let subscribers = Arc::clone(&self.subscribers);
        self.accepted += 1;
        let number = self.accepted;
        tokio::spawn(async move {
            let subscription = tokio::time::timeout(SUBSCRIPTION_TIMEOUT, read_frame(&mut stream));
            let Ok(Ok(body)) = subscription.await else {
                return;
            };
            let (sender, messages) = mpsc::unbounded_channel::<ObjectPieces>();
            let topic = {
                let mut subscribers = held(&subscribers);
                // The topics are those of this moment: the node may have moved meanwhile.
                let Ok(topic) = subscription_topic(&body, &subscribers.topics) else {
                    return;
                };
                subscribers.joined.insert((peer, topic), (number, sender));
                let _ = control_events.send(subscription_event(peer, topic, true));
                topic
            };
            let (read, write) = stream.split();
            let writing = write_pieces(write, messages, peer);
            tokio::select! {
                // A subscriber need not say anything.
                () = read_pieces(read, peer, topic, events, None) => {}
                () = writing => {}
            }
            let mut subscribers = held(&subscribers);
            if subscribers.ended(peer, topic, number) {
                let _ = control_events.send(subscription_event(peer, topic, false));
            }
        });
    }

    /// Queues `message` on the stream `peer` subscribed to `topic` with.
    pub(super) fn send(&self, topic: GossipTopic, peer: PeerId, message: ObjectPieces) {
        if let Some((_, subscriber)) = held(&self.subscribers).joined.get(&(peer, topic)) {
            let _ = subscriber.send(message);
        }
    }

    /// Ends the subscriptions at `peer`. After its disconnection that has to come before
    /// their tasks try again: opening a stream to a peer that is gone dials it.
    fn close(&mut self, peer: &PeerId) {
        for (_, task) in self.opened.remove(peer).into_iter().flatten() {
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
        subscribers.joined.retain(|(subscriber, topic), _| {
            if subscriber == peer {
                self.unsubscribed(*peer, *topic);
            }
            subscriber != peer
        });
    }

    fn unsubscribed(&self, peer: PeerId, topic: GossipTopic) {
        let event = subscription_event(peer, topic, false);
        let _ = self.control_events.send(event);
    }

    /// Goes to `topics`, with `fork_digest` in force: the streams opened for a topic left
    /// are closed, which unsubscribes, and one is opened to each of `peers` for a topic
    /// joined. Those for a topic that stays go on. The streams peers opened are theirs to
    /// close, and no longer subscribe them to a topic left.
    pub(super) fn rejoin(
        &mut self,
        topics: Vec<GossipTopic>,
        fork_digest: ForkDigest,
        peers: impl Iterator<Item = PeerId>,
    ) {
        for task in self.opened.values_mut() {
            task.retain(|(topic, task)| {
                let stays = topics.contains(topic);
                if !stays {
                    task.abort();
                }
                stays
            });
        }
        let former = self.leave(&topics);
        self.in_force.send_replace(fork_digest);
        let new: Vec<_> = topics
            .into_iter()
            .filter(|topic| !former.contains(topic))
            .collect();
        for peer in peers {
            self.join(peer, &new);
        }
    }

    /// Ends what peers subscribed to on a topic that is not one of `topics`, which the node
    /// is on from here on. Returns those it was on.
    fn leave(&self, topics: &[GossipTopic]) -> Vec<GossipTopic> {
        let mut subscribers = held(&self.subscribers);
        let former = std::mem::replace(&mut subscribers.topics, topics.to_vec());
        let (joined, left): (Streams<_>, Streams<_>) = std::mem::take(&mut subscribers.joined)
            .into_iter()
            .partition(|((_, topic), _)| topics.contains(topic));
        subscribers.joined = joined;
        for ((peer, topic), writer) in left {
            self.unsubscribed(peer, topic);
            subscribers.left.insert((peer, topic.kind), writer);
        }
        former
    }
}

const fn subscription_event(peer: PeerId, topic: GossipTopic, subscribed: bool) -> BeaconEvent {
    BeaconEvent::WaggleSubscription {
        topic,
        peer,
        subscribed,
    }
}

#[cfg(test)]
mod framing_tests;

#[cfg(test)]
mod object_tests;

#[cfg(test)]
mod subscription_tests;

#[cfg(test)]
mod tests;
