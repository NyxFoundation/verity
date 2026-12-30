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
//! - it reads `ObjectPieces` on both.
//!
//! A peer counts as subscribed while a stream it opened for the topic is open, and that
//! is exactly while there is a stream to write to it on.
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
use verity_types::beacon::ForkDigest;

use super::service::BeaconEvent;
use super::topic::{GossipKind, GossipTopic};
use crate::config::max_compressed_len;
use crate::wire::snappy::{compress_block, decompress_block};
use crate::wire::varint::{decode_varint, read_varint_with_len, write_varint};

/// The protocol ID.
pub const PROTOCOL: StreamProtocol = StreamProtocol::new("/waggle/1.0");

/// `max_piece_length`: the largest valid `AggregatePiece` — a header of
/// `MAX_SIGNED_AGGREGATE_HEADER_SIZE` bytes and a chunk of `MAX_PROOF_CHUNK_SIZE`.
pub const MAX_PIECE_LENGTH: usize = 23_276;

/// EIP-8529's maximum message size, framing included. Verity also applies this
/// budget to subscription handshakes as a local resource policy: Waggle does not
/// specify a subscription or topic-ID length limit.
const MAX_MESSAGE_LENGTH: usize = max_compressed_len(MAX_PIECE_LENGTH) + 1024;

/// How long a peer has to say which topic the stream it opened is for.
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(10);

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
const OBJECT_ID: u64 = 2;
const PIECES_METADATA: u64 = 3;
const PIECES: u64 = 4;

/// Appends a length-delimited protobuf field.
fn put(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    write_varint(out, field << 3 | 2);
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The length-delimited fields of a protobuf message, in order. A field of another wire
/// type ends it with an error. This helper is now used only for `ObjectPieces`.
fn fields(mut bytes: &[u8]) -> io::Result<Vec<(u64, &[u8])>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed waggle message");
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let (key, read) = decode_varint(bytes)?;
        let (len, more) = decode_varint(&bytes[read..])?;
        let start = read + more;
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| start.checked_add(len))
            .filter(|end| key & 7 == 2 && *end <= bytes.len())
            .ok_or_else(malformed)?;
        fields.push((key >> 3, &bytes[start..end]));
        bytes = &bytes[end..];
    }
    Ok(fields)
}

/// `TopicSubscription`.
fn encode_subscription(topic: &[u8]) -> io::Result<Vec<u8>> {
    let size = verity_consensus_sys::topic_subscription_encoded_len(topic.len())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let framing = (usize::BITS - size.leading_zeros()).max(1).div_ceil(7) as usize;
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
    /// The message as it is written, `pieces` compressed.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, OBJECT_ID, &self.object_id);
        if let Some(metadata) = &self.metadata {
            put(&mut out, PIECES_METADATA, metadata);
        }
        if let Some(pieces) = &self.pieces {
            put(&mut out, PIECES, &compress_block(pieces));
        }
        out
    }

    /// The message as it was read. `pieces` is held to EIP-8529's limits before it is
    /// decompressed: the length its Snappy header declares, and its own for that length.
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut object_id = None;
        let mut metadata = None;
        let mut pieces = None;
        for (field, value) in fields(bytes)? {
            match field {
                OBJECT_ID => object_id = Some(value.to_vec()),
                PIECES_METADATA => metadata = Some(value.to_vec()),
                PIECES => {
                    let piece = decompress_block(value, MAX_PIECE_LENGTH)?;
                    if value.len() > max_compressed_len(piece.len()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pieces longer than Snappy's worst case",
                        ));
                    }
                    pieces = Some(piece);
                }
                _ => {}
            }
        }
        Ok(Self {
            object_id: object_id
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no object ID"))?,
            metadata,
            pieces,
        })
    }
}

async fn write_frame<T: AsyncWrite + Unpin>(io: &mut T, body: &[u8]) -> io::Result<()> {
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

/// Reads `ObjectPieces` until the stream ends or says something malformed, which ends it.
async fn read_pieces<T: AsyncRead + Unpin + Send>(
    mut io: T,
    source: PeerId,
    kind: GossipKind,
    events: mpsc::Sender<BeaconEvent>,
) {
    while let Ok(body) = read_frame(&mut io).await {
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

/// What is written to each subscribed peer, with the number of the stream it goes on.
type Subscribers = HashMap<(PeerId, GossipKind), (u64, mpsc::UnboundedSender<ObjectPieces>)>;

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
    /// The streams opened, by the tasks that read them: ending one unsubscribes.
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

    /// Subscribes to every joined channel at `peer`: a stream each, read to its end.
    pub(super) fn open(&mut self, peer: PeerId) {
        for kind in self.kinds.clone() {
            let mut control = self.control.clone();
            let subscription = encode_subscription(&self.topic(kind));
            let events = self.events.clone();
            let task = tokio::spawn(async move {
                let subscription = match subscription {
                    Ok(subscription) => subscription,
                    Err(error) => {
                        tracing::warn!(%peer, %error, "failed to encode waggle subscription");
                        return;
                    }
                };
                let Ok(mut stream) = control.open_stream(peer, PROTOCOL).await else {
                    return;
                };
                if write_frame(&mut stream, &subscription).await.is_ok() {
                    read_pieces(stream, peer, kind, events).await;
                }
            });
            self.opened
                .entry(peer)
                .or_default()
                .push(task.abort_handle());
        }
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
            let (sender, mut messages) = mpsc::unbounded_channel::<ObjectPieces>();
            held(&subscribers).insert((peer, kind), (number, sender));
            let _ = control_events.send(subscription(true));
            let (read, mut write) = stream.split();
            let writing = async {
                while let Some(message) = messages.recv().await {
                    if write_frame(&mut write, &message.encode()).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                () = read_pieces(read, peer, kind, events) => {}
                () = writing => {}
            }
            // A later stream of the same peer and channel has taken the place: it stays.
            let mut subscribers = held(&subscribers);
            if subscribers
                .get(&(peer, kind))
                .is_some_and(|(held, _)| *held == number)
            {
                subscribers.remove(&(peer, kind));
                let _ = control_events.send(subscription(false));
            }
        });
    }

    /// Queues `message` on the stream `peer` subscribed to `kind` with.
    pub(super) fn send(&self, kind: GossipKind, peer: PeerId, message: ObjectPieces) {
        if let Some((_, subscriber)) = held(&self.subscribers).get(&(peer, kind)) {
            let _ = subscriber.send(message);
        }
    }

    /// Forgets the streams opened to `peer`, which its disconnection closed.
    pub(super) fn close(&mut self, peer: &PeerId) {
        self.opened.remove(peer);
    }

    /// Moves to `kinds` on `fork_digest`: the streams opened are closed, which
    /// unsubscribes, and one is opened to each of `peers` for each channel. The streams
    /// peers opened are theirs to close.
    pub(super) fn rejoin(
        &mut self,
        kinds: Vec<GossipKind>,
        fork_digest: ForkDigest,
        peers: impl Iterator<Item = PeerId>,
    ) {
        if kinds == self.kinds && fork_digest == self.fork_digest {
            return;
        }
        for (_, tasks) in self.opened.drain() {
            tasks.iter().for_each(tokio::task::AbortHandle::abort);
        }
        self.kinds = kinds;
        self.fork_digest = fork_digest;
        for peer in peers {
            self.open(peer);
        }
    }
}

#[cfg(test)]
mod framing_tests;

#[cfg(test)]
mod subscription_tests;

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(message.encode(), [0x12, 1, 7, 0x1a, 2, 8, 9]);
    }

    #[test]
    fn should_round_trip_a_message_with_its_pieces_compressed_on_the_wire() {
        let message = ObjectPieces {
            object_id: vec![1; 48],
            metadata: Some(vec![2; 16]),
            pieces: Some(vec![3; 4000]),
        };
        let encoded = message.encode();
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
