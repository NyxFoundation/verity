//! WOOF (EIP-8529): aggregates between peers, a chunk of the proof at a time, over Waggle.
//!
//! One task owns what the node tracks of every aggregate — the header, the chunks it
//! holds, and per peer what that peer holds and was told — and decides each message it
//! sends ([`Tracker`], which reads no clock and no socket). The task around it asks the
//! chain task two things: whether a header it has not seen is an aggregator's
//! (`Gossip::AggregateHeader`), and, once every chunk is there, the aggregate's own gossip
//! validation (`Gossip::Aggregate`), which is what puts the votes and the proof in the
//! pool.
//!
//! Transcribed from the draft EIP, `ethereum/EIPs` pull request 12792 at commit
//! `2d8a5963` ("Networking"), at its recommended parameters: with `PUSH_PHASE` and
//! `REQUEST_DELAY` zero only the aggregator pushes, and every other node announces what it
//! holds and requests what it lacks.
//!
//! # What is not here
//!
//! - **No peer is penalized**, as on gossipsub (`verity_p2p::beacon`, "Relay follows
//!   validation"): a `REJECT` is an `IGNORE`, and what a peer announced or sent before is
//!   kept only as far as it decides what this node sends.
//! - **An `AggregateID` is not held to the aggregation committees before its header
//!   arrives.** The header is — by the chain task — and until then an unknown aggregate
//!   costs one request and one bounded entry ([`MAX_TRACKED`]).
//! - **A header refused as already covered ends the aggregate here**: the node holds a
//!   superset of its attesters, or an aggregate of its aggregator, and fetches no more
//!   (the EIP's last `MAY` of "Dissemination").

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libssz::{SszDecode, SszEncode};
use libssz_types::SszList;
use tokio::sync::mpsc;
use verity_chain::beacon::gossip::SEEN;
use verity_chain::beacon::woof;
use verity_p2p::PeerId;
use verity_p2p::beacon::{BeaconHandle, GossipKind, GossipTopic, ObjectPieces};
use verity_types::Slot;
use verity_types::beacon::woof::{MAX_PROOF_CHUNK_SIZE, TOTAL_PROOF_CHUNKS};
use verity_types::beacon::{
    AggregateId, AggregatePiece, ForkDigest, ProofChunk, ProofChunkMetadata,
    SignedAggregateAndProof, SignedAggregateHeader,
};

use super::chain::{ChainHandle, Clock, Gossip};
use super::config::ForkDigests;

/// `PUSH_PEERS`.
const PUSH_PEERS: usize = 2;
/// `ANNOUNCE_INTERVAL`.
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(50);
/// `ANNOUNCE_PEERS`.
const ANNOUNCE_PEERS: usize = 6;
/// `REQUEST_TIMEOUT`, with `REQUEST_TIMEOUT_PER_BYTE` for the largest chunk: the length
/// of a chunk is not known before it arrives.
const REQUEST_TIMEOUT: Duration = Duration::from_micros(500_000 + 16 * MAX_PROOF_CHUNK_SIZE as u64);
/// `MIN_ATTESTATION_INCLUSION_DELAY_PQ`: an aggregate is tracked through the slot of the
/// first block that can include it.
const TRACKED_SLOTS: u64 = 2;
/// How many aggregates are tracked at once. A slot has at most 64 honest ones and three
/// slots are tracked; the rest is room for what peers announce and nobody signed.
const MAX_TRACKED: usize = 1024;
/// Every chunk.
const ALL: u64 = u64::MAX;

/// A message for one peer, and the digest of the topic it goes on.
type Outgoing = (PeerId, ObjectPieces, ForkDigest);

/// What is known of one peer about one aggregate.
#[derive(Default)]
struct View {
    /// The chunks it holds: announced, sent to this node, or received from it.
    has: u64,
    /// Whether it holds the header.
    header: bool,
    /// The chunks this node sent it. None is sent twice.
    sent: u64,
    /// This node's `have` as the peer was last told it.
    told: Option<u64>,
    /// The chunk requested from it and not received yet, and when.
    asked: Option<(u8, Instant)>,
}

/// One tracked aggregate.
struct Aggregate {
    /// The digest of the topic it is disseminated on: that of its slot's epoch.
    digest: ForkDigest,
    /// Held exactly when a chunk is.
    header: Option<SignedAggregateHeader>,
    chunks: Vec<Option<ProofChunk>>,
    peers: HashMap<PeerId, View>,
    /// Where the next round of announcements starts among the subscribed peers.
    cursor: usize,
    /// No chunk is requested any more: the proof is whole, or the node need not or
    /// cannot use it. What is held is still served.
    closed: bool,
}

impl Aggregate {
    fn new(digest: ForkDigest) -> Self {
        Self {
            digest,
            header: None,
            chunks: vec![None; TOTAL_PROOF_CHUNKS],
            peers: HashMap::new(),
            cursor: 0,
            closed: false,
        }
    }

    /// The chunks held, chunk `i` at bit `i`.
    fn have(&self) -> u64 {
        bitmap(&self.chunks)
    }

    /// The message that carries chunk `index` to `peer`: with the header unless the
    /// peer is known to hold it, and with this node's `have`.
    fn piece(&mut self, id: &AggregateId, peer: PeerId, index: usize) -> Option<Outgoing> {
        let have = self.have();
        let chunk = self.chunks.get(index)?.clone()?;
        let view = self.peers.entry(peer).or_default();
        if view.sent & (1 << index) != 0 {
            return None;
        }
        let header = (!view.header).then(|| self.header.clone()).flatten();
        let piece = AggregatePiece {
            signed_header: SszList::try_from(header.into_iter().collect::<Vec<_>>()).ok()?,
            chunk,
        };
        view.sent |= 1 << index;
        view.has |= 1 << index;
        view.header = true;
        view.told = Some(have);
        Some((peer, message(id, have, 0, Some(&piece)), self.digest))
    }
}

fn bitmap(chunks: &[Option<ProofChunk>]) -> u64 {
    chunks
        .iter()
        .enumerate()
        .filter(|(_, chunk)| chunk.is_some())
        .fold(0, |have, (index, _)| have | 1 << index)
}

fn message(
    id: &AggregateId,
    have: u64,
    request: u64,
    piece: Option<&AggregatePiece>,
) -> ObjectPieces {
    ObjectPieces {
        object_id: id.to_ssz(),
        metadata: Some(ProofChunkMetadata { have, request }.to_ssz()),
        pieces: piece.map(SszEncode::to_ssz),
    }
}

/// The aggregates tracked and the peers on their topics.
#[derive(Default)]
struct Tracker {
    aggregates: HashMap<AggregateId, Aggregate>,
    /// The peers subscribed to the topic of each digest, in the order they subscribed.
    peers: HashMap<ForkDigest, Vec<PeerId>>,
    digests: ForkDigests,
}

impl Tracker {
    fn subscription(&mut self, digest: ForkDigest, peer: PeerId, subscribed: bool) {
        let peers = self.peers.entry(digest).or_default();
        peers.retain(|known| *known != peer);
        if subscribed {
            return peers.push(peer);
        }
        if peers.is_empty() {
            self.peers.remove(&digest);
        }
        // A peer that comes back starts over: it may hold nothing it held.
        let on_it = |aggregate: &&mut Aggregate| aggregate.digest == digest;
        for aggregate in self.aggregates.values_mut().filter(on_it) {
            aggregate.peers.remove(&peer);
        }
    }

    /// Whether a message about `id` is to be read at `now`, tracking the aggregate from
    /// here on if it was not: its tracking window is open, the node holds no header of
    /// another aggregate of the same slot and aggregator, and there is room.
    fn track(&mut self, id: &AggregateId, now: Slot) -> bool {
        if id.slot > now || now.0 > id.slot.0.saturating_add(TRACKED_SLOTS) {
            return false;
        }
        if self.aggregates.contains_key(id) {
            return true;
        }
        let rival = self.aggregates.iter().any(|(other, aggregate)| {
            other.slot == id.slot
                && other.aggregator_index == id.aggregator_index
                && aggregate.header.is_some()
        });
        if rival || self.aggregates.len() >= MAX_TRACKED {
            return false;
        }
        let digest = self.digests.at(id.slot);
        self.aggregates.insert(*id, Aggregate::new(digest));
        true
    }

    /// How many peers are subscribed to the topic of `signed`.
    fn reached(&self, signed: &SignedAggregateAndProof) -> usize {
        let digest = self.digests.at(signed.message.aggregate.data.slot);
        subscribers(&self.peers, digest).len()
    }

    fn holds_header(&self, id: &AggregateId) -> bool {
        self.aggregates
            .get(id)
            .is_some_and(|aggregate| aggregate.header.is_some())
    }

    /// Stops fetching `id`.
    fn close(&mut self, id: &AggregateId) {
        if let Some(aggregate) = self.aggregates.get_mut(id) {
            aggregate.closed = true;
        }
    }

    /// One message of `peer` about a tracked aggregate: its metadata, its chunk, and
    /// `header` when the message brought one the node did not hold and it was found
    /// valid. Returns what is sent in answer — the chunks it asked for, and requests for
    /// what its `have` newly offers — and the aggregate if this chunk completed it. A peer
    /// that is not subscribed is sent nothing: there is no stream to send it on.
    fn on_message(
        &mut self,
        peer: PeerId,
        id: &AggregateId,
        metadata: Option<ProofChunkMetadata>,
        chunk: Option<ProofChunk>,
        header: Option<SignedAggregateHeader>,
        now: Instant,
    ) -> (Vec<Outgoing>, Option<SignedAggregateAndProof>) {
        let mut out = Vec::new();
        let Some(aggregate) = self.aggregates.get_mut(id) else {
            return (out, None);
        };
        let mut complete = None;
        if let Some(chunk) = chunk {
            // A header is kept only with a chunk that verifies against it.
            let root = aggregate.header.as_ref().or(header.as_ref());
            let root = root.map(|signed| signed.message.proof_chunks_root);
            if root.is_some_and(|root| woof::is_valid_chunk(&chunk, &root)) {
                let index = usize::from(chunk.index);
                let view = aggregate.peers.entry(peer).or_default();
                view.has |= 1 << index;
                view.header = true;
                if view.asked.is_some_and(|(asked, _)| asked == chunk.index) {
                    view.asked = None;
                }
                if aggregate.header.is_none() {
                    aggregate.header = header;
                }
                if aggregate.chunks[index].is_none() {
                    aggregate.chunks[index] = Some(chunk);
                    if aggregate.have() == ALL {
                        aggregate.closed = true;
                        complete = aggregate.header.as_ref().and_then(|header| {
                            woof::join(header, aggregate.chunks.iter().flatten())
                        });
                    }
                }
            }
        }
        let peers = subscribers(&self.peers, aggregate.digest);
        let subscribed = peers.contains(&peer);
        if let Some(metadata) = metadata {
            let view = aggregate.peers.entry(peer).or_default();
            view.has |= metadata.have;
            // A peer that holds a chunk verified it against the header.
            view.header |= metadata.have != 0;
            for index in 0..TOTAL_PROOF_CHUNKS {
                if subscribed && metadata.request & (1 << index) != 0 {
                    out.extend(aggregate.piece(id, peer, index));
                }
            }
        }
        Self::request(id, aggregate, peers, now, &mut out);
        (out, complete)
    }

    /// Requests chunks the node lacks from the peers that announced them: one at a time
    /// from each (`MAX_REQUESTS_PER_PEER`), none from two peers at once, and first the
    /// chunk the fewest peers announced. A request not answered in [`REQUEST_TIMEOUT`]
    /// is forgotten, which lets the chunk be requested again.
    ///
    /// Only the `subscribed` are asked. Another peer never sees the request, and for as long
    /// as the request lasts nobody else would be asked for that chunk.
    fn request(
        id: &AggregateId,
        aggregate: &mut Aggregate,
        subscribed: &[PeerId],
        now: Instant,
        out: &mut Vec<Outgoing>,
    ) {
        if aggregate.closed {
            return;
        }
        let have = aggregate.have();
        let mut holders = [0u32; TOTAL_PROOF_CHUNKS];
        let mut in_flight = 0u64;
        for view in aggregate.peers.values_mut() {
            if view
                .asked
                .is_some_and(|(_, at)| now.duration_since(at) >= REQUEST_TIMEOUT)
            {
                view.asked = None;
            }
            if let Some((index, _)) = view.asked {
                in_flight |= 1 << index;
            }
            for (index, count) in holders.iter_mut().enumerate() {
                *count += u32::from(view.has & (1 << index) != 0);
            }
        }
        for (peer, view) in &mut aggregate.peers {
            if view.asked.is_some() {
                continue;
            }
            let wanted = view.has & !have & !in_flight;
            let rarest = (0..TOTAL_PROOF_CHUNKS)
                .filter(|index| wanted & (1 << index) != 0)
                .min_by_key(|index| holders[*index]);
            if let Some(index) = rarest
                && subscribed.contains(peer)
            {
                in_flight |= 1 << index;
                view.asked = u8::try_from(index).ok().map(|index| (index, now));
                view.told = Some(have);
                out.push((*peer, message(id, have, 1 << index, None), aggregate.digest));
            }
        }
    }

    /// One round, [`ANNOUNCE_INTERVAL`] after the last: aggregates past their window are
    /// dropped, each aggregate's `have` is told to at most [`ANNOUNCE_PEERS`] subscribed
    /// peers that have not been told it and do not hold every chunk, and requests that
    /// timed out are made again.
    fn tick(&mut self, now: Instant, slot: Slot) -> Vec<Outgoing> {
        let mut out = Vec::new();
        self.aggregates
            .retain(|id, _| slot.0 <= id.slot.0.saturating_add(TRACKED_SLOTS));
        for (id, aggregate) in &mut self.aggregates {
            let have = aggregate.have();
            let mut announced = 0;
            let start = aggregate.cursor;
            let peers = subscribers(&self.peers, aggregate.digest);
            for offset in 0..peers.len() {
                if have == 0 || announced == ANNOUNCE_PEERS {
                    break;
                }
                let position = (start + offset) % peers.len();
                let peer = peers[position];
                let view = aggregate.peers.entry(peer).or_default();
                if view.told != Some(have) && view.has != ALL {
                    view.told = Some(have);
                    announced += 1;
                    aggregate.cursor = position + 1;
                    out.push((peer, message(id, have, 0, None), aggregate.digest));
                }
            }
            Self::request(id, aggregate, peers, now, &mut out);
        }
        out
    }

    /// Tracks one of this node's own aggregates, whole, and pushes each chunk to
    /// [`PUSH_PEERS`] subscribed peers, spread over all of them. The first chunk a peer
    /// gets brings the header.
    fn broadcast(&mut self, signed: &SignedAggregateAndProof) -> Vec<Outgoing> {
        let (header, chunks) = match woof::split(signed) {
            Ok(Some(parts)) => parts,
            Ok(None) => return Vec::new(),
            Err(error) => {
                tracing::error!(%error, "WOOF broadcast could not split its proof");
                return Vec::new();
            }
        };
        let id = woof::id(&header.message);
        let digest = self.digests.at(id.slot);
        let aggregate = self.aggregates.entry(id);
        let aggregate = aggregate.or_insert_with(|| Aggregate::new(digest));
        aggregate.header = Some(header);
        aggregate.chunks = chunks.into_iter().map(Some).collect();
        aggregate.closed = true;
        let peers = subscribers(&self.peers, digest);
        let mut out = Vec::new();
        for index in 0..TOTAL_PROOF_CHUNKS {
            for push in 0..PUSH_PEERS.min(peers.len()) {
                let peer = peers[(index * PUSH_PEERS + push) % peers.len()];
                out.extend(aggregate.piece(&id, peer, index));
            }
        }
        out
    }
}

fn subscribers(peers: &HashMap<ForkDigest, Vec<PeerId>>, digest: ForkDigest) -> &[PeerId] {
    peers.get(&digest).map_or(&[], Vec::as_slice)
}

enum Input {
    Message(ForkDigest, PeerId, ObjectPieces),
    Subscription(ForkDigest, PeerId, bool),
    Broadcast(Box<SignedAggregateAndProof>),
}

/// A cloneable handle to the WOOF task.
#[derive(Clone)]
pub struct WoofHandle(mpsc::UnboundedSender<Input>);

impl WoofHandle {
    /// What a peer said on the aggregates' Waggle topic of `digest`.
    pub fn message(&self, digest: ForkDigest, source: PeerId, message: ObjectPieces) {
        let _ = self.0.send(Input::Message(digest, source, message));
    }

    /// A peer subscribed to the topic of `digest`, or one of the two left it.
    pub fn subscription(&self, digest: ForkDigest, peer: PeerId, subscribed: bool) {
        let _ = self.0.send(Input::Subscription(digest, peer, subscribed));
    }

    /// Broadcasts one of this node's own aggregates, already through its validation.
    pub fn broadcast(&self, signed: SignedAggregateAndProof) {
        let _ = self.0.send(Input::Broadcast(Box::new(signed)));
    }
}

/// Starts the task. It stops when the last handle to it is dropped.
pub fn spawn(
    chain: ChainHandle,
    network: BeaconHandle,
    clock: Clock,
    digests: ForkDigests,
) -> WoofHandle {
    let (inputs, mut inbox) = mpsc::unbounded_channel();
    let mut task = Task {
        tracker: Tracker {
            digests,
            ..Tracker::default()
        },
        chain,
        network,
        clock,
    };
    tokio::spawn(async move {
        let mut round = tokio::time::interval(ANNOUNCE_INTERVAL);
        round.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                input = inbox.recv() => match input {
                    Some(Input::Message(digest, peer, message)) => {
                        task.on_message(digest, peer, message).await;
                    }
                    Some(Input::Subscription(digest, peer, subscribed)) => {
                        tracing::debug!(
                            %peer, digest = %hex::encode(digest), subscribed,
                            "peer on the aggregates' waggle topic"
                        );
                        task.tracker.subscription(digest, peer, subscribed);
                    }
                    Some(Input::Broadcast(signed)) => {
                        let out = task.tracker.broadcast(&signed);
                        tracing::debug!(
                            slot = signed.message.aggregate.data.slot.0,
                            aggregator = signed.message.aggregator_index.0,
                            peers = task.tracker.reached(&signed),
                            messages = out.len(),
                            "aggregate pushed"
                        );
                        task.send(out).await;
                    }
                    None => return,
                },
                _ = round.tick() => {
                    let out = task.tracker.tick(Instant::now(), task.clock.position().0);
                    task.send(out).await;
                }
            }
        }
    });
    WoofHandle(inputs)
}

struct Task {
    tracker: Tracker,
    chain: ChainHandle,
    network: BeaconHandle,
    clock: Clock,
}

impl Task {
    async fn send(&self, out: Vec<Outgoing>) {
        for (peer, message, digest) in out {
            let topic = GossipTopic::new(GossipKind::AggregateAndProof, digest);
            let _ = self.network.waggle(topic, peer, message).await;
        }
    }

    /// The EIP's "Validation", in its order: the message is well-formed, its aggregate
    /// is one to track and of the topic's digest, a header it brings that the node lacks is an aggregator's, and
    /// then the chunk and the metadata ([`Tracker::on_message`]).
    async fn on_message(&mut self, digest: ForkDigest, peer: PeerId, message: ObjectPieces) {
        let Ok(id) = AggregateId::from_ssz_bytes(&message.object_id) else {
            return;
        };
        let metadata = message
            .metadata
            .as_deref()
            .map(ProofChunkMetadata::from_ssz_bytes);
        let piece = message
            .pieces
            .as_deref()
            .map(AggregatePiece::from_ssz_bytes);
        let (Ok(metadata), Ok(piece)) = (metadata.transpose(), piece.transpose()) else {
            return tracing::debug!(%peer, "malformed waggle message");
        };
        if self.tracker.digests.at(id.slot) != digest
            || !self.tracker.track(&id, self.clock.position().0)
        {
            return;
        }
        let mut header = None;
        if let Some(piece) = &piece
            && !self.tracker.holds_header(&id)
            && let Some(signed) = piece.signed_header.first()
            && woof::id(&signed.message) == id
            && woof::is_valid_chunk(&piece.chunk, &signed.message.proof_chunks_root)
        {
            match self
                .chain
                .gossip(Gossip::AggregateHeader(signed.clone()))
                .await
            {
                Ok(()) => header = Some(signed.clone()),
                Err(reason) if reason == SEEN => return self.tracker.close(&id),
                Err(reason) => {
                    return tracing::debug!(slot = id.slot.0, %reason, %peer, "aggregate header refused");
                }
            }
        }
        let chunk = piece.map(|piece| piece.chunk);
        let (out, complete) =
            self.tracker
                .on_message(peer, &id, metadata, chunk, header, Instant::now());
        self.send(out).await;
        if let Some(signed) = complete {
            let voters = signed.message.aggregate.aggregation_bits.count_ones();
            let result = self.chain.submit(Gossip::Aggregate(signed)).await;
            tracing::debug!(
                slot = id.slot.0,
                aggregator = id.aggregator_index.0,
                voters,
                ?result,
                "aggregate received"
            );
        }
    }
}

#[cfg(test)]
mod network_tests;

#[cfg(test)]
mod tests;
