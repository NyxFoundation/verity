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
use verity_p2p::beacon::{BeaconHandle, GossipKind, ObjectPieces};
use verity_types::Slot;
use verity_types::beacon::woof::{MAX_PROOF_CHUNK_SIZE, TOTAL_PROOF_CHUNKS};
use verity_types::beacon::{
    AggregateId, AggregatePiece, ProofChunk, ProofChunkMetadata, SignedAggregateAndProof,
    SignedAggregateHeader,
};

use super::chain::{ChainHandle, Clock, Gossip};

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

/// A message for one peer.
type Outgoing = (PeerId, ObjectPieces);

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
    fn new() -> Self {
        Self {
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
        Some((peer, message(id, have, 0, Some(&piece))))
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

/// The aggregates tracked and the peers on the topic.
#[derive(Default)]
struct Tracker {
    aggregates: HashMap<AggregateId, Aggregate>,
    /// The peers subscribed to the topic, in the order they subscribed.
    peers: Vec<PeerId>,
}

impl Tracker {
    fn subscription(&mut self, peer: PeerId, subscribed: bool) {
        self.peers.retain(|known| *known != peer);
        if subscribed {
            self.peers.push(peer);
        } else {
            // A peer that comes back starts over: it may hold nothing it held.
            for aggregate in self.aggregates.values_mut() {
                aggregate.peers.remove(&peer);
            }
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
        self.aggregates.insert(*id, Aggregate::new());
        true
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
    /// what its `have` newly offers — and the aggregate if this chunk completed it.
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
        if let Some(metadata) = metadata {
            let view = aggregate.peers.entry(peer).or_default();
            view.has |= metadata.have;
            // A peer that holds a chunk verified it against the header.
            view.header |= metadata.have != 0;
            for index in 0..TOTAL_PROOF_CHUNKS {
                if metadata.request & (1 << index) != 0 {
                    out.extend(aggregate.piece(id, peer, index));
                }
            }
        }
        Self::request(id, aggregate, now, &mut out);
        (out, complete)
    }

    /// Requests chunks the node lacks from the peers that announced them: one at a time
    /// from each (`MAX_REQUESTS_PER_PEER`), none from two peers at once, and first the
    /// chunk the fewest peers announced. A request not answered in [`REQUEST_TIMEOUT`]
    /// is forgotten, which lets the chunk be requested again.
    fn request(id: &AggregateId, aggregate: &mut Aggregate, now: Instant, out: &mut Vec<Outgoing>) {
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
            if let Some(index) = rarest {
                in_flight |= 1 << index;
                view.asked = u8::try_from(index).ok().map(|index| (index, now));
                view.told = Some(have);
                out.push((*peer, message(id, have, 1 << index, None)));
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
            for offset in 0..self.peers.len() {
                if have == 0 || announced == ANNOUNCE_PEERS {
                    break;
                }
                let position = (start + offset) % self.peers.len();
                let peer = self.peers[position];
                let view = aggregate.peers.entry(peer).or_default();
                if view.told != Some(have) && view.has != ALL {
                    view.told = Some(have);
                    announced += 1;
                    aggregate.cursor = position + 1;
                    out.push((peer, message(id, have, 0, None)));
                }
            }
            Self::request(id, aggregate, now, &mut out);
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
        let aggregate = self.aggregates.entry(id).or_insert_with(Aggregate::new);
        aggregate.header = Some(header);
        aggregate.chunks = chunks.into_iter().map(Some).collect();
        aggregate.closed = true;
        let mut out = Vec::new();
        for index in 0..TOTAL_PROOF_CHUNKS {
            for push in 0..PUSH_PEERS.min(self.peers.len()) {
                let peer = self.peers[(index * PUSH_PEERS + push) % self.peers.len()];
                out.extend(aggregate.piece(&id, peer, index));
            }
        }
        out
    }
}

enum Input {
    Message(PeerId, ObjectPieces),
    Subscription(PeerId, bool),
    Broadcast(Box<SignedAggregateAndProof>),
}

/// A cloneable handle to the WOOF task.
#[derive(Clone)]
pub struct WoofHandle(mpsc::UnboundedSender<Input>);

impl WoofHandle {
    /// What a peer said on the aggregates' Waggle topic.
    pub fn message(&self, source: PeerId, message: ObjectPieces) {
        let _ = self.0.send(Input::Message(source, message));
    }

    /// A peer subscribed to the topic, or left it.
    pub fn subscription(&self, peer: PeerId, subscribed: bool) {
        let _ = self.0.send(Input::Subscription(peer, subscribed));
    }

    /// Broadcasts one of this node's own aggregates, already through its validation.
    pub fn broadcast(&self, signed: SignedAggregateAndProof) {
        let _ = self.0.send(Input::Broadcast(Box::new(signed)));
    }
}

/// Starts the task. It stops when the last handle to it is dropped.
pub fn spawn(chain: ChainHandle, network: BeaconHandle, clock: Clock) -> WoofHandle {
    let (inputs, mut inbox) = mpsc::unbounded_channel();
    let mut task = Task {
        tracker: Tracker::default(),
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
                    Some(Input::Message(peer, message)) => task.on_message(peer, message).await,
                    Some(Input::Subscription(peer, subscribed)) => {
                        tracing::debug!(%peer, subscribed, "peer on the aggregates' waggle topic");
                        task.tracker.subscription(peer, subscribed);
                    }
                    Some(Input::Broadcast(signed)) => {
                        let out = task.tracker.broadcast(&signed);
                        tracing::debug!(
                            slot = signed.message.aggregate.data.slot.0,
                            aggregator = signed.message.aggregator_index.0,
                            peers = task.tracker.peers.len(),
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
        for (peer, message) in out {
            let _ = self
                .network
                .waggle(GossipKind::AggregateAndProof, peer, message)
                .await;
        }
    }

    /// The EIP's "Validation", in its order: the message is well-formed, its aggregate
    /// is one to track, a header it brings that the node lacks is an aggregator's, and
    /// then the chunk and the metadata ([`Tracker::on_message`]).
    async fn on_message(&mut self, peer: PeerId, message: ObjectPieces) {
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
        if !self.tracker.track(&id, self.clock.position().0) {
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
mod tests {
    use verity_chain::beacon::validator::{AttesterDuty, single_vote};
    use verity_types::ValidatorIndex;
    use verity_types::beacon::{
        AggregateAndProof, AttestationData, AttestationProof, XmssSignature,
    };

    use super::*;

    type Split = (
        SignedAggregateAndProof,
        AggregateId,
        SignedAggregateHeader,
        Vec<ProofChunk>,
    );

    /// An aggregate of slot 100 with a proof of `len` bytes, whole and split.
    fn aggregate(len: usize) -> Split {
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
            slot: Slot(100),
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
            tracker.subscription(peer, true);
        }
        let out = tracker.broadcast(&signed);
        assert_eq!(out.len(), TOTAL_PROOF_CHUNKS * PUSH_PEERS);
        for peer in peers {
            let mine: Vec<_> = out.iter().filter(|(to, _)| *to == peer).collect();
            assert!(mine.len() >= TOTAL_PROOF_CHUNKS * PUSH_PEERS / 3);
            for (position, (_, message)) in mine.iter().enumerate() {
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
            for (to, message) in out {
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
            tracker.subscription(*peer, true);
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
}
