//! Range sync: fetching a peer's chain by slot range and importing it.
//!
//! A batch is two requests — blocks, then the payload envelopes of the same slots — imported
//! in slot order, each block before its own envelope, because the next block may build on
//! that payload and the store refuses a block whose full parent it has not seen verified.
//! When a block of the batch commits to blobs there is a third: the sidecars of this node's
//! custody columns over the same slots, each handed in between its block and its envelope.
//!
//! The peer is asked for every column this node keeps and serves the ones *it* keeps; a
//! column it does not have is not waited for (`super::chain`, on payloads fetched by
//! range). Choosing peers by the custody they advertise is what a larger network needs
//! here, and is not done.
//!
//! Nothing here judges what it fetches. Linkage, signatures, the state root and the
//! envelope's match to its bid are all the chain task's verdict (`super::chain`); a peer
//! that serves something the store rejects ends the sync with that reason.
//!
//! The range starts *at* the head's slot, not after it: the head may be a block whose
//! envelope never arrived, and asking again for its slot is how that payload is recovered.

use std::collections::HashMap;

use libssz::SszDecode;
use verity_chain::beacon::Invalid;
use verity_chain::beacon::fork_choice::{PARENT_PAYLOAD_UNVERIFIED, UNKNOWN_PARENT};
use verity_chain::beacon::gossip::SEEN;
use verity_p2p::beacon::{
    BeaconHandle, BlocksByRangeRequest, Chunk, ColumnsByRangeRequest, ColumnsByRootIdentifier,
    EnvelopesByRangeRequest, MAX_REQUEST_BLOCKS, Request, Response,
};
use verity_p2p::{ErrorCode, PeerId, RequestError};
use verity_types::beacon::{
    DataColumnSidecar, ForkDigest, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

use super::chain::{ChainHandle, DATA_UNAVAILABLE, Gossip, SeenEnvelope};
use super::config::ForkDigests;

/// Slots asked for in one request. Half the protocol maximum: a batch is two requests
/// (blocks, then envelopes), and a smaller one keeps a slow peer inside the response timeout.
pub const BATCH_SLOTS: u64 = MAX_REQUEST_BLOCKS / 2;

/// Why a sync stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// The request did not complete.
    Request(RequestError),
    /// The peer answered with an error response.
    Refused {
        /// Its code.
        code: ErrorCode,
        /// Its explanation. Untrusted.
        message: String,
    },
    /// The peer answered with something other than chunks.
    WrongResponse,
    /// A chunk is typed by a fork this node is not on.
    ForeignFork {
        /// The chunk's context bytes.
        fork_digest: ForkDigest,
    },
    /// A chunk is not the SSZ its fork digest says it is.
    Undecodable {
        /// Which container was expected.
        what: &'static str,
        /// The chunk's length.
        bytes: usize,
    },
    /// The chain task rejected a block or an envelope the peer served.
    Rejected {
        /// The slot of the block concerned.
        slot: Slot,
        /// Why.
        reason: Invalid,
    },
}

impl core::fmt::Display for SyncError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Request(error) => write!(f, "{error}"),
            Self::Refused { code, message } => write!(f, "peer refused ({code:?}): {message}"),
            Self::WrongResponse => write!(f, "peer answered with the wrong response type"),
            Self::ForeignFork { fork_digest } => write!(
                f,
                "chunk is typed by fork 0x{}, which this node is not on",
                hex::encode(fork_digest)
            ),
            Self::Undecodable { what, bytes } => {
                write!(f, "a {bytes}-byte chunk is not a {what}")
            }
            Self::Rejected { slot, reason } => {
                write!(f, "slot {} was rejected: {reason}", slot.0)
            }
        }
    }
}

/// What a sync imported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Blocks the store accepted, including ones it already held.
    pub blocks: u64,
    /// Envelopes the store accepted.
    pub envelopes: u64,
    /// Column sidecars verified and kept.
    pub columns: u64,
}

/// Fetches `[head slot, to_slot]` from `peer` and imports it.
///
/// When the peer's chain does not link to this node's head, the sync restarts once from the
/// finalized block, which every chain this node can follow descends from. Either the two are
/// on different forks, or the peer's goes on with a payload this node missed: one below the
/// head, when a block on top of it left the payload out, is in no range that starts there.
///
/// # Errors
///
/// [`SyncError`] for the first request that failed or import the store rejected. What was
/// imported before it stays imported.
pub async fn sync(
    handle: &BeaconHandle,
    chain: &ChainHandle,
    peer: PeerId,
    fork_digests: &ForkDigests,
    to_slot: Slot,
) -> Result<SyncReport, SyncError> {
    let mut report = SyncReport::default();
    let mut start = chain.view().head.slot.0;
    let mut restarted = false;

    while start <= to_slot.0 {
        let count = BATCH_SLOTS.min(to_slot.0 - start + 1);
        let blocks: Vec<SignedBeaconBlock> = fetch(
            handle,
            peer,
            fork_digests,
            Request::BlocksByRange(BlocksByRangeRequest {
                start_slot: Slot(start),
                count,
                step: 1,
            }),
            "block",
        )
        .await?;
        // An empty range has no envelopes to ask for.
        let envelopes: Vec<SignedExecutionPayloadEnvelope> = if blocks.is_empty() {
            Vec::new()
        } else {
            fetch(
                handle,
                peer,
                fork_digests,
                Request::EnvelopesByRange(EnvelopesByRangeRequest {
                    start_slot: Slot(start),
                    count,
                }),
                "Gloas payload envelope",
            )
            .await?
        };
        let mut envelopes: HashMap<Bytes32, SignedExecutionPayloadEnvelope> = envelopes
            .into_iter()
            .map(|envelope| (envelope.message.beacon_block_root, envelope))
            .collect();
        let commits = |block: &SignedBeaconBlock| {
            let bid = &block.message.body.signed_execution_payload_bid.message;
            !bid.blob_kzg_commitments.is_empty()
        };
        let mut sidecars: HashMap<Bytes32, Vec<DataColumnSidecar>> = HashMap::new();
        if blocks.iter().any(commits) && !chain.custody().is_empty() {
            let request = Request::ColumnsByRange(ColumnsByRangeRequest {
                start_slot: Slot(start),
                count,
                columns: chain.custody().to_vec().try_into().unwrap_or_default(),
            });
            for sidecar in columns(handle, peer, fork_digests, request).await {
                sidecars
                    .entry(sidecar.beacon_block_root)
                    .or_default()
                    .push(sidecar);
            }
        }

        let mut unlinked = false;
        for block in blocks {
            let slot = block.message.slot;
            let root = match chain.import_block(block).await {
                Ok(root) => root,
                Err(reason)
                    if (reason == UNKNOWN_PARENT || reason == PARENT_PAYLOAD_UNVERIFIED)
                        && !restarted =>
                {
                    unlinked = true;
                    break;
                }
                Err(reason) => return Err(SyncError::Rejected { slot, reason }),
            };
            report.blocks += 1;
            for sidecar in sidecars.remove(&root).unwrap_or_default() {
                let index = sidecar.index;
                match chain.submit(Gossip::Column(sidecar, None)).await {
                    Ok(()) => report.columns += 1,
                    Err(reason) if reason == SEEN => {}
                    Err(reason) => {
                        tracing::debug!(%peer, slot = slot.0, index, %reason, "served column refused");
                    }
                }
            }
            if let Some(envelope) = envelopes.remove(&root) {
                match chain.import_synced_envelope(envelope).await {
                    Ok(()) => report.envelopes += 1,
                    // The head's payload, asked for again with its slot.
                    Err(reason) if reason == SEEN => {}
                    Err(reason) => return Err(SyncError::Rejected { slot, reason }),
                }
            }
        }
        if unlinked {
            restarted = true;
            start = chain.view().finalized_slot.0;
            tracing::info!(%peer, start, "the peer's chain does not link to what is held; restarting from the finalized block");
            continue;
        }
        tracing::debug!(%peer, start, count, "synced a range");
        start += count;
    }
    Ok(report)
}

/// Fetches the payload of `block_root`'s block from `peer` by root, with the columns it
/// waits for, and imports it. Says whether the chain holds the payload then.
pub async fn fetch_payload(
    handle: &BeaconHandle,
    chain: &ChainHandle,
    peer: PeerId,
    fork_digests: &ForkDigests,
    block_root: Bytes32,
) -> bool {
    let request = Request::EnvelopesByRoot(vec![block_root].try_into().unwrap_or_default());
    let fetched: Result<Vec<SignedExecutionPayloadEnvelope>, _> =
        fetch(handle, peer, fork_digests, request, "payload envelope").await;
    let envelope = match fetched {
        Ok(envelopes) => envelopes
            .into_iter()
            .find(|envelope| envelope.message.beacon_block_root == block_root),
        Err(error) => {
            tracing::debug!(%peer, %error, "no payload from the peer");
            None
        }
    };
    let Some(envelope) = envelope.map(SeenEnvelope::now) else {
        return false;
    };
    let mut result = chain.import_envelope(envelope.clone()).await;
    if result == Err(DATA_UNAVAILABLE) {
        result = import_with_columns(handle, chain, peer, fork_digests, envelope).await;
    }
    let held = result.is_ok() || result == Err(SEEN);
    tracing::info!(%peer, block_root = %hex::encode(block_root), held, "missed payload fetched");
    held
}

/// Imports `envelope`, whose block's columns are not all here, once `peer` was asked for
/// the missing ones.
///
/// # Errors
///
/// [`DATA_UNAVAILABLE`] while columns are still missing, or the [`Invalid`] the store
/// rejected the envelope with — [`SEEN`] when the last column brought it in already.
pub async fn import_with_columns(
    handle: &BeaconHandle,
    chain: &ChainHandle,
    peer: PeerId,
    fork_digests: &ForkDigests,
    envelope: SeenEnvelope,
) -> Result<(), Invalid> {
    let block_root = envelope.envelope.message.beacon_block_root;
    let missing = chain.missing_columns(block_root).await.unwrap_or_default();
    if !missing.is_empty() {
        let asked = missing.len();
        let kept = fetch_columns(handle, chain, peer, fork_digests, block_root, missing).await;
        tracing::debug!(block_root = %hex::encode(block_root), asked, kept, %peer, "columns fetched by root");
    }
    chain.import_envelope(envelope).await
}

/// The sidecars a column request brought. A refusal or a failure is no sidecar: columns
/// are a peer's to have or not, and their absence is the chain task's to judge.
async fn columns(
    handle: &BeaconHandle,
    peer: PeerId,
    fork_digests: &ForkDigests,
    request: Request,
) -> Vec<DataColumnSidecar> {
    match fetch(handle, peer, fork_digests, request, "data column sidecar").await {
        Ok(sidecars) => sidecars,
        Err(error) => {
            tracing::debug!(%peer, %error, "no columns from the peer");
            Vec::new()
        }
    }
}

/// Fetches `columns` of `block_root`'s block from `peer` and hands them to the chain
/// task, which verifies them and applies the envelope that was waiting for them. Returns
/// how many were kept.
async fn fetch_columns(
    handle: &BeaconHandle,
    chain: &ChainHandle,
    peer: PeerId,
    fork_digests: &ForkDigests,
    block_root: Bytes32,
    missing: Vec<u64>,
) -> u64 {
    let identifier = ColumnsByRootIdentifier {
        block_root,
        columns: missing.try_into().unwrap_or_default(),
    };
    let request = Request::ColumnsByRoot(vec![identifier].try_into().unwrap_or_default());
    let mut kept = 0;
    for sidecar in columns(handle, peer, fork_digests, request).await {
        if chain.submit(Gossip::Column(sidecar, None)).await.is_ok() {
            kept += 1;
        }
    }
    kept
}

/// One by-range request, its chunks decoded.
async fn fetch<T: SszDecode>(
    handle: &BeaconHandle,
    peer: PeerId,
    fork_digests: &ForkDigests,
    request: Request,
    what: &'static str,
) -> Result<Vec<T>, SyncError> {
    let chunks = match handle.request(peer, request).await {
        Ok(Response::Chunks(chunks)) => chunks,
        Ok(Response::Error { code, message }) => {
            return Err(SyncError::Refused { code, message });
        }
        Ok(Response::Status(_) | Response::Pong(_) | Response::MetaData(_) | Response::None) => {
            return Err(SyncError::WrongResponse);
        }
        Err(error) => return Err(SyncError::Request(error)),
    };
    chunks
        .iter()
        .map(|chunk| decode_chunk(chunk, fork_digests, what))
        .collect()
}

/// A chunk's container. Its context must name a fork of this network; which one it is
/// the container says itself (`verity_types::beacon`'s layouts).
fn decode_chunk<T: SszDecode>(
    chunk: &Chunk,
    fork_digests: &ForkDigests,
    what: &'static str,
) -> Result<T, SyncError> {
    if !fork_digests.knows(chunk.fork_digest) {
        return Err(SyncError::ForeignFork {
            fork_digest: chunk.fork_digest,
        });
    }
    T::from_ssz_bytes(&chunk.payload).map_err(|_| SyncError::Undecodable {
        what,
        bytes: chunk.payload.len(),
    })
}

#[cfg(test)]
mod tests {
    use libssz::SszEncode;
    use verity_chain::beacon::helpers;
    use verity_p2p::beacon::{BeaconConfig, BeaconEvent, BeaconEvents};
    use verity_p2p::{Multiaddr, identity::Keypair};

    use super::super::chain::scripted::{self, Taken, block, envelope};
    use super::*;

    const DIGEST: ForkDigest = [0x25, 0x4f, 0xa0, 0xbf];

    fn digests() -> ForkDigests {
        ForkDigests::of([(0, DIGEST), (8, [9; 4])])
    }

    #[test]
    fn should_refuse_a_chunk_typed_by_another_fork() {
        let chunk = Chunk {
            fork_digest: [0, 0, 0, 1],
            payload: Vec::new(),
        };
        assert_eq!(
            decode_chunk::<SignedBeaconBlock>(&chunk, &digests(), "block"),
            Err(SyncError::ForeignFork {
                fork_digest: [0, 0, 0, 1]
            })
        );
    }

    #[test]
    fn should_refuse_a_chunk_that_is_not_the_container_its_fork_promises() {
        let chunk = Chunk {
            fork_digest: DIGEST,
            payload: vec![1, 2, 3],
        };
        assert_eq!(
            decode_chunk::<SignedBeaconBlock>(&chunk, &digests(), "block"),
            Err(SyncError::Undecodable {
                what: "block",
                bytes: 3
            })
        );
    }
    async fn network() -> (BeaconHandle, BeaconEvents, Multiaddr) {
        let listen = vec!["/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr")];
        let config = BeaconConfig::new(Keypair::generate_secp256k1(), listen, DIGEST);
        let (handle, mut events, _) = verity_p2p::beacon::spawn(config).await.expect("a node");
        loop {
            if let Some(BeaconEvent::NewListenAddr(address)) = events.recv().await {
                return (handle, events, address);
            }
        }
    }

    /// Serves `held` by range and nothing by root.
    async fn serve(
        handle: BeaconHandle,
        mut events: BeaconEvents,
        held: Vec<(SignedBeaconBlock, SignedExecutionPayloadEnvelope)>,
    ) {
        while let Some(event) = events.recv().await {
            let BeaconEvent::DataRequest {
                request, channel, ..
            } = event
            else {
                continue;
            };
            let within = |start: Slot, count: u64| {
                held.iter().filter(move |(block, _)| {
                    (start.0..start.0 + count).contains(&block.message.slot.0)
                })
            };
            let payloads: Vec<Vec<u8>> = match request {
                Request::BlocksByRange(by) => within(by.start_slot, by.count)
                    .map(|(block, _)| block.to_ssz())
                    .collect(),
                Request::EnvelopesByRange(by) => within(by.start_slot, by.count)
                    .map(|(_, envelope)| envelope.to_ssz())
                    .collect(),
                _ => Vec::new(),
            };
            let chunks = payloads.into_iter().map(|payload| Chunk {
                fork_digest: DIGEST,
                payload,
            });
            let _ = handle
                .respond(channel, Response::Chunks(chunks.collect()))
                .await;
        }
    }

    #[tokio::test]
    async fn should_sync_past_a_payload_that_is_missing_below_the_head() {
        let root = |block: &SignedBeaconBlock| helpers::root(&block.message);
        // The node missed the payload of slot 2, and its own block on slot 3 left it out. The
        // peer's chain went on with the payload.
        let anchor = block(1, [0; 32], 0xa0, 0);
        let missed = block(2, root(&anchor), 0xa1, 0xa0);
        let own = block(3, root(&missed), 0xa2, 0xa0);
        let theirs = block(4, root(&missed), 0xa3, 0xa1);
        let (chain, mut taken) = scripted::spawn(anchor.clone());
        for held in [&missed, &own] {
            chain.import_block(held.clone()).await.expect("it links");
            assert_eq!(taken.recv().await, Some(Taken::Block(root(held))));
        }

        let (peer, peer_events, address) = network().await;
        let peer_id = peer.local_peer_id();
        let held = [(&anchor, 0xa0), (&missed, 0xa1), (&theirs, 0xa3)]
            .map(|(block, hash)| (block.clone(), envelope(root(block), hash)));
        tokio::spawn(serve(peer, peer_events, held.to_vec()));
        let (node, mut events, _) = network().await;
        node.dial(address).await.expect("a dial");
        while !matches!(
            events.recv().await.expect("the node runs"),
            BeaconEvent::PeerConnected { .. }
        ) {}

        sync(&node, &chain, peer_id, &digests(), Slot(4))
            .await
            .expect("the sync completes");
        assert_eq!(taken.recv().await, Some(Taken::Payload(root(&missed))));
        assert_eq!(taken.recv().await, Some(Taken::Block(root(&theirs))));
        assert_eq!(taken.recv().await, Some(Taken::Payload(root(&theirs))));
    }

    #[tokio::test]
    async fn should_give_up_when_the_peer_does_not_serve_the_missing_payload() {
        let root = |block: &SignedBeaconBlock| helpers::root(&block.message);
        let anchor = block(1, [0; 32], 0xa0, 0);
        let missed = block(2, root(&anchor), 0xa1, 0xa0);
        let theirs = block(3, root(&missed), 0xa2, 0xa1);
        let (chain, _taken) = scripted::spawn(anchor.clone());

        let (peer, peer_events, address) = network().await;
        let peer_id = peer.local_peer_id();
        // The envelope it has for the missed one is some other block's.
        let held = vec![
            (missed.clone(), envelope([9; 32], 0xa1)),
            (theirs.clone(), envelope(root(&theirs), 0xa2)),
        ];
        tokio::spawn(serve(peer, peer_events, held));
        let (node, mut events, _) = network().await;
        node.dial(address).await.expect("a dial");
        while !matches!(
            events.recv().await.expect("the node runs"),
            BeaconEvent::PeerConnected { .. }
        ) {}

        assert_eq!(
            sync(&node, &chain, peer_id, &digests(), Slot(3)).await,
            Err(SyncError::Rejected {
                slot: Slot(3),
                reason: PARENT_PAYLOAD_UNVERIFIED
            })
        );
    }
}
