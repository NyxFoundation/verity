//! Range sync: fetching a peer's chain by slot range and importing it.
//!
//! A batch is two requests — blocks, then the payload envelopes of the same slots — imported
//! in slot order, each block before its own envelope, because the next block may build on
//! that payload and the store refuses a block whose full parent it has not seen verified.
//!
//! Nothing here judges what it fetches. Linkage, signatures, the state root and the
//! envelope's match to its bid are all the chain task's verdict (`super::chain`); a peer
//! that serves something the store rejects ends the sync with that reason.
//!
//! The range starts *at* the head's slot, not after it: the head may be a block whose
//! envelope never arrived, and asking again for its slot is how that payload is recovered.

use std::collections::HashMap;

use libssz::SszDecode;
use verity_chain::gloas::Invalid;
use verity_chain::gloas::fork_choice::UNKNOWN_PARENT;
use verity_p2p::beacon::{
    BeaconHandle, BlocksByRangeRequest, Chunk, EnvelopesByRangeRequest, MAX_REQUEST_BLOCKS,
    Request, Response,
};
use verity_p2p::{ErrorCode, PeerId, RequestError};
use verity_types::gloas::{ForkDigest, SignedBeaconBlock, SignedExecutionPayloadEnvelope};
use verity_types::{Bytes32, Slot};

use super::chain::ChainHandle;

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
}

/// Fetches `[head slot, to_slot]` from `peer` and imports it.
///
/// When the peer's chain does not link to this node's head — the two are on different
/// forks — the sync restarts once from the finalized block, which every chain this node can
/// follow descends from.
///
/// # Errors
///
/// [`SyncError`] for the first request that failed or import the store rejected. What was
/// imported before it stays imported.
pub async fn sync(
    handle: &BeaconHandle,
    chain: &ChainHandle,
    peer: PeerId,
    fork_digest: ForkDigest,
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
            fork_digest,
            Request::BlocksByRange(BlocksByRangeRequest {
                start_slot: Slot(start),
                count,
                step: 1,
            }),
            "Gloas block",
        )
        .await?;
        // An empty range has no envelopes to ask for.
        let envelopes: Vec<SignedExecutionPayloadEnvelope> = if blocks.is_empty() {
            Vec::new()
        } else {
            fetch(
                handle,
                peer,
                fork_digest,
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

        let mut unlinked = false;
        for block in blocks {
            let slot = block.message.slot;
            let root = match chain.import_block(block).await {
                Ok(root) => root,
                Err(reason) if reason == UNKNOWN_PARENT && !restarted => {
                    unlinked = true;
                    break;
                }
                Err(reason) => return Err(SyncError::Rejected { slot, reason }),
            };
            report.blocks += 1;
            if let Some(envelope) = envelopes.remove(&root) {
                chain
                    .import_envelope(envelope)
                    .await
                    .map_err(|reason| SyncError::Rejected { slot, reason })?;
                report.envelopes += 1;
            }
        }
        if unlinked {
            restarted = true;
            start = chain.view().finalized_slot.0;
            tracing::info!(%peer, start, "the peer's chain does not link to the head; restarting from the finalized block");
            continue;
        }
        tracing::debug!(%peer, start, count, "synced a range");
        start += count;
    }
    Ok(report)
}

/// One by-range request, its chunks decoded.
async fn fetch<T: SszDecode>(
    handle: &BeaconHandle,
    peer: PeerId,
    fork_digest: ForkDigest,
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
        .map(|chunk| decode_chunk(chunk, fork_digest, what))
        .collect()
}

fn decode_chunk<T: SszDecode>(
    chunk: &Chunk,
    fork_digest: ForkDigest,
    what: &'static str,
) -> Result<T, SyncError> {
    if chunk.fork_digest != fork_digest {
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
    use super::*;

    const DIGEST: ForkDigest = [0x25, 0x4f, 0xa0, 0xbf];

    #[test]
    fn should_refuse_a_chunk_typed_by_another_fork() {
        let chunk = Chunk {
            fork_digest: [0, 0, 0, 1],
            payload: Vec::new(),
        };
        assert_eq!(
            decode_chunk::<SignedBeaconBlock>(&chunk, DIGEST, "Gloas block"),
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
            decode_chunk::<SignedBeaconBlock>(&chunk, DIGEST, "Gloas block"),
            Err(SyncError::Undecodable {
                what: "Gloas block",
                bytes: 3
            })
        );
    }
}
