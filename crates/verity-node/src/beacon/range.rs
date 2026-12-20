//! Walking a peer's chain by range, and checking what comes back.
//!
//! This is not sync. Sync imports what it fetches; nothing here can, because importing a
//! block means running the state transition and verifying its signatures. What a walk does
//! establish is narrower and still worth having: that the peer serves the two by-range
//! protocols in a form this node can read, and that the blocks it serves form one chain
//! descending from the node's own anchor, each with the payload its bid committed to.
//! Those are structural facts — hashes and equalities — and they are checked exactly.
//! Nothing fetched is kept, and none of it moves the node's `Status`.

use libssz::SszDecode;
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use verity_p2p::beacon::{
    BeaconHandle, BlocksByRangeRequest, Chunk, EnvelopesByRangeRequest, MAX_REQUEST_BLOCKS,
    Request, Response,
};
use verity_p2p::{ErrorCode, PeerId, RequestError};
use verity_types::gloas::{ForkDigest, SignedBeaconBlock, SignedExecutionPayloadEnvelope};
use verity_types::{Bytes32, Slot};

/// Slots asked for in one request. Half the protocol maximum: a batch is two requests
/// (blocks, then envelopes), and a smaller one keeps a slow peer inside the response timeout.
pub const BATCH_SLOTS: u64 = MAX_REQUEST_BLOCKS / 2;

/// Why a walk stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkError {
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
    /// A block lies outside the requested range, or does not follow the one before it.
    OutOfOrder {
        /// The offending block's slot.
        slot: Slot,
    },
    /// A block's parent is not the block that precedes it in the walk.
    Unlinked {
        /// The block's slot.
        slot: Slot,
        /// The parent it names.
        parent_root: Bytes32,
        /// The root the walk had reached.
        expected: Bytes32,
    },
    /// An envelope names a block the walk did not see, or a payload its block's bid did not
    /// commit to.
    StrayEnvelope {
        /// The block root the envelope names.
        beacon_block_root: Bytes32,
    },
}

impl core::fmt::Display for WalkError {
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
            Self::OutOfOrder { slot } => write!(f, "block at slot {} is out of order", slot.0),
            Self::Unlinked {
                slot,
                parent_root,
                expected,
            } => write!(
                f,
                "block at slot {} builds on 0x{}, not on 0x{}",
                slot.0,
                hex::encode(parent_root),
                hex::encode(expected)
            ),
            Self::StrayEnvelope { beacon_block_root } => write!(
                f,
                "envelope for 0x{} matches no block in its range",
                hex::encode(beacon_block_root)
            ),
        }
    }
}

/// One block the walk accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkedBlock {
    /// Its slot.
    pub slot: Slot,
    /// Its root.
    pub root: Bytes32,
    /// The execution block hash its bid committed to.
    pub payload_block_hash: Bytes32,
}

/// What a completed walk covered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalkReport {
    /// Blocks decoded and linked.
    pub blocks: u64,
    /// Envelopes decoded and matched to their blocks.
    pub envelopes: u64,
    /// The last block reached, if any.
    pub tip: Option<(Slot, Bytes32)>,
}

/// Decodes the blocks of one batch and checks that they extend `parent` in slot order
/// inside `[start, start + count)`.
///
/// # Errors
///
/// The first [`WalkError`] found; a batch is accepted whole or not at all.
pub fn check_blocks(
    chunks: &[Chunk],
    fork_digest: ForkDigest,
    start: Slot,
    count: u64,
    mut parent: Bytes32,
) -> Result<Vec<WalkedBlock>, WalkError> {
    let mut walked = Vec::with_capacity(chunks.len());
    let mut next_slot = start.0;
    for chunk in chunks {
        let signed: SignedBeaconBlock = decode_chunk(chunk, fork_digest, "Gloas block")?;
        let block = &signed.message;
        if block.slot.0 < next_slot || block.slot.0 >= start.0.saturating_add(count) {
            return Err(WalkError::OutOfOrder { slot: block.slot });
        }
        if block.parent_root != parent {
            return Err(WalkError::Unlinked {
                slot: block.slot,
                parent_root: block.parent_root,
                expected: parent,
            });
        }
        parent = block.hash_tree_root(&Sha2Hasher);
        next_slot = block.slot.0 + 1;
        walked.push(WalkedBlock {
            slot: block.slot,
            root: parent,
            payload_block_hash: block.body.signed_execution_payload_bid.message.block_hash,
        });
    }
    Ok(walked)
}

/// Decodes the envelopes of one batch and checks each against the block it names: the block
/// must be in `blocks`, and the payload must be the one that block's bid committed to.
///
/// Fewer envelopes than blocks is legal — a slot whose payload was never revealed has none.
///
/// # Errors
///
/// The first [`WalkError`] found.
pub fn check_envelopes(
    chunks: &[Chunk],
    fork_digest: ForkDigest,
    blocks: &[WalkedBlock],
) -> Result<u64, WalkError> {
    for chunk in chunks {
        let signed: SignedExecutionPayloadEnvelope =
            decode_chunk(chunk, fork_digest, "Gloas payload envelope")?;
        let envelope = &signed.message;
        let committed = blocks.iter().any(|block| {
            block.root == envelope.beacon_block_root
                && block.payload_block_hash == envelope.payload.block_hash
        });
        if !committed {
            return Err(WalkError::StrayEnvelope {
                beacon_block_root: envelope.beacon_block_root,
            });
        }
    }
    Ok(chunks.len() as u64)
}

fn decode_chunk<T: SszDecode>(
    chunk: &Chunk,
    fork_digest: ForkDigest,
    what: &'static str,
) -> Result<T, WalkError> {
    if chunk.fork_digest != fork_digest {
        return Err(WalkError::ForeignFork {
            fork_digest: chunk.fork_digest,
        });
    }
    T::from_ssz_bytes(&chunk.payload).map_err(|_| WalkError::Undecodable {
        what,
        bytes: chunk.payload.len(),
    })
}

/// Walks `peer`'s chain from the block after `(from_slot, from_root)` up to `to_slot`.
///
/// # Errors
///
/// The first [`WalkError`]; what was covered before it is lost with it, by design — a
/// partial walk proves nothing the next attempt will not prove again.
pub async fn walk(
    handle: &BeaconHandle,
    peer: PeerId,
    fork_digest: ForkDigest,
    from_slot: Slot,
    from_root: Bytes32,
    to_slot: Slot,
) -> Result<WalkReport, WalkError> {
    let mut report = WalkReport::default();
    let mut parent = from_root;
    let mut start = from_slot.0.saturating_add(1);

    while start <= to_slot.0 {
        let count = BATCH_SLOTS.min(to_slot.0 - start + 1);
        let blocks = chunks(
            handle,
            peer,
            Request::BlocksByRange(BlocksByRangeRequest {
                start_slot: Slot(start),
                count,
                step: 1,
            }),
        )
        .await?;
        let blocks = check_blocks(&blocks, fork_digest, Slot(start), count, parent)?;

        // An empty range has no envelopes to ask for.
        let envelopes = if blocks.is_empty() {
            0
        } else {
            let envelopes = chunks(
                handle,
                peer,
                Request::EnvelopesByRange(EnvelopesByRangeRequest {
                    start_slot: Slot(start),
                    count,
                }),
            )
            .await?;
            check_envelopes(&envelopes, fork_digest, &blocks)?
        };

        if let Some(last) = blocks.last() {
            parent = last.root;
            report.tip = Some((last.slot, last.root));
        }
        report.blocks += blocks.len() as u64;
        report.envelopes += envelopes;
        tracing::debug!(%peer, start, count, blocks = blocks.len(), envelopes, "walked a range");
        start += count;
    }
    Ok(report)
}

async fn chunks(
    handle: &BeaconHandle,
    peer: PeerId,
    request: Request,
) -> Result<Vec<Chunk>, WalkError> {
    match handle.request(peer, request).await {
        Ok(Response::Chunks(chunks)) => Ok(chunks),
        Ok(Response::Error { code, message }) => Err(WalkError::Refused { code, message }),
        Ok(Response::Status(_) | Response::Pong(_) | Response::MetaData(_) | Response::None) => {
            Err(WalkError::WrongResponse)
        }
        Err(error) => Err(WalkError::Request(error)),
    }
}

#[cfg(test)]
mod tests {
    use libssz::SszEncode;
    use verity_types::ValidatorIndex;
    use verity_types::gloas::{
        BeaconBlock, BeaconBlockBody, Eth1Data, ExecutionPayload, ExecutionPayloadBid,
        ExecutionPayloadEnvelope, ExecutionRequests, SignedExecutionPayloadBid, SyncAggregate,
    };

    use super::*;

    const DIGEST: ForkDigest = [0x25, 0x4f, 0xa0, 0xbf];
    const ANCHOR_ROOT: Bytes32 = [0xaa; 32];

    fn requests() -> ExecutionRequests {
        ExecutionRequests {
            deposits: Default::default(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
            builder_deposits: Default::default(),
            builder_exits: Default::default(),
        }
    }

    /// An otherwise empty block at `slot` on `parent`, whose bid commits to `block_hash`.
    fn block(slot: u64, parent: Bytes32, block_hash: Bytes32) -> SignedBeaconBlock {
        SignedBeaconBlock {
            message: BeaconBlock {
                slot: Slot(slot),
                proposer_index: ValidatorIndex(0),
                parent_root: parent,
                state_root: [0; 32],
                body: BeaconBlockBody {
                    randao_reveal: [0; 96],
                    eth1_data: Eth1Data::default(),
                    graffiti: [0; 32],
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                    sync_aggregate: SyncAggregate {
                        sync_committee_bits: Default::default(),
                        sync_committee_signature: [0; 96],
                    },
                    bls_to_execution_changes: Default::default(),
                    signed_execution_payload_bid: SignedExecutionPayloadBid {
                        message: ExecutionPayloadBid {
                            parent_block_hash: [0; 32],
                            parent_block_root: parent,
                            block_hash,
                            prev_randao: [0; 32],
                            fee_recipient: [0; 20],
                            gas_limit: 0,
                            builder_index: 0,
                            slot: Slot(slot),
                            value: 0,
                            execution_payment: 0,
                            blob_kzg_commitments: Default::default(),
                            execution_requests_root: [0; 32],
                        },
                        signature: [0; 96],
                    },
                    payload_attestations: Default::default(),
                    parent_execution_requests: requests(),
                },
            },
            signature: [0; 96],
        }
    }

    fn envelope(beacon_block_root: Bytes32, block_hash: Bytes32) -> SignedExecutionPayloadEnvelope {
        SignedExecutionPayloadEnvelope {
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: [0; 32],
                    fee_recipient: [0; 20],
                    state_root: [0; 32],
                    receipts_root: [0; 32],
                    logs_bloom: [0; 256],
                    prev_randao: [0; 32],
                    block_number: 0,
                    gas_limit: 0,
                    gas_used: 0,
                    timestamp: 0,
                    extra_data: Default::default(),
                    base_fee_per_gas: [0; 32],
                    block_hash,
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 0,
                    excess_blob_gas: 0,
                    block_access_list: Default::default(),
                    slot_number: 0,
                },
                execution_requests: requests(),
                builder_index: 0,
                beacon_block_root,
                parent_beacon_block_root: [0; 32],
            },
            signature: [0; 96],
        }
    }

    fn chunk(value: &impl SszEncode) -> Chunk {
        Chunk {
            fork_digest: DIGEST,
            payload: value.to_ssz(),
        }
    }

    fn root(block: &SignedBeaconBlock) -> Bytes32 {
        block.message.hash_tree_root(&Sha2Hasher)
    }

    /// Two linked blocks at slots 11 and 13 (12 is skipped) on the anchor.
    fn chain() -> (SignedBeaconBlock, SignedBeaconBlock) {
        let first = block(11, ANCHOR_ROOT, [0x11; 32]);
        let second = block(13, root(&first), [0x13; 32]);
        (first, second)
    }

    #[test]
    fn should_accept_blocks_that_link_to_the_anchor_across_a_skipped_slot() {
        let (first, second) = chain();
        let walked = check_blocks(
            &[chunk(&first), chunk(&second)],
            DIGEST,
            Slot(11),
            8,
            ANCHOR_ROOT,
        )
        .expect("a linked chain");

        assert_eq!(walked.len(), 2);
        assert_eq!(walked[0].root, root(&first));
        assert_eq!(walked[1].slot, Slot(13));
        assert_eq!(walked[1].payload_block_hash, [0x13; 32]);
    }

    #[test]
    fn should_accept_an_empty_range() {
        assert_eq!(
            check_blocks(&[], DIGEST, Slot(11), 8, ANCHOR_ROOT),
            Ok(Vec::new())
        );
    }

    #[test]
    fn should_refuse_a_block_whose_parent_is_not_the_one_before_it() {
        let (first, _) = chain();
        let orphan = block(13, [0xee; 32], [0x13; 32]);
        assert_eq!(
            check_blocks(
                &[chunk(&first), chunk(&orphan)],
                DIGEST,
                Slot(11),
                8,
                ANCHOR_ROOT
            ),
            Err(WalkError::Unlinked {
                slot: Slot(13),
                parent_root: [0xee; 32],
                expected: root(&first),
            })
        );
    }

    #[test]
    fn should_refuse_blocks_outside_the_range_or_out_of_slot_order() {
        let (first, second) = chain();
        // Before the range starts.
        assert_eq!(
            check_blocks(&[chunk(&first)], DIGEST, Slot(12), 8, ANCHOR_ROOT),
            Err(WalkError::OutOfOrder { slot: Slot(11) })
        );
        // Past its end: [11, 13) does not hold slot 13.
        assert_eq!(
            check_blocks(
                &[chunk(&first), chunk(&second)],
                DIGEST,
                Slot(11),
                2,
                ANCHOR_ROOT
            ),
            Err(WalkError::OutOfOrder { slot: Slot(13) })
        );
        // The same slot twice.
        let twin = block(11, root(&first), [0x12; 32]);
        assert_eq!(
            check_blocks(
                &[chunk(&first), chunk(&twin)],
                DIGEST,
                Slot(11),
                8,
                ANCHOR_ROOT
            ),
            Err(WalkError::OutOfOrder { slot: Slot(11) })
        );
    }

    #[test]
    fn should_refuse_a_chunk_typed_by_another_fork_or_not_ssz() {
        let (first, _) = chain();
        let mut foreign = chunk(&first);
        foreign.fork_digest = [0, 0, 0, 1];
        assert_eq!(
            check_blocks(&[foreign], DIGEST, Slot(11), 8, ANCHOR_ROOT),
            Err(WalkError::ForeignFork {
                fork_digest: [0, 0, 0, 1]
            })
        );

        let garbage = Chunk {
            fork_digest: DIGEST,
            payload: vec![0xff; 7],
        };
        assert_eq!(
            check_blocks(&[garbage], DIGEST, Slot(11), 8, ANCHOR_ROOT),
            Err(WalkError::Undecodable {
                what: "Gloas block",
                bytes: 7
            })
        );
    }

    #[test]
    fn should_match_each_envelope_to_the_block_whose_bid_committed_to_it() {
        let (first, second) = chain();
        let blocks = check_blocks(
            &[chunk(&first), chunk(&second)],
            DIGEST,
            Slot(11),
            8,
            ANCHOR_ROOT,
        )
        .expect("a linked chain");

        // One envelope for two blocks is legal: the other payload was never revealed.
        let revealed = envelope(root(&second), [0x13; 32]);
        assert_eq!(check_envelopes(&[chunk(&revealed)], DIGEST, &blocks), Ok(1));
        assert_eq!(check_envelopes(&[], DIGEST, &blocks), Ok(0));
    }

    #[test]
    fn should_refuse_an_envelope_for_an_unknown_block_or_an_uncommitted_payload() {
        let (first, second) = chain();
        let blocks = check_blocks(
            &[chunk(&first), chunk(&second)],
            DIGEST,
            Slot(11),
            8,
            ANCHOR_ROOT,
        )
        .expect("a linked chain");

        let stranger = envelope([0x77; 32], [0x13; 32]);
        assert_eq!(
            check_envelopes(&[chunk(&stranger)], DIGEST, &blocks),
            Err(WalkError::StrayEnvelope {
                beacon_block_root: [0x77; 32]
            })
        );

        // The right block, but the payload of the other one.
        let swapped = envelope(root(&second), [0x11; 32]);
        assert_eq!(
            check_envelopes(&[chunk(&swapped)], DIGEST, &blocks),
            Err(WalkError::StrayEnvelope {
                beacon_block_root: root(&second)
            })
        );
    }
}
