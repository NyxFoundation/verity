//! The checkpoint anchor: where a Gloas node starts.
//!
//! Verity joins a Gloas network from a finalized Gloas state, never from genesis through
//! the earlier forks — it has no containers for them and is not meant to. The anchor is
//! fetched from a trusted beacon node's standard API, and it is *trusted*: nothing local can
//! prove a finalized state is the canonical one, which is what "weak subjectivity" means.
//! What can be checked is checked — that it is a Gloas state of this network, on an epoch
//! boundary, and that the block served with it is the block the state names.

use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use verity_chain::beacon::process_slots;
use verity_p2p::beacon::Status;
use verity_types::beacon::preset::SLOTS_PER_EPOCH;
use verity_types::beacon::{BeaconState, Epoch, ForkDigest, SignedBeaconBlock};
use verity_types::{Bytes32, Slot, ZERO_HASH};

use super::chain::BlstVerifier;
use super::config::{NetworkSpec, epoch_of};
use crate::sync::checkpoint::{CheckpointError, decode, fetch, http_client};

/// Beacon API: the finalized state, as SSZ.
pub const FINALIZED_STATE_ENDPOINT: &str = "/eth/v2/debug/beacon/states/finalized";
/// Beacon API: the finalized block, as SSZ.
pub const FINALIZED_BLOCK_ENDPOINT: &str = "/eth/v2/beacon/blocks/finalized";

/// A mainnet-preset state is tens of megabytes at a few thousand validators and grows with
/// the registry; a response beyond this is not a state.
pub const MAX_STATE_SIZE: usize = 1024 * 1024 * 1024;
/// A block is bounded by the gossip payload cap.
pub const MAX_BLOCK_SIZE: usize = verity_p2p::MAX_PAYLOAD_SIZE;

/// Where the node started: the finalized checkpoint it was given.
///
/// It does not move. The chain task (`super::chain`) advances from it; this stays what the
/// node reports as its earliest available block, and its `Status` until the first import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    /// When slot 0 began, in seconds since the Unix epoch.
    pub genesis_time: u64,
    /// The root that separates this chain from every other with the same fork versions.
    pub genesis_validators_root: Bytes32,
    /// The anchor state's slot: the first slot of the finalized epoch.
    pub state_slot: Slot,
    /// The root of the block the anchor state names as latest.
    pub block_root: Bytes32,
    /// That block's slot. Earlier than `state_slot` when the boundary slot was empty.
    pub block_slot: Slot,
}

impl Anchor {
    /// Derives the anchor from a finalized state and the block served with it.
    ///
    /// # Errors
    ///
    /// A rendered reason when the pair is not a usable Gloas anchor for `spec`'s network.
    pub fn new(
        state: &BeaconState,
        block: &SignedBeaconBlock,
        spec: &NetworkSpec,
    ) -> Result<Self, String> {
        let anchor = Self::of_state(state, spec)?;
        if block.message.hash_tree_root(&Sha2Hasher) != anchor.block_root {
            return Err(format!(
                "the finalized block (slot {}) is not the block the finalized state names \
                 (slot {})",
                block.message.slot.0, anchor.block_slot.0
            ));
        }
        Ok(anchor)
    }

    /// Derives the anchor from a finalized state alone: one this node wrote itself
    /// (`verity_db::beacon`), whose block it imported before it called the state final.
    ///
    /// # Errors
    ///
    /// A rendered reason when the state is not a usable Gloas anchor for `spec`'s network.
    pub fn of_state(state: &BeaconState, spec: &NetworkSpec) -> Result<Self, String> {
        // Gloas, or the fork after it: the state's own shape says which, and its fork
        // version must be that fork's on this network.
        let expected = if state.is_pq() {
            spec.pq_fork_version
        } else if state.is_heze() {
            spec.next_fork_version
        } else {
            Some(spec.gloas_fork_version)
        };
        if Some(state.fork.current_version) != expected {
            return Err(format!(
                "the state is on fork version 0x{}, not Gloas (0x{}) or the fork after it: \
                 checkpoint sync must start from a Gloas state or later",
                hex::encode(state.fork.current_version),
                hex::encode(spec.gloas_fork_version),
            ));
        }
        if epoch_of(state.slot) < spec.gloas_fork_epoch {
            return Err(format!("slot {} is before the Gloas fork", state.slot.0));
        }
        if !state.slot.0.is_multiple_of(SLOTS_PER_EPOCH as u64) {
            return Err(format!(
                "slot {} is not the first slot of an epoch, so the state is not a finalized \
                 checkpoint's",
                state.slot.0
            ));
        }
        if state.latest_block_header.slot > state.slot {
            return Err("the state's latest block is ahead of the state".to_string());
        }

        // A state stores its latest header with the state root zeroed, because the header
        // commits to the state that contains it; `process_slot` fills it in one slot later.
        // The block root is the root of the completed header.
        let mut header = state.latest_block_header;
        if header.state_root == ZERO_HASH {
            header.state_root = state.hash_tree_root(&Sha2Hasher);
        }
        let block_root = header.hash_tree_root(&Sha2Hasher);

        Ok(Self {
            genesis_time: state.genesis_time,
            genesis_validators_root: state.genesis_validators_root,
            state_slot: state.slot,
            block_root,
            block_slot: header.slot,
        })
    }

    /// The finalized epoch this anchor is the checkpoint of.
    #[must_use]
    pub const fn finalized_epoch(&self) -> Epoch {
        epoch_of(self.state_slot)
    }

    /// What this node tells a peer about itself.
    ///
    /// The genesis checkpoint's root is zero by definition (`specs/phase0/p2p-interface.md`,
    /// `Status`); every later one names its block. `earliest_available_slot` is the anchor
    /// too: nothing before it was ever held.
    #[must_use]
    pub fn status(&self, fork_digest: ForkDigest) -> Status {
        Status {
            fork_digest,
            finalized_root: if self.state_slot.0 == 0 {
                ZERO_HASH
            } else {
                self.block_root
            },
            finalized_epoch: self.finalized_epoch(),
            head_root: self.block_root,
            head_slot: self.block_slot,
            earliest_available_slot: self.block_slot,
        }
    }
}

/// Fetches the finalized state and block from the beacon node at `url` and derives the
/// anchor. The state is returned with it: fork choice starts from that state.
///
/// # Errors
///
/// [`CheckpointError`] in every case; a node asked to start from a checkpoint it cannot have
/// stops (`docs/design/sync.md`, Decision 1).
pub async fn fetch_anchor(
    url: &str,
    spec: &NetworkSpec,
) -> Result<(Anchor, BeaconState), CheckpointError> {
    let base = url.trim_end_matches('/');
    let client = http_client(base)?;

    let state_url = format!("{base}{FINALIZED_STATE_ENDPOINT}");
    let state_bytes = fetch(&client, &state_url, MAX_STATE_SIZE).await?;
    let mut state = decode::<BeaconState>(&state_bytes, &state_url, "Gloas mainnet-preset state")?;
    // A checkpoint's state is its block's, advanced to the first slot of the epoch. A node
    // may serve the block's own when the slots between were empty (Silver does): the
    // rest of the way is then taken here.
    let epoch = SLOTS_PER_EPOCH as u64;
    if !state.slot.0.is_multiple_of(epoch) {
        let boundary = Slot(state.slot.0.next_multiple_of(epoch));
        tracing::info!(
            slot = state.slot.0,
            boundary = boundary.0,
            "the served state is its block's: advancing it to the checkpoint"
        );
        process_slots(&spec.chain, &BlstVerifier, &mut state, boundary).map_err(|reason| {
            CheckpointError::Rejected {
                url: base.to_string(),
                reason: reason.to_string(),
            }
        })?;
    }
    tracing::info!(
        slot = state.slot.0,
        validators = state.validators.len(),
        bytes = state_bytes.len(),
        "fetched the finalized state"
    );

    let block_url = format!("{base}{FINALIZED_BLOCK_ENDPOINT}");
    let block_bytes = fetch(&client, &block_url, MAX_BLOCK_SIZE).await?;
    let block = decode::<SignedBeaconBlock>(&block_bytes, &block_url, "Gloas block")?;

    let anchor = Anchor::new(&state, &block, spec).map_err(|reason| CheckpointError::Rejected {
        url: base.to_string(),
        reason,
    })?;
    Ok((anchor, state))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(state_slot: u64, block_slot: u64) -> Anchor {
        Anchor {
            genesis_time: 1,
            genesis_validators_root: [9u8; 32],
            state_slot: Slot(state_slot),
            block_root: [7u8; 32],
            block_slot: Slot(block_slot),
        }
    }

    #[test]
    fn should_report_a_zero_finalized_root_when_anchored_at_genesis() {
        let status = anchor(0, 0).status([1, 2, 3, 4]);
        assert_eq!(status.finalized_root, ZERO_HASH);
        assert_eq!(status.finalized_epoch, 0);
        assert_eq!(status.head_root, [7u8; 32]);
        assert_eq!(status.fork_digest, [1, 2, 3, 4]);
    }

    #[test]
    fn should_name_the_anchor_block_as_finalized_and_head_after_genesis() {
        let status = anchor(96, 95).status([1, 2, 3, 4]);
        assert_eq!(status.finalized_root, [7u8; 32]);
        assert_eq!(status.finalized_epoch, 3);
        assert_eq!(status.head_slot, Slot(95));
        assert_eq!(status.earliest_available_slot, Slot(95));
    }
}
