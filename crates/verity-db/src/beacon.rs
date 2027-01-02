//! What a Gloas beacon node persists: the finalized chain it serves, and where it restarts.
//!
//! A separate database from the lean repository's, over the same byte-level backend and
//! with its own tables ([`ColumnFamily::BEACON`]). Like that repository it records what the
//! chain already decided and decides nothing: it depends on `verity-types` alone.
//!
//! # Only what is finalized
//!
//! A row is written when its block is finalized, never before. Until then a block, its
//! payload and its columns live with the fork-choice store in memory, where they may still
//! be orphaned; once finalized they cannot be, so nothing written here is ever unwritten
//! except by age. A restart loses the unfinalized blocks either way — the store is rebuilt
//! from the finalized state and they are imported again from peers — so persisting them
//! earlier would buy nothing and cost a deletion path for every re-org.
//!
//! # One batch per finalization
//!
//! [`BeaconRepository::commit_finalized`] writes the newly finalized blocks, the payloads
//! and columns the chain went on with, the slot index, and the finalized state the node
//! restarts from, as one fsynced batch. The state and the chain it ends therefore never
//! disagree on disk: a crash leaves the previous finalization whole or the new one whole.
//!
//! # What is deleted
//!
//! Rows older than the windows a peer may ask for ([`BeaconRepository::prune`]): blocks and
//! payloads by one window, columns by a shorter one. Deletion walks the slot index from
//! where the last one stopped, so its cost follows what expired, not what is held.

use libssz::SszEncode;
use verity_types::beacon::ssz::{self, BeaconSsz};
use verity_types::beacon::{
    BeaconState, DataColumnSidecar, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

use crate::backend::{Durability, StorageBackend, StorageReader, WriteBatch};
use crate::column::ColumnFamily;
use crate::error::StorageError;
use crate::key;

/// The finalized state the node restarts from, at the first slot of its epoch.
const ANCHOR_STATE: &[u8] = b"anchor_state";
/// The first slot whose block is held: every finalized block from here on is.
const BLOCKS_FROM: &[u8] = b"blocks_from";
/// The first slot whose columns are held. Never below [`BLOCKS_FROM`].
const COLUMNS_FROM: &[u8] = b"columns_from";

/// One finalization, as it is written.
#[derive(Debug, Clone, Copy)]
pub struct FinalizedCommit<'a> {
    /// The newly finalized blocks by root, oldest first.
    pub blocks: &'a [(Bytes32, &'a SignedBeaconBlock)],
    /// The envelopes of the payloads the finalized chain went on with, by block root.
    pub envelopes: &'a [(Bytes32, &'a SignedExecutionPayloadEnvelope)],
    /// The columns of those payloads.
    pub columns: &'a [&'a DataColumnSidecar],
    /// The finalized state, at the first slot of the finalized epoch.
    pub anchor: &'a BeaconState,
    /// Set when the blocks of this commit do not continue what is held — the first commit
    /// of a database, or one after a gap. What is held is then served from here.
    pub served_from: Option<Slot>,
}

/// The beacon node's database.
#[derive(Debug)]
pub struct BeaconRepository<B> {
    backend: B,
}

fn column_key(root: &Bytes32, index: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(root);
    key[32..].copy_from_slice(&index.to_be_bytes());
    key
}

impl<B: StorageReader> BeaconRepository<B> {
    /// A repository over `backend`, which must hold [`ColumnFamily::BEACON`].
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    fn get<T: BeaconSsz>(
        &self,
        table: ColumnFamily,
        key: &[u8],
    ) -> Result<Option<T>, StorageError> {
        self.backend
            .get(table, key)?
            .map(|bytes| {
                ssz::decode::<T>(&bytes).map_err(|_| StorageError::Decode {
                    table,
                    key: key.to_vec(),
                })
            })
            .transpose()
    }

    fn slot_at(&self, name: &[u8]) -> Result<Option<Slot>, StorageError> {
        Ok(self.get::<u64>(ColumnFamily::BeaconMeta, name)?.map(Slot))
    }

    /// The finalized state the last commit left: where a restart begins.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`] when the engine fails, [`StorageError::Decode`] when the
    /// stored state is not one this build reads.
    pub fn anchor(&self) -> Result<Option<BeaconState>, StorageError> {
        self.get(ColumnFamily::BeaconMeta, ANCHOR_STATE)
    }

    /// The first slot whose block is held, when any is.
    ///
    /// # Errors
    ///
    /// As [`BeaconRepository::anchor`].
    pub fn blocks_from(&self) -> Result<Option<Slot>, StorageError> {
        self.slot_at(BLOCKS_FROM)
    }

    /// A finalized block.
    ///
    /// # Errors
    ///
    /// As [`BeaconRepository::anchor`].
    pub fn block(&self, root: &Bytes32) -> Result<Option<SignedBeaconBlock>, StorageError> {
        self.get(ColumnFamily::BeaconBlocks, root)
    }

    /// The envelope of a finalized block's payload, when the chain went on with it.
    ///
    /// # Errors
    ///
    /// As [`BeaconRepository::anchor`].
    pub fn envelope(
        &self,
        root: &Bytes32,
    ) -> Result<Option<SignedExecutionPayloadEnvelope>, StorageError> {
        self.get(ColumnFamily::BeaconEnvelopes, root)
    }

    /// One column of a finalized block's payload.
    ///
    /// # Errors
    ///
    /// As [`BeaconRepository::anchor`].
    pub fn column(
        &self,
        root: &Bytes32,
        index: u64,
    ) -> Result<Option<DataColumnSidecar>, StorageError> {
        self.get(ColumnFamily::BeaconColumns, &column_key(root, index))
    }

    /// The finalized blocks in slots `[start, end)`, oldest first.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`] when the engine fails, [`StorageError::KeyWidth`] when a
    /// row of the index is malformed.
    pub fn finalized_roots(
        &self,
        start: Slot,
        end: Slot,
    ) -> Result<Vec<(Slot, Bytes32)>, StorageError> {
        let table = ColumnFamily::BeaconSlots;
        let (from, to) = key::slot_bounds(start, end);
        self.backend
            .range(table, &from, &to)?
            .into_iter()
            .map(|(slot, root)| {
                Ok((
                    key::decode_slot(table, &slot)?,
                    key::decode_root(table, &root)?,
                ))
            })
            .collect()
    }
}

impl<B: StorageBackend> BeaconRepository<B> {
    /// Writes one finalization: all of it, or none.
    ///
    /// # Errors
    ///
    /// [`StorageError::Backend`] when the engine fails; nothing was written.
    pub fn commit_finalized(&mut self, commit: &FinalizedCommit<'_>) -> Result<(), StorageError> {
        let mut batch = WriteBatch::new();
        for (root, block) in commit.blocks {
            batch.queue_put(ColumnFamily::BeaconBlocks, root.to_vec(), block.to_ssz());
            batch.queue_put(
                ColumnFamily::BeaconSlots,
                key::slot(block.message.slot).to_vec(),
                root.to_vec(),
            );
        }
        for (root, envelope) in commit.envelopes {
            batch.queue_put(
                ColumnFamily::BeaconEnvelopes,
                root.to_vec(),
                envelope.to_ssz(),
            );
        }
        for sidecar in commit.columns {
            batch.queue_put(
                ColumnFamily::BeaconColumns,
                column_key(&sidecar.beacon_block_root, sidecar.index).to_vec(),
                sidecar.to_ssz(),
            );
        }
        if let Some(from) = commit.served_from {
            for name in [BLOCKS_FROM, COLUMNS_FROM] {
                batch.queue_put(ColumnFamily::BeaconMeta, name.to_vec(), from.0.to_ssz());
            }
        }
        batch.queue_put(
            ColumnFamily::BeaconMeta,
            ANCHOR_STATE.to_vec(),
            commit.anchor.to_ssz(),
        );
        self.backend.write(batch, Durability::Synced)
    }

    /// Deletes what a peer may no longer ask for: blocks, payloads and their columns below
    /// `blocks_floor`, and the columns alone below `columns_floor`. A floor at or below
    /// what was already deleted changes nothing.
    ///
    /// # Errors
    ///
    /// As [`BeaconRepository::finalized_roots`]; nothing was deleted.
    pub fn prune(&mut self, blocks_floor: Slot, columns_floor: Slot) -> Result<(), StorageError> {
        let Some(blocks_from) = self.blocks_from()? else {
            return Ok(());
        };
        let columns_from = self.slot_at(COLUMNS_FROM)?.unwrap_or(blocks_from);
        let columns_floor = columns_floor.max(blocks_floor);
        let mut batch = WriteBatch::new();
        for (_, root) in self.finalized_roots(columns_from, columns_floor)? {
            batch.queue_delete_range(
                ColumnFamily::BeaconColumns,
                column_key(&root, 0).to_vec(),
                column_key(&root, u64::MAX).to_vec(),
            );
        }
        // Their columns went above, or in an earlier call: the column floor never trails.
        for (_, root) in self.finalized_roots(blocks_from, blocks_floor)? {
            batch.queue_delete(ColumnFamily::BeaconBlocks, root.to_vec());
            batch.queue_delete(ColumnFamily::BeaconEnvelopes, root.to_vec());
        }
        if blocks_floor > blocks_from {
            let (from, to) = key::slot_bounds(blocks_from, blocks_floor);
            batch.queue_delete_range(ColumnFamily::BeaconSlots, from.to_vec(), to.to_vec());
            batch.queue_put(
                ColumnFamily::BeaconMeta,
                BLOCKS_FROM.to_vec(),
                blocks_floor.0.to_ssz(),
            );
        }
        if columns_floor > columns_from {
            batch.queue_put(
                ColumnFamily::BeaconMeta,
                COLUMNS_FROM.to_vec(),
                columns_floor.0.to_ssz(),
            );
        }
        if batch.is_empty() {
            return Ok(());
        }
        self.backend.write(batch, Durability::Buffered)
    }
}
