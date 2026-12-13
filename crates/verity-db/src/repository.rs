//! What the node persists, and which writes commit together.
//!
//! The store speaks roots, slots and SSZ bytes: it decodes nothing, so it does not depend on
//! the consensus types. Three things are kept:
//!
//! - every block and payload envelope that fork choice accepted, by block root;
//! - the *anchor*: the latest finalized block the node restarts from, with its post-state,
//!   and the blocks after it in slot order, to replay into a fresh fork choice;
//! - the canonical root of each slot, to answer range requests.
//!
//! A validator's next unused XMSS leaf is kept here too, because it has to survive what the
//! node survives: see [`Repository::reserve_xmss_leaves`].

use crate::backend::{Durability, StorageBackend, WriteBatch};
use crate::column::ColumnFamily;
use crate::error::StorageError;

/// A 32-byte root.
pub type Root = [u8; 32];

/// The anchor: its root, its SSZ `BeaconState` and its SSZ `SignedBeaconBlock`.
pub type Anchor = (Root, Vec<u8>, Vec<u8>);

const ANCHOR_KEY: &[u8] = b"anchor";
const IDENTITY_KEY: &[u8] = b"genesis_validators_root";
const SCHEMA_KEY: &[u8] = b"schema";
/// The layout of this store. A database with another number is not opened.
const SCHEMA: [u8; 8] = 1u64.to_be_bytes();

fn slot_root_key(slot: u64, root: &Root) -> Vec<u8> {
    let mut key = slot.to_be_bytes().to_vec();
    key.extend_from_slice(root);
    key
}

fn root_of(table: ColumnFamily, key: &[u8], value: &[u8]) -> Result<Root, StorageError> {
    Root::try_from(value).map_err(|_| StorageError::Corrupt {
        table,
        key: key.to_vec(),
    })
}

/// The store over a backend.
pub struct Repository<B> {
    backend: B,
}

impl<B: StorageBackend> Repository<B> {
    /// Open the store for the network whose genesis validators root is given. An empty
    /// database is claimed for that network; one of another network, or of another layout,
    /// is refused.
    pub fn open(mut backend: B, genesis_validators_root: &Root) -> Result<Self, StorageError> {
        let stored = backend.get(ColumnFamily::Metadata, IDENTITY_KEY)?;
        let schema = backend.get(ColumnFamily::Metadata, SCHEMA_KEY)?;
        match (stored, schema) {
            (None, None) => {
                let mut batch = WriteBatch::new();
                batch.queue_put(
                    ColumnFamily::Metadata,
                    IDENTITY_KEY,
                    genesis_validators_root.to_vec(),
                );
                batch.queue_put(ColumnFamily::Metadata, SCHEMA_KEY, SCHEMA.to_vec());
                backend.write(batch, Durability::Synced)?;
            }
            (stored, schema) => {
                let schema = schema.unwrap_or_default();
                if schema != SCHEMA {
                    return Err(StorageError::Identity {
                        what: "schema",
                        stored: schema,
                        expected: SCHEMA.to_vec(),
                    });
                }
                let stored = stored.unwrap_or_default();
                if stored != genesis_validators_root {
                    return Err(StorageError::Identity {
                        what: "genesis validators root",
                        stored,
                        expected: genesis_validators_root.to_vec(),
                    });
                }
            }
        }
        Ok(Self { backend })
    }

    /// The anchor: its block root, its SSZ `BeaconState` and its SSZ `SignedBeaconBlock`.
    pub fn anchor(&self) -> Result<Option<Anchor>, StorageError> {
        let Some(root) = self.backend.get(ColumnFamily::Metadata, ANCHOR_KEY)? else {
            return Ok(None);
        };
        let root = root_of(ColumnFamily::Metadata, ANCHOR_KEY, &root)?;
        let missing = |table| StorageError::MissingRow {
            table,
            key: root.to_vec(),
        };
        let state = self
            .backend
            .get(ColumnFamily::States, &root)?
            .ok_or_else(|| missing(ColumnFamily::States))?;
        let block = self
            .backend
            .get(ColumnFamily::Blocks, &root)?
            .ok_or_else(|| missing(ColumnFamily::Blocks))?;
        Ok(Some((root, state, block)))
    }

    /// Make `root` the anchor, in one batch: its state and block are written, the previous
    /// anchor's state is dropped, and the blocks up to `slot` leave the replay list: the
    /// anchor itself is what the replay starts from, and any other block of its slot or an
    /// earlier one is on a branch finality left behind.
    pub fn set_anchor(
        &mut self,
        root: &Root,
        slot: u64,
        state: Vec<u8>,
        block: Vec<u8>,
    ) -> Result<(), StorageError> {
        let previous = self.backend.get(ColumnFamily::Metadata, ANCHOR_KEY)?;
        let mut batch = WriteBatch::new();
        if let Some(previous) = previous.filter(|previous| previous != root) {
            batch.queue_delete(ColumnFamily::States, previous);
        }
        batch.queue_put(ColumnFamily::States, root.to_vec(), state);
        batch.queue_put(ColumnFamily::Blocks, root.to_vec(), block);
        batch.queue_put(
            ColumnFamily::CanonicalBlocks,
            slot.to_be_bytes().to_vec(),
            root.to_vec(),
        );
        batch.queue_put(ColumnFamily::Metadata, ANCHOR_KEY, root.to_vec());
        batch.queue_delete_range(
            ColumnFamily::ForkChoiceBlocks,
            slot_root_key(0, &[0; 32]),
            slot_root_key(slot.saturating_add(1), &[0; 32]),
        );
        // The anchor is what a restart trusts: it is on disk before the call returns.
        self.backend.write(batch, Durability::Synced)
    }

    /// Store a block fork choice accepted, and list it for replay.
    pub fn put_block(
        &mut self,
        root: &Root,
        slot: u64,
        block: Vec<u8>,
    ) -> Result<(), StorageError> {
        let mut batch = WriteBatch::new();
        batch.queue_put(ColumnFamily::Blocks, root.to_vec(), block);
        batch.queue_put(
            ColumnFamily::ForkChoiceBlocks,
            slot_root_key(slot, root),
            Vec::new(),
        );
        self.backend.write(batch, Durability::Buffered)
    }

    /// The SSZ `SignedBeaconBlock` with this root.
    pub fn block(&self, root: &Root) -> Result<Option<Vec<u8>>, StorageError> {
        self.backend.get(ColumnFamily::Blocks, root)
    }

    /// Store the payload envelope of a block, once fork choice accepted it.
    pub fn put_envelope(&mut self, root: &Root, envelope: Vec<u8>) -> Result<(), StorageError> {
        let mut batch = WriteBatch::new();
        batch.queue_put(ColumnFamily::Envelopes, root.to_vec(), envelope);
        self.backend.write(batch, Durability::Buffered)
    }

    /// The SSZ `SignedExecutionPayloadEnvelope` of the block with this root.
    pub fn envelope(&self, root: &Root) -> Result<Option<Vec<u8>>, StorageError> {
        self.backend.get(ColumnFamily::Envelopes, root)
    }

    /// The blocks to replay after a restart: slot and root, in slot order.
    pub fn replay_list(&self) -> Result<Vec<(u64, Root)>, StorageError> {
        let table = ColumnFamily::ForkChoiceBlocks;
        self.backend
            .range(
                table,
                &slot_root_key(0, &[0; 32]),
                &slot_root_key(u64::MAX, &[0xff; 32]),
            )?
            .into_iter()
            .map(|(key, _)| {
                let corrupt = || StorageError::Corrupt {
                    table,
                    key: key.clone(),
                };
                let slot = key.get(..8).and_then(|slot| <[u8; 8]>::try_from(slot).ok());
                let root = key.get(8..).and_then(|root| Root::try_from(root).ok());
                Ok((
                    u64::from_be_bytes(slot.ok_or_else(corrupt)?),
                    root.ok_or_else(corrupt)?,
                ))
            })
            .collect()
    }

    /// Record the canonical chain's roots: `(slot, root)` pairs replace what the slots held,
    /// and the slots in `empty` hold no canonical block.
    pub fn set_canonical(
        &mut self,
        blocks: &[(u64, Root)],
        empty: &[u64],
    ) -> Result<(), StorageError> {
        let mut batch = WriteBatch::new();
        for (slot, root) in blocks {
            batch.queue_put(
                ColumnFamily::CanonicalBlocks,
                slot.to_be_bytes().to_vec(),
                root.to_vec(),
            );
        }
        for slot in empty {
            batch.queue_delete(ColumnFamily::CanonicalBlocks, slot.to_be_bytes().to_vec());
        }
        self.backend.write(batch, Durability::Buffered)
    }

    /// The canonical roots of the slots in `start..end`, in slot order.
    pub fn canonical_range(&self, start: u64, end: u64) -> Result<Vec<(u64, Root)>, StorageError> {
        let table = ColumnFamily::CanonicalBlocks;
        self.backend
            .range(table, &start.to_be_bytes(), &end.to_be_bytes())?
            .into_iter()
            .map(|(key, value)| {
                let slot =
                    <[u8; 8]>::try_from(key.as_slice()).map_err(|_| StorageError::Corrupt {
                        table,
                        key: key.clone(),
                    })?;
                Ok((u64::from_be_bytes(slot), root_of(table, &key, &value)?))
            })
            .collect()
    }

    /// The lowest slot with a canonical block: `earliest_available_slot` of the Status.
    pub fn earliest_canonical_slot(&self) -> Result<Option<u64>, StorageError> {
        Ok(self
            .canonical_range(0, u64::MAX)?
            .first()
            .map(|(slot, _)| *slot))
    }

    /// Raise the mark `name` to `value` and say whether it rose: `false`, with nothing
    /// written, when the mark already stands at `value` or above. The new mark is synced to
    /// disk before this returns. A validator signs for a slot only after the mark of that
    /// duty rose to it, so it never signs twice for one slot, across restarts too.
    pub fn advance_mark(&mut self, name: &[u8], value: u64) -> Result<bool, StorageError> {
        let table = ColumnFamily::Metadata;
        let mut key = b"mark/".to_vec();
        key.extend_from_slice(name);
        if let Some(stored) = self.backend.get(table, &key)? {
            let stored =
                <[u8; 8]>::try_from(stored.as_slice()).map_err(|_| StorageError::Corrupt {
                    table,
                    key: key.clone(),
                })?;
            if u64::from_be_bytes(stored) >= value {
                return Ok(false);
            }
        }
        let mut batch = WriteBatch::new();
        batch.queue_put(table, key, value.to_be_bytes().to_vec());
        self.backend.write(batch, Durability::Synced)?;
        Ok(true)
    }

    /// Reserve `count` unused leaves of the XMSS key `pubkey` and return the first.
    ///
    /// The record of the reservation is synced to disk before this returns, so a leaf handed
    /// out is never handed out again, whatever happens to the process afterwards. A key that
    /// has no record starts at `first_leaf`.
    pub fn reserve_xmss_leaves(
        &mut self,
        pubkey: &[u8; 36],
        first_leaf: u64,
        count: u64,
    ) -> Result<u64, StorageError> {
        let table = ColumnFamily::XmssLeaves;
        let next = match self.backend.get(table, pubkey)? {
            None => first_leaf,
            Some(stored) => {
                u64::from_be_bytes(<[u8; 8]>::try_from(stored.as_slice()).map_err(|_| {
                    StorageError::Corrupt {
                        table,
                        key: pubkey.to_vec(),
                    }
                })?)
            }
        };
        let after = next
            .checked_add(count)
            .ok_or_else(|| StorageError::Backend("the XMSS leaf counter overflowed".to_string()))?;
        let mut batch = WriteBatch::new();
        batch.queue_put(table, pubkey.to_vec(), after.to_be_bytes().to_vec());
        self.backend.write(batch, Durability::Synced)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{MemoryBackend, StorageReader};

    fn open() -> Repository<MemoryBackend> {
        Repository::open(MemoryBackend::new(), &[1; 32]).expect("an empty store opens")
    }

    #[test]
    fn a_store_of_another_network_is_refused() {
        let mut backend = MemoryBackend::new();
        let mut batch = WriteBatch::new();
        batch.queue_put(ColumnFamily::Metadata, IDENTITY_KEY, vec![2; 32]);
        batch.queue_put(ColumnFamily::Metadata, SCHEMA_KEY, SCHEMA.to_vec());
        backend.write(batch, Durability::Synced).expect("write");
        assert!(matches!(
            Repository::open(backend, &[1; 32]),
            Err(StorageError::Identity {
                what: "genesis validators root",
                ..
            })
        ));
    }

    #[test]
    fn the_anchor_moves_and_takes_the_replay_list_with_it() {
        let mut store = open();
        assert_eq!(store.anchor().expect("read"), None);
        store
            .set_anchor(&[10; 32], 0, b"state 0".to_vec(), b"block 0".to_vec())
            .expect("anchor");
        for slot in 1..=4u8 {
            store
                .put_block(&[slot; 32], u64::from(slot), vec![slot])
                .expect("block");
        }
        assert_eq!(store.replay_list().expect("list").len(), 4);
        store
            .set_anchor(&[3; 32], 3, b"state 3".to_vec(), vec![3])
            .expect("anchor");
        assert_eq!(
            store.anchor().expect("read"),
            Some(([3; 32], b"state 3".to_vec(), vec![3]))
        );
        // The blocks up to the anchor's slot left the list; the later ones stay.
        assert_eq!(store.replay_list().expect("list"), [(4, [4; 32])]);
        // The old anchor's state is gone, its block is not.
        assert_eq!(
            store
                .backend
                .get(ColumnFamily::States, &[10; 32])
                .expect("read"),
            None
        );
        assert_eq!(
            store.block(&[10; 32]).expect("read"),
            Some(b"block 0".to_vec())
        );
    }

    #[test]
    fn canonical_roots_answer_ranges() {
        let mut store = open();
        store
            .set_canonical(&[(5, [5; 32]), (7, [7; 32]), (300, [9; 32])], &[])
            .expect("write");
        assert_eq!(
            store.canonical_range(5, 8).expect("range"),
            [(5, [5; 32]), (7, [7; 32])]
        );
        assert_eq!(store.earliest_canonical_slot().expect("read"), Some(5));
        store.set_canonical(&[(7, [8; 32])], &[5]).expect("reorg");
        assert_eq!(
            store.canonical_range(0, 256).expect("range"),
            [(7, [8; 32])]
        );
    }

    #[test]
    fn a_mark_only_rises() {
        let mut store = open();
        assert!(store.advance_mark(b"proposal", 5).expect("write"));
        assert!(!store.advance_mark(b"proposal", 5).expect("read"));
        assert!(!store.advance_mark(b"proposal", 4).expect("read"));
        assert!(store.advance_mark(b"proposal", 6).expect("write"));
        assert!(store.advance_mark(b"attestation", 0).expect("another mark"));
    }

    #[test]
    fn xmss_leaves_are_never_handed_out_twice() {
        let mut store = open();
        assert_eq!(
            store.reserve_xmss_leaves(&[1; 36], 1, 16).expect("reserve"),
            1
        );
        assert_eq!(
            store.reserve_xmss_leaves(&[1; 36], 1, 16).expect("reserve"),
            17
        );
        assert_eq!(
            store.reserve_xmss_leaves(&[2; 36], 1, 1).expect("reserve"),
            1
        );
        // A new handle on the same backend continues where the record says.
        let mut reopened = Repository::open(store.backend, &[1; 32]).expect("reopen");
        assert_eq!(
            reopened
                .reserve_xmss_leaves(&[1; 36], 1, 1)
                .expect("reserve"),
            33
        );
        assert!(reopened.reserve_xmss_leaves(&[1; 36], 1, u64::MAX).is_err());
    }
}
