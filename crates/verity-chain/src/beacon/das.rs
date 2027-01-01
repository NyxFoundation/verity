//! Data-availability sampling: which columns this node keeps, what a column sidecar must
//! satisfy, and when a block's blob data counts as available.
//!
//! Transcribed from `ethereum/consensus-specs` at `v1.7.0` —
//! `specs/fulu/das-core.md` (custody), `specs/fulu/validator.md` (validator custody),
//! `specs/gloas/p2p-interface.md` (`verify_data_column_sidecar`,
//! `validate_data_column_sidecar_gossip`), `specs/gloas/builder.md`
//! (`get_data_column_sidecars`) and `specs/gloas/fork-choice.md` (`is_data_available`).
//!
//! The KZG check is a capability passed in ([`Kzg`]), as BLS and the execution engine
//! are: this crate links no pairing library.
//!
//! # What is kept, and for how long
//!
//! A node samples `max(SAMPLES_PER_SLOT, custody_group_count)` columns, and this node's
//! custody count is never below `SAMPLES_PER_SLOT`, so the columns it samples are the
//! columns it keeps ([`Columns`]). A column is its own custody group and its own subnet
//! (`NUMBER_OF_COLUMNS == NUMBER_OF_CUSTODY_GROUPS == DATA_COLUMN_SIDECAR_SUBNET_COUNT`).
//! Sidecars are held in memory for the blocks the fork-choice store holds and dropped with
//! them at finalization — devnet scale, like the store itself; the specification's
//! retention window arrives with persistence.

use std::collections::{BTreeMap, HashMap};

use verity_types::beacon::{
    BeaconState, Cell, DataColumnSidecar, KzgCommitment, KzgProof, NUMBER_OF_COLUMNS,
};
use verity_types::{Bytes32, Slot};

use super::gossip::SEEN;
use super::helpers::{self, at};
use super::{Invalid, Store, ensure};

/// `SAMPLES_PER_SLOT`: the fewest columns an honest node samples, and so the fewest this
/// node keeps.
pub const SAMPLES_PER_SLOT: u64 = 8;
/// `VALIDATOR_CUSTODY_REQUIREMENT`.
const VALIDATOR_CUSTODY_REQUIREMENT: u64 = 8;
/// `BALANCE_PER_ADDITIONAL_CUSTODY_GROUP`.
const BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: u64 = 32_000_000_000;

/// The envelope's block commits to blobs whose columns are not all here yet. The envelope
/// is held and applied when they are.
pub const DATA_UNAVAILABLE: Invalid = Invalid("the payload's blob data is not available yet");

/// The sidecar's block is not in the store.
pub const UNKNOWN_BLOCK: Invalid = Invalid("the sidecar's block is unknown");

/// The KZG cell-proof check, as a capability. Malformed input is `false`.
pub trait Kzg {
    /// `verify_cell_kzg_proof_batch` for one column: cell `i` is the `column`-th cell of
    /// the blob `commitments[i]` commits to, by `proofs[i]`.
    fn verify_cells(
        &self,
        commitments: &[KzgCommitment],
        column: u64,
        cells: &[Cell],
        proofs: &[KzgProof],
    ) -> bool;
}

/// How many custody groups a node keeps: `get_validators_custody_requirement` for the
/// `validators` attached to it, and never fewer than it samples.
#[must_use]
pub fn custody_group_count(state: &BeaconState, validators: &[u64]) -> u64 {
    if validators.is_empty() {
        return SAMPLES_PER_SLOT;
    }
    let balance: u64 = validators
        .iter()
        .filter_map(|index| state.validators.get(at(*index)))
        .map(|validator| validator.effective_balance)
        .sum();
    (balance / BALANCE_PER_ADDITIONAL_CUSTODY_GROUP).clamp(
        VALIDATOR_CUSTODY_REQUIREMENT.max(SAMPLES_PER_SLOT),
        NUMBER_OF_COLUMNS,
    )
}

/// `get_custody_groups`, which with one column per group is also the columns: the first
/// `count` distinct values of `sha256(id)[..8] mod 128` over `node_id`, `node_id + 1`, ….
/// `node_id` is the record's 256-bit identifier, big-endian. Sorted.
#[must_use]
pub fn custody_columns(node_id: &Bytes32, count: u64) -> Vec<u64> {
    let count = count.min(NUMBER_OF_COLUMNS);
    if count == NUMBER_OF_COLUMNS {
        return (0..NUMBER_OF_COLUMNS).collect();
    }
    // The identifier as a little-endian integer, which is the form it is hashed in.
    let mut id = *node_id;
    id.reverse();
    let mut columns: Vec<u64> = Vec::with_capacity(at(count));
    while (columns.len() as u64) < count {
        let hash = helpers::sha256(&[&id]);
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&hash[..8]);
        let column = u64::from_le_bytes(prefix) % NUMBER_OF_COLUMNS;
        if !columns.contains(&column) {
            columns.push(column);
        }
        // `id + 1`, wrapping at 2^256.
        for byte in &mut id {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
    columns.sort_unstable();
    columns
}

/// `get_data_column_sidecars`: the sidecars of a block from the cells of each of its
/// blobs and the cell proofs that came with them. `cells[b]` and `proofs[b]` are blob
/// `b`'s, one entry per column.
#[must_use]
pub fn sidecars(
    beacon_block_root: Bytes32,
    slot: Slot,
    cells: &[Vec<Cell>],
    proofs: &[Vec<KzgProof>],
) -> Vec<DataColumnSidecar> {
    let complete = |row: usize| row == at(NUMBER_OF_COLUMNS);
    if cells.is_empty()
        || cells.len() != proofs.len()
        || !cells.iter().all(|blob| complete(blob.len()))
        || !proofs.iter().all(|blob| complete(blob.len()))
    {
        return Vec::new();
    }
    (0..NUMBER_OF_COLUMNS)
        .map(|index| DataColumnSidecar {
            index,
            column: verity_types::beacon::DataColumn::from(
                cells.iter().map(|blob| blob[at(index)]).collect::<Vec<_>>(),
            ),
            kzg_proofs: verity_types::beacon::KzgProofs::from(
                proofs
                    .iter()
                    .map(|blob| blob[at(index)])
                    .collect::<Vec<_>>(),
            ),
            slot,
            beacon_block_root,
        })
        .collect()
}

/// Whether a sidecar from gossip whose block is not here may turn out valid: the checks of
/// [`Columns::on_sidecar`] that do not need the block. No block of `max_blobs` blobs at most
/// commits to more cells in a column, which bounds what there is to keep of one.
///
/// # Errors
///
/// The [`Invalid`] naming the check that failed.
pub fn check_early(sidecar: &DataColumnSidecar, subnet: u8, max_blobs: u64) -> Result<(), Invalid> {
    check_subnet(sidecar, Some(subnet))?;
    ensure!(
        !sidecar.column.is_empty()
            && sidecar.column.len() as u64 <= max_blobs
            && sidecar.column.len() == sidecar.kzg_proofs.len(),
        "the sidecar's cells match no block's commitments"
    );
    Ok(())
}

fn check_subnet(sidecar: &DataColumnSidecar, subnet: Option<u8>) -> Result<(), Invalid> {
    ensure!(
        sidecar.index < NUMBER_OF_COLUMNS,
        "the sidecar's column does not exist"
    );
    ensure!(
        subnet.is_none_or(|subnet| u64::from(subnet) == sidecar.index),
        "the sidecar is on the wrong subnet"
    );
    Ok(())
}

/// The column sidecars this node keeps, by block.
#[derive(Debug)]
pub struct Columns {
    /// The columns kept, sorted: this node's custody, which is also what it samples.
    custody: Vec<u64>,
    held: HashMap<Bytes32, BTreeMap<u64, DataColumnSidecar>>,
}

impl Columns {
    /// A store of the given custody columns (see [`custody_columns`]).
    #[must_use]
    pub fn new(custody: Vec<u64>) -> Self {
        Self {
            custody,
            held: HashMap::new(),
        }
    }

    /// The columns kept.
    #[must_use]
    pub fn custody(&self) -> &[u64] {
        &self.custody
    }

    /// `validate_data_column_sidecar_gossip`, then keeps the sidecar if its column is one
    /// of this node's. `subnet` is the subnet it arrived on, when it came by gossip.
    ///
    /// # Errors
    ///
    /// [`SEEN`] for a column already held, or the [`Invalid`] naming
    /// the check that failed.
    pub fn on_sidecar(
        &mut self,
        kzg: &impl Kzg,
        store: &Store,
        sidecar: DataColumnSidecar,
        subnet: Option<u8>,
    ) -> Result<(), Invalid> {
        check_subnet(&sidecar, subnet)?;
        if self
            .get(&sidecar.beacon_block_root, sidecar.index)
            .is_some()
        {
            return Err(SEEN);
        }
        ensure!(
            sidecar.slot <= store.current_slot(),
            "the sidecar is from a future slot"
        );
        let state = store
            .state(&sidecar.beacon_block_root)
            .ok_or(UNKNOWN_BLOCK)?;
        ensure!(
            store.slot_of(&sidecar.beacon_block_root) == Some(sidecar.slot),
            "the sidecar's slot is not its block's"
        );
        // The post-state of a block holds that block's bid.
        let commitments = &state.latest_execution_payload_bid.blob_kzg_commitments;
        // `verify_data_column_sidecar`.
        ensure!(
            !sidecar.column.is_empty()
                && sidecar.column.len() == commitments.len()
                && sidecar.column.len() == sidecar.kzg_proofs.len(),
            "the sidecar's cells do not match the block's commitments"
        );
        ensure!(
            kzg.verify_cells(
                commitments,
                sidecar.index,
                &sidecar.column,
                &sidecar.kzg_proofs
            ),
            "the sidecar's KZG proofs are invalid"
        );
        if self.custody.binary_search(&sidecar.index).is_ok() {
            self.held
                .entry(sidecar.beacon_block_root)
                .or_default()
                .insert(sidecar.index, sidecar);
        }
        Ok(())
    }

    /// A sidecar held.
    #[must_use]
    pub fn get(&self, root: &Bytes32, index: u64) -> Option<&DataColumnSidecar> {
        self.held.get(root)?.get(&index)
    }

    /// The custody columns of `root`'s block that are not here: none when the block
    /// commits to no blob, and none for a block the store does not hold.
    #[must_use]
    pub fn missing(&self, store: &Store, root: &Bytes32) -> Vec<u64> {
        let commits = store.state(root).is_some_and(|state| {
            !state
                .latest_execution_payload_bid
                .blob_kzg_commitments
                .is_empty()
        });
        if !commits {
            return Vec::new();
        }
        self.custody
            .iter()
            .copied()
            .filter(|index| self.get(root, *index).is_none())
            .collect()
    }

    /// `is_data_available`: every column this node samples is here and verified.
    #[must_use]
    pub fn is_available(&self, store: &Store, root: &Bytes32) -> bool {
        self.missing(store, root).is_empty()
    }

    /// Drops the sidecars of blocks the store no longer holds.
    pub fn prune(&mut self, store: &Store) {
        self.held.retain(|root, _| store.contains(root));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_pick_distinct_sorted_custody_columns_from_the_node_id() {
        let id = [0x5a; 32];
        let eight = custody_columns(&id, 8);
        assert_eq!(eight.len(), 8);
        assert!(eight.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(eight.iter().all(|column| *column < NUMBER_OF_COLUMNS));
        // A larger custody extends a smaller one: the walk is the same, only longer.
        let sixteen = custody_columns(&id, 16);
        assert!(eight.iter().all(|column| sixteen.contains(column)));
        // Deterministic, and a function of the identifier.
        assert_eq!(custody_columns(&id, 8), eight);
        assert_ne!(custody_columns(&[0x5b; 32], 8), eight);
        // Everything, without the walk.
        assert_eq!(custody_columns(&id, 128).len(), 128);
        assert_eq!(custody_columns(&id, 500).len(), 128);
    }

    #[test]
    fn should_walk_past_the_largest_identifier_without_stopping() {
        // 2^256 - 1 wraps to zero; the walk still finds its columns.
        assert_eq!(custody_columns(&[0xff; 32], 8).len(), 8);
    }

    #[test]
    fn should_assemble_one_sidecar_per_column_with_a_cell_per_blob() {
        let blob = |fill: u8| vec![[fill; 2048]; 128];
        let proofs = |fill: u8| vec![[fill; 48]; 128];
        let built = sidecars(
            [9; 32],
            Slot(7),
            &[blob(1), blob(2)],
            &[proofs(3), proofs(4)],
        );
        assert_eq!(built.len(), 128);
        let sidecar = &built[5];
        assert_eq!(sidecar.index, 5);
        assert_eq!(sidecar.slot, Slot(7));
        assert_eq!(sidecar.beacon_block_root, [9; 32]);
        assert_eq!(sidecar.column.len(), 2);
        assert_eq!(sidecar.column[1][0], 2);
        assert_eq!(sidecar.kzg_proofs[0][0], 3);

        // No blob, or a blob without all its cells: no sidecar.
        assert!(sidecars([9; 32], Slot(7), &[], &[]).is_empty());
        assert!(sidecars([9; 32], Slot(7), &[vec![[0; 2048]; 3]], &[proofs(0)]).is_empty());
    }
}
