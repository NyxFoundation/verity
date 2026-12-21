//! KZG cell proofs for the beacon chain's data columns (EIP-7594), over `rust_eth_kzg`.
//!
//! Like [`bls`](crate::bls), this sits beside the post-quantum scheme and shares nothing
//! with it. Two operations, the two a node needs: checking the cells of a column against
//! the commitments its block made ([`Kzg::verify_cells`]), and extending a proposer's own
//! blob into its cells ([`Kzg::compute_cells`]). Cell *proofs* are never computed here — the
//! execution engine hands them over with the blobs.
//!
//! The functions take and return the byte forms the containers carry, so no `rust_eth_kzg`
//! type crosses this module's boundary. Malformed input is not an error to report: it makes
//! the proof invalid, which is what the specification's `verify_cell_kzg_proof_batch`
//! returns for it.
//!
//! The context holds the mainnet trusted setup, which the library carries; building it
//! takes long enough that a node builds one and keeps it.

use rust_eth_kzg::{DASContext, TrustedSetup, UsePrecomp};

/// Bytes in a blob: 4096 field elements of 32 bytes.
pub const BYTES_PER_BLOB: usize = 131_072;
/// Bytes in a cell: 64 field elements.
pub const BYTES_PER_CELL: usize = 2048;
/// Cells in an extended blob, which is also the number of columns.
pub const CELLS_PER_EXT_BLOB: usize = 128;

/// A compressed G1 point: a commitment or a proof.
pub type Bytes48 = [u8; 48];
/// One cell of an extended blob.
pub type Cell = [u8; BYTES_PER_CELL];

/// The EIP-7594 context over the mainnet trusted setup.
pub struct Kzg(DASContext);

impl std::fmt::Debug for Kzg {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Kzg")
    }
}

impl Default for Kzg {
    fn default() -> Self {
        Self::new()
    }
}

impl Kzg {
    /// Builds the context. No prover precomputation: cells are computed for a proposer's
    /// own few blobs, proofs never.
    #[must_use]
    pub fn new() -> Self {
        Self(DASContext::new(&TrustedSetup::default(), UsePrecomp::No))
    }

    /// `verify_cell_kzg_proof_batch` for one column: `cells[i]` is cell `column` of the
    /// blob `commitments[i]` commits to, by `proofs[i]`. `false` for lengths that differ,
    /// a column that does not exist, or bytes that are not points or field elements.
    #[must_use]
    pub fn verify_cells(
        &self,
        commitments: &[Bytes48],
        column: u64,
        cells: &[Cell],
        proofs: &[Bytes48],
    ) -> bool {
        self.0
            .verify_cell_kzg_proof_batch(
                commitments.iter().collect(),
                &vec![column; cells.len()],
                cells.iter().collect(),
                proofs.iter().collect(),
            )
            .is_ok()
    }

    /// `compute_cells`: the cells of the extension of `blob`, one per column. `None` for a
    /// blob of the wrong length or one holding a non-canonical field element.
    #[must_use]
    pub fn compute_cells(&self, blob: &[u8]) -> Option<Vec<Cell>> {
        let blob: &[u8; BYTES_PER_BLOB] = blob.try_into().ok()?;
        let cells = self.0.compute_cells(blob).ok()?;
        Some(cells.into_iter().map(|cell| *cell).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blob whose field elements are small, so each is canonical.
    fn blob(seed: u8) -> Vec<u8> {
        let mut blob = vec![0u8; BYTES_PER_BLOB];
        for (position, element) in blob.chunks_mut(32).enumerate() {
            element[31] = seed;
            element[30] = (position % 251) as u8;
        }
        blob
    }

    #[test]
    fn should_verify_a_column_of_cells_against_their_commitments_and_refuse_another() {
        let kzg = Kzg::new();
        let blobs = [blob(1), blob(2)];
        let mut commitments = Vec::new();
        let mut cells = Vec::new();
        let mut proofs = Vec::new();
        for blob in &blobs {
            let blob: &[u8; BYTES_PER_BLOB] = blob.as_slice().try_into().unwrap();
            commitments.push(kzg.0.blob_to_kzg_commitment(blob).unwrap());
            let (blob_cells, blob_proofs) = kzg.0.compute_cells_and_kzg_proofs(blob).unwrap();
            // The adapter's cells are the library's.
            assert_eq!(kzg.compute_cells(blob).unwrap()[7], *blob_cells[7]);
            cells.push(*blob_cells[7]);
            proofs.push(blob_proofs[7]);
        }

        assert!(kzg.verify_cells(&commitments, 7, &cells, &proofs));
        // The same cells are not column 8's.
        assert!(!kzg.verify_cells(&commitments, 8, &cells, &proofs));
        // A column that does not exist, and lengths that differ.
        assert!(!kzg.verify_cells(&commitments, 128, &cells, &proofs));
        assert!(!kzg.verify_cells(&commitments[..1], 7, &cells, &proofs));
        // A cell of another blob.
        cells.swap(0, 1);
        assert!(!kzg.verify_cells(&commitments, 7, &cells, &proofs));
    }

    #[test]
    fn should_refuse_a_blob_of_the_wrong_length() {
        assert!(Kzg::new().compute_cells(&[0u8; 100]).is_none());
    }
}
