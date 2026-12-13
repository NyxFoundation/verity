//! KZG: asm-crypto's, over the specification's trusted setup.
//!
//! `trusted_setup_4096.bin` is the specification's
//! `presets/mainnet/trusted_setups/trusted_setup_4096.json` as bytes (written by
//! `tools/pq-orbit/gen_trusted_setup.py`); both presets use it.

use std::sync::OnceLock;

use crate::raw;

/// `Cell`: 2048 bytes.
pub type Cell = [u8; 2048];
/// `KZGCommitment` and `KZGProof`: a compressed G1 point.
pub type KZGCommitment = [u8; 48];
pub type KZGProof = [u8; 48];
pub type CellIndex = u64;

const G1_BYTES: usize = 4096 * 48;
static TRUSTED_SETUP: &[u8; 2 * G1_BYTES + 65 * 96] = include_bytes!("../trusted_setup_4096.bin");

/// The decoded setup. Decoding decompresses 8257 points, so it is done once.
fn settings() -> Option<&'static [u64]> {
    static SETTINGS: OnceLock<Option<Vec<u64>>> = OnceLock::new();
    SETTINGS
        .get_or_init(|| {
            let (lagrange, rest) = TRUSTED_SETUP.split_at(G1_BYTES);
            let (monomial, g2) = rest.split_at(G1_BYTES);
            raw::kzg_trusted_setup(lagrange, monomial, g2).ok()
        })
        .as_deref()
}

/// `verify_cell_kzg_proof_batch(commitments_bytes, cell_indices, cells, proofs_bytes)`:
/// whether each cell is the cell at its index of the blob its commitment commits to.
///
/// Where the specification asserts (lists of different lengths, an index of 128 or more, a
/// commitment, cell or proof that does not decode), this returns `false`. An empty batch is
/// valid.
pub fn verify_cell_kzg_proof_batch(
    commitments: &[KZGCommitment],
    cell_indices: &[CellIndex],
    cells: &[Cell],
    proofs: &[KZGProof],
) -> bool {
    let Some(settings) = settings() else {
        return false;
    };
    raw::kzg_verify_cell_kzg_proof_batch(
        settings,
        commitments.as_flattened(),
        cell_indices,
        cells.as_flattened(),
        proofs.as_flattened(),
    )
    .unwrap_or(false)
}
