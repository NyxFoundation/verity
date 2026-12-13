//! The calls into asm-crypto. The only `unsafe` in this crate.
#![allow(unsafe_code)]

unsafe extern "C" {
    /// `crypto_sha256(message, digest) -> status`: `message` is a `ByteList`, `digest` 32
    /// bytes. Always `CRYPTO_OK`.
    fn crypto_sha256(message: *const u64, digest: *mut u8) -> u64;

    /// `crypto_keccak256(message, digest) -> status`: `message` is a `ByteList`, `digest` 32
    /// bytes. Always `CRYPTO_OK`.
    fn crypto_keccak256(message: *const u64, digest: *mut u8) -> u64;

    /// `crypto_kzg_trusted_setup_of_bytes(g1_lagrange, g1_monomial, g2_monomial, settings)`:
    /// three `ByteList`s in, a `KzgSettings` out.
    fn crypto_kzg_trusted_setup_of_bytes(
        g1_lagrange: *const u64,
        g1_monomial: *const u64,
        g2_monomial: *const u64,
        settings: *mut u64,
    ) -> u64;

    /// `crypto_kzg_verify_cell_kzg_proof_batch(settings, commitments, cell_indices, cells,
    /// proofs, scratch, valid)`: four lists in, a `Valid` out.
    fn crypto_kzg_verify_cell_kzg_proof_batch(
        settings: *const u64,
        commitments: *const u64,
        cell_indices: *const u64,
        cells: *const u64,
        proofs: *const u64,
        scratch: *mut u64,
        valid: *mut u64,
    ) -> u64;
}

/// The fixed fields of asm-crypto's `ByteList`: total size, offset of the bytes, count.
const BYTES_FIXED: usize = 24;

/// An asm-crypto list (`ByteList`, `KzgCommitmentList`, ...): size, offset and count, then
/// `count` entries, which together are `data`. 8-aligned, as every asm-crypto buffer is.
fn list(data: &[u8], count: usize) -> Vec<u64> {
    let words = BYTES_FIXED / 8 + data.len().div_ceil(8);
    let mut buffer = vec![0u64; words];
    buffer[0] = ((words * 8) as u64).to_le();
    buffer[1] = (BYTES_FIXED as u64).to_le();
    buffer[2] = (count as u64).to_le();
    // SAFETY: `buffer` holds `words * 8` bytes, of which the first 24 are the header just
    // written and the rest are at least `data.len()` bytes; a `u64` buffer may be written as
    // bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            data.as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(BYTES_FIXED),
            data.len(),
        );
    }
    buffer
}

/// SHA-256 of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let message = list(data, data.len());
    let mut digest = [0u8; 32];
    // SAFETY: `message` is a valid `ByteList` (size, offset and count describe the buffer
    // above), `digest` is 32 writable bytes, and the two do not overlap.
    unsafe {
        crypto_sha256(message.as_ptr(), digest.as_mut_ptr());
    }
    digest
}

/// Keccak-256 of `data`.
pub(crate) fn keccak256(data: &[u8]) -> [u8; 32] {
    let message = list(data, data.len());
    let mut digest = [0u8; 32];
    // SAFETY: as for `sha256`: a valid `ByteList`, 32 writable bytes, no overlap.
    unsafe {
        crypto_keccak256(message.as_ptr(), digest.as_mut_ptr());
    }
    digest
}

/// `CRYPTO_KZG_SETTINGS_SIZE`, in 8-byte words.
const KZG_SETTINGS_WORDS: usize = 1_198_368 / 8;
/// `CRYPTO_KZG_SCRATCH` and `CRYPTO_KZG_SCRATCH_PER_ENTRY`.
const KZG_SCRATCH: usize = 2_097_152;
const KZG_SCRATCH_PER_ENTRY: usize = 8192;

/// The decoded trusted setup, a `KzgSettings`, or the status asm-crypto refused it with.
pub(crate) fn kzg_trusted_setup(
    g1_lagrange: &[u8],
    g1_monomial: &[u8],
    g2_monomial: &[u8],
) -> Result<Vec<u64>, u64> {
    let lagrange = list(g1_lagrange, g1_lagrange.len());
    let monomial = list(g1_monomial, g1_monomial.len());
    let g2 = list(g2_monomial, g2_monomial.len());
    let mut settings = vec![0u64; KZG_SETTINGS_WORDS];
    // SAFETY: the three inputs are valid `ByteList`s; `settings` is
    // `CRYPTO_KZG_SETTINGS_SIZE` writable bytes, 8-aligned, apart from the inputs. The
    // function checks the counts itself.
    let status = unsafe {
        crypto_kzg_trusted_setup_of_bytes(
            lagrange.as_ptr(),
            monomial.as_ptr(),
            g2.as_ptr(),
            settings.as_mut_ptr(),
        )
    };
    if status == 0 {
        Ok(settings)
    } else {
        Err(status)
    }
}

/// Whether the batch verifies. `Err` is asm-crypto's status for a malformed input.
///
/// `commitments` and `proofs` are 48 bytes an entry, `cells` 2048; the caller passes whole
/// entries. The four counts may differ: the function refuses that itself.
pub(crate) fn kzg_verify_cell_kzg_proof_batch(
    settings: &[u64],
    commitments: &[u8],
    cell_indices: &[u64],
    cells: &[u8],
    proofs: &[u8],
) -> Result<bool, u64> {
    assert_eq!(settings.len(), KZG_SETTINGS_WORDS, "not a KzgSettings");
    let count = commitments.len() / 48;
    let commitments = list(commitments, count);
    let index_bytes: Vec<u8> = cell_indices.iter().flat_map(|i| i.to_le_bytes()).collect();
    let cell_indices = list(&index_bytes, cell_indices.len());
    let cells = list(cells, cells.len() / 2048);
    let proofs = list(proofs, proofs.len() / 48);
    let scratch_words = (KZG_SCRATCH + KZG_SCRATCH_PER_ENTRY * count).div_ceil(8) + 1;
    let mut scratch = vec![0u64; scratch_words];
    scratch[0] = ((scratch_words * 8) as u64).to_le();
    let mut valid = 0u64;
    // SAFETY: `settings` was written by `crypto_kzg_trusted_setup_of_bytes` (the only
    // constructor, `kzg_trusted_setup`, and the length is checked above); the four lists are
    // valid lists whose headers describe their buffers; `scratch` carries its own size, which
    // is at least what the function asks for `count` entries; `valid` is 8 writable bytes;
    // none of them overlap.
    let status = unsafe {
        crypto_kzg_verify_cell_kzg_proof_batch(
            settings.as_ptr(),
            commitments.as_ptr(),
            cell_indices.as_ptr(),
            cells.as_ptr(),
            proofs.as_ptr(),
            scratch.as_mut_ptr(),
            &raw mut valid,
        )
    };
    if status == 0 {
        Ok(u64::from_le(valid) == 1)
    } else {
        Err(status)
    }
}
