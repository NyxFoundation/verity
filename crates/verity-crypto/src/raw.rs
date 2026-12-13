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

    /// `crypto_bls_sk_to_pk(secret_key, public_key)`: 32 bytes in, 48 out.
    fn crypto_bls_sk_to_pk(secret_key: *const u8, public_key: *mut u8) -> u64;

    /// `crypto_bls_sign(secret_key, message, scratch, signature)`: `message` a `ByteList`,
    /// `scratch` a `BlsScratch`, `signature` 96 bytes.
    fn crypto_bls_sign(
        secret_key: *const u8,
        message: *const u64,
        scratch: *mut u64,
        signature: *mut u8,
    ) -> u64;

    /// `crypto_bls_verify(public_key, message, signature, scratch, valid)`.
    fn crypto_bls_verify(
        public_key: *const u8,
        message: *const u64,
        signature: *const u8,
        scratch: *mut u64,
        valid: *mut u64,
    ) -> u64;

    /// `crypto_bls_aggregate(signatures, signature)`: a list of 96-byte entries in, 96 out.
    fn crypto_bls_aggregate(signatures: *const u64, signature: *mut u8) -> u64;

    /// `crypto_bls_fast_aggregate_verify(public_keys, message, signature, scratch, valid)`.
    fn crypto_bls_fast_aggregate_verify(
        public_keys: *const u64,
        message: *const u64,
        signature: *const u8,
        scratch: *mut u64,
        valid: *mut u64,
    ) -> u64;

    /// `crypto_bls_eth_fast_aggregate_verify(public_keys, message, signature, scratch, valid)`.
    fn crypto_bls_eth_fast_aggregate_verify(
        public_keys: *const u64,
        message: *const u64,
        signature: *const u8,
        scratch: *mut u64,
        valid: *mut u64,
    ) -> u64;

    /// `crypto_bls_eth_aggregate_pubkeys(public_keys, public_key)`: a list of 48-byte entries
    /// in, 48 out.
    fn crypto_bls_eth_aggregate_pubkeys(public_keys: *const u64, public_key: *mut u8) -> u64;

    /// `crypto_bls_g1_decode(bytes, point)`: 48 bytes in, a `G1Point` (144 bytes) out;
    /// refuses bytes that are not a point of G1. The point at infinity is one.
    fn crypto_bls_g1_decode(bytes: *const u8, point: *mut u64) -> u64;
    /// `crypto_bls_g1_neg(point, negated)`.
    fn crypto_bls_g1_neg(point: *const u64, negated: *mut u64) -> u64;
    /// `crypto_bls_g1_add(first, second, point)`.
    fn crypto_bls_g1_add(first: *const u64, second: *const u64, point: *mut u64) -> u64;
    /// `crypto_bls_g1_compress(point, bytes)`: a `G1Point` in, 48 bytes out.
    fn crypto_bls_g1_compress(point: *const u64, bytes: *mut u8) -> u64;

    /// `crypto_bls_key_validate(public_key, valid)`.
    fn crypto_bls_key_validate(public_key: *const u8, valid: *mut u64) -> u64;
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

/// `CRYPTO_BLS_SCRATCH`: what the BLS functions need beside the message.
const BLS_SCRATCH: usize = 8192;

/// A `BlsScratch` for a message of `message_len` bytes.
fn bls_scratch(message_len: usize) -> Vec<u64> {
    let words = (BLS_SCRATCH + message_len).div_ceil(8) + 1;
    let mut scratch = vec![0u64; words];
    scratch[0] = ((words * 8) as u64).to_le();
    scratch
}

/// `SkToPk`, or `None` for a secret key that is 0 or not below the group order.
pub(crate) fn bls_sk_to_pk(secret_key: &[u8; 32]) -> Option<[u8; 48]> {
    let mut public_key = [0u8; 48];
    // SAFETY: 32 readable and 48 writable bytes, apart.
    let status = unsafe { crypto_bls_sk_to_pk(secret_key.as_ptr(), public_key.as_mut_ptr()) };
    (status == 0).then_some(public_key)
}

/// `Sign`, or `None` for a secret key that is 0 or not below the group order.
pub(crate) fn bls_sign(secret_key: &[u8; 32], message: &[u8]) -> Option<[u8; 96]> {
    let list = list(message, message.len());
    let mut scratch = bls_scratch(message.len());
    let mut signature = [0u8; 96];
    // SAFETY: `list` is a valid `ByteList`; `scratch` carries its own size, which is
    // `CRYPTO_BLS_SCRATCH` plus the message; `signature` is 96 writable bytes; none overlap.
    let status = unsafe {
        crypto_bls_sign(
            secret_key.as_ptr(),
            list.as_ptr(),
            scratch.as_mut_ptr(),
            signature.as_mut_ptr(),
        )
    };
    (status == 0).then_some(signature)
}

/// `Verify`.
pub(crate) fn bls_verify(public_key: &[u8; 48], message: &[u8], signature: &[u8; 96]) -> bool {
    let list = list(message, message.len());
    let mut scratch = bls_scratch(message.len());
    let mut valid = 0u64;
    // SAFETY: 48 and 96 readable bytes, a valid `ByteList`, a scratch of the size the
    // function asks, 8 writable bytes; none overlap.
    let status = unsafe {
        crypto_bls_verify(
            public_key.as_ptr(),
            list.as_ptr(),
            signature.as_ptr(),
            scratch.as_mut_ptr(),
            &raw mut valid,
        )
    };
    status == 0 && u64::from_le(valid) == 1
}

/// `Aggregate`, or `None` for an empty list or a signature that is not a point.
pub(crate) fn bls_aggregate(signatures: &[[u8; 96]]) -> Option<[u8; 96]> {
    let list = list(signatures.as_flattened(), signatures.len());
    let mut signature = [0u8; 96];
    // SAFETY: a valid list of 96-byte entries and 96 writable bytes, apart.
    let status = unsafe { crypto_bls_aggregate(list.as_ptr(), signature.as_mut_ptr()) };
    (status == 0).then_some(signature)
}

/// `FastAggregateVerify`, or `eth_fast_aggregate_verify` when `eth`.
pub(crate) fn bls_fast_aggregate_verify(
    public_keys: &[[u8; 48]],
    message: &[u8],
    signature: &[u8; 96],
    eth: bool,
) -> bool {
    let keys = list(public_keys.as_flattened(), public_keys.len());
    let list = list(message, message.len());
    let mut scratch = bls_scratch(message.len());
    let mut valid = 0u64;
    let function = if eth {
        crypto_bls_eth_fast_aggregate_verify
    } else {
        crypto_bls_fast_aggregate_verify
    };
    // SAFETY: a valid list of 48-byte entries, a valid `ByteList`, 96 readable bytes, a
    // scratch of the size the function asks, 8 writable bytes; none overlap.
    let status = unsafe {
        function(
            keys.as_ptr(),
            list.as_ptr(),
            signature.as_ptr(),
            scratch.as_mut_ptr(),
            &raw mut valid,
        )
    };
    status == 0 && u64::from_le(valid) == 1
}

/// `eth_aggregate_pubkeys`, or `None` for an empty list or a key that fails `KeyValidate`.
pub(crate) fn bls_eth_aggregate_pubkeys(public_keys: &[[u8; 48]]) -> Option<[u8; 48]> {
    let keys = list(public_keys.as_flattened(), public_keys.len());
    let mut public_key = [0u8; 48];
    // SAFETY: a valid list of 48-byte entries and 48 writable bytes, apart.
    let status =
        unsafe { crypto_bls_eth_aggregate_pubkeys(keys.as_ptr(), public_key.as_mut_ptr()) };
    (status == 0).then_some(public_key)
}

/// `KeyValidate`.
pub(crate) fn bls_key_validate(public_key: &[u8; 48]) -> bool {
    let mut valid = 0u64;
    // SAFETY: 48 readable and 8 writable bytes, apart.
    let status = unsafe { crypto_bls_key_validate(public_key.as_ptr(), &raw mut valid) };
    status == 0 && u64::from_le(valid) == 1
}

/// A `G1Point`: three field elements of 48 bytes.
type G1Point = [u64; 18];

/// `first - second` of two compressed points of G1, compressed. `None` when either is not
/// a point of G1.
pub(crate) fn bls_g1_sub(first: &[u8; 48], second: &[u8; 48]) -> Option<[u8; 48]> {
    let mut a: G1Point = [0; 18];
    let mut b: G1Point = [0; 18];
    let mut negated: G1Point = [0; 18];
    let mut sum: G1Point = [0; 18];
    let mut out = [0u8; 48];
    // SAFETY: each input is 48 readable bytes or a `G1Point` written by the call before it;
    // each output is a whole `G1Point` or 48 writable bytes; inputs and outputs are apart.
    let status = unsafe {
        let mut status = crypto_bls_g1_decode(first.as_ptr(), a.as_mut_ptr());
        if status == 0 {
            status = crypto_bls_g1_decode(second.as_ptr(), b.as_mut_ptr());
        }
        if status == 0 {
            status = crypto_bls_g1_neg(b.as_ptr(), negated.as_mut_ptr());
        }
        if status == 0 {
            status = crypto_bls_g1_add(a.as_ptr(), negated.as_ptr(), sum.as_mut_ptr());
        }
        if status == 0 {
            status = crypto_bls_g1_compress(sum.as_ptr(), out.as_mut_ptr());
        }
        status
    };
    (status == 0).then_some(out)
}
