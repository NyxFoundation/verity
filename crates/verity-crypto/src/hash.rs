//! The specification's hash functions.

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// `hash(data)`: SHA-256, asm-crypto's `crypto_sha256`. The same routine asm-ssz hashes with.
pub fn hash(data: &[u8]) -> [u8; 32] {
    crate::raw::sha256(data)
}

/// The first `N` bytes of the SHAKE256 output of `data`.
pub fn shake256_digest<const N: usize>(data: &[u8]) -> [u8; N] {
    let mut hasher = Shake256::default();
    hasher.update(data);
    let mut out = [0u8; N];
    hasher.finalize_xof().read(&mut out);
    out
}

/// `shake256(data)`: the first 36 bytes of the SHAKE256 output of `data`.
///
/// asm-crypto has Keccak-256 only, so this one is the `sha3` crate.
pub fn shake256(data: &[u8]) -> [u8; 36] {
    shake256_digest(data)
}

/// `keccak256(data)`: asm-crypto's `crypto_keccak256`. The execution layer's hash, which the
/// consensus layer needs for an execution block hash.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    crate::raw::keccak256(data)
}

#[cfg(test)]
mod tests {
    use super::keccak256;

    #[test]
    fn keccak256_of_known_inputs() {
        let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        // RLP of the empty list: the ommers hash of every post-merge block.
        assert_eq!(
            hex(keccak256(&[0xc0])),
            "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
        );
        // Longer than one 136-byte block.
        assert_eq!(
            hex(keccak256(&[0x61; 200])),
            hex({
                use sha3::{Digest, Keccak256};
                Keccak256::digest([0x61; 200]).into()
            })
        );
    }
}
