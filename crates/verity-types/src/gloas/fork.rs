//! The fork digest: four bytes that name a fork on the wire.
//!
//! It prefixes every gossip topic, opens the `Status` handshake, and tags each chunk of a
//! block response, so two nodes that compute it differently exchange nothing at all. From
//! Fulu on (EIP-7892) it also commits to the blob parameters in force, so a
//! blob-parameter-only fork changes the digest without changing the fork version.
//!
//! Source: `specs/phase0/beacon-chain.md` (`compute_fork_data_root`) and
//! `specs/fulu/beacon-chain.md` (`compute_fork_digest`) at `v1.7.0-beta.5`.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use sha2::{Digest, Sha256};

use super::misc::Epoch;
use super::{ForkDigest, Version};
use crate::primitives::Bytes32;

/// The pair a fork-data root commits to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ForkData {
    pub current_version: Version,
    pub genesis_validators_root: Bytes32,
}

/// The blob parameters in force at some epoch: the `BLOB_SCHEDULE` entry that applies,
/// or the Electra values before the first entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobParameters {
    /// The epoch the entry took effect.
    pub epoch: Epoch,
    /// The blob limit it set.
    pub max_blobs_per_block: u64,
}

/// `compute_fork_data_root`: the root of the fork version and the chain's
/// genesis-validators root together.
#[must_use]
pub fn compute_fork_data_root(
    current_version: Version,
    genesis_validators_root: Bytes32,
) -> Bytes32 {
    ForkData {
        current_version,
        genesis_validators_root,
    }
    .hash_tree_root(&Sha2Hasher)
}

/// `compute_fork_digest` for an epoch at or after Fulu: the fork-data root masked with the
/// hash of the blob parameters, truncated to four bytes.
///
/// The caller resolves `fork_version` and `blob_parameters` for the epoch from the network
/// configuration; both are configuration, and this function is the arithmetic.
#[must_use]
pub fn compute_fork_digest(
    fork_version: Version,
    genesis_validators_root: Bytes32,
    blob_parameters: BlobParameters,
) -> ForkDigest {
    let base = compute_fork_data_root(fork_version, genesis_validators_root);
    let mut hasher = Sha256::new();
    hasher.update(blob_parameters.epoch.to_le_bytes());
    hasher.update(blob_parameters.max_blobs_per_block.to_le_bytes());
    let mask = hasher.finalize();
    [
        base[0] ^ mask[0],
        base[1] ^ mask[1],
        base[2] ^ mask[2],
        base[3] ^ mask[3],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A digest a Lighthouse node advertised in its ENR `eth2` field on a Gloas devnet
    /// (`GLOAS_FORK_VERSION = 0x80000038`, `BLOB_SCHEDULE = [{EPOCH: 0, MAX_BLOBS_PER_BLOCK: 21}]`).
    /// An independent implementation's output, not this function's own.
    #[test]
    fn should_match_lighthouse_when_the_digest_is_computed_for_a_devnet() {
        let genesis_validators_root = [
            0x13, 0xe2, 0x44, 0xc1, 0x3e, 0x64, 0xa3, 0x01, 0x0f, 0x7f, 0x97, 0xe0, 0x88, 0xa3,
            0xba, 0x05, 0x35, 0xb9, 0x53, 0x32, 0xd6, 0x3b, 0x87, 0xb2, 0x5d, 0x51, 0x05, 0xb8,
            0x09, 0xe7, 0x38, 0x07,
        ];
        let digest = compute_fork_digest(
            [0x80, 0x00, 0x00, 0x38],
            genesis_validators_root,
            BlobParameters {
                epoch: 0,
                max_blobs_per_block: 21,
            },
        );
        assert_eq!(digest, [0x25, 0x4f, 0xa0, 0xbf]);
    }

    #[test]
    fn should_change_the_digest_when_only_the_blob_parameters_change() {
        let at = |max_blobs_per_block| {
            compute_fork_digest(
                [0x80, 0x00, 0x00, 0x38],
                [7u8; 32],
                BlobParameters {
                    epoch: 0,
                    max_blobs_per_block,
                },
            )
        };
        assert_ne!(at(21), at(22));
    }
}
