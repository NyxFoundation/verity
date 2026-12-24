//! Data-availability sampling on the wire: the column sidecar, and what a proposer tells
//! builders (`specs/gloas/p2p-interface.md`, `specs/fulu/das-core.md`).

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::ProgressiveList;

use super::layout::signed;
use super::limit::Limited;
use super::preset;
use super::xmss::XmssSignature;
use super::{BlsSignature, ExecutionAddress};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// `BYTES_PER_CELL`: 64 field elements of 32 bytes.
pub const BYTES_PER_CELL: usize = 2048;
/// `NUMBER_OF_COLUMNS`, which is also `CELLS_PER_EXT_BLOB`, `NUMBER_OF_CUSTODY_GROUPS` and
/// `DATA_COLUMN_SIDECAR_SUBNET_COUNT`: a column is its own custody group and its own subnet.
pub const NUMBER_OF_COLUMNS: u64 = 128;

/// One cell of an extended blob.
pub type Cell = [u8; BYTES_PER_CELL];
/// A KZG proof, compressed.
pub type KzgProof = [u8; 48];

/// One column of a block's extended blob matrix: a cell and its proof per blob. In Gloas
/// the commitments are the block's bid's, so the sidecar names its block instead of
/// carrying a header and an inclusion proof. A plain `Container` in the specification,
/// unlike most of Gloas: only its two lists are progressive.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct DataColumnSidecar {
    pub index: u64,
    pub column: DataColumn,
    pub kzg_proofs: KzgProofs,
    pub slot: Slot,
    pub beacon_block_root: Bytes32,
}

/// What a proposer asks of the builders bidding for its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ProposerPreferences {
    pub dependent_root: Bytes32,
    pub proposal_slot: Slot,
    pub validator_index: ValidatorIndex,
    pub fee_recipient: ExecutionAddress,
    pub target_gas_limit: u64,
}

/// The `proposer_preferences` gossip payload. Signed with BLS, or from Izar on with
/// leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedProposerPreferences {
    pub message: ProposerPreferences,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedProposerPreferences {
        message: ProposerPreferences,
    },
    GloasSignedPreferences,
    IzarSignedPreferences
);

/// `DataColumn`: at most `MAX_BLOB_COMMITMENTS_PER_BLOCK` of them.
pub type DataColumn = Limited<ProgressiveList<Cell>, { preset::MAX_BLOB_COMMITMENTS_PER_BLOCK }>;

/// `KZGProofs`: at most `MAX_BLOB_COMMITMENTS_PER_BLOCK` of them.
pub type KzgProofs = Limited<ProgressiveList<KzgProof>, { preset::MAX_BLOB_COMMITMENTS_PER_BLOCK }>;
