//! The operations a beacon block carries, and their gossip forms.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveBitlist, ProgressiveList, SszBitvector, SszVector};

use super::limit::Limited;
use super::misc::{Checkpoint, Epoch, SignedBeaconBlockHeader};
use super::preset;
use super::preset::{DEPOSIT_PROOF_LENGTH, MAX_COMMITTEES_PER_SLOT};
use super::{BlsPubkey, BlsSignature, ExecutionAddress, Gwei};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// What an attester votes for. In Gloas `index` no longer names a committee: it signals the
/// payload status the attester saw (0 or 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, SszEncode, SszDecode, HashTreeRoot)]
pub struct AttestationData {
    pub slot: Slot,
    pub index: u64,
    pub beacon_block_root: Bytes32,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

/// An aggregate attestation across the committees named in `committee_bits`.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct Attestation {
    pub aggregation_bits: AggregationBits,
    pub data: AttestationData,
    pub signature: BlsSignature,
    pub committee_bits: SszBitvector<MAX_COMMITTEES_PER_SLOT>,
}

/// An attestation with its participants named by index, as slashings carry them.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct IndexedAttestation {
    pub attesting_indices: AttestingIndices,
    pub data: AttestationData,
    pub signature: BlsSignature,
}

/// One validator's unaggregated attestation, as gossiped on an attestation subnet.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SingleAttestation {
    pub committee_index: u64,
    pub attester_index: ValidatorIndex,
    pub data: AttestationData,
    pub signature: BlsSignature,
}

/// An aggregator's aggregate, with the proof that it was selected to aggregate.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct AggregateAndProof {
    pub aggregator_index: ValidatorIndex,
    pub aggregate: Attestation,
    pub selection_proof: BlsSignature,
}

/// The `beacon_aggregate_and_proof` gossip payload.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedAggregateAndProof {
    pub message: AggregateAndProof,
    pub signature: BlsSignature,
}

/// Two conflicting headers signed by one proposer.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

/// Two conflicting attestations sharing at least one attester.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct AttesterSlashing {
    pub attestation_1: IndexedAttestation,
    pub attestation_2: IndexedAttestation,
}

/// The deposit contract's record of one deposit.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct DepositData {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: Bytes32,
    pub amount: Gwei,
    pub signature: BlsSignature,
}

/// A legacy deposit with its Merkle proof against `eth1_data.deposit_root`.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Deposit {
    pub proof: SszVector<Bytes32, DEPOSIT_PROOF_LENGTH>,
    pub data: DepositData,
}

/// A validator's request to exit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct VoluntaryExit {
    pub epoch: Epoch,
    pub validator_index: ValidatorIndex,
}

/// A voluntary exit and the validator's signature over it.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedVoluntaryExit {
    pub message: VoluntaryExit,
    pub signature: BlsSignature,
}

/// A change of withdrawal credentials from a BLS key to an execution address.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BlsToExecutionChange {
    pub validator_index: ValidatorIndex,
    pub from_bls_pubkey: BlsPubkey,
    pub to_execution_address: ExecutionAddress,
}

/// A credential change and the withdrawal key's signature over it.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedBlsToExecutionChange {
    pub message: BlsToExecutionChange,
    pub signature: BlsSignature,
}

/// `AttestingIndices`: at most `MAX_ATTESTERS_PER_SLOT` of them.
pub type AttestingIndices =
    Limited<ProgressiveList<ValidatorIndex>, { preset::MAX_ATTESTERS_PER_SLOT }>;

/// `AggregationBits`: one bit per member of every committee of a slot.
pub type AggregationBits = Limited<ProgressiveBitlist, { preset::MAX_ATTESTERS_PER_SLOT }>;
