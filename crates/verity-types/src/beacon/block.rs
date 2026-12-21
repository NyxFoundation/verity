//! The Gloas beacon block. It carries a builder's *bid* rather than an execution payload;
//! the payload follows separately as a `SignedExecutionPayloadEnvelope`.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::ProgressiveList;

use super::BlsSignature;
use super::builder::PayloadAttestation;
use super::execution::{ExecutionRequests, SignedExecutionPayloadBid};
use super::limit::Limited;
use super::misc::{Eth1Data, SyncAggregate};
use super::operations::{
    Attestation, AttesterSlashing, Deposit, ProposerSlashing, SignedBlsToExecutionChange,
    SignedVoluntaryExit,
};
use super::preset;
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// A block's operations.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct BeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    pub proposer_slashings: ProposerSlashings,
    pub attester_slashings: AttesterSlashings,
    pub attestations: Attestations,
    pub deposits: Deposits,
    pub voluntary_exits: VoluntaryExits,
    pub sync_aggregate: SyncAggregate,
    pub bls_to_execution_changes: BlsToExecutionChanges,
    pub signed_execution_payload_bid: SignedExecutionPayloadBid,
    pub payload_attestations: PayloadAttestations,
    pub parent_execution_requests: ExecutionRequests,
}

/// A beacon block. Its `hash_tree_root` is the block root every other message refers to,
/// and equals the root of the [`super::BeaconBlockHeader`] that summarizes it.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BeaconBlock {
    pub slot: Slot,
    pub proposer_index: ValidatorIndex,
    pub parent_root: Bytes32,
    pub state_root: Bytes32,
    pub body: BeaconBlockBody,
}

/// A block and its proposer's signature — the `beacon_block` gossip payload and the chunk
/// type of the `BeaconBlocksBy*` protocols.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedBeaconBlock {
    pub message: BeaconBlock,
    pub signature: BlsSignature,
}

/// `ProposerSlashings`: at most `MAX_PROPOSER_SLASHINGS` of them.
pub type ProposerSlashings =
    Limited<ProgressiveList<ProposerSlashing>, { preset::MAX_PROPOSER_SLASHINGS }>;

/// `AttesterSlashings`: at most `MAX_ATTESTER_SLASHINGS_ELECTRA` of them.
pub type AttesterSlashings =
    Limited<ProgressiveList<AttesterSlashing>, { preset::MAX_ATTESTER_SLASHINGS_ELECTRA }>;

/// `Attestations`: at most `MAX_ATTESTATIONS_ELECTRA` of them.
pub type Attestations = Limited<ProgressiveList<Attestation>, { preset::MAX_ATTESTATIONS_ELECTRA }>;

/// `Deposits`: at most `MAX_DEPOSITS_GLOAS` of them.
pub type Deposits = Limited<ProgressiveList<Deposit>, { preset::MAX_DEPOSITS_GLOAS }>;

/// `VoluntaryExits`: at most `MAX_VOLUNTARY_EXITS` of them.
pub type VoluntaryExits =
    Limited<ProgressiveList<SignedVoluntaryExit>, { preset::MAX_VOLUNTARY_EXITS }>;

/// `BLSToExecutionChanges`: at most `MAX_BLS_TO_EXECUTION_CHANGES` of them.
pub type BlsToExecutionChanges =
    Limited<ProgressiveList<SignedBlsToExecutionChange>, { preset::MAX_BLS_TO_EXECUTION_CHANGES }>;

/// `PayloadAttestations`: at most `MAX_PAYLOAD_ATTESTATIONS` of them.
pub type PayloadAttestations =
    Limited<ProgressiveList<PayloadAttestation>, { preset::MAX_PAYLOAD_ATTESTATIONS }>;
