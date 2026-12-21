//! The Gloas beacon block. It carries a builder's *bid* rather than an execution payload;
//! the payload follows separately as a `SignedExecutionPayloadEnvelope`.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::ProgressiveList;

use super::BlsSignature;
use super::builder::PayloadAttestation;
use super::execution::{ExecutionRequests, SignedExecutionPayloadBid};
use super::misc::{Eth1Data, SyncAggregate};
use super::operations::{
    Attestation, AttesterSlashing, Deposit, ProposerSlashing, SignedBlsToExecutionChange,
    SignedVoluntaryExit,
};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// A block's operations.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct BeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    pub proposer_slashings: ProgressiveList<ProposerSlashing>,
    pub attester_slashings: ProgressiveList<AttesterSlashing>,
    pub attestations: ProgressiveList<Attestation>,
    pub deposits: ProgressiveList<Deposit>,
    pub voluntary_exits: ProgressiveList<SignedVoluntaryExit>,
    pub sync_aggregate: SyncAggregate,
    pub bls_to_execution_changes: ProgressiveList<SignedBlsToExecutionChange>,
    pub signed_execution_payload_bid: SignedExecutionPayloadBid,
    pub payload_attestations: ProgressiveList<PayloadAttestation>,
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
