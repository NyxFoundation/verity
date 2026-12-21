//! The execution side of a Gloas slot: the payload, the requests it triggers, the builder's
//! bid that commits to it, and the envelope that later reveals it (EIP-7732).

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszList};

use super::limit::Limited;
use super::preset::{self, BYTES_PER_LOGS_BLOOM, MAX_EXTRA_DATA_BYTES};
use super::{
    BlsPubkey, BlsSignature, BuilderDepositRequest, BuilderExitRequest, BuilderIndex,
    ExecutionAddress, Gwei, KzgCommitment,
};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// A withdrawal from the beacon chain to an execution address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: ValidatorIndex,
    pub address: ExecutionAddress,
    pub amount: Gwei,
}

/// A deposit made through the deposit contract, delivered by the execution layer (EIP-6110).
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct DepositRequest {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: Bytes32,
    pub amount: Gwei,
    pub signature: BlsSignature,
    pub index: u64,
}

/// An execution-layer triggered withdrawal or exit (EIP-7002).
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct WithdrawalRequest {
    pub source_address: ExecutionAddress,
    pub validator_pubkey: BlsPubkey,
    pub amount: Gwei,
}

/// An execution-layer triggered consolidation (EIP-7251).
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ConsolidationRequest {
    pub source_address: ExecutionAddress,
    pub source_pubkey: BlsPubkey,
    pub target_pubkey: BlsPubkey,
}

/// Everything the execution layer asks the beacon chain to do for one payload.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct ExecutionRequests {
    pub deposits: ProgressiveList<DepositRequest>,
    pub withdrawals: WithdrawalRequests,
    pub consolidations: ConsolidationRequests,
    pub builder_deposits: BuilderDepositRequests,
    pub builder_exits: BuilderExitRequests,
}

/// An execution block. `base_fee_per_gas` is a `uint256`, kept as its 32 little-endian
/// bytes: nothing on this side of the engine API does arithmetic on it, and the bytes
/// are both its serialization and its hashing chunk.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct ExecutionPayload {
    pub parent_hash: Bytes32,
    pub fee_recipient: ExecutionAddress,
    pub state_root: Bytes32,
    pub receipts_root: Bytes32,
    pub logs_bloom: [u8; BYTES_PER_LOGS_BLOOM],
    pub prev_randao: Bytes32,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: SszList<u8, MAX_EXTRA_DATA_BYTES>,
    pub base_fee_per_gas: Bytes32,
    pub block_hash: Bytes32,
    pub transactions: Transactions,
    pub withdrawals: Withdrawals,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub block_access_list: ProgressiveList<u8>,
    pub slot_number: u64,
}

/// A builder's commitment to a payload it has not yet revealed. This, not the payload,
/// is what a Gloas beacon block carries.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct ExecutionPayloadBid {
    pub parent_block_hash: Bytes32,
    pub parent_block_root: Bytes32,
    pub block_hash: Bytes32,
    pub prev_randao: Bytes32,
    pub fee_recipient: ExecutionAddress,
    pub gas_limit: u64,
    pub builder_index: BuilderIndex,
    pub slot: Slot,
    pub value: Gwei,
    pub execution_payment: Gwei,
    pub blob_kzg_commitments: BlobKzgCommitments,
    pub execution_requests_root: Bytes32,
}

/// A bid and the builder's signature over it — the `execution_payload_bid` gossip payload.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedExecutionPayloadBid {
    pub message: ExecutionPayloadBid,
    pub signature: BlsSignature,
}

/// The revealed payload for a beacon block that committed to its bid.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct ExecutionPayloadEnvelope {
    pub payload: ExecutionPayload,
    pub execution_requests: ExecutionRequests,
    pub builder_index: BuilderIndex,
    pub beacon_block_root: Bytes32,
    pub parent_beacon_block_root: Bytes32,
}

/// An envelope and the builder's signature over it — the `execution_payload` gossip payload
/// and the chunk type of the two `ExecutionPayloadEnvelopesBy*` protocols.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedExecutionPayloadEnvelope {
    pub message: ExecutionPayloadEnvelope,
    pub signature: BlsSignature,
}

/// `WithdrawalRequests`: at most `MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD` of them.
pub type WithdrawalRequests =
    Limited<ProgressiveList<WithdrawalRequest>, { preset::MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD }>;

/// `ConsolidationRequests`: at most `MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD` of them.
pub type ConsolidationRequests = Limited<
    ProgressiveList<ConsolidationRequest>,
    { preset::MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD },
>;

/// `BuilderDepositRequests`: at most `MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD` of them.
pub type BuilderDepositRequests = Limited<
    ProgressiveList<BuilderDepositRequest>,
    { preset::MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD },
>;

/// `BuilderExitRequests`: at most `MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD` of them.
pub type BuilderExitRequests =
    Limited<ProgressiveList<BuilderExitRequest>, { preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD }>;

/// `Transactions`: at most `MAX_TRANSACTIONS_PER_PAYLOAD` of them.
pub type Transactions =
    Limited<ProgressiveList<ProgressiveList<u8>>, { preset::MAX_TRANSACTIONS_PER_PAYLOAD }>;

/// `Withdrawals`: at most `MAX_WITHDRAWALS_PER_PAYLOAD` of them.
pub type Withdrawals =
    Limited<ProgressiveList<Withdrawal>, { preset::MAX_WITHDRAWALS_PER_PAYLOAD }>;

/// `BlobKZGCommitments`: at most `MAX_BLOB_COMMITMENTS_PER_BLOCK` of them.
pub type BlobKzgCommitments =
    Limited<ProgressiveList<KzgCommitment>, { preset::MAX_BLOB_COMMITMENTS_PER_BLOCK }>;
