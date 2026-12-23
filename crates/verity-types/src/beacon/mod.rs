//! The Gloas beacon-chain containers, at the mainnet preset.
//!
//! # What belongs here
//!
//! Shapes, and the one function the wire needs before any state transition exists: the fork
//! digest. Every container is transcribed field for field, in the specification's order, from
//! `ethereum/consensus-specs` `specs/gloas/beacon-chain.md` and the forks it inherits from, read
//! at tag `v1.7.0`. Where a Verity
//! document disagrees with that text, the specification wins.
//!
//! # What does not
//!
//! Behaviour. Nothing here validates a block, verifies a BLS signature, or advances a state:
//! those are `verity-chain` and `verity-crypto`, and neither has a Gloas implementation yet. A
//! value decoded with these types is well-formed SSZ and nothing more.
//!
//! # Two facts that are easy to get wrong
//!
//! - **EIP-7688 changed how most of these merkleize.** From Gloas on, the growing lists are
//!   `ProgressiveList`s and most containers are `ProgressiveContainer`s: the serialization is
//!   unchanged, but the root is a progressive Merkle tree with the active-field bitvector
//!   mixed in. A container declared with the plain derive where the specification says
//!   `ProgressiveContainer` round-trips its bytes perfectly and hashes to the wrong root;
//!   `#[ssz(progressive_container)]` is what selects the right one. libssz before 0.3.0
//!   built the progressive tree with its children swapped, which is why the workspace is
//!   on 0.3.0.
//! - **The preset is mainnet, fixed at compile time.** Vector lengths (`SLOTS_PER_HISTORICAL_ROOT`,
//!   the PTC size, …) are part of each type. A minimal-preset network produces states this
//!   module refuses to decode, which is the correct outcome.

pub mod block;
pub mod builder;
pub mod das;
pub mod execution;
pub mod fork;
mod layout;
pub mod limit;
pub mod misc;
pub mod operations;
pub mod preset;
pub mod state;
pub mod vrf;
pub mod woof;
pub mod xmss;

pub use block::{
    Attestations, AttesterSlashings, BeaconBlock, BeaconBlockBody, BlsToExecutionChanges, Deposits,
    PayloadAttestations, ProposerSlashings, SignedBeaconBlock, VoluntaryExits,
};
pub use builder::{
    Builder, BuilderDepositRequest, BuilderExitRequest, BuilderPendingPayment,
    BuilderPendingWithdrawal, IndexedPayloadAttestation, PayloadAttestation,
    PayloadAttestationData, PayloadAttestationMessage,
};
pub use das::{
    BYTES_PER_CELL, Cell, DataColumn, DataColumnSidecar, KzgProof, KzgProofs, NUMBER_OF_COLUMNS,
    ProposerPreferences, SignedProposerPreferences,
};
pub use execution::{
    BlobKzgCommitments, BuilderDepositRequests, BuilderExitRequests, BuilderPqRegistrationRequest,
    BuilderPqRegistrationRequests, ConsolidationRequest, ConsolidationRequests, DepositRequest,
    ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, Transactions,
    ValidatorPqRegistrationRequest, ValidatorPqRegistrationRequests, Withdrawal, WithdrawalRequest,
    WithdrawalRequests, Withdrawals,
};
pub use execution::{
    BuilderPreregistration, BuilderPreregistrationRequest, ValidatorPreregistration,
    ValidatorPreregistrationRequest, VoluntaryExitRequest,
};
pub use fork::{BlobParameters, ForkData, compute_fork_data_root, compute_fork_digest};
pub use layout::Pq;
pub use limit::Limited;
pub use misc::{AggregationCommittee, AggregationCommitteeWindow, AggregationCommittees};
pub use misc::{
    BeaconBlockHeader, Checkpoint, ContributionAndProof, Epoch, Eth1Data, Fork, HistoricalSummary,
    PendingConsolidation, PendingDeposit, PendingPartialWithdrawal, SignedBeaconBlockHeader,
    SignedContributionAndProof, SyncAggregate, SyncAggregatorSelectionData, SyncCommittee,
    SyncCommitteeContribution, SyncCommitteeMessage, Validator,
};
pub use operations::{
    AggregateAndProof, AggregationBits, Attestation, AttestationData, AttesterSlashing,
    AttestingIndices, BlsToExecutionChange, Deposit, DepositData, IndexedAttestation,
    ProposerSlashing, SignedAggregateAndProof, SignedBlsToExecutionChange, SignedVoluntaryExit,
    SingleAttestation, VoluntaryExit,
};
pub use state::{BeaconState, BuilderPqRegistration, ValidatorPqRegistration};
pub use vrf::{VrfProof, VrfRoot};
pub use woof::{
    AggregateHeader, AggregateId, AggregatePiece, ProofChunk, ProofChunkMetadata,
    SignedAggregateHeader,
};
pub use xmss::{AttestationProof, XmssPubkey, XmssSignature};

/// A BLS12-381 public key, compressed.
pub type BlsPubkey = [u8; 48];
/// A BLS12-381 signature, compressed.
pub type BlsSignature = [u8; 96];
/// A KZG commitment to a blob.
pub type KzgCommitment = [u8; 48];
/// An execution-layer address.
pub type ExecutionAddress = [u8; 20];
/// A fork version.
pub type Version = [u8; 4];
/// The four bytes that name a fork on the wire.
pub type ForkDigest = [u8; 4];
/// An amount of Gwei.
pub type Gwei = u64;
/// A builder's index in the builder registry.
pub type BuilderIndex = u64;
