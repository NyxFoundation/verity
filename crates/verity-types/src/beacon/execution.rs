//! The execution side of a Gloas slot: the payload, the requests it triggers, the builder's
//! bid that commits to it, and the envelope that later reveals it (EIP-7732).

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszList};

use super::layout::{forked, layout, offset_at, signed};
use super::limit::Limited;
use super::misc::Epoch;
use super::preset::{
    self, BYTES_PER_LOGS_BLOOM, MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
    MAX_EXTRA_DATA_BYTES, MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
    MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD,
};
use super::vrf::VrfRoot;
use super::xmss::{XmssPubkey, XmssSignature};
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

/// A validator's registration of post-quantum material (Heze, EIP-8483): the 150-byte
/// record its predeploy contract returns. `pq_data` whose first 32 bytes are zero asks
/// instead for a consolidation into the validator whose public key is its last 48.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ValidatorPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub validator_pubkey: BlsPubkey,
    pub pq_data: [u8; 80],
    pub sweep_threshold: u16,
}

/// A builder's registration of post-quantum material (Heze, EIP-8483): the 108-byte
/// record its predeploy contract returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub builder_pubkey: BlsPubkey,
    pub pq_data: [u8; 40],
}

/// Everything the execution layer asks the beacon chain to do for one payload.
///
/// Heze adds the two lists of registration requests: they are `Some` in a Heze value and
/// `None` in a Gloas one, and that is what tells the two apart (see [`super::layout`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRequests {
    pub deposits: ProgressiveList<DepositRequest>,
    pub withdrawals: WithdrawalRequests,
    pub consolidations: ConsolidationRequests,
    pub builder_deposits: BuilderDepositRequests,
    pub builder_exits: BuilderExitRequests,
    pub validator_pq_registrations: Option<ValidatorPqRegistrationRequests>,
    pub builder_pq_registrations: Option<BuilderPqRegistrationRequests>,
    /// [New in PQ:EIP8205] `Some` in PQ requests, as the two lists below are.
    pub validator_preregistrations: Option<ValidatorPreregistrationRequests>,
    /// [New in PQ:EIP8205]
    pub builder_preregistrations: Option<BuilderPreregistrationRequests>,
    /// [New in PQ:EIP8531]
    pub voluntary_exits: Option<VoluntaryExitRequests>,
}

impl ExecutionRequests {
    /// Whether these are requests of Heze or a later fork.
    #[must_use]
    pub const fn is_heze(&self) -> bool {
        self.validator_pq_registrations.is_some()
    }

    /// Whether these are PQ requests.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        self.voluntary_exits.is_some()
    }

    /// `ExecutionRequests.empty()` of PQ.
    #[must_use]
    pub fn empty_pq() -> Self {
        Self::empty(true).into_pq()
    }

    /// The same requests as the PQ container, with none of the requests PQ adds when
    /// they had none: what a proposer makes of a parent's requests from before the fork.
    #[must_use]
    pub fn into_pq(self) -> Self {
        let heze = self.into_heze();
        Self {
            validator_preregistrations: Some(heze.validator_preregistrations.unwrap_or_default()),
            builder_preregistrations: Some(heze.builder_preregistrations.unwrap_or_default()),
            voluntary_exits: Some(heze.voluntary_exits.unwrap_or_default()),
            ..heze
        }
    }

    /// The same requests as the Heze container, which is what a bid from before the PQ
    /// fork committed to (`compute_pre_fork_execution_requests_root`).
    #[must_use]
    pub fn as_heze(&self) -> Self {
        Self {
            validator_preregistrations: None,
            builder_preregistrations: None,
            voluntary_exits: None,
            ..self.clone()
        }
    }

    /// `ExecutionRequests.empty()` of the fork `heze` says.
    #[must_use]
    pub fn empty(heze: bool) -> Self {
        Self {
            deposits: ProgressiveList::new(),
            withdrawals: Default::default(),
            consolidations: Default::default(),
            builder_deposits: Default::default(),
            builder_exits: Default::default(),
            validator_pq_registrations: heze.then(Default::default),
            builder_pq_registrations: heze.then(Default::default),
            validator_preregistrations: None,
            builder_preregistrations: None,
            voluntary_exits: None,
        }
    }

    /// The same requests as the Gloas container, which is what a bid from before the
    /// fork committed to (`process_parent_execution_payload`).
    #[must_use]
    pub fn as_gloas(&self) -> Self {
        Self {
            validator_pq_registrations: None,
            builder_pq_registrations: None,
            validator_preregistrations: None,
            builder_preregistrations: None,
            voluntary_exits: None,
            ..self.clone()
        }
    }

    /// The same requests as the Heze container, with no registration request when they
    /// had none: what a proposer makes of a parent's requests from before the fork.
    #[must_use]
    pub fn into_heze(self) -> Self {
        Self {
            validator_pq_registrations: Some(self.validator_pq_registrations.unwrap_or_default()),
            builder_pq_registrations: Some(self.builder_pq_registrations.unwrap_or_default()),
            ..self
        }
    }
}

layout! {
    #[ssz(progressive_container)]
    GloasRequests of ExecutionRequests {
        deposits: ProgressiveList<DepositRequest>,
        withdrawals: WithdrawalRequests,
        consolidations: ConsolidationRequests,
        builder_deposits: BuilderDepositRequests,
        builder_exits: BuilderExitRequests,
    }
    absent {
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        validator_preregistrations: None,
        builder_preregistrations: None,
        voluntary_exits: None,
    }
}

layout! {
    #[ssz(progressive_container)]
    HezeRequests of ExecutionRequests {
        deposits: ProgressiveList<DepositRequest>,
        withdrawals: WithdrawalRequests,
        consolidations: ConsolidationRequests,
        builder_deposits: BuilderDepositRequests,
        builder_exits: BuilderExitRequests,
        validator_pq_registrations: ValidatorPqRegistrationRequests,
        builder_pq_registrations: BuilderPqRegistrationRequests,
    }
    absent {
        validator_preregistrations: None,
        builder_preregistrations: None,
        voluntary_exits: None,
    }
}

// [Modified in PQ:EIP8205:EIP8531] The registration lists are kept, and no longer
// processed: they carry a full parent's requests across the fork.
layout! {
    #[ssz(progressive_container)]
    PqRequests of ExecutionRequests {
        deposits: ProgressiveList<DepositRequest>,
        withdrawals: WithdrawalRequests,
        consolidations: ConsolidationRequests,
        builder_deposits: BuilderDepositRequests,
        builder_exits: BuilderExitRequests,
        validator_pq_registrations: ValidatorPqRegistrationRequests,
        builder_pq_registrations: BuilderPqRegistrationRequests,
        validator_preregistrations: ValidatorPreregistrationRequests,
        builder_preregistrations: BuilderPreregistrationRequests,
        voluntary_exits: VoluntaryExitRequests,
    }
    absent {}
}

/// Every field is a list, so the fixed part is one offset each: seven in Heze, ten in PQ,
/// and the first of them says so.
const HEZE_REQUESTS_FIXED_LENGTH: usize = 28;
const PQ_REQUESTS_FIXED_LENGTH: usize = 40;

forked!(
    ExecutionRequests { is_pq => PqRequests, is_heze => HezeRequests, _ => GloasRequests },
    |bytes| match offset_at(bytes, 0) {
        Some(PQ_REQUESTS_FIXED_LENGTH) => {
            PqRequests::from_ssz_bytes(bytes).map(PqRequests::into_container)
        }
        Some(HEZE_REQUESTS_FIXED_LENGTH) => {
            HezeRequests::from_ssz_bytes(bytes).map(HezeRequests::into_container)
        }
        _ => GloasRequests::from_ssz_bytes(bytes).map(GloasRequests::into_container),
    }
);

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
/// Signed with BLS, or from PQ on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedExecutionPayloadBid {
    pub message: ExecutionPayloadBid,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedExecutionPayloadBid {
        message: ExecutionPayloadBid
    },
    GloasSignedBid,
    PqSignedBid
);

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
/// and the chunk type of the two `ExecutionPayloadEnvelopesBy*` protocols. Signed with
/// BLS, or from PQ on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedExecutionPayloadEnvelope {
    pub message: ExecutionPayloadEnvelope,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope
    },
    GloasSignedEnvelope,
    PqSignedEnvelope
);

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

/// `ValidatorPQRegistrationRequests`: at most
/// `MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD` of them.
pub type ValidatorPqRegistrationRequests = Limited<
    ProgressiveList<ValidatorPqRegistrationRequest>,
    { preset::MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD },
>;

/// `BuilderPQRegistrationRequests`: at most
/// `MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD` of them.
pub type BuilderPqRegistrationRequests = Limited<
    ProgressiveList<BuilderPqRegistrationRequest>,
    { preset::MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD },
>;

// --- Preregistrations and execution-layer exits (EIP-8205, EIP-8531) ---------------------

/// A request to bind an XMSS public key to withdrawal credentials and a VRF root before
/// its first deposit (EIP-8205).
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ValidatorPreregistrationRequest {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
    pub vrf_root: VrfRoot,
}

/// A stored validator preregistration, and the epoch it lapses at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ValidatorPreregistration {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
    pub vrf_root: VrfRoot,
    pub expiry_epoch: Epoch,
}

/// A request to bind a builder's XMSS public key to withdrawal credentials (EIP-8205).
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderPreregistrationRequest {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
}

/// A stored builder preregistration, and the epoch it lapses at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderPreregistration {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
    pub expiry_epoch: Epoch,
}

/// A validator's exit, delivered by the execution layer once its system contract has
/// checked the signature (EIP-8531).
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct VoluntaryExitRequest {
    pub pubkey: XmssPubkey,
}

/// `ValidatorPreregistrationRequests`.
pub type ValidatorPreregistrationRequests = Limited<
    ProgressiveList<ValidatorPreregistrationRequest>,
    MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
>;
/// `BuilderPreregistrationRequests`.
pub type BuilderPreregistrationRequests = Limited<
    ProgressiveList<BuilderPreregistrationRequest>,
    MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
>;
/// `VoluntaryExitRequests`.
pub type VoluntaryExitRequests =
    Limited<ProgressiveList<VoluntaryExitRequest>, MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD>;

#[cfg(test)]
mod tests {
    use libssz::{SszDecode, SszEncode};
    use libssz_merkle::{HashTreeRoot, Sha2Hasher};

    use super::*;

    fn registration() -> ValidatorPqRegistrationRequest {
        ValidatorPqRegistrationRequest {
            source_address: [1; 20],
            validator_pubkey: [2; 48],
            pq_data: [3; 80],
            sweep_threshold: 7,
        }
    }

    #[test]
    fn should_decode_requests_as_the_fork_that_encoded_them() {
        for heze in [false, true] {
            let requests = ExecutionRequests::empty(heze);
            let decoded = ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).expect("decodes");
            assert_eq!(decoded.is_heze(), heze);
            assert_eq!(decoded, requests);
        }
    }

    #[test]
    fn should_keep_a_registration_request_when_heze_requests_are_round_tripped() {
        let mut requests = ExecutionRequests::empty(true);
        requests.validator_pq_registrations = Some(vec![registration()].into());
        // 20 + 48 + 80 + 2 bytes, fixed.
        assert_eq!(registration().to_ssz().len(), 150);
        assert_eq!(
            ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).expect("decodes"),
            requests
        );
    }

    #[test]
    fn should_hash_the_same_requests_differently_in_each_fork() {
        let gloas = ExecutionRequests::empty(false);
        let heze = gloas.clone().into_heze();
        assert!(heze.is_heze());
        assert_ne!(
            gloas.hash_tree_root(&Sha2Hasher),
            heze.hash_tree_root(&Sha2Hasher)
        );
        // What a bid from before the fork committed to is recovered from the new shape.
        assert_eq!(heze.as_gloas(), gloas);
    }
}
