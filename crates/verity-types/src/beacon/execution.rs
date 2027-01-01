//! The execution side of a Gloas slot: the payload, the requests it triggers, the builder's
//! bid that commits to it, and the envelope that later reveals it (EIP-7732).

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszList};

use super::layout::{forked, layout, offset_at, signed};
use super::limit::Limited;
use super::preset::{self, BYTES_PER_LOGS_BLOOM, MAX_EXTRA_DATA_BYTES};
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

/// A validator's deposit through the post-quantum-ready deposit contract (Izar,
/// EIP-8394): the 116-byte record of request type `0x07`. It carries no signature, and
/// names the validator by the 40 bytes of an `XMSSPubkey`, with no prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ValidatorDepositRequest {
    pub pubkey: XmssPubkey,
    pub vrf_root: VrfRoot,
    pub execution_address: ExecutionAddress,
    pub max_effective_balance: Gwei,
    pub amount: Gwei,
}

/// A builder's deposit through the post-quantum-ready deposit contract: Izar's
/// `BuilderDepositRequest` (EIP-8394), the 68-byte record of request type `0x08`. The
/// shape the earlier forks give that name is [`BuilderDepositRequest`], which Izar keeps
/// as `LegacyBuilderDepositRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct XmssBuilderDepositRequest {
    pub pubkey: XmssPubkey,
    pub execution_address: ExecutionAddress,
    pub amount: Gwei,
}

/// Everything the execution layer asks the beacon chain to do for one payload.
///
/// Heze adds the two lists of registration requests: they are `Some` in a Heze value and
/// `None` in a Gloas one, and that is what tells the two apart (see [`super::layout`]).
/// Izar keeps them, no longer processed, and adds the two lists of deposits through the
/// post-quantum-ready deposit contract (EIP-8394), `Some` exactly in an Izar value.
///
/// The names are the earlier forks'. In Izar `builder_deposits` is the specification's
/// `legacy_builder_deposits` (request type `0x03`, refunded), and
/// `xmss_builder_deposits` its `builder_deposits` (request type `0x08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRequests {
    pub deposits: ProgressiveList<DepositRequest>,
    pub withdrawals: WithdrawalRequests,
    pub consolidations: ConsolidationRequests,
    pub builder_deposits: BuilderDepositRequests,
    pub builder_exits: BuilderExitRequests,
    pub validator_pq_registrations: Option<ValidatorPqRegistrationRequests>,
    pub builder_pq_registrations: Option<BuilderPqRegistrationRequests>,
    pub validator_deposits: Option<ValidatorDepositRequests>,
    pub xmss_builder_deposits: Option<XmssBuilderDepositRequests>,
}

impl ExecutionRequests {
    /// Whether these are requests of Heze or a later fork.
    #[must_use]
    pub const fn is_heze(&self) -> bool {
        self.validator_pq_registrations.is_some()
    }

    /// Whether these are requests of Izar.
    #[must_use]
    pub const fn is_izar(&self) -> bool {
        self.validator_deposits.is_some()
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
            validator_deposits: None,
            xmss_builder_deposits: None,
        }
    }

    /// The same requests as the Gloas container, which is what a bid from before the
    /// fork committed to (`process_parent_execution_payload`).
    #[must_use]
    pub fn as_gloas(&self) -> Self {
        Self {
            validator_pq_registrations: None,
            builder_pq_registrations: None,
            validator_deposits: None,
            xmss_builder_deposits: None,
            ..self.clone()
        }
    }

    /// The same requests as the Heze container, which is what a bid from before Izar
    /// committed to (`process_parent_execution_payload`).
    #[must_use]
    pub fn as_heze(&self) -> Self {
        Self {
            validator_deposits: None,
            xmss_builder_deposits: None,
            ..self.clone()
        }
        .into_heze()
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

    /// The same requests as the Izar container, with no deposit through the new contract
    /// when they had none: what a proposer makes of a parent's requests from before the
    /// fork, whose `builder_deposits` become Izar's `legacy_builder_deposits`.
    #[must_use]
    pub fn into_izar(self) -> Self {
        let heze = self.into_heze();
        Self {
            validator_deposits: Some(heze.validator_deposits.unwrap_or_default()),
            xmss_builder_deposits: Some(heze.xmss_builder_deposits.unwrap_or_default()),
            ..heze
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
        validator_deposits: None,
        xmss_builder_deposits: None,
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
        validator_deposits: None,
        xmss_builder_deposits: None,
    }
}

// [Modified in Izar:EIP8394] `builder_deposits` here is the specification's
// `legacy_builder_deposits` — the same elements under the same limit — and
// `xmss_builder_deposits` its `builder_deposits`.
layout! {
    #[ssz(progressive_container)]
    IzarRequests of ExecutionRequests {
        deposits: ProgressiveList<DepositRequest>,
        withdrawals: WithdrawalRequests,
        consolidations: ConsolidationRequests,
        builder_deposits: BuilderDepositRequests,
        builder_exits: BuilderExitRequests,
        validator_pq_registrations: ValidatorPqRegistrationRequests,
        builder_pq_registrations: BuilderPqRegistrationRequests,
        validator_deposits: ValidatorDepositRequests,
        xmss_builder_deposits: XmssBuilderDepositRequests,
    }
    absent {}
}

/// Every field is a list, so the fixed part is one offset each: seven in Heze, nine in
/// Izar, and the first of them says so.
const HEZE_REQUESTS_FIXED_LENGTH: usize = 28;
const IZAR_REQUESTS_FIXED_LENGTH: usize = 36;

forked!(
    ExecutionRequests { is_izar => IzarRequests, is_heze => HezeRequests, _ => GloasRequests },
    |bytes| {
        if offset_at(bytes, 0) == Some(IZAR_REQUESTS_FIXED_LENGTH) {
            IzarRequests::from_ssz_bytes(bytes).map(IzarRequests::into_container)
        } else if offset_at(bytes, 0) == Some(HEZE_REQUESTS_FIXED_LENGTH) {
            HezeRequests::from_ssz_bytes(bytes).map(HezeRequests::into_container)
        } else {
            GloasRequests::from_ssz_bytes(bytes).map(GloasRequests::into_container)
        }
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
/// Signed with BLS, or from Izar on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedExecutionPayloadBid {
    pub message: ExecutionPayloadBid,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedExecutionPayloadBid {
        message: ExecutionPayloadBid,
    },
    GloasSignedBid,
    IzarSignedBid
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
/// BLS, or from Izar on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedExecutionPayloadEnvelope {
    pub message: ExecutionPayloadEnvelope,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope,
    },
    GloasSignedEnvelope,
    IzarSignedEnvelope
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
/// Izar's `LegacyBuilderDepositRequests` is the same list:
/// `MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD` is the same 64.
pub type BuilderDepositRequests = Limited<
    ProgressiveList<BuilderDepositRequest>,
    { preset::MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD },
>;

/// `ValidatorDepositRequests`: at most `MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD` of
/// them (Izar, EIP-8394).
pub type ValidatorDepositRequests = Limited<
    ProgressiveList<ValidatorDepositRequest>,
    { preset::MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD },
>;

/// Izar's `BuilderDepositRequests`: at most `MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD` of
/// the new contract's requests (EIP-8394).
pub type XmssBuilderDepositRequests = Limited<
    ProgressiveList<XmssBuilderDepositRequest>,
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
    fn should_round_trip_izar_requests_with_both_new_deposits() {
        let mut requests = ExecutionRequests::empty(true).into_izar();
        assert!(requests.is_izar() && requests.is_heze());
        let validator_deposit = ValidatorDepositRequest {
            pubkey: [1; 40],
            vrf_root: [2; 40],
            execution_address: [3; 20],
            max_effective_balance: 4,
            amount: 5,
        };
        let builder_deposit = XmssBuilderDepositRequest {
            pubkey: [6; 40],
            execution_address: [7; 20],
            amount: 8,
        };
        // The records of request types 0x07 and 0x08.
        assert_eq!(validator_deposit.to_ssz().len(), 116);
        assert_eq!(builder_deposit.to_ssz().len(), 68);
        requests.validator_deposits = Some(vec![validator_deposit].into());
        requests.xmss_builder_deposits = Some(vec![builder_deposit].into());

        let decoded = ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).expect("decodes");
        assert_eq!(decoded, requests);
        // An empty Izar container is told from a Heze one by its nine offsets alone.
        let empty = ExecutionRequests::empty(true).into_izar();
        let decoded = ExecutionRequests::from_ssz_bytes(&empty.to_ssz()).expect("decodes");
        assert!(decoded.is_izar());
        assert_ne!(
            empty.hash_tree_root(&Sha2Hasher),
            empty.as_heze().hash_tree_root(&Sha2Hasher)
        );
        assert_eq!(empty.as_heze(), ExecutionRequests::empty(true));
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
