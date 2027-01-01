//! The containers Gloas inherits unchanged from earlier forks: fork data, checkpoints, the
//! validator record, headers, sync committees, and the Electra pending queues' elements.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszBitvector, SszVector};

use super::limit::Limited;

use super::layout::{forked, izar_form, layout, signed};
use super::preset::{SYNC_COMMITTEE_SIZE, SYNC_SUBCOMMITTEE_SIZE};
use super::vrf::VrfRoot;
use super::xmss::{XmssPubkey, XmssSignature};
use super::{BlsPubkey, BlsSignature, ExecutionAddress, Gwei, Version};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// An epoch number. A bare `u64`, as the specification's arithmetic treats it.
pub type Epoch = u64;

/// The fork a state is on and the one it came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Fork {
    pub previous_version: Version,
    pub current_version: Version,
    pub epoch: Epoch,
}

/// An epoch-boundary checkpoint. Note the field order — `epoch` first — which is the
/// beacon chain's and not the lean chain's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, SszEncode, SszDecode, HashTreeRoot)]
pub struct Checkpoint {
    pub epoch: Epoch,
    pub root: Bytes32,
}

/// One validator's registry record.
///
/// Its own SSZ form is the one before Izar. Izar makes it a progressive container: the
/// key is an `XMSSPubkey` — held here as the 48 bytes that name one (see [`super::xmss`])
/// — and `version`, `vrf_root`, `execution_address` and `max_effective_balance` stand
/// where `withdrawal_credentials` did. Each fork's value holds the other's fields at
/// zero; an Izar state lists its validators as `Izar<Validator>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validator {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: Bytes32,
    pub effective_balance: Gwei,
    pub slashed: bool,
    pub activation_eligibility_epoch: Epoch,
    pub activation_epoch: Epoch,
    pub exit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
    pub version: u8,
    pub vrf_root: VrfRoot,
    pub execution_address: ExecutionAddress,
    pub max_effective_balance: Gwei,
}

layout! {
    GloasValidator of Validator {
        pubkey: BlsPubkey,
        withdrawal_credentials: Bytes32,
        effective_balance: Gwei,
        slashed: bool,
        activation_eligibility_epoch: Epoch,
        activation_epoch: Epoch,
        exit_epoch: Epoch,
        withdrawable_epoch: Epoch,
    }
    absent {
        version: 0,
        vrf_root: [0; 40],
        execution_address: [0; 20],
        max_effective_balance: 0,
    }
}

layout! {
    #[ssz(progressive_container)]
    IzarValidator of Validator {
        version: u8,
        pubkey: XmssPubkey,
        vrf_root: VrfRoot,
        execution_address: ExecutionAddress,
        max_effective_balance: Gwei,
        effective_balance: Gwei,
        slashed: bool,
        activation_eligibility_epoch: Epoch,
        activation_epoch: Epoch,
        exit_epoch: Epoch,
        withdrawable_epoch: Epoch,
    }
    absent { withdrawal_credentials: [0; 32], }
}

forked!(Validator { _ => GloasValidator }, |bytes| {
    GloasValidator::from_ssz_bytes(bytes).map(GloasValidator::into_container)
});
izar_form!(Validator: IzarValidator);

/// The legacy deposit-contract view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Eth1Data {
    pub deposit_root: Bytes32,
    pub deposit_count: u64,
    pub block_hash: Bytes32,
}

/// A block with its body replaced by the body's root.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, SszEncode, SszDecode, HashTreeRoot)]
pub struct BeaconBlockHeader {
    pub slot: Slot,
    pub proposer_index: ValidatorIndex,
    pub parent_root: Bytes32,
    pub state_root: Bytes32,
    pub body_root: Bytes32,
}

/// A header and the proposer's signature over it: BLS, or from Izar on leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedBeaconBlockHeader {
        message: BeaconBlockHeader,
    },
    GloasSignedHeader,
    IzarSignedHeader
);
izar_form!(SignedBeaconBlockHeader: IzarSignedHeader);

/// A sync committee: its members' keys and their aggregate.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SyncCommittee {
    pub pubkeys: SszVector<BlsPubkey, SYNC_COMMITTEE_SIZE>,
    pub aggregate_pubkey: BlsPubkey,
}

impl SyncCommittee {
    /// The committee a state without one holds: Izar removes sync committees (EIP-8390).
    #[must_use]
    pub fn empty() -> Self {
        match vec![[0; 48]; SYNC_COMMITTEE_SIZE].try_into() {
            Ok(pubkeys) => Self {
                pubkeys,
                aggregate_pubkey: [0; 48],
            },
            Err(_) => unreachable!("the vector was built at its length"),
        }
    }
}

/// The sync committee's signature over the previous block root.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SyncAggregate {
    pub sync_committee_bits: SszBitvector<SYNC_COMMITTEE_SIZE>,
    pub sync_committee_signature: BlsSignature,
}

/// One sync committee member's signature over the head block root (Altair `validator.md`).
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SyncCommitteeMessage {
    pub slot: Slot,
    pub beacon_block_root: Bytes32,
    pub validator_index: ValidatorIndex,
    pub signature: BlsSignature,
}

/// The messages of one sync subcommittee, aggregated.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SyncCommitteeContribution {
    pub slot: Slot,
    pub beacon_block_root: Bytes32,
    pub subcommittee_index: u64,
    pub aggregation_bits: SszBitvector<SYNC_SUBCOMMITTEE_SIZE>,
    pub signature: BlsSignature,
}

/// What a sync-committee member signs to learn whether it aggregates its subcommittee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SyncAggregatorSelectionData {
    pub slot: Slot,
    pub subcommittee_index: u64,
}

/// A contribution and the proof that its sender was selected to aggregate it.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ContributionAndProof {
    pub aggregator_index: ValidatorIndex,
    pub contribution: SyncCommitteeContribution,
    pub selection_proof: BlsSignature,
}

/// What the `sync_committee_contribution_and_proof` topic carries.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct SignedContributionAndProof {
    pub message: ContributionAndProof,
    pub signature: BlsSignature,
}

/// The roots that replaced `historical_roots` at Capella.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct HistoricalSummary {
    pub block_summary_root: Bytes32,
    pub state_summary_root: Bytes32,
}

/// A deposit waiting in the Electra deposit queue.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct PendingDeposit {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: Bytes32,
    pub amount: Gwei,
    pub signature: BlsSignature,
    pub slot: Slot,
}

/// A deposit through the post-quantum-ready deposit contract, waiting in Izar's deposit
/// queue (EIP-8394): the request and the slot it arrived in. It names its validator by
/// the 40 bytes of an `XMSSPubkey`, with no prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct PendingValidatorDeposit {
    pub pubkey: XmssPubkey,
    pub vrf_root: VrfRoot,
    pub execution_address: ExecutionAddress,
    pub max_effective_balance: Gwei,
    pub amount: Gwei,
    pub slot: Slot,
}

/// A partial withdrawal waiting for its withdrawable epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct PendingPartialWithdrawal {
    pub validator_index: ValidatorIndex,
    pub amount: Gwei,
    pub withdrawable_epoch: Epoch,
}

/// A consolidation waiting for its source to become withdrawable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct PendingConsolidation {
    pub source_index: ValidatorIndex,
    pub target_index: ValidatorIndex,
}

/// `AttestingSetIndices`: the validator indices of a core or an orbit, at most
/// `ATTESTING_SET_LIMIT` of them (Izar, EIP-8558).
pub type AttestingSetIndices =
    Limited<ProgressiveList<ValidatorIndex>, { super::preset::ATTESTING_SET_LIMIT }>;

/// The validators that attest in one epoch (Izar, EIP-8558). `core` and `orbit` are
/// sorted by validator index; `orbit_candidate_count` is the number of candidates the
/// orbit was drawn from.
#[derive(Debug, Clone, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct AttestingSet {
    pub epoch: Epoch,
    pub core: AttestingSetIndices,
    pub orbit: AttestingSetIndices,
    pub orbit_candidate_count: u64,
}

/// `AttestingSets`: the attesting sets of the previous, current and next epochs, indexed
/// by epoch modulo `ATTESTING_SET_EPOCHS`.
pub type AttestingSets = SszVector<AttestingSet, { super::preset::ATTESTING_SET_EPOCHS }>;
