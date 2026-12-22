//! The operations a beacon block carries, and their gossip forms.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveBitlist, ProgressiveList, SszBitvector, SszVector};

use super::layout::{Pq, pq_form};
use super::layout::{forked, layout, offset_at, signed};
use super::limit::Limited;
use super::misc::{Checkpoint, Epoch, SignedBeaconBlockHeader};
use super::preset;
use super::preset::{DEPOSIT_PROOF_LENGTH, MAX_COMMITTEES_PER_SLOT, MAX_COMMITTEES_PER_SLOT_PQ};
use super::xmss::{AttestationProof, XMSS_SIGNATURE_SIZE, XmssSignature};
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

// [Modified in PQ:EIP8530] No signature — the block's `proof` covers it — and
// `MAX_COMMITTEES_PER_SLOT_PQ` committee bits. Nothing in the value says so, so a PQ
// container names its attestations `Pq<Attestation>`.
layout! {
    #[ssz(progressive_container, active_fields = [1, 1, 0, 1])]
    PqAttestation of Attestation {
        // The container's limit, which is above PQ's: `process_attestation` holds the bits
        // to the committees' sizes.
        aggregation_bits: AggregationBits,
        data: AttestationData,
        committee_bits: SszBitvector<MAX_COMMITTEES_PER_SLOT_PQ>,
    }
    absent { signature: [0; 96], }
}
pq_form!(Attestation: PqAttestation);

/// An attestation with its participants named by index, as slashings carry them. From PQ
/// on a STARK `proof` of its attesters' signatures stands where the aggregate signature
/// did; holding one is what makes a value the PQ form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedAttestation {
    pub attesting_indices: AttestingIndices,
    pub data: AttestationData,
    pub signature: BlsSignature,
    pub proof: Option<AttestationProof>,
}

impl IndexedAttestation {
    /// Whether this is the PQ form.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        self.proof.is_some()
    }
}

layout! {
    #[ssz(progressive_container)]
    GloasIndexedAttestation of IndexedAttestation {
        attesting_indices: AttestingIndices,
        data: AttestationData,
        signature: BlsSignature,
    }
    absent { proof: None, }
}

layout! {
    #[ssz(progressive_container, active_fields = [1, 1, 0, 1])]
    PqIndexedAttestation of IndexedAttestation {
        attesting_indices: AttestingIndices,
        data: AttestationData,
        proof: AttestationProof,
    }
    absent { signature: [0; 96], }
}

/// The fixed part before PQ: an offset, the data and a BLS signature.
const GLOAS_INDEXED_ATTESTATION_FIXED_LENGTH: usize = 4 + 128 + 96;

forked!(
    IndexedAttestation { is_pq => PqIndexedAttestation, _ => GloasIndexedAttestation },
    |bytes| {
        if offset_at(bytes, 0) == Some(GLOAS_INDEXED_ATTESTATION_FIXED_LENGTH) {
            GloasIndexedAttestation::from_ssz_bytes(bytes)
                .map(GloasIndexedAttestation::into_container)
        } else {
            PqIndexedAttestation::from_ssz_bytes(bytes).map(PqIndexedAttestation::into_container)
        }
    }
);

/// One validator's unaggregated attestation, as gossiped on an attestation subnet. Signed
/// with BLS, or from PQ on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleAttestation {
    pub committee_index: u64,
    pub attester_index: ValidatorIndex,
    pub data: AttestationData,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

impl SingleAttestation {
    /// Whether this carries a leanXMSS signature: the PQ form.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        self.xmss_signature.is_some()
    }
}

layout! {
    GloasSingleAttestation of SingleAttestation {
        committee_index: u64,
        attester_index: ValidatorIndex,
        data: AttestationData,
        signature: BlsSignature,
    }
    absent { xmss_signature: None, }
}

layout! {
    PqSingleAttestation of SingleAttestation {
        committee_index: u64,
        attester_index: ValidatorIndex,
        data: AttestationData,
        xmss_signature: XmssSignature,
    }
    absent { signature: [0; 96], }
}

// Both forms are fixed-size, so the length says which this is.
forked!(
    SingleAttestation { is_pq => PqSingleAttestation, _ => GloasSingleAttestation },
    |bytes| {
        if bytes.len() == 8 + 8 + 128 + XMSS_SIGNATURE_SIZE {
            PqSingleAttestation::from_ssz_bytes(bytes).map(PqSingleAttestation::into_container)
        } else {
            GloasSingleAttestation::from_ssz_bytes(bytes)
                .map(GloasSingleAttestation::into_container)
        }
    }
);

/// An aggregator's aggregate: with the proof that it was selected to aggregate, or from
/// PQ on — where the aggregators are a committee the state names — with the STARK `proof`
/// of the attesters' signatures. Holding one is what makes a value the PQ form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateAndProof {
    pub aggregator_index: ValidatorIndex,
    pub aggregate: Attestation,
    pub selection_proof: BlsSignature,
    pub proof: Option<AttestationProof>,
}

impl AggregateAndProof {
    /// Whether this is the PQ form.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        self.proof.is_some()
    }
}

layout! {
    GloasAggregateAndProof of AggregateAndProof {
        aggregator_index: ValidatorIndex,
        aggregate: Attestation,
        selection_proof: BlsSignature,
    }
    absent { proof: None, }
}

layout! {
    PqAggregateAndProof of AggregateAndProof {
        aggregator_index: ValidatorIndex,
        aggregate: Pq<Attestation>,
        proof: AttestationProof,
    }
    absent { selection_proof: [0; 96], }
}

/// The fixed part from PQ on: the index and two offsets.
const PQ_AGGREGATE_AND_PROOF_FIXED_LENGTH: usize = 8 + 4 + 4;

forked!(
    AggregateAndProof { is_pq => PqAggregateAndProof, _ => GloasAggregateAndProof },
    |bytes| {
        if offset_at(bytes, 8) == Some(PQ_AGGREGATE_AND_PROOF_FIXED_LENGTH) {
            PqAggregateAndProof::from_ssz_bytes(bytes).map(PqAggregateAndProof::into_container)
        } else {
            GloasAggregateAndProof::from_ssz_bytes(bytes)
                .map(GloasAggregateAndProof::into_container)
        }
    }
);

/// The `beacon_aggregate_and_proof` payload. Signed with BLS, or from PQ on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAggregateAndProof {
    pub message: AggregateAndProof,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedAggregateAndProof {
        message: AggregateAndProof
    },
    GloasSignedAggregate,
    PqSignedAggregate
);

/// Two conflicting headers signed by one proposer.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

// A slashing is fixed-size, so its PQ form — two headers under leanXMSS signatures — is a
// type of its own: `Pq<ProposerSlashing>`.
layout! {
    PqProposerSlashing of ProposerSlashing {
        signed_header_1: Pq<SignedBeaconBlockHeader>,
        signed_header_2: Pq<SignedBeaconBlockHeader>,
    }
    absent {}
}
pq_form!(ProposerSlashing: PqProposerSlashing);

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
