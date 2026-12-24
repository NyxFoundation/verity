//! The operations a beacon block carries, and their gossip forms.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{ProgressiveBitlist, ProgressiveList, SszBitvector, SszVector};

use super::layout::{Izar, forked, izar_form, layout, offset_at, signed};
use super::limit::Limited;
use super::misc::{Checkpoint, Epoch, SignedBeaconBlockHeader};
use super::preset;
use super::preset::{DEPOSIT_PROOF_LENGTH, MAX_COMMITTEES_PER_SLOT};
use super::xmss::{XmssSignature, XmssSignatures};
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
///
/// leanXMSS signatures cannot be aggregated, so from Izar on `xmss_signatures` holds one
/// for each attester, in the order of their validator indices, where the BLS aggregate
/// was; holding them is what makes a value the Izar form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub aggregation_bits: AggregationBits,
    pub data: AttestationData,
    pub signature: BlsSignature,
    pub committee_bits: SszBitvector<MAX_COMMITTEES_PER_SLOT>,
    pub xmss_signatures: Option<XmssSignatures>,
}

impl Attestation {
    /// Whether this is the Izar form.
    #[must_use]
    pub const fn is_izar(&self) -> bool {
        self.xmss_signatures.is_some()
    }
}

layout! {
    #[ssz(progressive_container)]
    GloasAttestation of Attestation {
        aggregation_bits: AggregationBits,
        data: AttestationData,
        signature: BlsSignature,
        committee_bits: SszBitvector<MAX_COMMITTEES_PER_SLOT>,
    }
    absent { xmss_signatures: None, }
}

layout! {
    #[ssz(progressive_container)]
    IzarAttestation of Attestation {
        aggregation_bits: AggregationBits,
        data: AttestationData,
        xmss_signatures: XmssSignatures,
        committee_bits: SszBitvector<MAX_COMMITTEES_PER_SLOT>,
    }
    absent { signature: [0; 96], }
}

/// The fixed part before Izar: an offset, the data, a BLS signature and the committee
/// bits. In Izar an offset stands where the signature did.
const GLOAS_ATTESTATION_FIXED_LENGTH: usize = 4 + 128 + 96 + 8;

forked!(Attestation { is_izar => IzarAttestation, _ => GloasAttestation }, |bytes| {
    if offset_at(bytes, 0) == Some(GLOAS_ATTESTATION_FIXED_LENGTH) {
        GloasAttestation::from_ssz_bytes(bytes).map(GloasAttestation::into_container)
    } else {
        IzarAttestation::from_ssz_bytes(bytes).map(IzarAttestation::into_container)
    }
});

/// An attestation with its participants named by index, as slashings carry them. From
/// Izar on `xmss_signatures` holds one signature for each of `attesting_indices`, in the
/// same order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedAttestation {
    pub attesting_indices: AttestingIndices,
    pub data: AttestationData,
    pub signature: BlsSignature,
    pub xmss_signatures: Option<XmssSignatures>,
}

impl IndexedAttestation {
    /// Whether this is the Izar form.
    #[must_use]
    pub const fn is_izar(&self) -> bool {
        self.xmss_signatures.is_some()
    }
}

layout! {
    #[ssz(progressive_container)]
    GloasIndexedAttestation of IndexedAttestation {
        attesting_indices: AttestingIndices,
        data: AttestationData,
        signature: BlsSignature,
    }
    absent { xmss_signatures: None, }
}

layout! {
    #[ssz(progressive_container)]
    IzarIndexedAttestation of IndexedAttestation {
        attesting_indices: AttestingIndices,
        data: AttestationData,
        xmss_signatures: XmssSignatures,
    }
    absent { signature: [0; 96], }
}

/// The fixed part before Izar: an offset, the data and a BLS signature.
const GLOAS_INDEXED_ATTESTATION_FIXED_LENGTH: usize = 4 + 128 + 96;

forked!(
    IndexedAttestation { is_izar => IzarIndexedAttestation, _ => GloasIndexedAttestation },
    |bytes| {
        if offset_at(bytes, 0) == Some(GLOAS_INDEXED_ATTESTATION_FIXED_LENGTH) {
            GloasIndexedAttestation::from_ssz_bytes(bytes)
                .map(GloasIndexedAttestation::into_container)
        } else {
            IzarIndexedAttestation::from_ssz_bytes(bytes)
                .map(IzarIndexedAttestation::into_container)
        }
    }
);

/// One validator's unaggregated attestation, as gossiped on an attestation subnet. Signed
/// with BLS, or from Izar on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleAttestation {
    pub committee_index: u64,
    pub attester_index: ValidatorIndex,
    pub data: AttestationData,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SingleAttestation {
        committee_index: u64,
        attester_index: ValidatorIndex,
        data: AttestationData,
    },
    GloasSingleAttestation,
    IzarSingleAttestation
);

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

// A slashing is fixed-size, so its Izar form — two headers under leanXMSS signatures — is
// a type of its own: `Izar<ProposerSlashing>`.
layout! {
    IzarProposerSlashing of ProposerSlashing {
        signed_header_1: Izar<SignedBeaconBlockHeader>,
        signed_header_2: Izar<SignedBeaconBlockHeader>,
    }
    absent {}
}
izar_form!(ProposerSlashing: IzarProposerSlashing);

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
