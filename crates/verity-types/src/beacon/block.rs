//! The Gloas beacon block. It carries a builder's *bid* rather than an execution payload;
//! the payload follows separately as a `SignedExecutionPayloadEnvelope`.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::ProgressiveList;

use super::BlsSignature;
use super::builder::PayloadAttestation;
use super::execution::{ExecutionRequests, SignedExecutionPayloadBid};
use super::layout::Pq;
use super::layout::{forked, layout, offset_at, signed};
use super::limit::Limited;
use super::misc::{Eth1Data, SyncAggregate};
use super::operations::{
    Attestation, AttesterSlashing, Deposit, ProposerSlashing, SignedBlsToExecutionChange,
    SignedVoluntaryExit,
};
use super::preset;
use super::vrf::VrfProof;
use super::xmss::{AttestationProof, XmssSignature};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// A block's operations.
///
/// Heze removes `eth1_data` and `deposits` (EIP-8015): in a Heze body — one whose
/// `parent_execution_requests` are Heze requests — they hold their defaults and are
/// neither serialized nor hashed (see [`super::layout`]).
///
/// PQ removes `voluntary_exits`, `sync_aggregate`, `bls_to_execution_changes` and
/// `payload_attestations` as well, replaces the BLS `randao_reveal` with a VRF proof
/// (`vrf_reveal`) and adds the STARK `proof` of the attestations' signatures. Those two
/// are `Some` in a PQ body and `None` before it.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub vrf_reveal: Option<VrfProof>,
    pub proof: Option<AttestationProof>,
}

impl BeaconBlockBody {
    /// Whether this is a body of Heze or a later fork.
    #[must_use]
    pub const fn is_heze(&self) -> bool {
        self.parent_execution_requests.is_heze()
    }

    /// Whether this is a PQ body.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        self.proof.is_some()
    }
}

layout! {
    #[ssz(progressive_container)]
    GloasBody of BeaconBlockBody {
        randao_reveal: BlsSignature,
        eth1_data: Eth1Data,
        graffiti: Bytes32,
        proposer_slashings: ProposerSlashings,
        attester_slashings: AttesterSlashings,
        attestations: Attestations,
        deposits: Deposits,
        voluntary_exits: VoluntaryExits,
        sync_aggregate: SyncAggregate,
        bls_to_execution_changes: BlsToExecutionChanges,
        signed_execution_payload_bid: SignedExecutionPayloadBid,
        payload_attestations: PayloadAttestations,
        parent_execution_requests: ExecutionRequests,
    }
    absent {
        vrf_reveal: None,
        proof: None,
    }
}

layout! {
    #[ssz(progressive_container, active_fields = [1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1])]
    HezeBody of BeaconBlockBody {
        randao_reveal: BlsSignature,
        graffiti: Bytes32,
        proposer_slashings: ProposerSlashings,
        attester_slashings: AttesterSlashings,
        attestations: Attestations,
        voluntary_exits: VoluntaryExits,
        sync_aggregate: SyncAggregate,
        bls_to_execution_changes: BlsToExecutionChanges,
        signed_execution_payload_bid: SignedExecutionPayloadBid,
        payload_attestations: PayloadAttestations,
        parent_execution_requests: ExecutionRequests,
    }
    absent {
        eth1_data: Eth1Data::default(),
        deposits: Deposits::new(),
        vrf_reveal: None,
        proof: None,
    }
}

layout! {
    #[ssz(progressive_container, active_fields = [1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1])]
    PqBody of BeaconBlockBody {
        vrf_reveal: VrfProof,
        graffiti: Bytes32,
        proposer_slashings: Limited<ProgressiveList<Pq<ProposerSlashing>>, { preset::MAX_PROPOSER_SLASHINGS }>,
        attester_slashings: AttesterSlashings,
        attestations: Limited<ProgressiveList<Pq<Attestation>>, { preset::MAX_ATTESTATIONS_PQ }>,
        signed_execution_payload_bid: SignedExecutionPayloadBid,
        parent_execution_requests: ExecutionRequests,
        proof: AttestationProof,
    }
    absent {
        randao_reveal: [0; 96],
        eth1_data: Eth1Data::default(),
        deposits: Deposits::new(),
        voluntary_exits: VoluntaryExits::new(),
        sync_aggregate: SyncAggregate {
            sync_committee_bits: Default::default(),
            sync_committee_signature: [0; 96],
        },
        bls_to_execution_changes: BlsToExecutionChanges::new(),
        payload_attestations: PayloadAttestations::new(),
    }
}

/// Where a Gloas body's first offset sits, and the fixed length it then states.
const GLOAS_BODY_OFFSET_POSITION: usize = 200;
const GLOAS_BODY_FIXED_LENGTH: usize = 396;

/// Where a PQ body's first offset sits — after the VRF proof and the graffiti — and the
/// fixed length it then states: those two and six offsets.
const PQ_BODY_OFFSET_POSITION: usize = 33 * 40 + 32;
const PQ_BODY_FIXED_LENGTH: usize = PQ_BODY_OFFSET_POSITION + 6 * 4;

// The layouts' first offsets sit in different places, so none can be read before the
// fork is known. A body that states the Gloas fixed length where Gloas keeps it and
// decodes as Gloas is Gloas, and the same of PQ; anything else is read as Heze. A body is
// therefore misread only if another fork's bytes happen to form its offsets.
forked!(BeaconBlockBody { is_pq => PqBody, is_heze => HezeBody, _ => GloasBody }, |bytes| {
    if offset_at(bytes, GLOAS_BODY_OFFSET_POSITION) == Some(GLOAS_BODY_FIXED_LENGTH)
        && let Ok(body) = GloasBody::from_ssz_bytes(bytes)
    {
        return Ok(body.into_container());
    }
    if offset_at(bytes, PQ_BODY_OFFSET_POSITION) == Some(PQ_BODY_FIXED_LENGTH)
        && let Ok(body) = PqBody::from_ssz_bytes(bytes)
    {
        return Ok(body.into_container());
    }
    HezeBody::from_ssz_bytes(bytes).map(HezeBody::into_container)
});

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
/// type of the `BeaconBlocksBy*` protocols. Signed with BLS, or from PQ on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBeaconBlock {
    pub message: BeaconBlock,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

signed!(
    SignedBeaconBlock {
        message: BeaconBlock
    },
    GloasSignedBlock,
    PqSignedBlock
);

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
