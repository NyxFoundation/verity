//! The containers enshrined proposer-builder separation adds: the builder registry, its
//! payment queues, and the payload timeliness committee's attestations.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::{SszBitvector, SszList};

use super::layout::pq_form;
use super::layout::{forked, layout};
use super::misc::Epoch;
use super::preset::PTC_SIZE;
use super::xmss::{XMSS_SIGNATURE_SIZE, XmssPubkey, XmssSignature};
use super::{BlsPubkey, BlsSignature, BuilderIndex, ExecutionAddress, Gwei};
use crate::primitives::{Bytes32, Slot, ValidatorIndex};

/// One builder's registry record.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct Builder {
    pub pubkey: BlsPubkey,
    pub version: u8,
    pub execution_address: ExecutionAddress,
    pub balance: Gwei,
    pub deposit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
}

layout! {
    PqBuilder of Builder {
        pubkey: XmssPubkey,
        version: u8,
        execution_address: ExecutionAddress,
        balance: Gwei,
        deposit_epoch: Epoch,
        withdrawable_epoch: Epoch,
    }
    absent {}
}
pq_form!(Builder: PqBuilder);

/// A payment owed by a builder, queued for the withdrawal sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderPendingWithdrawal {
    pub fee_recipient: ExecutionAddress,
    pub amount: Gwei,
    pub builder_index: BuilderIndex,
}

/// A builder payment that becomes a withdrawal once enough attesters back the block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderPendingPayment {
    pub weight: Gwei,
    pub withdrawal: BuilderPendingWithdrawal,
    pub proposer_index: ValidatorIndex,
}

/// A builder's deposit, delivered by the execution layer (EIP-8282).
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderDepositRequest {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: Bytes32,
    pub amount: Gwei,
    pub signature: BlsSignature,
}

/// A builder's exit, delivered by the execution layer (EIP-8282).
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
pub struct BuilderExitRequest {
    pub source_address: ExecutionAddress,
    pub pubkey: BlsPubkey,
}

/// What a payload timeliness committee member attests to: whether the payload and its
/// blob data arrived in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, SszEncode, SszDecode, HashTreeRoot)]
pub struct PayloadAttestationData {
    pub beacon_block_root: Bytes32,
    pub slot: Slot,
    pub payload_present: bool,
    pub blob_data_available: bool,
}

/// The committee's aggregate, as a block carries it.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct PayloadAttestation {
    pub aggregation_bits: SszBitvector<PTC_SIZE>,
    pub data: PayloadAttestationData,
    pub signature: BlsSignature,
}

/// One member's vote — the `payload_attestation_message` gossip payload. Signed with BLS,
/// or from PQ on with leanXMSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadAttestationMessage {
    pub validator_index: ValidatorIndex,
    pub data: PayloadAttestationData,
    pub signature: BlsSignature,
    pub xmss_signature: Option<XmssSignature>,
}

impl PayloadAttestationMessage {
    /// Whether this carries a leanXMSS signature: the PQ form.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        self.xmss_signature.is_some()
    }
}

layout! {
    GloasPayloadAttestationMessage of PayloadAttestationMessage {
        validator_index: ValidatorIndex,
        data: PayloadAttestationData,
        signature: BlsSignature,
    }
    absent { xmss_signature: None, }
}

layout! {
    PqPayloadAttestationMessage of PayloadAttestationMessage {
        validator_index: ValidatorIndex,
        data: PayloadAttestationData,
        xmss_signature: XmssSignature,
    }
    absent { signature: [0; 96], }
}

// Both forms are fixed-size, so the length says which this is.
forked!(
    PayloadAttestationMessage { is_pq => PqPayloadAttestationMessage, _ => GloasPayloadAttestationMessage },
    |bytes| {
        if bytes.len() == 8 + 42 + XMSS_SIGNATURE_SIZE {
            PqPayloadAttestationMessage::from_ssz_bytes(bytes)
                .map(PqPayloadAttestationMessage::into_container)
        } else {
            GloasPayloadAttestationMessage::from_ssz_bytes(bytes)
                .map(GloasPayloadAttestationMessage::into_container)
        }
    }
);

/// A payload attestation with its participants named by index.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct IndexedPayloadAttestation {
    pub attesting_indices: SszList<ValidatorIndex, PTC_SIZE>,
    pub data: PayloadAttestationData,
    pub signature: BlsSignature,
}
