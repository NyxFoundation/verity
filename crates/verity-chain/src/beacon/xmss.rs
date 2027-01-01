//! leanXMSS signatures on the beacon chain (EIP-8530): what is signed, whose key signs, and
//! the statements a STARK proves in place of an aggregate signature.
//!
//! Transcribed from `ethereum/consensus-specs` branch `pq`, `specs/_features/pq/`
//! (`beacon-chain.md`, `fork.md`), at commit `4aa9b2e5`. What that fork changes in a
//! function Gloas or Heze already has sits beside that function, switched on
//! `state.is_pq()`; what is new is here.
//!
//! A state of that fork holds a public key as the 48 bytes that name it in a deposit —
//! `XMSS_DEPOSIT_PREFIX` and the 40-byte `XMSSPubkey` (`verity_types::beacon::xmss`) — so a
//! request's 48 bytes are compared with the registry's as they are. A BLS ("legacy") key
//! never has that prefix and so never matches a validator: the withdrawal and
//! consolidation handlers ignore such a request without being told to.
//!
//! The signature scheme and the STARK are not here: they are asked of [`Bls`], which from
//! this fork on is asked for leanXMSS as well.

use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use verity_types::Bytes32;
use verity_types::beacon::xmss::{deposit_pubkey, is_legacy_pubkey, xmss_pubkey};
use verity_types::beacon::{
    Attestation, BeaconState, BlsPubkey, BlsSignature, XmssPubkey, XmssSignature,
};

use super::Bls;
use super::helpers::{self, Committees, DOMAIN_BEACON_ATTESTER, at};

const LEGACY_XMSS_PUBKEY_DOMAIN: u8 = 0x00;

/// `XMSSAggregateStatement`: the public keys a STARK proves signatures of, and the
/// message they signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmssAggregateStatement {
    pub pubkeys: Vec<XmssPubkey>,
    pub message: [u8; 40],
}

/// The statements as one `(public key, message)` pair per signer, in order: the claims a
/// leanVM aggregate proves.
#[must_use]
pub fn claims(statements: &[XmssAggregateStatement]) -> Vec<(XmssPubkey, [u8; 40])> {
    statements
        .iter()
        .flat_map(|statement| {
            statement
                .pubkeys
                .iter()
                .map(|pubkey| (*pubkey, statement.message))
        })
        .collect()
}

/// `shake256`: the first 40 bytes of SHAKE256 over the parts together.
#[must_use]
pub fn shake256(parts: &[&[u8]]) -> [u8; 40] {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut output = [0; 40];
    hasher.finalize_xof().read(&mut output);
    output
}

/// What `compute_signing_root` appends in PQ: a signing root padded with zero bytes to
/// the 40 that leanXMSS signs.
#[must_use]
pub fn message(signing_root: &Bytes32) -> [u8; 40] {
    let mut message = [0; 40];
    message[..32].copy_from_slice(signing_root);
    message
}

/// The check of one signer's signature over `signing_root`, in the scheme of `state`'s
/// fork: BLS, or from PQ on leanXMSS. The container must carry the signature of that
/// scheme and no other — which is also what holds a message of the wrong fork's shape out.
pub fn verify(
    bls: &impl Bls,
    state: &BeaconState,
    pubkey: &BlsPubkey,
    signing_root: &Bytes32,
    signature: &BlsSignature,
    xmss_signature: Option<&XmssSignature>,
) -> bool {
    verify_in(
        bls,
        state.is_pq(),
        pubkey,
        signing_root,
        signature,
        xmss_signature,
    )
}

/// [`verify`] in the scheme from PQ on, or the one before it, for a caller without the
/// state.
pub fn verify_in(
    bls: &impl Bls,
    pq: bool,
    pubkey: &BlsPubkey,
    signing_root: &Bytes32,
    signature: &BlsSignature,
    xmss_signature: Option<&XmssSignature>,
) -> bool {
    match (pq, xmss_signature) {
        (true, Some(xmss_signature)) => {
            bls.xmss_verify(&xmss_pubkey(pubkey), &message(signing_root), xmss_signature)
        }
        (false, None) => bls.verify(pubkey, signing_root, signature),
        _ => false,
    }
}

/// `compute_legacy_xmss_pubkey`, as the 48 bytes a PQ state holds.
#[must_use]
pub fn legacy_pubkey(pubkey: &BlsPubkey) -> BlsPubkey {
    deposit_pubkey(&shake256(&[pubkey, &[LEGACY_XMSS_PUBKEY_DOMAIN]]))
}

/// `compute_deposit_pubkey`, as the 48 bytes a PQ state holds: the key a deposit naming
/// `pubkey` is for. In a state before PQ, `pubkey` itself.
#[must_use]
pub fn deposit_key(state: &BeaconState, pubkey: &BlsPubkey) -> BlsPubkey {
    if state.is_pq() && is_legacy_pubkey(pubkey) {
        legacy_pubkey(pubkey)
    } else {
        *pubkey
    }
}

/// `get_attestation_statements`: for each committee of `attestation` in order, the
/// statement that the signatures of its attesters in that committee prove.
pub fn attestation_statements(
    state: &BeaconState,
    committees: &Committees,
    attestation: &Attestation,
) -> Vec<XmssAggregateStatement> {
    let data = &attestation.data;
    let domain = helpers::domain(state, DOMAIN_BEACON_ATTESTER, data.target.epoch);
    let message = message(&helpers::signing_root(data, domain));
    let mut statements = Vec::new();
    let mut offset = 0usize;
    for committee_index in 0..committees.per_slot {
        if attestation.committee_bits.get(at(committee_index)) != Some(true) {
            continue;
        }
        let committee = committees.committee(data.slot, committee_index);
        let pubkeys = committee
            .iter()
            .enumerate()
            .filter(|(position, _)| {
                attestation.aggregation_bits.get(offset + position) == Some(true)
            })
            .filter_map(|(_, index)| state.validators.get(at(*index)))
            .map(|validator| xmss_pubkey(&validator.pubkey))
            .collect();
        statements.push(XmssAggregateStatement { pubkeys, message });
        offset += committee.len();
    }
    statements
}
