//! The specification's own crypto calls, replayed: `tests/vectors/pq_crypto.txt` is written by
//! `tools/pq-orbit/gen_crypto_vectors.py` from the PQ pyspec module and py-lean-pq.

use std::collections::HashMap;

use verity_crypto::{
    LeanXmss, Xmss, XmssSecretKey, hash, kzg, shake256,
    vrf::{VrfKey, vrf_verify},
    xmss::{xmss_leaf_index, xmss_verify},
};
use verity_crypto::{vrf::VRFProof, xmss::XMSSSignature};

/// The specification's `VRF_LEAF_DOMAIN`.
const VRF_LEAF_DOMAIN: &[u8; 8] = b"VRF_LEAF";

fn vectors() -> HashMap<String, Vec<u8>> {
    include_str!("vectors/pq_crypto.txt")
        .lines()
        .map(|line| {
            let (name, hex) = line.split_once(" = ").expect("name = hex");
            let hex = hex.trim();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                .collect();
            (name.to_owned(), bytes)
        })
        .collect()
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("length")
}

#[test]
fn hashes() {
    let v = vectors();
    for i in 0..3 {
        let data = &v[&format!("shake256.{i}.data")];
        assert_eq!(shake256(data)[..], v[&format!("shake256.{i}.digest")][..]);
        assert_eq!(hash(data)[..], v[&format!("hash.{i}.digest")][..]);
    }
}

#[test]
fn xmss_matches_the_specification() {
    let v = vectors();
    let first = u32::from_le_bytes(array(&v["xmss.first_leaf"]));
    let last = u32::from_le_bytes(array(&v["xmss.last_leaf"]));
    let key = XmssSecretKey::pruned(array(&v["xmss.seed"]), first..=last).expect("key");
    assert_eq!(key.pubkey()[..], v["xmss.pubkey"][..]);
    assert_eq!(key.leaf_indices(), first..=last);
    let message: [u8; 36] = array(&v["xmss.message"]);

    for leaf in [first, first + 7, last] {
        let expected: XMSSSignature = array(&v[&format!("xmss.signature.{leaf}")]);
        // The specification's signature verifies, and names its leaf.
        assert!(xmss_verify(&key.pubkey(), &message, &expected));
        assert!(LeanXmss.xmss_verify(&key.pubkey(), &message, &expected));
        assert_eq!(xmss_leaf_index(&expected), u64::from(leaf));
        assert_eq!(LeanXmss.xmss_leaf_index(&expected), u64::from(leaf));
        // Signing is deterministic: the same key, leaf and message give the same bytes.
        let signed = key.xmss_sign(u64::from(leaf), &message).expect("signs");
        assert_eq!(signed, expected);

        // Any change is refused: the message, the key, one byte of the signature.
        let mut other_message = message;
        other_message[0] ^= 1;
        assert!(!xmss_verify(&key.pubkey(), &other_message, &expected));
        let mut other_key = key.pubkey();
        other_key[35] ^= 1;
        assert!(!xmss_verify(&other_key, &message, &expected));
        let mut tampered = expected;
        tampered[1000] ^= 1;
        assert!(!xmss_verify(&key.pubkey(), &message, &tampered));
    }

    // A leaf outside the key's range cannot be signed at, nor one past 2^32.
    assert!(key.xmss_sign(u64::from(last) + 1, &message).is_err());
    let past = key.xmss_sign(1 << 32, &message).expect_err("no such leaf");
    assert!(!past.to_string().is_empty());
    // The cache rebuilds the same key, and only for its own public key.
    let cache = key.cache_to_bytes();
    let rebuilt = XmssSecretKey::from_cache_bytes(array(&v["xmss.seed"]), &key.pubkey(), &cache)
        .expect("rebuilds");
    assert_eq!(rebuilt.pubkey(), key.pubkey());
    let mut other_key = key.pubkey();
    other_key[0] ^= 1;
    assert!(XmssSecretKey::from_cache_bytes(array(&v["xmss.seed"]), &other_key, &cache).is_err());
    #[allow(clippy::reversed_empty_ranges)]
    let empty = XmssSecretKey::pruned([1; 32], 5..=4);
    assert!(empty.is_err());
    assert!(format!("{key:?}").contains("public_key"));
}

#[test]
fn vrf_matches_the_specification() {
    let v = vectors();
    let key = VrfKey::pruned(array(&v["vrf.seed"]), 1000..=1999).expect("key");
    assert_eq!(key.root()[..], v["vrf.root"][..]);

    for slot in [1000u64, 1500, 1999] {
        let bytes = &v[&format!("vrf.proof.{slot}")];
        let entries: Vec<[u8; 36]> = bytes.chunks(36).map(array).collect();
        let expected: VRFProof = entries.try_into().expect("33 entries");
        assert_eq!(key.proof(slot).expect("opens"), expected);
        assert!(vrf_verify(&key.root(), slot, &expected));
        assert!(!vrf_verify(&key.root(), slot + 1, &expected));
        let mut tampered = expected;
        tampered[5][0] ^= 1;
        assert!(!vrf_verify(&key.root(), slot, &tampered));

        // `compute_vrf_leaf(secret, index) = shake256(VRF_LEAF_DOMAIN + secret + uint_to_bytes(index))`.
        let mut preimage = VRF_LEAF_DOMAIN.to_vec();
        preimage.extend_from_slice(&expected[0]);
        preimage.extend_from_slice(&slot.to_le_bytes());
        assert_eq!(shake256(&preimage)[..], v[&format!("vrf.leaf.{slot}")][..]);
    }

    assert!(key.proof(2000).is_err());
    let past = key.proof(1 << 32).expect_err("no such slot");
    assert!(!past.to_string().is_empty());
    let cache = key.cache_to_bytes();
    let rebuilt =
        VrfKey::from_cache_bytes(array(&v["vrf.seed"]), &key.root(), &cache).expect("rebuilds");
    assert_eq!(rebuilt.root(), key.root());
    #[allow(clippy::reversed_empty_ranges)]
    let empty = VrfKey::pruned([1; 32], 5..=4);
    assert!(empty.is_err());
}

#[test]
fn kzg_matches_the_specification() {
    let v = vectors();
    let commitment: [u8; 48] = array(&v["kzg.commitment"]);
    let indices = [0u64, 5, 127];
    let cells: Vec<[u8; 2048]> = indices
        .iter()
        .map(|i| array(&v[&format!("kzg.cell.{i}")]))
        .collect();
    let proofs: Vec<[u8; 48]> = indices
        .iter()
        .map(|i| array(&v[&format!("kzg.proof.{i}")]))
        .collect();
    let commitments = [commitment; 3];

    // The specification's cells and proofs verify, one at a time and as a batch.
    assert!(kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &indices,
        &cells,
        &proofs
    ));
    for k in 0..3 {
        assert!(kzg::verify_cell_kzg_proof_batch(
            &commitments[k..=k],
            &indices[k..=k],
            &cells[k..=k],
            &proofs[k..=k]
        ));
    }
    assert!(kzg::verify_cell_kzg_proof_batch(&[], &[], &[], &[]));

    // A cell at another index, another cell's proof, a changed cell: refused.
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &[0, 5, 126],
        &cells,
        &proofs
    ));
    let swapped = [proofs[1], proofs[0], proofs[2]];
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &indices,
        &cells,
        &swapped
    ));
    let mut changed = cells.clone();
    changed[1][31] ^= 1;
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &indices,
        &changed,
        &proofs
    ));
    // Where the specification asserts: an index past the last cell, lists of different
    // lengths, a field element that is not below the modulus, a commitment that is no point.
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &[0, 5, 128],
        &cells,
        &proofs
    ));
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &indices[..2],
        &cells,
        &proofs
    ));
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments[..2],
        &indices,
        &cells,
        &proofs
    ));
    let mut out_of_field = cells.clone();
    out_of_field[0][..32].fill(0xff);
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &commitments,
        &indices,
        &out_of_field,
        &proofs
    ));
    assert!(!kzg::verify_cell_kzg_proof_batch(
        &[[0xff; 48]; 3],
        &indices,
        &cells,
        &proofs
    ));
}
