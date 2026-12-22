//! `compute_execution_block_hash`: the hash of the execution block header a payload
//! describes (`specs/gloas/p2p-interface.md`).
//!
//! A payload names its own hash, and nothing in SSZ binds the two: the hash is Keccak-256
//! over the RLP of the execution header, whose transaction and withdrawal roots are
//! Merkle Patricia tries. Gossip recomputes it so that a payload whose hash is not its
//! own is not passed on. Whether the payload *executes* is still the engine's answer.
//!
//! Only what that one function needs is here: RLP encoding of byte strings, scalars and
//! lists, and the root of a trie whose keys are `rlp(index)`. It is neither an RLP
//! decoder nor a trie that can be read from.

use libssz::SszEncode;
use sha3::{Digest, Keccak256};
use verity_types::Bytes32;
use verity_types::beacon::{ExecutionPayload, ExecutionRequests};

use super::helpers;

/// `keccak256`.
fn keccak256(data: &[u8]) -> Bytes32 {
    Keccak256::digest(data).into()
}

/// The RLP length prefix of a string (`base` 0x80) or a list (`base` 0xc0) of `len` bytes.
fn rlp_prefix(out: &mut Vec<u8>, base: u8, len: usize) {
    if len < 56 {
        out.push(base + len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let digits = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
        out.push(base + 55 + digits.len() as u8);
        out.extend_from_slice(digits);
    }
}

/// A byte string.
fn rlp_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if let [byte] = bytes
        && *byte < 0x80
    {
        out.push(*byte);
        return;
    }
    rlp_prefix(out, 0x80, bytes.len());
    out.extend_from_slice(bytes);
}

/// A scalar: its big-endian bytes without leading zeros, so zero is the empty string.
fn rlp_scalar(out: &mut Vec<u8>, big_endian: &[u8]) {
    let zeros = big_endian.iter().take_while(|byte| **byte == 0).count();
    rlp_bytes(out, &big_endian[zeros..]);
}

fn rlp_u64(out: &mut Vec<u8>, value: u64) {
    rlp_scalar(out, &value.to_be_bytes());
}

/// A list whose items, already encoded, are `payload`.
fn rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    rlp_prefix(&mut out, 0xc0, payload.len());
    out.extend_from_slice(payload);
    out
}

/// The hex-prefix encoding of a path of nibbles: a flag nibble saying whether the node is
/// a leaf and whether the path is odd, then the path packed two nibbles to a byte.
fn hex_prefix(nibbles: &[u8], leaf: bool) -> Vec<u8> {
    let flag = if leaf { 2 } else { 0 };
    let (first, rest) = if nibbles.len() % 2 == 1 {
        (((flag + 1) << 4) | nibbles[0], &nibbles[1..])
    } else {
        (flag << 4, nibbles)
    };
    let mut out = vec![first];
    out.extend(rest.chunks(2).map(|pair| (pair[0] << 4) | pair[1]));
    out
}

/// How a node refers to a child: the child itself when its encoding is shorter than a
/// hash, its hash otherwise.
fn reference(out: &mut Vec<u8>, child: &[u8]) {
    if child.len() < 32 {
        out.extend_from_slice(child);
    } else {
        rlp_bytes(out, &keccak256(child));
    }
}

/// The RLP of the trie node over `entries`, which are sorted by key and agree on their
/// first `depth` nibbles. No key is a prefix of another — they are RLP encodings — so a
/// branch never holds a value of its own.
fn node(entries: &[(Vec<u8>, &[u8])], depth: usize) -> Vec<u8> {
    let (first, value) = &entries[0];
    let mut payload = Vec::new();
    if entries.len() == 1 {
        rlp_bytes(&mut payload, &hex_prefix(&first[depth..], true));
        rlp_bytes(&mut payload, value);
        return rlp_list(&payload);
    }
    // Sorted, so what the first and the last key share is what every key shares.
    let last = &entries[entries.len() - 1].0;
    let shared = first[depth..]
        .iter()
        .zip(&last[depth..])
        .take_while(|(a, b)| a == b)
        .count();
    if shared > 0 {
        rlp_bytes(
            &mut payload,
            &hex_prefix(&first[depth..depth + shared], false),
        );
        reference(&mut payload, &node(entries, depth + shared));
        return rlp_list(&payload);
    }
    let mut rest = entries;
    for nibble in 0..16 {
        let count = rest
            .iter()
            .take_while(|(key, _)| key[depth] == nibble)
            .count();
        let (group, tail) = rest.split_at(count);
        if group.is_empty() {
            payload.push(0x80);
        } else {
            reference(&mut payload, &node(group, depth + 1));
        }
        rest = tail;
    }
    payload.push(0x80);
    rlp_list(&payload)
}

/// `compute_ordered_trie_root`: the root of the Merkle Patricia Trie that maps
/// `rlp(index)` to each value. An empty value is no entry, which is what setting one
/// means in the trie the specification builds.
fn ordered_trie_root<'a>(values: impl Iterator<Item = &'a [u8]>) -> Bytes32 {
    let mut entries: Vec<(Vec<u8>, &[u8])> = values
        .enumerate()
        .filter(|(_, value)| !value.is_empty())
        .map(|(index, value)| {
            let mut key = Vec::new();
            rlp_u64(&mut key, index as u64);
            let nibbles = key.iter().flat_map(|byte| [byte >> 4, byte & 0x0f]);
            (nibbles.collect(), value)
        })
        .collect();
    if entries.is_empty() {
        return keccak256(&[0x80]);
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    keccak256(&node(&entries, 0))
}

/// The hash of the EIP-7685 request list: `get_execution_requests_list`, each item
/// hashed, and the hashes hashed.
fn requests_hash(requests: &ExecutionRequests) -> Bytes32 {
    let lists = [
        (requests.deposits.is_empty(), requests.deposits.to_ssz()),
        (
            requests.withdrawals.is_empty(),
            requests.withdrawals.to_ssz(),
        ),
        (
            requests.consolidations.is_empty(),
            requests.consolidations.to_ssz(),
        ),
        (
            requests.builder_deposits.is_empty(),
            requests.builder_deposits.to_ssz(),
        ),
        (
            requests.builder_exits.is_empty(),
            requests.builder_exits.to_ssz(),
        ),
        // [New in Heze:EIP8483] Types 0x05 and 0x06; a Gloas value has neither.
        requests.validator_pq_registrations.as_ref().map_or_else(
            || (true, Vec::new()),
            |list| (list.is_empty(), list.to_ssz()),
        ),
        requests.builder_pq_registrations.as_ref().map_or_else(
            || (true, Vec::new()),
            |list| (list.is_empty(), list.to_ssz()),
        ),
        // [New in PQ:EIP8205:EIP8531] Types 0x07, 0x08 and 0x09.
        requests.validator_preregistrations.as_ref().map_or_else(
            || (true, Vec::new()),
            |list| (list.is_empty(), list.to_ssz()),
        ),
        requests.builder_preregistrations.as_ref().map_or_else(
            || (true, Vec::new()),
            |list| (list.is_empty(), list.to_ssz()),
        ),
        requests.voluntary_exits.as_ref().map_or_else(
            || (true, Vec::new()),
            |list| (list.is_empty(), list.to_ssz()),
        ),
    ];
    let mut hashes = Vec::new();
    for (request_type, (empty, ssz)) in (0u8..).zip(&lists) {
        if !empty {
            hashes.extend_from_slice(&helpers::sha256(&[&[request_type], ssz]));
        }
    }
    helpers::sha256(&[&hashes])
}

/// `compute_execution_block_hash`.
#[must_use]
pub fn execution_block_hash(
    payload: &ExecutionPayload,
    parent_beacon_block_root: &Bytes32,
    requests: &ExecutionRequests,
) -> Bytes32 {
    let transactions = payload
        .transactions
        .iter()
        .map(|transaction| &**transaction);
    let withdrawals: Vec<Vec<u8>> = payload
        .withdrawals
        .iter()
        .map(|withdrawal| {
            let mut fields = Vec::new();
            rlp_u64(&mut fields, withdrawal.index);
            rlp_u64(&mut fields, withdrawal.validator_index.0);
            rlp_bytes(&mut fields, &withdrawal.address);
            rlp_u64(&mut fields, withdrawal.amount);
            rlp_list(&fields)
        })
        .collect();
    // A `uint256` kept as its little-endian bytes (`ExecutionPayload`).
    let mut base_fee = payload.base_fee_per_gas;
    base_fee.reverse();

    let mut header = Vec::new();
    rlp_bytes(&mut header, &payload.parent_hash);
    // No ommers: the hash of the empty list.
    rlp_bytes(&mut header, &keccak256(&[0xc0]));
    rlp_bytes(&mut header, &payload.fee_recipient);
    rlp_bytes(&mut header, &payload.state_root);
    rlp_bytes(&mut header, &ordered_trie_root(transactions));
    rlp_bytes(&mut header, &payload.receipts_root);
    rlp_bytes(&mut header, &payload.logs_bloom);
    // Difficulty.
    rlp_u64(&mut header, 0);
    rlp_u64(&mut header, payload.block_number);
    rlp_u64(&mut header, payload.gas_limit);
    rlp_u64(&mut header, payload.gas_used);
    rlp_u64(&mut header, payload.timestamp);
    rlp_bytes(&mut header, &payload.extra_data);
    rlp_bytes(&mut header, &payload.prev_randao);
    // Nonce.
    rlp_bytes(&mut header, &[0; 8]);
    rlp_scalar(&mut header, &base_fee);
    rlp_bytes(
        &mut header,
        &ordered_trie_root(withdrawals.iter().map(Vec::as_slice)),
    );
    rlp_u64(&mut header, payload.blob_gas_used);
    rlp_u64(&mut header, payload.excess_blob_gas);
    rlp_bytes(&mut header, parent_beacon_block_root);
    rlp_bytes(&mut header, &requests_hash(requests));
    rlp_bytes(&mut header, &keccak256(&payload.block_access_list));
    rlp_u64(&mut header, payload.slot_number);
    keccak256(&rlp_list(&header))
}

#[cfg(test)]
mod tests {
    use libssz_types::{ProgressiveList, SszList};
    use verity_types::ValidatorIndex;
    use verity_types::beacon::{Withdrawal, WithdrawalRequest};

    use super::*;

    // The expected values below were computed with `rlp` and `trie.HexaryTrie`, the
    // libraries the specification's own `rlp_encode` and `compute_ordered_trie_root` call.

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Values of every length from one byte to forty, so that leaves fall on both sides
    /// of the 32 bytes at which a child is referred to by hash.
    fn value(index: usize) -> Vec<u8> {
        vec![(index % 251 + 1) as u8; (index * 7) % 40 + 1]
    }

    fn root_of(count: usize) -> String {
        let values: Vec<Vec<u8>> = (0..count).map(value).collect();
        hex(&ordered_trie_root(values.iter().map(Vec::as_slice)))
    }

    #[test]
    fn should_match_the_reference_trie_at_every_key_length_boundary() {
        // 0: the empty trie. 1: one leaf. 16, 17: a branch filling up. 127 → 129: keys go
        // from one byte to two. 256, 257: from two to three.
        for (count, expected) in [
            (
                0,
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            ),
            (
                1,
                "ac92bc8d02906a87a573c32c72bb427036f0e43d7a7375c5c491ebba064add15",
            ),
            (
                2,
                "ce0a9993d01104b32fd22854d9af456b83c8d6960ca1eaaab661b4dc7bf6e690",
            ),
            (
                16,
                "e58f212628515f65a5da3dc8f88b2980dfa454e404ec440673b005f1291668ed",
            ),
            (
                17,
                "96b98b803a93678475c8e77a908709b0eab54c0354e5b9e7f7ed0403fe95714c",
            ),
            (
                127,
                "ecbbe44e08e4e5216ddc4b858f72a33b47cc5bdc3bd69b313bd7a37887f65628",
            ),
            (
                128,
                "88c9f8139487541b6dad37c15744c732526a4cb1bc153858dee5623597937b6e",
            ),
            (
                129,
                "8b07d5172155b36d948edecf45a9f8fa27a77b057723f75c357d0e106131db95",
            ),
            (
                256,
                "0902a379d18fe200155b9b540c2c5b3d815be67d140cd033fb077215b59726e5",
            ),
            (
                257,
                "2326ee9caa682c938d3016edbc4cf4089453d4e1f7848a753357875f9ea92a58",
            ),
            (
                300,
                "be15bb9d7b292a85dceba969bef68298092739c3582d46d74b04fd20d50bf96d",
            ),
        ] {
            assert_eq!(root_of(count), expected, "{count} values");
        }
    }

    #[test]
    fn should_hash_a_header_as_the_reference_does() {
        // A zero block number and excess blob gas (the empty string), a base fee wider
        // than a `u64`, a one-byte access list, and one request of one type.
        let mut base_fee_per_gas = [0u8; 32];
        base_fee_per_gas[0] = 7;
        base_fee_per_gas[9] = 1;
        let payload = ExecutionPayload {
            parent_hash: [0x11; 32],
            fee_recipient: [0x22; 20],
            state_root: [0x33; 32],
            receipts_root: [0x44; 32],
            logs_bloom: [0x55; 256],
            prev_randao: [0x66; 32],
            block_number: 0,
            gas_limit: 60_000_000,
            gas_used: 127,
            timestamp: 1_800_000_000,
            extra_data: SszList::try_from(b"verity".to_vec()).expect("within the limit"),
            base_fee_per_gas,
            block_hash: [0; 32],
            transactions: verity_types::beacon::Transactions::from(
                (0..130)
                    .map(|index| ProgressiveList::from(value(index)))
                    .collect::<Vec<_>>(),
            ),
            withdrawals: verity_types::beacon::Withdrawals::from(
                (0..3u8)
                    .map(|index| Withdrawal {
                        index: u64::from(index),
                        validator_index: ValidatorIndex(1000 + u64::from(index)),
                        address: [0xa0 + index; 20],
                        amount: 32_000_000_000 + u64::from(index),
                    })
                    .collect::<Vec<_>>(),
            ),
            blob_gas_used: 131_072,
            excess_blob_gas: 0,
            block_access_list: ProgressiveList::from(vec![0xc0]),
            slot_number: 123_456,
        };
        let requests = ExecutionRequests {
            validator_pq_registrations: None,
            builder_pq_registrations: None,
            validator_preregistrations: None,
            builder_preregistrations: None,
            voluntary_exits: None,
            deposits: ProgressiveList::new(),
            withdrawals: verity_types::beacon::WithdrawalRequests::from(vec![WithdrawalRequest {
                source_address: [0x88; 20],
                validator_pubkey: [0x99; 48],
                amount: 5,
            }]),
            consolidations: Default::default(),
            builder_deposits: Default::default(),
            builder_exits: Default::default(),
        };
        assert_eq!(
            hex(&execution_block_hash(&payload, &[0x77; 32], &requests)),
            "7ed5221b17b008d485ae465b88ade10d78f29413cff9b27e67acd7fe99fdedaf"
        );
    }
}
