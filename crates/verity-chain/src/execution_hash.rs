//! The execution block hash, as the consensus layer computes it to check a payload:
//! `compute_execution_block_hash` and what it stands on (RLP, the ordered trie root).

use verity_types::{
    ExecutionPayload, ExecutionRequests, Hash32, Root,
    constants::*,
    heze,
    ssz::{ByteVector, Ssz, encode},
};

use crate::{error::Result, state_transition::sha256};

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    verity_crypto::keccak256(data)
}

// ------------------------------------------------------------------------------------- RLP

fn rlp_length(length: usize, offset: u8, out: &mut Vec<u8>) {
    if length < 56 {
        out.push(offset + length as u8);
    } else {
        let bytes = (length as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|byte| **byte == 0).count();
        out.push(offset + 55 + (8 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// `rlp_encode` of a byte string.
pub fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return vec![bytes[0]];
    }
    let mut out = Vec::with_capacity(bytes.len() + 9);
    rlp_length(bytes.len(), 0x80, &mut out);
    out.extend_from_slice(bytes);
    out
}

/// `rlp_encode` of an integer given big-endian: its bytes without leading zeros.
pub fn rlp_uint_be(big_endian: &[u8]) -> Vec<u8> {
    let skip = big_endian.iter().take_while(|byte| **byte == 0).count();
    rlp_bytes(&big_endian[skip..])
}

/// `rlp_encode` of a `uint64`.
pub fn rlp_uint(value: u64) -> Vec<u8> {
    rlp_uint_be(&value.to_be_bytes())
}

/// `rlp_encode` of a list whose items are already encoded.
pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let length = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(length + 9);
    rlp_length(length, 0xc0, &mut out);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

// ------------------------------------------------------------------------------------ trie

/// Hex-prefix encoding of a nibble path.
fn hex_prefix(nibbles: &[u8], leaf: bool) -> Vec<u8> {
    let flag = if leaf { 2u8 } else { 0 };
    let mut out = Vec::with_capacity(nibbles.len() / 2 + 1);
    let rest = if nibbles.len() % 2 == 1 {
        out.push(((flag + 1) << 4) | nibbles[0]);
        &nibbles[1..]
    } else {
        out.push(flag << 4);
        nibbles
    };
    for pair in rest.chunks(2) {
        out.push((pair[0] << 4) | pair[1]);
    }
    out
}

/// How a node appears inside its parent: itself when shorter than a hash, its hash otherwise.
fn node_reference(node: Vec<u8>) -> Vec<u8> {
    if node.len() < 32 {
        node
    } else {
        rlp_bytes(&keccak256(&node))
    }
}

/// The RLP of the trie node that holds `entries`, all of which share their first `depth`
/// nibbles. `entries` is sorted by key and not empty.
fn trie_node(entries: &[(Vec<u8>, &[u8])], depth: usize) -> Vec<u8> {
    if let [(key, value)] = entries {
        return rlp_list(&[
            rlp_bytes(&hex_prefix(&key[depth..], true)),
            rlp_bytes(value),
        ]);
    }
    let first = &entries[0].0;
    let last = &entries[entries.len() - 1].0;
    let common = first[depth..]
        .iter()
        .zip(&last[depth..])
        .take_while(|(a, b)| a == b)
        .count();
    if common > 0 {
        let child = trie_node(entries, depth + common);
        return rlp_list(&[
            rlp_bytes(&hex_prefix(&first[depth..depth + common], false)),
            node_reference(child),
        ]);
    }
    let mut items = Vec::with_capacity(17);
    let mut rest = entries;
    // A key that ends here is the branch's own value; sorted, it comes first.
    let mut value: &[u8] = &[];
    if rest[0].0.len() == depth {
        value = rest[0].1;
        rest = &rest[1..];
    }
    for nibble in 0..16u8 {
        let count = rest
            .iter()
            .take_while(|(key, _)| key[depth] == nibble)
            .count();
        if count == 0 {
            items.push(rlp_bytes(&[]));
        } else {
            items.push(node_reference(trie_node(&rest[..count], depth + 1)));
            rest = &rest[count..];
        }
    }
    items.push(rlp_bytes(value));
    rlp_list(&items)
}

/// `compute_ordered_trie_root`: the root of the hexary trie that maps `rlp_encode(index)`
/// to `values[index]`.
pub fn compute_ordered_trie_root(values: &[Vec<u8>]) -> [u8; 32] {
    if values.is_empty() {
        return keccak256(&rlp_bytes(&[]));
    }
    let mut entries: Vec<(Vec<u8>, &[u8])> = values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let key = rlp_uint(index as u64);
            let nibbles = key
                .iter()
                .flat_map(|byte| [byte >> 4, byte & 0x0f])
                .collect();
            (nibbles, value.as_slice())
        })
        .collect();
    entries.sort();
    keccak256(&trie_node(&entries, 0))
}

// --------------------------------------------------------------------------------- the hash

fn request<T: Ssz>(request_type: ByteVector<1>, data: &T, empty: bool) -> Result<Option<Vec<u8>>> {
    if empty {
        return Ok(None);
    }
    let mut out = request_type.0.to_vec();
    out.extend(encode(data)?);
    Ok(Some(out))
}

pub fn get_execution_requests_list(execution_requests: &ExecutionRequests) -> Result<Vec<Vec<u8>>> {
    let r = execution_requests;
    let requests = [
        request(DEPOSIT_REQUEST_TYPE, &r.deposits, r.deposits.is_empty())?,
        request(
            WITHDRAWAL_REQUEST_TYPE,
            &r.withdrawals,
            r.withdrawals.is_empty(),
        )?,
        request(
            CONSOLIDATION_REQUEST_TYPE,
            &r.consolidations,
            r.consolidations.is_empty(),
        )?,
        request(
            BUILDER_DEPOSIT_REQUEST_TYPE,
            &r.builder_deposits,
            r.builder_deposits.is_empty(),
        )?,
        request(
            BUILDER_EXIT_REQUEST_TYPE,
            &r.builder_exits,
            r.builder_exits.is_empty(),
        )?,
        request(
            VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
            &r.validator_pq_registrations,
            r.validator_pq_registrations.is_empty(),
        )?,
        request(
            BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            &r.builder_pq_registrations,
            r.builder_pq_registrations.is_empty(),
        )?,
        request(
            VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
            &r.validator_preregistrations,
            r.validator_preregistrations.is_empty(),
        )?,
        request(
            BUILDER_PREREGISTRATION_REQUEST_TYPE,
            &r.builder_preregistrations,
            r.builder_preregistrations.is_empty(),
        )?,
        request(
            VOLUNTARY_EXIT_REQUEST_TYPE,
            &r.voluntary_exits,
            r.voluntary_exits.is_empty(),
        )?,
    ];
    Ok(requests.into_iter().flatten().collect())
}

/// `get_execution_requests_list` as Heze has it: the requests of the chain before the
/// upgrade.
pub fn get_execution_requests_list_heze(
    execution_requests: &heze::ExecutionRequests,
) -> Result<Vec<Vec<u8>>> {
    let r = execution_requests;
    let requests = [
        request(DEPOSIT_REQUEST_TYPE, &r.deposits, r.deposits.is_empty())?,
        request(
            WITHDRAWAL_REQUEST_TYPE,
            &r.withdrawals,
            r.withdrawals.is_empty(),
        )?,
        request(
            CONSOLIDATION_REQUEST_TYPE,
            &r.consolidations,
            r.consolidations.is_empty(),
        )?,
        request(
            BUILDER_DEPOSIT_REQUEST_TYPE,
            &r.builder_deposits,
            r.builder_deposits.is_empty(),
        )?,
        request(
            BUILDER_EXIT_REQUEST_TYPE,
            &r.builder_exits,
            r.builder_exits.is_empty(),
        )?,
        request(
            VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
            &r.validator_pq_registrations,
            r.validator_pq_registrations.is_empty(),
        )?,
        request(
            BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            &r.builder_pq_registrations,
            r.builder_pq_registrations.is_empty(),
        )?,
    ];
    Ok(requests.into_iter().flatten().collect())
}

pub fn compute_execution_block_hash(
    payload: &ExecutionPayload,
    parent_beacon_block_root: Root,
    execution_requests: &ExecutionRequests,
) -> Result<Hash32> {
    execution_block_hash(
        payload,
        parent_beacon_block_root,
        &get_execution_requests_list(execution_requests)?,
    )
}

/// `compute_execution_block_hash` over Heze's execution requests.
pub fn compute_execution_block_hash_heze(
    payload: &ExecutionPayload,
    parent_beacon_block_root: Root,
    execution_requests: &heze::ExecutionRequests,
) -> Result<Hash32> {
    execution_block_hash(
        payload,
        parent_beacon_block_root,
        &get_execution_requests_list_heze(execution_requests)?,
    )
}

fn execution_block_hash(
    payload: &ExecutionPayload,
    parent_beacon_block_root: Root,
    requests_list: &[Vec<u8>],
) -> Result<Hash32> {
    let ommers_hash = keccak256(&rlp_list(&[]));
    let transactions: Vec<Vec<u8>> = payload
        .transactions
        .iter()
        .map(|transaction| transaction.0.clone())
        .collect();
    let transactions_root = compute_ordered_trie_root(&transactions);
    let withdrawals: Vec<Vec<u8>> = payload
        .withdrawals
        .iter()
        .map(|withdrawal| {
            rlp_list(&[
                rlp_uint(withdrawal.index),
                rlp_uint(withdrawal.validator_index),
                rlp_bytes(&withdrawal.address.0),
                rlp_uint(withdrawal.amount),
            ])
        })
        .collect();
    let withdrawals_root = compute_ordered_trie_root(&withdrawals);
    let mut request_hashes = Vec::new();
    for request in requests_list {
        request_hashes.extend_from_slice(&sha256(request).0);
    }
    let requests_hash = sha256(&request_hashes);
    let block_access_list_hash = keccak256(&payload.block_access_list.0);
    // `base_fee_per_gas` is a little-endian `uint256`.
    let mut base_fee_per_gas = payload.base_fee_per_gas.0;
    base_fee_per_gas.reverse();
    Ok(ByteVector(keccak256(&rlp_list(&[
        rlp_bytes(&payload.parent_hash.0),
        rlp_bytes(&ommers_hash),
        rlp_bytes(&payload.fee_recipient.0),
        rlp_bytes(&payload.state_root.0),
        rlp_bytes(&transactions_root),
        rlp_bytes(&payload.receipts_root.0),
        rlp_bytes(&payload.logs_bloom.0),
        // Difficulty
        rlp_uint(0),
        rlp_uint(payload.block_number),
        rlp_uint(payload.gas_limit),
        rlp_uint(payload.gas_used),
        rlp_uint(payload.timestamp),
        rlp_bytes(&payload.extra_data.0),
        rlp_bytes(&payload.prev_randao.0),
        // Nonce
        rlp_bytes(&[0u8; 8]),
        rlp_uint_be(&base_fee_per_gas),
        rlp_bytes(&withdrawals_root),
        rlp_uint(payload.blob_gas_used),
        rlp_uint(payload.excess_blob_gas),
        rlp_bytes(&parent_beacon_block_root.0),
        rlp_bytes(&requests_hash.0),
        rlp_bytes(&block_access_list_hash),
        rlp_uint(payload.slot_number),
    ]))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rlp_matches_the_yellow_paper_examples() {
        assert_eq!(rlp_bytes(b"dog"), [0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_uint(0), [0x80]);
        assert_eq!(rlp_uint(15), [0x0f]);
        assert_eq!(rlp_uint(1024), [0x82, 0x04, 0x00]);
        assert_eq!(rlp_list(&[]), [0xc0]);
        assert_eq!(rlp_bytes(&[b'a'; 56])[..2], [0xb8, 56]);
    }

    #[test]
    fn the_empty_trie_has_the_known_root() {
        assert_eq!(
            hex(&compute_ordered_trie_root(&[])),
            "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
        );
    }
}
