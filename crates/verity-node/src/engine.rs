//! The execution engine, as the consensus specification uses it: `notify_new_payload` and
//! `notify_forkchoice_updated` of the fork choice, and the payload a proposer builds.
//!
//! Two implementations stand behind [`ExecutionEngine`]:
//!
//! - [`EngineApi`] speaks the Engine API (JSON-RPC over HTTP with a JWT) to an execution
//!   client. No execution client is known to implement the PQ fork, so its method versions
//!   and payload fields are written from the consensus specification's containers and have
//!   never met a peer. An engine that does not answer, or answers anything but `VALID`,
//!   leaves the payload *not validated*, and a payload that is not validated is not imported.
//! - [`DevEngine`] is not an execution client. It lets a network without one run: it builds
//!   payloads with no transactions and accepts exactly the payloads it could have built
//!   itself. It executes nothing and has no state, so it must never face a real network.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use verity_chain::{execution_hash::compute_execution_block_hash, validator::PayloadAttributes};
use verity_types::{
    ExecutionPayload, ExecutionRequests, Hash32, Root,
    ssz::{ByteList, ByteVector, U256},
};

/// What the engine says of a payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadVerdict {
    /// `VALID`: executed, and its results match.
    Valid,
    /// `INVALID`.
    Invalid,
    /// Anything else: syncing, accepted without execution, or no answer at all.
    NotValidated,
}

/// The execution engine.
pub trait ExecutionEngine: Send {
    /// `notify_new_payload`: is this payload valid on top of its parent?
    fn notify_new_payload(
        &mut self,
        payload: &ExecutionPayload,
        versioned_hashes: &[Hash32],
        parent_beacon_block_root: &Root,
        execution_requests: &ExecutionRequests,
    ) -> PayloadVerdict;

    /// `notify_forkchoice_updated` without payload attributes.
    fn notify_forkchoice_updated(&mut self, head: &Hash32, safe: &Hash32, finalized: &Hash32);

    /// Build the payload on `head_block_hash` for `attributes`: `notify_forkchoice_updated`
    /// with attributes, then `get_payload`.
    fn build_payload(
        &mut self,
        head_block_hash: &Hash32,
        attributes: &PayloadAttributes,
    ) -> Option<(ExecutionPayload, ExecutionRequests)>;
}

/// What the development engine remembers of a block it accepted.
#[derive(Clone, Copy, Debug)]
struct DevBlock {
    /// `None` for the block the engine was started on, whose number it was not told.
    number: Option<u64>,
    timestamp: u64,
    gas_limit: u64,
    base_fee_per_gas: U256,
    state_root: [u8; 32],
}

/// The blocks the development engine remembers.
const DEV_ENGINE_BLOCKS: usize = 8192;

/// The stand-in for an execution client on a development network. See the module text.
pub struct DevEngine {
    blocks: HashMap<[u8; 32], DevBlock>,
    order: VecDeque<[u8; 32]>,
}

impl DevEngine {
    /// An engine that knows one block: the one with `block_hash`, at whose `gas_limit` and
    /// `timestamp` the chain continues.
    #[must_use]
    pub fn new(block_hash: Hash32, gas_limit: u64, timestamp: u64) -> Self {
        let mut engine = Self {
            blocks: HashMap::new(),
            order: VecDeque::new(),
        };
        let mut base_fee = [0u8; 32];
        base_fee[..8].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        engine.remember(
            block_hash.0,
            DevBlock {
                number: None,
                timestamp,
                gas_limit,
                base_fee_per_gas: U256(base_fee),
                state_root: [0x20; 32],
            },
        );
        engine
    }

    fn remember(&mut self, hash: [u8; 32], block: DevBlock) {
        if self.blocks.insert(hash, block).is_none() {
            self.order.push_back(hash);
        }
        while self.order.len() > DEV_ENGINE_BLOCKS {
            if let Some(oldest) = self.order.pop_front() {
                self.blocks.remove(&oldest);
            }
        }
    }

    /// The gas limit of a child that moves from `parent` towards `target` by the most
    /// EIP-1559 allows.
    fn next_gas_limit(parent: u64, target: u64) -> u64 {
        let step = (parent / 1024).saturating_sub(1);
        if target > parent {
            parent + step.min(target - parent)
        } else {
            parent - step.min(parent - target)
        }
    }
}

impl ExecutionEngine for DevEngine {
    fn notify_new_payload(
        &mut self,
        payload: &ExecutionPayload,
        versioned_hashes: &[Hash32],
        parent_beacon_block_root: &Root,
        execution_requests: &ExecutionRequests,
    ) -> PayloadVerdict {
        let Some(parent) = self.blocks.get(&payload.parent_hash.0).copied() else {
            return PayloadVerdict::NotValidated;
        };
        // A payload this engine could have built: nothing to execute, so nothing changes.
        let empty = payload.transactions.is_empty()
            && versioned_hashes.is_empty()
            && payload.gas_used == 0
            && payload.blob_gas_used == 0
            && *execution_requests == ExecutionRequests::default()
            && payload.state_root.0 == parent.state_root
            && payload.base_fee_per_gas == parent.base_fee_per_gas;
        let linked = parent
            .number
            .is_none_or(|number| payload.block_number == number + 1)
            && payload.timestamp > parent.timestamp
            && payload.gas_limit.abs_diff(parent.gas_limit) < (parent.gas_limit / 1024).max(1);
        let hash =
            compute_execution_block_hash(payload, *parent_beacon_block_root, execution_requests);
        if !empty || !linked || hash.ok() != Some(payload.block_hash) {
            return PayloadVerdict::Invalid;
        }
        self.remember(
            payload.block_hash.0,
            DevBlock {
                number: Some(payload.block_number),
                timestamp: payload.timestamp,
                gas_limit: payload.gas_limit,
                base_fee_per_gas: payload.base_fee_per_gas,
                state_root: payload.state_root.0,
            },
        );
        PayloadVerdict::Valid
    }

    fn notify_forkchoice_updated(&mut self, _: &Hash32, _: &Hash32, _: &Hash32) {}

    fn build_payload(
        &mut self,
        head_block_hash: &Hash32,
        attributes: &PayloadAttributes,
    ) -> Option<(ExecutionPayload, ExecutionRequests)> {
        let parent = self.blocks.get(&head_block_hash.0).copied()?;
        let execution_requests = ExecutionRequests::default();
        let mut payload = ExecutionPayload {
            parent_hash: *head_block_hash,
            fee_recipient: attributes.suggested_fee_recipient,
            state_root: ByteVector(parent.state_root),
            // The root of an empty receipts trie.
            receipts_root: ByteVector([
                0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0,
                0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5,
                0xe3, 0x63, 0xb4, 0x21,
            ]),
            prev_randao: attributes.prev_randao,
            // The engine was not told the number of the block it started on: it counts from
            // there.
            block_number: parent.number.map_or(1, |number| number + 1),
            gas_limit: Self::next_gas_limit(parent.gas_limit, attributes.target_gas_limit),
            timestamp: attributes.timestamp,
            base_fee_per_gas: parent.base_fee_per_gas,
            withdrawals: attributes.withdrawals.clone().into(),
            slot_number: attributes.slot_number,
            ..ExecutionPayload::default()
        };
        if payload.timestamp <= parent.timestamp {
            return None;
        }
        payload.block_hash = compute_execution_block_hash(
            &payload,
            attributes.parent_beacon_block_root,
            &execution_requests,
        )
        .ok()?;
        Some((payload, execution_requests))
    }
}

/// HMAC-SHA256, over the workspace's one SHA-256.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&verity_crypto::hash(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    inner.extend_from_slice(message);
    let mut outer: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
    outer.extend_from_slice(&verity_crypto::hash(&inner));
    verity_crypto::hash(&outer)
}

/// Base64 with the URL alphabet and no padding.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let word = chunk
            .iter()
            .fold(0u32, |word, byte| (word << 8) | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for position in 0..=chunk.len() {
            out.push(ALPHABET[(word >> (18 - 6 * position)) as usize & 63] as char);
        }
    }
    out
}

/// The Engine API's bearer token: a JWT (HS256) that claims the time it was issued at.
#[must_use]
pub fn jwt(secret: &[u8; 32], issued_at: u64) -> String {
    let signed = format!(
        "{}.{}",
        base64url(br#"{"alg":"HS256","typ":"JWT"}"#),
        base64url(format!(r#"{{"iat":{issued_at}}}"#).as_bytes())
    );
    let signature = base64url(&hmac_sha256(secret, signed.as_bytes()));
    format!("{signed}.{signature}")
}

fn hex_bytes(bytes: &[u8]) -> Value {
    Value::String(format!("0x{}", hex::encode(bytes)))
}

fn hex_quantity(value: u64) -> Value {
    Value::String(format!("0x{value:x}"))
}

fn quantity_256(value: &U256) -> Value {
    let big_endian: Vec<u8> = value.0.iter().rev().copied().collect();
    let digits = hex::encode(big_endian);
    let digits = digits.trim_start_matches('0');
    Value::String(format!(
        "0x{}",
        if digits.is_empty() { "0" } else { digits }
    ))
}

fn payload_json(payload: &ExecutionPayload) -> Value {
    json!({
        "parentHash": hex_bytes(&payload.parent_hash.0),
        "feeRecipient": hex_bytes(&payload.fee_recipient.0),
        "stateRoot": hex_bytes(&payload.state_root.0),
        "receiptsRoot": hex_bytes(&payload.receipts_root.0),
        "logsBloom": hex_bytes(&payload.logs_bloom.0),
        "prevRandao": hex_bytes(&payload.prev_randao.0),
        "blockNumber": hex_quantity(payload.block_number),
        "gasLimit": hex_quantity(payload.gas_limit),
        "gasUsed": hex_quantity(payload.gas_used),
        "timestamp": hex_quantity(payload.timestamp),
        "extraData": hex_bytes(&payload.extra_data.0),
        "baseFeePerGas": quantity_256(&payload.base_fee_per_gas),
        "blockHash": hex_bytes(&payload.block_hash.0),
        "transactions": payload.transactions.iter().map(|t| hex_bytes(&t.0)).collect::<Vec<_>>(),
        "withdrawals": payload.withdrawals.iter().map(|w| json!({
            "index": hex_quantity(w.index),
            "validatorIndex": hex_quantity(w.validator_index),
            "address": hex_bytes(&w.address.0),
            "amount": hex_quantity(w.amount),
        })).collect::<Vec<_>>(),
        "blobGasUsed": hex_quantity(payload.blob_gas_used),
        "excessBlobGas": hex_quantity(payload.excess_blob_gas),
        "blockAccessList": hex_bytes(&payload.block_access_list.0),
        "slotNumber": hex_quantity(payload.slot_number),
    })
}

fn bytes_of(value: &Value) -> Option<Vec<u8>> {
    hex::decode(value.as_str()?.strip_prefix("0x")?).ok()
}

fn fixed<const N: usize>(value: &Value) -> Option<ByteVector<N>> {
    Some(ByteVector(<[u8; N]>::try_from(bytes_of(value)?).ok()?))
}

fn quantity(value: &Value) -> Option<u64> {
    u64::from_str_radix(value.as_str()?.strip_prefix("0x")?, 16).ok()
}

fn payload_from_json(value: &Value) -> Option<ExecutionPayload> {
    let base_fee = {
        let digits = value["baseFeePerGas"].as_str()?.strip_prefix("0x")?;
        let padded = format!("{digits:0>64}");
        let mut little_endian = <[u8; 32]>::try_from(hex::decode(padded).ok()?).ok()?;
        little_endian.reverse();
        U256(little_endian)
    };
    let mut withdrawals = Vec::new();
    for withdrawal in value["withdrawals"].as_array()? {
        withdrawals.push(verity_types::Withdrawal {
            index: quantity(&withdrawal["index"])?,
            validator_index: quantity(&withdrawal["validatorIndex"])?,
            address: fixed(&withdrawal["address"])?,
            amount: quantity(&withdrawal["amount"])?,
        });
    }
    let mut transactions = Vec::new();
    for transaction in value["transactions"].as_array()? {
        transactions.push(bytes_of(transaction)?.into());
    }
    Some(ExecutionPayload {
        parent_hash: fixed(&value["parentHash"])?,
        fee_recipient: fixed(&value["feeRecipient"])?,
        state_root: fixed(&value["stateRoot"])?,
        receipts_root: fixed(&value["receiptsRoot"])?,
        logs_bloom: fixed(&value["logsBloom"])?,
        prev_randao: fixed(&value["prevRandao"])?,
        block_number: quantity(&value["blockNumber"])?,
        gas_limit: quantity(&value["gasLimit"])?,
        gas_used: quantity(&value["gasUsed"])?,
        timestamp: quantity(&value["timestamp"])?,
        extra_data: ByteList(bytes_of(&value["extraData"])?),
        base_fee_per_gas: base_fee,
        block_hash: fixed(&value["blockHash"])?,
        transactions: transactions.into(),
        withdrawals: withdrawals.into(),
        blob_gas_used: quantity(&value["blobGasUsed"])?,
        excess_blob_gas: quantity(&value["excessBlobGas"])?,
        block_access_list: bytes_of(&value["blockAccessList"])?.into(),
        slot_number: quantity(&value["slotNumber"])?,
    })
}

/// The Engine API method names used. They follow the numbering of the execution-apis drafts
/// for the forks under PQ; see the module text for what that is worth.
pub const ENGINE_NEW_PAYLOAD: &str = "engine_newPayloadV5";
pub const ENGINE_FORKCHOICE_UPDATED: &str = "engine_forkchoiceUpdatedV4";
pub const ENGINE_GET_PAYLOAD: &str = "engine_getPayloadV6";

/// How long the engine may take to answer.
const ENGINE_TIMEOUT: Duration = Duration::from_secs(8);

/// An execution client behind the Engine API.
pub struct EngineApi {
    url: String,
    jwt_secret: [u8; 32],
    client: reqwest::Client,
    /// The client's own runtime: the node's task is a plain thread.
    runtime: tokio::runtime::Runtime,
    next_id: u64,
}

impl EngineApi {
    pub fn new(url: String, jwt_secret: [u8; 32]) -> Result<Self, String> {
        // The HTTP client is built without a TLS provider of its own; an `https` engine
        // needs one. Installing it twice is refused, which is fine.
        #[allow(
            deprecated,
            reason = "ring is the provider the workspace builds rustls with"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| format!("engine runtime: {error}"))?;
        let client = reqwest::Client::builder()
            .timeout(ENGINE_TIMEOUT)
            .build()
            .map_err(|error| format!("engine client: {error}"))?;
        Ok(Self {
            url,
            jwt_secret,
            client,
            runtime,
            next_id: 1,
        })
    }

    /// One JSON-RPC call; `None` for any failure, which the caller reads as "not validated".
    fn call(&mut self, method: &str, params: Value) -> Option<Value> {
        let issued_at = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let body =
            json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params});
        self.next_id += 1;
        let request = self
            .client
            .post(&self.url)
            .bearer_auth(jwt(&self.jwt_secret, issued_at))
            .header("content-type", "application/json")
            .body(body.to_string());
        let text = self
            .runtime
            .block_on(async { request.send().await.ok()?.text().await.ok() })?;
        let mut response: Value = serde_json::from_str(&text).ok()?;
        if !response["error"].is_null() {
            tracing::warn!(method, error = %response["error"], "the execution engine refused");
            return None;
        }
        Some(response["result"].take())
    }

    fn forkchoice_state(head: &Hash32, safe: &Hash32, finalized: &Hash32) -> Value {
        json!({
            "headBlockHash": hex_bytes(&head.0),
            "safeBlockHash": hex_bytes(&safe.0),
            "finalizedBlockHash": hex_bytes(&finalized.0),
        })
    }
}

impl ExecutionEngine for EngineApi {
    fn notify_new_payload(
        &mut self,
        payload: &ExecutionPayload,
        versioned_hashes: &[Hash32],
        parent_beacon_block_root: &Root,
        execution_requests: &ExecutionRequests,
    ) -> PayloadVerdict {
        let Ok(requests) =
            verity_chain::execution_hash::get_execution_requests_list(execution_requests)
        else {
            return PayloadVerdict::NotValidated;
        };
        let params = json!([
            payload_json(payload),
            versioned_hashes
                .iter()
                .map(|hash| hex_bytes(&hash.0))
                .collect::<Vec<_>>(),
            hex_bytes(&parent_beacon_block_root.0),
            requests
                .iter()
                .map(|request| hex_bytes(request))
                .collect::<Vec<_>>(),
        ]);
        match self
            .call(ENGINE_NEW_PAYLOAD, params)
            .as_ref()
            .and_then(|result| result["status"].as_str())
        {
            Some("VALID") => PayloadVerdict::Valid,
            Some("INVALID" | "INVALID_BLOCK_HASH") => PayloadVerdict::Invalid,
            _ => PayloadVerdict::NotValidated,
        }
    }

    fn notify_forkchoice_updated(&mut self, head: &Hash32, safe: &Hash32, finalized: &Hash32) {
        let _ = self.call(
            ENGINE_FORKCHOICE_UPDATED,
            json!([Self::forkchoice_state(head, safe, finalized), Value::Null]),
        );
    }

    fn build_payload(
        &mut self,
        head_block_hash: &Hash32,
        attributes: &PayloadAttributes,
    ) -> Option<(ExecutionPayload, ExecutionRequests)> {
        let attributes = json!({
            "timestamp": hex_quantity(attributes.timestamp),
            "prevRandao": hex_bytes(&attributes.prev_randao.0),
            "suggestedFeeRecipient": hex_bytes(&attributes.suggested_fee_recipient.0),
            "withdrawals": attributes.withdrawals.iter().map(|w| json!({
                "index": hex_quantity(w.index),
                "validatorIndex": hex_quantity(w.validator_index),
                "address": hex_bytes(&w.address.0),
                "amount": hex_quantity(w.amount),
            })).collect::<Vec<_>>(),
            "parentBeaconBlockRoot": hex_bytes(&attributes.parent_beacon_block_root.0),
            "slotNumber": hex_quantity(attributes.slot_number),
            "targetGasLimit": hex_quantity(attributes.target_gas_limit),
        });
        // The safe and finalized hashes of a build request are the head's own: the engine is
        // told the real ones by `notify_forkchoice_updated`.
        let state = Self::forkchoice_state(head_block_hash, head_block_hash, head_block_hash);
        let updated = self.call(ENGINE_FORKCHOICE_UPDATED, json!([state, attributes]))?;
        let payload_id = updated["payloadId"].as_str()?.to_string();
        let built = self.call(ENGINE_GET_PAYLOAD, json!([payload_id]))?;
        let payload = payload_from_json(&built["executionPayload"])?;
        // Execution requests come back as typed byte strings. Decoding them is
        // `get_execution_requests`, which this client does not have yet: a payload with
        // requests is not proposed rather than proposed with a wrong requests root.
        if built["executionRequests"]
            .as_array()
            .is_some_and(|requests| !requests.is_empty())
        {
            tracing::warn!("the built payload has execution requests; not proposing it");
            return None;
        }
        Some((payload, ExecutionRequests::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attributes(timestamp: u64, slot: u64) -> PayloadAttributes {
        PayloadAttributes {
            timestamp,
            slot_number: slot,
            target_gas_limit: 30_000_000,
            parent_beacon_block_root: ByteVector([9; 32]),
            ..PayloadAttributes::default()
        }
    }

    #[test]
    fn the_dev_engine_accepts_what_it_builds_and_nothing_else() {
        let genesis = ByteVector([1; 32]);
        let mut engine = DevEngine::new(genesis, 30_000_000, 100);
        let (payload, requests) = engine
            .build_payload(&genesis, &attributes(106, 1))
            .expect("a payload");
        let root = ByteVector([9; 32]);
        let mut other = DevEngine::new(genesis, 30_000_000, 100);
        assert_eq!(
            other.notify_new_payload(&payload, &[], &root, &requests),
            PayloadVerdict::Valid
        );
        // A child of a block it has not seen is not validated, not invalid.
        let (child, _) = engine
            .build_payload(&genesis, &attributes(112, 2))
            .expect("a payload");
        let mut orphan = child.clone();
        orphan.parent_hash = ByteVector([7; 32]);
        assert_eq!(
            other.notify_new_payload(&orphan, &[], &root, &requests),
            PayloadVerdict::NotValidated
        );
        // A payload with a transaction, a wrong hash, or a timestamp that does not advance.
        let mut with_transaction = payload.clone();
        with_transaction.transactions = vec![vec![1u8].into()].into();
        assert_eq!(
            other.notify_new_payload(&with_transaction, &[], &root, &requests),
            PayloadVerdict::Invalid
        );
        let mut wrong_hash = payload.clone();
        wrong_hash.gas_limit += 1;
        assert_eq!(
            other.notify_new_payload(&wrong_hash, &[], &root, &requests),
            PayloadVerdict::Invalid
        );
        assert!(
            engine
                .build_payload(&genesis, &attributes(100, 1))
                .is_none()
        );
        assert!(
            engine
                .build_payload(&ByteVector([8; 32]), &attributes(106, 1))
                .is_none()
        );
    }

    #[test]
    fn hmac_and_jwt_match_known_values() {
        // RFC 4231, test case 2.
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(base64url(b"\xfb\xff"), "-_8");
        assert_eq!(base64url(b"abcd"), "YWJjZA");
        let token = jwt(&[0; 32], 1);
        assert!(token.starts_with("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjF9."));
    }

    #[test]
    fn a_payload_survives_the_engine_api_json() {
        let genesis = ByteVector([1; 32]);
        let mut engine = DevEngine::new(genesis, 30_000_000, 100);
        let mut attributes = attributes(106, 1);
        attributes.withdrawals = vec![verity_types::Withdrawal {
            index: 3,
            validator_index: 4,
            amount: 5,
            ..Default::default()
        }];
        let (payload, _) = engine
            .build_payload(&genesis, &attributes)
            .expect("a payload");
        assert_eq!(payload_from_json(&payload_json(&payload)), Some(payload));
    }
}
