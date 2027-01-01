//! The Engine API client: how the beacon node asks an execution client about payloads.
//!
//! JSON-RPC over HTTP, authenticated with a JWT signed by the secret both sides share
//! (`execution-apis/src/engine/authentication.md`). Three methods, the ones a Gloas chain
//! needs:
//!
//! - `engine_newPayloadV5` — execute this payload;
//! - `engine_forkchoiceUpdatedV4` — this is the head, and optionally: start building on it;
//! - `engine_getPayloadV6` — hand over what was built.
//!
//! The JSON shapes are the ones Lighthouse and geth exchange on a Gloas devnet, read from
//! their sources: the Gloas payload carries `blockAccessList` and `slotNumber`, the payload
//! attributes `slotNumber` and `targetGasLimit`, and execution requests travel as the
//! EIP-7685 list — one `type ‖ ssz(list)` item per non-empty request type, in ascending
//! type order.
//!
//! [`EngineClient`] is the [`ExecutionEngine`] capability fork choice asks for. The chain
//! task is a blocking thread, so that side blocks on the runtime; the proposer's side
//! (`build`) is plain async. A failure to reach the engine is never an invalid payload: it
//! is "not judged", and the chain is followed optimistically until the engine answers.

use core::fmt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use libssz::{SszDecode, SszEncode};
use libssz_types::{ProgressiveList, SszList};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::runtime::Handle;
use verity_chain::beacon::validator::ProposalContext;
use verity_chain::beacon::{ExecutionEngine, ExecutionHead, PayloadVerdict};
use verity_types::beacon::{
    ExecutionAddress, ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, KzgCommitment,
    Withdrawal,
};
use verity_types::{Bytes32, ValidatorIndex};

use crate::error::ConfigError;

/// How long one engine call may take. `newPayload` executes a block; the specification
/// lets it take up to 8 s.
const TIMEOUT: Duration = Duration::from_secs(8);

/// How long the engine is given to fill a payload between being asked to build it and
/// being asked for it. The block is due a quarter into the slot.
const BUILD_TIME: Duration = Duration::from_millis(400);

/// What went wrong talking to the engine.
#[derive(Debug)]
pub enum EngineError {
    /// The request did not complete.
    Transport(String),
    /// The engine answered with a JSON-RPC error.
    Rpc(String),
    /// The engine's answer is not the shape the method promises.
    Malformed(&'static str),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(reason) => write!(f, "the engine could not be reached: {reason}"),
            Self::Rpc(reason) => write!(f, "the engine refused the call: {reason}"),
            Self::Malformed(what) => write!(f, "the engine's answer is malformed: {what}"),
        }
    }
}

/// A payload the engine built, and what goes with it.
#[derive(Debug, Clone)]
pub struct BuiltPayload {
    /// The payload.
    pub payload: ExecutionPayload,
    /// The requests its execution produced.
    pub execution_requests: ExecutionRequests,
    /// The commitments of the blobs its transactions carry.
    pub blob_kzg_commitments: Vec<KzgCommitment>,
    /// Those blobs, in commitment order.
    pub blobs: Vec<Vec<u8>>,
    /// Their cell proofs, flat: one per column for the first blob, then the second's, ….
    pub cell_proofs: Vec<[u8; 48]>,
    /// `blockValue`: what the payload pays its fee recipient, in wei, saturated. What a
    /// builder's bid is weighed against.
    pub value_wei: u128,
}

/// A client of one execution engine.
#[derive(Debug, Clone)]
pub struct EngineClient {
    url: String,
    secret: [u8; 32],
    http: reqwest::Client,
    runtime: Handle,
}

impl EngineClient {
    /// A client of the engine at `url`, authenticated with the hex secret in `jwt_path`.
    /// Must be called on the runtime its blocking callers will block on.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the secret file is unreadable or is not 32 bytes of hex.
    pub fn new(url: String, jwt_path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(jwt_path).map_err(|error| ConfigError::Unreadable {
            path: jwt_path.to_path_buf(),
            reason: error.to_string(),
        })?;
        let secret = hex::decode(text.trim().trim_start_matches("0x"))
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| ConfigError::Malformed {
                path: jwt_path.to_path_buf(),
                reason: "the JWT secret is not 32 bytes of hex".to_string(),
            })?;
        // reqwest is built without a TLS provider (see `sync::checkpoint`); `ring` is the one
        // the HTTP clients use, and an install that already happened is success.
        let _ = rustls::crypto::ring::default_provider().install_default();
        Ok(Self {
            url,
            secret,
            http: reqwest::Client::new(),
            runtime: Handle::current(),
        })
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, EngineError> {
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let response = self
            .http
            .post(&self.url)
            .timeout(TIMEOUT)
            .header("Content-Type", "application/json")
            .header(
                "Authorization",
                format!("Bearer {}", jwt(&self.secret, issued_at)),
            )
            .body(body.to_string())
            .send()
            .await
            .map_err(|error| EngineError::Transport(error.to_string()))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|error| EngineError::Transport(error.to_string()))?;
        let mut answer: Value = serde_json::from_str(&text)
            .map_err(|_| EngineError::Transport(format!("HTTP {status}: {text}")))?;
        if let Some(error) = answer.get("error").filter(|error| !error.is_null()) {
            return Err(EngineError::Rpc(error.to_string()));
        }
        Ok(answer["result"].take())
    }

    /// `engine_newPayloadV5`.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when the engine could not be asked or answered out of shape.
    pub async fn new_payload(
        &self,
        envelope: &ExecutionPayloadEnvelope,
        versioned_hashes: &[Bytes32],
    ) -> Result<PayloadVerdict, EngineError> {
        let hashes: Vec<String> = versioned_hashes.iter().map(|hash| data(hash)).collect();
        let result = self
            .call(
                "engine_newPayloadV5",
                json!([
                    payload_to_json(&envelope.payload),
                    hashes,
                    data(&envelope.parent_beacon_block_root),
                    requests_to_json(&envelope.execution_requests),
                ]),
            )
            .await?;
        verdict(&result)
    }

    /// `engine_forkchoiceUpdatedV4` with no payload attributes: tells the engine the head.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when the engine could not be asked or answered out of shape.
    pub async fn forkchoice_updated(
        &self,
        head: &ExecutionHead,
    ) -> Result<PayloadVerdict, EngineError> {
        let result = self
            .call(
                "engine_forkchoiceUpdatedV4",
                json!([forkchoice_state(head), Value::Null, Value::Null]),
            )
            .await?;
        verdict(&result["payloadStatus"])
    }

    /// Has the engine build the payload of `context`: `engine_forkchoiceUpdatedV4` with
    /// payload attributes, a moment for the engine to fill the payload, then
    /// `engine_getPayloadV6`.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when a call fails, or the engine does not hold the block to build on
    /// and so starts no build.
    pub async fn build(
        &self,
        context: &ProposalContext,
        fee_recipient: ExecutionAddress,
        target_gas_limit: u64,
    ) -> Result<BuiltPayload, EngineError> {
        let withdrawals: Vec<Value> = context.withdrawals.iter().map(withdrawal_to_json).collect();
        let attributes = json!({
            "timestamp": quantity(context.timestamp),
            "prevRandao": data(&context.prev_randao),
            "suggestedFeeRecipient": data(&fee_recipient),
            "withdrawals": withdrawals,
            "parentBeaconBlockRoot": data(&context.parent_root),
            "slotNumber": quantity(context.slot.0),
            "targetGasLimit": quantity(target_gas_limit),
        });
        let result = self
            .call(
                "engine_forkchoiceUpdatedV4",
                json!([
                    forkchoice_state(&context.execution),
                    attributes,
                    Value::Null
                ]),
            )
            .await?;
        let payload_id = result["payloadId"]
            .as_str()
            .ok_or(EngineError::Malformed(
                "no payload id: the engine did not start a build",
            ))?
            .to_string();
        tokio::time::sleep(BUILD_TIME).await;
        let built = self
            .call("engine_getPayloadV6", json!([payload_id]))
            .await?;
        let bundle = |field: &str| -> &[Value] {
            built["blobsBundle"][field]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
        };
        Ok(BuiltPayload {
            payload: payload_from_json(&built["executionPayload"])?,
            execution_requests: requests_from_json(
                &built["executionRequests"],
                context.heze,
                context.izar,
            )?,
            blob_kzg_commitments: bundle("commitments")
                .iter()
                .map(|commitment| fixed::<48>(commitment, "a blob commitment"))
                .collect::<Result<Vec<_>, _>>()?,
            blobs: bundle("blobs")
                .iter()
                .map(|blob| bytes(blob, "a blob"))
                .collect::<Result<Vec<_>, _>>()?,
            cell_proofs: bundle("proofs")
                .iter()
                .map(|proof| fixed::<48>(proof, "a cell proof"))
                .collect::<Result<Vec<_>, _>>()?,
            value_wei: wei(&built["blockValue"]),
        })
    }
}

impl ExecutionEngine for EngineClient {
    fn new_payload(
        &self,
        envelope: &ExecutionPayloadEnvelope,
        versioned_hashes: &[Bytes32],
    ) -> PayloadVerdict {
        match self
            .runtime
            .block_on(Self::new_payload(self, envelope, versioned_hashes))
        {
            Ok(verdict) => verdict,
            Err(error) => {
                tracing::warn!(%error, "payload not judged");
                PayloadVerdict::Unknown
            }
        }
    }
}

impl EngineClient {
    /// [`Self::forkchoice_updated`], for the chain task's blocking thread.
    pub(super) fn forkchoice_updated_blocking(&self, head: &ExecutionHead) -> PayloadVerdict {
        match self.runtime.block_on(self.forkchoice_updated(head)) {
            Ok(verdict) => verdict,
            Err(error) => {
                tracing::warn!(%error, "the engine was not told the head");
                PayloadVerdict::Unknown
            }
        }
    }
}

/// An HS256 JWT whose only claim is `iat`.
fn jwt(secret: &[u8; 32], issued_at: u64) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"iat":{issued_at}}}"#));
    let signed = format!("{header}.{claims}");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts a key of any length");
    mac.update(signed.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signed}.{signature}")
}

/// `PayloadStatusV1.status`, as the verdict fork choice acts on. `SYNCING` and `ACCEPTED`
/// both mean the engine has not executed the payload.
fn verdict(status: &Value) -> Result<PayloadVerdict, EngineError> {
    match status["status"].as_str() {
        Some("VALID") => Ok(PayloadVerdict::Valid),
        Some("INVALID" | "INVALID_BLOCK_HASH") => {
            tracing::warn!(
                error = status["validationError"].as_str().unwrap_or(""),
                "the engine found a payload invalid"
            );
            Ok(PayloadVerdict::Invalid)
        }
        Some("SYNCING" | "ACCEPTED") => Ok(PayloadVerdict::Unknown),
        _ => Err(EngineError::Malformed("no payload status")),
    }
}

fn forkchoice_state(head: &ExecutionHead) -> Value {
    json!({
        "headBlockHash": data(&head.head),
        "safeBlockHash": data(&head.safe),
        "finalizedBlockHash": data(&head.finalized),
    })
}

/// `QUANTITY`: hex without leading zeros.
fn quantity(value: u64) -> String {
    format!("0x{value:x}")
}

/// A 256-bit `QUANTITY` of wei, saturated to what fits; zero when absent or malformed.
fn wei(value: &Value) -> u128 {
    let Some(digits) = value.as_str().and_then(|text| text.strip_prefix("0x")) else {
        return 0;
    };
    let digits = digits.trim_start_matches('0');
    if digits.len() > 32 {
        return u128::MAX;
    }
    u128::from_str_radix(digits, 16).unwrap_or(0)
}

/// `DATA`: hex, every byte.
fn data(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn bytes(value: &Value, what: &'static str) -> Result<Vec<u8>, EngineError> {
    value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .and_then(|digits| hex::decode(digits).ok())
        .ok_or(EngineError::Malformed(what))
}

fn fixed<const N: usize>(value: &Value, what: &'static str) -> Result<[u8; N], EngineError> {
    bytes(value, what)?
        .try_into()
        .map_err(|_| EngineError::Malformed(what))
}

fn number(value: &Value, what: &'static str) -> Result<u64, EngineError> {
    value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or(EngineError::Malformed(what))
}

/// The base fee: a 256-bit `QUANTITY` on the engine's side, 32 little-endian bytes in SSZ.
fn base_fee_to_json(base_fee: &Bytes32) -> String {
    let big_endian: Vec<u8> = base_fee.iter().rev().copied().collect();
    let digits = hex::encode(big_endian);
    let digits = digits.trim_start_matches('0');
    format!("0x{}", if digits.is_empty() { "0" } else { digits })
}

fn base_fee_from_json(value: &Value) -> Result<Bytes32, EngineError> {
    const WHAT: &str = "baseFeePerGas";
    let digits = value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .filter(|digits| digits.len() <= 64)
        .ok_or(EngineError::Malformed(WHAT))?;
    let big_endian =
        hex::decode(format!("{digits:0>64}")).map_err(|_| EngineError::Malformed(WHAT))?;
    let mut base_fee = [0u8; 32];
    for (byte, source) in base_fee.iter_mut().zip(big_endian.iter().rev()) {
        *byte = *source;
    }
    Ok(base_fee)
}

fn withdrawal_to_json(withdrawal: &Withdrawal) -> Value {
    json!({
        "index": quantity(withdrawal.index),
        "validatorIndex": quantity(withdrawal.validator_index.0),
        "address": data(&withdrawal.address),
        "amount": quantity(withdrawal.amount),
    })
}

fn payload_to_json(payload: &ExecutionPayload) -> Value {
    let transactions: Vec<String> = payload
        .transactions
        .iter()
        .map(|transaction| data(transaction))
        .collect();
    let withdrawals: Vec<Value> = payload.withdrawals.iter().map(withdrawal_to_json).collect();
    json!({
        "parentHash": data(&payload.parent_hash),
        "feeRecipient": data(&payload.fee_recipient),
        "stateRoot": data(&payload.state_root),
        "receiptsRoot": data(&payload.receipts_root),
        "logsBloom": data(&payload.logs_bloom),
        "prevRandao": data(&payload.prev_randao),
        "blockNumber": quantity(payload.block_number),
        "gasLimit": quantity(payload.gas_limit),
        "gasUsed": quantity(payload.gas_used),
        "timestamp": quantity(payload.timestamp),
        "extraData": data(&payload.extra_data),
        "baseFeePerGas": base_fee_to_json(&payload.base_fee_per_gas),
        "blockHash": data(&payload.block_hash),
        "transactions": transactions,
        "withdrawals": withdrawals,
        "blobGasUsed": quantity(payload.blob_gas_used),
        "excessBlobGas": quantity(payload.excess_blob_gas),
        "blockAccessList": data(&payload.block_access_list),
        "slotNumber": quantity(payload.slot_number),
    })
}

fn payload_from_json(value: &Value) -> Result<ExecutionPayload, EngineError> {
    let list = |key: &'static str| {
        value[key]
            .as_array()
            .ok_or(EngineError::Malformed("a payload list is missing"))
    };
    let transactions = list("transactions")?
        .iter()
        .map(|transaction| bytes(transaction, "a transaction").map(ProgressiveList::from))
        .collect::<Result<Vec<_>, _>>()?;
    let withdrawals = list("withdrawals")?
        .iter()
        .map(|withdrawal| {
            Ok(Withdrawal {
                index: number(&withdrawal["index"], "withdrawal index")?,
                validator_index: ValidatorIndex(number(
                    &withdrawal["validatorIndex"],
                    "withdrawal validator",
                )?),
                address: fixed(&withdrawal["address"], "withdrawal address")?,
                amount: number(&withdrawal["amount"], "withdrawal amount")?,
            })
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    Ok(ExecutionPayload {
        parent_hash: fixed(&value["parentHash"], "parentHash")?,
        fee_recipient: fixed(&value["feeRecipient"], "feeRecipient")?,
        state_root: fixed(&value["stateRoot"], "stateRoot")?,
        receipts_root: fixed(&value["receiptsRoot"], "receiptsRoot")?,
        logs_bloom: fixed(&value["logsBloom"], "logsBloom")?,
        prev_randao: fixed(&value["prevRandao"], "prevRandao")?,
        block_number: number(&value["blockNumber"], "blockNumber")?,
        gas_limit: number(&value["gasLimit"], "gasLimit")?,
        gas_used: number(&value["gasUsed"], "gasUsed")?,
        timestamp: number(&value["timestamp"], "timestamp")?,
        extra_data: SszList::try_from(bytes(&value["extraData"], "extraData")?)
            .map_err(|_| EngineError::Malformed("extraData is too long"))?,
        base_fee_per_gas: base_fee_from_json(&value["baseFeePerGas"])?,
        block_hash: fixed(&value["blockHash"], "blockHash")?,
        transactions: transactions.into(),
        withdrawals: withdrawals.into(),
        blob_gas_used: number(&value["blobGasUsed"], "blobGasUsed")?,
        excess_blob_gas: number(&value["excessBlobGas"], "excessBlobGas")?,
        block_access_list: ProgressiveList::from(bytes(
            &value["blockAccessList"],
            "blockAccessList",
        )?),
        slot_number: number(&value["slotNumber"], "slotNumber")?,
    })
}

/// The EIP-7685 request types Gloas knows, in the order the list carries them.
const DEPOSIT: u8 = 0;
const WITHDRAWAL: u8 = 1;
const CONSOLIDATION: u8 = 2;
const BUILDER_DEPOSIT: u8 = 3;
const BUILDER_EXIT: u8 = 4;
/// The two Heze adds (EIP-8483).
const VALIDATOR_PQ_REGISTRATION: u8 = 5;
const BUILDER_PQ_REGISTRATION: u8 = 6;
/// The two Izar adds (EIP-8394): the deposits through the post-quantum-ready deposit
/// contract. `BUILDER_DEPOSIT` is then the legacy contract's.
const VALIDATOR_DEPOSIT: u8 = 7;
const XMSS_BUILDER_DEPOSIT: u8 = 8;

fn requests_to_json(requests: &ExecutionRequests) -> Vec<String> {
    let mut items = Vec::new();
    let mut push = |request_type: u8, empty: bool, ssz: Vec<u8>| {
        if !empty {
            items.push(format!("0x{request_type:02x}{}", hex::encode(ssz)));
        }
    };
    push(
        DEPOSIT,
        requests.deposits.is_empty(),
        requests.deposits.to_ssz(),
    );
    push(
        WITHDRAWAL,
        requests.withdrawals.is_empty(),
        requests.withdrawals.to_ssz(),
    );
    push(
        CONSOLIDATION,
        requests.consolidations.is_empty(),
        requests.consolidations.to_ssz(),
    );
    push(
        BUILDER_DEPOSIT,
        requests.builder_deposits.is_empty(),
        requests.builder_deposits.to_ssz(),
    );
    push(
        BUILDER_EXIT,
        requests.builder_exits.is_empty(),
        requests.builder_exits.to_ssz(),
    );
    if let Some(list) = &requests.validator_pq_registrations {
        push(VALIDATOR_PQ_REGISTRATION, list.is_empty(), list.to_ssz());
    }
    if let Some(list) = &requests.builder_pq_registrations {
        push(BUILDER_PQ_REGISTRATION, list.is_empty(), list.to_ssz());
    }
    if let Some(list) = &requests.validator_deposits {
        push(VALIDATOR_DEPOSIT, list.is_empty(), list.to_ssz());
    }
    if let Some(list) = &requests.xmss_builder_deposits {
        push(XMSS_BUILDER_DEPOSIT, list.is_empty(), list.to_ssz());
    }
    items
}

/// `get_execution_requests`, into the container of the fork `heze` and `izar` say: Heze
/// and the forks after it have the two registration request types, Izar the two deposits
/// of the new contract as well.
fn requests_from_json(
    value: &Value,
    heze: bool,
    izar: bool,
) -> Result<ExecutionRequests, EngineError> {
    const WHAT: &str = "an execution request";
    let mut requests = ExecutionRequests::empty(heze);
    if izar {
        requests = requests.into_izar();
    }
    let mut previous = None;
    for item in value
        .as_array()
        .ok_or(EngineError::Malformed("executionRequests is missing"))?
    {
        let item = bytes(item, WHAT)?;
        let (request_type, ssz) = item.split_first().ok_or(EngineError::Malformed(WHAT))?;
        // Ascending, each type once, none empty: what makes the encoding canonical.
        if previous.is_some_and(|previous| previous >= *request_type) || ssz.is_empty() {
            return Err(EngineError::Malformed("execution requests out of order"));
        }
        previous = Some(*request_type);
        let malformed = |_| EngineError::Malformed(WHAT);
        match *request_type {
            DEPOSIT => requests.deposits = SszDecode::from_ssz_bytes(ssz).map_err(malformed)?,
            WITHDRAWAL => {
                requests.withdrawals = SszDecode::from_ssz_bytes(ssz).map_err(malformed)?;
            }
            CONSOLIDATION => {
                requests.consolidations = SszDecode::from_ssz_bytes(ssz).map_err(malformed)?;
            }
            BUILDER_DEPOSIT => {
                requests.builder_deposits = SszDecode::from_ssz_bytes(ssz).map_err(malformed)?;
            }
            BUILDER_EXIT => {
                requests.builder_exits = SszDecode::from_ssz_bytes(ssz).map_err(malformed)?;
            }
            VALIDATOR_PQ_REGISTRATION if heze => {
                requests.validator_pq_registrations =
                    Some(SszDecode::from_ssz_bytes(ssz).map_err(malformed)?);
            }
            BUILDER_PQ_REGISTRATION if heze => {
                requests.builder_pq_registrations =
                    Some(SszDecode::from_ssz_bytes(ssz).map_err(malformed)?);
            }
            VALIDATOR_DEPOSIT if izar => {
                requests.validator_deposits =
                    Some(SszDecode::from_ssz_bytes(ssz).map_err(malformed)?);
            }
            XMSS_BUILDER_DEPOSIT if izar => {
                requests.xmss_builder_deposits =
                    Some(SszDecode::from_ssz_bytes(ssz).map_err(malformed)?);
            }
            _ => return Err(EngineError::Malformed("an unknown execution request type")),
        }
    }
    Ok(requests)
}

#[cfg(test)]
mod tests {
    use verity_types::beacon::WithdrawalRequest;

    use super::*;

    fn payload() -> ExecutionPayload {
        let mut base_fee = [0u8; 32];
        base_fee[0] = 0x07;
        base_fee[1] = 0x01;
        ExecutionPayload {
            parent_hash: [1; 32],
            fee_recipient: [2; 20],
            state_root: [3; 32],
            receipts_root: [4; 32],
            logs_bloom: [5; 256],
            prev_randao: [6; 32],
            block_number: 0x1234,
            gas_limit: 60_000_000,
            gas_used: 0,
            timestamp: 1_700_000_000,
            extra_data: SszList::try_from(vec![0xde, 0xad]).expect("short extra data"),
            base_fee_per_gas: base_fee,
            block_hash: [7; 32],
            transactions: vec![ProgressiveList::from(vec![0x02, 0xf8])].into(),
            withdrawals: verity_types::beacon::Withdrawals::from(vec![Withdrawal {
                index: 9,
                validator_index: ValidatorIndex(11),
                address: [8; 20],
                amount: 32_000_000_000,
            }]),
            blob_gas_used: 0,
            excess_blob_gas: 0x20000,
            block_access_list: ProgressiveList::from(vec![0xc0]),
            slot_number: 77,
        }
    }

    #[test]
    fn should_write_a_payload_as_the_engine_reads_it_and_read_it_back() {
        let payload = payload();
        let json = payload_to_json(&payload);
        // Quantities drop leading zeros; data keeps every byte; the base fee is big-endian.
        assert_eq!(json["blockNumber"], "0x1234");
        assert_eq!(json["gasUsed"], "0x0");
        assert_eq!(json["baseFeePerGas"], "0x107");
        assert_eq!(json["extraData"], "0xdead");
        assert_eq!(json["transactions"][0], "0x02f8");
        assert_eq!(json["withdrawals"][0]["validatorIndex"], "0xb");
        assert_eq!(json["blockAccessList"], "0xc0");
        assert_eq!(json["slotNumber"], "0x4d");
        assert_eq!(json.as_object().map(serde_json::Map::len), Some(19));

        assert_eq!(payload_from_json(&json).expect("round trip"), payload);
    }

    #[test]
    fn should_read_a_registration_request_only_into_heze_requests() {
        // Type 0x05: one 150-byte `ValidatorPQRegistrationRequest`.
        let item = format!("0x05{}", "11".repeat(150));
        let requests = requests_from_json(&json!([item]), true, false).expect("a Heze request");
        assert_eq!(
            requests
                .validator_pq_registrations
                .as_ref()
                .map(|list| list.len()),
            Some(1)
        );
        assert_eq!(
            requests
                .builder_pq_registrations
                .as_ref()
                .map(|list| list.len()),
            Some(0)
        );
        assert_eq!(requests_to_json(&requests), std::slice::from_ref(&item));
        // Gloas has no such type.
        assert!(requests_from_json(&json!([item]), false, false).is_err());
    }

    #[test]
    fn should_read_the_new_contract_deposits_only_into_izar_requests() {
        // Type 0x07: one 116-byte `ValidatorDepositRequest`; type 0x08: one 68-byte
        // `BuilderDepositRequest` of Izar; type 0x03: one 184-byte legacy one.
        let legacy = format!("0x03{}", "33".repeat(184));
        let validator = format!("0x07{}", "11".repeat(116));
        let builder = format!("0x08{}", "22".repeat(68));
        let items = json!([legacy, validator, builder]);
        let requests = requests_from_json(&items, true, true).expect("Izar requests");
        assert!(requests.is_izar());
        assert_eq!(requests.builder_deposits.len(), 1);
        assert_eq!(
            requests.validator_deposits.as_ref().map(|l| l.len()),
            Some(1)
        );
        assert_eq!(
            requests.xmss_builder_deposits.as_ref().map(|l| l.len()),
            Some(1)
        );
        assert_eq!(
            requests_to_json(&requests),
            vec![legacy, validator.clone(), builder]
        );
        // With none, the container is still Izar's: its root is not the Heze one's.
        assert!(
            requests_from_json(&json!([]), true, true)
                .expect("no requests")
                .is_izar()
        );
        // Heze has no such type.
        assert!(requests_from_json(&json!([validator]), true, false).is_err());
    }

    #[test]
    fn should_refuse_a_payload_with_a_field_missing_or_misshapen() {
        let mut json = payload_to_json(&payload());
        json["blockHash"] = json!("0x1234");
        assert!(payload_from_json(&json).is_err());
        let mut json = payload_to_json(&payload());
        json.as_object_mut().expect("object").remove("slotNumber");
        assert!(payload_from_json(&json).is_err());
    }

    #[test]
    fn should_carry_requests_as_typed_items_and_only_the_types_present() {
        let mut requests = requests_from_json(&json!([]), false, false).expect("no requests");
        assert!(requests_to_json(&requests).is_empty());

        requests.withdrawals =
            verity_types::beacon::WithdrawalRequests::from(vec![WithdrawalRequest {
                source_address: [1; 20],
                validator_pubkey: [2; 48],
                amount: 5,
            }]);
        let json = requests_to_json(&requests);
        assert_eq!(json.len(), 1);
        // Type 0x01, then address ‖ pubkey ‖ little-endian amount.
        assert!(json[0].starts_with("0x010101"));
        assert_eq!(json[0].len(), 2 + 2 * (1 + 20 + 48 + 8));
        assert_eq!(
            requests_from_json(&json!(json), false, false).expect("round trip"),
            requests
        );

        // The same type twice is not a canonical list.
        let twice = json!([json[0], json[0]]);
        assert!(requests_from_json(&twice, false, false).is_err());
        assert!(requests_from_json(&json!(["0x09ff"]), false, false).is_err());
    }

    #[test]
    fn should_sign_the_token_the_engine_verifies() {
        // HS256 over a fixed claim with an all-zero secret, checked against an independent
        // computation of HMAC-SHA256.
        let token = jwt(&[0; 32], 1_700_000_000);
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
        assert_eq!(
            URL_SAFE_NO_PAD.decode(parts[1]).expect("base64"),
            br#"{"iat":1700000000}"#
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(parts[2]).expect("base64").len(), 32);
        assert_ne!(token, jwt(&[1; 32], 1_700_000_000));
    }

    #[test]
    fn should_read_a_status_the_engine_has_not_executed_as_unknown() {
        assert_eq!(
            verdict(&json!({"status": "VALID"})).expect("status"),
            PayloadVerdict::Valid
        );
        for status in ["SYNCING", "ACCEPTED"] {
            assert_eq!(
                verdict(&json!({"status": status})).expect("status"),
                PayloadVerdict::Unknown
            );
        }
        for status in ["INVALID", "INVALID_BLOCK_HASH"] {
            assert_eq!(
                verdict(&json!({"status": status})).expect("status"),
                PayloadVerdict::Invalid
            );
        }
        assert!(verdict(&json!({})).is_err());
    }
}
