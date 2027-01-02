//! Conformance of the Gloas containers against the consensus-spec `ssz_static` vectors.
//!
//! Each case is one randomly filled value: its serialization and its `hash_tree_root`.
//! Decoding must succeed, re-encoding must give the same bytes, and the root must match —
//! which is what catches a transposed field, a wrong limit, or a `ProgressiveContainer`
//! declared as a plain one.
//!
//! This sits beside the transition harnesses rather than in `verity-types` only so that
//! one module reads the vectors; the types under test are `verity_types::beacon`.
//!
//! Source: `ethereum/consensus-specs` release `v1.7.0`, `mainnet.tar.gz`.

mod beacon_spec;

use beacon_spec::{hex, root, run, yaml};
use libssz::{SszDecode, SszEncode};
use libssz_merkle::HashTreeRoot;
use verity_ssz_sys::root_of_encoding;
use verity_types::beacon::ssz::{self, BeaconSsz};
use verity_types::beacon::{
    AggregateAndProof, AggregationBits, Attestation, AttestationData, Attestations,
    AttesterSlashing, AttesterSlashings, AttestingIndices, BeaconBlock, BeaconBlockBody,
    BeaconBlockHeader, BeaconState, BlobKzgCommitments, BlsToExecutionChange,
    BlsToExecutionChanges, Builder, BuilderDepositRequest, BuilderDepositRequests,
    BuilderExitRequest, BuilderExitRequests, BuilderPendingPayment, BuilderPendingWithdrawal,
    BuilderPqRegistration, BuilderPqRegistrationRequest, BuilderPqRegistrationRequests, Checkpoint,
    ConsolidationRequest, ConsolidationRequests, ContributionAndProof, DataColumn,
    DataColumnSidecar, Deposit, DepositData, DepositRequest, Deposits, Eth1Data, ExecutionPayload,
    ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests, Fork, ForkData,
    HistoricalSummary, IndexedAttestation, IndexedPayloadAttestation, KzgProofs,
    PayloadAttestation, PayloadAttestationData, PayloadAttestationMessage, PayloadAttestations,
    PendingConsolidation, PendingDeposit, PendingPartialWithdrawal, ProposerPreferences,
    ProposerSlashing, ProposerSlashings, SignedAggregateAndProof, SignedBeaconBlock,
    SignedBeaconBlockHeader, SignedBlsToExecutionChange, SignedContributionAndProof,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    SignedVoluntaryExit, SingleAttestation, SyncAggregate, SyncAggregatorSelectionData,
    SyncCommittee, SyncCommitteeContribution, SyncCommitteeMessage, Transactions, Validator,
    ValidatorPqRegistration, ValidatorPqRegistrationRequest, ValidatorPqRegistrationRequests,
    VoluntaryExit, VoluntaryExits, Withdrawal, WithdrawalRequest, WithdrawalRequests, Withdrawals,
};

/// Containers the vectors hold and `verity_types::beacon` does not, each for a reason:
///
/// - `DataColumnsByRootIdentifier` is a req/resp shape and lives in `verity-p2p`, whose
///   own test checks it against these vectors;
/// - `DepositMessage` and `SigningData` are never values in Verity — their roots are
///   computed in place (`is_valid_deposit_signature`, `signing_root`), and the deposit
///   and signature vectors of the transition harness pin both;
/// - `Eth1Block` and `PowBlock` belong to the eth1 follow and the merge transition, which a
///   node joining from a Gloas checkpoint never runs;
/// - the `LightClient*` containers belong to the light-client protocol, which Verity
///   does not serve;
/// - `MatrixEntry` is column reconstruction and the `PartialDataColumn*` containers, with
///   their `CellsBitList`, are partial column dissemination, neither of which Verity
///   implements;
/// - `NewPayloadRequest` is the specification's in-memory argument to the engine, never
///   serialized by a client.
const NOT_TRANSCRIBED: &[&str] = &[
    "CellsBitList",
    "DataColumnsByRootIdentifier",
    "DepositMessage",
    "Eth1Block",
    "LightClientBootstrap",
    "LightClientFinalityUpdate",
    "LightClientHeader",
    "LightClientOptimisticUpdate",
    "LightClientUpdate",
    "MatrixEntry",
    "NewPayloadRequest",
    "PartialDataColumnGroupID",
    "PartialDataColumnPartsMetadata",
    "PartialDataColumnSidecar",
    "PowBlock",
    "SigningData",
];

fn container<T: SszDecode + SszEncode + HashTreeRoot>(name: &str) {
    // What one fork has and the other does not is not there to run.
    let absent = if beacon_spec::is_heze() {
        GLOAS_ONLY
    } else {
        HEZE_ONLY
    };
    if absent.contains(&name) {
        return;
    }
    run("ssz_static", name, |case| {
        let bytes = beacon_spec::bytes(case, "serialized").expect("serialized");
        // The `ssz_limit` suite: a list one past the `LIMIT` its type declares must not
        // decode. A case without `meta.yaml` is valid.
        if yaml(case, "meta")
            .get("valid")
            .and_then(|valid| valid.as_bool())
            == Some(false)
        {
            return match T::from_ssz_bytes(&bytes) {
                Ok(_) => Err("decoded a value the specification refuses".to_string()),
                Err(_) => Ok(()),
            };
        }
        let value = T::from_ssz_bytes(&bytes).map_err(|error| format!("{error:?}"))?;
        if value.to_ssz() != bytes {
            return Err("re-encoding differs".to_string());
        }
        let expected = yaml(case, "roots");
        let expected = expected.get("root").and_then(|root| root.as_str());
        if Some(hex(&root(&value)).as_str()) == expected {
            Ok(())
        } else {
            Err("the root differs".to_string())
        }
    });
}

/// One test per container, named after it; `NAMED` is the list of them.
macro_rules! containers {
    ($($test:ident: $type:ty = $name:literal,)*) => {
        const NAMED: &[&str] = &[$($name),*];
        $(
            #[test]
            fn $test() {
                container::<$type>($name);
            }
        )*
    };
}

/// The containers EIP-8015 takes out of Heze, and with them out of its vectors.
const GLOAS_ONLY: &[&str] = &["Deposit", "Deposits", "Eth1Block", "Eth1Data"];
/// The containers EIP-8483 brings into Heze.
const HEZE_ONLY: &[&str] = &[
    "BuilderPQRegistration",
    "BuilderPQRegistrationRequest",
    "BuilderPQRegistrationRequests",
    "ValidatorPQRegistration",
    "ValidatorPQRegistrationRequest",
    "ValidatorPQRegistrationRequests",
];

/// The containers ssz-asm has a declaration of, through the functions the client calls
/// (`verity_types::beacon::ssz`). `container` above stays libssz's: it still reads and writes
/// every value.
macro_rules! declared {
    ($($test:ident: $type:ty = $name:literal,)*) => {
        $(
            #[test]
            fn $test() {
                declared_container::<$type>($name);
            }
        )*
    };
}

fn declared_container<T: BeaconSsz>(name: &str) {
    run("ssz_static", name, |case| {
        let bytes = beacon_spec::bytes(case, "serialized").expect("serialized");
        let valid = yaml(case, "meta")
            .get("valid")
            .and_then(|valid| valid.as_bool())
            != Some(false);
        let decoded = ssz::decode::<T>(&bytes);
        if !valid {
            return match decoded {
                Ok(_) => Err("decoded a value the specification refuses".to_string()),
                Err(_) => Ok(()),
            };
        }
        let value = decoded.map_err(|error| format!("{error:?}"))?;
        let schema = value.declaration().ok_or("no declaration")?;
        let expected = yaml(case, "roots")["root"].as_str().map(str::to_string);
        // The assembly itself, and what the client calls, which may prefer libssz.
        let root = root_of_encoding(schema, &bytes).map_err(|error| error.to_string())?;
        if Some(hex(&root)) != expected || Some(hex(&ssz::hash_tree_root(&value))) != expected {
            return Err(format!("root {} is not {expected:?}", hex(&root)));
        }
        Ok(())
    });
}

declared! {
    should_match_the_spec_through_ssz_asm_for_aggregate_and_proof: AggregateAndProof = "AggregateAndProof",
    should_match_the_spec_through_ssz_asm_for_attestation_data: AttestationData = "AttestationData",
    should_match_the_spec_through_ssz_asm_for_beacon_block: BeaconBlock = "BeaconBlock",
    should_match_the_spec_through_ssz_asm_for_beacon_block_body: BeaconBlockBody = "BeaconBlockBody",
    should_match_the_spec_through_ssz_asm_for_beacon_block_header: BeaconBlockHeader = "BeaconBlockHeader",
    should_match_the_spec_through_ssz_asm_for_beacon_state: BeaconState = "BeaconState",
    should_match_the_spec_through_ssz_asm_for_bls_to_execution_change: BlsToExecutionChange = "BLSToExecutionChange",
    should_match_the_spec_through_ssz_asm_for_contribution_and_proof: ContributionAndProof = "ContributionAndProof",
    should_match_the_spec_through_ssz_asm_for_data_column_sidecar: DataColumnSidecar = "DataColumnSidecar",
    should_match_the_spec_through_ssz_asm_for_execution_payload_bid: ExecutionPayloadBid = "ExecutionPayloadBid",
    should_match_the_spec_through_ssz_asm_for_execution_payload_envelope: ExecutionPayloadEnvelope = "ExecutionPayloadEnvelope",
    should_match_the_spec_through_ssz_asm_for_execution_requests: ExecutionRequests = "ExecutionRequests",
    should_match_the_spec_through_ssz_asm_for_fork_data: ForkData = "ForkData",
    should_match_the_spec_through_ssz_asm_for_payload_attestation_data: PayloadAttestationData = "PayloadAttestationData",
    should_match_the_spec_through_ssz_asm_for_payload_attestation_message: PayloadAttestationMessage = "PayloadAttestationMessage",
    should_match_the_spec_through_ssz_asm_for_proposer_preferences: ProposerPreferences = "ProposerPreferences",
    should_match_the_spec_through_ssz_asm_for_signed_aggregate_and_proof: SignedAggregateAndProof = "SignedAggregateAndProof",
    should_match_the_spec_through_ssz_asm_for_signed_beacon_block: SignedBeaconBlock = "SignedBeaconBlock",
    should_match_the_spec_through_ssz_asm_for_signed_contribution_and_proof: SignedContributionAndProof = "SignedContributionAndProof",
    should_match_the_spec_through_ssz_asm_for_signed_execution_payload_bid: SignedExecutionPayloadBid = "SignedExecutionPayloadBid",
    should_match_the_spec_through_ssz_asm_for_signed_execution_payload_envelope: SignedExecutionPayloadEnvelope = "SignedExecutionPayloadEnvelope",
    should_match_the_spec_through_ssz_asm_for_signed_proposer_preferences: SignedProposerPreferences = "SignedProposerPreferences",
    should_match_the_spec_through_ssz_asm_for_single_attestation: SingleAttestation = "SingleAttestation",
    should_match_the_spec_through_ssz_asm_for_sync_aggregator_selection_data: SyncAggregatorSelectionData = "SyncAggregatorSelectionData",
    should_match_the_spec_through_ssz_asm_for_sync_committee_message: SyncCommitteeMessage = "SyncCommitteeMessage",
    should_match_the_spec_through_ssz_asm_for_voluntary_exit: VoluntaryExit = "VoluntaryExit",
    should_match_the_spec_through_ssz_asm_for_withdrawals: Withdrawals = "Withdrawals",
}

containers! {
    should_match_the_spec_for_builder_pq_registration: BuilderPqRegistration = "BuilderPQRegistration",
    should_match_the_spec_for_builder_pq_registration_request: BuilderPqRegistrationRequest = "BuilderPQRegistrationRequest",
    should_match_the_spec_for_builder_pq_registration_requests: BuilderPqRegistrationRequests = "BuilderPQRegistrationRequests",
    should_match_the_spec_for_validator_pq_registration: ValidatorPqRegistration = "ValidatorPQRegistration",
    should_match_the_spec_for_validator_pq_registration_request: ValidatorPqRegistrationRequest = "ValidatorPQRegistrationRequest",
    should_match_the_spec_for_validator_pq_registration_requests: ValidatorPqRegistrationRequests = "ValidatorPQRegistrationRequests",
    should_match_the_spec_for_aggregation_bits: AggregationBits = "AggregationBits",
    should_match_the_spec_for_attestations: Attestations = "Attestations",
    should_match_the_spec_for_attester_slashings: AttesterSlashings = "AttesterSlashings",
    should_match_the_spec_for_attesting_indices: AttestingIndices = "AttestingIndices",
    should_match_the_spec_for_bls_to_execution_changes: BlsToExecutionChanges = "BLSToExecutionChanges",
    should_match_the_spec_for_blob_kzg_commitments: BlobKzgCommitments = "BlobKZGCommitments",
    should_match_the_spec_for_builder_deposit_requests: BuilderDepositRequests = "BuilderDepositRequests",
    should_match_the_spec_for_builder_exit_requests: BuilderExitRequests = "BuilderExitRequests",
    should_match_the_spec_for_consolidation_requests: ConsolidationRequests = "ConsolidationRequests",
    should_match_the_spec_for_data_column: DataColumn = "DataColumn",
    should_match_the_spec_for_deposits: Deposits = "Deposits",
    should_match_the_spec_for_kzg_proofs: KzgProofs = "KZGProofs",
    should_match_the_spec_for_payload_attestations: PayloadAttestations = "PayloadAttestations",
    should_match_the_spec_for_proposer_slashings: ProposerSlashings = "ProposerSlashings",
    should_match_the_spec_for_transactions: Transactions = "Transactions",
    should_match_the_spec_for_voluntary_exits: VoluntaryExits = "VoluntaryExits",
    should_match_the_spec_for_withdrawal_requests: WithdrawalRequests = "WithdrawalRequests",
    should_match_the_spec_for_withdrawals: Withdrawals = "Withdrawals",
    should_match_the_spec_for_aggregate_and_proof: AggregateAndProof = "AggregateAndProof",
    should_match_the_spec_for_attestation: Attestation = "Attestation",
    should_match_the_spec_for_attestation_data: AttestationData = "AttestationData",
    should_match_the_spec_for_attester_slashing: AttesterSlashing = "AttesterSlashing",
    should_match_the_spec_for_bls_to_execution_change: BlsToExecutionChange = "BLSToExecutionChange",
    should_match_the_spec_for_beacon_block: BeaconBlock = "BeaconBlock",
    should_match_the_spec_for_beacon_block_body: BeaconBlockBody = "BeaconBlockBody",
    should_match_the_spec_for_beacon_block_header: BeaconBlockHeader = "BeaconBlockHeader",
    should_match_the_spec_for_beacon_state: BeaconState = "BeaconState",
    should_match_the_spec_for_builder: Builder = "Builder",
    should_match_the_spec_for_builder_deposit_request: BuilderDepositRequest = "BuilderDepositRequest",
    should_match_the_spec_for_builder_exit_request: BuilderExitRequest = "BuilderExitRequest",
    should_match_the_spec_for_builder_pending_payment: BuilderPendingPayment = "BuilderPendingPayment",
    should_match_the_spec_for_builder_pending_withdrawal: BuilderPendingWithdrawal = "BuilderPendingWithdrawal",
    should_match_the_spec_for_checkpoint: Checkpoint = "Checkpoint",
    should_match_the_spec_for_consolidation_request: ConsolidationRequest = "ConsolidationRequest",
    should_match_the_spec_for_contribution_and_proof: ContributionAndProof = "ContributionAndProof",
    should_match_the_spec_for_data_column_sidecar: DataColumnSidecar = "DataColumnSidecar",
    should_match_the_spec_for_deposit: Deposit = "Deposit",
    should_match_the_spec_for_deposit_data: DepositData = "DepositData",
    should_match_the_spec_for_deposit_request: DepositRequest = "DepositRequest",
    should_match_the_spec_for_eth1_data: Eth1Data = "Eth1Data",
    should_match_the_spec_for_execution_payload: ExecutionPayload = "ExecutionPayload",
    should_match_the_spec_for_execution_payload_bid: ExecutionPayloadBid = "ExecutionPayloadBid",
    should_match_the_spec_for_execution_payload_envelope: ExecutionPayloadEnvelope = "ExecutionPayloadEnvelope",
    should_match_the_spec_for_execution_requests: ExecutionRequests = "ExecutionRequests",
    should_match_the_spec_for_fork: Fork = "Fork",
    should_match_the_spec_for_fork_data: ForkData = "ForkData",
    should_match_the_spec_for_historical_summary: HistoricalSummary = "HistoricalSummary",
    should_match_the_spec_for_indexed_attestation: IndexedAttestation = "IndexedAttestation",
    should_match_the_spec_for_indexed_payload_attestation: IndexedPayloadAttestation = "IndexedPayloadAttestation",
    should_match_the_spec_for_payload_attestation: PayloadAttestation = "PayloadAttestation",
    should_match_the_spec_for_payload_attestation_data: PayloadAttestationData = "PayloadAttestationData",
    should_match_the_spec_for_payload_attestation_message: PayloadAttestationMessage = "PayloadAttestationMessage",
    should_match_the_spec_for_pending_consolidation: PendingConsolidation = "PendingConsolidation",
    should_match_the_spec_for_pending_deposit: PendingDeposit = "PendingDeposit",
    should_match_the_spec_for_pending_partial_withdrawal: PendingPartialWithdrawal = "PendingPartialWithdrawal",
    should_match_the_spec_for_proposer_preferences: ProposerPreferences = "ProposerPreferences",
    should_match_the_spec_for_proposer_slashing: ProposerSlashing = "ProposerSlashing",
    should_match_the_spec_for_signed_aggregate_and_proof: SignedAggregateAndProof = "SignedAggregateAndProof",
    should_match_the_spec_for_signed_bls_to_execution_change: SignedBlsToExecutionChange = "SignedBLSToExecutionChange",
    should_match_the_spec_for_signed_beacon_block: SignedBeaconBlock = "SignedBeaconBlock",
    should_match_the_spec_for_signed_beacon_block_header: SignedBeaconBlockHeader = "SignedBeaconBlockHeader",
    should_match_the_spec_for_signed_contribution_and_proof: SignedContributionAndProof = "SignedContributionAndProof",
    should_match_the_spec_for_signed_execution_payload_bid: SignedExecutionPayloadBid = "SignedExecutionPayloadBid",
    should_match_the_spec_for_signed_execution_payload_envelope: SignedExecutionPayloadEnvelope = "SignedExecutionPayloadEnvelope",
    should_match_the_spec_for_signed_proposer_preferences: SignedProposerPreferences = "SignedProposerPreferences",
    should_match_the_spec_for_signed_voluntary_exit: SignedVoluntaryExit = "SignedVoluntaryExit",
    should_match_the_spec_for_single_attestation: SingleAttestation = "SingleAttestation",
    should_match_the_spec_for_sync_aggregate: SyncAggregate = "SyncAggregate",
    should_match_the_spec_for_sync_aggregator_selection_data: SyncAggregatorSelectionData = "SyncAggregatorSelectionData",
    should_match_the_spec_for_sync_committee: SyncCommittee = "SyncCommittee",
    should_match_the_spec_for_sync_committee_contribution: SyncCommitteeContribution = "SyncCommitteeContribution",
    should_match_the_spec_for_sync_committee_message: SyncCommitteeMessage = "SyncCommitteeMessage",
    should_match_the_spec_for_validator: Validator = "Validator",
    should_match_the_spec_for_voluntary_exit: VoluntaryExit = "VoluntaryExit",
    should_match_the_spec_for_withdrawal: Withdrawal = "Withdrawal",
    should_match_the_spec_for_withdrawal_request: WithdrawalRequest = "WithdrawalRequest",
}

#[test]
fn should_account_for_every_container_the_vectors_hold() {
    let Some(vectors) = beacon_spec::vectors() else {
        return;
    };
    let absent = if beacon_spec::is_heze() {
        GLOAS_ONLY
    } else {
        HEZE_ONLY
    };
    let mut accounted: Vec<&str> = NAMED
        .iter()
        .chain(NOT_TRANSCRIBED)
        .copied()
        .filter(|name| !absent.contains(name))
        .collect();
    accounted.sort_unstable();
    assert_eq!(beacon_spec::handlers(&vectors, "ssz_static"), accounted);
}
