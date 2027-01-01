//! Conformance against the consensus-spec `networking` vectors: the two custody
//! functions, and gossip validation.
//!
//! # Gossip validation, and what "conformance" means for it here
//!
//! A gossip case is an anchor state, the blocks a node had imported, and a sequence of
//! messages each expected to be `valid`, `ignore` or `reject`
//! (`consensus-specs/tests/formats/networking/gossip_validation.md`). Verity's
//! validation has one refusal, not two — it scores no peer, so `IGNORE` and `REJECT` are
//! both "do not forward" (`verity_chain::beacon::gossip`). What is compared is therefore
//! whether a message is passed on: `valid` must be accepted, and `ignore` and `reject`
//! must both be refused.
//!
//! Validation in Verity is also joined to the handler a message is for, so a case is
//! replayed through the same calls the chain task makes: the store, the pool, the
//! first-seen cache and the columns kept. The few lines of the chain task that sit
//! between a message and those calls — the clock, the first-seen rule for blocks and PTC
//! votes — are repeated in [`World`].
//!
//! Source: `ethereum/consensus-specs` release `v1.7.0`, `mainnet.tar.gz`.

mod beacon_spec;

use std::path::Path;
use std::sync::OnceLock;

use beacon_spec::{Blst, config, required, run, uint, yaml};
use serde_norway::Value;
use verity_chain::beacon::das::{self, Columns};
use verity_chain::beacon::fork_choice::{PAYLOAD_ATTESTATION_DUE_BPS, PAYLOAD_DUE_BPS};
use verity_chain::beacon::gossip::{self, SEEN, Seen};
use verity_chain::beacon::validator::Pool;
use verity_chain::beacon::{ChainConfig, ExecutionEngine, Invalid, PayloadVerdict, Store};
use verity_types::beacon::{
    BeaconState, Cell, ExecutionPayloadEnvelope, KzgCommitment, KzgProof, NUMBER_OF_COLUMNS,
    PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, in milliseconds.
const CLOCK_DISPARITY_MS: u64 = 500;

// --- Custody -------------------------------------------------------------------------------

/// A decimal integer of any width as 32 big-endian bytes.
fn uint256(decimal: &str) -> Bytes32 {
    let mut bytes = [0u8; 32];
    for digit in decimal.bytes().filter(u8::is_ascii_digit) {
        let mut carry = u32::from(digit - b'0');
        for byte in bytes.iter_mut().rev() {
            let value = u32::from(*byte) * 10 + carry;
            *byte = (value & 0xff) as u8;
            carry = value >> 8;
        }
    }
    bytes
}

/// The integers of a YAML flow sequence, read from text.
fn integers(list: &str) -> Vec<u64> {
    list.split(|character: char| !character.is_ascii_digit())
        .filter_map(|number| number.parse().ok())
        .collect()
}

#[test]
fn should_match_the_spec_when_custody_groups_are_derived() {
    run("networking", "get_custody_groups", |case| {
        // Read as text: the node identifier is a 256-bit integer, wider than a YAML number.
        let meta = std::fs::read_to_string(case.join("meta.yaml")).map_err(|e| e.to_string())?;
        let field = |name: &str, until: &str| -> String {
            let from = meta.find(name).expect("the field") + name.len();
            let to = meta[from..].find(until).map_or(meta.len(), |at| from + at);
            meta[from..to].to_string()
        };
        let node_id = uint256(&field("node_id:", "custody_group_count:"));
        let count = integers(&field("custody_group_count:", "result:"))[0];
        // A column is its own custody group, so the columns are the groups.
        if das::custody_columns(&node_id, count) == integers(&field("result:", "\0")) {
            Ok(())
        } else {
            Err("the custody groups differ".to_string())
        }
    });
}

/// Verity has no `compute_columns_for_custody_group`: with as many groups as columns it
/// is the identity, and `das` is written on that. These vectors are what that rests on.
#[test]
fn should_find_a_custody_group_to_be_its_own_column() {
    run("networking", "compute_columns_for_custody_group", |case| {
        let meta = yaml(case, "meta");
        let group = meta
            .get("custody_group")
            .and_then(uint)
            .expect("custody_group");
        let Some(Value::Sequence(result)) = meta.get("result") else {
            return Err("result is not a list".to_string());
        };
        let columns: Vec<u64> = result.iter().filter_map(uint).collect();
        if group < NUMBER_OF_COLUMNS && columns == [group] {
            Ok(())
        } else {
            Err(format!("group {group} is columns {columns:?}"))
        }
    });
}

// --- Gossip validation ---------------------------------------------------------------------

/// The engine a case's `payload_status` describes for one block's payload.
struct Engine(PayloadVerdict);

impl ExecutionEngine for Engine {
    fn new_payload(&self, _: &ExecutionPayloadEnvelope, _: &[Bytes32]) -> PayloadVerdict {
        self.0
    }
}

struct Kzg;

impl das::Kzg for Kzg {
    fn verify_cells(
        &self,
        commitments: &[KzgCommitment],
        column: u64,
        cells: &[Cell],
        proofs: &[KzgProof],
    ) -> bool {
        static KZG: OnceLock<verity_crypto::kzg::Kzg> = OnceLock::new();
        KZG.get_or_init(verity_crypto::kzg::Kzg::new).verify_cells(
            commitments,
            column,
            cells,
            proofs,
        )
    }
}

/// What the chain task holds, and its clock.
struct World {
    config: ChainConfig,
    bls: Blst,
    store: Store,
    pool: Pool,
    seen: Seen,
    columns: Columns,
    genesis_ms: u64,
    now_ms: u64,
}

impl World {
    /// The slot the clock is in and how far into it.
    fn position(&self) -> (Slot, u64) {
        let elapsed = self.now_ms.saturating_sub(self.genesis_ms);
        (
            Slot(elapsed / self.config.slot_duration_ms),
            elapsed % self.config.slot_duration_ms,
        )
    }

    /// How far into `slot` the clock is: zero before it, `u64::MAX` after it.
    fn elapsed_in(&self, slot: Slot) -> u64 {
        let (now, into) = self.position();
        match slot.cmp(&now) {
            core::cmp::Ordering::Equal => into,
            core::cmp::Ordering::Greater => 0,
            core::cmp::Ordering::Less => u64::MAX,
        }
    }

    /// Moves the clock, and the store with it — to the slot the clock is in, allowing the
    /// gossip clock disparity, as the chain task's tick does.
    fn at(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        let ahead = (now_ms + CLOCK_DISPARITY_MS).saturating_sub(self.genesis_ms);
        self.store
            .on_tick(Slot(ahead / self.config.slot_duration_ms));
    }

    /// Whether an envelope for `block_root` heard now is within `PAYLOAD_DUE_BPS` of its
    /// block's slot.
    fn timely(&self, block_root: &Bytes32) -> bool {
        self.store.slot_of(block_root).is_some_and(|slot| {
            self.elapsed_in(slot) < self.config.slot_duration_ms * PAYLOAD_DUE_BPS / 10_000
        })
    }

    /// The store a case describes: its anchor, then each block it had imported.
    fn new(case: &Path, meta: &Value) -> Self {
        let config = config(case);
        let anchor: BeaconState = required(case, "state");
        let genesis_ms = anchor.genesis_time * 1000;
        let mut world = Self {
            bls: Blst::of(case),
            store: Store::new(anchor),
            pool: Pool::default(),
            seen: Seen::default(),
            columns: Columns::new((0..NUMBER_OF_COLUMNS).collect()),
            genesis_ms,
            now_ms: genesis_ms,
            config,
        };
        let Some(Value::Sequence(blocks)) = meta.get("blocks") else {
            return world;
        };
        for entry in blocks.iter().skip(1) {
            // `pending` is seen and not imported; `failed` is seen and declared invalid
            // by the case, whatever the block itself would do. Neither has a post-state.
            let flag = |name: &str| entry.get(name).and_then(Value::as_bool) == Some(true);
            if flag("pending") || flag("failed") {
                continue;
            }
            let name = entry.get("block").and_then(Value::as_str).expect("block");
            let block: SignedBeaconBlock = required(case, name);
            let slot = block.message.slot;
            // On time unless the case says late: a millisecond before the slot ends.
            let late = entry.get("late").and_then(Value::as_bool) == Some(true);
            let into = if late {
                world.config.slot_duration_ms - 1
            } else {
                0
            };
            world.at(genesis_ms + slot.0 * world.config.slot_duration_ms + into);
            let imported = world
                .store
                .on_block(&world.config, &world.bls, &block, into);
            if imported.is_ok() {
                world.seen.first_block(slot, block.message.proposer_index.0);
            }
            if let Some(payload) = entry.get("payload").and_then(Value::as_str) {
                let verdict = match entry.get("payload_status").and_then(Value::as_str) {
                    Some("NOT_VALIDATED") => PayloadVerdict::Unknown,
                    Some("INVALIDATED") => PayloadVerdict::Invalid,
                    _ => PayloadVerdict::Valid,
                };
                let envelope: SignedExecutionPayloadEnvelope = required(case, payload);
                // The store the case describes, not a message heard: the handler alone.
                let timely = world.timely(&envelope.message.beacon_block_root);
                let _ = world.store.on_execution_payload_envelope(
                    &world.config,
                    &world.bls,
                    &Engine(verdict),
                    &envelope,
                    timely,
                );
            }
        }
        world
    }

    /// One message, by the kind its file name says it is.
    fn message(&mut self, case: &Path, name: &str, entry: &Value) -> Result<(), Invalid> {
        let subnet = entry
            .get("subnet_id")
            .and_then(uint)
            .map(|subnet| u8::try_from(subnet).unwrap_or(u8::MAX));
        if name.starts_with("block_") {
            let block: SignedBeaconBlock = required(case, name);
            let (slot, proposer) = (block.message.slot, block.message.proposer_index.0);
            let known = self.store.len();
            let elapsed = self.elapsed_in(slot);
            self.store
                .on_block(&self.config, &self.bls, &block, elapsed)?;
            let new = self.store.len() != known;
            if self.seen.first_block(slot, proposer) && new {
                Ok(())
            } else {
                Err(SEEN)
            }
        } else if name.starts_with("execution_payload_envelope_") {
            let envelope: SignedExecutionPayloadEnvelope = required(case, name);
            let timely = self.timely(&envelope.message.beacon_block_root);
            gossip::on_execution_payload_envelope(
                &self.config,
                &self.bls,
                &Engine(PayloadVerdict::Valid),
                &mut self.store,
                &mut self.seen,
                &envelope,
                timely,
            )
        } else if name.starts_with("payload_attestation_message_") {
            let message: PayloadAttestationMessage = required(case, name);
            let (slot, member) = (message.data.slot, message.validator_index.0);
            let block_slot = self.store.slot_of(&message.data.beacon_block_root);
            if self.seen.has_ptc_vote(slot, member) {
                return Err(SEEN);
            }
            if block_slot.is_some_and(|block_slot| block_slot != slot) {
                return Err(Invalid(
                    "the payload attestation is not for its block's slot",
                ));
            }
            self.store.on_payload_attestation_message(
                &self.bls,
                member,
                &message.data,
                &message.signature,
                message.xmss_signature.as_ref(),
            )?;
            self.seen.first_ptc_vote(slot, member);
            Ok(())
        } else if name.starts_with("aggregate_") {
            gossip::on_aggregate_and_proof(
                &self.config,
                &self.bls,
                &mut self.store,
                &mut self.pool,
                &mut self.seen,
                &required(case, name),
            )
        } else if name.starts_with("single_attestation_") {
            gossip::on_single_attestation(
                &self.config,
                &self.bls,
                &mut self.store,
                &mut self.pool,
                &mut self.seen,
                &required(case, name),
                subnet.expect("subnet_id"),
            )
        } else if name.starts_with("sync_committee_message_") {
            let head_root = self.store.head().root;
            gossip::on_sync_message(
                &self.bls,
                &self.store,
                &mut self.pool,
                &mut self.seen,
                &required(case, name),
                subnet.expect("subnet_id"),
                &head_root,
            )
        } else if name.starts_with("contribution_") {
            let head_root = self.store.head().root;
            gossip::on_contribution_and_proof(
                &self.bls,
                &self.store,
                &mut self.pool,
                &mut self.seen,
                &required(case, name),
                &head_root,
            )
        } else if name.starts_with("proposer_preferences_") {
            gossip::on_proposer_preferences(
                &self.config,
                &self.bls,
                &mut self.store,
                &mut self.seen,
                &required(case, name),
            )
        } else if name.starts_with("execution_payload_bid_") {
            let bid: verity_types::beacon::SignedExecutionPayloadBid = required(case, name);
            let previous = Slot(bid.message.slot.0.saturating_sub(1));
            let after_ptc_deadline = self.elapsed_in(previous)
                >= self.config.slot_duration_ms * PAYLOAD_ATTESTATION_DUE_BPS / 10_000;
            gossip::on_bid(
                &self.config,
                &self.bls,
                &self.store,
                &mut self.seen,
                &bid,
                after_ptc_deadline,
            )
        } else if name.starts_with("data_column_sidecar_") {
            self.columns
                .on_sidecar(&Kzg, &self.store, required(case, name), subnet)
        } else {
            panic!("{name}: a message of a kind this harness does not know")
        }
    }
}

fn replay(case: &Path) -> Result<(), String> {
    let meta = yaml(case, "meta");
    let mut world = World::new(case, &meta);
    let Some(Value::Sequence(messages)) = meta.get("messages") else {
        return Err("messages is not a list".to_string());
    };
    for (number, entry) in messages.iter().enumerate() {
        let name = entry
            .get("message")
            .and_then(Value::as_str)
            .expect("message");
        let expected = entry
            .get("expected")
            .and_then(Value::as_str)
            .expect("expected");
        if let Some(now_ms) = entry.get("current_time_ms").and_then(uint) {
            world.at(now_ms);
        }
        let outcome = world.message(case, name, entry);
        let reason = entry.get("reason").and_then(Value::as_str).unwrap_or("");
        match (expected == "valid", outcome) {
            (true, Ok(())) | (false, Err(_)) => {}
            (true, Err(invalid)) => {
                return Err(format!("message {number} refused: {invalid}"));
            }
            (false, Ok(())) => {
                return Err(format!(
                    "message {number} accepted; expected {expected}: {reason}"
                ));
            }
        }
    }
    Ok(())
}

/// Cases where Verity's answer is not the specification's, by cause. Most are Verity
/// refusing what the specification would forward. Two cases of the second group, and the
/// three of the first that are not bids, are the other way round — Verity forwards what
/// the specification ignores. `docs/design/gloas-interop.md` records each.
const KNOWN_DIFFERENCES: &[(&str, &[&str])] = &[
    // The case replaces the store's finalized checkpoint with one of its own choosing
    // (`meta.finalized_checkpoint`) — for most of these so that a builder counts as
    // active. Verity's store finalizes only what its blocks finalize and has no way to
    // be told otherwise, so the override cannot be reproduced: this is the harness's
    // limit, not a rule Verity lacks.
    (
        "the case sets the finalized checkpoint by fiat",
        &[
            "gossip_beacon_aggregate_and_proof__ignore_finalized_not_ancestor",
            "gossip_beacon_attestation__ignore_finalized_not_ancestor",
            "gossip_execution_payload_bid__ignore_builder_bid_limit_reached",
            "gossip_execution_payload_bid__ignore_equal_value",
            "gossip_execution_payload_bid__ignore_not_highest_value",
            "gossip_execution_payload_bid__valid",
            "gossip_execution_payload_bid__valid_at_payload_attestation_due",
            "gossip_execution_payload_bid__valid_gas_limit_after_empty_parent",
            "gossip_execution_payload_bid__valid_gas_limit_decrease_exceeding_limit",
            "gossip_execution_payload_bid__valid_gas_limit_decrease_within_limit",
            "gossip_execution_payload_bid__valid_gas_limit_increase_exceeding_limit",
            "gossip_execution_payload_bid__valid_gas_limit_increase_within_limit",
            "gossip_execution_payload_bid__valid_gas_limit_parent_under_step",
            "gossip_execution_payload_bid__valid_gas_limit_target_equals_parent",
            "gossip_execution_payload_bid__valid_higher_value",
            "gossip_execution_payload_bid__valid_max_blobs",
            "gossip_execution_payload_bid__valid_parent_exit_unknown_pubkey",
            "gossip_execution_payload_bid__valid_parent_exit_wrong_source_address",
            "gossip_execution_payload_bid__valid_zero_value_first_bid",
            "gossip_execution_payload_envelope__ignore_pre_finalized",
        ],
    ),
    // The specification's windows open and close `MAXIMUM_GOSSIP_CLOCK_DISPARITY` either
    // side of a boundary, in milliseconds. Verity's store keeps the slot, ticked once with
    // the disparity added, so a window has one edge here and two there: a message exactly
    // at the far edge is refused where the specification still takes it, and for two
    // cases taken where it is just outside.
    (
        "the clock is the slot, not the millisecond",
        &[
            "gossip_beacon_aggregate_and_proof__accepts_first_slot_when_epoch_window_closes",
            "gossip_beacon_aggregate_and_proof__accepts_last_slot_when_epoch_window_closes",
            "gossip_beacon_attestation__accepts_first_slot_when_epoch_window_closes",
            "gossip_beacon_attestation__accepts_last_slot_when_epoch_window_closes",
            "gossip_execution_payload_bid__valid_slot_at_upper_disparity",
            "gossip_payload_attestation_message__ignore_slot_outside_lower_disparity",
            "gossip_payload_attestation_message__valid_slot_at_upper_disparity",
            "gossip_proposer_preferences__ignore_outside_lookahead_disparity",
            "gossip_proposer_preferences__valid_at_first_lookahead_slot",
            "gossip_proposer_preferences__valid_at_slot_start_disparity_edge",
        ],
    ),
    // The case holds a block of the slot after the one its messages are heard in. The
    // store had to reach that slot to import the block and does not go back, so the
    // proposer preferences the bid depends on arrive, for it, after the proposal slot
    // started. The bid's own rules are never reached: the harness's limit.
    (
        "the store's clock does not run backwards",
        &[
            "gossip_execution_payload_bid__ignore_on_head_parent_for_head_slot",
            "gossip_execution_payload_bid__reject_slot_not_higher_than_parent",
            "gossip_execution_payload_bid__valid_on_head_parent_uses_parent_randao",
        ],
    ),
    // The case's anchor is a block the vectors made up at the slot of an advanced state,
    // and the vote is for it. The store is started from the state alone, whose own header
    // names the block before the empty slots: the harness's limit. (Izar's vectors only.)
    (
        "the anchor block is not the one the anchor state names",
        &["gossip_beacon_attestation__valid_two_epochs_after_head_state"],
    ),
    // These blocks pass `validate_beacon_block_gossip` and then fail `process_block`:
    // the vectors fill them with operations that are well-formed and wrong. The
    // specification forwards such a block before it is processed; Verity forwards a
    // block only after `Store::on_block`, by design (`gossip.rs`), so it never passes
    // on a block it knows to be invalid.
    (
        "a block is relayed only once its whole transition held",
        &[
            "gossip_beacon_block__valid_at_blob_parameters_limit",
            "gossip_beacon_block__valid_attestation_signatures",
            "gossip_beacon_block__valid_attester_slashing_before_activation_epoch",
            "gossip_beacon_block__valid_attester_slashing_signatures",
            "gossip_beacon_block__valid_max_attestations",
            "gossip_beacon_block__valid_max_attester_slashings",
            "gossip_beacon_block__valid_max_bls_to_execution_changes",
            "gossip_beacon_block__valid_max_parent_builder_deposit_requests",
            "gossip_beacon_block__valid_max_parent_builder_exit_requests",
            "gossip_beacon_block__valid_max_parent_builder_pq_registration_requests",
            "gossip_beacon_block__valid_max_parent_consolidation_requests",
            "gossip_beacon_block__valid_max_parent_validator_pq_registration_requests",
            "gossip_beacon_block__valid_max_parent_withdrawal_requests",
            "gossip_beacon_block__valid_max_payload_attestations",
            "gossip_beacon_block__valid_max_proposer_slashings",
            "gossip_beacon_block__valid_max_voluntary_exits",
            "gossip_beacon_block__valid_no_deposits",
            "gossip_beacon_block__valid_parent_empty",
            "gossip_beacon_block__valid_parent_full",
            "gossip_beacon_block__valid_previous_epoch_blob_limit_plus_one_at_epoch_start",
            "gossip_beacon_block__valid_with_blob_kzg_commitments",
        ],
    ),
    // Beside a head whose proposer equivocated, the specification finds a bid on the
    // head's parent compatible with the head; Verity's `is_bid_compatible_with_head` has
    // no branch for building on the head's parent (no `get_proposer_head`).
    (
        "a bid is weighed against the head this node would build on",
        &["gossip_execution_payload_bid__valid_on_head_parent_proposer_equivocation"],
    ),
];

/// The cases of "the case sets the finalized checkpoint by fiat" that no longer do in the
/// Izar vectors: from `v1.7.5` the tests finalize the chain with blocks (consensus-specs
/// #6099), which Verity's store follows. The Gloas and Heze vectors are `v1.7.0`'s and
/// still differ.
const FINALIZED_BY_BLOCKS_IN_IZAR: &[&str] = &[
    "gossip_beacon_attestation__ignore_finalized_not_ancestor",
    "gossip_execution_payload_bid__ignore_builder_bid_limit_reached",
    "gossip_execution_payload_bid__ignore_equal_value",
    "gossip_execution_payload_bid__ignore_not_highest_value",
    "gossip_execution_payload_bid__valid",
    "gossip_execution_payload_bid__valid_at_payload_attestation_due",
    "gossip_execution_payload_bid__valid_gas_limit_after_empty_parent",
    "gossip_execution_payload_bid__valid_gas_limit_decrease_exceeding_limit",
    "gossip_execution_payload_bid__valid_gas_limit_decrease_within_limit",
    "gossip_execution_payload_bid__valid_gas_limit_increase_exceeding_limit",
    "gossip_execution_payload_bid__valid_gas_limit_increase_within_limit",
    "gossip_execution_payload_bid__valid_gas_limit_parent_under_step",
    "gossip_execution_payload_bid__valid_gas_limit_target_equals_parent",
    "gossip_execution_payload_bid__valid_higher_value",
    "gossip_execution_payload_bid__valid_max_blobs",
    "gossip_execution_payload_bid__valid_parent_exit_unknown_pubkey",
    "gossip_execution_payload_bid__valid_parent_exit_wrong_source_address",
    "gossip_execution_payload_bid__valid_zero_value_first_bid",
];

/// Replays one topic's cases. Those in [`KNOWN_DIFFERENCES`] must still differ, and no
/// other may: a difference that closes has to leave the list, and a new one has to be
/// explained there.
fn topic(handler: &str) {
    let Some(root) = beacon_spec::vectors() else {
        return;
    };
    if beacon_spec::is_izar() && REMOVED_IN_IZAR.contains(&handler) {
        return;
    }
    let failed = beacon_spec::failures(&root, "networking", handler, replay);
    let held = beacon_spec::cases(&root, "networking", handler);
    let prefix = format!("{handler}__");
    let known: Vec<&str> = KNOWN_DIFFERENCES
        .iter()
        .flat_map(|(_, cases)| cases.iter().copied())
        .filter(|case| case.starts_with(&prefix))
        // A case one fork's vectors do not hold cannot differ there: Heze has no
        // deposits in a block, and so no case about them.
        .filter(|case| held.iter().any(|path| beacon_spec::name(path) == **case))
        .filter(|case| !(beacon_spec::is_izar() && FINALIZED_BY_BLOCKS_IN_IZAR.contains(case)))
        .collect();
    let unexpected: Vec<String> = failed
        .iter()
        .filter(|(case, _)| !known.contains(&case.as_str()))
        .map(|(case, reason)| format!("  {case}: {reason}"))
        .collect();
    let closed: Vec<&&str> = known
        .iter()
        .filter(|case| !failed.iter().any(|(failed, _)| failed == *case))
        .collect();
    assert!(
        unexpected.is_empty() && closed.is_empty(),
        "{handler}: {} cases differ unexpectedly\n{}\nno longer differing: {closed:?}",
        unexpected.len(),
        unexpected.join("\n")
    );
}

/// Topics the vectors hold and Verity does not validate, because it neither subscribes to
/// them nor relays them: the four operation topics (a block is where Verity meets a
/// slashing, an exit or a credential change) and partial data columns.
const NOT_VALIDATED: &[&str] = &[
    "gossip_attester_slashing",
    "gossip_bls_to_execution_change",
    "gossip_partial_data_column_sidecar",
    "gossip_proposer_slashing",
    "gossip_voluntary_exit",
];

/// The topics Izar removes, and its vectors with them: aggregates (leanXMSS signatures do
/// not aggregate), the sync committee's, and two operations a block no longer carries.
const REMOVED_IN_IZAR: &[&str] = &[
    "gossip_beacon_aggregate_and_proof",
    "gossip_bls_to_execution_change",
    "gossip_sync_committee_contribution_and_proof",
    "gossip_sync_committee_message",
    "gossip_voluntary_exit",
];

/// One test per topic; `TOPICS` is the list of them.
macro_rules! topics {
    ($($test:ident = $name:literal,)*) => {
        const TOPICS: &[&str] = &[$($name),*];
        $(
            #[test]
            fn $test() {
                topic($name);
            }
        )*
    };
}

topics! {
    should_match_the_spec_for_gossip_beacon_aggregate_and_proof = "gossip_beacon_aggregate_and_proof",
    should_match_the_spec_for_gossip_beacon_attestation = "gossip_beacon_attestation",
    should_match_the_spec_for_gossip_beacon_block = "gossip_beacon_block",
    should_match_the_spec_for_gossip_data_column_sidecar = "gossip_data_column_sidecar",
    should_match_the_spec_for_gossip_execution_payload_bid = "gossip_execution_payload_bid",
    should_match_the_spec_for_gossip_execution_payload_envelope = "gossip_execution_payload_envelope",
    should_match_the_spec_for_gossip_payload_attestation_message = "gossip_payload_attestation_message",
    should_match_the_spec_for_gossip_proposer_preferences = "gossip_proposer_preferences",
    should_match_the_spec_for_gossip_sync_committee_contribution_and_proof = "gossip_sync_committee_contribution_and_proof",
    should_match_the_spec_for_gossip_sync_committee_message = "gossip_sync_committee_message",
}

#[test]
fn should_account_for_every_handler_the_vectors_hold() {
    let Some(vectors) = beacon_spec::vectors() else {
        return;
    };
    let mut accounted: Vec<&str> = TOPICS
        .iter()
        .chain(NOT_VALIDATED)
        .copied()
        .chain(["compute_columns_for_custody_group", "get_custody_groups"])
        .filter(|handler| !(beacon_spec::is_izar() && REMOVED_IN_IZAR.contains(handler)))
        .collect();
    accounted.sort_unstable();
    assert_eq!(beacon_spec::handlers(&vectors, "networking"), accounted);
}
