//! The seam between fork choice and the rest of the node.
//!
//! The node calls fork choice through [`ForkChoice`] and nothing else, so that an assembly
//! implementation (goldilocks-asm) can replace the Rust one by configuration
//! ([`ForkChoiceKind`]). The trait is shaped for that replacement:
//!
//! - What crosses is bytes and fixed-width integers. A consensus object crosses as its SSZ
//!   encoding; an answer comes back in a caller-owned `#[repr(C)]` record of integers and
//!   32-byte roots, or as SSZ bytes written into a caller-owned buffer. Every method is a
//!   plain function of pointers, lengths and integers under the System V AMD64 convention.
//! - Nothing is `async`, no trait object and no ownership crosses, and no Verity or libp2p
//!   type appears.
//! - No I/O happens behind it. The time is an argument (`on_tick`); the two things the
//!   specification fetches while handling an execution payload are arguments too: the data
//!   column sidecars and the execution engine's verdict.
//!
//! [`differential`] feeds one input sequence to two implementations and reports the first
//! point at which they disagree.

use std::{collections::BTreeMap, sync::Arc};

use verity_crypto::Xmss;
use verity_types::{
    BeaconBlock, BeaconState, Config, DataColumnSidecar, Root,
    ssz::{List, Ssz, decode, encode},
};

use super::store::{self, ForkChoiceNode, PayloadInputs, Store};
use crate::{Context, Error, gossip::*};

/// The call was carried out.
pub const FC_OK: u32 = 0;
/// The input decoded and the specification refused it (an `assert` failed). The store is
/// as it was before the call.
pub const FC_REJECTED: u32 = 1;
/// The input bytes are not the SSZ encoding of the expected type.
pub const FC_MALFORMED: u32 = 2;
/// The output buffer is too small; the needed length has been written to the length word.
pub const FC_BUFFER_TOO_SMALL: u32 = 3;
/// The root names nothing in the store.
pub const FC_UNKNOWN: u32 = 4;

/// `on_execution_payload_envelope` flag: the execution engine accepted the payload.
pub const FC_PAYLOAD_EXECUTION_VALID: u32 = 1;
/// `on_execution_payload_envelope` flag: the column sidecars were retrieved (the list may be
/// empty). Without it the data is not available.
pub const FC_PAYLOAD_COLUMNS_RETRIEVED: u32 = 2;

/// `validate_gossip` result: accept, apply and forward.
pub const FC_GOSSIP_ACCEPT: u32 = 0;
/// `validate_gossip` result: neither apply nor forward; the sender is not at fault.
pub const FC_GOSSIP_IGNORE: u32 = 1;
/// `validate_gossip` result: neither apply nor forward; the sender is at fault. Bytes that
/// do not decode as the topic's type are rejected.
pub const FC_GOSSIP_REJECT: u32 = 2;

/// `validate_gossip` topics. The data column topics have no number: their validation is not
/// implemented, and what has no validation is not forwarded.
pub const FC_TOPIC_BEACON_BLOCK: u32 = 0;
pub const FC_TOPIC_BEACON_ATTESTATION: u32 = 1;
pub const FC_TOPIC_ATTESTER_SLASHING: u32 = 2;
pub const FC_TOPIC_PROPOSER_SLASHING: u32 = 3;
pub const FC_TOPIC_EXECUTION_PAYLOAD: u32 = 4;
pub const FC_TOPIC_EXECUTION_PAYLOAD_BID: u32 = 5;
pub const FC_TOPIC_PAYLOAD_ATTESTATION_MESSAGE: u32 = 6;
pub const FC_TOPIC_PROPOSER_PREFERENCES: u32 = 7;

/// A fork choice node: `ForkChoiceNode` and the slot of its block.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FcNode {
    pub root: [u8; 32],
    pub slot: u64,
    /// `PAYLOAD_STATUS_EMPTY`, `_FULL` or `_PENDING`.
    pub payload_status: u64,
}

/// The scalar part of the store.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FcStatus {
    pub time_ms: u64,
    pub genesis_time_ms: u64,
    pub justified_epoch: u64,
    pub justified_root: [u8; 32],
    pub finalized_epoch: u64,
    pub finalized_root: [u8; 32],
    pub proposer_boost_root: [u8; 32],
}

/// The column sidecars of one payload, as they cross the boundary.
pub type ColumnSidecars = List<DataColumnSidecar, 128>;

/// Fork choice. See the module documentation for the rules of this boundary.
///
/// Every method returns one of the `FC_*` codes. A method that refuses its input leaves the
/// store unchanged.
pub trait ForkChoice: Send {
    /// `on_tick(store, time_ms)`.
    fn on_tick(&mut self, time_ms: u64) -> u32;
    /// `on_block(store, signed_block)`; `signed_block` is an SSZ `SignedBeaconBlock`.
    fn on_block(&mut self, signed_block: &[u8]) -> u32;
    /// `on_attestation(store, attestation, is_from_block)`; an SSZ `Attestation`.
    fn on_attestation(&mut self, attestation: &[u8], is_from_block: u32) -> u32;
    /// `on_attestation` for an SSZ `SingleAttestation` from the attestation subnet: the
    /// attestation it makes up alone (`compute_attestation_from_group` in its target's
    /// checkpoint state), not from a block.
    fn on_single_attestation(&mut self, single_attestation: &[u8]) -> u32;
    /// `on_attester_slashing(store, attester_slashing)`; an SSZ `AttesterSlashing`.
    fn on_attester_slashing(&mut self, attester_slashing: &[u8]) -> u32;
    /// `on_execution_payload_envelope(store, signed_envelope)`; an SSZ
    /// `SignedExecutionPayloadEnvelope`, an SSZ `List[DataColumnSidecar, NUMBER_OF_COLUMNS]`
    /// and the `FC_PAYLOAD_*` flags.
    fn on_execution_payload_envelope(
        &mut self,
        signed_envelope: &[u8],
        column_sidecars: &[u8],
        flags: u32,
    ) -> u32;
    /// `on_payload_attestation_message(store, ptc_message)`; an SSZ
    /// `PayloadAttestationMessage`.
    fn on_payload_attestation_message(&mut self, ptc_message: &[u8]) -> u32;

    /// The specification's `validate_<topic>_gossip` over this store and its `Seen`: one of
    /// the `FC_GOSSIP_*` results for the SSZ `message` of `topic` (`FC_TOPIC_*`), received at
    /// `current_time_ms`. `subnet_id` is read for `beacon_attestation` only. Gossip
    /// validation reads the store throughout, which is why it sits on this side of the
    /// boundary. An accepted message is recorded as seen; it is not applied to the store.
    fn validate_gossip(
        &mut self,
        topic: u32,
        message: &[u8],
        current_time_ms: u64,
        subnet_id: u64,
    ) -> u32;

    /// `get_head(store)`.
    fn get_head(&mut self, out: &mut FcNode) -> u32;
    /// `should_build_on_full(store, head, slot)` for the node `(root, payload_status)`:
    /// `*out` is 1 or 0.
    fn should_build_on_full(
        &self,
        root: &[u8; 32],
        payload_status: u64,
        slot: u64,
        out: &mut u32,
    ) -> u32;
    /// `get_proposer_head(store, get_head(store), slot)`.
    fn get_proposer_head(&mut self, slot: u64, out: &mut FcNode) -> u32;
    /// The store's time, checkpoints and proposer boost root.
    fn status(&self, out: &mut FcStatus) -> u32;
    /// `1` in `out` when `store.payloads` holds the payload of `root`, `0` otherwise.
    fn is_payload_verified(&self, root: &[u8; 32], out: &mut u32) -> u32;
    /// `store.blocks[root]` as an SSZ `BeaconBlock`: its length in `len`, its bytes in `out`.
    fn block(&self, root: &[u8; 32], out: &mut [u8], len: &mut u64) -> u32;
    /// `store.block_states[root]` as an SSZ `BeaconState`.
    fn block_state(&self, root: &[u8; 32], out: &mut [u8], len: &mut u64) -> u32;
    /// `store.payloads[root]` as an SSZ `ExecutionPayloadEnvelope`.
    fn payload(&self, root: &[u8; 32], out: &mut [u8], len: &mut u64) -> u32;

    /// Forget what the finalized checkpoint has made unreachable: every block that does not
    /// descend from the finalized block, and what the store keeps for it. The specification
    /// never removes anything; a node that runs has to.
    fn prune(&mut self) -> u32;
}

/// Read one of the boundary's byte values (`block`, `block_state`, `payload`) into a vector:
/// ask for the length, then for the bytes.
pub fn read_value(mut read: impl FnMut(&mut [u8], &mut u64) -> u32) -> Result<Vec<u8>, u32> {
    let mut len = 0u64;
    match read(&mut [], &mut len) {
        FC_OK | FC_BUFFER_TOO_SMALL => {}
        code => return Err(code),
    }
    let mut out = vec![0u8; len as usize];
    match read(&mut out, &mut len) {
        FC_OK => Ok(out),
        code => Err(code),
    }
}

/// Which implementation of [`ForkChoice`] a node runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ForkChoiceKind {
    /// [`RustForkChoice`], the specification transcribed.
    #[default]
    Rust,
    /// goldilocks-asm. Not linked into this build.
    GoldilocksAsm,
}

impl core::str::FromStr for ForkChoiceKind {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        match name {
            "rust" => Ok(Self::Rust),
            "goldilocks-asm" => Ok(Self::GoldilocksAsm),
            other => Err(format!(
                "unknown fork choice `{other}` (rust, goldilocks-asm)"
            )),
        }
    }
}

/// Why a fork choice could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewForkChoiceError {
    /// The implementation is not part of this build.
    Unavailable(ForkChoiceKind),
    /// The anchor bytes do not decode.
    Malformed,
    /// `get_forkchoice_store` refused the anchor.
    Anchor(Error),
}

impl core::fmt::Display for NewForkChoiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unavailable(kind) => write!(f, "fork choice {kind:?} is not part of this build"),
            Self::Malformed => f.write_str("the anchor state or block does not decode"),
            Self::Anchor(error) => write!(f, "the anchor was refused: {error}"),
        }
    }
}

impl std::error::Error for NewForkChoiceError {}

/// Build the fork choice `kind` from an anchor: an SSZ `BeaconState` and the SSZ
/// `BeaconBlock` it is the post-state of.
pub fn new_fork_choice(
    kind: ForkChoiceKind,
    config: Config,
    xmss: Arc<dyn Xmss>,
    anchor_state: &[u8],
    anchor_block: &[u8],
) -> Result<Box<dyn ForkChoice>, NewForkChoiceError> {
    match kind {
        ForkChoiceKind::Rust => Ok(Box::new(RustForkChoice::new(
            config,
            xmss,
            anchor_state,
            anchor_block,
        )?)),
        ForkChoiceKind::GoldilocksAsm => Err(NewForkChoiceError::Unavailable(kind)),
    }
}

/// The specification's fork choice ([`store`]) behind the boundary.
pub struct RustForkChoice {
    config: Config,
    xmss: Arc<dyn Xmss>,
    store: Store,
    seen: Seen,
    /// `block_payload_statuses`: the execution engine's verdict on each payload this store
    /// took in.
    payload_statuses: BTreeMap<Root, u8>,
}

fn status_of(result: Result<(), Error>) -> u32 {
    match result {
        Ok(()) => FC_OK,
        Err(_) => FC_REJECTED,
    }
}

fn write_ssz<T: Ssz>(value: Option<&T>, out: &mut [u8], len: &mut u64) -> u32 {
    let Some(value) = value else {
        return FC_UNKNOWN;
    };
    let Ok(bytes) = encode(value) else {
        return FC_REJECTED;
    };
    *len = bytes.len() as u64;
    match out.get_mut(..bytes.len()) {
        Some(out) => {
            out.copy_from_slice(&bytes);
            FC_OK
        }
        None => FC_BUFFER_TOO_SMALL,
    }
}

impl RustForkChoice {
    pub fn new(
        config: Config,
        xmss: Arc<dyn Xmss>,
        anchor_state: &[u8],
        anchor_block: &[u8],
    ) -> Result<Self, NewForkChoiceError> {
        let state: BeaconState = decode(anchor_state).map_err(|_| NewForkChoiceError::Malformed)?;
        let block: BeaconBlock = decode(anchor_block).map_err(|_| NewForkChoiceError::Malformed)?;
        let store = store::get_forkchoice_store(Context::new(&config, &*xmss), &state, &block)
            .map_err(NewForkChoiceError::Anchor)?;
        Ok(Self {
            config,
            xmss,
            store,
            seen: Seen::default(),
            payload_statuses: BTreeMap::new(),
        })
    }

    /// The store, for what the boundary does not carry: tests read votes and weights here.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Run `f` on a copy of the store and keep the copy only if `f` accepts, so that a
    /// refused input leaves no trace. The store's large values are shared, not copied.
    fn transact(&mut self, f: impl FnOnce(Context<'_>, &mut Store) -> Result<(), Error>) -> u32 {
        let mut next = self.store.clone();
        let result = f(Context::new(&self.config, &*self.xmss), &mut next);
        if result.is_ok() {
            self.store = next;
        }
        status_of(result)
    }

    fn node(&self, node: ForkChoiceNode) -> Option<FcNode> {
        let block = self.store.blocks.get(&node.root)?;
        Some(FcNode {
            root: node.root.0,
            slot: block.slot(),
            payload_status: u64::from(node.payload_status),
        })
    }
}

impl ForkChoice for RustForkChoice {
    fn on_tick(&mut self, time_ms: u64) -> u32 {
        self.transact(|ctx, store| store::on_tick(ctx, store, time_ms))
    }

    fn on_block(&mut self, signed_block: &[u8]) -> u32 {
        let Ok(signed_block) = decode(signed_block) else {
            return FC_MALFORMED;
        };
        self.transact(|ctx, store| store::on_block(ctx, store, &signed_block))
    }

    fn on_attestation(&mut self, attestation: &[u8], is_from_block: u32) -> u32 {
        let Ok(attestation) = decode(attestation) else {
            return FC_MALFORMED;
        };
        self.transact(|ctx, store| {
            store::on_attestation(ctx, store, &attestation, is_from_block != 0)
        })
    }

    fn on_single_attestation(&mut self, single_attestation: &[u8]) -> u32 {
        let Ok(single) = decode::<verity_types::SingleAttestation>(single_attestation) else {
            return FC_MALFORMED;
        };
        self.transact(|ctx, store| {
            let target = single.data.target.clone();
            store::store_target_checkpoint_state(ctx, store, &target)?;
            let target_state = store::own_state(
                store
                    .checkpoint_states
                    .get(&(target.epoch, target.root))
                    .ok_or(Error::Index)?,
            )?
            .clone();
            let attestation = crate::validator::compute_attestation_from_group(
                &target_state,
                core::slice::from_ref(&single),
            )?;
            store::on_attestation(ctx, store, &attestation, false)
        })
    }

    fn should_build_on_full(
        &self,
        root: &[u8; 32],
        payload_status: u64,
        slot: u64,
        out: &mut u32,
    ) -> u32 {
        let Ok(payload_status) = u8::try_from(payload_status) else {
            return FC_MALFORMED;
        };
        let head = ForkChoiceNode {
            root: verity_types::ssz::ByteVector(*root),
            payload_status,
        };
        match should_build_on_full(
            Context::new(&self.config, &*self.xmss),
            &self.store,
            head,
            slot,
        ) {
            Ok(full) => {
                *out = u32::from(full);
                FC_OK
            }
            Err(_) => FC_REJECTED,
        }
    }

    fn on_attester_slashing(&mut self, attester_slashing: &[u8]) -> u32 {
        let Ok(attester_slashing) = decode(attester_slashing) else {
            return FC_MALFORMED;
        };
        self.transact(|ctx, store| store::on_attester_slashing(ctx, store, &attester_slashing))
    }

    fn on_execution_payload_envelope(
        &mut self,
        signed_envelope: &[u8],
        column_sidecars: &[u8],
        flags: u32,
    ) -> u32 {
        let Ok(signed_envelope) =
            decode::<verity_types::SignedExecutionPayloadEnvelope>(signed_envelope)
        else {
            return FC_MALFORMED;
        };
        let Ok(column_sidecars) = decode::<ColumnSidecars>(column_sidecars) else {
            return FC_MALFORMED;
        };
        let inputs = PayloadInputs {
            column_sidecars: (flags & FC_PAYLOAD_COLUMNS_RETRIEVED != 0)
                .then_some(column_sidecars.0.as_slice()),
            execution_valid: flags & FC_PAYLOAD_EXECUTION_VALID != 0,
        };
        let root = signed_envelope.message.beacon_block_root;
        let code = self.transact(|ctx, store| {
            store::on_execution_payload_envelope(ctx, store, &signed_envelope, inputs)
        });
        if code == FC_OK {
            // Accepted only with the engine's `VALID`.
            self.payload_statuses
                .insert(root, verity_types::constants::PAYLOAD_STATUS_VALID);
        }
        code
    }

    fn on_payload_attestation_message(&mut self, ptc_message: &[u8]) -> u32 {
        let Ok(ptc_message) = decode(ptc_message) else {
            return FC_MALFORMED;
        };
        self.transact(|ctx, store| store::on_payload_attestation_message(ctx, store, &ptc_message))
    }

    fn validate_gossip(
        &mut self,
        topic: u32,
        message: &[u8],
        current_time_ms: u64,
        subnet_id: u64,
    ) -> u32 {
        let ctx = Context::new(&self.config, &*self.xmss);
        let (seen, store) = (&mut self.seen, &mut self.store);
        macro_rules! decoded {
            () => {
                match decode(message) {
                    Ok(value) => value,
                    Err(_) => return FC_GOSSIP_REJECT,
                }
            };
        }
        let result = match topic {
            FC_TOPIC_BEACON_BLOCK => {
                validate_beacon_block_gossip(ctx, seen, store, &decoded!(), current_time_ms)
            }
            FC_TOPIC_BEACON_ATTESTATION => validate_beacon_attestation_gossip(
                ctx,
                seen,
                store,
                &decoded!(),
                current_time_ms,
                subnet_id,
                &self.payload_statuses,
            ),
            FC_TOPIC_ATTESTER_SLASHING => {
                validate_attester_slashing_gossip(ctx, seen, store, &decoded!())
            }
            FC_TOPIC_PROPOSER_SLASHING => {
                validate_proposer_slashing_gossip(ctx, seen, store, &decoded!())
            }
            FC_TOPIC_EXECUTION_PAYLOAD => {
                validate_execution_payload_envelope_gossip(ctx, seen, store, &decoded!())
            }
            FC_TOPIC_EXECUTION_PAYLOAD_BID => validate_execution_payload_bid_gossip(
                ctx,
                seen,
                store,
                &decoded!(),
                current_time_ms,
            ),
            FC_TOPIC_PAYLOAD_ATTESTATION_MESSAGE => validate_payload_attestation_message_gossip(
                ctx,
                seen,
                store,
                &decoded!(),
                current_time_ms,
            ),
            FC_TOPIC_PROPOSER_PREFERENCES => {
                validate_proposer_preferences_gossip(ctx, seen, store, &decoded!(), current_time_ms)
            }
            // A topic with no validation: nothing on it is accepted.
            _ => return FC_GOSSIP_IGNORE,
        };
        match result {
            Ok(()) => FC_GOSSIP_ACCEPT,
            Err(GossipError::Ignore(_)) => FC_GOSSIP_IGNORE,
            Err(GossipError::Reject(_)) => FC_GOSSIP_REJECT,
        }
    }

    fn get_head(&mut self, out: &mut FcNode) -> u32 {
        let ctx = Context::new(&self.config, &*self.xmss);
        let Ok(head) = store::get_head(ctx, &mut self.store) else {
            return FC_REJECTED;
        };
        match self.node(head) {
            Some(node) => {
                *out = node;
                FC_OK
            }
            None => FC_UNKNOWN,
        }
    }

    fn get_proposer_head(&mut self, slot: u64, out: &mut FcNode) -> u32 {
        let ctx = Context::new(&self.config, &*self.xmss);
        let Ok(head) = store::get_head(ctx, &mut self.store) else {
            return FC_REJECTED;
        };
        let Ok(proposer_head) = store::get_proposer_head(ctx, &mut self.store, head, slot) else {
            return FC_REJECTED;
        };
        match self.node(proposer_head) {
            Some(node) => {
                *out = node;
                FC_OK
            }
            None => FC_UNKNOWN,
        }
    }

    fn status(&self, out: &mut FcStatus) -> u32 {
        let store = &self.store;
        *out = FcStatus {
            time_ms: store.time_ms,
            genesis_time_ms: store.genesis_time_ms,
            justified_epoch: store.justified_checkpoint.epoch,
            justified_root: store.justified_checkpoint.root.0,
            finalized_epoch: store.finalized_checkpoint.epoch,
            finalized_root: store.finalized_checkpoint.root.0,
            proposer_boost_root: store.proposer_boost_root.0,
        };
        FC_OK
    }

    fn is_payload_verified(&self, root: &[u8; 32], out: &mut u32) -> u32 {
        *out = u32::from(store::is_payload_verified(&self.store, &Root::from(*root)));
        FC_OK
    }

    fn block(&self, root: &[u8; 32], out: &mut [u8], len: &mut u64) -> u32 {
        write_ssz(
            self.store
                .blocks
                .get(&Root::from(*root))
                .and_then(|b| b.pq())
                .map(|b| &**b),
            out,
            len,
        )
    }

    fn block_state(&self, root: &[u8; 32], out: &mut [u8], len: &mut u64) -> u32 {
        write_ssz(
            self.store
                .block_states
                .get(&Root::from(*root))
                .and_then(|s| s.pq())
                .map(|s| &**s),
            out,
            len,
        )
    }

    fn payload(&self, root: &[u8; 32], out: &mut [u8], len: &mut u64) -> u32 {
        write_ssz(
            self.store
                .payloads
                .get(&Root::from(*root))
                .and_then(|p| p.pq())
                .map(|p| &**p),
            out,
            len,
        )
    }

    fn prune(&mut self) -> u32 {
        let store = &mut self.store;
        let finalized = store.finalized_checkpoint.clone();
        let Some(finalized_slot) = store.blocks.get(&finalized.root).map(|block| block.slot())
        else {
            return FC_UNKNOWN;
        };
        // Keep the finalized block and every block that descends from it.
        let keep: std::collections::BTreeSet<Root> = store
            .blocks
            .keys()
            .filter(|root| {
                let node = ForkChoiceNode {
                    root: **root,
                    payload_status: 2,
                };
                store::get_ancestor(store, node, finalized_slot)
                    .is_ok_and(|ancestor| ancestor.root == finalized.root)
            })
            .copied()
            .collect();
        store.blocks.retain(|root, _| keep.contains(root));
        store.block_states.retain(|root, _| keep.contains(root));
        store.block_timeliness.retain(|root, _| keep.contains(root));
        store
            .unrealized_justifications
            .retain(|root, _| keep.contains(root));
        store.payloads.retain(|root, _| keep.contains(root));
        store
            .payload_timeliness_vote
            .retain(|root, _| keep.contains(root));
        store
            .payload_data_availability_vote
            .retain(|root, _| keep.contains(root));
        store
            .checkpoint_states
            .retain(|(epoch, root), _| *epoch >= finalized.epoch && keep.contains(root));
        store
            .latest_messages
            .retain(|_, message| keep.contains(&message.root));
        FC_OK
    }
}

// -------------------------------------------------------------------- differential testing

/// One call of [`ForkChoice`], with its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FcInput {
    Tick(u64),
    Block(Vec<u8>),
    Attestation {
        attestation: Vec<u8>,
        is_from_block: u32,
    },
    AttesterSlashing(Vec<u8>),
    ExecutionPayloadEnvelope {
        signed_envelope: Vec<u8>,
        column_sidecars: Vec<u8>,
        flags: u32,
    },
    PayloadAttestationMessage(Vec<u8>),
    Prune,
}

/// What a fork choice shows after an input: the code the call returned, and the head and
/// status that follow it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FcObservation {
    pub code: u32,
    pub head_code: u32,
    pub head: FcNode,
    pub status: FcStatus,
}

/// Apply `input` to `fork_choice` and observe it.
pub fn apply(fork_choice: &mut dyn ForkChoice, input: &FcInput) -> FcObservation {
    let code = match input {
        FcInput::Tick(time_ms) => fork_choice.on_tick(*time_ms),
        FcInput::Block(block) => fork_choice.on_block(block),
        FcInput::Attestation {
            attestation,
            is_from_block,
        } => fork_choice.on_attestation(attestation, *is_from_block),
        FcInput::AttesterSlashing(slashing) => fork_choice.on_attester_slashing(slashing),
        FcInput::ExecutionPayloadEnvelope {
            signed_envelope,
            column_sidecars,
            flags,
        } => fork_choice.on_execution_payload_envelope(signed_envelope, column_sidecars, *flags),
        FcInput::PayloadAttestationMessage(message) => {
            fork_choice.on_payload_attestation_message(message)
        }
        FcInput::Prune => fork_choice.prune(),
    };
    let mut observation = FcObservation {
        code,
        ..FcObservation::default()
    };
    observation.head_code = fork_choice.get_head(&mut observation.head);
    fork_choice.status(&mut observation.status);
    observation
}

/// The first input after which two fork choices differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FcDivergence {
    /// The index of the input in the sequence.
    pub step: usize,
    pub left: FcObservation,
    pub right: FcObservation,
}

/// Feed `inputs` to both fork choices, in order, and compare what each shows after every
/// input. Both must have been built from the same anchor.
pub fn differential(
    left: &mut dyn ForkChoice,
    right: &mut dyn ForkChoice,
    inputs: &[FcInput],
) -> Result<(), Box<FcDivergence>> {
    for (step, input) in inputs.iter().enumerate() {
        let (l, r) = (apply(left, input), apply(right, input));
        if l != r {
            return Err(Box::new(FcDivergence {
                step,
                left: l,
                right: r,
            }));
        }
    }
    Ok(())
}
