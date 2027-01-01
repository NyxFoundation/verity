//! The beacon chain from Gloas on: state transition and fork choice over `verity_types::beacon`.
//!
//! # What this is
//!
//! A transcription of `ethereum/consensus-specs` at tag `v1.7.0` — the Gloas
//! `beacon-chain.md` and `fork-choice.md`, and the functions they inherit unchanged from
//! phase0 through Fulu — as pure functions over the container shapes. Like the lean
//! transition beside it, nothing here reads a clock, a socket, or a database. Where this
//! text and the specification disagree, the specification wins.
//!
//! # Heze
//!
//! Heze (`specs/heze/` of the same tag) is this same transition with three differences,
//! each beside the Gloas code it changes and switched on the state being a Heze one
//! (`BeaconState::is_heze`): no eth1 data or deposits in a block (EIP-8015), no new
//! validator with BLS withdrawal credentials (EIP-8365), and the registration of
//! post-quantum material ([`pq_registration`], EIP-8483). [`process_slots`] performs the
//! upgrade itself ([`upgrade_to_heze`]) at the first slot of `HEZE_FORK_EPOCH`. Fork
//! choice and gossip validation are unchanged.
//!
//! # Izar
//!
//! Izar (`specs/izar/` at tag `v1.7.5`, `docs/design/izar.md`) is switched the same way, on
//! `BeaconState::is_izar`: leanXMSS signatures asked of [`Bls::xmss_verify`], a RANDAO
//! reveal that is a VRF proof, an attesting set per epoch in place of every active
//! validator, no sync committee, and no voluntary exit in a block (a validator leaves by a
//! withdrawal request). `upgrade_to_izar` is not transcribed: [`process_slots`] refuses to cross
//! `IZAR_FORK_EPOCH` with a state of an earlier fork.
//!
//! # Signatures are a capability, not a dependency
//!
//! The beacon transition cannot verify first and transition after, the way the lean one
//! does: a deposit with a bad signature is *skipped*, not rejected, so the answer steers the
//! state. The transition therefore takes a [`Bls`] and asks it. `verity-chain` still links no
//! cryptography; the node passes `verity-crypto`'s implementation in.
//!
//! # Execution is a capability too
//!
//! `verify_execution_payload_envelope` checks everything a consensus client can check by
//! itself; whether the payload *executes* is asked of an [`ExecutionEngine`], passed in as
//! [`Bls`] is. A payload the engine could not judge is admitted optimistically, and the
//! store says which heads rest on one — those may be followed and must not be voted for.
//!
//! # Validator duties
//!
//! [`validator`] derives what a validator signs — attestations, aggregates, sync-committee
//! messages and contributions, PTC votes, proposer preferences, blocks and their payload
//! envelopes — from the store, and holds the pool a proposer fills its block from. It signs
//! nothing: keys stay with the caller.
//!
//! # Gossip and data availability
//!
//! [`gossip`] is the specification's gossip validation, joined to the handlers above: its
//! verdict is whether a message may be passed on. [`das`] is which data columns a node
//! keeps, what a sidecar must satisfy — the KZG check is a third capability, [`das::Kzg`]
//! — and when a block's blob data counts as available. The store does not ask that last
//! question itself: the caller that holds the columns asks it before
//! `on_execution_payload_envelope`.
//!
//! # What is deliberately absent
//!
//! - **Scale.** A state is hashed whole each slot and one is kept per unfinalized block.
//!   That is exact and fits a devnet; a mainnet-sized registry needs tree caching and
//!   structural sharing, which arrive with the storage port.

pub mod block;
pub mod block_hash;
pub mod config;
pub mod das;
pub mod epoch;
pub mod fork_choice;
pub mod gossip;
pub mod helpers;
pub mod pq_registration;
pub mod validator;

use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use libssz_types::{ProgressiveList, SszList};
use verity_types::Slot;
use verity_types::beacon::{
    BeaconState, BlsPubkey, BlsSignature, Eth1Data, Fork, SignedBeaconBlock, XmssPubkey,
    XmssSignature,
};

pub use config::{ChainConfig, SWEEP_MAX_ATTESTATION_SIGNATURES_PER_BLOCK};
pub use fork_choice::{
    ExecutionEngine, ExecutionHead, Head, NoEngine, PayloadStatus, PayloadVerdict, Store,
};

/// Why a block, an envelope, or a message is invalid: the specification assertion that
/// failed, named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for Invalid {}

/// Returns `Err(Invalid(reason))` unless the condition holds: the specification's `assert`.
macro_rules! ensure {
    ($condition:expr, $reason:literal) => {
        if !$condition {
            return Err($crate::beacon::Invalid($reason));
        }
    };
}
pub(crate) use ensure;

/// The signature operations the transition asks for: BLS, and from Izar on leanXMSS.
/// Malformed input is `false` / `None`, never an error: that is what the specification's
/// `bls` and `xmss` functions return for it.
pub trait Bls {
    /// `xmss_verify` (`[New in Izar:EIP8530]`): whether `signature` is one of `message` by
    /// `pubkey`, at the leaf the signature carries.
    fn xmss_verify(
        &self,
        pubkey: &XmssPubkey,
        message: &[u8; 40],
        signature: &XmssSignature,
    ) -> bool;
    /// `bls.Verify`.
    fn verify(&self, pubkey: &BlsPubkey, message: &[u8; 32], signature: &BlsSignature) -> bool;
    /// `bls.FastAggregateVerify`.
    fn fast_aggregate_verify(
        &self,
        pubkeys: &[BlsPubkey],
        message: &[u8; 32],
        signature: &BlsSignature,
    ) -> bool;
    /// `eth_aggregate_pubkeys`.
    fn aggregate_pubkeys(&self, pubkeys: &[BlsPubkey]) -> Option<BlsPubkey>;
    /// `bls.Aggregate`. The transition never calls it; a proposer does, to fold the votes
    /// it has seen into the aggregates its block carries.
    fn aggregate_signatures(&self, signatures: &[BlsSignature]) -> Option<BlsSignature>;
}

/// `process_slots`: advances `state` through empty slots up to `slot`, running the epoch
/// transition at each boundary crossed.
///
/// # Errors
///
/// [`Invalid`] when `slot` is not ahead of the state, or an epoch transition fails.
pub fn process_slots(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    slot: Slot,
) -> Result<(), Invalid> {
    ensure!(
        state.slot < slot,
        "process_slots: the slot is not ahead of the state"
    );
    while state.slot < slot {
        epoch::process_slot(state);
        if (state.slot.0 + 1).is_multiple_of(helpers::SLOTS_PER_EPOCH) {
            epoch::process_epoch(config, bls, state)?;
        }
        state.slot = Slot(state.slot.0 + 1);
        if state.slot.0.is_multiple_of(helpers::SLOTS_PER_EPOCH)
            && helpers::current_epoch(state) == config.heze_fork_epoch
            && !state.is_heze()
        {
            upgrade_to_heze(config, state);
        }
        // `upgrade_to_izar` re-keys the whole registry and is not transcribed: a chain is
        // joined at an Izar state. Crossing the fork is refused, not done wrongly.
        ensure!(
            state.is_izar() || helpers::current_epoch(state) < config.izar_fork_epoch,
            "process_slots: the upgrade to Izar is not implemented"
        );
    }
    Ok(())
}

/// `upgrade_to_heze`: the irregular state change at the first slot of `HEZE_FORK_EPOCH`.
///
/// The eth1 fields leave the state (EIP-8015) — here they return to their defaults, which
/// is what a Heze value holds in them (`verity_types::beacon`'s layouts) — and the two
/// lists of registrations arrive, empty (EIP-8483). Those lists are what makes the state
/// a Heze one from here on. The latest bid is kept as it is: what it committed to is the
/// Gloas `ExecutionRequests`, which `process_parent_execution_payload` allows for.
pub fn upgrade_to_heze(config: &ChainConfig, state: &mut BeaconState) {
    state.fork = Fork {
        previous_version: state.fork.current_version,
        current_version: config.heze_fork_version,
        epoch: helpers::current_epoch(state),
    };
    state.eth1_data = Eth1Data::default();
    state.eth1_data_votes = SszList::new();
    state.eth1_deposit_index = 0;
    state.deposit_requests_start_index = 0;
    state.validator_pq_registrations = Some(ProgressiveList::new());
    state.builder_pq_registrations = Some(ProgressiveList::new());
}

/// `state_transition` with `validate_result = True`: slots, the proposer's signature, the
/// block, and the state root the block commits to.
///
/// # Errors
///
/// [`Invalid`] naming the first assertion that failed. `state` is then partly advanced and
/// must be discarded; callers transition a copy.
pub fn state_transition(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    signed_block: &SignedBeaconBlock,
) -> Result<(), Invalid> {
    let block = &signed_block.message;
    process_slots(config, bls, state, block.slot)?;

    let proposer = helpers::validator(state, block.proposer_index.0)?;
    let domain = helpers::domain(
        state,
        helpers::DOMAIN_BEACON_PROPOSER,
        helpers::epoch_at(block.slot),
    );
    ensure!(
        helpers::is_valid_signature(
            bls,
            state,
            &proposer.pubkey,
            block,
            domain,
            &signed_block.signature,
            signed_block.xmss_signature.as_ref(),
        ),
        "the proposer's block signature is invalid"
    );

    block::process_block(config, bls, state, block)?;
    ensure!(
        block.state_root == state.hash_tree_root(&Sha2Hasher),
        "the block's state root is not the post-state's"
    );
    Ok(())
}
