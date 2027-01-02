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

mod advanced;
pub mod aggregation;
pub mod block;
pub mod block_hash;
pub mod config;
pub mod das;
pub mod epoch;
pub mod fork_choice;
pub mod gossip;
pub mod helpers;
pub mod pq_registration;
pub mod preregistration;
mod proposers;
pub mod validator;
pub mod vrf;
pub mod woof;
pub mod xmss;

use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use libssz_types::{ProgressiveList, SszList, SszVector};
use verity_types::beacon::preset::PTC_SIZE_PQ;
use verity_types::{Slot, ValidatorIndex};

use helpers::Edit as _;
use proposers::EpochProposers;
use verity_types::beacon::{
    AggregationCommittees, BeaconState, BlsPubkey, BlsSignature, BuilderPendingPayment, Eth1Data,
    Fork, SignedBeaconBlock, SyncCommittee, XmssPubkey, XmssSignature,
};

pub use config::ChainConfig;
pub use fork_choice::{
    ExecutionEngine, ExecutionHead, Head, NoEngine, PayloadStatus, PayloadVerdict, Store,
    VerifiedEnvelope,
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

/// The signature operations the transition asks for: BLS, and from the PQ fork on
/// leanXMSS and the STARK over its signatures. Malformed input is `false` / `None`, never
/// an error: that is what the specification's `bls`, `xmss` and `stark` functions return
/// for it. The PQ operations default to refusing, which is right for a caller that will
/// never meet a PQ state.
pub trait Bls {
    /// `xmss_verify`.
    fn xmss_verify(
        &self,
        _pubkey: &XmssPubkey,
        _message: &[u8; 40],
        _signature: &XmssSignature,
    ) -> bool {
        false
    }
    /// `stark_verify_aggregates`.
    fn stark_verify_aggregates(
        &self,
        _statements: &[xmss::XmssAggregateStatement],
        _proof: &[u8],
    ) -> bool {
        false
    }
    /// `stark_prove_aggregates`: a proof of `signatures`, which holds the signatures for
    /// each of `statements` in order, and within a statement in the order of its public
    /// keys. The transition never calls it; a proposer does, for the attestations its
    /// block carries. `None` when no prover is at hand.
    fn stark_prove_aggregates(
        &self,
        _statements: &[xmss::XmssAggregateStatement],
        _signatures: &[Vec<XmssSignature>],
    ) -> Option<Vec<u8>> {
        None
    }
    /// `stark_merge_proofs`: one proof of what `proofs` prove — each with the statement
    /// it proves — and, proved with them, of `signatures` for `statements` as
    /// [`Self::stark_prove_aggregates`] takes them. The specification merges proofs
    /// only; the signatures are the committees no network aggregate covered as well as
    /// the votes this node heard. `None` when no prover is at hand.
    fn stark_merge_proofs(
        &self,
        _proofs: &[(xmss::XmssAggregateStatement, Vec<u8>)],
        _statements: &[xmss::XmssAggregateStatement],
        _signatures: &[Vec<XmssSignature>],
    ) -> Option<Vec<u8>> {
        None
    }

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
        if state.slot.0.is_multiple_of(helpers::SLOTS_PER_EPOCH)
            && helpers::current_epoch(state) == config.pq_fork_epoch
            && !state.is_pq()
        {
            upgrade_to_pq(config, state)?;
        }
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
    process_slots(config, bls, state, signed_block.message.slot)?;
    apply_block(config, bls, state, signed_block)
}

/// What the state a block's parent leaves says of who signed the block, before that state is
/// taken to the block's slot: that work is not done for a block anybody may have made.
///
/// The slot's proposer must have signed it. Further ahead than the parent's lookahead reaches
/// its proposer is not known yet, and any validator of the parent's state will do: one that
/// came later could not be active yet, which takes a finalized epoch and so blocks. Across the
/// upgrade to a fork nothing is checked here. The transition checks it all again.
///
/// # Errors
///
/// [`Invalid`] when the block is not the proposer's.
pub(super) fn check_proposer(
    config: &ChainConfig,
    bls: &impl Bls,
    parent: &BeaconState,
    signed_block: &SignedBeaconBlock,
) -> Result<(), Invalid> {
    let block = &signed_block.message;
    if config.upgrades_by(parent, helpers::epoch_at(block.slot)) {
        return Ok(());
    }
    let expected = validator::proposer_at(parent, block.slot);
    ensure!(
        expected.is_none_or(|proposer| proposer == block.proposer_index.0),
        "the block's proposer is not the slot's proposer"
    );
    verify_block_signature(bls, parent, signed_block)
}

/// [`check_proposer`] with the proposers of the block's epoch, which were read from a later
/// state than the parent's.
fn check_known_proposer(
    bls: &impl Bls,
    proposers: &EpochProposers,
    signed_block: &SignedBeaconBlock,
) -> Result<(), Invalid> {
    let (block, signing) = (&signed_block.message, proposers.signing());
    ensure!(
        proposers.at(block.slot) == block.proposer_index.0,
        "the block's proposer is not the slot's proposer"
    );
    let epoch = helpers::epoch_at(block.slot);
    let root = signing.root(helpers::DOMAIN_BEACON_PROPOSER, epoch, block);
    ensure!(
        proposers.is_signed(
            bls,
            block.slot,
            &root,
            &signed_block.signature,
            signed_block.xmss_signature.as_ref()
        ),
        "the proposer's block signature is invalid"
    );
    Ok(())
}

/// `verify_block_signature`.
fn verify_block_signature(
    bls: &impl Bls,
    state: &BeaconState,
    signed_block: &SignedBeaconBlock,
) -> Result<(), Invalid> {
    let block = &signed_block.message;
    let proposer = helpers::validator(state, block.proposer_index.0)?;
    let domain = helpers::domain(
        state,
        helpers::DOMAIN_BEACON_PROPOSER,
        helpers::epoch_at(block.slot),
    );
    ensure!(
        xmss::verify(
            bls,
            state,
            &proposer.pubkey,
            &helpers::signing_root(block, domain),
            &signed_block.signature,
            signed_block.xmss_signature.as_ref()
        ),
        "the proposer's block signature is invalid"
    );
    Ok(())
}

/// [`state_transition`] from a state that is at the block's slot already.
fn apply_block(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &mut BeaconState,
    signed_block: &SignedBeaconBlock,
) -> Result<(), Invalid> {
    verify_block_signature(bls, state, signed_block)?;
    let block = &signed_block.message;
    block::process_block(config, bls, state, block)?;
    ensure!(
        block.state_root == state.hash_tree_root(&Sha2Hasher),
        "the block's state root is not the post-state's"
    );
    Ok(())
}

/// `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY`.
pub const UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: u64 = 1 << 14;

/// `upgrade_to_pq`: the irregular state change at the first slot of `PQ_FORK_EPOCH`.
///
/// Every validator and builder gets an XMSS key: the one it registered in Heze, or one
/// derived from its BLS key — which nobody can sign with, so it is exited. A registration
/// of such a derived key is ignored, or two validators could share a key. The sync
/// committees and the registrations leave the state, the PTCs keep their first
/// `PTC_SIZE_PQ` members, and the aggregation committees arrive; their presence is what
/// makes the state a PQ one from here on.
pub fn upgrade_to_pq(config: &ChainConfig, state: &mut BeaconState) -> Result<(), Invalid> {
    let epoch = helpers::current_epoch(state);

    // `get_validator_pq_registrations`, `get_builder_pq_registrations`.
    let legacy_validators: Vec<BlsPubkey> = state
        .validators
        .iter()
        .map(|validator| xmss::legacy_pubkey(&validator.pubkey))
        .collect();
    let legacy_builders: Vec<BlsPubkey> = state
        .builders
        .iter()
        .map(|builder| xmss::legacy_pubkey(&builder.pubkey))
        .collect();
    let key_of = |pq_data: &[u8]| {
        let mut key = [0; 48];
        key[8..].copy_from_slice(&pq_data[..40]);
        key
    };
    let validator_registrations: Vec<_> = state
        .validator_pq_registrations
        .take()
        .map(ProgressiveList::into_inner)
        .unwrap_or_default()
        .into_iter()
        // Heze at v1.7.0 also records consolidations here: zero material and another
        // validator as the target. The specification read for this fork has no such
        // registration and gives it no meaning, and its zero key cannot be a validator's,
        // so its validator is unregistered.
        .filter(|registration| registration.target_index == registration.validator_index)
        .filter(|registration| !legacy_validators.contains(&key_of(&registration.pq_data)))
        .collect();
    let builder_registrations: Vec<_> = state
        .builder_pq_registrations
        .take()
        .map(ProgressiveList::into_inner)
        .unwrap_or_default()
        .into_iter()
        .filter(|registration| !legacy_builders.contains(&key_of(&registration.pq_data)))
        .collect();
    let registered_builder = |pubkey: &BlsPubkey| {
        builder_registrations
            .iter()
            .find(|registration| registration.builder_pubkey == *pubkey)
    };

    // `compute_builder_pending_withdrawals`, `compute_builder_pending_payments`: what an
    // unregistered builder is owed is settled now, if it reached the quorum.
    let quorum = epoch::builder_payment_quorum_threshold(state);
    let mut payments = state.builder_pending_payments.to_vec();
    for payment in &mut payments {
        if payment.withdrawal.amount == 0 {
            continue;
        }
        let builder = state
            .builders
            .get(helpers::at(payment.withdrawal.builder_index))
            .ok_or(Invalid("a pending payment names a builder out of range"))?;
        if registered_builder(&builder.pubkey).is_none() {
            if payment.weight >= quorum {
                state.builder_pending_withdrawals.push(payment.withdrawal);
            }
            *payment = BuilderPendingPayment::default();
        }
    }
    state.builder_pending_payments = SszVector::try_from(payments)
        .map_err(|_| Invalid("the builder pending payments have the wrong size"))?;

    // `compute_validators`, and `compute_pending_deposits` for the keys it replaces.
    let old_pubkeys: Vec<BlsPubkey> = state
        .validators
        .iter()
        .map(|validator| validator.pubkey)
        .collect();
    state.validators.edit(|validators| {
        for (index, validator) in validators.iter_mut().enumerate() {
            let registration = validator_registrations
                .iter()
                .find(|registration| registration.validator_index.0 == index as u64);
            if let Some(registration) = registration {
                validator.pubkey = key_of(&registration.pq_data);
                validator
                    .vrf_root
                    .copy_from_slice(&registration.pq_data[40..]);
            } else {
                validator.vrf_root = vrf::legacy_vrf_root(&validator.pubkey);
                validator.pubkey = xmss::legacy_pubkey(&validator.pubkey);
                validator.exit_epoch = validator.exit_epoch.min(epoch);
                if !validator.slashed {
                    validator.withdrawable_epoch = validator
                        .withdrawable_epoch
                        .min(epoch + UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY);
                }
            }
        }
    });
    let new_pubkeys: Vec<BlsPubkey> = state
        .validators
        .iter()
        .map(|validator| validator.pubkey)
        .collect();
    state.pending_deposits.edit(|deposits| {
        for deposit in deposits {
            if let Some(index) = old_pubkeys.iter().position(|key| *key == deposit.pubkey) {
                deposit.pubkey = new_pubkeys[index];
            }
        }
    });

    // `compute_builders`.
    state.builders.edit(|builders| {
        for builder in builders {
            if let Some(registration) = registered_builder(&builder.pubkey) {
                builder.pubkey = key_of(&registration.pq_data);
            } else {
                builder.pubkey = xmss::legacy_pubkey(&builder.pubkey);
                builder.withdrawable_epoch = builder.withdrawable_epoch.min(epoch);
            }
        }
    });

    state.fork = Fork {
        previous_version: state.fork.current_version,
        current_version: config.pq_fork_version,
        epoch,
    };
    state.current_sync_committee = SyncCommittee::empty();
    state.next_sync_committee = SyncCommittee::empty();
    // Each PTC keeps its first `PTC_SIZE_PQ` members, which are the ones `compute_ptc`
    // selects for the smaller committee; the rest of the container's vector is unused.
    state.ptc_window.edit(|window| {
        for ptc in window {
            ptc.edit(|members| members[PTC_SIZE_PQ..].fill(ValidatorIndex(0)));
        }
    });
    state.validator_preregistrations = Some(ProgressiveList::new());
    state.builder_preregistrations = Some(ProgressiveList::new());

    // `initialize_aggregation_committee_window`: an empty previous epoch, then the
    // current epoch and the lookahead. The committees are PQ's, so the state must
    // already say it is a PQ one when they are counted.
    let empty: Vec<AggregationCommittees> =
        vec![
            ProgressiveList::new();
            helpers::at(helpers::SLOTS_PER_EPOCH * (helpers::MIN_SEED_LOOKAHEAD + 2))
        ];
    state.aggregation_committee_window = SszVector::try_from(empty).ok();
    let mut window: Vec<AggregationCommittees> =
        vec![ProgressiveList::new(); helpers::at(helpers::SLOTS_PER_EPOCH)];
    for epoch in epoch..=epoch + helpers::MIN_SEED_LOOKAHEAD {
        window.extend(aggregation::epoch_aggregation_committees(
            config, state, epoch,
        )?);
    }
    state.aggregation_committee_window = Some(
        SszVector::try_from(window)
            .map_err(|_| Invalid("the aggregation committee window has the wrong size"))?,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use verity_types::beacon::{BuilderPendingWithdrawal, PendingDeposit, ValidatorPqRegistration};

    use super::fork_choice::tests::state;
    use super::*;

    fn registration(validator: u64, target: u64, pq_data: [u8; 80]) -> ValidatorPqRegistration {
        ValidatorPqRegistration {
            validator_index: ValidatorIndex(validator),
            pq_data,
            target_index: ValidatorIndex(target),
            sweep_threshold: 0,
            slot: Slot(0),
        }
    }

    /// A Heze state at the first slot of epoch 2 with four validators of distinct keys:
    /// 0 registered for itself, 1 not registered, 2 registered with the key derived from
    /// validator 1's BLS key, 3 registered as a consolidation into 0.
    fn heze_state() -> BeaconState {
        let mut state = state(4);
        state.slot = Slot(2 * helpers::SLOTS_PER_EPOCH);
        state.validators.edit(|validators| {
            for (index, validator) in validators.iter_mut().enumerate() {
                validator.pubkey = [index as u8 + 1; 48];
            }
        });
        upgrade_to_heze(&ChainConfig::default(), &mut state);
        let mut derived = [7; 80];
        derived[..40].copy_from_slice(&xmss::legacy_pubkey(&[2; 48])[8..]);
        state.validator_pq_registrations = Some(ProgressiveList::from(vec![
            registration(0, 0, [5; 80]),
            registration(2, 2, derived),
            registration(3, 0, [0; 80]),
        ]));
        state
    }

    #[test]
    fn should_give_a_registered_validator_its_key_when_the_state_is_upgraded() {
        let mut state = heze_state();
        upgrade_to_pq(&ChainConfig::default(), &mut state).expect("the upgrade applies");

        assert!(state.is_pq());
        assert_eq!(state.fork.current_version, [0xe0, 0, 0, 0]);
        assert_eq!(state.fork.epoch, 2);
        assert!(state.validator_pq_registrations.is_none());
        assert!(state.builder_pq_registrations.is_none());

        let registered = &state.validators[0];
        assert_eq!(registered.pubkey[..8], [0; 8]);
        assert_eq!(registered.pubkey[8..], [5; 40]);
        assert_eq!(registered.vrf_root, [5; 40]);
        assert_eq!(registered.exit_epoch, u64::MAX);
        assert_eq!(registered.withdrawable_epoch, u64::MAX);
    }

    #[test]
    fn should_exit_a_validator_when_it_has_no_registration_of_its_own() {
        let mut state = heze_state();
        upgrade_to_pq(&ChainConfig::default(), &mut state).expect("the upgrade applies");

        // Not registered, registered with a key anyone can derive, and registered only
        // as the source of a consolidation.
        for index in 1..4 {
            let validator = &state.validators[index];
            let bls = [index as u8 + 1; 48];
            assert_eq!(validator.pubkey, xmss::legacy_pubkey(&bls), "{index}");
            assert_eq!(validator.vrf_root, vrf::legacy_vrf_root(&bls), "{index}");
            assert_eq!(validator.exit_epoch, 2, "{index}");
            assert_eq!(
                validator.withdrawable_epoch,
                2 + UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY,
                "{index}"
            );
        }
    }

    #[test]
    fn should_keep_a_slashed_validators_withdrawable_epoch_when_it_is_unregistered() {
        let mut state = heze_state();
        state.validators.edit(|validators| {
            validators[1].slashed = true;
            validators[1].exit_epoch = 1;
            validators[1].withdrawable_epoch = 1 << 20;
        });
        upgrade_to_pq(&ChainConfig::default(), &mut state).expect("the upgrade applies");

        assert_eq!(state.validators[1].exit_epoch, 1);
        assert_eq!(state.validators[1].withdrawable_epoch, 1 << 20);
    }

    #[test]
    fn should_rename_a_pending_deposit_only_when_its_validator_exists() {
        let mut state = heze_state();
        let deposit = |pubkey| PendingDeposit {
            pubkey,
            withdrawal_credentials: [0; 32],
            amount: 1,
            signature: [0; 96],
            slot: Slot(0),
        };
        state.pending_deposits.push(deposit([1; 48]));
        state.pending_deposits.push(deposit([9; 48]));
        upgrade_to_pq(&ChainConfig::default(), &mut state).expect("the upgrade applies");

        assert_eq!(state.pending_deposits[0].pubkey, state.validators[0].pubkey);
        assert_eq!(state.pending_deposits[1].pubkey, [9; 48]);
    }

    #[test]
    fn should_settle_an_unregistered_builders_payment_only_when_it_reached_the_quorum() {
        let mut state = heze_state();
        state.builders.push(verity_types::beacon::Builder {
            pubkey: [0xb0; 48],
            version: 0,
            execution_address: [0; 20],
            balance: 0,
            deposit_epoch: 0,
            withdrawable_epoch: u64::MAX,
        });
        let quorum = epoch::builder_payment_quorum_threshold(&state);
        let payment = |weight, amount| BuilderPendingPayment {
            weight,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient: [0; 20],
                amount,
                builder_index: 0,
            },
            ..Default::default()
        };
        state.builder_pending_payments.edit(|payments| {
            payments[0] = payment(quorum, 11);
            payments[1] = payment(quorum - 1, 12);
        });
        upgrade_to_pq(&ChainConfig::default(), &mut state).expect("the upgrade applies");

        let owed: Vec<u64> = state
            .builder_pending_withdrawals
            .iter()
            .map(|withdrawal| withdrawal.amount)
            .collect();
        assert_eq!(owed, [11]);
        assert!(
            state
                .builder_pending_payments
                .iter()
                .all(|payment| payment.withdrawal.amount == 0)
        );
        // The builder itself is unregistered: withdrawable at once.
        assert_eq!(state.builders[0].withdrawable_epoch, 2);
        assert_eq!(state.builders[0].pubkey, xmss::legacy_pubkey(&[0xb0; 48]));
    }

    #[test]
    fn should_start_the_aggregation_window_with_an_empty_previous_epoch() {
        let mut state = heze_state();
        upgrade_to_pq(&ChainConfig::default(), &mut state).expect("the upgrade applies");

        let window = state
            .aggregation_committee_window
            .as_ref()
            .expect("a PQ state has the window");
        let epoch = helpers::at(helpers::SLOTS_PER_EPOCH);
        assert!(window[..epoch].iter().all(|slot| slot.is_empty()));
        // One committee a slot from there on, whether or not anyone is left in it.
        assert!(window[epoch..].iter().all(|slot| slot.len() == 1));
        // Each PTC keeps its first `PTC_SIZE_PQ` members.
        assert!(
            state
                .ptc_window
                .iter()
                .all(|ptc| ptc[PTC_SIZE_PQ..].iter().all(|member| member.0 == 0))
        );
    }
}
