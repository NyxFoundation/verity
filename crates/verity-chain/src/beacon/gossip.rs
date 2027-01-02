//! Gossip validation: what must hold before a message heard on a topic is passed on.
//!
//! Transcribed from the `validate_*_gossip` functions of `ethereum/consensus-specs` at
//! `v1.7.0` — `specs/gloas/p2p-interface.md`, and `specs/altair/p2p-interface.md`
//! for the two sync-committee topics. Each function here is one topic's validation
//! *together with* the handler the message is for: the vote is counted and pooled, the
//! preferences and the bid are remembered. `Ok` means the message may be forwarded.
//!
//! # One verdict, not two
//!
//! The specification separates `IGNORE` from `REJECT`; the difference is whether the
//! forwarding peer is scored down. This node scores no peer, so the two collapse: an
//! [`Invalid`] is "do not forward", whichever it was. [`SEEN`] and [`UNJUDGED`] are the two
//! refusals a caller may want to tell from a fault, and are named for that.
//!
//! # What is counted before it is validated for relay
//!
//! An aggregate's votes are valid votes whoever aggregated them, so they reach fork choice
//! and the pool as soon as *their* signature verifies; the aggregator's selection proof
//! and outer signature are checked after, and decide only whether the message goes on.
//!
//! # State
//!
//! An attestation's committees and keys are read from its target's state
//! ([`Store::target_state`]), which is what fork choice counts the vote by, where the
//! specification's gossip rules read the head's. The two agree whenever the target and
//! the head share a shuffling. A sync-committee message or contribution is read from the
//! head's, as the specification has it: the block it signs need not be held.
//!
//! Blocks and PTC messages are validated by the fork-choice handlers themselves — a block
//! is relayed once its whole transition held — and only their first-seen rules live here
//! ([`Seen::first_block`], [`Seen::first_ptc_vote`]). A payload envelope is held to its
//! block by the store, after the rules the store does not know
//! ([`verify_execution_payload_envelope`]): how much the payload carries, and that the block
//! hash it names is its own. It is relayed then; its import waits for its data and the
//! engine.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use libssz_types::SszBitvector;
use verity_types::beacon::{
    AggregateHeader, AttesterSlashing, BeaconState, BlsPubkey, Epoch, ProposerPreferences,
    ProposerSlashing, SignedAggregateAndProof, SignedAggregateHeader, SignedContributionAndProof,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    SingleAttestation, SyncAggregatorSelectionData, SyncCommitteeContribution,
    SyncCommitteeMessage, XmssSignature,
};
use verity_types::{Bytes32, Slot};

use super::block::{attesting_indices, process_attester_slashing, process_proposer_slashing};
use super::block_hash::execution_block_hash;
use super::fork_choice::{UNKNOWN_BLOCK, VerifiedEnvelope};
use super::helpers::{self, Committees, MIN_SEED_LOOKAHEAD, SLOTS_PER_EPOCH, at};
use super::validator::{
    AttesterDuty, Pool, SYNC_COMMITTEE_SUBNET_COUNT, SYNC_SUBCOMMITTEE_SIZE, Signing,
    attestation_subnet, is_aggregator, is_sync_committee_aggregator, proposer_at, single_vote,
    sync_committee_at, verify_contribution,
};
use super::{Bls, ChainConfig, Invalid, Store, aggregation, ensure, woof, xmss};

/// The message, or one that supersedes it, was already seen: nothing is wrong with it.
pub const SEEN: Invalid = Invalid("already seen");
/// A payload — or a vote that it is present — was taken, but no execution engine has
/// judged the payload valid, so it is not vouched for to others.
pub const UNJUDGED: Invalid = Invalid("the payload has not been judged by an engine");

/// `ETH_TO_GWEI`.
const ETH_TO_GWEI: u64 = 1_000_000_000;
/// `MIN_TRANSACTION_GAS`: no transaction uses less, so a gas limit bounds how many
/// transactions a payload can hold.
const MIN_TRANSACTION_GAS: u64 = 4096;
/// How long a first-seen record is kept, in slots: an attestation is gossiped for two
/// epochs at most, and nothing else for longer.
const RETENTION: u64 = 2 * SLOTS_PER_EPOCH;

/// `Seen`: what the first-seen rules remember, and the two things bids are checked
/// against — the proposers' preferences and the best bid so far.
#[derive(Debug, Default)]
pub struct Seen {
    proposers: HashSet<(Slot, u64)>,
    /// The proposers a valid slashing was seen for.
    slashed_proposers: HashSet<u64>,
    /// The attesters a valid slashing was seen for.
    slashed_attesters: HashSet<u64>,
    aggregators: HashSet<(Epoch, u64)>,
    attesters: HashSet<(Epoch, u64)>,
    sync_messages: HashSet<(Slot, u64, u8)>,
    sync_aggregators: HashSet<(Slot, u64, u64)>,
    ptc_voters: HashSet<(Slot, u64)>,
    /// By the payload's slot, its block and its builder.
    envelopes: HashSet<(Slot, Bytes32, u64)>,
    preferences: HashMap<(Slot, Bytes32), ProposerPreferences>,
    /// What preferences are judged by, by the epoch proposed in and its shuffling's
    /// dependent block. Finding it crosses an epoch, and every proposer of the epoch — or
    /// anyone who claims to be one — speaks for the same.
    proposing: HashMap<(Epoch, Bytes32), EpochProposers>,
    bid_counts: HashMap<(Slot, Bytes32, Bytes32, u64), u64>,
    /// The highest-value valid bid per slot, parent execution block and parent block.
    bids: HashMap<(Slot, Bytes32, Bytes32), SignedExecutionPayloadBid>,
}

/// The proposers of one epoch on one chain, and what their messages are signed under.
#[derive(Debug)]
struct EpochProposers {
    signing: Signing,
    pq: bool,
    /// Each slot's proposer and its key.
    by_slot: Vec<(u64, BlsPubkey)>,
}

impl EpochProposers {
    /// Those of `epoch` in `state`, whose lookahead reaches it.
    fn of(state: &BeaconState, epoch: Epoch) -> Result<Self, Invalid> {
        let first = helpers::start_slot(epoch).0;
        let by_slot = (first..first + SLOTS_PER_EPOCH)
            .map(|slot| {
                let proposer = proposer_at(state, Slot(slot))
                    .ok_or(Invalid("the slot is past the proposer lookahead"))?;
                Ok((proposer, helpers::validator(state, proposer)?.pubkey))
            })
            .collect::<Result<_, Invalid>>()?;
        Ok(Self {
            signing: Signing::of(state),
            pq: state.is_pq(),
            by_slot,
        })
    }
}

impl Seen {
    /// Records a valid block of `proposer` at `slot`; `false` when one was recorded
    /// before, which is the second of an equivocation and is not forwarded.
    pub fn first_block(&mut self, slot: Slot, proposer: u64) -> bool {
        self.proposers.insert((slot, proposer))
    }

    /// Whether a valid block of `proposer` at `slot` was recorded.
    #[must_use]
    pub fn has_block(&self, slot: Slot, proposer: u64) -> bool {
        self.proposers.contains(&(slot, proposer))
    }

    /// Records a valid PTC message of `validator` for `slot`; `false` for a second one.
    pub fn first_ptc_vote(&mut self, slot: Slot, validator: u64) -> bool {
        self.ptc_voters.insert((slot, validator))
    }

    /// Whether a valid PTC message of `validator` for `slot` was recorded.
    #[must_use]
    pub fn has_ptc_vote(&self, slot: Slot, validator: u64) -> bool {
        self.ptc_voters.contains(&(slot, validator))
    }

    /// The best bid heard for a block at `slot` on `parent_root` whose payload builds on
    /// `parent_block_hash`: what a proposer weighs against its own payload.
    #[must_use]
    pub fn bid(
        &self,
        slot: Slot,
        parent_root: &Bytes32,
        parent_block_hash: &Bytes32,
    ) -> Option<&SignedExecutionPayloadBid> {
        self.bids.get(&(slot, *parent_block_hash, *parent_root))
    }

    /// Forgets what no message still on the wire can collide with.
    pub fn prune(&mut self, current_slot: Slot) {
        let slot_kept = |slot: &Slot| slot.0 + RETENTION >= current_slot.0;
        let epoch_kept = |epoch: &Epoch| epoch + 2 >= helpers::epoch_at(current_slot);
        self.proposers.retain(|(slot, _)| slot_kept(slot));
        self.aggregators.retain(|(epoch, _)| epoch_kept(epoch));
        self.attesters.retain(|(epoch, _)| epoch_kept(epoch));
        self.sync_messages.retain(|(slot, _, _)| slot_kept(slot));
        self.sync_aggregators.retain(|(slot, _, _)| slot_kept(slot));
        self.ptc_voters.retain(|(slot, _)| slot_kept(slot));
        self.envelopes.retain(|(slot, _, _)| slot_kept(slot));
        // Preferences and bids are for slots still to come.
        self.preferences
            .retain(|(slot, _), _| *slot >= current_slot);
        self.proposing
            .retain(|(epoch, _), _| *epoch >= helpers::epoch_at(current_slot));
        self.bid_counts
            .retain(|(slot, _, _, _), _| *slot >= current_slot);
        self.bids.retain(|(slot, _, _), _| *slot >= current_slot);
    }
}

/// `verify_attestation_payload_status`, the part fork choice does not ask: a vote that the
/// payload is present is passed on only once an engine judged that payload valid.
fn payload_vote_is_judged(store: &Store, index: u64, block_root: &Bytes32) -> Result<(), Invalid> {
    if index == 1 && !store.is_payload_judged(block_root) {
        return Err(UNJUDGED);
    }
    Ok(())
}

/// `validate_beacon_aggregate_and_proof_gossip`, with `on_attestation` for its aggregate.
///
/// # Errors
///
/// [`SEEN`], or the [`Invalid`] naming the check that failed.
pub fn on_aggregate_and_proof(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    pool: &mut Pool,
    seen: &mut Seen,
    signed: &SignedAggregateAndProof,
) -> Result<(), Invalid> {
    let message = &signed.message;
    let aggregate = &message.aggregate;
    let data = &aggregate.data;
    let aggregator = message.aggregator_index.0;
    let mut named = (0..helpers::MAX_COMMITTEES_PER_SLOT)
        .filter(|index| aggregate.committee_bits.get(at(*index)) == Some(true));
    let (Some(committee_index), None) = (named.next(), named.next()) else {
        return Err(Invalid("the aggregate does not name exactly one committee"));
    };
    // [Modified in PQ:EIP8530] Against each aggregate seen on its own, not their union.
    let covered = if message.is_pq() {
        pool.has_superset(aggregate, committee_index)
    } else {
        pool.covers(aggregate, committee_index)
    };
    if covered || seen.aggregators.contains(&(data.target.epoch, aggregator)) {
        return Err(SEEN);
    }

    // [Modified in PQ:EIP8530] The aggregator is one of the committee's aggregation
    // committee and signs with leanXMSS, and a STARK proves the voters' signatures.
    // [Modified in PQ:EIP8529] What it signs is the header: the proof's chunks, by root.
    if store.target_state(config, bls, data)?.is_pq() {
        let state = store.target_state(config, bls, data)?;
        let committees = Committees::new(config, state, data.target.epoch);
        verify_aggregator(
            bls,
            state,
            committee_index,
            &woof::header(message)
                .map_err(|_| Invalid("the proof chunks could not be computed"))?,
            signed.xmss_signature.as_ref(),
        )?;
        let proof = message
            .proof
            .as_ref()
            .filter(|proof| {
                bls.stark_verify_aggregates(
                    &xmss::attestation_statements(state, &committees, aggregate),
                    proof,
                )
            })
            .ok_or(Invalid("the aggregate's proof is invalid"))?;
        store.on_attestation(config, bls, aggregate)?;
        pool.insert_aggregate(aggregate, committee_index, proof);
        payload_vote_is_judged(store, data.index, &data.beacon_block_root)?;
        seen.aggregators.insert((data.target.epoch, aggregator));
        return Ok(());
    }

    // The votes: placed in the store, for the current or previous epoch, of a committee
    // that exists with bits of its length, at least one voter, and a valid signature.
    store.on_attestation(config, bls, aggregate)?;
    pool.insert_attestation(bls, aggregate.clone());

    // The aggregator: selected, of the committee, and the signer of both proofs.
    let state = store.target_state(config, bls, data)?;
    let committees = Committees::new(config, state, data.target.epoch);
    let committee = committees.committee(data.slot, committee_index);
    ensure!(
        is_aggregator(committee.len(), &message.selection_proof),
        "the selection proof does not select an aggregator"
    );
    ensure!(
        committee.contains(&aggregator),
        "the aggregator is not in the committee"
    );
    let pubkey = helpers::validator(state, aggregator)?.pubkey;
    let signing = Signing::of(state);
    ensure!(
        bls.verify(
            &pubkey,
            &signing.root(
                helpers::DOMAIN_SELECTION_PROOF,
                data.target.epoch,
                &data.slot.0
            ),
            &message.selection_proof
        ),
        "the selection proof's signature is invalid"
    );
    ensure!(
        bls.verify(
            &pubkey,
            &signing.root(
                helpers::DOMAIN_AGGREGATE_AND_PROOF,
                data.target.epoch,
                message
            ),
            &signed.signature
        ),
        "the aggregator's signature is invalid"
    );
    payload_vote_is_judged(store, data.index, &data.beacon_block_root)?;
    seen.aggregators.insert((data.target.epoch, aggregator));
    Ok(())
}

/// The aggregator of `header` is one of its committee's aggregators, and signed it.
fn verify_aggregator(
    bls: &impl Bls,
    state: &BeaconState,
    committee_index: u64,
    header: &AggregateHeader,
    signature: Option<&XmssSignature>,
) -> Result<(), Invalid> {
    let data = &header.aggregate.0.data;
    let aggregator = header.aggregator_index.0;
    ensure!(
        aggregation::aggregation_committee(state, data.slot, committee_index)?
            .iter()
            .any(|member| member.0 == aggregator),
        "the validator is not one of the committee's aggregators"
    );
    let pubkey = helpers::validator(state, aggregator)?.pubkey;
    let root = Signing::of(state).root(
        helpers::DOMAIN_AGGREGATE_AND_PROOF,
        data.target.epoch,
        header,
    );
    ensure!(
        xmss::verify(bls, state, &pubkey, &root, &[0; 96], signature),
        "the aggregator's signature is invalid"
    );
    Ok(())
}

/// What EIP-8529 checks of a `SignedAggregateHeader` before any chunk it arrived with is
/// kept: the checks of the aggregate's gossip validation that need no proof. Nothing is
/// recorded — the votes count once the proof is whole and
/// [`on_aggregate_and_proof`] has verified it.
///
/// # Errors
///
/// [`SEEN`] for an aggregate the node need not fetch — one it holds a superset of, or
/// from an aggregator it has an aggregate of — or the [`Invalid`] naming the check that
/// failed.
pub fn on_aggregate_header(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    pool: &Pool,
    seen: &Seen,
    signed: &SignedAggregateHeader,
) -> Result<(), Invalid> {
    let header = &signed.message;
    let aggregate = &header.aggregate.0;
    let data = &aggregate.data;
    let mut named = (0..helpers::MAX_COMMITTEES_PER_SLOT)
        .filter(|index| aggregate.committee_bits.get(at(*index)) == Some(true));
    let (Some(committee_index), None) = (named.next(), named.next()) else {
        return Err(Invalid("the aggregate does not name exactly one committee"));
    };
    if pool.has_superset(aggregate, committee_index)
        || seen
            .aggregators
            .contains(&(data.target.epoch, header.aggregator_index.0))
    {
        return Err(SEEN);
    }
    let state = store.target_state(config, bls, data)?;
    ensure!(
        state.is_pq(),
        "an aggregate header before the fork that has them"
    );
    let committees = Committees::new(config, state, data.target.epoch);
    attesting_indices(&committees, aggregate)?;
    verify_aggregator(bls, state, committee_index, header, Some(&signed.signature))
}

/// `validate_beacon_attestation_gossip`, with `on_attestation` for the vote. The vote
/// enters the store and the pool as a one-voter aggregate.
///
/// # Errors
///
/// [`SEEN`], or the [`Invalid`] naming the check that failed.
pub fn on_single_attestation(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    pool: &mut Pool,
    seen: &mut Seen,
    single: &SingleAttestation,
    subnet: u8,
) -> Result<(), Invalid> {
    let data = &single.data;
    let attester = single.attester_index.0;
    let key = (data.target.epoch, attester);
    if seen.attesters.contains(&key) {
        return Err(SEEN);
    }
    let state = store.target_state(config, bls, data)?;
    let committees = Committees::new(config, state, data.target.epoch);
    ensure!(
        single.committee_index < committees.per_slot,
        "the attestation names a committee that does not exist"
    );
    ensure!(
        subnet
            == attestation_subnet(
                state,
                committees.per_slot,
                data.slot,
                single.committee_index
            ),
        "the attestation is on the wrong subnet"
    );
    let committee = committees.committee(data.slot, single.committee_index);
    let position = committee
        .iter()
        .position(|member| *member == attester)
        .ok_or(Invalid("the attester is not in the committee"))?;
    let duty = AttesterDuty {
        validator_index: attester,
        committee_index: single.committee_index,
        position,
        committee_len: committee.len(),
        subnet,
        aggregator: None,
    };
    // [Modified in PQ:EIP8530] The vote's own leanXMSS signature is checked here: the
    // attestation it becomes carries none, and `on_attestation` checks none.
    if state.is_pq() {
        let pubkey = helpers::validator(state, attester)?.pubkey;
        let signing_root =
            Signing::of(state).root(helpers::DOMAIN_BEACON_ATTESTER, data.target.epoch, data);
        ensure!(
            xmss::verify(
                bls,
                state,
                &pubkey,
                &signing_root,
                &single.signature,
                single.xmss_signature.as_ref()
            ),
            "the attestation's signature is invalid"
        );
    }
    let attestation = single_vote(&duty, *data, single.signature);
    store.on_attestation(config, bls, &attestation)?;
    match &single.xmss_signature {
        Some(signature) => pool.insert_vote(attestation, position, signature.clone()),
        None => pool.insert_attestation(bls, attestation),
    }
    payload_vote_is_judged(store, data.index, &data.beacon_block_root)?;
    seen.attesters.insert(key);
    Ok(())
}

/// `validate_sync_committee_message_gossip`. The message enters the pool as a contribution
/// of one member — with every seat that member holds in the subcommittee, and its
/// signature once per seat, which is what the block's aggregate is verified against.
///
/// `head_root` names the state the committee and the key are read from: the caller's
/// head, which it knows without the store computing it again for every message.
///
/// # Errors
///
/// [`SEEN`], or the [`Invalid`] naming the check that failed.
pub fn on_sync_message(
    bls: &impl Bls,
    store: &Store,
    pool: &mut Pool,
    seen: &mut Seen,
    message: &SyncCommitteeMessage,
    subnet: u8,
    head_root: &Bytes32,
) -> Result<(), Invalid> {
    ensure!(
        message.slot == store.current_slot(),
        "the sync message is not for the current slot"
    );
    let validator = message.validator_index.0;
    let key = (message.slot, validator, subnet);
    if seen.sync_messages.contains(&key) {
        return Err(SEEN);
    }
    let subcommittee = usize::from(subnet);
    ensure!(
        subcommittee < SYNC_COMMITTEE_SUBNET_COUNT,
        "the sync subnet does not exist"
    );
    let state = store
        .state(head_root)
        .ok_or(Invalid("the head is not in the store"))?;
    let pubkey = helpers::validator(state, validator)?.pubkey;
    let committee = sync_committee_at(state, message.slot);
    let mut aggregation_bits = SszBitvector::new();
    let mut seats = 0usize;
    for position in 0..SYNC_SUBCOMMITTEE_SIZE {
        if committee.pubkeys[subcommittee * SYNC_SUBCOMMITTEE_SIZE + position] == pubkey {
            let _ = aggregation_bits.set(position, true);
            seats += 1;
        }
    }
    ensure!(
        seats > 0,
        "the validator is not in the subnet's subcommittee"
    );
    let root = Signing::of(state).root(
        helpers::DOMAIN_SYNC_COMMITTEE,
        helpers::epoch_at(message.slot),
        &message.beacon_block_root,
    );
    ensure!(
        bls.verify(&pubkey, &root, &message.signature),
        "the sync message's signature is invalid"
    );
    let signature = bls
        .aggregate_signatures(&vec![message.signature; seats])
        .ok_or(Invalid("the sync message's signature is malformed"))?;
    pool.insert_contribution(
        bls,
        SyncCommitteeContribution {
            slot: message.slot,
            beacon_block_root: message.beacon_block_root,
            subcommittee_index: u64::from(subnet),
            aggregation_bits,
            signature,
        },
    );
    seen.sync_messages.insert(key);
    Ok(())
}

/// `validate_sync_committee_contribution_and_proof_gossip`. As with an aggregate, the
/// members' signatures are verified and pooled first, the aggregator's after. `head_root`
/// names the state the committee and the keys are read from, as for a sync message.
///
/// # Errors
///
/// [`SEEN`], or the [`Invalid`] naming the check that failed.
pub fn on_contribution_and_proof(
    bls: &impl Bls,
    store: &Store,
    pool: &mut Pool,
    seen: &mut Seen,
    signed: &SignedContributionAndProof,
    head_root: &Bytes32,
) -> Result<(), Invalid> {
    let message = &signed.message;
    let contribution = &message.contribution;
    let aggregator = message.aggregator_index.0;
    ensure!(
        contribution.slot == store.current_slot(),
        "the contribution is not for the current slot"
    );
    let subcommittee = at(contribution.subcommittee_index);
    ensure!(
        subcommittee < SYNC_COMMITTEE_SUBNET_COUNT,
        "the contribution names a subcommittee that does not exist"
    );
    ensure!(
        contribution.aggregation_bits.count_ones() > 0,
        "the contribution has no participant"
    );
    let key = (
        contribution.slot,
        aggregator,
        contribution.subcommittee_index,
    );
    let covered = pool
        .contribution(
            contribution.slot,
            &contribution.beacon_block_root,
            subcommittee,
        )
        .is_some_and(|held| {
            (0..SYNC_SUBCOMMITTEE_SIZE).all(|position| {
                held.aggregation_bits.get(position) == Some(true)
                    || contribution.aggregation_bits.get(position) != Some(true)
            })
        });
    if covered || seen.sync_aggregators.contains(&key) {
        return Err(SEEN);
    }

    let state = store
        .state(head_root)
        .ok_or(Invalid("the head is not in the store"))?;
    verify_contribution(bls, state, contribution)?;
    pool.insert_contribution(bls, contribution.clone());

    ensure!(
        is_sync_committee_aggregator(&message.selection_proof),
        "the selection proof does not select an aggregator"
    );
    let pubkey = helpers::validator(state, aggregator)?.pubkey;
    ensure!(
        sync_committee_at(state, contribution.slot)
            .pubkeys
            .iter()
            .skip(subcommittee * SYNC_SUBCOMMITTEE_SIZE)
            .take(SYNC_SUBCOMMITTEE_SIZE)
            .any(|member| *member == pubkey),
        "the aggregator is not in the subcommittee"
    );
    let signing = Signing::of(state);
    let epoch = helpers::epoch_at(contribution.slot);
    let selection = SyncAggregatorSelectionData {
        slot: contribution.slot,
        subcommittee_index: contribution.subcommittee_index,
    };
    ensure!(
        bls.verify(
            &pubkey,
            &signing.root(
                helpers::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
                epoch,
                &selection
            ),
            &message.selection_proof
        ),
        "the selection proof's signature is invalid"
    );
    ensure!(
        bls.verify(
            &pubkey,
            &signing.root(helpers::DOMAIN_CONTRIBUTION_AND_PROOF, epoch, message),
            &signed.signature
        ),
        "the aggregator's signature is invalid"
    );
    seen.sync_aggregators.insert(key);
    Ok(())
}

/// `validate_execution_payload_envelope_gossip`: the first valid envelope heard for its
/// block from its builder, by [`verify_execution_payload_envelope`]. The specification asks
/// nothing of the payload's data columns here, nor of the engine.
///
/// # Errors
///
/// [`SEEN`], [`UNKNOWN_BLOCK`] when the envelope's block is not held, or the [`Invalid`]
/// naming the check that failed.
pub fn on_execution_payload_envelope(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &Store,
    seen: &mut Seen,
    signed: SignedExecutionPayloadEnvelope,
) -> Result<VerifiedEnvelope, Invalid> {
    let envelope = &signed.message;
    let key = (
        Slot(envelope.payload.slot_number),
        envelope.beacon_block_root,
        envelope.builder_index,
    );
    if seen.envelopes.contains(&key) {
        return Err(SEEN);
    }
    let verified = verify_execution_payload_envelope(config, bls, store, signed)?;
    seen.envelopes.insert(key);
    Ok(verified)
}

/// What an envelope must satisfy, wherever it is from, before its data and the engine are
/// asked about. The store holds it to its block and its bid; what is checked here first is
/// what it does not: that the payload carries no more than it may, and that the block hash
/// it names is the hash of the header it describes. None of it needs the engine, so a node
/// without one still refuses such a payload.
///
/// # Errors
///
/// [`UNKNOWN_BLOCK`] when the envelope's block is not held, or the [`Invalid`] naming the
/// check that failed.
pub fn verify_execution_payload_envelope(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &Store,
    signed: SignedExecutionPayloadEnvelope,
) -> Result<VerifiedEnvelope, Invalid> {
    let envelope = &signed.message;
    let payload = &envelope.payload;
    let max_gas_limit = store
        .max_payload_gas_limit(&envelope.beacon_block_root)
        .ok_or(UNKNOWN_BLOCK)?;
    ensure!(
        payload.transactions.len() as u64 <= max_gas_limit / MIN_TRANSACTION_GAS,
        "the payload carries more transactions than its gas limit allows"
    );
    ensure!(
        payload
            .transactions
            .iter()
            .all(|transaction| !transaction.is_empty()),
        "the payload contains an empty transaction"
    );
    ensure!(
        payload.block_hash
            == execution_block_hash(
                payload,
                &envelope.parent_beacon_block_root,
                &envelope.execution_requests
            ),
        "the payload's block hash is not the hash of its header"
    );
    store.verify_execution_payload_envelope(config, bls, signed)
}

/// The state that says whether `preferences` are their proposer's: the dependent block they
/// name, and the first slot of the epoch before the one proposed in, which is when that
/// epoch's proposers are known.
#[must_use]
pub const fn preferences_read_from(preferences: &ProposerPreferences) -> (Bytes32, Slot) {
    let epoch = helpers::epoch_at(preferences.proposal_slot);
    let lookahead_start = helpers::start_slot(epoch.saturating_sub(MIN_SEED_LOOKAHEAD));
    (preferences.dependent_root, lookahead_start)
}

/// `validate_proposer_preferences_gossip`. The preferences are remembered: a bid for that
/// slot is measured against them.
///
/// # Errors
///
/// [`SEEN`], or the [`Invalid`] naming the check that failed.
pub fn on_proposer_preferences(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    seen: &mut Seen,
    signed: &SignedProposerPreferences,
) -> Result<(), Invalid> {
    let preferences = &signed.message;
    let key = (preferences.proposal_slot, preferences.dependent_root);
    if seen.preferences.contains_key(&key) {
        return Err(SEEN);
    }
    let epoch = helpers::epoch_at(preferences.proposal_slot);
    ensure!(
        epoch >= config.gloas_fork_epoch,
        "the proposal slot is before Gloas"
    );
    ensure!(
        preferences.proposal_slot > store.current_slot(),
        "the proposal slot has started"
    );
    let (_, lookahead_start) = preferences_read_from(preferences);
    ensure!(
        lookahead_start <= store.current_slot(),
        "the proposer of that slot is not known yet"
    );
    let dependent_slot = Slot(lookahead_start.0.saturating_sub(1));
    let dependent = store
        .state(&preferences.dependent_root)
        .ok_or(Invalid("the dependent block is unknown"))?;
    ensure!(
        store
            .slot_of(&preferences.dependent_root)
            .is_some_and(|slot| slot <= dependent_slot),
        "the dependent block is after the shuffling's dependent slot"
    );
    ensure!(
        store.is_valid_dependent_root(&preferences.dependent_root, dependent_slot),
        "the dependent block cannot be the shuffling's dependent block"
    );
    let proposers = match seen.proposing.entry((epoch, preferences.dependent_root)) {
        Entry::Occupied(known) => known.into_mut(),
        Entry::Vacant(unknown) => unknown.insert(if dependent.slot < lookahead_start {
            let root = preferences.dependent_root;
            let state = store.advanced(config, bls, root, lookahead_start)?;
            EpochProposers::of(&state, epoch)?
        } else {
            EpochProposers::of(dependent, epoch)?
        }),
    };
    let (proposer, pubkey) = proposers.by_slot[at(preferences.proposal_slot.0 % SLOTS_PER_EPOCH)];
    ensure!(
        proposer == preferences.validator_index.0,
        "the validator is not that slot's proposer"
    );
    ensure!(
        xmss::verify_in(
            bls,
            proposers.pq,
            &pubkey,
            &proposers.signing.preferences_root(config, preferences),
            &signed.signature,
            signed.xmss_signature.as_ref()
        ),
        "the preferences' signature is invalid"
    );
    seen.preferences.insert(key, *preferences);
    Ok(())
}

/// `validate_proposer_slashing_gossip`: the first valid slashing of its proposer, judged
/// on the head's state as a block carrying it would be. A valid one is kept for this
/// node's own blocks.
///
/// # Errors
///
/// [`SEEN`] for a proposer already seen slashed, or the [`Invalid`] the transition's
/// `process_proposer_slashing` refuses it with.
pub fn on_proposer_slashing(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &Store,
    pool: &mut Pool,
    seen: &mut Seen,
    slashing: &ProposerSlashing,
) -> Result<(), Invalid> {
    let proposer = slashing.signed_header_1.message.proposer_index.0;
    if seen.slashed_proposers.contains(&proposer) {
        return Err(SEEN);
    }
    let state = store
        .state(&store.head().root)
        .ok_or(Invalid("the head is not in the store"))?;
    // Every condition of the topic is one of the operation's: the slots and proposers
    // match, the headers differ, the proposer exists and is slashable, both signatures
    // are valid — leanXMSS ones from PQ on.
    process_proposer_slashing(config, bls, &mut state.clone(), slashing)?;
    seen.slashed_proposers.insert(proposer);
    pool.insert_proposer_slashing(slashing.clone());
    Ok(())
}

/// `validate_attester_slashing_gossip`: a slashing that names an attester not yet seen
/// slashed, judged on the head's state as a block carrying it would be — from PQ on each
/// attestation by its STARK. A valid one discounts its attesters in fork choice
/// (`on_attester_slashing`) and is kept for this node's own blocks.
///
/// # Errors
///
/// [`SEEN`] when every attester in both attestations was seen slashed, or the
/// [`Invalid`] the transition's `process_attester_slashing` refuses it with.
pub fn on_attester_slashing(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    pool: &mut Pool,
    seen: &mut Seen,
    slashing: &AttesterSlashing,
) -> Result<(), Invalid> {
    let second: HashSet<u64> = slashing
        .attestation_2
        .attesting_indices
        .iter()
        .map(|index| index.0)
        .collect();
    let slashable: Vec<u64> = slashing
        .attestation_1
        .attesting_indices
        .iter()
        .map(|index| index.0)
        .filter(|index| second.contains(index))
        .collect();
    if slashable
        .iter()
        .all(|index| seen.slashed_attesters.contains(index))
    {
        return Err(SEEN);
    }
    let state = store
        .state(&store.head().root)
        .ok_or(Invalid("the head is not in the store"))?;
    // The operation's conditions are the topic's: slashable data, indices that exist,
    // are sorted, unique and not empty, valid signatures or proofs, and a slashable
    // validator among those in both.
    process_attester_slashing(config, bls, &mut state.clone(), slashing)?;
    // Fork choice judges it on the justified state; what it refuses there is still a
    // slashing a block may carry.
    let _ = store.on_attester_slashing(bls, slashing);
    seen.slashed_attesters.extend(slashable);
    pool.insert_attester_slashing(slashing.clone());
    Ok(())
}

/// `is_gas_limit_target_compatible`: whether `gas_limit` is where the EIP-1559 rule takes
/// `parent_gas_limit` on its way to `target_gas_limit`.
#[must_use]
pub const fn is_gas_limit_target_compatible(
    parent_gas_limit: u64,
    gas_limit: u64,
    target_gas_limit: u64,
) -> bool {
    let step = (parent_gas_limit / 1024).saturating_sub(1);
    let min = parent_gas_limit - step;
    let max = parent_gas_limit.saturating_add(step);
    if target_gas_limit < min {
        gas_limit == min
    } else if target_gas_limit > max {
        gas_limit == max
    } else {
        gas_limit == target_gas_limit
    }
}

/// The part of [`on_bid`] that needs no state at the bid's slot, its signature included.
///
/// The specification checks the signature last, on the state at that slot. Empty slots change
/// neither the builders nor the fork, short of the upgrade to one, so here it comes before
/// that state is reached: nobody but a builder can have it reached. Across an upgrade the
/// signature is left to [`on_bid`].
///
/// `after_ptc_deadline` says the wall clock is past the payload-attestation deadline of the
/// slot before the bid's: a bid sent earlier cannot know what it builds on.
///
/// # Errors
///
/// [`SEEN`] for a bid that does not outbid the best, or the [`Invalid`] naming the check
/// that failed.
pub fn check_bid(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &Store,
    seen: &Seen,
    signed: &SignedExecutionPayloadBid,
    after_ptc_deadline: bool,
) -> Result<(), Invalid> {
    let bid = &signed.message;
    let best_key = (bid.slot, bid.parent_block_hash, bid.parent_block_root);
    if seen
        .bids
        .get(&best_key)
        .is_some_and(|best| bid.value <= best.message.value)
    {
        return Err(SEEN);
    }
    let current = store.current_slot();
    ensure!(
        bid.slot == current || bid.slot.0 == current.0 + 1,
        "the bid is not for the current or the next slot"
    );
    ensure!(
        after_ptc_deadline,
        "the bid is ahead of the previous slot's payload attestations"
    );
    ensure!(
        bid.execution_payment == 0,
        "the bid's execution payment is not zero"
    );
    ensure!(
        bid.block_hash != bid.parent_block_hash,
        "the bid's block hash is its parent's"
    );
    let epoch = helpers::epoch_at(bid.slot);
    ensure!(
        bid.blob_kzg_commitments.len() as u64 <= config.max_blobs_per_block(epoch),
        "the bid commits to too many blobs"
    );
    let parent = store
        .state(&bid.parent_block_root)
        .ok_or(Invalid("the bid's parent block is unknown"))?;
    ensure!(
        store
            .slot_of(&bid.parent_block_root)
            .is_some_and(|slot| bid.slot > slot),
        "the bid is not for a slot after its parent's"
    );
    ensure!(
        epoch <= helpers::current_epoch(parent) + MIN_SEED_LOOKAHEAD,
        "the bid's slot is past its parent's proposer lookahead"
    );
    let dependent_root = store
        .shuffling_dependent_root(bid.parent_block_root, epoch)
        .ok_or(Invalid("the bid's shuffling is older than the store"))?;
    let preferences = seen
        .preferences
        .get(&(bid.slot, dependent_root))
        .ok_or(Invalid("the proposer's preferences have not been seen"))?;
    ensure!(
        bid.fee_recipient == preferences.fee_recipient,
        "the bid's fee recipient is not the proposer's"
    );
    let parent_gas_limit = store
        .gas_limit_of(bid.parent_block_root, &bid.parent_block_hash)
        .ok_or(Invalid("the bid's parent payload is unknown"))?;
    ensure!(
        is_gas_limit_target_compatible(
            parent_gas_limit,
            bid.gas_limit,
            preferences.target_gas_limit
        ),
        "the bid's gas limit does not follow the proposer's target"
    );
    ensure!(
        store.is_bid_compatible_with_head(&bid.parent_block_root, &bid.parent_block_hash, bid.slot),
        "the bid does not build on the head"
    );
    ensure!(
        bid.prev_randao == helpers::randao_mix(parent, helpers::current_epoch(parent)),
        "the bid's randao is not its parent state's"
    );

    ensure!(
        config.upgrades_by(parent, epoch) || is_bid_signed(bls, parent, signed),
        "the bid's signature is invalid"
    );
    Ok(())
}

/// `verify_execution_payload_bid_signature`.
fn is_bid_signed(bls: &impl Bls, state: &BeaconState, signed: &SignedExecutionPayloadBid) -> bool {
    let bid = &signed.message;
    let Some(builder) = state.builders.get(at(bid.builder_index)) else {
        return false;
    };
    let epoch = helpers::epoch_at(bid.slot);
    let domain = helpers::domain(state, helpers::DOMAIN_BEACON_BUILDER, epoch);
    xmss::verify(
        bls,
        state,
        &builder.pubkey,
        &helpers::signing_root(bid, domain),
        &signed.signature,
        signed.xmss_signature.as_ref(),
    )
}

/// `validate_execution_payload_bid_gossip`. A bid that passes is the best heard for its
/// slot and parent, and is kept for the proposer ([`Seen::bid`]). `after_ptc_deadline` is
/// [`check_bid`]'s.
///
/// # Errors
///
/// [`check_bid`]'s, or the [`Invalid`] naming the check that failed.
pub fn on_bid(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    seen: &mut Seen,
    signed: &SignedExecutionPayloadBid,
    after_ptc_deadline: bool,
) -> Result<(), Invalid> {
    check_bid(config, bls, store, seen, signed, after_ptc_deadline)?;
    let bid = &signed.message;
    let best_key = (bid.slot, bid.parent_block_hash, bid.parent_block_root);
    let state = store.advanced(config, bls, bid.parent_block_root, bid.slot)?;
    let builder = state
        .builders
        .get(at(bid.builder_index))
        .ok_or(Invalid("the bid's builder does not exist"))?;
    ensure!(
        builder.version == helpers::PAYLOAD_BUILDER_VERSION,
        "the bid's builder is not a payload builder"
    );
    ensure!(
        helpers::is_active_builder(&state, bid.builder_index)?,
        "the bid's builder is not active"
    );
    let pending = helpers::pending_balance_to_withdraw_for_builder(&state, bid.builder_index);
    let count_key = (
        bid.slot,
        bid.parent_block_hash,
        bid.parent_block_root,
        bid.builder_index,
    );
    let count = seen.bid_counts.get(&count_key).copied().unwrap_or(0);
    // `get_builder_bid_limit`.
    ensure!(
        count < builder.balance.saturating_sub(pending) / ETH_TO_GWEI,
        "the builder has reached its bid limit"
    );
    // `can_builder_cover_bid`.
    let min_balance = helpers::MIN_DEPOSIT_AMOUNT + pending;
    ensure!(
        builder.balance >= min_balance && builder.balance - min_balance >= bid.value,
        "the builder cannot cover its bid"
    );
    if bid.parent_block_hash == state.latest_execution_payload_bid.block_hash
        && let Some(requests) = store.payload_requests(&bid.parent_block_root)
    {
        ensure!(
            // [Modified in PQ:EIP8530] The builder is named by the last 40 bytes of the
            // key, whatever precedes them (`process_builder_exit_request`).
            !requests.builder_exits.iter().any(|request| {
                let named = if state.is_pq() {
                    request.pubkey[8..] == builder.pubkey[8..]
                } else {
                    request.pubkey == builder.pubkey
                };
                named && request.source_address == builder.execution_address
            }),
            "the parent's payload may exit the builder"
        );
    }
    // Checked already, unless the builder's key or the domain is another by now.
    let parent = store.state(&bid.parent_block_root);
    ensure!(
        parent.is_some_and(|parent| parent.fork == state.fork)
            || is_bid_signed(bls, &state, signed),
        "the bid's signature is invalid"
    );
    seen.bid_counts.insert(count_key, count + 1);
    seen.bids.insert(best_key, signed.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use verity_types::ValidatorIndex;
    use verity_types::beacon::{Builder, BuilderPqRegistration, ExecutionPayloadBid, XmssPubkey};

    use super::super::fork_choice::tests::{add_with, state};
    use super::super::helpers::Edit as _;
    use super::super::{process_slots, upgrade_to_heze};
    use super::*;

    #[test]
    fn should_move_the_gas_limit_one_step_toward_a_target_out_of_reach() {
        // 30M moves by at most 30M / 1024 - 1 = 29_295 a block.
        let parent = 30_000_000;
        let step = 29_295;
        assert!(is_gas_limit_target_compatible(
            parent,
            parent + step,
            60_000_000
        ));
        assert!(!is_gas_limit_target_compatible(
            parent,
            parent + step + 1,
            60_000_000
        ));
        assert!(is_gas_limit_target_compatible(
            parent,
            parent - step,
            1_000_000
        ));
        // A target within reach is reached exactly.
        assert!(is_gas_limit_target_compatible(
            parent,
            parent + 10,
            parent + 10
        ));
        assert!(!is_gas_limit_target_compatible(parent, parent, parent + 10));
        assert!(is_gas_limit_target_compatible(parent, parent, parent));
    }

    #[test]
    fn should_forward_one_block_per_proposer_and_slot_and_forget_old_ones() {
        let mut seen = Seen::default();
        assert!(seen.first_block(Slot(5), 3));
        assert!(!seen.first_block(Slot(5), 3));
        assert!(seen.first_block(Slot(5), 4));
        assert!(seen.first_ptc_vote(Slot(5), 3));
        assert!(!seen.first_ptc_vote(Slot(5), 3));

        seen.prune(Slot(5 + RETENTION));
        assert!(seen.has_block(Slot(5), 3));
        seen.prune(Slot(5 + RETENTION + 1));
        assert!(!seen.has_block(Slot(5), 3));
        assert!(!seen.has_ptc_vote(Slot(5), 3));
    }

    /// The last slot of an epoch that ends a sync-committee period. Crossing it asks for an
    /// aggregate of public keys, which [`CountingBls`] counts: nothing else here does.
    const DEPENDENT_SLOT: u64 = EPOCH_START - 1;
    const EPOCH_START: u64 = EPOCH * SLOTS_PER_EPOCH;
    const EPOCH: Epoch = 256;

    /// A signature is valid when it repeats its signer's key.
    #[derive(Default)]
    struct CountingBls {
        epochs_crossed: Cell<usize>,
    }

    impl Bls for CountingBls {
        fn verify(&self, pubkey: &[u8; 48], _: &[u8; 32], signature: &[u8; 96]) -> bool {
            signature[..48] == pubkey[..]
        }
        fn fast_aggregate_verify(&self, _: &[[u8; 48]], _: &[u8; 32], _: &[u8; 96]) -> bool {
            false
        }
        fn aggregate_pubkeys(&self, _: &[[u8; 48]]) -> Option<[u8; 48]> {
            self.epochs_crossed.set(self.epochs_crossed.get() + 1);
            Some([0; 48])
        }
        fn aggregate_signatures(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }
    }

    /// A node whose head is the last block before an epoch, just after the epoch began.
    struct Node {
        config: ChainConfig,
        bls: CountingBls,
        store: Store,
        seen: Seen,
    }

    impl Node {
        fn new() -> Self {
            let mut anchor = state(64);
            anchor.slot = Slot(DEPENDENT_SLOT);
            anchor.latest_block_header.slot = Slot(DEPENDENT_SLOT);
            anchor.validators.edit(|validators| {
                for (index, validator) in validators.iter_mut().enumerate() {
                    validator.pubkey = [index as u8 + 1; 48];
                }
            });
            let mut store = Store::new(anchor);
            store.on_tick(Slot(EPOCH_START));
            Self {
                config: ChainConfig {
                    gloas_fork_epoch: 0,
                    ..ChainConfig::default()
                },
                bls: CountingBls::default(),
                store,
                seen: Seen::default(),
            }
        }

        /// The preferences of every proposer of `epoch` on the chain that ends in
        /// `dependent`, slot by slot.
        fn signed(&self, dependent: Bytes32, epoch: Epoch) -> Vec<SignedProposerPreferences> {
            let mut state = self.store.state(&dependent).expect("held").clone();
            let bls = CountingBls::default();
            process_slots(
                &self.config,
                &bls,
                &mut state,
                helpers::start_slot(epoch - 1),
            )
            .expect("empty slots");
            let first = helpers::start_slot(epoch).0;
            (first..first + SLOTS_PER_EPOCH)
                .map(|slot| {
                    let proposer = proposer_at(&state, Slot(slot)).expect("in the lookahead");
                    SignedProposerPreferences {
                        message: ProposerPreferences {
                            dependent_root: dependent,
                            proposal_slot: Slot(slot),
                            validator_index: ValidatorIndex(proposer),
                            fee_recipient: [0; 20],
                            target_gas_limit: 60_000_000,
                        },
                        signature: [proposer as u8 + 1; 96],
                        xmss_signature: None,
                    }
                })
                .collect()
        }

        fn hear(&mut self, signed: &SignedProposerPreferences) -> Result<(), Invalid> {
            on_proposer_preferences(
                &self.config,
                &self.bls,
                &mut self.store,
                &mut self.seen,
                signed,
            )
        }

        fn epochs_crossed(&self) -> usize {
            self.bls.epochs_crossed.get()
        }
    }

    #[test]
    fn should_cross_an_epoch_once_for_all_the_preferences_of_its_proposers() {
        let mut node = Node::new();
        let head = node.store.head().root;
        for signed in node.signed(head, EPOCH + 1) {
            assert_eq!(node.hear(&signed), Ok(()));
            assert_eq!(node.hear(&signed), Err(SEEN));
        }
        assert_eq!(node.epochs_crossed(), 1);
    }

    #[test]
    fn should_not_cross_an_epoch_again_for_preferences_it_refuses() {
        let mut node = Node::new();
        let head = node.store.head().root;
        let good = node.signed(head, EPOCH + 1);
        for (forged, good) in (0u64..).zip(&good) {
            let mut bad_signature = good.clone();
            bad_signature.signature = [0xff; 96];
            bad_signature.message.target_gas_limit = forged;
            assert!(node.hear(&bad_signature).is_err());

            let mut not_the_proposer = good.clone();
            not_the_proposer.message.validator_index.0 += 1 + forged;
            assert!(node.hear(&not_the_proposer).is_err());

            let mut unknown_branch = good.clone();
            unknown_branch.message.dependent_root = [forged as u8; 32];
            assert!(node.hear(&unknown_branch).is_err());
        }
        assert_eq!(node.epochs_crossed(), 1);
        assert_eq!(node.seen.proposing.len(), 1);
        // And what was refused stands in nobody's way.
        assert_eq!(node.hear(&good[0]), Ok(()));
    }

    #[test]
    fn should_judge_preferences_on_the_branch_they_name() {
        let mut node = Node::new();
        let head = node.store.head().root;
        // Another last block of the epoch, after which the coming one shuffles otherwise,
        // and a block of the new epoch on each, which makes both dependent blocks.
        let other = [2; 32];
        add_with(&mut node.store, 2, DEPENDENT_SLOT, head, |state| {
            state.randao_mixes.edit(|mixes| mixes.fill([9; 32]));
        });
        add_with(&mut node.store, 3, EPOCH_START, other, |_| {});
        add_with(&mut node.store, 4, EPOCH_START, head, |_| {});

        let (on_head, on_other) = (node.signed(head, EPOCH + 1), node.signed(other, EPOCH + 1));
        let (on_head, on_other) = on_head
            .iter()
            .zip(&on_other)
            .find(|(a, b)| a.message.validator_index != b.message.validator_index)
            .expect("the two shuffle apart");
        let mut crossed = on_head.clone();
        crossed.message.dependent_root = other;

        assert_eq!(node.hear(on_head), Ok(()));
        assert!(node.hear(&crossed).is_err());
        assert_eq!(node.hear(on_other), Ok(()));
    }

    #[test]
    fn should_judge_each_epoch_by_its_own_proposers_when_no_block_came_between() {
        let mut node = Node::new();
        let head = node.store.head().root;
        assert_eq!(node.hear(&node.signed(head, EPOCH + 1)[0].clone()), Ok(()));

        // An epoch of empty slots: the same dependent block, and another shuffling.
        let now = helpers::start_slot(EPOCH + 1);
        node.store.on_tick(now);
        node.seen.prune(now);
        for signed in node.signed(head, EPOCH + 2) {
            assert_eq!(node.hear(&signed), Ok(()));
        }
    }

    #[test]
    fn should_forget_an_epochs_proposers_when_the_epoch_is_over() {
        let mut node = Node::new();
        let head = node.store.head().root;
        assert_eq!(node.hear(&node.signed(head, EPOCH + 1)[0].clone()), Ok(()));
        let over = helpers::start_slot(EPOCH + 2);
        node.seen.prune(Slot(over.0 - 1));
        assert_eq!(node.seen.proposing.len(), 1);
        node.seen.prune(over);
        assert!(node.seen.proposing.is_empty());
    }

    const BUILDER: u64 = 1;
    const BUILDER_KEY: BlsPubkey = [0xb1; 48];

    /// A node just after an epoch began, whose head is the last block before it, with a
    /// payload builder in the registry and the preferences of both slots' proposers seen.
    fn node_with_a_builder() -> (Node, Bytes32) {
        let mut anchor = state(64);
        anchor.slot = Slot(EPOCH_START - SLOTS_PER_EPOCH);
        anchor.latest_block_header.slot = Slot(anchor.slot.0 - 1);
        anchor.finalized_checkpoint.epoch = EPOCH - 3;
        for (version, pubkey) in [
            (0xff, [0xb0; 48]),
            (helpers::PAYLOAD_BUILDER_VERSION, BUILDER_KEY),
        ] {
            anchor.builders.push(Builder {
                pubkey,
                version,
                execution_address: [0; 20],
                balance: 100 * helpers::MIN_DEPOSIT_AMOUNT,
                deposit_epoch: 0,
                withdrawable_epoch: u64::MAX,
            });
        }
        let mut node = Node {
            store: Store::new(anchor),
            ..Node::new()
        };
        let dependent = node.store.head().root;
        let parent = [2; 32];
        add_with(&mut node.store, 2, DEPENDENT_SLOT, dependent, |state| {
            state.slot = Slot(DEPENDENT_SLOT);
        });
        node.store.on_tick(Slot(EPOCH_START));
        for slot in [EPOCH_START, EPOCH_START + 1] {
            let preferences = ProposerPreferences {
                dependent_root: dependent,
                proposal_slot: Slot(slot),
                validator_index: ValidatorIndex(0),
                fee_recipient: [0; 20],
                target_gas_limit: 60_000_000,
            };
            node.seen
                .preferences
                .insert((Slot(slot), dependent), preferences);
        }
        (node, parent)
    }

    fn bid(node: &Node, parent: Bytes32, slot: u64, value: u64) -> SignedExecutionPayloadBid {
        let slot = Slot(slot);
        let parent_block_hash = [[2; 32], [0xe0; 32]]
            .into_iter()
            .find(|hash| node.store.is_bid_compatible_with_head(&parent, hash, slot))
            .expect("the head has an execution block");
        SignedExecutionPayloadBid {
            message: ExecutionPayloadBid {
                parent_block_hash,
                parent_block_root: parent,
                block_hash: [0xbb; 32],
                prev_randao: [0; 32],
                fee_recipient: [0; 20],
                gas_limit: 0,
                builder_index: BUILDER,
                slot,
                value,
                execution_payment: 0,
                blob_kzg_commitments: Default::default(),
                execution_requests_root: [0; 32],
            },
            signature: [BUILDER_KEY[0]; 96],
            xmss_signature: None,
        }
    }

    fn hear_bid(node: &mut Node, signed: &SignedExecutionPayloadBid) -> Result<(), Invalid> {
        on_bid(
            &node.config,
            &node.bls,
            &mut node.store,
            &mut node.seen,
            signed,
            true,
        )
    }

    #[test]
    fn should_not_advance_a_state_for_a_bid_no_builder_signed() {
        let (mut node, parent) = node_with_a_builder();
        for value in 1..=64 {
            let mut forged = bid(&node, parent, EPOCH_START, value);
            forged.signature = [0xff; 96];
            assert!(hear_bid(&mut node, &forged).is_err());
            let mut nobodys = bid(&node, parent, EPOCH_START, value);
            nobodys.message.builder_index = 1 + value;
            assert!(hear_bid(&mut node, &nobodys).is_err());
        }
        assert_eq!(node.epochs_crossed(), 0);
        let honest = bid(&node, parent, EPOCH_START, 1);
        assert_eq!(hear_bid(&mut node, &honest), Ok(()));
    }

    #[test]
    fn should_advance_a_state_once_for_all_the_bids_on_the_head() {
        let (mut node, parent) = node_with_a_builder();
        // A builder may raise its bid as often as it likes, and for both slots in turn.
        for value in 1..=16 {
            for slot in [EPOCH_START, EPOCH_START + 1] {
                let raised = bid(&node, parent, slot, value);
                assert_eq!(hear_bid(&mut node, &raised), Ok(()));
            }
        }
        assert_eq!(node.epochs_crossed(), 1);
    }

    /// A signature is the key and the message it signs, in either scheme.
    #[derive(Default)]
    struct ExactBls(CountingBls);

    impl Bls for ExactBls {
        fn verify(&self, pubkey: &[u8; 48], message: &[u8; 32], signature: &[u8; 96]) -> bool {
            signature[..48] == pubkey[..] && signature[48..80] == message[..]
        }
        fn xmss_verify(
            &self,
            pubkey: &XmssPubkey,
            message: &[u8; 40],
            signature: &XmssSignature,
        ) -> bool {
            signature.0[..40] == pubkey[..] && signature.0[40..80] == message[..]
        }
        fn fast_aggregate_verify(&self, _: &[[u8; 48]], _: &[u8; 32], _: &[u8; 96]) -> bool {
            false
        }
        fn aggregate_pubkeys(&self, pubkeys: &[[u8; 48]]) -> Option<[u8; 48]> {
            self.0.aggregate_pubkeys(pubkeys)
        }
        fn aggregate_signatures(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }
    }

    /// `bid` as its builder signs it in `state`.
    fn sign(state: &BeaconState, mut bid: SignedExecutionPayloadBid) -> SignedExecutionPayloadBid {
        let epoch = helpers::epoch_at(bid.message.slot);
        let domain = helpers::domain(state, helpers::DOMAIN_BEACON_BUILDER, epoch);
        let root = helpers::signing_root(&bid.message, domain);
        let key = state.builders[at(BUILDER)].pubkey;
        bid.signature = [0; 96];
        if state.is_pq() {
            let mut signature = XmssSignature::default();
            signature.0[..40].copy_from_slice(&key[8..]);
            signature.0[40..80].copy_from_slice(&xmss::message(&root));
            bid.xmss_signature = Some(signature);
        } else {
            bid.signature[..48].copy_from_slice(&key);
            bid.signature[48..80].copy_from_slice(&root);
        }
        bid
    }

    /// The bid's slot is the first of a fork, and its parent is from before it: what counts is
    /// a signature under the new fork, by the key the builder has there.
    fn assert_signature_is_judged_across_an_upgrade(
        config: ChainConfig,
        parent_state: BeaconState,
    ) {
        let (mut node, parent) = node_with_a_builder();
        let dependent = node
            .store
            .shuffling_dependent_root(parent, EPOCH)
            .expect("held");
        let before = parent_state.clone();
        add_with(&mut node.store, 2, DEPENDENT_SLOT, dependent, |state| {
            *state = parent_state;
        });
        let mut after = before.clone();
        let bls = ExactBls::default();
        process_slots(&config, &bls, &mut after, Slot(EPOCH_START)).expect("empty slots");
        assert_ne!(before.fork, after.fork);

        let bls = ExactBls::default();
        let mut hear = |signed: &SignedExecutionPayloadBid| {
            on_bid(&config, &bls, &mut node.store, &mut node.seen, signed, true)
        };
        let bid = bid(&node_with_a_builder().0, parent, EPOCH_START, 1);
        for _ in 0..8 {
            let refused = hear(&sign(&before, bid.clone()));
            assert_eq!(refused, Err(Invalid("the bid's signature is invalid")));
        }
        assert_eq!(hear(&sign(&after, bid)), Ok(()));
        assert!(bls.0.epochs_crossed.get() <= 1);
    }

    #[test]
    fn should_judge_a_bids_signature_under_heze_when_the_parent_is_from_before_it() {
        let (node, parent) = node_with_a_builder();
        let config = ChainConfig {
            heze_fork_epoch: EPOCH,
            ..node.config
        };
        let parent_state = node.store.state(&parent).expect("held").clone();
        assert_signature_is_judged_across_an_upgrade(config, parent_state);
    }

    /// The builder has another key from there on: the one it registered.
    #[test]
    fn should_judge_a_bids_signature_by_the_key_the_builder_has_in_the_new_fork() {
        let (node, parent) = node_with_a_builder();
        let config = ChainConfig {
            heze_fork_epoch: EPOCH - 1,
            pq_fork_epoch: EPOCH,
            ..node.config
        };
        let mut parent_state = node.store.state(&parent).expect("held").clone();
        upgrade_to_heze(&config, &mut parent_state);
        let registrations = parent_state.builder_pq_registrations.as_mut();
        registrations
            .expect("a Heze state has them")
            .push(BuilderPqRegistration {
                builder_pubkey: BUILDER_KEY,
                pq_data: [0x77; 40],
                slot: Slot(1),
            });
        assert_signature_is_judged_across_an_upgrade(config, parent_state);
    }

    #[test]
    fn should_judge_the_builder_of_a_signed_bid_at_the_bids_slot() {
        let (mut node, parent) = node_with_a_builder();
        // Signed, and by one who is no payload builder.
        let mut other = bid(&node, parent, EPOCH_START, 1);
        other.message.builder_index = 0;
        other.signature = [0xb0; 96];
        let refused = hear_bid(&mut node, &other);
        assert_eq!(
            refused,
            Err(Invalid("the bid's builder is not a payload builder"))
        );
        // And by one who cannot cover it.
        let dear = bid(
            &node,
            parent,
            EPOCH_START,
            100 * helpers::MIN_DEPOSIT_AMOUNT,
        );
        let refused = hear_bid(&mut node, &dear);
        assert_eq!(refused, Err(Invalid("the builder cannot cover its bid")));
    }
}

#[cfg(kani)]
mod harnesses {
    use super::*;

    /// Exactly one gas limit is compatible with any parent and target, and it lies within
    /// the EIP-1559 step of the parent. The parent is bounded by what a gas limit can be
    /// without the step overflowing, far above any chain's.
    #[kani::proof]
    fn gas_limit_target_has_exactly_one_compatible_limit_within_the_step() {
        let parent: u64 = kani::any();
        let target: u64 = kani::any();
        let gas_limit: u64 = kani::any();
        kani::assume(parent <= u64::MAX / 2);
        let step = (parent / 1024).saturating_sub(1);
        if is_gas_limit_target_compatible(parent, gas_limit, target) {
            assert!(gas_limit >= parent - step && gas_limit <= parent + step);
            let other: u64 = kani::any();
            kani::assume(other != gas_limit);
            assert!(!is_gas_limit_target_compatible(parent, other, target));
        }
    }
}
