//! Validator duties on a Gloas chain: what is owed in a slot, and what exactly is signed.
//!
//! Transcribed from the honest-validator documents of `ethereum/consensus-specs` at
//! `v1.7.0` — `specs/gloas/validator.md` and `builder.md`, and what they inherit from
//! `phase0`, `altair` and `electra`. Everything here is a pure function of the fork-choice
//! [`Store`] and of the [`Pool`] of votes seen: it reads no clock, holds no key and signs
//! nothing. The caller owns the keys; it is handed the object and its signing root
//! ([`Signing`]), and hands back signatures.
//!
//! # The duties
//!
//! - **Attestation** and the **sync-committee message** ([`slot_votes`]), a quarter into
//!   the slot.
//! - **Aggregation**, half way into the slot: a validator its selection proof selects
//!   ([`is_aggregator`], [`is_sync_committee_aggregator`]) broadcasts the widest aggregate
//!   the pool holds for its committee ([`Pool::aggregate`]) or its sync subcommittee
//!   ([`Pool::contribution`]).
//! - **Payload-timeliness vote** ([`ptc_vote`]), for the members of the slot's PTC.
//! - **Proposal** ([`proposal_context`], [`self_build_bid`], [`produce_block`],
//!   [`envelope`]): around a self-built payload, or around a builder's bid — a proposer
//!   that announced its [`proposer_preferences`] may be handed one from gossip
//!   (`super::gossip`), and then reveals no envelope: that is the builder's to do.
//!
//! # The pool
//!
//! A proposer fills its block, and an aggregator its aggregate, from what was heard:
//! attestations and aggregates for `attestations`, PTC messages for
//! `payload_attestations`, sync messages and contributions for `sync_aggregate`. [`Pool`]
//! holds those, admitted only after their signatures were verified, and is pruned by slot.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};

use libssz_merkle::HashTreeRoot;
use libssz_types::{ProgressiveBitlist, SszBitvector};
use verity_types::beacon::preset::{
    MAX_ATTESTATIONS_PQ, MAX_ATTESTER_SLASHINGS_ELECTRA, MAX_PROPOSER_SLASHINGS,
};
use verity_types::beacon::{
    Attestation, AttestationData, AttestationProof, AttesterSlashing, BeaconBlock, BeaconBlockBody,
    BeaconState, Checkpoint, Epoch, ExecutionAddress, ExecutionPayload, ExecutionPayloadBid,
    ExecutionPayloadEnvelope, ExecutionRequests, Fork, KzgCommitment, PayloadAttestation,
    PayloadAttestationData, PayloadAttestationMessage, ProposerPreferences, ProposerSlashing,
    SignedExecutionPayloadBid, SyncAggregate, SyncCommittee, SyncCommitteeContribution, VrfProof,
    Withdrawal, XmssSignature,
};
use verity_types::{Bytes32, Slot, ValidatorIndex, ZERO_HASH};

use super::block::{
    payload_withdrawals, process_attestation, process_attester_slashing, process_block,
    process_proposer_slashing,
};
use super::fork_choice::{ExecutionHead, PayloadStatus};
use super::helpers::{
    self, BUILDER_INDEX_SELF_BUILD, Committees, EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
    G2_POINT_AT_INFINITY, MAX_ATTESTATIONS_ELECTRA, SLOTS_PER_EPOCH, at,
};
use super::{Bls, ChainConfig, Invalid, Store, aggregation, ensure, xmss};

/// `ATTESTATION_SUBNET_COUNT`.
pub const ATTESTATION_SUBNET_COUNT: u64 = 64;
/// `SYNC_COMMITTEE_SUBNET_COUNT`.
pub const SYNC_COMMITTEE_SUBNET_COUNT: usize = 4;
/// `TARGET_AGGREGATORS_PER_COMMITTEE` and `TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE`.
const TARGET_AGGREGATORS: usize = 16;
/// `AGGREGATE_DUE_BPS_GLOAS` and `CONTRIBUTION_DUE_BPS_GLOAS`, in basis points of a slot.
pub const AGGREGATE_DUE_BPS: u64 = 5000;
/// `AGGREGATION_CUTOFF_BPS`: from PQ on, where the first aggregator of a committee stops
/// collecting votes and starts proving them.
pub const AGGREGATION_CUTOFF_BPS: u64 = 4000;
/// `AGGREGATE_DUE_BPS_PQ`: where that aggregator broadcasts.
pub const AGGREGATE_DUE_BPS_PQ: u64 = 6000;
/// `AGGREGATOR_DELAY_BPS`: how much later each further aggregator of the committee does
/// both, in the order of the aggregation committee.
pub const AGGREGATOR_DELAY_BPS: u64 = 500;

/// `get_aggregation_cutoff_ms`, in basis points of the slot: where the aggregator at
/// `position` in its aggregation committee stops collecting attestations.
#[must_use]
pub const fn aggregation_cutoff_bps(position: u64) -> u64 {
    AGGREGATION_CUTOFF_BPS + position * AGGREGATOR_DELAY_BPS
}

/// `get_aggregate_due_ms` of PQ, in basis points of the slot: where the aggregator at
/// `position` in its aggregation committee broadcasts its aggregate.
#[must_use]
pub const fn aggregate_due_bps(position: u64) -> u64 {
    AGGREGATE_DUE_BPS_PQ + position * AGGREGATOR_DELAY_BPS
}

/// Members of one sync subcommittee.
pub(super) const SYNC_SUBCOMMITTEE_SIZE: usize = at_const(helpers::SYNC_COMMITTEE_SIZE) / 4;

const fn at_const(value: u64) -> usize {
    value as usize
}

/// How long a vote stays in the pool, in slots: an attestation is includable while its
/// target is the current or the previous epoch.
const ATTESTATION_RETENTION: u64 = 2 * SLOTS_PER_EPOCH;
/// PTC messages and sync contributions are only good for the next slot's block.
const NEXT_BLOCK_RETENTION: u64 = 2;

/// What `get_domain` reads from a state, so a signing root can be computed without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signing {
    fork: Fork,
    genesis_validators_root: Bytes32,
}

impl Signing {
    /// The signing context of `state`'s chain.
    #[must_use]
    pub const fn of(state: &BeaconState) -> Self {
        Self {
            fork: state.fork,
            genesis_validators_root: state.genesis_validators_root,
        }
    }

    /// `get_domain(state, domain_type, epoch)`.
    #[must_use]
    pub fn domain(&self, domain_type: u8, epoch: Epoch) -> Bytes32 {
        let version = if epoch < self.fork.epoch {
            self.fork.previous_version
        } else {
            self.fork.current_version
        };
        helpers::compute_domain(domain_type, version, self.genesis_validators_root)
    }

    /// `compute_signing_root(object, get_domain(state, domain_type, epoch))`.
    #[must_use]
    pub fn root(&self, domain_type: u8, epoch: Epoch, object: &impl HashTreeRoot) -> Bytes32 {
        helpers::signing_root(object, self.domain(domain_type, epoch))
    }

    /// The signing root of proposer preferences: under
    /// `compute_fork_version(proposal_epoch)`, the version the network schedules for the
    /// slot, not the one the state has. They differ for a slot across a fork from the
    /// state: announced an epoch ahead, preferences are signed before the upgrade.
    #[must_use]
    pub fn preferences_root(
        &self,
        config: &ChainConfig,
        preferences: &ProposerPreferences,
    ) -> Bytes32 {
        let epoch = helpers::epoch_at(preferences.proposal_slot);
        let Some(version) = config.scheduled_fork_version(epoch) else {
            return self.root(helpers::DOMAIN_PROPOSER_PREFERENCES, epoch, preferences);
        };
        let domain = helpers::compute_domain(
            helpers::DOMAIN_PROPOSER_PREFERENCES,
            version,
            self.genesis_validators_root,
        );
        helpers::signing_root(preferences, domain)
    }
}

/// One validator's place in a slot's beacon committee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttesterDuty {
    /// The validator.
    pub validator_index: u64,
    /// `get_beacon_committee`'s index.
    pub committee_index: u64,
    /// The validator's position in the committee.
    pub position: usize,
    /// The committee's size: the length of a one-committee aggregate's bits.
    pub committee_len: usize,
    /// `compute_subnet_for_attestation`.
    pub subnet: u8,
    /// [New in PQ:EIP8530] `is_aggregator`: the validator's position in the committee's
    /// aggregation committee, when it is in it. Its cutoff and broadcast follow from it.
    pub aggregator: Option<u64>,
}

/// One validator's sync-committee duty for a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDuty {
    /// The validator.
    pub validator_index: u64,
    /// The `sync_committee_{subnet_id}` topics its message goes to: one per subcommittee it
    /// sits in.
    pub subnets: Vec<u8>,
}

/// What this node's validators vote for a quarter into a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotVotes {
    /// The signing context.
    pub signing: Signing,
    /// The attestation every attester of the slot signs.
    pub attestation: AttestationData,
    /// Which of the validators asked about attest in this slot, and where.
    pub attesters: Vec<AttesterDuty>,
    /// Which of them are in the sync committee. They sign `attestation.beacon_block_root`.
    pub sync: Vec<SyncDuty>,
}

/// The sync committee that signs at `slot`: its messages are verified by the block of
/// `slot + 1`, against that block's `current_sync_committee`.
pub(super) fn sync_committee_at(state: &BeaconState, slot: Slot) -> &SyncCommittee {
    let period = |epoch: Epoch| epoch / EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
    if period(helpers::epoch_at(Slot(slot.0 + 1))) == period(helpers::current_epoch(state)) {
        &state.current_sync_committee
    } else {
        &state.next_sync_committee
    }
}

/// `EPOCHS_PER_SUBNET_SUBSCRIPTION`: how long a node stays on its long-lived subnets.
const EPOCHS_PER_SUBNET_SUBSCRIPTION: u64 = 256;

/// `compute_subscribed_subnets`: the attestation subnets a node with the record
/// identifier `node_id` (256 bits, big-endian) stays on at `epoch` — `SUBNETS_PER_NODE`
/// of 64, and from PQ on `SUBNETS_PER_NODE_PQ` of `ATTESTATION_SUBNET_COUNT_PQ` (EIP-8530).
/// They move every `EPOCHS_PER_SUBNET_SUBSCRIPTION` epochs, at an offset the identifier
/// gives.
#[must_use]
pub fn subscribed_subnets(
    config: &ChainConfig,
    node_id: &Bytes32,
    epoch: Epoch,
    pq: bool,
) -> Vec<u8> {
    let subnets = config.attestation_subnets(pq);
    let per_node = if pq { config.subnets_per_node_pq } else { 2 };
    // `compute_attestation_subnet_prefix_bits`: `ceillog2` of the count, as
    // `ATTESTATION_SUBNET_EXTRA_BITS` is zero. Six at most, the top of the first byte.
    let prefix_bits = subnets.next_power_of_two().trailing_zeros();
    let prefix = usize::from(node_id[0]) >> (8 - prefix_bits);
    // `node_id % EPOCHS_PER_SUBNET_SUBSCRIPTION`: the last byte.
    let offset = u64::from(node_id[31]);
    let period = epoch.saturating_add(offset) / EPOCHS_PER_SUBNET_SUBSCRIPTION;
    let seed = helpers::sha256(&[&period.to_le_bytes()]);
    let permutated = helpers::shuffled_index(prefix, 1 << prefix_bits, &seed) as u64;
    (0..per_node)
        .map(|index| ((permutated + index) % subnets) as u8)
        .collect()
}

/// `compute_subnet_for_attestation`, among the subnets of `state`'s fork. Below 64 by the
/// modulus.
#[must_use]
pub const fn attestation_subnet(
    config: &ChainConfig,
    state: &BeaconState,
    committees_per_slot: u64,
    slot: Slot,
    committee_index: u64,
) -> u8 {
    // [Modified in PQ:EIP8530]
    let subnets = config.attestation_subnets(state.is_pq());
    ((committees_per_slot * (slot.0 % SLOTS_PER_EPOCH) + committee_index) % subnets) as u8
}

/// The attestation and sync-committee message of `slot`, and which of `validators` owe
/// them.
///
/// # Errors
///
/// [`Invalid`] when the head is ahead of `slot`, or the head's state cannot be advanced to
/// the slot's epoch.
pub fn slot_votes(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    slot: Slot,
    validators: &[u64],
) -> Result<SlotVotes, Invalid> {
    const NO_HEAD: Invalid = Invalid("the head is not in the store");
    let head = store.head();
    ensure!(head.slot <= slot, "the head is ahead of the slot");
    let epoch = helpers::epoch_at(slot);
    // An attester reads its source and committees from a state of its own epoch.
    let older = helpers::current_epoch(store.state(&head.root).ok_or(NO_HEAD)?) < epoch;
    let advanced = older
        .then(|| store.advanced(config, bls, head.root, slot))
        .transpose()?;
    let state = match &advanced {
        Some(state) => state,
        None => store.state(&head.root).ok_or(NO_HEAD)?,
    };

    let start = helpers::start_slot(epoch);
    let target_root = if head.slot <= start {
        head.root
    } else {
        helpers::block_root_at_slot(state, start)?
    };
    let attestation = AttestationData {
        slot,
        // The payload status of the block voted for; a block of this very slot has none
        // yet.
        index: u64::from(head.slot < slot && head.payload_status == PayloadStatus::Full),
        beacon_block_root: head.root,
        source: state.current_justified_checkpoint,
        target: Checkpoint {
            epoch,
            root: target_root,
        },
    };

    let committees = Committees::new(config, state, epoch);
    let mut attesters = Vec::new();
    for committee_index in 0..committees.per_slot {
        let committee = committees.committee(slot, committee_index);
        for (position, member) in committee.iter().enumerate() {
            if validators.contains(member) {
                attesters.push(AttesterDuty {
                    validator_index: *member,
                    committee_index,
                    position,
                    committee_len: committee.len(),
                    subnet: attestation_subnet(
                        config,
                        state,
                        committees.per_slot,
                        slot,
                        committee_index,
                    ),
                    aggregator: aggregator_position(state, slot, committee_index, *member),
                });
            }
        }
    }

    let committee = sync_committee_at(state, slot);
    let mut sync: Vec<SyncDuty> = Vec::new();
    // [Modified in PQ:EIP8390] No sync committee, so no sync duty.
    let sync_validators = if state.is_pq() { &[] } else { validators };
    for validator_index in sync_validators {
        let Some(validator) = state.validators.get(at(*validator_index)) else {
            continue;
        };
        let mut subnets: Vec<u8> = committee
            .pubkeys
            .iter()
            .enumerate()
            .filter(|(_, pubkey)| **pubkey == validator.pubkey)
            // Below 4: the committee has 512 seats.
            .map(|(position, _)| (position / SYNC_SUBCOMMITTEE_SIZE) as u8)
            .collect();
        subnets.dedup();
        if !subnets.is_empty() {
            sync.push(SyncDuty {
                validator_index: *validator_index,
                subnets,
            });
        }
    }

    Ok(SlotVotes {
        signing: Signing::of(state),
        attestation,
        attesters,
        sync,
    })
}

/// `is_aggregator` of PQ, as the place it gives: `validator_index`'s position in the
/// aggregation committee of the beacon committee at `slot` for `index`. `None` before PQ,
/// where a selection proof decides ([`is_aggregator`]).
#[must_use]
pub fn aggregator_position(
    state: &BeaconState,
    slot: Slot,
    index: u64,
    validator_index: u64,
) -> Option<u64> {
    aggregation::aggregation_committee(state, slot, index)
        .ok()?
        .iter()
        .position(|member| member.0 == validator_index)
        .map(|position| position as u64)
}

/// Whether a selection proof's hash falls on a multiple of `modulo`.
fn is_selected(selection_proof: &[u8; 96], modulo: usize) -> bool {
    let hash = helpers::sha256(&[selection_proof]);
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(prefix) % (modulo.max(1) as u64) == 0
}

/// `is_aggregator`, given the committee's size: `selection_proof` is the validator's
/// signature over the slot under `DOMAIN_SELECTION_PROOF`.
#[must_use]
pub fn is_aggregator(committee_len: usize, selection_proof: &[u8; 96]) -> bool {
    is_selected(selection_proof, committee_len / TARGET_AGGREGATORS)
}

/// `is_sync_committee_aggregator`: `selection_proof` signs a `SyncAggregatorSelectionData`
/// under `DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF`.
#[must_use]
pub fn is_sync_committee_aggregator(selection_proof: &[u8; 96]) -> bool {
    is_selected(selection_proof, SYNC_SUBCOMMITTEE_SIZE / TARGET_AGGREGATORS)
}

/// A one-voter aggregate from a duty and its signature: the form in which a validator's
/// own vote enters the store and the pool.
#[must_use]
pub fn single_vote(duty: &AttesterDuty, data: AttestationData, signature: [u8; 96]) -> Attestation {
    let mut aggregation_bits = ProgressiveBitlist::with_length(duty.committee_len);
    let _ = aggregation_bits.set(duty.position, true);
    let mut committee_bits = SszBitvector::new();
    let _ = committee_bits.set(at(duty.committee_index), true);
    Attestation {
        aggregation_bits: aggregation_bits.into(),
        data,
        signature,
        committee_bits,
    }
}

/// What the PTC members among this node's validators vote for the slot's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtcVote {
    /// The signing context.
    pub signing: Signing,
    /// What each of them signs.
    pub data: PayloadAttestationData,
    /// Which of the validators asked about sit in the slot's PTC.
    pub members: Vec<u64>,
}

/// The payload-timeliness vote of `slot`. `None` when no block of that slot is the head:
/// a PTC member that saw no block does not vote.
///
/// `payload_seen` is whether a valid envelope of the block of `slot` was seen before
/// `PAYLOAD_DUE_BPS`: [`Store::is_payload_timely`], or one the caller keeps until its columns
/// are here. `data_available` is `is_data_available` for that block, which the caller that
/// holds the columns answers (`super::das`). It is asked whether or not the payload was
/// seen: the commitments are the bid's, and the bid is in the block.
///
/// # Errors
///
/// [`Invalid`] when the slot's PTC is outside the head state's window.
pub fn ptc_vote(
    store: &Store,
    slot: Slot,
    validators: &[u64],
    payload_seen: impl Fn(&Bytes32) -> bool,
    data_available: impl Fn(&Bytes32) -> bool,
) -> Result<Option<PtcVote>, Invalid> {
    let head = store.head();
    if head.slot != slot {
        return Ok(None);
    }
    let Some(state) = store.state(&head.root) else {
        return Ok(None);
    };
    let ptc = helpers::ptc(state, slot)?;
    let members: Vec<u64> = validators
        .iter()
        .copied()
        .filter(|validator| ptc.iter().any(|member| member.0 == *validator))
        .collect();
    Ok(Some(PtcVote {
        signing: Signing::of(state),
        data: PayloadAttestationData {
            beacon_block_root: head.root,
            slot,
            payload_present: payload_seen(&head.root),
            blob_data_available: data_available(&head.root),
        },
        members,
    }))
}

/// What an aggregator of PQ proves: `get_aggregate_stark`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateInputs {
    /// The aggregate of one committee: the votes heard on its subnet by the cutoff.
    pub aggregate: Attestation,
    /// `get_attestation_statements(state, aggregate)`.
    pub statements: Vec<xmss::XmssAggregateStatement>,
    /// The signatures of its attesters, in the order of their committee.
    pub signatures: Vec<XmssSignature>,
}

/// "Construct aggregate" of PQ: the votes the pool holds for `data` from `committee`, with
/// what proves them. `None` when none is held or the target's state cannot be had.
pub fn aggregate_inputs(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    pool: &Pool,
    data: &AttestationData,
    committee: u64,
) -> Option<AggregateInputs> {
    let state = store.target_state(config, bls, data).ok()?;
    let committees = Committees::new(config, state, data.target.epoch);
    if committee >= committees.per_slot {
        return None;
    }
    let length = committees.committee(data.slot, committee).len();
    let (aggregate, signatures) = pool.committee_votes(data, committee, length)?;
    let statements = xmss::attestation_statements(state, &committees, &aggregate);
    Some(AggregateInputs {
        aggregate,
        statements,
        signatures,
    })
}

// --- The pool --------------------------------------------------------------------------------

/// The votes a proposer may include, each admitted after its signature was verified.
#[derive(Debug, Default)]
pub struct Pool {
    /// By what was attested, then by committee: the widest aggregate seen.
    attestations: HashMap<AttestationData, BTreeMap<u64, Attestation>>,
    /// PTC messages by the block and slot they speak for, one per validator.
    payload_attestations: HashMap<(Bytes32, Slot), Vec<PayloadAttestationMessage>>,
    /// Sync contributions by the slot and block root signed, one per subcommittee.
    contributions: HashMap<(Slot, Bytes32), [Option<SyncCommitteeContribution>; 4]>,
    /// [New in PQ:EIP8530] By what was attested, then by committee: each attester's own
    /// leanXMSS signature by its position in the committee. A PQ attestation carries no
    /// signature, so these are what a proposer proves its block's attestations from.
    votes: HashMap<AttestationData, BTreeMap<u64, BTreeMap<usize, XmssSignature>>>,
    /// [New in PQ:EIP8530] By what was attested, then by committee: the voters of each
    /// aggregate received, one entry an aggregate. A proposer includes one aggregate per
    /// committee, so an aggregate is redundant only beside a single one that has all its
    /// voters — never beside several that have them between them.
    received: HashMap<AttestationData, BTreeMap<u64, Vec<Received>>>,
    /// Slashings heard on gossip, for this node's blocks; the oldest give way.
    proposer_slashings: Vec<ProposerSlashing>,
    attester_slashings: Vec<AttesterSlashing>,
}

/// How many slashings of each kind the pool holds: several blocks' worth.
const SLASHINGS_HELD: usize = 64;

/// An aggregate of one committee as it was received: its voters, and the proof of their
/// signatures.
#[derive(Debug)]
struct Received {
    bits: Vec<bool>,
    proof: Vec<u8>,
}

impl Received {
    fn voters(&self) -> usize {
        self.bits.iter().filter(|bit| **bit).count()
    }
}

/// What proves one committee's part of an on-chain aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Proved {
    /// A network aggregate's proof, to be merged (`stark_merge_proofs`).
    Merged(Vec<u8>),
    /// The voters' own signatures, in committee order, to be proved.
    Signed(Vec<XmssSignature>),
}

fn bits_of(attestation: &Attestation) -> impl Iterator<Item = bool> + '_ {
    (0..attestation.aggregation_bits.len())
        .map(|position| attestation.aggregation_bits.get(position) == Some(true))
}

impl Pool {
    /// Keeps a verified aggregate of exactly one committee. Two aggregates of the same
    /// committee and data are merged when they share no voter, and the wider one is kept
    /// when they do.
    pub fn insert_attestation(&mut self, bls: &impl Bls, attestation: Attestation) {
        let mut committees = (0..helpers::MAX_COMMITTEES_PER_SLOT)
            .filter(|index| attestation.committee_bits.get(at(*index)) == Some(true));
        let (Some(committee), None) = (committees.next(), committees.next()) else {
            return;
        };
        let by_committee = self.attestations.entry(attestation.data).or_default();
        let Some(known) = by_committee.get_mut(&committee) else {
            by_committee.insert(committee, attestation);
            return;
        };
        if known.aggregation_bits.len() != attestation.aggregation_bits.len() {
            return;
        }
        let disjoint = !bits_of(known)
            .zip(bits_of(&attestation))
            .any(|(a, b)| a && b);
        if disjoint {
            let Some(signature) =
                bls.aggregate_signatures(&[known.signature, attestation.signature])
            else {
                return;
            };
            let positions: Vec<usize> = bits_of(&attestation)
                .enumerate()
                .filter(|(_, set)| *set)
                .map(|(position, _)| position)
                .collect();
            for position in positions {
                let _ = known.aggregation_bits.set(position, true);
            }
            known.signature = signature;
        } else if attestation.aggregation_bits.count_ones() > known.aggregation_bits.count_ones() {
            *known = attestation;
        }
    }

    /// Keeps a slashing gossip validated, for a block of this node's to carry.
    pub fn insert_proposer_slashing(&mut self, slashing: ProposerSlashing) {
        if self.proposer_slashings.len() == SLASHINGS_HELD {
            self.proposer_slashings.remove(0);
        }
        self.proposer_slashings.push(slashing);
    }

    /// Keeps a slashing gossip validated, for a block of this node's to carry.
    pub fn insert_attester_slashing(&mut self, slashing: AttesterSlashing) {
        if self.attester_slashings.len() == SLASHINGS_HELD {
            self.attester_slashings.remove(0);
        }
        self.attester_slashings.push(slashing);
    }

    /// [New in PQ:EIP8530] Keeps a verified vote of one attester — `vote` is
    /// [`single_vote`]'s — with the signature it was gossiped under.
    pub fn insert_vote(&mut self, vote: Attestation, position: usize, signature: XmssSignature) {
        let Some(committee) = (0..helpers::MAX_COMMITTEES_PER_SLOT)
            .find(|index| vote.committee_bits.get(at(*index)) == Some(true))
        else {
            return;
        };
        let signatures = self.votes.entry(vote.data).or_default();
        signatures
            .entry(committee)
            .or_default()
            .insert(position, signature);
        match self
            .attestations
            .entry(vote.data)
            .or_default()
            .entry(committee)
        {
            Entry::Occupied(mut known) => {
                let _ = known.get_mut().aggregation_bits.set(position, true);
            }
            Entry::Vacant(vacant) => {
                vacant.insert(vote);
            }
        }
    }

    /// [New in PQ:EIP8530] Keeps a verified aggregate of one committee with its proof: a
    /// network aggregate, which a proposer merges into its block's proof.
    pub fn insert_aggregate(&mut self, aggregate: &Attestation, committee: u64, proof: &[u8]) {
        self.received
            .entry(aggregate.data)
            .or_default()
            .entry(committee)
            .or_default()
            .push(Received {
                bits: bits_of(aggregate).collect(),
                proof: proof.to_vec(),
            });
        match self
            .attestations
            .entry(aggregate.data)
            .or_default()
            .entry(committee)
        {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                if known.aggregation_bits.len() == aggregate.aggregation_bits.len() {
                    let voters: Vec<usize> = bits_of(aggregate)
                        .enumerate()
                        .filter(|(_, set)| *set)
                        .map(|(position, _)| position)
                        .collect();
                    for position in voters {
                        let _ = known.aggregation_bits.set(position, true);
                    }
                }
            }
            Entry::Vacant(vacant) => {
                vacant.insert(aggregate.clone());
            }
        }
    }

    /// [New in PQ:EIP8530] `compute_on_chain_aggregate`: per attested data, one aggregate
    /// of each committee joined in committee order, with what proves each — the proof it
    /// was received with when it has more voters than the node heard votes of, and
    /// otherwise the signatures of the votes heard on its subnet. A proof merged in costs
    /// several signatures' worth of proving, so the votes are taken when they do as well.
    /// Newest slot first.
    fn on_chain_parts(&self) -> Vec<(Attestation, Vec<Proved>)> {
        let empty = BTreeMap::new();
        let mut data: Vec<&AttestationData> = self.votes.keys().collect();
        data.extend(
            self.received
                .keys()
                .filter(|data| !self.votes.contains_key(data)),
        );
        let mut aggregates: Vec<_> = data
            .into_iter()
            .filter_map(|data| {
                let votes = self.votes.get(data);
                let received = self.received.get(data);
                let lengths = self.attestations.get(data)?;
                let mut aggregation_bits = ProgressiveBitlist::new();
                let mut committee_bits = SszBitvector::new();
                let mut parts = Vec::new();
                for (committee, known) in lengths {
                    let length = known.aggregation_bits.len();
                    let votes = votes
                        .and_then(|votes| votes.get(committee))
                        .unwrap_or(&empty);
                    let widest = received
                        .and_then(|received| received.get(committee))
                        .into_iter()
                        .flatten()
                        .filter(|aggregate| aggregate.bits.len() == length)
                        .max_by_key(|aggregate| aggregate.voters());
                    let part = match widest {
                        Some(aggregate) if aggregate.voters() > votes.len() => {
                            aggregate
                                .bits
                                .iter()
                                .for_each(|bit| aggregation_bits.push(*bit));
                            Proved::Merged(aggregate.proof.clone())
                        }
                        _ if votes.is_empty() => continue,
                        _ => {
                            (0..length).for_each(|position| {
                                aggregation_bits.push(votes.contains_key(&position));
                            });
                            Proved::Signed(votes.range(..length).map(|(_, s)| s.clone()).collect())
                        }
                    };
                    let _ = committee_bits.set(at(*committee), true);
                    parts.push(part);
                }
                if parts.is_empty() {
                    return None;
                }
                let attestation = Attestation {
                    aggregation_bits: aggregation_bits.into(),
                    data: *data,
                    signature: [0; 96],
                    committee_bits,
                };
                Some((attestation, parts))
            })
            .collect();
        aggregates.sort_by_key(|(aggregate, _)| {
            (
                core::cmp::Reverse(aggregate.data.slot),
                core::cmp::Reverse(aggregate.aggregation_bits.count_ones()),
                aggregate.data.beacon_block_root,
            )
        });
        aggregates
    }

    /// Keeps a verified PTC message, the first from its validator for that block.
    pub fn insert_payload_attestation(&mut self, message: PayloadAttestationMessage) {
        let messages = self
            .payload_attestations
            .entry((message.data.beacon_block_root, message.data.slot))
            .or_default();
        if !messages
            .iter()
            .any(|known| known.validator_index == message.validator_index)
        {
            messages.push(message);
        }
    }

    /// Whether an aggregate of the same committee and data is held whose voters include
    /// every voter of `attestation`: gossip's "a superset has already been seen".
    #[must_use]
    pub fn covers(&self, attestation: &Attestation, committee: u64) -> bool {
        self.aggregate(&attestation.data, committee)
            .is_some_and(|known| {
                known.aggregation_bits.len() == attestation.aggregation_bits.len()
                    && bits_of(known)
                        .zip(bits_of(attestation))
                        .all(|(held, new)| held || !new)
            })
    }

    /// [New in PQ:EIP8530] Whether one aggregate received for the same data and committee
    /// has every voter of `aggregate`: gossip's "a non-strict superset has already been
    /// seen", and the negation of `should_broadcast_aggregate`.
    #[must_use]
    pub fn has_superset(&self, aggregate: &Attestation, committee: u64) -> bool {
        self.received
            .get(&aggregate.data)
            .and_then(|by_committee| by_committee.get(&committee))
            .is_some_and(|received| {
                received.iter().any(|held| {
                    held.bits.len() == aggregate.aggregation_bits.len()
                        && held
                            .bits
                            .iter()
                            .zip(bits_of(aggregate))
                            .all(|(held, new)| *held || !new)
                })
            })
    }

    /// [New in PQ:EIP8530] The votes held for `data` from a `committee` of `length`
    /// members: the aggregate of exactly that committee, and its voters' signatures in
    /// committee order. `None` when no vote is held.
    #[must_use]
    pub fn committee_votes(
        &self,
        data: &AttestationData,
        committee: u64,
        length: usize,
    ) -> Option<(Attestation, Vec<XmssSignature>)> {
        let votes = self.votes.get(data)?.get(&committee)?;
        let mut aggregation_bits = ProgressiveBitlist::with_length(length);
        let mut signatures = Vec::with_capacity(votes.len());
        for (position, signature) in votes.range(..length) {
            let _ = aggregation_bits.set(*position, true);
            signatures.push(signature.clone());
        }
        if signatures.is_empty() {
            return None;
        }
        let mut committee_bits = SszBitvector::new();
        let _ = committee_bits.set(at(committee), true);
        let aggregate = Attestation {
            aggregation_bits: aggregation_bits.into(),
            data: *data,
            signature: [0; 96],
            committee_bits,
        };
        Some((aggregate, signatures))
    }

    /// The widest aggregate held for `data` from `committee`: what that committee's
    /// aggregator broadcasts.
    #[must_use]
    pub fn aggregate(&self, data: &AttestationData, committee: u64) -> Option<&Attestation> {
        self.attestations.get(data)?.get(&committee)
    }

    /// Keeps a verified sync contribution — a subcommittee's aggregate, or one member's
    /// message in that form. It is merged into what is held for its subcommittee when the
    /// two share no member, and replaces it when it is the wider of two that do.
    pub fn insert_contribution(&mut self, bls: &impl Bls, contribution: SyncCommitteeContribution) {
        let Some(slot) = self
            .contributions
            .entry((contribution.slot, contribution.beacon_block_root))
            .or_default()
            .get_mut(at(contribution.subcommittee_index))
        else {
            return;
        };
        let Some(known) = slot else {
            *slot = Some(contribution);
            return;
        };
        let new: Vec<usize> = (0..SYNC_SUBCOMMITTEE_SIZE)
            .filter(|position| contribution.aggregation_bits.get(*position) == Some(true))
            .collect();
        let disjoint = !new
            .iter()
            .any(|position| known.aggregation_bits.get(*position) == Some(true));
        if disjoint {
            let Some(signature) =
                bls.aggregate_signatures(&[known.signature, contribution.signature])
            else {
                return;
            };
            for position in new {
                let _ = known.aggregation_bits.set(position, true);
            }
            known.signature = signature;
        } else if new.len() > known.aggregation_bits.count_ones() {
            *known = contribution;
        }
    }

    /// What is held for one sync subcommittee's signatures over `root` at `slot`: what its
    /// aggregator broadcasts.
    #[must_use]
    pub fn contribution(
        &self,
        slot: Slot,
        root: &Bytes32,
        subcommittee: usize,
    ) -> Option<&SyncCommitteeContribution> {
        self.contributions
            .get(&(slot, *root))?
            .get(subcommittee)?
            .as_ref()
    }

    /// Drops what no block at or after `current_slot` can include.
    pub fn prune(&mut self, current_slot: Slot) {
        self.attestations
            .retain(|data, _| data.slot.0 + ATTESTATION_RETENTION >= current_slot.0);
        self.votes
            .retain(|data, _| data.slot.0 + ATTESTATION_RETENTION >= current_slot.0);
        self.received
            .retain(|data, _| data.slot.0 + ATTESTATION_RETENTION >= current_slot.0);
        self.payload_attestations
            .retain(|(_, slot), _| slot.0 + NEXT_BLOCK_RETENTION >= current_slot.0);
        self.contributions
            .retain(|(slot, _), _| slot.0 + NEXT_BLOCK_RETENTION >= current_slot.0);
    }

    /// `compute_on_chain_aggregate` over everything held: per attested data, the committees'
    /// aggregates joined in committee order. Newest slot first.
    fn on_chain_aggregates(&self, bls: &impl Bls) -> Vec<Attestation> {
        let mut aggregates: Vec<Attestation> = self
            .attestations
            .iter()
            .filter_map(|(data, by_committee)| {
                let mut aggregation_bits = ProgressiveBitlist::new();
                let mut committee_bits = SszBitvector::new();
                let mut signatures = Vec::with_capacity(by_committee.len());
                for (committee, attestation) in by_committee {
                    let _ = committee_bits.set(at(*committee), true);
                    bits_of(attestation).for_each(|bit| aggregation_bits.push(bit));
                    signatures.push(attestation.signature);
                }
                Some(Attestation {
                    aggregation_bits: aggregation_bits.into(),
                    data: *data,
                    signature: bls.aggregate_signatures(&signatures)?,
                    committee_bits,
                })
            })
            .collect();
        aggregates.sort_by_key(|aggregate| {
            (
                core::cmp::Reverse(aggregate.data.slot),
                core::cmp::Reverse(aggregate.aggregation_bits.count_ones()),
                aggregate.data.beacon_block_root,
            )
        });
        aggregates
    }

    /// The `payload_attestations` of a block at `parent_slot + 1` on `parent_root`: the PTC
    /// messages for the parent, aggregated per vote. A member that holds several seats in
    /// the PTC has its bit set and its signature counted once for each, which is what
    /// `get_indexed_payload_attestation` verifies against.
    fn payload_attestations(
        &self,
        bls: &impl Bls,
        parent_state: &BeaconState,
        parent_root: Bytes32,
        parent_slot: Slot,
    ) -> Vec<PayloadAttestation> {
        let Some(messages) = self.payload_attestations.get(&(parent_root, parent_slot)) else {
            return Vec::new();
        };
        let Ok(ptc) = helpers::ptc(parent_state, parent_slot) else {
            return Vec::new();
        };
        let mut by_data: Vec<(PayloadAttestationData, Vec<&PayloadAttestationMessage>)> =
            Vec::new();
        for message in messages {
            match by_data.iter_mut().find(|(data, _)| *data == message.data) {
                Some((_, group)) => group.push(message),
                None => by_data.push((message.data, vec![message])),
            }
        }
        by_data
            .into_iter()
            .filter_map(|(data, group)| {
                let mut aggregation_bits = SszBitvector::new();
                let mut signatures = Vec::new();
                for (position, member) in ptc.iter().enumerate() {
                    if let Some(message) = group
                        .iter()
                        .find(|message| message.validator_index == *member)
                    {
                        let _ = aggregation_bits.set(position, true);
                        signatures.push(message.signature);
                    }
                }
                Some(PayloadAttestation {
                    aggregation_bits,
                    data,
                    signature: bls.aggregate_signatures(&signatures)?,
                })
            })
            .take(helpers::MAX_PAYLOAD_ATTESTATIONS)
            .collect()
    }

    /// The `sync_aggregate` of a block whose parent is `parent_root`, from the
    /// contributions signed over that root at `previous_slot`. Nobody, with the point at
    /// infinity, when none was seen.
    fn sync_aggregate(
        &self,
        bls: &impl Bls,
        previous_slot: Slot,
        parent_root: Bytes32,
    ) -> SyncAggregate {
        let mut sync_committee_bits = SszBitvector::new();
        let mut signatures = Vec::new();
        if let Some(contributions) = self.contributions.get(&(previous_slot, parent_root)) {
            for (subcommittee, contribution) in contributions.iter().enumerate() {
                let Some(contribution) = contribution else {
                    continue;
                };
                for position in 0..SYNC_SUBCOMMITTEE_SIZE {
                    if contribution.aggregation_bits.get(position) == Some(true) {
                        let _ = sync_committee_bits
                            .set(subcommittee * SYNC_SUBCOMMITTEE_SIZE + position, true);
                    }
                }
                signatures.push(contribution.signature);
            }
        }
        match bls.aggregate_signatures(&signatures) {
            Some(sync_committee_signature) => SyncAggregate {
                sync_committee_bits,
                sync_committee_signature,
            },
            None => empty_sync_aggregate(),
        }
    }
}

fn empty_sync_aggregate() -> SyncAggregate {
    SyncAggregate {
        sync_committee_bits: SszBitvector::new(),
        sync_committee_signature: G2_POINT_AT_INFINITY,
    }
}

/// Checks a sync contribution from the wire as far as including it requires: its
/// signature is the aggregate of the subcommittee members it names. `state` is the head's,
/// which is where the specification reads the committee from — the block the contribution
/// signs need not be held. The aggregator's selection proof and its outer signature are
/// the caller's to check (`gossip::on_contribution_and_proof`): they decide whether the
/// message may be relayed, not whether a block that carries the contribution is valid.
///
/// # Errors
///
/// [`Invalid`] naming the check that failed.
pub fn verify_contribution(
    bls: &impl Bls,
    state: &BeaconState,
    contribution: &SyncCommitteeContribution,
) -> Result<(), Invalid> {
    let subcommittee = at(contribution.subcommittee_index);
    ensure!(
        subcommittee < SYNC_COMMITTEE_SUBNET_COUNT,
        "the contribution names a subcommittee that does not exist"
    );
    let committee = sync_committee_at(state, contribution.slot);
    let pubkeys: Vec<[u8; 48]> = (0..SYNC_SUBCOMMITTEE_SIZE)
        .filter(|position| contribution.aggregation_bits.get(*position) == Some(true))
        .map(|position| committee.pubkeys[subcommittee * SYNC_SUBCOMMITTEE_SIZE + position])
        .collect();
    let root = Signing::of(state).root(
        helpers::DOMAIN_SYNC_COMMITTEE,
        helpers::epoch_at(contribution.slot),
        &contribution.beacon_block_root,
    );
    ensure!(
        bls.fast_aggregate_verify(&pubkeys, &root, &contribution.signature),
        "the contribution's signature is invalid"
    );
    Ok(())
}

// --- Proposal --------------------------------------------------------------------------------

/// What the proposer of a slot knows before it has a payload: where it builds, and what it
/// asks the execution engine for (`prepare_execution_payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalContext {
    /// The slot proposed in.
    pub slot: Slot,
    /// The proposer.
    pub proposer_index: u64,
    /// The head built on.
    pub parent_root: Bytes32,
    /// `should_build_on_full`: whether the block builds on the head's payload.
    pub build_on_full: bool,
    /// The execution blocks the engine is told: the head built on, safe, finalized.
    pub execution: ExecutionHead,
    /// `PayloadAttributes.timestamp`.
    pub timestamp: u64,
    /// `PayloadAttributes.prev_randao`.
    pub prev_randao: Bytes32,
    /// `PayloadAttributes.withdrawals`.
    pub withdrawals: Vec<Withdrawal>,
    /// The gas limit of the parent's bid: the target handed back to the engine, so that
    /// this proposer moves the limit nowhere.
    pub parent_gas_limit: u64,
    /// The signing context.
    pub signing: Signing,
    /// Whether the slot is of Heze or a later fork: which `ExecutionRequests` the
    /// payload's are read into.
    pub heze: bool,
    /// Whether the slot is a PQ one: which requests those are, and which signatures the
    /// block, its bid and its envelope carry.
    pub pq: bool,
}

impl ProposalContext {
    /// The epoch proposed in: what the RANDAO reveal signs.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        helpers::epoch_at(self.slot)
    }
}

/// `state.proposer_lookahead`, read for a slot of the state's epoch or the next.
pub(super) fn proposer_at(state: &BeaconState, slot: Slot) -> Option<u64> {
    let ahead = helpers::epoch_at(slot).checked_sub(helpers::current_epoch(state))?;
    state
        .proposer_lookahead
        .get(at(
            ahead.checked_mul(SLOTS_PER_EPOCH)? + slot.0 % SLOTS_PER_EPOCH
        ))
        .map(|index| index.0)
}

/// The proposal of `slot`, when its proposer is one `is_ours` accepts. `None` when it is
/// somebody else's slot, or the head is not older than the slot.
///
/// # Errors
///
/// [`Invalid`] when the proposal cannot be prepared: the head's state cannot be advanced,
/// or the head's payload — which the block would build on — was trusted with the anchor
/// and never seen, so the requests the block must repeat are unknown.
pub fn proposal_context(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    slot: Slot,
    is_ours: impl Fn(u64) -> bool,
) -> Result<Option<ProposalContext>, Invalid> {
    let head = store.head();
    let Some(head_state) = store.state(&head.root) else {
        return Ok(None);
    };
    if head.slot >= slot {
        return Ok(None);
    }
    // The lookahead answers without advancing the state when it reaches the slot.
    if proposer_at(head_state, slot).is_some_and(|proposer| !is_ours(proposer)) {
        return Ok(None);
    }
    let state = store.advanced(config, bls, head.root, slot)?;
    let proposer_index = helpers::beacon_proposer_index(&state);
    if !is_ours(proposer_index) {
        return Ok(None);
    }

    let build_on_full = store.should_build_on_full(&head, slot);
    let parent_requests = if build_on_full {
        Some(store.payload_requests(&head.root).ok_or(Invalid(
            "the head's payload was trusted with the anchor and never seen",
        ))?)
    } else {
        None
    };
    let parent_bid = &state.latest_execution_payload_bid;
    let mut execution = store
        .execution_head(&head)
        .ok_or(Invalid("the head is not in the store"))?;
    execution.head = if build_on_full {
        parent_bid.block_hash
    } else {
        parent_bid.parent_block_hash
    };
    Ok(Some(ProposalContext {
        slot,
        proposer_index,
        parent_root: head.root,
        build_on_full,
        execution,
        timestamp: state.genesis_time + slot.0 * config.slot_duration_ms / 1000,
        prev_randao: helpers::randao_mix(&state, helpers::current_epoch(&state)),
        withdrawals: payload_withdrawals(config, bls, &state, parent_requests)?,
        parent_gas_limit: parent_bid.gas_limit,
        signing: Signing::of(&state),
        heze: state.is_heze(),
        pq: state.is_pq(),
    }))
}

/// What the proposers among `validators` tell builders about their coming slots
/// (`get_upcoming_proposal_slots`, `get_signed_proposer_preferences` less the signature):
/// one per slot after `store`'s current one that the head state's lookahead gives to one
/// of them, each with the root it is signed over ([`Signing::preferences_root`]).
#[must_use]
pub fn proposer_preferences(
    config: &ChainConfig,
    store: &Store,
    validators: &[u64],
    fee_recipient: ExecutionAddress,
    target_gas_limit: u64,
) -> Option<Vec<(ProposerPreferences, Bytes32)>> {
    let head = store.head();
    let state = store.state(&head.root)?;
    let signing = Signing::of(state);
    let epoch_start = helpers::start_slot(helpers::current_epoch(state));
    let preferences = state
        .proposer_lookahead
        .iter()
        .enumerate()
        .map(|(offset, proposer)| (Slot(epoch_start.0 + offset as u64), *proposer))
        .filter(|(slot, proposer)| *slot > store.current_slot() && validators.contains(&proposer.0))
        .filter_map(|(proposal_slot, validator_index)| {
            Some(ProposerPreferences {
                dependent_root: store
                    .shuffling_dependent_root(head.root, helpers::epoch_at(proposal_slot))?,
                proposal_slot,
                validator_index,
                fee_recipient,
                target_gas_limit,
            })
        })
        .map(|preferences| {
            let root = signing.preferences_root(config, &preferences);
            (preferences, root)
        })
        .collect();
    Some(preferences)
}

/// The bid of a proposer that builds its own payload: no builder, no value, and the point
/// at infinity for a signature.
#[must_use]
pub fn self_build_bid(
    context: &ProposalContext,
    payload: &ExecutionPayload,
    execution_requests: &ExecutionRequests,
    blob_kzg_commitments: Vec<KzgCommitment>,
    fee_recipient: ExecutionAddress,
) -> SignedExecutionPayloadBid {
    let message = ExecutionPayloadBid {
        parent_block_hash: context.execution.head,
        parent_block_root: context.parent_root,
        block_hash: payload.block_hash,
        prev_randao: context.prev_randao,
        fee_recipient,
        gas_limit: payload.gas_limit,
        builder_index: BUILDER_INDEX_SELF_BUILD,
        slot: context.slot,
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: blob_kzg_commitments.into(),
        execution_requests_root: helpers::root(execution_requests),
    };
    // [Modified in PQ:EIP8530] `XMSSSignature()` where the point at infinity was.
    SignedExecutionPayloadBid {
        message,
        signature: if context.pq {
            [0; 96]
        } else {
            G2_POINT_AT_INFINITY
        },
        xmss_signature: context.pq.then(XmssSignature::default),
    }
}

/// What the proposer brings to its block: everything in it that is not read from the
/// store or the pool.
#[derive(Debug, Clone)]
pub struct BlockInputs {
    /// The proposer's signature over the epoch.
    pub randao_reveal: [u8; 96],
    /// [New in PQ:EIP8530] The proposer's VRF proof for the slot, which is the reveal
    /// from PQ on.
    pub vrf_reveal: Option<VrfProof>,
    /// Thirty-two bytes of the proposer's choosing.
    pub graffiti: Bytes32,
    /// The bid for the payload: [`self_build_bid`]'s, or a builder's.
    pub bid: SignedExecutionPayloadBid,
}

/// Builds the block of `context` around `inputs.bid`, filled from `pool`, with the state root its
/// own transition produces. The proposer signs the result.
///
/// Votes are taken only if the block still transitions with them: each candidate
/// attestation is tried against the state first, which also tells whether the chain has
/// its votes already, and should the filled block fail for any other reason, the block is built again with no votes at all — a bare block is a valid
/// proposal, a missed slot is not one.
///
/// # Errors
///
/// [`Invalid`] when the head moved out of the store since `context` was made, or even the
/// bare block does not transition (the bid or the RANDAO reveal is wrong).
pub fn produce_block(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &mut Store,
    pool: &Pool,
    context: &ProposalContext,
    inputs: BlockInputs,
) -> Result<BeaconBlock, Invalid> {
    let BlockInputs {
        randao_reveal,
        vrf_reveal,
        graffiti,
        bid,
    } = inputs;
    let state = store.advanced(config, bls, context.parent_root, context.slot)?;
    let parent_state = store
        .state(&context.parent_root)
        .ok_or(Invalid("the block's parent left the store"))?;
    let parent_slot = parent_state.latest_block_header.slot;

    let parent_execution_requests = if context.build_on_full {
        let requests = store
            .payload_requests(&context.parent_root)
            .cloned()
            .ok_or(Invalid("the parent's payload left the store"))?;
        // A full parent from before Heze holds the Gloas container; the first Heze
        // block carries the same requests in the new one, with no registration request.
        // Likewise a full parent from before PQ: the same requests, and none of PQ's.
        if state.is_pq() {
            requests.into_pq()
        } else if state.is_heze() {
            requests.into_heze()
        } else {
            requests
        }
    } else if state.is_pq() {
        ExecutionRequests::empty_pq()
    } else {
        ExecutionRequests::empty(state.is_heze())
    };

    let mut scratch = BeaconState::clone(&state);
    // The slashings heard that still slash someone, in the order `process_operations`
    // takes them: before the attestations.
    let proposer_slashings: Vec<ProposerSlashing> = pool
        .proposer_slashings
        .iter()
        .filter(|slashing| process_proposer_slashing(config, bls, &mut scratch, slashing).is_ok())
        .take(MAX_PROPOSER_SLASHINGS)
        .cloned()
        .collect();
    let attester_slashings: Vec<AttesterSlashing> = pool
        .attester_slashings
        .iter()
        .filter(|slashing| process_attester_slashing(config, bls, &mut scratch, slashing).is_ok())
        .take(MAX_ATTESTER_SLASHINGS_ELECTRA)
        .cloned()
        .collect();
    let mut committees = Vec::with_capacity(2);
    // One that adds nothing to what the chain has is left out: it earns nothing, and from
    // PQ on its signatures would be proved again.
    let mut adds_votes = |attestation: &Attestation| {
        process_attestation(
            config,
            bls,
            &mut scratch,
            attestation,
            parent_slot,
            &mut committees,
        ) == Ok(true)
    };
    // [Modified in PQ:EIP8530] The attestations carry no signature: the block proves
    // its voters' signatures together — `stark_merge_proofs` over the network aggregates
    // behind its attestations, and with them the signatures of the committees this node
    // heard more votes of than any aggregate brought. Without a proof the block carries
    // no attestation.
    let (attestations, proof) = if state.is_pq() {
        let (attestations, parts): (Vec<Attestation>, Vec<_>) = pool
            .on_chain_parts()
            .into_iter()
            .filter(|(attestation, _)| adds_votes(attestation))
            .take(MAX_ATTESTATIONS_PQ)
            .unzip();
        let epochs = [
            helpers::current_epoch(&state),
            helpers::previous_epoch(&state),
        ];
        let committees = epochs.map(|epoch| Committees::new(config, &state, epoch));
        let statements = attestations.iter().flat_map(|attestation| {
            let of_target = usize::from(attestation.data.target.epoch != epochs[0]);
            xmss::attestation_statements(&state, &committees[of_target], attestation)
        });
        // In the order of the attestations and, within each, of its committees.
        let mut merged = Vec::new();
        let mut signed = Vec::new();
        let mut signatures = Vec::new();
        for (statement, part) in statements.zip(parts.into_iter().flatten()) {
            match part {
                Proved::Merged(proof) => merged.push((statement, proof)),
                Proved::Signed(of_committee) => {
                    signed.push(statement);
                    signatures.push(of_committee);
                }
            }
        }
        let prove = || {
            if merged.is_empty() {
                bls.stark_prove_aggregates(&signed, &signatures)
            } else {
                bls.stark_merge_proofs(&merged, &signed, &signatures)
            }
        };
        match (!attestations.is_empty())
            .then(prove)
            .flatten()
            .and_then(|proof| AttestationProof::try_from(proof).ok())
        {
            Some(proof) => (attestations, Some(proof)),
            None => (Vec::new(), Some(AttestationProof::default())),
        }
    } else {
        let attestations = pool
            .on_chain_aggregates(bls)
            .into_iter()
            .filter(|attestation| adds_votes(attestation))
            .take(MAX_ATTESTATIONS_ELECTRA)
            .collect();
        (attestations, None)
    };
    drop(scratch);
    let previous_slot = Slot(context.slot.0 - 1);
    // [Modified in PQ:EIP8530] A PQ body has no payload attestations.
    let payload_attestations = if parent_slot == previous_slot && !state.is_pq() {
        pool.payload_attestations(bls, parent_state, context.parent_root, parent_slot)
    } else {
        Vec::new()
    };

    let body = |attestations: Vec<Attestation>,
                payload_attestations: Vec<PayloadAttestation>,
                sync_aggregate| BeaconBlockBody {
        randao_reveal,
        eth1_data: state.eth1_data,
        graffiti,
        proposer_slashings: proposer_slashings.clone().into(),
        attester_slashings: attester_slashings.clone().into(),
        attestations: attestations.into(),
        deposits: Default::default(),
        voluntary_exits: Default::default(),
        sync_aggregate,
        bls_to_execution_changes: Default::default(),
        signed_execution_payload_bid: bid.clone(),
        payload_attestations: payload_attestations.into(),
        parent_execution_requests: parent_execution_requests.clone(),
        vrf_reveal: vrf_reveal.clone(),
        proof: proof.clone(),
    };
    let block_with = |body| BeaconBlock {
        slot: context.slot,
        proposer_index: ValidatorIndex(context.proposer_index),
        parent_root: context.parent_root,
        state_root: ZERO_HASH,
        body,
    };
    let filled = block_with(body(
        attestations,
        payload_attestations,
        pool.sync_aggregate(bls, previous_slot, context.parent_root),
    ));
    let mut bare = block_with(body(Vec::new(), Vec::new(), empty_sync_aggregate()));
    if state.is_pq() {
        bare.body.proof = Some(AttestationProof::default());
    }

    let mut last = Invalid("no block was tried");
    for mut block in [filled, bare] {
        let mut post = BeaconState::clone(&state);
        match process_block(config, bls, &mut post, &block) {
            Ok(()) => {
                block.state_root = helpers::root(&post);
                return Ok(block);
            }
            Err(reason) => last = reason,
        }
    }
    Err(last)
}

/// The envelope that reveals a self-built payload: `builder.md`, "Constructing the
/// `SignedExecutionPayloadEnvelope`". The proposer signs it under `DOMAIN_BEACON_BUILDER`.
#[must_use]
pub fn envelope(
    block: &BeaconBlock,
    payload: ExecutionPayload,
    execution_requests: ExecutionRequests,
) -> ExecutionPayloadEnvelope {
    ExecutionPayloadEnvelope {
        payload,
        execution_requests,
        builder_index: block
            .body
            .signed_execution_payload_bid
            .message
            .builder_index,
        beacon_block_root: helpers::root(block),
        parent_beacon_block_root: block.parent_root,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use verity_types::beacon::{PayloadAttestationMessage, SignedBeaconBlock};

    use super::super::fork_choice::tests::state;
    use super::*;

    /// Signatures are opaque here: aggregation is concatenation-free bookkeeping, so the
    /// "aggregate" of n signatures is a signature whose first byte is n.
    struct CountingBls;

    impl Bls for CountingBls {
        fn verify(&self, _: &[u8; 48], _: &[u8; 32], _: &[u8; 96]) -> bool {
            true
        }
        fn fast_aggregate_verify(&self, _: &[[u8; 48]], _: &[u8; 32], _: &[u8; 96]) -> bool {
            true
        }
        fn aggregate_pubkeys(&self, _: &[[u8; 48]]) -> Option<[u8; 48]> {
            None
        }
        fn aggregate_signatures(&self, signatures: &[[u8; 96]]) -> Option<[u8; 96]> {
            if signatures.is_empty() {
                return None;
            }
            let mut aggregate = [0u8; 96];
            aggregate[0] = signatures.iter().map(|signature| signature[0]).sum();
            Some(aggregate)
        }
    }

    fn data(slot: u64) -> AttestationData {
        AttestationData {
            slot: Slot(slot),
            index: 0,
            beacon_block_root: [1; 32],
            source: Checkpoint::default(),
            target: Checkpoint::default(),
        }
    }

    fn vote(slot: u64, committee: u64, len: usize, positions: &[usize]) -> Attestation {
        let mut attestation = single_vote(
            &AttesterDuty {
                validator_index: 0,
                committee_index: committee,
                position: positions[0],
                committee_len: len,
                subnet: 0,
                aggregator: None,
            },
            data(slot),
            [1; 96],
        );
        for position in positions {
            let _ = attestation.aggregation_bits.set(*position, true);
        }
        attestation
    }

    fn set_bits(attestation: &Attestation) -> Vec<usize> {
        bits_of(attestation)
            .enumerate()
            .filter(|(_, set)| *set)
            .map(|(position, _)| position)
            .collect()
    }

    #[test]
    fn should_merge_disjoint_votes_and_keep_the_wider_of_overlapping_ones() {
        let mut pool = Pool::default();
        pool.insert_attestation(&CountingBls, vote(5, 0, 4, &[0]));
        pool.insert_attestation(&CountingBls, vote(5, 0, 4, &[2]));
        let merged = &pool.attestations[&data(5)][&0];
        assert_eq!(set_bits(merged), [0, 2]);
        assert_eq!(merged.signature[0], 2);

        // Overlapping and narrower: ignored. Overlapping and wider: replaces.
        pool.insert_attestation(&CountingBls, vote(5, 0, 4, &[0]));
        assert_eq!(set_bits(&pool.attestations[&data(5)][&0]), [0, 2]);
        pool.insert_attestation(&CountingBls, vote(5, 0, 4, &[0, 1, 3]));
        assert_eq!(set_bits(&pool.attestations[&data(5)][&0]), [0, 1, 3]);
    }

    #[test]
    fn should_know_an_aggregate_whose_voters_it_already_holds() {
        let mut pool = Pool::default();
        pool.insert_attestation(&CountingBls, vote(5, 0, 4, &[0, 2]));
        assert!(pool.covers(&vote(5, 0, 4, &[2]), 0));
        assert!(pool.covers(&vote(5, 0, 4, &[0, 2]), 0));
        assert!(!pool.covers(&vote(5, 0, 4, &[1]), 0));
        assert!(!pool.covers(&vote(5, 1, 4, &[2]), 1));
        assert_eq!(pool.aggregate(&data(5), 0).map(set_bits), Some(vec![0, 2]));
    }

    #[test]
    fn should_stagger_aggregators_by_their_place_in_the_aggregation_committee() {
        // 12-second slots: cutoffs at 4.8, 5.4, 6.0 and 6.6 s, broadcasts at 7.2 to 9.0 s.
        let cutoffs: Vec<u64> = (0..4).map(aggregation_cutoff_bps).collect();
        let dues: Vec<u64> = (0..4).map(aggregate_due_bps).collect();
        assert_eq!(cutoffs, [4000, 4500, 5000, 5500]);
        assert_eq!(dues, [6000, 6500, 7000, 7500]);
    }

    #[test]
    fn should_broadcast_an_aggregate_unless_one_received_has_all_its_attesters() {
        // The specification's table for an aggregate with attesters 0 and 1 of four.
        let aggregate = vote(5, 0, 4, &[0, 1]);
        let received = |aggregates: &[&[usize]]| {
            let mut pool = Pool::default();
            for positions in aggregates {
                pool.insert_aggregate(&vote(5, 0, 4, positions), 0, &[]);
            }
            pool.has_superset(&aggregate, 0)
        };
        assert!(!received(&[]));
        assert!(!received(&[&[0]]));
        assert!(received(&[&[0, 1, 2]]));
        assert!(received(&[&[0, 1]]));
        // Neither has both, though together they do.
        assert!(!received(&[&[0], &[1]]));
        assert!(!received(&[&[2, 3]]));
    }

    #[test]
    fn should_not_take_single_votes_for_a_received_aggregate() {
        let mut pool = Pool::default();
        pool.insert_vote(vote(5, 0, 4, &[0]), 0, XmssSignature::default());
        pool.insert_vote(vote(5, 0, 4, &[1]), 1, XmssSignature::default());
        assert!(!pool.has_superset(&vote(5, 0, 4, &[0, 1]), 0));
    }

    #[test]
    fn should_aggregate_one_committees_votes_in_committee_order() {
        let mut pool = Pool::default();
        assert!(pool.committee_votes(&data(5), 0, 4).is_none());
        pool.insert_vote(vote(5, 0, 4, &[2]), 2, XmssSignature::default());
        pool.insert_vote(vote(5, 0, 4, &[0]), 0, XmssSignature::default());
        pool.insert_vote(vote(5, 1, 4, &[3]), 3, XmssSignature::default());

        let (aggregate, signatures) = pool
            .committee_votes(&data(5), 0, 4)
            .expect("votes are held");
        assert_eq!(set_bits(&aggregate), [0, 2]);
        assert_eq!(aggregate.aggregation_bits.len(), 4);
        assert_eq!(aggregate.committee_bits.get(0), Some(true));
        assert_eq!(aggregate.committee_bits.get(1), Some(false));
        assert_eq!(signatures.len(), 2);
        // Another committee's votes are another aggregate.
        assert!(pool.committee_votes(&data(5), 2, 4).is_none());
    }

    #[test]
    fn should_take_each_committee_from_whichever_of_aggregate_and_votes_has_more_voters() {
        let mut pool = Pool::default();
        // Committee 0: an aggregate of three against two votes heard.
        pool.insert_vote(vote(5, 0, 4, &[0]), 0, XmssSignature::default());
        pool.insert_vote(vote(5, 0, 4, &[1]), 1, XmssSignature::default());
        pool.insert_aggregate(&vote(5, 0, 4, &[0]), 0, &[7]);
        pool.insert_aggregate(&vote(5, 0, 4, &[1, 2, 3]), 0, &[8]);
        // Committee 1: one vote in an aggregate against two heard.
        pool.insert_aggregate(&vote(5, 1, 4, &[2]), 1, &[9]);
        pool.insert_vote(vote(5, 1, 4, &[2]), 2, XmssSignature::default());
        pool.insert_vote(vote(5, 1, 4, &[3]), 3, XmssSignature::default());
        // Committee 2: an aggregate only.
        pool.insert_aggregate(&vote(5, 2, 4, &[0, 1]), 2, &[10]);
        // Committee 3: as many votes heard as the aggregate has.
        pool.insert_aggregate(&vote(5, 3, 4, &[1]), 3, &[11]);
        pool.insert_vote(vote(5, 3, 4, &[1]), 1, XmssSignature::default());

        let parts = pool.on_chain_parts();
        assert_eq!(parts.len(), 1);
        let (attestation, proved) = &parts[0];
        // The widest aggregate, not the union of the two; then the votes; then the
        // aggregate nobody's votes stand beside.
        assert_eq!(set_bits(attestation), [1, 2, 3, 6, 7, 8, 9, 13]);
        assert_eq!(attestation.aggregation_bits.len(), 16);
        assert_eq!(
            proved,
            &[
                Proved::Merged(vec![8]),
                Proved::Signed(vec![XmssSignature::default(); 2]),
                Proved::Merged(vec![10]),
                Proved::Signed(vec![XmssSignature::default()]),
            ]
        );
    }

    /// A block of this node's at `slot` on the head, filled from `pool`.
    pub(crate) fn produced(
        bls: &impl Bls,
        store: &mut Store,
        pool: &Pool,
        slot: u64,
    ) -> BeaconBlock {
        let config = ChainConfig::default();
        let context = proposal_context(&config, bls, store, Slot(slot), |_| true)
            .expect("it can be prepared")
            .expect("the slot is ours");
        let message = ExecutionPayloadBid {
            parent_block_hash: context.execution.head,
            parent_block_root: context.parent_root,
            block_hash: [slot as u8 ^ 0x5a; 32],
            prev_randao: context.prev_randao,
            fee_recipient: [0; 20],
            gas_limit: context.parent_gas_limit,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot: context.slot,
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: Default::default(),
            execution_requests_root: [0; 32],
        };
        let inputs = BlockInputs {
            randao_reveal: [0; 96],
            vrf_reveal: None,
            graffiti: [0; 32],
            bid: SignedExecutionPayloadBid {
                message,
                signature: G2_POINT_AT_INFINITY,
                xmss_signature: None,
            },
        };
        produce_block(&config, bls, store, pool, &context, inputs).expect("a block")
    }

    #[test]
    fn should_carry_only_votes_the_chain_does_not_have_yet() {
        let mut store = Store::new(state(64));
        let anchor = store.finalized().root;
        let vote_of = |slot: u64, root: Bytes32, positions: &[usize]| {
            let mut vote = vote(slot, 0, 2, positions);
            vote.data.beacon_block_root = root;
            vote.data.target.root = anchor;
            vote
        };
        let voters = |block: &BeaconBlock| -> Vec<(u64, Vec<usize>)> {
            let attestations = block.body.attestations.iter();
            attestations
                .map(|attestation| (attestation.data.slot.0, set_bits(attestation)))
                .collect()
        };
        let mut pool = Pool::default();
        pool.insert_attestation(&CountingBls, vote_of(2, anchor, &[0, 1]));
        pool.insert_attestation(&CountingBls, vote_of(3, anchor, &[0]));

        store.on_tick(Slot(5));
        let first = produced(&CountingBls, &mut store, &pool, 5);
        assert_eq!(voters(&first), [(3, vec![0]), (2, vec![0, 1])]);
        let signed = SignedBeaconBlock {
            message: first,
            signature: [0; 96],
            xmss_signature: None,
        };
        let parent = store
            .on_block(&ChainConfig::default(), &CountingBls, &signed, 0)
            .expect("the store takes it");

        // The pool still holds them all. The chain lacks one voter of slot 3, heard since,
        // and the votes for the block itself.
        pool.insert_attestation(&CountingBls, vote_of(3, anchor, &[1]));
        pool.insert_attestation(&CountingBls, vote_of(5, parent, &[0, 1]));
        store.on_tick(Slot(6));
        let second = produced(&CountingBls, &mut store, &pool, 6);
        assert_eq!(voters(&second), [(5, vec![0, 1]), (3, vec![0, 1])]);
    }

    #[test]
    fn should_keep_a_node_on_its_long_lived_subnets_for_a_period() {
        let mut node_id = [0u8; 32];
        node_id[0] = 0b1011_0100;
        // The last byte is the node's offset into the 256-epoch period.
        node_id[31] = 6;

        let mut config = ChainConfig::default();
        let before = subscribed_subnets(&config, &node_id, 0, false);
        assert_eq!(before.len(), 2);
        assert!(before.iter().all(|subnet| *subnet < 64));
        assert_eq!(before[1], (before[0] + 1) % 64);
        // Epoch 249 is the last of the node's first period: 249 + 6 < 256.
        assert_eq!(subscribed_subnets(&config, &node_id, 249, false), before);

        // PQ: one subnet of sixteen, from four bits of the identifier.
        let pq = subscribed_subnets(&config, &node_id, 0, true);
        assert_eq!(pq.len(), 1);
        assert!(pq[0] < 16);
        assert_eq!(subscribed_subnets(&config, &node_id, 249, true), pq);

        // The permutation of a period is one: two prefixes never share a subnet in it.
        let subnets: std::collections::HashSet<u8> = (0..16u8)
            .map(|prefix| {
                let mut id = node_id;
                id[0] = prefix << 4;
                subscribed_subnets(&config, &id, 250, true)[0]
            })
            .collect();
        assert_eq!(subnets.len(), 16);

        // As many as the network has; `ceillog2` bits of the identifier choose.
        config.attestation_subnet_count_pq = 1;
        assert_eq!(subscribed_subnets(&config, &node_id, 0, true), [0]);
        config.attestation_subnet_count_pq = 5;
        let chosen: std::collections::HashSet<u8> = (0..=255u8)
            .map(|first| {
                let mut id = node_id;
                id[0] = first;
                subscribed_subnets(&config, &id, 0, true)[0]
            })
            .collect();
        assert_eq!(chosen, (0..5).collect());
        config.subnets_per_node_pq = 2;
        let pair = subscribed_subnets(&config, &node_id, 0, true);
        assert_eq!(pair, [pair[0], (pair[0] + 1) % 5]);
        // Before PQ nothing of that applies.
        assert_eq!(subscribed_subnets(&config, &node_id, 0, false), before);
    }

    #[test]
    fn should_spread_the_committees_over_as_many_subnets_as_their_fork_has() {
        let mut config = ChainConfig::default();
        let gloas = state(64);
        let mut pq = gloas.clone();
        super::super::upgrade_to_heze(&config, &mut pq);
        super::super::upgrade_to_pq(&config, &mut pq).expect("the upgrade applies");
        // Committee 2 of the four in slot 37, the sixth of its epoch.
        let subnet =
            |config: &ChainConfig, state| attestation_subnet(config, state, 4, Slot(37), 2);
        assert_eq!(subnet(&config, &pq), 22 % 16);
        for count in [1, 5, 64] {
            config.attestation_subnet_count_pq = count;
            assert_eq!(u64::from(subnet(&config, &pq)), 22 % count);
            assert_eq!(subnet(&config, &gloas), 22);
        }
    }

    #[test]
    fn should_select_one_aggregator_in_sixteen_of_a_committee() {
        // A committee smaller than the target has every member aggregate.
        assert!(is_aggregator(15, &[7; 96]));
        let selected = (0..=255u8)
            .filter(|seed| is_aggregator(64, &[*seed; 96]))
            .count();
        // One in four of 256 proofs, give or take.
        assert!((40..90).contains(&selected), "{selected}");
        let sync = (0..=255u8)
            .filter(|seed| is_sync_committee_aggregator(&[*seed; 96]))
            .count();
        assert!((16..50).contains(&sync), "{sync}");
    }

    #[test]
    fn should_join_committees_in_order_into_one_on_chain_aggregate() {
        let mut pool = Pool::default();
        pool.insert_attestation(&CountingBls, vote(5, 1, 3, &[1]));
        pool.insert_attestation(&CountingBls, vote(5, 0, 2, &[0]));
        pool.insert_attestation(&CountingBls, vote(6, 0, 2, &[1]));

        let aggregates = pool.on_chain_aggregates(&CountingBls);
        // Newest slot first.
        assert_eq!(aggregates[0].data.slot, Slot(6));
        let joined = &aggregates[1];
        // Committee 0's two bits, then committee 1's three.
        assert_eq!(joined.aggregation_bits.len(), 5);
        assert_eq!(set_bits(joined), [0, 3]);
        assert_eq!(joined.committee_bits.get(0), Some(true));
        assert_eq!(joined.committee_bits.get(1), Some(true));
        assert_eq!(joined.signature[0], 2);
    }

    #[test]
    fn should_forget_votes_no_block_can_include_any_longer() {
        let mut pool = Pool::default();
        pool.insert_attestation(&CountingBls, vote(5, 0, 2, &[0]));
        pool.insert_payload_attestation(PayloadAttestationMessage {
            validator_index: ValidatorIndex(3),
            data: PayloadAttestationData {
                beacon_block_root: [1; 32],
                slot: Slot(5),
                payload_present: true,
                blob_data_available: true,
            },
            signature: [1; 96],
            xmss_signature: None,
        });

        pool.prune(Slot(7));
        assert_eq!(pool.attestations.len(), 1);
        assert_eq!(pool.payload_attestations.len(), 1);
        pool.prune(Slot(8));
        assert!(pool.payload_attestations.is_empty());
        pool.prune(Slot(5 + ATTESTATION_RETENTION + 1));
        assert!(pool.attestations.is_empty());
    }

    #[test]
    fn should_place_sync_contributions_by_subcommittee() {
        let mut pool = Pool::default();
        let contribution = |subcommittee: u64, positions: &[usize]| {
            let mut aggregation_bits = SszBitvector::new();
            for position in positions {
                let _ = aggregation_bits.set(*position, true);
            }
            SyncCommitteeContribution {
                slot: Slot(9),
                beacon_block_root: [4; 32],
                subcommittee_index: subcommittee,
                aggregation_bits,
                signature: [1; 96],
            }
        };
        pool.insert_contribution(&CountingBls, contribution(0, &[1]));
        pool.insert_contribution(&CountingBls, contribution(2, &[0, 127]));
        // Overlapping and narrower than what is held for subcommittee 2: ignored.
        pool.insert_contribution(&CountingBls, contribution(2, &[127]));
        // Disjoint — one member's message, say: merged.
        pool.insert_contribution(&CountingBls, contribution(2, &[5]));
        // A subcommittee that does not exist: ignored.
        pool.insert_contribution(&CountingBls, contribution(4, &[0]));

        let aggregate = pool.sync_aggregate(&CountingBls, Slot(9), [4; 32]);
        let set: Vec<usize> = (0..512)
            .filter(|position| aggregate.sync_committee_bits.get(*position) == Some(true))
            .collect();
        assert_eq!(set, [1, 256, 261, 383]);
        assert_eq!(aggregate.sync_committee_signature[0], 3);
        assert_eq!(
            pool.contribution(Slot(9), &[4; 32], 2)
                .map(|held| held.aggregation_bits.count_ones()),
            Some(3)
        );

        // Nothing seen for another root: nobody, and the point at infinity.
        let empty = pool.sync_aggregate(&CountingBls, Slot(9), [5; 32]);
        assert_eq!(empty.sync_committee_bits.count_ones(), 0);
        assert_eq!(empty.sync_committee_signature, G2_POINT_AT_INFINITY);
    }
}
