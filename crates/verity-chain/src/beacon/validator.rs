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
use verity_types::beacon::preset::MAX_ATTESTATIONS_PQ;
use verity_types::beacon::{
    Attestation, AttestationData, AttestationProof, BeaconBlock, BeaconBlockBody, BeaconState,
    Checkpoint, Epoch, ExecutionAddress, ExecutionPayload, ExecutionPayloadBid,
    ExecutionPayloadEnvelope, ExecutionRequests, Fork, KzgCommitment, PayloadAttestation,
    PayloadAttestationData, PayloadAttestationMessage, ProposerPreferences,
    SignedExecutionPayloadBid, SyncAggregate, SyncCommittee, SyncCommitteeContribution, VrfProof,
    Withdrawal, XmssSignature,
};
use verity_types::{Bytes32, Slot, ValidatorIndex, ZERO_HASH};

use super::block::{payload_withdrawals, process_attestation, process_block};
use super::fork_choice::{ExecutionHead, PayloadStatus};
use super::helpers::{
    self, BUILDER_INDEX_SELF_BUILD, Committees, EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
    G2_POINT_AT_INFINITY, MAX_ATTESTATIONS_ELECTRA, SLOTS_PER_EPOCH, at,
};
use super::{Bls, ChainConfig, Invalid, Store, ensure, process_slots, xmss};

/// `ATTESTATION_SUBNET_COUNT`.
pub const ATTESTATION_SUBNET_COUNT: u64 = 64;
/// `SYNC_COMMITTEE_SUBNET_COUNT`.
pub const SYNC_COMMITTEE_SUBNET_COUNT: usize = 4;
/// `TARGET_AGGREGATORS_PER_COMMITTEE` and `TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE`.
const TARGET_AGGREGATORS: usize = 16;
/// `AGGREGATE_DUE_BPS_GLOAS` and `CONTRIBUTION_DUE_BPS_GLOAS`, in basis points of a slot.
pub const AGGREGATE_DUE_BPS: u64 = 5000;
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

    /// `compute_signing_root(object, get_domain(state, domain_type, epoch))`.
    #[must_use]
    pub fn root(&self, domain_type: u8, epoch: Epoch, object: &impl HashTreeRoot) -> Bytes32 {
        let version = if epoch < self.fork.epoch {
            self.fork.previous_version
        } else {
            self.fork.current_version
        };
        let domain = helpers::compute_domain(domain_type, version, self.genesis_validators_root);
        helpers::signing_root(object, domain)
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

/// The head's state at the first slot of `epoch`, when the head is older than that: the
/// state an attester of that epoch reads its source and committees from.
fn state_in_epoch(
    config: &ChainConfig,
    bls: &impl Bls,
    state: &BeaconState,
    epoch: Epoch,
) -> Result<Option<BeaconState>, Invalid> {
    if helpers::current_epoch(state) >= epoch {
        return Ok(None);
    }
    let mut advanced = state.clone();
    process_slots(config, bls, &mut advanced, helpers::start_slot(epoch))?;
    Ok(Some(advanced))
}

/// `ATTESTATION_SUBNET_COUNT_PQ`.
pub const ATTESTATION_SUBNET_COUNT_PQ: u64 = 16;

/// `compute_subnet_for_attestation`, among the subnets of `state`'s fork. Below 64 by the
/// modulus.
#[must_use]
pub const fn attestation_subnet(
    state: &BeaconState,
    committees_per_slot: u64,
    slot: Slot,
    committee_index: u64,
) -> u8 {
    // [Modified in PQ:EIP8530]
    let subnets = if state.is_pq() {
        ATTESTATION_SUBNET_COUNT_PQ
    } else {
        ATTESTATION_SUBNET_COUNT
    };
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
    store: &Store,
    slot: Slot,
    validators: &[u64],
) -> Result<SlotVotes, Invalid> {
    let head = store.head();
    ensure!(head.slot <= slot, "the head is ahead of the slot");
    let head_state = store
        .state(&head.root)
        .ok_or(Invalid("the head is not in the store"))?;
    let epoch = helpers::epoch_at(slot);
    let advanced = state_in_epoch(config, bls, head_state, epoch)?;
    let state = advanced.as_ref().unwrap_or(head_state);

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
                    subnet: attestation_subnet(state, committees.per_slot, slot, committee_index),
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
/// `data_available` is `is_data_available` for the block of `slot`, which the caller that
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
    let payload_present = store.is_payload_timely(&head.root);
    Ok(Some(PtcVote {
        signing: Signing::of(state),
        data: PayloadAttestationData {
            beacon_block_root: head.root,
            slot,
            payload_present,
            blob_data_available: data_available(&head.root),
        },
        members,
    }))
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

    /// [New in PQ:EIP8530] Records the voters of a verified aggregate of one committee,
    /// for [`Self::covers`]. Its proof is not kept: a block's proof is made from the
    /// votes' own signatures ([`Self::insert_vote`]), and an aggregate has none.
    pub fn insert_aggregate(&mut self, aggregate: &Attestation, committee: u64) {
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

    /// [New in PQ:EIP8530] `compute_on_chain_aggregate` over the votes whose signatures
    /// are held: per attested data, the committees joined in committee order, and for
    /// each committee the signatures of its voters in committee order — one list per
    /// statement of `get_attestation_statements`. Newest slot first.
    fn on_chain_votes(&self) -> Vec<(Attestation, Vec<Vec<XmssSignature>>)> {
        let mut aggregates: Vec<_> = self
            .votes
            .iter()
            .filter_map(|(data, by_committee)| {
                let lengths = self.attestations.get(data)?;
                let mut aggregation_bits = ProgressiveBitlist::new();
                let mut committee_bits = SszBitvector::new();
                let mut signatures = Vec::with_capacity(by_committee.len());
                for (committee, votes) in by_committee {
                    let length = lengths.get(committee)?.aggregation_bits.len();
                    let _ = committee_bits.set(at(*committee), true);
                    (0..length).for_each(|position| {
                        aggregation_bits.push(votes.contains_key(&position));
                    });
                    signatures.push(votes.values().cloned().collect());
                }
                let attestation = Attestation {
                    aggregation_bits: aggregation_bits.into(),
                    data: *data,
                    signature: [0; 96],
                    committee_bits,
                };
                Some((attestation, signatures))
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
    store: &Store,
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
    let mut state = head_state.clone();
    process_slots(config, bls, &mut state, slot)?;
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
/// of them. Each is signed under `DOMAIN_PROPOSER_PREFERENCES` at its slot's epoch.
#[must_use]
pub fn proposer_preferences(
    store: &Store,
    validators: &[u64],
    fee_recipient: ExecutionAddress,
    target_gas_limit: u64,
) -> Option<(Signing, Vec<ProposerPreferences>)> {
    let head = store.head();
    let state = store.state(&head.root)?;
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
        .collect();
    Some((Signing::of(state), preferences))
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
/// attestation is tried against the state first, and should the filled block fail for any
/// other reason, the block is built again with no votes at all — a bare block is a valid
/// proposal, a missed slot is not one.
///
/// # Errors
///
/// [`Invalid`] when the head moved out of the store since `context` was made, or even the
/// bare block does not transition (the bid or the RANDAO reveal is wrong).
pub fn produce_block(
    config: &ChainConfig,
    bls: &impl Bls,
    store: &Store,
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
    let parent_state = store
        .state(&context.parent_root)
        .ok_or(Invalid("the block's parent left the store"))?;
    let parent_slot = parent_state.latest_block_header.slot;
    let mut state = parent_state.clone();
    process_slots(config, bls, &mut state, context.slot)?;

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

    let mut scratch = state.clone();
    let mut committees = Vec::with_capacity(2);
    let mut try_attestation = |attestation: &Attestation| {
        process_attestation(
            config,
            bls,
            &mut scratch,
            attestation,
            parent_slot,
            &mut committees,
        )
        .is_ok()
    };
    // [Modified in PQ:EIP8530] The attestations carry no signature: the block proves
    // its voters' signatures together, here from the signatures themselves. Without a
    // proof the block carries no attestation.
    let (attestations, proof) = if state.is_pq() {
        let (attestations, signatures): (Vec<Attestation>, Vec<_>) = pool
            .on_chain_votes()
            .into_iter()
            .filter(|(attestation, _)| try_attestation(attestation))
            .take(MAX_ATTESTATIONS_PQ)
            .unzip();
        let epochs = [
            helpers::current_epoch(&state),
            helpers::previous_epoch(&state),
        ];
        let committees = epochs.map(|epoch| Committees::new(config, &state, epoch));
        let statements: Vec<_> = attestations
            .iter()
            .flat_map(|attestation| {
                let of_target = usize::from(attestation.data.target.epoch != epochs[0]);
                xmss::attestation_statements(&state, &committees[of_target], attestation)
            })
            .collect();
        let signatures: Vec<_> = signatures.into_iter().flatten().collect();
        match (!attestations.is_empty())
            .then(|| bls.stark_prove_aggregates(&statements, &signatures))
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
            .filter(|attestation| try_attestation(attestation))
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
        proposer_slashings: Default::default(),
        attester_slashings: Default::default(),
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
        let mut post = state.clone();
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
mod tests {
    use verity_types::beacon::PayloadAttestationMessage;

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
