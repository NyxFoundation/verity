//! Validator duties: what this node's validators owe in each slot, performed on time.
//!
//! One task, driven by the slot clock (`docs/design/concurrency.md`: duties follow the
//! clock, never an import). It owns the keys and nothing of the chain: at each deadline it
//! asks the chain task what to sign, signs, hands the product back to the chain task —
//! waiting for room, never dropped — and publishes it.
//!
//! | When in the slot | Duty |
//! |---|---|
//! | start | propose: have the engine build a payload, sign the block around its bid — or around a builder's that pays more — then publish the payload's data columns and reveal it in an envelope; announce proposer preferences (once an epoch, when a target gas limit is set) |
//! | 25 % (`ATTESTATION_DUE_BPS_GLOAS`) | attest to the head; sign the head root as a sync-committee member |
//! | 50 % (`AGGREGATE_DUE_BPS_GLOAS`, `CONTRIBUTION_DUE_BPS_GLOAS`) | as a selected aggregator, broadcast the committee's aggregate or the sync subcommittee's contribution |
//! | 75 % (`PAYLOAD_ATTESTATION_DUE_BPS`) | as a PTC member, say whether the slot's payload was seen in time and its data is here |
//!
//! Nothing is signed while the node is syncing, behind, or its head is optimistic: a vote for a head
//! nobody executed is a vote for nothing known.
//!
//! # A builder's bid
//!
//! Builders are told what a proposer wants only if the operator says so (`--target-gas-limit`):
//! without announced preferences no bid for this node's slots passes gossip validation, and
//! every proposal is self-built. With them, the best valid bid heard for the slot and parent
//! is taken when it pays the proposer more than the engine's own payload would
//! (`bid.value` against `blockValue`). The builder then owes the payload and its columns;
//! this node reveals nothing for that slot. A bid the block cannot be built around falls
//! back to the self-built payload.

use std::sync::Arc;

use libssz::SszEncode;
use tokio::sync::{Mutex, watch};
use verity_chain::beacon::Bls as _;
use verity_chain::beacon::das;
use verity_chain::beacon::fork_choice::{ATTESTATION_DUE_BPS, PAYLOAD_ATTESTATION_DUE_BPS};
use verity_chain::beacon::gossip::SEEN;
use verity_chain::beacon::helpers::{
    DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER,
    DOMAIN_BEACON_PROPOSER, DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_PTC_ATTESTER, DOMAIN_RANDAO,
    DOMAIN_SELECTION_PROOF, DOMAIN_SYNC_COMMITTEE, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
};
use verity_chain::beacon::validator::{
    self, AGGREGATE_DUE_BPS, AggregateInputs, AttesterDuty, ProposalContext, SlotVotes,
};
use verity_chain::beacon::woof;
use verity_crypto::kzg::Kzg;
use verity_p2p::beacon::{BeaconHandle, GossipKind, GossipTopic};
use verity_types::beacon::{
    AggregateAndProof, Attestation, AttestationProof, ContributionAndProof, DataColumnSidecar,
    Epoch, ExecutionAddress, KzgProof, NUMBER_OF_COLUMNS, PayloadAttestationMessage,
    SignedAggregateAndProof, SignedBeaconBlock, SignedContributionAndProof,
    SignedExecutionPayloadEnvelope, SignedProposerPreferences, SingleAttestation,
    SyncAggregatorSelectionData, SyncCommitteeMessage,
};
use verity_types::{Bytes32, Slot, ValidatorIndex};

use super::chain::{BlstVerifier, ChainHandle, Clock, Gossip, Validators};
use super::config::{ForkDigests, epoch_of};
use super::engine::EngineClient;
use super::signer::Signer;
use super::woof::WoofHandle;

/// Gwei to wei: a bid's value is in the one, the engine's block value in the other.
const WEI_PER_GWEI: u128 = 1_000_000_000;

/// How far behind the wall clock the head may be before the node counts as syncing and
/// performs no duty: one epoch.
const SYNCED_WITHIN_SLOTS: u64 = 32;

/// Where in the slot the wait for the last aggregate's proof ends: the next slot's
/// proposal is not held up for it.
const LAST_PROOF_BPS: u64 = 9500;

/// A proof of one committee's votes, as far as it has come.
enum Proof {
    Running(tokio::task::JoinHandle<Option<Vec<u8>>>),
    Done(Vec<u8>),
    Failed,
}

/// One aggregate this node proves in a slot.
struct Build {
    aggregate: Attestation,
    proof: Proof,
    /// Whether one of this node's aggregators has broadcast it.
    broadcast: bool,
}

/// The aggregates this node's aggregators prove in one slot, and which aggregator
/// broadcasts which.
#[derive(Default)]
struct SlotProofs {
    builds: Vec<Build>,
    assigned: Vec<(u64, usize)>,
}

/// Everything the duty task works with.
pub struct Duties {
    /// The slot clock.
    pub clock: Clock,
    /// The chain task.
    pub chain: ChainHandle,
    /// Where signed products are published.
    pub network: BeaconHandle,
    /// Where this node's aggregates are broadcast from PQ on.
    pub woof: WoofHandle,
    /// Every digest of the network: a message's topic is of its own slot's.
    pub fork_digests: ForkDigests,
    /// The engine payloads are built by.
    pub engine: EngineClient,
    /// The keys, behind their slashing protection.
    pub signer: Signer,
    /// Where a proposed payload's fees go.
    pub fee_recipient: ExecutionAddress,
    /// What a proposed block carries as graffiti.
    pub graffiti: Bytes32,
    /// Held by the peer task for the length of a range sync.
    pub syncing: Arc<Mutex<()>>,
    /// Extends a proposed payload's blobs into the cells of its data columns.
    pub kzg: Arc<Kzg>,
    /// The gas limit this node's proposers steer toward. Setting it is also what announces
    /// proposer preferences, and so what admits builders' bids.
    pub target_gas_limit: Option<u64>,
    /// The epoch preferences were last announced in.
    pub announced: Option<Epoch>,
}

impl Duties {
    /// Runs until `shutdown` fires.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let validators: Validators = Arc::from(self.signer.indices());
        tracing::info!(count = validators.len(), "validator duties started");
        let mut slot = Slot(self.clock.position().0.0 + 1);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                () = self.slot(slot, &validators) => {}
            }
            slot = Slot(slot.0.max(self.clock.position().0.0) + 1);
        }
    }

    /// One slot's duties, each at its deadline.
    async fn slot(&mut self, slot: Slot, validators: &Validators) {
        tokio::time::sleep(self.clock.until(slot, 0)).await;
        if self.ready(slot) {
            self.propose(slot, validators).await;
            // After the block, which is waited for: each of an epoch's announcements is
            // a signature, and a record synced to disk before it.
            self.announce(slot, validators).await;
        }
        tokio::time::sleep(self.clock.until(slot, ATTESTATION_DUE_BPS)).await;
        let votes = if self.ready(slot) {
            self.vote(slot, validators).await
        } else {
            None
        };
        // [Modified in PQ:EIP8530] An aggregator has a cutoff and a broadcast of its own,
        // by its place in the aggregation committee, and the last of them is as late as
        // the PTC vote: the rest of the slot is one schedule.
        if self.signer.is_xmss() {
            return self.prove_and_vote(slot, validators, votes.as_ref()).await;
        }
        tokio::time::sleep(self.clock.until(slot, AGGREGATE_DUE_BPS)).await;
        if let Some(votes) = votes
            && self.ready(slot)
        {
            self.aggregate(slot, &votes).await;
        }
        tokio::time::sleep(self.clock.until(slot, PAYLOAD_ATTESTATION_DUE_BPS)).await;
        if self.ready(slot) {
            self.payload_vote(slot, validators).await;
        }
    }

    /// The rest of a slot from PQ on: each aggregator among this node's validators stops
    /// collecting at its cutoff and starts proving, and broadcasts when its aggregate is
    /// due; the PTC vote goes out at its own deadline between them.
    async fn prove_and_vote(
        &mut self,
        slot: Slot,
        validators: &Validators,
        votes: Option<&SlotVotes>,
    ) {
        enum Step {
            Cutoff(AttesterDuty, u64),
            PayloadVote,
            Due(AttesterDuty),
        }
        let mut steps = vec![(PAYLOAD_ATTESTATION_DUE_BPS, Step::PayloadVote)];
        for duty in votes.iter().flat_map(|votes| &votes.attesters) {
            if let Some(position) = duty.aggregator {
                let cutoff = validator::aggregation_cutoff_bps(position);
                steps.push((cutoff, Step::Cutoff(*duty, position)));
                steps.push((validator::aggregate_due_bps(position), Step::Due(*duty)));
            }
        }
        // Stable: at one instant the PTC vote goes first.
        steps.sort_by_key(|(bps, _)| *bps);
        let deadlines: Vec<u64> = steps.iter().map(|(bps, _)| *bps).collect();

        let mut proofs = SlotProofs::default();
        for (index, (bps, step)) in steps.into_iter().enumerate() {
            tokio::time::sleep(self.clock.until(slot, bps)).await;
            if !self.ready(slot) {
                continue;
            }
            match (step, votes) {
                (Step::PayloadVote, _) => self.payload_vote(slot, validators).await,
                (Step::Cutoff(duty, position), Some(votes)) => {
                    self.start_aggregate(slot, votes, &duty, position, &mut proofs)
                        .await;
                }
                (Step::Due(duty), Some(votes)) => {
                    // A proof still running may not hold the next duty up.
                    let patience = deadlines.get(index + 1).copied().unwrap_or(LAST_PROOF_BPS);
                    let wait = self.clock.until(slot, patience);
                    self.broadcast_aggregate(slot, votes, &duty, wait, &mut proofs)
                        .await;
                }
                (Step::Cutoff(..) | Step::Due(..), None) => {}
            }
        }
    }

    /// "Construct aggregate": what the pool heard from the aggregator's committee by its
    /// cutoff, handed to the prover. Another of this node's aggregators that already took
    /// the same votes shares its proof.
    async fn start_aggregate(
        &self,
        slot: Slot,
        votes: &SlotVotes,
        duty: &AttesterDuty,
        position: u64,
        proofs: &mut SlotProofs,
    ) {
        let asked = self
            .chain
            .aggregate_inputs(votes.attestation, duty.committee_index)
            .await;
        let Ok(Some(inputs)) = asked else {
            return;
        };
        let voters = inputs.aggregate.aggregation_bits.count_ones();
        let build = match proofs
            .builds
            .iter()
            .position(|build| build.aggregate == inputs.aggregate)
        {
            Some(build) => build,
            None => {
                let AggregateInputs {
                    aggregate,
                    statements,
                    signatures,
                } = inputs;
                // Seconds of work, on a thread that may block.
                let task = tokio::task::spawn_blocking(move || {
                    BlstVerifier.stark_prove_aggregates(&statements, &[signatures])
                });
                proofs.builds.push(Build {
                    aggregate,
                    proof: Proof::Running(task),
                    broadcast: false,
                });
                proofs.builds.len() - 1
            }
        };
        proofs.assigned.push((duty.validator_index, build));
        tracing::debug!(
            slot = slot.0,
            aggregator = duty.validator_index,
            committee = duty.committee_index,
            position,
            voters,
            "aggregating"
        );
    }

    /// "Broadcast aggregate": signed and published when its proof is there, unless an
    /// aggregate with all its attesters is already out (`should_broadcast_aggregate`).
    async fn broadcast_aggregate(
        &mut self,
        slot: Slot,
        votes: &SlotVotes,
        duty: &AttesterDuty,
        wait: std::time::Duration,
        proofs: &mut SlotProofs,
    ) {
        let Some((_, build)) = proofs
            .assigned
            .iter()
            .find(|(validator, _)| *validator == duty.validator_index)
        else {
            return;
        };
        let build = &mut proofs.builds[*build];
        if let Proof::Running(task) = &mut build.proof {
            build.proof = match tokio::time::timeout(wait, task).await {
                Ok(Ok(Some(proof))) => Proof::Done(proof),
                Ok(_) => Proof::Failed,
                Err(_) => {
                    tracing::warn!(
                        slot = slot.0,
                        aggregator = duty.validator_index,
                        "aggregate not proved in time"
                    );
                    return;
                }
            };
        }
        let Proof::Done(proof) = &build.proof else {
            tracing::warn!(
                slot = slot.0,
                aggregator = duty.validator_index,
                "aggregate not proved"
            );
            return;
        };
        // One of this node's own aggregators has broadcast these attesters already: no
        // leaf is spent on a message gossip would ignore.
        if build.broadcast {
            return;
        }
        let Ok(proof) = AttestationProof::try_from(proof.clone()) else {
            return;
        };
        let aggregate = build.aggregate.clone();
        let voters = aggregate.aggregation_bits.count_ones();
        let message = AggregateAndProof {
            proof: Some(proof),
            aggregator_index: ValidatorIndex(duty.validator_index),
            aggregate,
            selection_proof: [0; 96],
        };
        // [Modified in PQ:EIP8529] The aggregator signs the header — the aggregate with
        // the root of its proof's chunks where the proof is — at the same leaf.
        let Ok(header) = woof::header(&message) else {
            tracing::error!(slot = slot.0, "proof chunks could not be computed");
            return;
        };
        let root = votes
            .signing
            .root(DOMAIN_AGGREGATE_AND_PROOF, epoch_of(slot), &header);
        let Some(signature) = self.signer.sign(duty.validator_index, &root) else {
            return;
        };
        let signed = SignedAggregateAndProof {
            xmss_signature: signature.xmss,
            signature: signature.bls,
            message,
        };
        // Through gossip's own validation, as a peer's would go: it is what refuses an
        // aggregate a received one already covers, and what records this one as seen.
        match self.chain.submit(Gossip::Aggregate(signed.clone())).await {
            Ok(()) => {}
            Err(reason) if reason == SEEN => return,
            Err(reason) => {
                return tracing::warn!(slot = slot.0, aggregator = duty.validator_index, %reason, "own aggregate rejected");
            }
        }
        build.broadcast = true;
        // Over Waggle, in chunks (EIP-8529): the topic is not on gossipsub in this fork.
        self.woof.broadcast(signed);
        tracing::info!(
            slot = slot.0,
            aggregator = duty.validator_index,
            committee = duty.committee_index,
            voters,
            "aggregated"
        );
    }

    /// Whether the node is at the chain's tip, on a judged head, and so may sign. A range
    /// sync in progress means the head is a block on the way to the tip, however close:
    /// a proposal on it would fork the chain and a vote for it would be for the past.
    fn ready(&self, slot: Slot) -> bool {
        let view = self.chain.view();
        !view.optimistic
            && view.head.slot.0 + SYNCED_WITHIN_SLOTS >= slot.0
            && self.syncing.try_lock().is_ok()
    }

    /// Publishes a message of `slot` on the topic of the digest in force then.
    async fn publish(&self, kind: GossipKind, what: &'static str, slot: Slot, payload: Vec<u8>) {
        let topic = GossipTopic::new(kind, self.fork_digests.at(slot));
        if let Err(error) = self.network.publish(topic, payload).await {
            tracing::warn!(slot = slot.0, %error, "{what} not published");
        }
    }

    /// Tells builders what this node's proposers want of their coming slots: once an
    /// epoch, for every slot the lookahead gives them, each announced once.
    async fn announce(&mut self, slot: Slot, validators: &Validators) {
        let Some(target_gas_limit) = self.target_gas_limit else {
            return;
        };
        if self.announced == Some(epoch_of(slot)) {
            return;
        }
        let asked = self
            .chain
            .preferences(Arc::clone(validators), self.fee_recipient, target_gas_limit)
            .await;
        let Ok(Some(preferences)) = asked else {
            return;
        };
        self.announced = Some(epoch_of(slot));
        for (message, root) in preferences {
            let proposal_slot = message.proposal_slot;
            let Some(signature) = self.signer.sign(message.validator_index.0, &root) else {
                continue;
            };
            let signed = SignedProposerPreferences {
                xmss_signature: signature.xmss,
                signature: signature.bls,
                message,
            };
            let payload = signed.to_ssz();
            // The same validation a peer's preferences pass, which is also what lets a
            // bid for the slot be measured against them.
            match self.chain.submit(Gossip::Preferences(signed)).await {
                Ok(()) => {
                    // On the topic of now, whatever the fork of the slot proposed: nobody
                    // has to be on the next one's yet.
                    self.publish(
                        GossipKind::ProposerPreferences,
                        "proposer preferences",
                        slot,
                        payload,
                    )
                    .await;
                    tracing::info!(
                        proposal_slot = proposal_slot.0,
                        target_gas_limit,
                        "proposer preferences announced"
                    );
                }
                Err(reason) if reason == SEEN => {}
                Err(reason) => {
                    tracing::warn!(proposal_slot = proposal_slot.0, %reason, "own proposer preferences refused");
                }
            }
        }
    }

    async fn propose(&mut self, slot: Slot, validators: &Validators) {
        let context = match self.chain.proposal(slot, Arc::clone(validators)).await {
            Ok(Some(context)) => context,
            Ok(None) => return,
            Err(reason) => return tracing::warn!(slot = slot.0, %reason, "proposal not prepared"),
        };
        if let Err(reason) = self.propose_with(context).await {
            tracing::error!(slot = slot.0, reason, "slot not proposed");
        }
    }

    async fn propose_with(&mut self, context: ProposalContext) -> Result<(), String> {
        let (slot, epoch, proposer) = (context.slot, context.epoch(), context.proposer_index);
        let signing = context.signing;
        let target_gas_limit = self.target_gas_limit.unwrap_or(context.parent_gas_limit);
        let built = self
            .engine
            .build(&context, self.fee_recipient, target_gas_limit)
            .await
            .map_err(|error| error.to_string())?;
        // [Modified in PQ:EIP8530] The reveal is the proposer's VRF proof for the slot.
        let (randao_reveal, vrf_reveal) = self
            .signer
            .reveal(proposer, slot, &signing.root(DOMAIN_RANDAO, epoch, &epoch))
            .ok_or("the proposer's key is not held")?;
        let own_bid = validator::self_build_bid(
            &context,
            &built.payload,
            &built.execution_requests,
            built.blob_kzg_commitments,
            built.payload.fee_recipient,
        );
        // A builder's bid is taken when it pays the proposer more than building does.
        let offered = self
            .chain
            .bid(slot, context.parent_root, context.execution.head)
            .await
            .ok()
            .flatten()
            .filter(|bid| u128::from(bid.message.value) * WEI_PER_GWEI > built.value_wei);
        let mut builders_block = None;
        if let Some(bid) = offered {
            let (builder, value) = (bid.message.builder_index, bid.message.value);
            match self
                .chain
                .produce(
                    context.clone(),
                    randao_reveal,
                    vrf_reveal.clone(),
                    self.graffiti,
                    bid,
                )
                .await
            {
                Ok(block) => {
                    tracing::info!(slot = slot.0, builder, value, "builder's bid taken");
                    builders_block = Some(block);
                }
                Err(reason) => {
                    tracing::warn!(slot = slot.0, builder, %reason, "builder's bid unusable; self-building");
                }
            }
        }
        let self_built = builders_block.is_none();
        let block = match builders_block {
            Some(block) => block,
            None => self
                .chain
                .produce(context, randao_reveal, vrf_reveal, self.graffiti, own_bid)
                .await
                .map_err(|reason| reason.to_string())?,
        };

        let signature = self
            .signer
            .sign_block(
                proposer,
                slot,
                &signing.root(DOMAIN_BEACON_PROPOSER, epoch, &block),
            )
            .ok_or("slashing protection forbids a block for this slot")?;
        let signed = SignedBeaconBlock {
            xmss_signature: signature.xmss,
            signature: signature.bls,
            message: block,
        };
        let envelope =
            validator::envelope(&signed.message, built.payload, built.execution_requests);
        let signature = self
            .signer
            .sign(
                proposer,
                &signing.root(DOMAIN_BEACON_BUILDER, epoch, &envelope),
            )
            .ok_or("the payload envelope could not be signed")?;
        let signed_envelope = SignedExecutionPayloadEnvelope {
            xmss_signature: signature.xmss,
            signature: signature.bls,
            message: envelope,
        };

        // The chain task runs the same transition on it that it runs on anyone's block: a
        // block this node would reject is not published.
        let root = self
            .chain
            .import_block(signed.clone())
            .await
            .map_err(|reason| format!("own block rejected: {reason}"))?;
        self.publish(GossipKind::BeaconBlock, "block", slot, signed.to_ssz())
            .await;
        tracing::info!(
            slot = slot.0,
            proposer,
            root = %hex::encode(root),
            attestations = signed.message.body.attestations.len(),
            payload_attestations = signed.message.body.payload_attestations.len(),
            sync_participants = signed.message.body.sync_aggregate.sync_committee_bits.count_ones(),
            self_built,
            "proposed"
        );
        if !self_built {
            // The payload and its columns are the builder's to reveal.
            return Ok(());
        }

        // Published before this node has checked its own columns, unlike the block: the
        // check costs seconds for a full block's blobs, the payload is due at the PTC's
        // deadline, and what it could find — an engine whose proofs do not match its own
        // blobs — every other node finds too, and leaves the payload out as if it had
        // never been revealed.
        let kept = if built.blobs.is_empty() {
            Vec::new()
        } else {
            self.publish_columns(root, slot, built.blobs, &built.cell_proofs)
                .await?
        };
        self.publish(
            GossipKind::ExecutionPayload,
            "payload envelope",
            slot,
            signed_envelope.to_ssz(),
        )
        .await;
        for sidecar in kept {
            let index = sidecar.index;
            if let Err(reason) = self.chain.submit(Gossip::Column(sidecar, None)).await
                && reason != SEEN
            {
                tracing::warn!(slot = slot.0, index, %reason, "own data column refused");
            }
        }
        self.chain
            .import_envelope(signed_envelope.clone())
            .await
            .map_err(|reason| format!("own payload rejected: {reason}"))?;
        tracing::info!(
            slot = slot.0,
            block_hash = %hex::encode(signed_envelope.message.payload.block_hash),
            transactions = signed_envelope.message.payload.transactions.len(),
            "payload revealed"
        );
        Ok(())
    }

    /// The sidecars of a self-built payload's blobs: every column is published, and the
    /// ones this node keeps are returned for the chain task — its own payload waits for
    /// them like anyone's.
    async fn publish_columns(
        &self,
        block_root: Bytes32,
        slot: Slot,
        blobs: Vec<Vec<u8>>,
        cell_proofs: &[KzgProof],
    ) -> Result<Vec<DataColumnSidecar>, String> {
        let columns = NUMBER_OF_COLUMNS as usize;
        if cell_proofs.len() != blobs.len() * columns {
            return Err("the engine's blobs bundle does not hold a proof per cell".to_string());
        }
        let blob_count = blobs.len();
        let kzg = Arc::clone(&self.kzg);
        let cells = tokio::task::spawn_blocking(move || {
            blobs
                .iter()
                .map(|blob| kzg.compute_cells(blob))
                .collect::<Option<Vec<_>>>()
        })
        .await
        .ok()
        .flatten()
        .ok_or("the engine's blobs cannot be extended into cells")?;
        let proofs: Vec<Vec<KzgProof>> = cell_proofs.chunks(columns).map(<[_]>::to_vec).collect();

        let mut published = 0usize;
        let mut kept = Vec::new();
        for sidecar in das::sidecars(block_root, slot, &cells, &proofs) {
            // A subnet none of this node's peers is on has nobody to publish to.
            let kind = GossipKind::DataColumnSidecar(sidecar.index as u8);
            let topic = GossipTopic::new(kind, self.fork_digests.at(slot));
            if self.network.publish(topic, sidecar.to_ssz()).await.is_ok() {
                published += 1;
            }
            if self.chain.custody().contains(&sidecar.index) {
                kept.push(sidecar);
            }
        }
        tracing::info!(
            slot = slot.0,
            blobs = blob_count,
            published,
            "data columns published"
        );
        Ok(kept)
    }

    /// The attestation and the sync-committee message, a quarter into the slot.
    async fn vote(&mut self, slot: Slot, validators: &Validators) -> Option<SlotVotes> {
        let votes = match self.chain.votes(slot, Arc::clone(validators)).await {
            Ok(votes) => votes,
            Err(reason) => {
                tracing::warn!(slot = slot.0, %reason, "no vote this slot");
                return None;
            }
        };
        let data = votes.attestation;
        let root = votes
            .signing
            .root(DOMAIN_BEACON_ATTESTER, data.target.epoch, &data);
        // Handed in together and awaited after, as the sync-committee messages below are and
        // for the same reason: one at a time, each vote waits for the chain task to judge
        // the one before it, and the last is seconds late.
        let mut handed = Vec::new();
        for duty in &votes.attesters {
            let Some(signature) = self.signer.sign_attestation(
                duty.validator_index,
                data.source.epoch,
                data.target.epoch,
                &root,
            ) else {
                tracing::warn!(
                    slot = slot.0,
                    validator = duty.validator_index,
                    "slashing protection forbids this attestation"
                );
                continue;
            };
            let single = SingleAttestation {
                xmss_signature: signature.xmss,
                committee_index: duty.committee_index,
                attester_index: ValidatorIndex(duty.validator_index),
                data,
                signature: signature.bls,
            };
            let payload = single.to_ssz();
            let chain = self.chain.clone();
            // [Modified in PQ:EIP8530] An aggregate carries no signature there: the vote
            // enters the pool as its signed message, the way a peer's does, so that a
            // proposal can prove it.
            let verdict = if single.xmss_signature.is_some() {
                let gossip = Gossip::Attestation(single, duty.subnet);
                tokio::spawn(async move { chain.submit(gossip).await })
            } else {
                let vote = validator::single_vote(duty, data, signature.bls);
                tokio::spawn(async move { chain.submit_attestation(vote).await })
            };
            handed.push((duty, payload, verdict));
        }
        let mut attested = 0usize;
        for (duty, payload, verdict) in handed {
            match verdict.await {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => {
                    tracing::warn!(slot = slot.0, validator = duty.validator_index, %reason, "own attestation rejected");
                    continue;
                }
                Err(_) => continue,
            }
            self.publish(
                GossipKind::Attestation(duty.subnet),
                "attestation",
                slot,
                payload,
            )
            .await;
            attested += 1;
        }

        let sync_root = votes.signing.root(
            DOMAIN_SYNC_COMMITTEE,
            epoch_of(slot),
            &data.beacon_block_root,
        );
        // Handed in together and awaited after: each waits in the chain task's queue behind
        // the same slot's messages from every other validator, and one at a time that wait
        // is paid per message — seconds, on a busy slot, of a message that is only good
        // for the slot it was signed in.
        let mut handed = Vec::new();
        for duty in &votes.sync {
            let Some(signature) = self.signer.sign(duty.validator_index, &sync_root) else {
                continue;
            };
            let message = SyncCommitteeMessage {
                slot,
                beacon_block_root: data.beacon_block_root,
                validator_index: ValidatorIndex(duty.validator_index),
                signature: signature.bls,
            };
            for subnet in &duty.subnets {
                // Into the pool, for this node's own contribution and proposal.
                let chain = self.chain.clone();
                let gossip = Gossip::SyncMessage(message.clone(), *subnet);
                let verdict = tokio::spawn(async move { chain.submit(gossip).await });
                handed.push((duty.validator_index, *subnet, message.to_ssz(), verdict));
            }
        }
        for (validator, subnet, payload, verdict) in handed {
            match verdict.await {
                Ok(Ok(())) => {
                    self.publish(
                        GossipKind::SyncCommittee(subnet),
                        "sync-committee message",
                        slot,
                        payload,
                    )
                    .await;
                }
                Ok(Err(reason)) => {
                    tracing::warn!(slot = slot.0, validator, %reason, "own sync-committee message refused");
                }
                Err(_) => {}
            }
        }
        if attested > 0 || !votes.sync.is_empty() {
            tracing::info!(
                slot = slot.0,
                head = %hex::encode(&data.beacon_block_root[..4]),
                payload_present = data.index == 1,
                source = data.source.epoch,
                target = data.target.epoch,
                attested,
                sync_messages = votes.sync.len(),
                "voted"
            );
        }
        Some(votes)
    }

    /// Half way into the slot: the aggregate of each committee, and the contribution of
    /// each sync subcommittee, that one of this node's validators is selected to
    /// broadcast. What is aggregated is what the pool heard on the subnets by now.
    async fn aggregate(&mut self, slot: Slot, votes: &SlotVotes) {
        let epoch = epoch_of(slot);
        let data = votes.attestation;
        let slot_root = votes.signing.root(DOMAIN_SELECTION_PROOF, epoch, &slot.0);
        for duty in &votes.attesters {
            let Some(selection_proof) = self.signer.sign(duty.validator_index, &slot_root) else {
                continue;
            };
            let selection_proof = selection_proof.bls;
            if !validator::is_aggregator(duty.committee_len, &selection_proof) {
                continue;
            }
            let Ok(Some(aggregate)) = self.chain.aggregate(data, duty.committee_index).await else {
                continue;
            };
            let voters = aggregate.aggregation_bits.count_ones();
            let message = AggregateAndProof {
                proof: None,
                aggregator_index: ValidatorIndex(duty.validator_index),
                aggregate,
                selection_proof,
            };
            let root = votes
                .signing
                .root(DOMAIN_AGGREGATE_AND_PROOF, epoch, &message);
            let Some(signature) = self.signer.sign(duty.validator_index, &root) else {
                continue;
            };
            let signed = SignedAggregateAndProof {
                xmss_signature: None,
                signature: signature.bls,
                message,
            };
            self.publish(
                GossipKind::AggregateAndProof,
                "aggregate",
                slot,
                signed.to_ssz(),
            )
            .await;
            tracing::info!(
                slot = slot.0,
                aggregator = duty.validator_index,
                committee = duty.committee_index,
                voters,
                "aggregated"
            );
        }

        for duty in &votes.sync {
            for subnet in &duty.subnets {
                let selection = SyncAggregatorSelectionData {
                    slot,
                    subcommittee_index: u64::from(*subnet),
                };
                let Some(selection_proof) = self.signer.sign(
                    duty.validator_index,
                    &votes
                        .signing
                        .root(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, epoch, &selection),
                ) else {
                    continue;
                };
                let selection_proof = selection_proof.bls;
                if !validator::is_sync_committee_aggregator(&selection_proof) {
                    continue;
                }
                let held = self
                    .chain
                    .contribution(slot, data.beacon_block_root, *subnet)
                    .await;
                let Ok(Some(contribution)) = held else {
                    continue;
                };
                let participants = contribution.aggregation_bits.count_ones();
                let message = ContributionAndProof {
                    aggregator_index: ValidatorIndex(duty.validator_index),
                    contribution,
                    selection_proof,
                };
                let root = votes
                    .signing
                    .root(DOMAIN_CONTRIBUTION_AND_PROOF, epoch, &message);
                let Some(signature) = self.signer.sign(duty.validator_index, &root) else {
                    continue;
                };
                let signed = SignedContributionAndProof {
                    signature: signature.bls,
                    message,
                };
                self.publish(
                    GossipKind::SyncContribution,
                    "sync contribution",
                    slot,
                    signed.to_ssz(),
                )
                .await;
                tracing::info!(
                    slot = slot.0,
                    aggregator = duty.validator_index,
                    subcommittee = subnet,
                    participants,
                    "sync contribution aggregated"
                );
            }
        }
    }

    /// The payload-timeliness vote, three quarters into the slot.
    async fn payload_vote(&mut self, slot: Slot, validators: &Validators) {
        let vote = match self.chain.ptc_vote(slot, Arc::clone(validators)).await {
            Ok(Some(vote)) if !vote.members.is_empty() => vote,
            Ok(_) => return,
            Err(reason) => return tracing::warn!(slot = slot.0, %reason, "no PTC vote this slot"),
        };
        let root = vote
            .signing
            .root(DOMAIN_PTC_ATTESTER, epoch_of(slot), &vote.data);
        for member in &vote.members {
            let Some(signature) = self.signer.sign(*member, &root) else {
                continue;
            };
            let message = PayloadAttestationMessage {
                xmss_signature: signature.xmss,
                validator_index: ValidatorIndex(*member),
                data: vote.data,
                signature: signature.bls,
            };
            let payload = message.to_ssz();
            if let Err(reason) = self.chain.submit_payload_attestation(message).await {
                tracing::warn!(slot = slot.0, validator = member, %reason, "own PTC vote rejected");
                continue;
            }
            self.publish(
                GossipKind::PayloadAttestationMessage,
                "PTC vote",
                slot,
                payload,
            )
            .await;
        }
        tracing::info!(
            slot = slot.0,
            members = vote.members.len(),
            payload_present = vote.data.payload_present,
            blob_data_available = vote.data.blob_data_available,
            "PTC voted"
        );
    }
}
