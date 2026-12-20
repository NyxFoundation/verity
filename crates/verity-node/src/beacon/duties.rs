//! Validator duties: what this node's validators owe in each slot, performed on time.
//!
//! One task, driven by the slot clock (`docs/design/concurrency.md`: duties follow the
//! clock, never an import). It owns the keys and nothing of the chain: at each deadline it
//! asks the chain task what to sign, signs, hands the product back to the chain task —
//! waiting for room, never dropped — and publishes it.
//!
//! | When in the slot | Duty |
//! |---|---|
//! | start | propose: have the engine build a payload, sign the block around its bid, then reveal the payload in an envelope |
//! | 25 % (`ATTESTATION_DUE_BPS_GLOAS`) | attest to the head; sign the head root as a sync-committee member |
//! | 75 % (`PAYLOAD_ATTESTATION_DUE_BPS`) | as a PTC member, say whether the slot's payload was seen in time |
//!
//! Nothing is signed while the node is syncing, behind, or its head is optimistic: a vote for a head
//! nobody executed is a vote for nothing known. What is *not* performed at all —
//! aggregation, builder bids, blob sidecars — is listed in `verity_chain::gloas::validator`
//! and the design record.

use std::sync::Arc;

use libssz::SszEncode;
use tokio::sync::{Mutex, watch};
use verity_chain::gloas::fork_choice::{ATTESTATION_DUE_BPS, PAYLOAD_ATTESTATION_DUE_BPS};
use verity_chain::gloas::helpers::{
    DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, DOMAIN_PTC_ATTESTER,
    DOMAIN_RANDAO, DOMAIN_SYNC_COMMITTEE,
};
use verity_chain::gloas::validator::{self, ProposalContext};
use verity_p2p::beacon::{BeaconHandle, GossipKind};
use verity_types::gloas::{
    ExecutionAddress, PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    SingleAttestation, SyncCommitteeMessage,
};
use verity_types::{Bytes32, Slot, ValidatorIndex};

use super::chain::{ChainHandle, Clock, Validators};
use super::config::epoch_of;
use super::engine::EngineClient;
use super::signer::Signer;

/// How far behind the wall clock the head may be before the node counts as syncing and
/// performs no duty: one epoch.
const SYNCED_WITHIN_SLOTS: u64 = 32;

/// Everything the duty task works with.
pub struct Duties {
    /// The slot clock.
    pub clock: Clock,
    /// The chain task.
    pub chain: ChainHandle,
    /// Where signed products are published.
    pub network: BeaconHandle,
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
        }
        tokio::time::sleep(self.clock.until(slot, ATTESTATION_DUE_BPS)).await;
        if self.ready(slot) {
            self.vote(slot, validators).await;
        }
        tokio::time::sleep(self.clock.until(slot, PAYLOAD_ATTESTATION_DUE_BPS)).await;
        if self.ready(slot) {
            self.payload_vote(slot, validators).await;
        }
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

    async fn publish(&self, kind: GossipKind, what: &'static str, slot: Slot, payload: Vec<u8>) {
        if let Err(error) = self.network.publish(kind, payload).await {
            tracing::warn!(slot = slot.0, %error, "{what} not published");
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
        let built = self
            .engine
            .build(&context, self.fee_recipient)
            .await
            .map_err(|error| error.to_string())?;
        if !built.blob_kzg_commitments.is_empty() {
            // No sidecar is published, so the PTC will find the data unavailable and the
            // chain will go on without this payload. The block itself is still valid.
            tracing::warn!(
                slot = slot.0,
                blobs = built.blob_kzg_commitments.len(),
                "the payload carries blobs this node cannot publish"
            );
        }
        let randao_reveal = self
            .signer
            .key(proposer)
            .ok_or("the proposer's key is not held")?
            .sign(&signing.root(DOMAIN_RANDAO, epoch, &epoch));
        let bid = validator::self_build_bid(
            &context,
            &built.payload,
            &built.execution_requests,
            built.blob_kzg_commitments,
            built.payload.fee_recipient,
        );
        let block = self
            .chain
            .produce(context, randao_reveal, self.graffiti, bid)
            .await
            .map_err(|reason| reason.to_string())?;

        let key = self
            .signer
            .key_for_block(proposer, slot)
            .ok_or("slashing protection forbids a block for this slot")?;
        let signed = SignedBeaconBlock {
            signature: key.sign(&signing.root(DOMAIN_BEACON_PROPOSER, epoch, &block)),
            message: block,
        };
        let envelope =
            validator::envelope(&signed.message, built.payload, built.execution_requests);
        let signed_envelope = SignedExecutionPayloadEnvelope {
            signature: key.sign(&signing.root(DOMAIN_BEACON_BUILDER, epoch, &envelope)),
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
            "proposed"
        );

        self.chain
            .import_envelope(signed_envelope.clone())
            .await
            .map_err(|reason| format!("own payload rejected: {reason}"))?;
        self.publish(
            GossipKind::ExecutionPayload,
            "payload envelope",
            slot,
            signed_envelope.to_ssz(),
        )
        .await;
        tracing::info!(
            slot = slot.0,
            block_hash = %hex::encode(signed_envelope.message.payload.block_hash),
            transactions = signed_envelope.message.payload.transactions.len(),
            "payload revealed"
        );
        Ok(())
    }

    /// The attestation and the sync-committee message, a quarter into the slot.
    async fn vote(&mut self, slot: Slot, validators: &Validators) {
        let votes = match self.chain.votes(slot, Arc::clone(validators)).await {
            Ok(votes) => votes,
            Err(reason) => return tracing::warn!(slot = slot.0, %reason, "no vote this slot"),
        };
        let data = votes.attestation;
        let root = votes
            .signing
            .root(DOMAIN_BEACON_ATTESTER, data.target.epoch, &data);
        let mut attested = 0usize;
        for duty in &votes.attesters {
            let Some(key) = self.signer.key_for_attestation(
                duty.validator_index,
                data.source.epoch,
                data.target.epoch,
            ) else {
                tracing::warn!(
                    slot = slot.0,
                    validator = duty.validator_index,
                    "slashing protection forbids this attestation"
                );
                continue;
            };
            let signature = key.sign(&root);
            let single = SingleAttestation {
                committee_index: duty.committee_index,
                attester_index: ValidatorIndex(duty.validator_index),
                data,
                signature,
            };
            if let Err(reason) = self
                .chain
                .submit_attestation(validator::single_vote(duty, data, signature))
                .await
            {
                tracing::warn!(slot = slot.0, validator = duty.validator_index, %reason, "own attestation rejected");
                continue;
            }
            self.publish(
                GossipKind::Attestation(duty.subnet),
                "attestation",
                slot,
                single.to_ssz(),
            )
            .await;
            attested += 1;
        }

        let sync_root = votes.signing.root(
            DOMAIN_SYNC_COMMITTEE,
            epoch_of(slot),
            &data.beacon_block_root,
        );
        for duty in &votes.sync {
            let Some(key) = self.signer.key(duty.validator_index) else {
                continue;
            };
            let message = SyncCommitteeMessage {
                slot,
                beacon_block_root: data.beacon_block_root,
                validator_index: ValidatorIndex(duty.validator_index),
                signature: key.sign(&sync_root),
            }
            .to_ssz();
            for subnet in &duty.subnets {
                self.publish(
                    GossipKind::SyncCommittee(*subnet),
                    "sync-committee message",
                    slot,
                    message.clone(),
                )
                .await;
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
    }

    /// The payload-timeliness vote, three quarters into the slot.
    async fn payload_vote(&self, slot: Slot, validators: &Validators) {
        let vote = match self.chain.ptc_vote(slot, Arc::clone(validators)).await {
            Ok(Some(vote)) if !vote.members.is_empty() => vote,
            Ok(_) => return,
            Err(reason) => return tracing::warn!(slot = slot.0, %reason, "no PTC vote this slot"),
        };
        let root = vote
            .signing
            .root(DOMAIN_PTC_ATTESTER, epoch_of(slot), &vote.data);
        for member in &vote.members {
            let Some(key) = self.signer.key(*member) else {
                continue;
            };
            let message = PayloadAttestationMessage {
                validator_index: ValidatorIndex(*member),
                data: vote.data,
                signature: key.sign(&root),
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
