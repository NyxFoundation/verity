//! The payload envelopes the chain task takes: judged by gossip's rules as soon as their
//! block is here, and imported once its columns are.
//!
//! The two are apart because the specification's are. Whether an envelope may be passed on
//! (`validate_execution_payload_envelope_gossip`) asks nothing of the block's data, so a
//! node that waits for its columns first holds the payload up for everyone behind it. What
//! waits for columns here has passed those rules, and no forgery has.

use libssz::SszEncode;
use verity_chain::beacon::{ExecutionEngine, VerifiedEnvelope};
use verity_p2p::MAX_PAYLOAD_SIZE;

use super::early::{About, Limits};
use super::*;

/// What is kept of envelopes that came before their block. A peer brings one or two in a
/// slot; its share leaves room for the largest message gossip carries, which nobody may
/// take from another ([`super::early`]).
pub(super) const EARLY_ENVELOPES: Limits = Limits {
    per_subnet: 16,
    peer_bytes: MAX_PAYLOAD_SIZE + 1024 * 1024,
    bytes: 64 * 1024 * 1024,
};

/// What a transaction takes beside its bytes: the list it is in holds each on its own.
const TRANSACTION_OVERHEAD: usize = 64;

/// How many slots a payload waits for its columns. By then the chain has gone on, with it
/// or without it, and a sync brings what it went on with.
const HELD_FOR_SLOTS: u64 = 8;

/// A verified payload whose columns are not all here, and when it was seen.
pub(super) struct HeldPayload {
    envelope: VerifiedEnvelope,
    seen_ms: u64,
}

impl ChainTask {
    /// An envelope from gossip. `reply` is the gossip verdict, given as soon as there is
    /// one: when the block is here, without waiting for the import. An envelope that came
    /// first is kept, and its verdict with it.
    pub(super) fn on_gossip_envelope(
        &mut self,
        from: PeerId,
        seen: Box<SeenEnvelope>,
        reply: Reply<()>,
    ) {
        let message = &seen.envelope.message;
        let root = message.beacon_block_root;
        if !self.store.contains(&root) {
            let payload = &message.payload;
            let about = About {
                from,
                root,
                slot: Slot(payload.slot_number),
                subnet: 0,
                bytes: size_of::<SeenEnvelope>()
                    + seen.envelope.encoded_len()
                    + payload.transactions.len() * TRANSACTION_OVERHEAD,
            };
            let now = self.store.current_slot();
            self.early_envelopes.keep(now, about, seen, reply);
            return;
        }
        let SeenEnvelope { envelope, seen_ms } = *seen;
        let verdict = if self.store.has_payload(&root) || self.held.contains_key(&root) {
            Err(SEEN)
        } else {
            let (config, store) = (&self.config, &self.store);
            gossip::on_execution_payload_envelope(
                config,
                &BlstVerifier,
                store,
                &mut self.seen,
                envelope,
            )
        };
        let _ = reply.send(verdict.as_ref().map(|_| ()).map_err(|reason| *reason));
        if let Ok(envelope) = verdict {
            let result = self.import_or_hold(HeldPayload { envelope, seen_ms }, true);
            if let Err(reason) = result
                && reason != DATA_UNAVAILABLE
            {
                tracing::warn!(block_root = %short(&root), %reason, "gossip payload not imported");
            }
        }
    }

    /// An envelope this node asked for, or its own. With `data_required` it is imported
    /// only once its block's columns are here, and held until then.
    pub(super) fn on_envelope(
        &mut self,
        SeenEnvelope { envelope, seen_ms }: SeenEnvelope,
        data_required: bool,
    ) -> Result<(), Invalid> {
        let root = envelope.message.beacon_block_root;
        if self.store.has_payload(&root) {
            return Err(SEEN);
        }
        // One that waits for its columns is the same payload, and was seen first.
        let payload = match self.held.remove(&root) {
            Some(held) => held,
            None => HeldPayload {
                envelope: gossip::verify_execution_payload_envelope(
                    &self.config,
                    &BlstVerifier,
                    &self.store,
                    envelope,
                )?,
                seen_ms,
            },
        };
        self.import_or_hold(payload, data_required)
    }

    /// Judges the envelopes that came before the block just imported, and lets their
    /// senders know.
    pub(super) fn judge_early(&mut self, root: &Bytes32) {
        for (seen, from, reply) in self.early_envelopes.take(root) {
            self.on_gossip_envelope(from, seen, reply);
        }
    }

    /// Imports the payload that waited for a column of its block just kept, if there is one
    /// and that was the last.
    pub(super) fn release(&mut self, root: &Bytes32) {
        if !self.columns.is_available(&self.store, root) {
            return;
        }
        let Some(held) = self.held.remove(root) else {
            return;
        };
        match self.import_or_hold(held, true) {
            Ok(()) => tracing::debug!(block_root = %short(root), "held payload imported"),
            Err(reason) => {
                tracing::warn!(block_root = %short(root), %reason, "held payload not imported");
            }
        }
    }

    fn import_or_hold(&mut self, held: HeldPayload, data_required: bool) -> Result<(), Invalid> {
        let root = held.envelope.block_root();
        // `is_data_available`, where `on_execution_payload_envelope` asserts it.
        if data_required && !self.columns.is_available(&self.store, &root) {
            self.held.insert(root, held);
            return Err(DATA_UNAVAILABLE);
        }
        let timely = self.is_timely(&root, held.seen_ms);
        match self.engine.clone() {
            Some(engine) => self.admit(&engine, held.envelope, timely),
            None => self.admit(&NoEngine, held.envelope, timely),
        }
    }

    fn admit(
        &mut self,
        engine: &impl ExecutionEngine,
        envelope: VerifiedEnvelope,
        timely: bool,
    ) -> Result<(), Invalid> {
        self.store
            .on_execution_payload_envelope(engine, &envelope, timely)?;
        self.stale = Some(After::Publish);
        self.envelopes
            .insert(envelope.block_root(), envelope.signed());
        Ok(())
    }

    /// The envelopes `query` names, for a peer that asked. `ExecutionPayloadEnvelopesByRoot`
    /// asks for every one this node has, and a payload that waits for its columns is one: it
    /// was passed on, so others know that it is here. No range names it, as the canonical
    /// chain goes on only with what is imported.
    pub(super) fn served_envelopes(
        &self,
        query: BlocksQuery,
    ) -> Vec<Arc<SignedExecutionPayloadEnvelope>> {
        self.roots(query, Store::canonical_payloads)
            .iter()
            .filter_map(|root| {
                let waiting = self.held.get(root).map(|held| held.envelope.signed());
                waiting.or_else(|| self.imported_envelope(root))
            })
            .collect()
    }

    /// The envelope of a payload the store verified, or the database has.
    fn imported_envelope(&self, root: &Bytes32) -> Option<Arc<SignedExecutionPayloadEnvelope>> {
        self.envelopes
            .get(root)
            .cloned()
            .or_else(|| self.stored(|db| db.envelope(root)).map(Arc::new))
    }

    pub(super) fn payload_progress(&self, root: &Bytes32) -> PayloadProgress {
        if self.held.contains_key(root) {
            PayloadProgress::AwaitsColumns
        } else if self.imported_envelope(root).is_some() {
            PayloadProgress::Imported
        } else {
            PayloadProgress::Missing
        }
    }

    /// Whether `seen_ms` is before `PAYLOAD_DUE_BPS` of the slot of `root`'s block.
    fn is_timely(&self, root: &Bytes32, seen_ms: u64) -> bool {
        let due = self.config.slot_duration_ms * PAYLOAD_DUE_BPS / 10_000;
        self.store
            .slot_of(root)
            .is_some_and(|slot| self.clock.elapsed_at(slot, seen_ms) < due)
    }

    /// `payload_present` of a PTC member's vote: a valid envelope was seen in time, whether
    /// or not its columns have come.
    pub(super) fn is_payload_present(&self, root: &Bytes32) -> bool {
        self.store.is_payload_timely(root)
            || self
                .held
                .get(root)
                .is_some_and(|held| self.is_timely(root, held.seen_ms))
    }

    /// Lets go of the payloads that waited too long, for their block or their columns.
    pub(super) fn prune_payloads(&mut self, now: Slot) {
        self.early_envelopes.prune(now);
        self.early_columns.prune(now);
        let store = &self.store;
        self.held.retain(|root, _| {
            store
                .slot_of(root)
                .is_some_and(|slot| slot.0 + HELD_FOR_SLOTS >= now.0)
        });
    }
}
