//! Builders' bids, which are judged on the head's state at their slot.
//!
//! Most are for the next slot, and come while its state is on its way ([`super::ahead`]). The
//! chain task does not wait for it then, since the slot has other deadlines: a bid that is
//! signed is held until the state is here, and any other is refused at once.

use verity_chain::beacon::gossip::{check_bid, on_bid};

use super::*;

/// How many bids are held: more than the builders of a slot have to say within the seconds a
/// state takes.
const HELD_BIDS: usize = 64;

/// A bid that waits for its state, and where its verdict goes.
type Held = (SignedExecutionPayloadBid, Reply<()>);

/// The bids that wait for a state, in the order they came.
#[derive(Default)]
pub(super) struct Bids(Vec<Held>);

impl Bids {
    /// Holds a bid that was checked as far as it can be, while there is room.
    pub(super) fn hold(&mut self, signed: SignedExecutionPayloadBid, reply: Reply<()>) {
        if self.0.len() < HELD_BIDS {
            self.0.push((signed, reply));
        } else {
            let _ = reply.send(Err(BUSY));
        }
    }
}

impl ChainTask {
    /// Answers a bid, at once unless it is held.
    pub(super) fn on_bid(&mut self, signed: SignedExecutionPayloadBid, reply: Reply<()>) {
        if !self.is_reaching_state_of(&signed) {
            let _ = reply.send(self.judge_bid(&signed));
            return;
        }
        let after = self.is_after_ptc_deadline(signed.message.slot);
        let (config, bls) = (&self.config, &BlstVerifier);
        match check_bid(config, bls, &self.store, &self.seen, &signed, after) {
            Ok(()) => self.bids.hold(signed, reply),
            Err(reason) => drop(reply.send(Err(reason))),
        }
    }

    /// Answers the bids held whose state is not on its way any longer.
    pub(super) fn release_bids(&mut self) {
        let held = core::mem::take(&mut self.bids.0);
        for (signed, reply) in held {
            if self.is_reaching_state_of(&signed) {
                self.bids.0.push((signed, reply));
            } else {
                let _ = reply.send(self.judge_bid(&signed));
            }
        }
    }

    fn is_reaching_state_of(&self, signed: &SignedExecutionPayloadBid) -> bool {
        let bid = &signed.message;
        self.ahead.is_reaching(bid.parent_block_root, bid.slot)
    }

    pub(super) fn judge_bid(&mut self, signed: &SignedExecutionPayloadBid) -> Result<(), Invalid> {
        let after_ptc_deadline = self.is_after_ptc_deadline(signed.message.slot);
        on_bid(
            &self.config,
            &BlstVerifier,
            &mut self.store,
            &mut self.seen,
            signed,
            after_ptc_deadline,
        )
    }

    /// Whether the payload-attestation deadline of the slot before `slot` is past.
    fn is_after_ptc_deadline(&self, slot: Slot) -> bool {
        self.clock.elapsed_in(Slot(slot.0.saturating_sub(1)))
            >= self.config.slot_duration_ms * PAYLOAD_ATTESTATION_DUE_BPS / 10_000
    }
}
