//! The slot clock: where the wall clock stands in the chain's slots.
//!
//! A slot has three moments a validator acts at: its start (propose), the attestation
//! deadline, and the payload attestation deadline. The fractions come from the
//! configuration (`ATTESTATION_DUE_BPS_GLOAS`, `PAYLOAD_ATTESTATION_DUE_BPS`), as the fork
//! choice's own `get_attestation_due_ms` and `get_payload_attestation_due_ms` read them.

use std::time::{SystemTime, UNIX_EPOCH};

/// Basis points of a whole.
const BASIS_POINTS: u64 = 10_000;

/// A moment of a slot at which a duty falls due.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The slot starts: the proposer proposes.
    Propose,
    /// Attesters attest.
    Attest,
    /// The payload timeliness committee votes.
    AttestPayload,
}

/// Slots and their phases, in milliseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotClock {
    pub genesis_time_ms: u64,
    pub slot_duration_ms: u64,
    pub attestation_due_bps: u64,
    pub payload_attestation_due_bps: u64,
}

/// The wall clock, in milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

impl SlotClock {
    /// The slot at `time_ms`; `None` before genesis.
    #[must_use]
    pub fn slot_at(&self, time_ms: u64) -> Option<u64> {
        Some(time_ms.checked_sub(self.genesis_time_ms)? / self.slot_duration_ms.max(1))
    }

    /// When `phase` of `slot` falls due.
    #[must_use]
    pub fn time_of(&self, slot: u64, phase: Phase) -> u64 {
        let offset = match phase {
            Phase::Propose => 0,
            Phase::Attest => self.slot_duration_ms * self.attestation_due_bps / BASIS_POINTS,
            Phase::AttestPayload => {
                self.slot_duration_ms * self.payload_attestation_due_bps / BASIS_POINTS
            }
        };
        self.genesis_time_ms
            .saturating_add(slot.saturating_mul(self.slot_duration_ms))
            .saturating_add(offset)
    }

    /// The first duty moment after `(slot, phase)`.
    #[must_use]
    pub fn after(slot: u64, phase: Phase) -> (u64, Phase) {
        match phase {
            Phase::Propose => (slot, Phase::Attest),
            Phase::Attest => (slot, Phase::AttestPayload),
            Phase::AttestPayload => (slot.saturating_add(1), Phase::Propose),
        }
    }

    /// The first duty moment at or after `time_ms`.
    #[must_use]
    pub fn next_at(&self, time_ms: u64) -> (u64, Phase) {
        let Some(slot) = self.slot_at(time_ms) else {
            return (0, Phase::Propose);
        };
        let mut moment = (slot, Phase::Propose);
        while self.time_of(moment.0, moment.1) < time_ms {
            moment = Self::after(moment.0, moment.1);
        }
        moment
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOCK: SlotClock = SlotClock {
        genesis_time_ms: 1_000_000,
        slot_duration_ms: 6_000,
        attestation_due_bps: 2_500,
        payload_attestation_due_bps: 7_500,
    };

    #[test]
    fn slots_and_phases_follow_the_wall_clock() {
        assert_eq!(CLOCK.slot_at(999_999), None);
        assert_eq!(CLOCK.slot_at(1_000_000), Some(0));
        assert_eq!(CLOCK.slot_at(1_011_999), Some(1));
        assert_eq!(CLOCK.time_of(2, Phase::Propose), 1_012_000);
        assert_eq!(CLOCK.time_of(2, Phase::Attest), 1_013_500);
        assert_eq!(CLOCK.time_of(2, Phase::AttestPayload), 1_016_500);
    }

    #[test]
    fn the_next_moment_is_never_in_the_past() {
        assert_eq!(CLOCK.next_at(0), (0, Phase::Propose));
        assert_eq!(CLOCK.next_at(1_000_000), (0, Phase::Propose));
        assert_eq!(CLOCK.next_at(1_000_001), (0, Phase::Attest));
        assert_eq!(CLOCK.next_at(1_001_501), (0, Phase::AttestPayload));
        assert_eq!(CLOCK.next_at(1_004_501), (1, Phase::Propose));
        assert_eq!(
            SlotClock::after(u64::MAX, Phase::AttestPayload),
            (u64::MAX, Phase::Propose)
        );
    }
}
