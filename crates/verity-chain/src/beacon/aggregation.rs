//! Aggregation committees (EIP-8530): the few members of each beacon committee that
//! aggregate its votes, sampled by effective balance and kept in the state for the
//! previous, current and next epoch.
//!
//! Transcribed from `ethereum/consensus-specs` branch `pq`, `specs/_features/pq/`
//! (`beacon-chain.md`, `fork.md`), at commit `4aa9b2e5`. What that fork changes in a
//! function Gloas or Heze already has sits beside that function, switched on
//! `state.is_pq()`; what is new is here.

use libssz_types::{ProgressiveList, SszVector};
use verity_types::beacon::{AggregationCommittees, BeaconState};
use verity_types::{Slot, ValidatorIndex};

use super::helpers::{
    self, Committees, DOMAIN_SELECTION_PROOF, MIN_SEED_LOOKAHEAD, SLOTS_PER_EPOCH, at,
};
use super::{ChainConfig, Invalid, ensure};

/// `AGGREGATORS_PER_COMMITTEE`.
pub const AGGREGATORS_PER_COMMITTEE: usize = 4;

/// `compute_aggregation_committees`, given the committees of the slot's epoch: for each
/// beacon committee, up to `AGGREGATORS_PER_COMMITTEE` members sampled by effective
/// balance without duplicates.
pub fn compute_aggregation_committees(
    state: &BeaconState,
    slot: Slot,
    committees: &Committees,
) -> Result<AggregationCommittees, Invalid> {
    let epoch_seed = helpers::seed(state, helpers::epoch_at(slot), DOMAIN_SELECTION_PROOF);
    (0..committees.per_slot)
        .map(|index| {
            let seed = helpers::sha256(&[&epoch_seed, &slot.0.to_le_bytes(), &index.to_le_bytes()]);
            let mut candidates = committees.committee(slot, index).to_vec();
            let mut aggregators: Vec<ValidatorIndex> = Vec::new();
            while aggregators.len() < AGGREGATORS_PER_COMMITTEE && !candidates.is_empty() {
                let round_seed =
                    helpers::sha256(&[&seed, &(aggregators.len() as u64).to_le_bytes()]);
                let aggregator =
                    helpers::balance_weighted_selection(state, &candidates, &round_seed, 1, false)?
                        [0];
                aggregators.push(ValidatorIndex(aggregator));
                candidates.retain(|candidate| *candidate != aggregator);
            }
            Ok(ProgressiveList::from(aggregators))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(ProgressiveList::from)
}

/// `get_aggregation_committee`: read from the state's window.
pub fn aggregation_committee(
    state: &BeaconState,
    slot: Slot,
    index: u64,
) -> Result<&[ValidatorIndex], Invalid> {
    let window = state
        .aggregation_committee_window
        .as_ref()
        .ok_or(Invalid("the state has no aggregation committees"))?;
    let epoch = helpers::epoch_at(slot);
    let state_epoch = helpers::current_epoch(state);
    let position = if epoch < state_epoch {
        ensure!(
            epoch + 1 == state_epoch,
            "an aggregation committee older than the window was asked for"
        );
        slot.0 % SLOTS_PER_EPOCH
    } else {
        ensure!(
            epoch <= state_epoch + MIN_SEED_LOOKAHEAD,
            "an aggregation committee beyond the lookahead was asked for"
        );
        (epoch - state_epoch + 1) * SLOTS_PER_EPOCH + slot.0 % SLOTS_PER_EPOCH
    };
    window[at(position)]
        .get(at(index))
        .map(|committee| &committee[..])
        .ok_or(Invalid("the aggregation committee does not exist"))
}

/// The aggregation committees of every slot of `epoch`.
pub(super) fn epoch_aggregation_committees(
    config: &ChainConfig,
    state: &BeaconState,
    epoch: u64,
) -> Result<Vec<AggregationCommittees>, Invalid> {
    let committees = Committees::new(config, state, epoch);
    let first_slot = helpers::start_slot(epoch).0;
    (first_slot..first_slot + SLOTS_PER_EPOCH)
        .map(|slot| compute_aggregation_committees(state, Slot(slot), &committees))
        .collect()
}

/// `process_aggregation_committee_window`.
pub fn process_aggregation_committee_window(
    config: &ChainConfig,
    state: &mut BeaconState,
) -> Result<(), Invalid> {
    let Some(window) = &state.aggregation_committee_window else {
        return Ok(());
    };
    let next_epoch = helpers::current_epoch(state) + MIN_SEED_LOOKAHEAD + 1;
    let mut window = window[at(SLOTS_PER_EPOCH)..].to_vec();
    window.extend(epoch_aggregation_committees(config, state, next_epoch)?);
    state.aggregation_committee_window = Some(
        SszVector::try_from(window)
            .map_err(|_| Invalid("the aggregation committee window has the wrong size"))?,
    );
    Ok(())
}
