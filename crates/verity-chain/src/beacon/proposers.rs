//! Who proposes in an epoch, read once from a state that is not kept.

use verity_types::beacon::{BeaconState, BlsPubkey, BlsSignature, Epoch, XmssSignature};
use verity_types::{Bytes32, Slot};

use super::helpers::{self, SLOTS_PER_EPOCH, at};
use super::validator::{Signing, proposer_at};
use super::{Bls, Invalid, xmss};

/// The proposers of one epoch on one chain, and what their messages are signed under.
#[derive(Debug)]
pub struct EpochProposers {
    signing: Signing,
    pq: bool,
    /// Each slot's proposer and its key.
    by_slot: Vec<(u64, BlsPubkey)>,
}

impl EpochProposers {
    /// Those of `epoch` in `state`, whose lookahead reaches it.
    pub fn of(state: &BeaconState, epoch: Epoch) -> Result<Self, Invalid> {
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

    /// What their messages are signed under.
    pub const fn signing(&self) -> Signing {
        self.signing
    }

    /// The proposer of `slot`, which is one of the epoch's.
    pub fn at(&self, slot: Slot) -> u64 {
        self.by_slot[at(slot.0 % SLOTS_PER_EPOCH)].0
    }

    /// Whether the proposer of `slot` signed `root`.
    pub fn is_signed(
        &self,
        bls: &impl Bls,
        slot: Slot,
        root: &Bytes32,
        signature: &BlsSignature,
        xmss_signature: Option<&XmssSignature>,
    ) -> bool {
        let (_, pubkey) = &self.by_slot[at(slot.0 % SLOTS_PER_EPOCH)];
        xmss::verify_in(bls, self.pq, pubkey, root, signature, xmss_signature)
    }
}
