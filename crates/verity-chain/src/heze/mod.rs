//! The Heze fork: the chain before PQ.
//!
//! A node that joins a network before `PQ_FORK_EPOCH` follows it in Heze, and `upgrade_to_pq`
//! takes the Heze state the last epoch left. Every public function is the function of the same
//! name in the specification's Heze (`specs/phase0` to `specs/heze`); what PQ took unchanged is
//! in `common/`, compiled here against the Heze containers, and the files of this directory
//! hold Heze's own versions of what PQ modified or removed.
//!
//! Signatures are BLS, by asm-crypto. Not here: the light client, and of the validator's
//! duties the aggregator's and the sync committee's (see `validator`).

mod block;
mod epoch;
pub mod fork_choice;
pub mod genesis;
pub mod gossip;
mod helpers;
mod requests;
pub mod validator;

#[path = "../common/block.rs"]
mod common_block;
#[path = "../common/epoch.rs"]
mod common_epoch;
#[path = "../common/fork_choice.rs"]
pub(crate) mod common_fork_choice;
#[path = "../common/helpers.rs"]
mod common_helpers;
#[path = "../common/requests.rs"]
mod common_requests;
#[path = "../common/withdrawals.rs"]
mod common_withdrawals;

/// The constants of this fork.
pub mod constants {
    pub use verity_types::heze_constants::*;
}

/// The containers of this fork, under the names the shared functions use.
pub mod types {
    pub use verity_types::heze::*;

    /// The key a validator or builder is known by.
    pub type ValidatorPubkey = BLSPubkey;
}

pub use block::*;
pub use common_block::*;
pub use common_epoch::*;
pub use common_fork_choice::*;
pub use common_helpers::*;
pub use common_requests::*;
pub use common_withdrawals::*;
pub use epoch::*;
pub use fork_choice::*;
pub use helpers::*;
pub use requests::*;

pub use crate::state_transition::Context;
