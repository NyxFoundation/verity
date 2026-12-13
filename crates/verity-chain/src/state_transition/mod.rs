//! The beacon chain state transition (`beacon-chain.md`) and the fork upgrade (`fork.md`).

//!
//! This module is the PQ fork. What PQ took from Heze unchanged is in `common/`, compiled here
//! against the PQ containers; the files of this directory hold what PQ modified or added.

mod block;
mod epoch;
mod fork;
mod helpers;
mod requests;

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

/// What the fork choice of this fork does differently from Heze's.
pub(crate) mod fork_choice {
    pub use crate::fork_choice::store::*;
}

/// The constants of this fork.
pub mod constants {
    pub use verity_types::constants::*;
}

/// The containers of this fork, under the names the shared functions use.
pub mod types {
    pub use verity_types::containers::*;

    /// The key a validator or builder is known by.
    pub type ValidatorPubkey = XMSSPubkey;
}

pub use block::*;
pub use common_block::*;
pub use common_epoch::*;
pub use common_fork_choice::*;
pub use common_helpers::*;
pub use common_requests::*;
pub use common_withdrawals::*;
pub use epoch::*;
pub use fork::*;
pub use helpers::*;
pub use requests::*;

use verity_crypto::{AsmBls, Bls, Xmss};
use verity_types::Config;

/// What the specification reads from outside its arguments: the network's configuration and
/// the signature scheme.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    /// The specification's `config`.
    pub config: &'a Config,
    /// The specification's `xmss`.
    pub xmss: &'a dyn Xmss,
    /// The specification's `bls`, which only the chain before the fork reads.
    pub bls: &'a dyn Bls,
}

impl<'a> Context<'a> {
    pub fn new(config: &'a Config, xmss: &'a dyn Xmss) -> Self {
        Self {
            config,
            xmss,
            bls: &AsmBls,
        }
    }

    /// The same with another `bls`: the reference tests that are generated without signatures.
    pub fn with_bls(self, bls: &'a dyn Bls) -> Self {
        Self { bls, ..self }
    }
}
