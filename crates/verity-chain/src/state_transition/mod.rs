//! The beacon chain state transition (`beacon-chain.md`) and the fork upgrade (`fork.md`).

mod block;
mod epoch;
mod fork;
mod helpers;
mod requests;
mod withdrawals;

pub use block::*;
pub use epoch::*;
pub use fork::*;
pub use helpers::*;
pub use requests::*;
pub use withdrawals::*;

use verity_crypto::Xmss;
use verity_types::Config;

/// What the specification reads from outside its arguments: the network's configuration and
/// the signature scheme.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    /// The specification's `config`.
    pub config: &'a Config,
    /// The specification's `xmss`.
    pub xmss: &'a dyn Xmss,
}

impl<'a> Context<'a> {
    pub fn new(config: &'a Config, xmss: &'a dyn Xmss) -> Self {
        Self { config, xmss }
    }
}
