//! The honest validator of the PQ fork, and of Heze before it ([`heze`]).
//!
//! [`verity_chain::validator`] holds the specification's functions: what a block, an
//! attestation and a payload timeliness vote are made of. This crate holds what the
//! specification leaves to the client: the keys ([`keys`]), the record that no XMSS leaf is
//! used twice and no slot is signed twice ([`SigningRecord`]), and the duties themselves
//! ([`Duties`]), which read the chain only through the [`ForkChoice`] boundary.
//!
//! [`ForkChoice`]: verity_chain::fork_choice::boundary::ForkChoice

pub mod duties;
pub mod heze;
pub mod keys;

pub use duties::{Duties, DutyError, PayloadBuilder, Proposal, SigningRecord};
pub use heze::HezeProposal;
pub use keys::{KeyError, KeyFile, ValidatorKey};
