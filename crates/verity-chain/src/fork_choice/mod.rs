//! Fork choice.
//!
//! [`store`] is the specification's fork choice, function for function. [`boundary`] is the
//! one seam the rest of the node calls it through ([`ForkChoice`]), so that another
//! implementation can take its place.

pub mod boundary;
pub mod store;
pub mod types;

pub use crate::state_transition::common_fork_choice::*;
pub use boundary::*;
pub use store::*;
