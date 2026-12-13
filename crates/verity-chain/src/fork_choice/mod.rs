//! Fork choice.
//!
//! [`store`] is the specification's fork choice, function for function. [`boundary`] is the
//! one seam the rest of the node calls it through ([`ForkChoice`]), so that another
//! implementation can take its place.

pub mod boundary;
pub mod store;

pub use boundary::*;
pub use store::*;
