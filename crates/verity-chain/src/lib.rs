//! Consensus decisions of the PQ fork.
//!
//! Every public function is the function of the same name in `ethereum/consensus-specs`,
//! branch `pq-orbit`, commit `db79612ac83480ac57630f7dd2828418689a12c7`
//! (`specs/_features/pq/` on top of `specs/phase0` to `specs/heze`), with the same arguments
//! in the same order. What differs from the Python is stated here once:
//!
//! - **`config` and the signature scheme are an argument.** The specification reads a global
//!   `config` and calls `xmss.Verify`; here both travel in a [`Context`], first argument of
//!   every function that needs one.
//! - **An `assert` is an `Err`.** So is anything else the Python raises on: an index out of
//!   range, a `uint64` that overflows or goes below zero, a division by zero. A block or an
//!   operation is valid exactly when its function returns `Ok`. The state is left partly
//!   changed on `Err`, as in the specification: callers work on a copy.
//! - **A pure sub-expression the Python re-evaluates inside a loop is evaluated once.** The
//!   result is the same; the cost is not.

// `common/` is compiled once under each fork, against that fork's containers: on purpose.
#![allow(clippy::duplicate_mod)]

pub mod error;
pub mod execution_hash;
pub mod fork_choice;
pub mod forks;
pub mod genesis;
pub mod gossip;
pub mod heze;
mod state_root;
pub mod state_transition;
pub mod validator;

pub use error::{Error, Result};
pub use state_transition::Context;
