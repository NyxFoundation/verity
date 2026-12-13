//! Consensus container definitions, constants, presets and configuration for Verity.
//!
//! # What belongs here
//!
//! Container **shapes** and the specification's values, and nothing else. Field order is
//! consensus-critical — it determines `hash_tree_root`, hence the state and block roots — so
//! nothing here is written by hand: [`containers`], [`heze`], [`constants`], [`preset`] and [`config`]
//! are generated from the specification's own Python modules by `tools/pq-orbit/`, and every
//! type keeps the name the specification gives it.
//!
//! Consensus *behavior* is deliberately absent; it lives in `verity-chain`.
//!
//! # Source
//!
//! `ethereum/consensus-specs`, branch `pq-orbit`, commit
//! `db79612ac83480ac57630f7dd2828418689a12c7`: `specs/_features/pq/` on top of `specs/phase0`
//! to `specs/heze`. The specification is the only authority for these shapes.
//!
//! # Presets
//!
//! The `mainnet` preset by default, `minimal` under the `minimal` feature. See [`preset`].

pub mod config;
pub mod config_yaml;
pub mod constants;
pub mod containers;
pub mod heze;
pub mod heze_constants;
pub mod preset;

pub use config::Config;
pub use containers::*;
pub use verity_ssz as ssz;
