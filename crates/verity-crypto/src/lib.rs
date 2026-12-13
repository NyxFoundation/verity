//! The PQ fork's cryptography.
//!
//! Each function is the specification's function of the same name (`specs/_features/pq/
//! beacon-chain.md`, "Crypto"), over a library that is not written here:
//!
//! | Specification | Here | Implementation |
//! | --- | --- | --- |
//! | `hash` | [`hash`] | asm-crypto `crypto_sha256` |
//! | `shake256` | [`shake256`] | `sha3` |
//! | `xmss_verify`, `xmss_sign` | [`xmss`] | leanVM `lean-pq` |
//! | the VRF tree of `is_valid_vrf_proof` | [`vrf`] | leanVM `lean-pq` |
//! | `bls.Verify` and the rest of `bls`, before the fork | [`bls`] | asm-crypto `crypto_bls_*` |
//! | `verify_cell_kzg_proof_batch` | [`kzg`] | asm-crypto `crypto_kzg_verify_cell_kzg_proof_batch` |
//!
//! leanVM's `lean-pq` at `bindings-v0.23.0-beta.3` is the library the specification's own
//! Python module calls (`py-lean-pq==0.23.0b3`), built here without its aggregation feature:
//! PQ does not aggregate.
//!
//! asm-crypto is vendored under `vendor/` and assembled by `build.rs`; `raw` holds the calls.
//! asm-ssz calls the same `crypto_sha256`, which is why this crate sits below `verity-ssz`
//! and speaks in byte arrays, not in container types.

pub mod bls;
pub mod hash;
pub mod kzg;
mod raw;
pub mod vrf;
pub mod xmss;

#[cfg(feature = "reftest-stubs")]
pub use bls::StubBls;
pub use bls::{AsmBls, Bls};
pub use hash::{hash, keccak256, shake256};
#[cfg(feature = "reftest-stubs")]
pub use xmss::StubXmss;
pub use xmss::{LeanXmss, Xmss, XmssSecretKey};
