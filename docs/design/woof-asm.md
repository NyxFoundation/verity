---
title: WOOF assembly integration
last_updated: 2027-01-01
tags:
  - woof
  - assembly
  - ffi
  - verification-boundary
---

# WOOF assembly integration

The Linux GNU x86-64 WOOF chunk splitter is assembled from the vendored
`nyx_woof_v1_compute_proof_chunks.s` by `verity-consensus-sys/build.rs`, using
the workspace's `cc` crate. Cargo does not execute Lean or regenerate assembly.
Other targets fail explicitly; there is no alternate chunking implementation.

The producer is [p2p-asm PR 15](https://github.com/NyxFoundation/p2p-asm/pull/15),
commit `ed12e43adbf363527f47d100a64fac17103dcd08`.
`crates/verity-consensus-sys/vendor/UPSTREAM.json` records the exact source paths
and SHA-256 digests of both the assembly and the ABI header. CI checks those
digests and compares the files with that immutable producer commit.
A separate CI job requires that exact commit to be an ancestor of
p2p-asm master; it does not gate execution of the consumer tests.

## Contract and call path

`verity-chain::beacon::woof::slices` calls the safe FFI facade. It produces
64 borrowed slices, width `ceil(length / 64)`, a short last nonempty slice,
and empty trailing slices. Empty input returns 64 empty slices. The descriptor
output is exactly 1024 bytes and the context is 32 u64 words.

The Rust baseline at `abdf7597eac67712b98f88bcd137b9b5def43d9b` agrees with
the abstract Lean splitter on valid inputs. Its unbounded `chunks` helper used
`filter_map`, which could silently discard chunks over the per-chunk limit.
It now rejects a proof above 1,048,576 bytes as a whole. ABI rejection and
inconsistent descriptor results are also explicit errors, propagated through
header construction, gossip validation, signing, and broadcast preparation.
The existing hash, Merkle root, and inclusion-proof code remains Rust; this
unit establishes no hash choice or proof for those operations.

The [producer contract](https://github.com/NyxFoundation/p2p-asm/blob/ed12e43adbf363527f47d100a64fac17103dcd08/docs/woof-x64-contract.md)
defines rejection precedence, pointer geometry, empty descriptors, and the
caller ownership assumptions. It pins consensus-specs at
`4aa9b2e5dcb4062f6314ec48a780c80ff5673287` (2264-byte signatures, 40-byte keys),
EIP-8529 at `2d8a5963`, and waggle at `9328b68f`; the deleted `pq` branch is unused.

## Proven and trusted parts

The producer's Kraken procedure theorem proves results, termination, modeled
SysV preservation, and frame preservation for accepted and rejected calls.
Its byte-level refinement yields the abstract Lean chunks; its axiom audit
allows only Lean's standard `propext`, `Classical.choice`, and `Quot.sound`.
The [producer CI](https://github.com/NyxFoundation/p2p-asm/actions/runs/52564030884)
checks proofs, deterministic generation, GCC/Clang native execution, all
1,048,577 accepted lengths, 5007 Lean vectors, and ABI/error cases.

The Lean kernel, pinned Kraken instruction semantics and layout assumptions,
printer, assembler, linker, hardware, and Rust FFI implementation remain trusted
at their respective boundaries. OS mapping and ownership are caller obligations.
The FFI module uses separate live context/output allocations, checks return
metadata, and creates views with checked slice indexing. It neither retains
pointers nor exposes a public unsafe call.

## Consumer validation

```sh
python3 scripts/check-woof-vendor.py --upstream
cargo test --locked -p verity-consensus-sys
cargo test --locked -p verity-chain -p verity-node beacon::woof --lib
cargo test --locked -p verity-node --test woof_asm_network
cargo build --locked -p verity-node
```

The dedicated GitHub workflow makes `lean` and `lake` fail if invoked during
Cargo builds. Rust differential tests keep the original splitter only in test
code. WOOF tests exercise chunk construction, branch verification, reconstruction,
and the node's dissemination logic through the actual assembled symbol.
The network integration test starts two real TCP services and exchanges all
64 chunks in both directions for empty, 65-byte, and maximum-size proofs,
then reconstructs the original typed aggregates. Signatures in this transport
fixture are placeholders; it does not claim cross-client or cryptographic validation.
The existing workspace workflow also builds, lints, and measures coverage.

`decodeTopicSubscription` is the next independent unit. Its malformed-wire,
unknown/duplicate-field, integer, and output-buffer contracts must be settled
before reusing the producer's context and instruction proof helpers.
