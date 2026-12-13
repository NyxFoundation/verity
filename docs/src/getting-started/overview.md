---
title: Overview
last_updated: 2026-12-14
tags:
  - getting-started
  - testnet
---

# Overview

Verity is a beacon node for the pq-orbit fork of the consensus specifications
([`ethereum/consensus-specs`](https://github.com/ethereum/consensus-specs), branch `pq-orbit`,
at the commit in `tools/pq-orbit/consensus-specs.rev`). This page builds it, starts a local
network of it, and runs its tests.

## What it is, and what it is not

- It follows two forks: Heze (BLS signatures, sync committees, aggregation, 64 attestation
  subnets) and PQ (leanXMSS signatures, no aggregation). It upgrades from one to the other at
  `PQ_FORK_EPOCH`. Earlier forks are not implemented, so a chain starts from a Heze or PQ
  genesis or checkpoint.
- It has no public network to join. The specification defines no PQ genesis and no execution
  client implements PQ, so a network is local and uses a development engine that executes
  nothing.
- Not implemented: data columns and blobs (PeerDAS), the builder role, weak subjectivity
  sync, most of the Beacon API, slashing inclusion in proposals, the aggregator duty before the
  upgrade, sync committee duties.

## Prerequisites

- The Rust toolchain pinned in `rust-toolchain.toml`, and a C compiler (the build assembles
  asm-ssz and asm-crypto).
- For the reference tests, `git`, `make` and [uv](https://docs.astral.sh/uv/) at the version
  the specification asks for.

## A local network

The preset is chosen at build time; the minimal preset keeps slots and epochs short.

```sh
cargo build --release --locked --features verity/minimal
target/release/verity testnet --dir net --validators 16 --nodes 2 --genesis-delay 30
# or, to start in Heze and upgrade to PQ at epoch 4:
#   ... testnet --dir net --pq-fork-epoch 4
target/release/verity run --config net/config.yaml --genesis net/genesis.ssz \
    --datadir net/node0/data --validator-keys net/node0/keys \
    --node-key net/node0/node.key --dev-execution
```

Start the second node the same way with `net/node1`, and `--bootnode` set to the first node's
QUIC address from its log. The keys `testnet` writes are derived from a seed that is printed
nowhere and kept nowhere but in the key files: they are test keys, for this network only.

## Tests

- `cargo test --workspace --locked` at the mainnet preset; the minimal preset needs every
  crate's `minimal` feature, listed in `.github/workflows/rust.yml`. Never `--all-features`:
  the presets are not additive.
- The specification's reference tests are generated, not downloaded:
  `tools/pq-orbit/reftests.sh WORK_DIR all`, then
  `VERITY_PQ_REFTESTS=WORK_DIR/consensus-specs/reftests cargo test -p verity-chain --features minimal --release`.
- The network tests run on the wall clock and are opt-in:
  `cargo test -p verity-node --features minimal --release --test local_network --test upgrade -- --ignored`.
  `interop/README.md` describes the longer runs.
