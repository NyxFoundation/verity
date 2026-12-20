---
title: Gloas Interop
last_updated: 2026-12-20
tags:
  - gloas
  - networking
  - p2p
  - interop
---

# Gloas Interop

> Status: stage 1 (wire level) implemented in `crates/verity-types/src/gloas/`,
> `crates/verity-p2p/src/beacon/` and `crates/verity-node/src/beacon/`, started with
> `verity beacon`. Read against consensus-specs **v1.7.0-beta.5**, the revision Lighthouse
> `v8.4.0-rc.2` tracks; consensus-specs `master` has moved past it and is *not* what a
> Lighthouse devnet runs. Verified against a two-node Lighthouse + geth devnet on 2026-12-20.

## Why this exists, and why it is small

Verity was built as a leanSpec consensus client. Moving it to the beacon chain's Gloas fork
in one rewrite was tried and produced a change too large to hold in one head. This document
records the replacement: Gloas support arrives in stages, each one small enough to verify
against a real peer, and each one **additive** — the lean client beside it keeps building,
keeps passing its tests, and is removed only when the Gloas node can stand in for it.

Stage 1 is the outermost layer only: *Verity and a Gloas Lighthouse can talk to each other.*

## Decisions

1. **Join from a Gloas checkpoint, and from nowhere else.** The node fetches the finalized
   `BeaconState` and `SignedBeaconBlock` over the Beacon API
   (`/eth/v2/debug/beacon/states/finalized`, `/eth/v2/beacon/blocks/finalized`) and refuses
   to start unless the state's fork version is Gloas. Consequently no pre-Gloas container
   exists in the tree, and none is planned. As in the [Sync Pipeline](sync.md), a failed
   checkpoint fetch is fatal.
2. **Mainnet preset only.** SSZ lengths are compile-time constants in
   `verity_types::gloas::preset`; a `config.yaml` whose `PRESET_BASE` is not `mainnet` is
   refused rather than misread.
3. **The lean code is not touched.** Gloas containers live in a `gloas` module of
   `verity-types`; the beacon wire in a `beacon` module of `verity-p2p`, reusing the lean
   req/resp framing helpers; the runtime in a `beacon` module of `verity-node`. The only
   shared-code changes are visibility, one generic parameter on `NetworkEvents`, and the
   libssz bump below.
4. **Nothing unverified is believed.** There is no Gloas state transition, fork choice, or
   BLS verification yet, so:
   - the node's `Status` stays at its anchor — a head it has not verified is not its head;
   - gossip is decoded and counted, reported to gossipsub as `Ignore`, and never relayed;
   - blocks and payload envelopes fetched by range are checked for what hashes can prove
     (parent linkage back to the anchor; envelope ↔ bid `block_hash`) and then discarded;
   - the by-range protocols are registered outbound-only, so a peer asking Verity for
     blocks is told "unsupported protocol" instead of being promised data.
5. **libssz 0.3.0.** Gloas containers are EIP-7688 progressive containers. libssz 0.2.2
   merkleized them with the subtree and the remainder swapped relative to the current
   EIP-7916 text; every Gloas root came out wrong while every byte round-tripped. 0.3.0
   fixes the order and adds `#[ssz(progressive_container)]`.

## What the wire needs that is easy to get wrong

- **Fork digest** (Fulu, EIP-7892): `compute_fork_data_root(version, genesis_validators_root)`
  XOR `sha256(u64le(blob epoch) ‖ u64le(max blobs))`, first four bytes. It depends on the
  `BLOB_SCHEDULE` entry in force, so it is computed from `config.yaml`, not from the fork
  version alone. It is computed once at startup; a blob-parameter-only fork mid-run needs a
  restart.
- **`config.yaml` cannot be read as generic YAML.** Generated configs write
  `DEPOSIT_CONTRACT_ADDRESS` as an unquoted 160-bit hex integer. `NetworkSpec` deserializes
  a typed subset and skips the rest.
- **Protocol versions.** `status/2` (with `earliest_available_slot`), `metadata/3` (with
  `custody_group_count`), `beacon_blocks_by_range/2`, `execution_payload_envelopes_by_range/1`,
  `ping/1`, `goodbye/1`. Lighthouse treats an unsupported `Status`, `Ping` or `MetaData` as
  fatal for the peer.
- **`custody_group_count` must be at least `CUSTODY_REQUIREMENT` (4).** Lighthouse answers
  zero with `Goodbye(Fault)` and a ban, twenty seconds after the handshake. Verity stores no
  columns; it advertises the floor because the field has no encoding for "none", and does
  not register the data-column protocols. This overstatement ends when columns are stored.
- **TCP as well as QUIC.** Containerized devnets publish the TCP port; the lean network is
  QUIC-only. The `tcp` feature of libp2p is enabled for the beacon swarm.
- **Being dialed needs an ENR.** Verity runs no discovery. With `--enr-address` it signs a
  record carrying `ip`, `tcp`, `quic` and the `eth2` `ENRForkID`, which is the form
  Lighthouse's `POST /lighthouse/add_peer` takes.

## Verifying it

Conformance of the containers is checked against a live Lighthouse rather than a fixture
release: `VERITY_GLOAS_VECTORS` names a directory holding `state.ssz` / `state.root`,
`block_<slot>.ssz` / `block_<slot>.root` and `envelope_<slot>.ssz` fetched from the Beacon
API, and `cargo test -p verity-types --test gloas_devnet_vectors` compares decode,
re-encode and `hash_tree_root` with Lighthouse's own. Without the variable the tests skip.

Running against Lighthouse (needs docker and [Kurtosis](https://docs.kurtosis.com/)):

1. Start a devnet with ethereum-package: two `lighthouse` (`ethpandaops/lighthouse:unstable`)
   + `geth` (`ethpandaops/geth:master`) participants, `gloas_fork_epoch: 0`, mainnet preset.
2. Copy `config.yaml` out of the enclave's genesis artifact; note a node's Beacon API port,
   its published TCP libp2p port, and its peer id (`/eth/v1/node/identity`).
3. Wait for the first finalized epoch, then:
   `verity beacon --network-config config.yaml --checkpoint-sync-url http://127.0.0.1:<api>
   --peer /ip4/127.0.0.1/tcp/<p2p>/p2p/<peer id>`.
4. Expect, in order: `anchored at a finalized Gloas checkpoint`, `peer identified
   agent=Lighthouse/…`, `peer status`, `peer metadata`, `walked the peer's chain`, then one
   `gossip block` and one `gossip payload envelope` per slot. The peer must still be
   connected after a minute — the custody check above runs at twenty seconds.
5. For the other direction, start Verity with `--enr-address <address the container
   reaches the host at>` and no `--peer`, and post the logged ENR to
   `http://127.0.0.1:<api>/lighthouse/add_peer` as `{"enr": "…"}`.

## What stage 1 does not do

No BLS verification, state transition, fork choice, or validator duties. No block, envelope
or column serving; no by-root protocols; no attestation subnets, sync-committee topics or
data-column sidecars; no discovery; nothing persisted. Each is a later stage, in roughly
this order: BLS and gossip validation, the Gloas state transition against consensus-spec
tests, fork choice, then the port of the lean node pipeline (verification stage, single
writer, storage, sync) onto the Gloas types — and only then the removal of the lean code.
