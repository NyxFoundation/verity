---
title: Gloas Interop
last_updated: 2026-12-20
tags:
  - gloas
  - networking
  - p2p
  - interop
  - state-transition
  - fork-choice
---

# Gloas Interop

> Status: stage 1 (wire level) and stage 2 (following the chain) implemented in
> `crates/verity-types/src/gloas/`, `crates/verity-chain/src/gloas/`,
> `crates/verity-crypto/src/bls.rs`, `crates/verity-p2p/src/beacon/` and
> `crates/verity-node/src/beacon/`, started with `verity beacon`. Read against consensus-specs
> **v1.7.0-beta.5**, the revision Lighthouse `v8.4.0-rc.2` tracks; consensus-specs `master`
> has moved past it and is *not* what a Lighthouse devnet runs. Verified against a two-node
> Lighthouse + geth devnet on 2026-12-20.

## Why this exists, and why it is small

Verity was built as a leanSpec consensus client. Moving it to the beacon chain's Gloas fork
in one rewrite was tried and produced a change too large to hold in one head. This document
records the replacement: Gloas support arrives in stages, each one small enough to verify
against a real peer, and each one **additive** — the lean client beside it keeps building,
keeps passing its tests, and is removed only when the Gloas node can stand in for it.

Stage 1 is the outermost layer only: *Verity and a Gloas Lighthouse can talk to each other.*
Stage 2 puts a consensus client behind that wire: *Verity follows the chain Lighthouse
builds — same head, same justified and finalized checkpoints, epoch after epoch.* It is a
**follower**: it holds no validator keys and has no execution engine, and the sections
below say exactly what that leaves unverified.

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
4. **Nothing unverified is believed — and what is verified is stated.** Since stage 2 every
   block runs the Gloas state transition with its BLS checks and must reproduce its own
   `state_root`; every payload envelope must carry the builder's signature and match the bid
   its block committed to. So `Status` now reports the head fork choice picked and the
   finalized checkpoint the store holds. What is *not* verified is execution (decision 7),
   and for that reason:
   - gossip is still reported to gossipsub as `Ignore` and never relayed — forwarding a
     message says "I validated this", and this node has not, fully;
   - the by-range protocols are still outbound-only, so a peer asking Verity for blocks is
     told "unsupported protocol" instead of being served data from an unexecuted chain.
5. **libssz 0.3.0.** Gloas containers are EIP-7688 progressive containers. libssz 0.2.2
   merkleized them with the subtree and the remainder swapped relative to the current
   EIP-7916 text; every Gloas root came out wrong while every byte round-tripped. 0.3.0
   fixes the order and adds `#[ssz(progressive_container)]`.

6. **The transition is a pure function in `verity-chain`, with BLS passed in.**
   `verity_chain::gloas` transcribes `process_slots`, `process_epoch`, `process_block`,
   `verify_execution_payload_envelope` and a compact fork choice. It stays free of crypto
   dependencies, as the lean STF beside it is: signature checks go through a three-method
   `Bls` trait (`verify`, `fast_aggregate_verify`, `aggregate_pubkeys`), and
   `verity-crypto` supplies it from `blst` (`min_pk`, the proof-of-possession ciphersuite).
   Network parameters the transition reads come from `config.yaml` as a `ChainConfig`; a
   key the file omits keeps its mainnet value.
7. **No execution engine: an optimistic follower.** There is no Engine API client. An
   envelope is checked for everything the beacon state can decide — signature, block root,
   bid `block_hash`, parent hash, `prev_randao`, timestamp, withdrawals root, the execution
   requests root — and its payload is never *executed*. Nor is any data column fetched, so
   data availability is not checked either. A node in this position must not attest,
   propose, or relay, and Verity does none of the three.
8. **One writer.** The fork-choice store is owned by a single chain task
   ([Concurrency](concurrency.md), Decision 1), on a blocking thread because an import is
   tens of milliseconds of CPU. Range sync and gossip reach it through a bounded channel
   and read its published view (`head`, `justified`, `finalized`) without a lock. There is
   no separate verification stage in front of it: the beacon transition cannot check
   signatures first and apply after (a deposit's signature decides whether a validator
   exists), so hoisting the signatures that *can* be batched is a later optimisation.
9. **Sync is by range, triggered two ways.** A peer whose `Status` is ahead is synced from
   the head's slot (inclusive — the head's own envelope may be the missing piece) in
   batches of blocks, then envelopes, each block imported before its envelope. A gossip
   block that does not link — unknown parent, or built on a parent payload not yet seen —
   triggers the same sync from the peer that forwarded it, then one retry. A peer whose
   chain does not link to the head is synced once more from the finalized block. An
   envelope that overtakes its block on gossip is held (a handful at most) and applied
   when the block arrives.
10. **Fork choice is the part needed to follow, not to propose.** Implemented: the
    `(root, payload status)` node tree, `get_weight` from latest messages taken from block
    attestations, the empty/full decision and its tiebreak, justified and finalized updates
    from imported states, and pruning to the finalized block. Omitted, and named so they are
    not mistaken for done: proposer boost and block timeliness, the proposer-head and
    re-org helpers, unrealized justification and the viability filter, payload-timeliness
    (PTC) vote tracking, and equivocation discounting. On a healthy network these change
    *when* the head moves, not where finality lands; under attack they matter, which is one
    more reason this node does not vote.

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
   agent=Lighthouse/…`, `peer status`, `peer metadata`, a burst of `imported slot=…` as the
   range sync catches up, `synced`, then one `imported` per slot from gossip. Once per
   epoch a `finalized epoch=… root=…` line follows. The peer must still be connected after
   a minute — the custody check above runs at twenty seconds.
5. For the other direction, start Verity with `--enr-address <address the container
   reaches the host at>` and no `--peer`, and post the logged ENR to
   `http://127.0.0.1:<api>/lighthouse/add_peer` as `{"enr": "…"}`.

6. Agreement is the test. Compare against the Lighthouse node, repeatedly:
   `curl -s http://127.0.0.1:<api>/eth/v1/beacon/states/head/finality_checkpoints` must show
   the `finalized` epoch and root Verity last logged, and
   `/eth/v1/beacon/headers/head` the root in Verity's latest `imported … head=…`. A
   transition bug cannot hide here: a block whose recomputed state root differs is rejected,
   the sync stops with `range sync stopped`, and the head stops moving.

On 2026-12-20 this was run from an anchor at epoch 4 (slot 128): Verity synced 80 slots by
range, then followed gossip, and finalized epochs 5, 6 and 7 with the same roots as
Lighthouse, head root identical at each comparison.

What that run did **not** exercise, because a fresh devnet has none: deposits, exits,
slashings, consolidations, builder deposits and withdrawals, and the sync-committee
rotation at epoch 256. That code is transcribed from the specification and has not met a
block that uses it; the consensus-spec test vectors are the next check it needs.

## Scale

Every block in the store keeps its post-state, and the store is in memory. With a devnet's
few hundred validators that is a few megabytes per block and two epochs of blocks; at
mainnet's validator count it would not fit. Committee shuffling is likewise computed per
epoch without a cache. Stage 2 is a devnet follower; state diffing, caching and persistence
belong to the port of the lean node's storage.

## What stage 1 and 2 do not do

No validator duties: no attesting, proposing, or payload-timeliness voting. No execution
engine and no data availability check. No block, envelope or column serving; no by-root
protocols; no attestation subnets, sync-committee topics or data-column sidecars; no gossip
validation verdicts or relay; no discovery; nothing persisted. Each is a later stage, in
roughly this order: the consensus-spec tests for the transition and fork choice, the Engine
API, gossip validation and relay, then the port of the lean node pipeline (verification
stage, storage, sync) onto the Gloas types — and only then validator duties and the removal
of the lean code.
