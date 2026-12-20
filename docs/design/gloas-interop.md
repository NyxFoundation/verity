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
  - engine-api
  - validator
---

# Gloas Interop

> Status: stage 1 (wire level), stage 2 (following the chain) and stage 3 (the Engine API
> and validator duties) implemented in `crates/verity-types/src/gloas/`,
> `crates/verity-chain/src/gloas/`, `crates/verity-crypto/src/bls.rs`,
> `crates/verity-p2p/src/beacon/` and `crates/verity-node/src/beacon/`, started with
> `verity beacon`. Read against consensus-specs **v1.7.0-beta.5**, the revision Lighthouse
> `v8.4.0-rc.2` tracks; consensus-specs `master` has moved past it and is *not* what a
> Lighthouse devnet runs. Verified against a Lighthouse + geth devnet on 2026-12-20, stage 3
> by running Verity as the validator client and beacon node of 32 of its 192 validators.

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
4. **Nothing unverified is believed — and what is verified is stated.** Every block runs
   the Gloas state transition with its BLS checks and must reproduce its own `state_root`;
   every payload envelope must carry the builder's signature, match the bid its block
   committed to, and — since stage 3, given an engine — execute (decision 7). So `Status`
   reports the head fork choice picked and the finalized checkpoint the store holds. What
   is still *not* verified is data availability, and the gossip validation rules that
   decide whether a message may be forwarded are not implemented. For that reason:
   - gossip is still reported to gossipsub as `Ignore` and never relayed — forwarding a
     message says "I validated this", and this node has not, by the rules that word means;
     what it publishes is its own validators' products, and nothing else;
   - the by-range protocols are still outbound-only, so a peer asking Verity for blocks is
     told "unsupported protocol".
5. **libssz 0.3.0.** Gloas containers are EIP-7688 progressive containers. libssz 0.2.2
   merkleized them with the subtree and the remainder swapped relative to the current
   EIP-7916 text; every Gloas root came out wrong while every byte round-tripped. 0.3.0
   fixes the order and adds `#[ssz(progressive_container)]`.

6. **The transition is a pure function in `verity-chain`, with its capabilities passed
   in.** `verity_chain::gloas` transcribes `process_slots`, `process_epoch`,
   `process_block`, `verify_execution_payload_envelope`, fork choice and the validator's
   duties. It stays free of crypto and network dependencies, as the lean STF beside it is:
   signature checks go through a `Bls` trait (`verify`, `fast_aggregate_verify`,
   `aggregate_pubkeys`, `aggregate_signatures`) that `verity-crypto` supplies from `blst`
   (`min_pk`, the proof-of-possession ciphersuite), and execution through an
   `ExecutionEngine` trait (decision 7). Network parameters the transition reads come from
   `config.yaml` as a `ChainConfig`; a key the file omits keeps its mainnet value.
7. **Execution is asked of an engine; without one the node follows optimistically.** An
   envelope is first checked for everything the beacon state can decide — signature, block
   root, bid `block_hash`, parent hash, `prev_randao`, timestamp, withdrawals root, the
   execution requests root — and then put to the engine (`engine_newPayloadV5`). The answer
   is one of three: valid; invalid, and the envelope is rejected; or *not judged* — the
   engine is syncing, unreachable, or absent — and the payload is admitted
   **optimistically**. The store knows which heads rest on an unjudged payload
   (`Store::is_optimistic`), and no duty is performed on one. The engine is told the head
   (`engine_forkchoiceUpdatedV4`) whenever the execution block it ends in moves, and a
   `VALID` answer clears the optimism of that whole chain. An `INVALID` answer *there*
   cannot be acted on — the store cannot unwind a payload it admitted — so the head stays
   optimistic and the node stops signing; that is safe and not live, and is a known gap.
   The client lives in `verity_node::beacon::engine` (JSON-RPC, HS256 JWT); the JSON shapes
   were read from the Lighthouse and geth sources, not from a published Gloas Engine API
   text, and will move when those do. Data availability is still not checked: no column is
   fetched.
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
10. **Fork choice is the specification's, less proposer re-orgs.** Stage 2 had only the
    part needed to follow. A validator's votes and proposals depend on the rest, so stage 3
    added it: store time (`on_tick`, at slot granularity), block timeliness and the
    proposer boost with its `should_apply_proposer_boost` guard, unrealized justification
    and the `filter_node_tree` viability filter, PTC vote tracking from blocks and gossip
    with `should_extend_payload` and `should_build_on_full`, votes from gossip aggregates
    (counted from the slot after their own), and equivocating indices from the attester
    slashings blocks carry. Still omitted, and named so they are not mistaken for done:
    `get_proposer_head` (re-orging a late block is optional; a proposer here builds on
    `get_head`), checkpoint states (weights are read from the justified block's state), and
    data availability in `should_extend_payload`'s inputs beyond what the PTC voted.
11. **Duties are derived purely and performed on the clock.**
    `verity_chain::gloas::validator` answers, from the store alone, what is owed in a slot
    and exactly what is signed; it holds no key and reads no clock.
    `verity_node::beacon::duties` is one task driven by the slot clock
    ([Concurrency](concurrency.md): duties follow the clock, never an import). At each
    deadline it asks the chain task, signs, hands the product back to the chain task —
    through the same queue as everything else, but waiting for room instead of being
    dropped — and publishes it:

    | When in the slot | Duty |
    |---|---|
    | start | propose: `forkchoiceUpdated` with payload attributes, `engine_getPayloadV6`, a self-build bid, the block filled from the pool, then the payload envelope |
    | 25 % | attest to the head (`SingleAttestation` on its subnet); sign the head root as a sync-committee member |
    | 75 % | as a PTC member, say whether the slot's payload arrived in time |

    A node's own block goes through the same import as anyone's before it is published: a
    block this node would reject is never sent. Nothing is signed while a range sync is
    running — and a sync runs until the node stands level with the peer's *current* head,
    not the one it named at the handshake — while the head is more than an epoch behind
    the clock, or while the head is optimistic. This is a weaker notion of "synced" than a
    peer-wide one: it trusts the one peer being synced from.
12. **A proposal is filled from a pool the chain task owns.** Aggregates, PTC messages and
    sync-committee contributions from gossip are verified as far as *including* them
    requires — the signature of the votes themselves — and kept until no block can carry
    them. The aggregator's selection proof and outer signature are not checked: they decide
    whether a message may be relayed, which this node does not do, not whether a block that
    carries the vote is valid. Each candidate attestation is tried against the state before
    it enters the block, and if the filled block still does not transition the proposer
    falls back to a bare one — a bare block is a proposal, a missed slot is not. No check is
    made that an aggregate adds a vote the chain does not already have, so a block may
    carry attestations that earn its proposer nothing.
13. **Keys are a devnet's; slashing protection is not optional.** `--validator-keys` names
    a file of raw BLS secret keys, one per line: no EIP-2335 keystore, no remote signer.
    The lean node persists no signing state because the lean chain cannot slash
    ([Key Management](key-management.md)); the beacon chain can, so
    `verity_node::beacon::signer` keeps, per validator, the highest proposal slot and the
    highest attestation source and target, signs only above them, and syncs the record to
    disk before the signature leaves. A validator it has never seen starts at the slot and
    epoch of first sight, so nothing another signer did earlier in that epoch can be
    contradicted. It is not an EIP-3076 interchange and imports none.
14. **What a validator here does not do.** It does not aggregate: neither
    `SignedAggregateAndProof` nor `SignedContributionAndProof` is produced, so its votes
    reach blocks through other nodes' aggregators. It takes no builder's bid and
    broadcasts no `SignedProposerPreferences`: every payload is self-built. It publishes no
    data-column sidecar, so a proposed payload that carries blobs will be judged
    unavailable by the PTC and the chain will go on without it; as a PTC member it reports
    `blob_data_available` only for a payload with no blob. It does not subscribe to the
    attestation subnets it publishes on, and has no discovery to find peers that do.
    **This is a devnet validator.** On a network with blobs, builders, or a validator set
    large enough to need its aggregation, it is not an honest one.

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

### As a validator (stage 3)

The same devnet, with one participant's validators moved to Verity. Needs a third
participant whose keys can be taken over; the run below used three `lighthouse` + `geth`
participants holding validators 0–79, 80–159 and 160–191, with `supernode: true` (the
package refuses a Fulu-or-later genesis without one).

1. Derive the BLS secret keys of the participant to replace from the package's validator
   mnemonic (EIP-2333, path `m/12381/3600/<index>/0/0`) into a file, one hex key per line.
   Download the `jwt_file` artifact. Note the engine port of that participant's `geth`.
2. Stop that participant's validator client **first**, then its beacon node
   (`kurtosis service stop <enclave> vc-3-…`, then `cl-3-…`). Two signers on one key is how
   a validator is slashed; Verity's record knows nothing of what Lighthouse signed, which
   is why it signs nothing for the epoch it first sees a key in.
3. `verity beacon --network-config config.yaml --checkpoint-sync-url http://127.0.0.1:<api>
   --peer … --peer … --execution-endpoint http://127.0.0.1:<engine> --jwt-secret jwtsecret
   --validator-keys keys.txt --fee-recipient 0x…`, with a `--peer` for each remaining
   Lighthouse node.
4. Expect `validator duties started count=…`, the range sync with `optimistic=false` on
   every `imported` line (the engine judged each payload), and nothing signed until
   `synced`. Then per slot: `voted … sync_messages=…`, `PTC voted` in the slots a validator
   sits in the PTC, `proposed` and `payload revealed` in its proposal slots — and, from the
   first slot of the next epoch, `voted … attested=…` above zero.
5. Inclusion is the test. On a Lighthouse node, `/eth/v1/beacon/headers/<slot>` for a slot
   Verity proposed must be `canonical: true` with the logged root; blocks from
   `/eth/v2/beacon/blocks/<slot>` must set the bits of Verity's validators in
   `attestations` (against `/eth/v1/beacon/states/head/committees`), and blocks Lighthouse
   proposed must show full `sync_committee_bits` and `payload_attestations` — those carry
   Verity's sync messages and PTC votes through Lighthouse's aggregation. Head and
   finality must keep agreeing as in step 6 above.

On 2026-12-20 this was run with Verity holding validators 160–191 of 192, from slot 262 to
slot 411, across three restarts of the node. In the three full epochs it attested through,
30, 31 and 32 of its 32 attestations were included (epochs 9, 10 and 11); the three it
missed fell in the seconds the node was down or re-syncing. Twenty-one blocks it proposed
were canonical on Lighthouse, twenty of them with 512 of 512 sync-committee participants
and a full PTC aggregate (the other was the first after a restart, built from an empty
pool); two more, proposed while still syncing, were orphaned (below). Of the 123 blocks
Lighthouse proposed in that window, 115 carried 512 of 512 in both — which includes
Verity's sync messages and PTC votes — and the eight that did not sit at Verity's start and
restarts, bar one that followed a block Lighthouse itself broadcast late. Head root,
justified and finalized checkpoints matched Lighthouse at every comparison, through
finalized epoch 10, and the final run logged no warning.

Three things that run found, all fixed:

- A node restarted near the tip proposed on a half-synced head, and its block was
  orphaned. Duties now wait for the range sync (decision 11).
- The same again, one step later: the sync ended at the head the peer had named at the
  handshake, two slots behind where the chain then was. A sync now asks the peer for its
  head again and goes on, holding the lock, until the node stands level with it. The final
  run restarted cleanly, but the chain had not moved during that sync, so this exact race
  was not seen to be closed — only not to recur.
- Telling the engine each head of a range sync made geth refuse the deep walk back
  (`Too deep reorg`). The engine is now told the head only within an epoch of the clock.

What it did **not** exercise: a payload with blob transactions, a builder's bid, a slot
with a late or missing payload (every `should_build_on_full` decision was the easy one), a
re-org, an attester slashing, an engine that is syncing or returns `INVALID`, and anything
past a few epochs. The proposer boost, the PTC thresholds and the optimistic path have
unit tests and no adversarial run.

### What neither run exercised

What these runs did **not** exercise, because a fresh devnet has none: deposits, exits,
slashings, consolidations, builder deposits and withdrawals, and the sync-committee
rotation at epoch 256. That code is transcribed from the specification and has not met a
block that uses it; the consensus-spec test vectors are the next check it needs.

## Scale

Every block in the store keeps its post-state, and the store is in memory. With a devnet's
few hundred validators that is a few megabytes per block and two epochs of blocks; at
mainnet's validator count it would not fit. Committee shuffling is likewise computed per
epoch without a cache. Stage 2 is a devnet follower; state diffing, caching and persistence
belong to the port of the lean node's storage.

## What stages 1 to 3 do not do

No data availability check and no data-column sidecars, in either direction. No block,
envelope or column serving; no by-root protocols; no gossip validation verdicts or relay;
no discovery; no chain state persisted (the slashing-protection record is the one thing
written to disk). No aggregation duties, no builder bids, no proposer re-orgs (decisions
10 and 14).

Stage 3 was taken out of the order this document first planned — the Engine API and
validator duties arrived before the consensus-spec tests, gossip validation and the port of
the lean pipeline — at the owner's direction. What that order was protecting is therefore
still owed, and a validator run on this code is exposed to it until it lands: the
consensus-spec vectors for the transition and fork choice (the fork-choice additions of
decision 10 are covered by unit tests and one devnet run, not by the specification's own
vectors), gossip validation and relay, then the port of the lean node pipeline
(verification stage, storage, sync) onto the Gloas types, and the removal of the lean
code.
