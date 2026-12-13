---
title: Sync Pipeline
last_updated: 2026-12-14
tags:
  - sync
  - networking
  - p2p
---

# Sync Pipeline

> **History.** This record describes the lean-spec client, before the move to pq-orbit
> (2026-12-13); see [the index](README.md).

> Status: implemented in `crates/verity-node/src/sync/`. Decisions ratified 2026-08-16;
> three of them were corrected against the code and the surveyed clients on 2026-09-07 and
> are marked **Revised** below. This document settles how Verity
> joins the network and catches up: the sync mode lifecycle, the block-fetch pipeline, and
> peer management. It plugs into the runtime model of [concurrency.md](concurrency.md) and
> pays two debts recorded there and in [key-management.md](key-management.md): the mechanism
> by which "the chain notices the missing ancestry", and the peer-scoring policy both
> documents deferred to this design.

## What the spec fixes, and what it leaves free

Read at leanSpec `main` = `cce7955`.

**Fixed — the wire contract** (`src/lean_spec/node/networking/reqresp/`):

- Three protocols, all SSZ + snappy-framed: **Status** (a validator-set-free 80-byte pair of
  checkpoints, `finalized` + `head`), **BlocksByRoot** (a list of roots; missing roots are
  skipped silently — partial responses are legal), and **BlocksByRange** (`start_slot` +
  `count`, no `step` field).
- Limits: `MAX_REQUEST_BLOCKS = 1024` per request, 10 MiB uncompressed payload cap, 10 s
  response timeout. Response codes: `SUCCESS`, `INVALID_REQUEST`, `SERVER_ERROR`,
  `RESOURCE_UNAVAILABLE`.
- The suite's **one MUST**: a responder serves `BlocksByRange` over the sliding
  `MIN_SLOTS_FOR_BLOCK_REQUESTS = 3600`-slot window; below it, `RESOURCE_UNAVAILABLE`.
  Verity's responder side — retention, `served_from_slot`, refusal below the window — is
  already fixed in [storage.md](storage.md#retention-and-range-sync) and is not restated
  here.
- **Checkpoint sync is HTTP, not libp2p**: a Beacon-API-shaped GET of
  `/lean/v0/states/finalized` and `/lean/v0/blocks/finalized` returning raw SSZ. The spec
  defines the endpoints (its reference node serves them); the fetching procedure and its
  validation depth are client-defined.

**Free — everything behavioral.** The sync state machine, batching policy, peer selection,
scoring, punishment, connection limits, and gossip gating during sync are all unspecified;
no conformance fixture touches them (the only sync vectors pin checkpoint-state structural
verification). The reference node under `node/sync/` implements a complete sync design —
a three-state machine, a pending-block cache, backfill, and a request-reliability peer score
— which is **precedent, not obligation**: none of the four public clients follows it.

## Survey — what other clients do

Read at ethlambda `e16f477`, ream `842a709`, zeam `6495beb`, qlean-mini `55b6eb3`.

| | Sync state machine | Deep catch-up | Re-sync trigger once synced | Peer management |
|---|---|---|---|---|
| ethlambda | duty-gating lag heuristic, separate from the sync driver | BlocksByRange, single batch in flight | **none** — Status runs once per connection; a node that falls behind on a stable connection never recovers | none (an unimplemented TODO) |
| ream | Syncing/Synced on finalized-checkpoint gap | **never sends BlocksByRange** — root-chasing BlocksByRoot job queues only | continuous gap-persistence check (300 ms) | app score + slow-peer 30-min ban + non-canonical-checkpoint disconnect |
| zeam | explicit 4-variant status | range when gap > 4 slots; by-root walk capped at 64 slots | interval + wall-lag + gossip-stall + stuck-cluster detectors | capability TTL flag only; transient failures deliberately excluded |
| qlean-mini | none — purely reactive | by-root, one block per round-trip | none — Status once per connection | connect backoff only |

Two structural lessons recur. First, **triggering matters more than mechanics**: ethlambda
and qlean-mini check "am I behind?" only at connection time, so both share a failure mode
where a stably-connected node that falls behind has no trigger left to fire. Second,
**head-lag is the wrong trigger**: zeam's code rejects it explicitly, because when the whole
network halts, every node looks "behind" and gates its own proposals — a liveness deadlock.
The comparison must be against what peers claim is *finalized*, not against the wall clock.

## Decision 1 — sync mode lifecycle

Verity adopts the reference node's three-state machine, with the surveyed refinements:

- **States: `IDLE → SYNCING → SYNCED`**, demotion `SYNCED → SYNCING` when a gap reappears,
  and no `IDLE → SYNCED` shortcut (the reference's transition guards, kept).
- **The SYNCING trigger is `our head slot < network finalized slot`**, where the network
  finalized slot is defined precisely as the **median of connected peers' claimed
  `finalized.slot` values** (for an even peer count, the lower middle value — the
  conservative choice). The median is what "majority vote" means here: no minority of lying
  peers can move it outside the honest peers' range. Not head-lag (zeam's deadlock
  rationale), and not the maximum peer claim (one lying peer could hold the node in SYNCING
  forever).
- **The condition is evaluated continuously.** Status is re-exchanged periodically rather
  than once per connection, and the trigger is re-checked on every Status update — the
  ethlambda/qlean-mini once-per-connection design is the named counterexample.
- **Duties are gated on head lag, not on this state machine.** *(Revised 2026-09-07 — the
  original text made `SYNCED` the third serving gate.)* The duty gate's job is to answer "is
  this node's view stale", and the peer-derived state machine answers a different question.
  A node alone at genesis has met nobody, so it is honestly `IDLE` — but it is not behind
  anything, and gating on the machine would stop the first node of a devnet from ever
  proposing. Conversely a node with many peers and a twenty-slot-old head *is* stale.
  The gate is therefore this node's head against the wall clock, with hysteresis and a
  network-stall override, and the state machine drives fetching only:

  | | closes duties when | reopens when | override |
  |---|---|---|---|
  | value | head lag > 4 slots | head lag ≤ 2 slots | freshest block *seen* lags > 8 slots → duties stay open |

  This is what every surveyed client does and none of them consults a peer count: leanSpec
  `node/validator/service.py::_is_synced_for_duties`, ethlambda
  `crates/blockchain/src/sync_status.rs`, and ream `chain/lean/src/service.rs`, whose
  `unwrap_or(current_head_slot)` makes "no peers" read as "not behind". The three constants
  above are leanSpec's `SYNC_LAG_THRESHOLD`, `HYSTERESIS_BAND` and `NETWORK_STALL_THRESHOLD`,
  which ethlambda copies exactly. The stall override is not optional: without it a paused
  network can never restart, because every node is behind and so no node proposes.
  It remains the **third serving gate** of the two in [key-management.md](key-management.md)
  (first `ChainView` observed, keys prepared) — the reason is unchanged, a validator that
  signs while stale burns one-time signatures (key-management.md) for nothing. Implemented as
  `LagGate` in `verity-validator`; the sync state stays observable on the node for operators
  and metrics.
- **The entry decision tree, exhaustively.** Before the machine starts, the anchor is chosen
  by exactly one of three mutually exclusive paths:
  1. `--checkpoint-sync-url` **given** → checkpoint entry (below). The database and genesis
     are *not* fallbacks on this path.
  2. Flag absent, **populated database** → resume from the database, subject to storage.md's
     identity validation (which already fails closed on mismatch).
  3. Flag absent, **empty database** → start from genesis.
- **Checkpoint entry.** Fetch the finalized state and block over HTTP and verify at the
  strictest surveyed depth (ethlambda's): genesis-time match, validator-registry match
  against local genesis config, slot-ordering invariants
  (`finalized ≤ justified ≤ state slot`), and anchor-pairing consistency. *(Revised
  2026-09-07: the original text required `hash_tree_root(anchor_block) ==
  state.latest_finalized.root` unconditionally. That is circular and unsatisfiable — the
  block commits to this very state, so this state cannot also be one the block descends
  from — and it is not what ethlambda, the implementation being copied, actually does.)*
  The pairing is: (a) the fetched block **is** the block the state's own
  `latest_block_header` describes (same slot, proposer, parent and body root), (b)
  `hash_tree_root(state) == anchor_block.state_root`, which is the equality leanSpec's state
  transition itself asserts when it accepts a block, (c) `latest_block_header.slot ≤
  state.slot`, (d) **when** `latest_block_header.slot == latest_finalized.slot`, that block
  root equals `latest_finalized.root` — the finalized root is checked exactly where it is
  meaningful and nowhere else — and (e) when `latest_justified.slot ==
  latest_finalized.slot`, their roots are equal. Failures split in two:
  **transient fetch failures** (timeout, connection refused, HTTP 5xx) are retried within a
  bounded budget (attempt counts and backoff are tunables); **definitive failures** (SSZ
  decode failure, any verification check failing, HTTP 4xx) exit immediately with no retry.
  When the budget is exhausted or a definitive failure occurs, the node **fails closed and
  exits** — never a silent fallback to genesis or a stale database. Starting from a
  different anchor than the operator asked for is an operator decision, never an automatic
  one. (qlean-mini's decode-only validation and dead `ValidationFailed` variant are the
  counterexample.)

## Decision 2 — the fetch pipeline

```mermaid
flowchart LR
    STAGE["verification stage"] -- "gap signals:<br/>awaited parent root, slot" --> SYNCSVC["sync service<br/>state machine · request orchestration"]
    NET2["reqresp client"] -- responses --> SYNCSVC
    SYNCSVC -- "BlocksByRoot / BlocksByRange requests" --> NET2
    SYNCSVC -- "fetched raw blocks" --> STAGE
    STAGE -- "Verified*, channel ③" --> CHAIN["chain task"]
```

- **The sync service is its own I/O Edge task** (the reference's `SyncService` placement).
  It owns the state machine of Decision 1, aggregates peer Status, and orchestrates
  requests. It is a peer of the networking and validator tasks in the
  [concurrency.md](concurrency.md) lifecycle: spawned by the binary, serving after the
  first `ChainView`.
- **Gap noticing is a signal from the verification stage.** When the stage parks an item
  whose parent (or attestation target) post-state is not in view — and when it evicts one —
  it emits `(awaited root, waiting item's slot)` to the sync service over a bounded channel.
  The slot is the **waiting child's**, not the awaited block's — the awaited block is known
  only by root, and the child's slot is what upper-bounds the gap's head-side edge for the
  by-root/by-range split below. This is
  the concrete mechanism behind concurrency.md's "range sync closes the gap when the chain
  notices the missing ancestry": the noticing happens where unknown parents are first
  discovered, not in the chain task.
- **Small gaps go by root, large gaps by range** (zeam's split). A gap of at most a few
  slots is fetched as a targeted `BlocksByRoot` for the missing parent, with the ancestor
  walk capped — a by-root walk cannot close a large gap faster than the chain grows (zeam
  caps at 64 slots; the exact thresholds are tunables). Anything larger runs
  `BlocksByRange` forward from the last connected slot: **one batch in flight at a time**,
  up to `MAX_REQUEST_BLOCKS` per batch (ethlambda's shape; zeam's concurrent
  non-overlapping windows are complexity the devnet scale does not justify — revisit on
  measurement). **Pagination terminates on the same condition the state machine watches**:
  the sync service subscribes to the `watch`-published `Arc<ChainView>` like every other
  consumer (concurrency.md — the snapshot is the read path; there is no query channel), and
  after each completed batch it re-checks `ChainView` head against the network finalized
  slot. Behind → issue the next window; caught up → stop, and the Decision 1 machine
  promotes to SYNCED on the same inputs. ream's everything-by-root design is the
  counterexample for deep sync: a one-day gap is ~21,600 sequential round-trips.
- **Fetched blocks take the same path as gossip: through the verification stage into
  channel ③.** There is no side door into the chain task; the `Verified*` type invariant
  of concurrency.md holds for the sync path without exceptions.
- **Structural response validation happens in the sync service** before handing blocks to
  the stage: slots within the requested window, monotonic order, chunk count within the
  request. Violations are protocol-level failures and feed the peer score (Decision 3);
  they are distinct from signature verification, which stays in the stage.
- **Gossip during SYNCING**: the block topic stays subscribed — gossip blocks are the input
  that reveals the head-side edge of the gap (the reference's `fill_gap_above_head`
  pattern). Attestations and aggregates whose target state is not in view **park in the
  verification stage's existing pending buffer** and are retried when a snapshot resolves
  them. *(Revised 2026-09-07 — the original text said this processing is "paused" while
  SYNCING.)* Parking is what the staged pipeline already does with any item whose state is
  missing, so it is the behaviour that costs no code at all: a synced-state gate inside the
  stage would be an addition, not a saving. It is also what the reference node does —
  `MAX_PENDING_ATTESTATIONS = 1024` in leanSpec's `node/sync/config.py` is that buffer.
  The one cost is that blocks and attestations share one bounded buffer, so a catch-up can
  evict a block waiting on its parent; eviction raises a gap signal like parking does, so
  the block is re-requested rather than lost. If measurement shows the churn matters, the
  next step is leanSpec's shape — a separate cap per kind — not a gate.

## Decision 3 — peer management

The spec is silent here (no scoring, no disconnect rules, no connection limits, and no
conformance coverage), so this is deliberately minimal policy over the one implemented
precedent:

- **Request-reliability score, reference scheme**: per-peer score starting at 100, +10 per
  successful request, −20 per failure ("a failing peer loses weight faster than it earns
  it"), clamped to 0–200. Request targets are chosen by **score-weighted random selection
  that never fully excludes a peer** — on a devnet-sized peer set, exclusion is a direct
  liveness cut. At most 2 concurrent requests per peer. The spec's own client raises
  distinct codec errors *"so callers can downscore the peer"* — the scheme fits the spec's
  design intent even though it is not normative.
- **Every failure class has one fixed consequence** (the transient/protocol distinction is
  zeam's regression, learned):

  | Event | Score | Capability flag |
  |---|---|---|
  | Success | +10 | — |
  | Timeout / disconnect mid-request | −20 | never |
  | `INVALID_REQUEST` / `SERVER_ERROR` | −20 | never |
  | Malformed content inside a `SUCCESS` (out-of-window, non-monotonic, over-count) | −20 | never — the peer *does* serve the protocol, badly |
  | `RESOURCE_UNAVAILABLE` | **no change** — it is the spec's *legal* answer for history below the 3,600-slot window; re-route the request to another peer | never |
  | libp2p protocol-negotiation failure (peer does not speak the protocol at all) | −20 | **set**, with a TTL so the pool is not poisoned permanently |

  The capability flag ("peer does not serve BlocksByRange") thus has exactly one trigger:
  negotiation failure. Nothing response-shaped ever sets it.
- **Invalid gossip content is never punished — counted in metrics only.** Under the current
  spec, gossipsub forwards *before* verification, so the peer that delivered an invalid
  message may be an honest relay, not the originator. Punishing relays is only coherent
  once a validate-before-propagate gate exists ecosystem-wide; no client and no spec text
  has one today. **Revisit trigger:** leanSpec adopts eth2-style gossip validation gating.
- **No automatic disconnects or bans.** Deprioritization through the score is the only
  consequence; ream's slow-peer ban is gated behind a >6-peer condition a devnet rarely
  meets, and ban machinery on a 3-node network is pure liveness risk. Connection limits
  (per-peer streams, pending dials) are operational tunables, not architectural values.
  **Revisit trigger:** joining a public network, or peer counts in the tens.

## Deliberately out of scope

- **Light-client protocols** — no counterpart exists in leanSpec.
- **State snap-sync** — unnecessary: checkpoint sync carries the anchor state over HTTP,
  and all later states are reconstructible from [storage.md](storage.md)'s snapshots and
  diffs.
- **DAS-style data-availability sync** — future-fork machinery with no current spec.
- **Exact thresholds** (by-root/by-range split, Status refresh cadence, walk caps, gap
  channel capacity) — configuration constants; the architectural commitments are the
  split's existence, the continuous re-evaluation, and every buffer being bounded.

## Verification obligations introduced by this model

- **The state machine is a pure function over Status inputs** — transitions
  (`IDLE→SYNCING→SYNCED`, demotion, no shortcut) are property-tested directly; the duty
  gate adds a third case to the readiness-join tests from key-management.md.
- **Kani / bolero:** structural response validation (no-panic on arbitrary response bytes,
  out-of-window and non-monotonic chunks always rejected) and checkpoint-state verification
  (every listed check individually falsifiable — qlean-mini's dead error variant is the
  cautionary tale).
- **Loom:** nothing new — the sync service is one task whose shared edges are bounded
  channels, the same interleaving surface concurrency.md already targets.
