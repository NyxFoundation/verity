---
title: Verity Architecture
last_updated: 2026-12-14
tags:
  - architecture
  - verification-boundary
  - crate-layout
  - storage
---

<!--
  This page is canonical for the architecture. The design documents it links to
  live in docs/design/ and are not published in the book, so they are referenced
  by GitHub URL; book-internal targets stay relative.
-->

# Verity Architecture

> Status: the Rust runtime exists and runs a network of its own; no Lean code is linked yet.
> The runtime follows the **pq-orbit** fork of the consensus specifications
> ([`ethereum/consensus-specs`, branch `pq-orbit`](https://github.com/ethereum/consensus-specs/tree/pq-orbit),
> pinned at `db79612`): a beacon-chain fork on top of Heze that replaces BLS with leanXMSS
> signatures and does not aggregate them. It was ported from leanSpec on 2026-12-13; what
> follows describes the code as it is, and marks what is still intent. The zones and the
> capability contracts below are the **architectural intent** derived from the
> [Design Philosophy](../design-philosophy.md); [What runs today](#what-runs-today) is the
> current snapshot.

Verity is a *provable* consensus client: the verified Lean 4 **Verity Consensus** implementation wrapped in a Rust runtime.
That two-language split makes Verity structurally different from single-language clients, so its
first-class architectural axis is **the verification boundary** — what is inside the proven consensus implementation
and what is outside it. Everything else, including the concurrency model, follows from that axis.

The architecture is organized into three concentric zones, drawn from the proven consensus
implementation outward. A zone is defined by the **guarantee level** it holds code to — proven-pure,
trusted-and-panic-free, or concurrent-IO — *not* by the specific components that happen to occupy it
today. Which component sits in which zone is a **current snapshot**, expected to change as the
verification frontier moves; see [boundary migration](#boundary-migration).

> **Day-one snapshot — Rust-first.** Implementation starts Rust-first (kickoff decision,
> 2026-07-22): at kickoff **every capability contract is bound to its native-Rust
> implementation**, the `verity-consensus-sys` export set is empty, and no FFI call is made.
> Lean-compiled logic is adopted per capability later — stable, proved, and
> measured-within-budget first; the state transition and fork choice last, because they track
> a volatile upstream spec. The zone diagrams and the inbound-block sequence below therefore
> show the **target** state, with Verity Consensus occupying the Verified Core; on day one the
> same functions run as native Rust in the Runtime Shell, behind the same contracts.

## Zones

- **Verified Core — Verity Consensus (Lean 4, pure).** The proven-pure zone: pure, total functions only —
  no hidden state, clocks, locks, or scheduling. This is the surface that Lean proofs defend. Its
  source is the [formal-leanSpec](https://github.com/NyxFoundation/formal-leanSpec) Lean 4 model,
  compiled via Lean's C backend into a static library and exposed to Rust over a C ABI (no Aeneas) —
  see [Formal Verification](../concepts/formal-verification.md) for the one-model, two-roles
  split between compiled-and-exported functions and proof-only propositions. Its current
  occupants are deliberately **minimal** — only the state transition and the fork-choice transition
  functions — but that export set is a snapshot, not a definition: it grows as a function
  (e.g. `hash_tree_root`) is verified in Lean and pulled in.

- **Runtime Shell — Rust, panic-free.** The trusted, panic-free zone. Manufactures clean,
  typed, **already-verified** inputs for Verity Consensus, owns the consensus state and fork-choice view
  as a single writer, and threads immutable values through Verity Consensus. Proofs do not reach here, so
  it is held to the language-level bar instead: memory-safe, strongly typed, and panic-free. *Today*, SSZ
  / `hash_tree_root` and signature verification are realized here as native-Rust implementations of their
  [capability contracts](#capability-contracts), so Verity Consensus receives precomputed roots and
  verified signatures rather than recomputing or trusting them itself. That is a placement, not a
  contract: were a Lean-verified serialization to satisfy the same contract across the FFI seam, Verified Core
  would compute those roots itself and Runtime Shell's consumers would not change.

- **I/O Edge — Rust, concurrent.** The only place where concurrency and the outside world
  live: networking, the slot clock, validator duties, RPC, metrics, and node orchestration. Bounded
  queues provide backpressure. The choice of concurrency primitive (actor model vs. async tasks) is a
  later, I/O-Edge-internal decision — it is **not** an architectural concern, because the consensus
  state has a single owner in Runtime Shell and Verity Consensus is invoked sequentially regardless.

## Component diagram

```mermaid
flowchart TB
    subgraph C["I/O Edge — Rust, concurrent"]
        direction LR
        NET["P2P networking<br/>gossipsub · req/resp"]
        CLK["Slot clock / ticker"]
        VAL["Validator duties<br/>propose · attest · attest payloads"]
        RPC["RPC / HTTP API"]
        MET["Metrics<br/>verity-metrics"]
        ORCH["Node orchestrator<br/>lifecycle · bounded queues"]
    end

    subgraph B["Runtime Shell — Rust, panic-free"]
        direction LR
        CODEC["SSZ codec + hash_tree_root<br/>wire bytes ↔ typed values"]
        CRYPTO["Signature verification<br/>verity-crypto: leanXMSS · BLS · KZG"]
        STORE["State + fork-choice store<br/>single writer · threads immutable values"]
        DB["Database<br/>blocks · states · anchor"]
        FFI["FFI bindings layer"]
    end

    subgraph A["Verified Core · Verity Consensus — Lean 4, pure"]
        direction LR
        STF["State transition<br/>process_slots · process_block"]
        FC["Fork choice<br/>on_block · on_attestation · get_head"]
    end

    NET -->|"raw bytes"| CODEC
    CODEC -->|"typed + roots"| CRYPTO
    CRYPTO -->|"verified inputs"| STORE
    CLK --> ORCH --> STORE
    STORE <-->|"immutable values"| FFI
    FFI ==>|"C ABI · Lean C backend"| STF
    FFI ==>|"C ABI"| FC
    STORE --> DB
    STORE -->|"head / state"| VAL
    STORE -->|"head / state"| RPC
    STORE -->|"head / state"| MET
    VAL -->|"signed block/vote"| CODEC
```

## Inbound block — crossing the boundary

The boundary crossing over time, for a block arriving from a peer. Decoding, root computation, and
signature verification all complete in Runtime Shell *before* Verity Consensus is touched, so each FFI call into
Verity Consensus receives only clean, typed, verified values.

```mermaid
sequenceDiagram
    participant P as Peer
    participant N as Network (C)
    participant K as Codec + Crypto (B)
    participant S as Store (B)
    participant L as Verity Consensus (A)
    participant D as DB (B)
    P->>N: gossip block (bytes)
    N->>K: SSZ decode + hash_tree_root
    K->>K: verify the XMSS signatures
    K->>S: verified, typed block (+ roots)
    S->>L: process_block(state, block)  [FFI]
    L-->>S: new state
    S->>L: on_block(view, block)  [FFI]
    L-->>S: new view
    S->>L: get_head(view)  [FFI]
    L-->>S: head root
    S->>D: persist block + state
```

## What runs today

Every contract below is bound to its native-Rust implementation; the
`verity-consensus-sys` export set is empty and no FFI call is made. The node is the
specification transcribed into Rust, held to it by the specification's own reference tests
and by networks of this client.

- **One thread owns the chain** (`verity-node/src/node.rs`). It holds fork choice, the store,
  the network handle, the execution engine and the validator duties, and takes one event at a
  time. Nothing unvalidated is applied or forwarded: gossip is applied only after its
  `validate_*_gossip` verdict is ACCEPT, and a payload is imported only when the execution
  engine answers `VALID`.
- **Two boundaries are the replaceable parts**: fork choice
  (`verity-chain/src/fork_choice/boundary.rs`) and the network
  (`verity-p2p/src/boundary.rs`). They pass bytes, fixed-width integers and status codes only:
  no async, no trait objects, no ownership across them, and no I/O inside fork choice. The
  Rust implementations are the default; `--fork-choice goldilocks-asm` and
  `--network p2p-asm` name the assembly implementations, which are not linked yet, so the node
  refuses them at start.
- **Two forks, one chain.** The node follows Heze and PQ: a state, block, payload envelope or
  attestation of either fork, the upgrade at `PQ_FORK_EPOCH` in `process_slots`, fork choice
  across it, and on the wire the Altair rules for a fork transition — the topics of the new
  fork two epochs ahead, the ENR's `eth2` and `nfd` updated at the fork, the old topics left
  two epochs after. Gloas and earlier are not implemented: a chain is followed from a Heze or
  PQ genesis or checkpoint.
- **Genesis is this client's own.** The specification defines no PQ genesis, so `verity
  testnet` writes the state of the specification's test helper, with XMSS and VRF keys
  pruned to a range (a full key hashes `2^32` leaves). With `--pq-fork-epoch N` it writes a
  Heze genesis that upgrades to PQ at epoch `N`.
- **The execution engine.** No execution client implements PQ. `--dev-execution` selects an
  engine that executes nothing and accepts exactly the transaction-less payloads it could have
  built, so a network of it proves consensus only; `EngineApi` (JSON-RPC with a JWT) is written
  from the containers and has not met a peer.

## Crate layout

The Rust runtime is a Cargo workspace. Crates map onto the zones, and **calls and dependencies
flow inward, from higher-effect / lower-assurance toward lower-effect / higher-assurance —
Verified Core never calls outward.** The compiler enforces that ordering over the crate graph.

**The consensus crates**

- `verity-types` — every container, constant, preset value and configuration field of Heze and
  PQ, **generated** from the specification's built Python modules by
  `tools/pq-orbit/gen_containers.py` and `gen_spec_values.py`; never edited by hand. The preset
  (`mainnet`, or `minimal` through a feature) is fixed at compile time.
- `verity-ssz` — SSZ over [asm-ssz](https://github.com/bitminetech/asm-ssz), vendored
  byte-identical and assembled by the build script. It lays a Rust value out in asm-ssz's
  `Value` form and back, and checks the one rule asm-ssz's descriptors cannot state (the
  declared limit of a progressive list).
- `verity-chain` — the specification, function for function: the state transition of both
  forks, fork choice, the gossip validation rules, the honest validator's functions and
  genesis. Pure functions; nothing here reads a clock, a socket or a database. Two additions
  are not in the specification and change no result: the trees of a state's large fields are
  kept from one `hash_tree_root` to the next (`state_root.rs`), and the last shufflings are
  kept.
- `verity-crypto` — SHA-256 and BLS over [asm-crypto](https://github.com/bitminetech/asm-crypto),
  vendored once; leanXMSS signatures and the VRF tree from leanVM's `lean-pq`, the release
  the specification's Python pins; KZG cell proofs over the specification's trusted setup.
  Nothing here implements a signature scheme itself.

**The runtime crates**

- `verity-validator` — the duties: proposing, attesting and payload-timeliness attesting, with
  XMSS after the upgrade and BLS before it. The used XMSS leaves and signed slots are written to
  the database and synced before a signature is made.
- `verity-p2p` — gossipsub, req/resp and discv5 over upstream rust-libp2p.
- `verity-db` — the store, over RocksDB or memory: blocks, payload envelopes, the anchor state,
  the canonical index, the blocks to replay into fork choice after a restart, and the XMSS
  leaves in use.
- `verity-node` — the single owner of the chain described above, range sync, the parent
  lookup, and the request responder.
- `verity-rpc` and `verity-metrics` — part of the Beacon API (`/eth/v1/node/*`,
  `/eth/v1/beacon/genesis`) and Prometheus metrics.
- `verity` — the binary: `verity run` and `verity testnet`.

Layer mapping: **Verified Core** = Verity Consensus (empty today); **Runtime Shell** =
`verity-types`, `verity-ssz`, `verity-chain`, `verity-crypto`, `verity-db`; **I/O Edge** =
`verity-p2p`, `verity-validator`, `verity-node`, `verity-rpc`, `verity-metrics`, `verity`.

```mermaid
flowchart TB
    subgraph ZC["I/O Edge"]
        BIN["verity (bin)"]
        NODE["verity-node"]
        VAL["verity-validator"]
        RPC["verity-rpc"]
        MET["verity-metrics"]
        P2P["verity-p2p"]
    end
    subgraph ZB["Runtime Shell"]
        CHAIN["verity-chain"]
        CRYPTO["verity-crypto"]
        DB["verity-db"]
        TYPES["verity-types"]
        SSZ["verity-ssz"]
    end
    BIN --> NODE
    NODE --> VAL
    NODE --> RPC
    NODE --> MET
    NODE --> P2P
    NODE --> CHAIN
    NODE --> DB
    VAL --> CHAIN
    CHAIN --> CRYPTO
    CHAIN --> TYPES
    TYPES --> SSZ
    SSZ --> CRYPTO
```

### Storage

`verity-db` holds SSZ bytes under roots and slots and decodes none of them. Blocks and payload
envelopes are kept by block root, with a slot index for the canonical chain; only the anchor's
state is stored, and every other state is rebuilt by replaying blocks into fork choice at
start. Nothing is pruned yet. RocksDB is the engine, behind a backend trait with an in-memory
sibling for tests.

### What a million validators costs

Measured on an Apple M4 at the mainnet preset with 1,000,000 validators
(`verity-chain/examples/state_scale.rs`): a slot takes about 10 ms and an epoch boundary about
1.4 s; the first `hash_tree_root` of a state, before any tree is kept, takes 6.2 s. A leanXMSS
verification takes 12 µs, so the 1,024 signatures a block can carry take 12.6 ms on one thread
(`verity-crypto/examples/xmss_time.rs`).

### Capability contracts

The Verified Core ↔ Runtime Shell boundary is expressed not as a fixed list of FFI functions but as a small set of **capability
contracts** — Rust-side interfaces (traits), one per consensus capability that could be realized on
either side of the proof boundary:

- `StateTransition` — `state_transition(pre_state, verified_block) -> Result<post_state>`
- `ForkChoiceDecision` — the pure decision: `fork_choice_decision(view) -> head / safe_target / updated view`
- `Serialization` / `HashTreeRoot` — `hash_tree_root(value) -> root`, encode / decode
- `SignatureVerification` — verify a leanXMSS signature (and BLS before the upgrade)

Each contract admits two implementations: a **native-Rust** implementation (the capability lives in
Runtime Shell) or an **FFI-into-Lean** implementation provided by `verity-consensus-sys` (the capability lives
in Verified Core). Consumers such as `verity-chain` depend only on the contract and never learn whether it is
Lean-backed. Which side hosts a capability is therefore the combination of: (a) which implementation is
bound — a wiring decision in the `verity` binary, constrained by what is actually proven; (b) where the
proof obligation sits; and (c) whether that capability's functions appear in the `verity-consensus-sys`
export set.

**Error model.** Failure is part of the contract, in two strictly separated layers:

- **Protocol rejection** (an invalid block) is a *value*. In the Lean model it is a pure
  `Except`-style result; in the contract it is the `Err` arm of the shared `Result`. The error
  type is a plain enum (`ProcessingError`), defined **in the contract crate** alongside the
  traits, so the native-Rust and FFI-into-Lean implementations return the same type and a
  migration leaves the error path untouched. At the C ABI the FFI implementation uses the
  conventional shape — an `int32` status code plus an out-parameter for the result — with the
  status codes in one-to-one correspondence with the Lean model's rejection reasons; that
  correspondence table is kept next to the Lean definition it mirrors, and the code→enum
  conversion is confined to `verity-consensus-sys`. Rejection reasons are a small closed set
  (the Runtime Shell delivers already-verified inputs, so FFI-level rejection is rare by
  design), which is why a code enum suffices and no structured error payload crosses the ABI.
- **Runtime failure** (Lean runtime allocation failure) is *not* a value and is not modeled in
  the contract. The Lean runtime can abort the process on allocation failure, and Verity
  designs on the assumption that this cannot be hooked. Such an abort is classed with a
  Rust-side OOM abort: an availability failure, not a safety failure. The panic-freedom claim
  is precise on this point — it asserts that **no code path returns an incorrect consensus
  value**, not that a linked runtime can never abort; the residual abort condition is listed in
  the [trust base](../concepts/formal-verification.md#the-trust-base).

The contracts' "already-verified inputs" clause has concrete, named content. For the leanSpec
model it was written for, formal-leanSpec's theorems are proved relative to explicit well-formedness predicates — `Store.WellFormed` for the
fork-choice store, `AnchorWF` (discharged by `Reachable`) for the state, and
`ValidatorRegistry.WellFormed` for validator keys. Maintaining those predicates across every mutation
is Runtime Shell's half of the contract: Verified Core's theorems speak only about inputs that satisfy
them, so the single writer must preserve them, and the boundary harnesses target exactly them (see the
[Model-Checking Strategy](https://github.com/NyxFoundation/verity/blob/main/docs/design/model-check.md)).

The contracts must be defined **inner to both their consumers and their implementations** — otherwise
`verity-consensus-sys` implementing a contract defined in `verity-chain` would force a `sys → chain`
edge and break the inward invariant. The recommended home is a thin contract crate (e.g.
`verity-consensus-api`) holding only the trait definitions — the minimal expression of a movable
boundary; folding them into `verity-types` is the alternative but mixes container *shape* with
capability *behavior*. The final crate placement is an implementation-time decision; what matters
architecturally is that the boundary is a contract, not a hardcoded call site.

> **Settled (kickoff decision, 2026-07-22).** Proposer selection lives chain-side — a pure
> function next to the state transition and fork choice, not a `verity-validator` concern.
> Like everything else it starts as native Rust, and its pure-function shape keeps it a
> candidate for later adoption into the Verified Core.
>
> **Open for discussion.** Whether duty scheduling, signing, and aggregation should be
> separate crates rather than folded into `verity-validator` once the workspace split happens.

### The FFI seam — marshalling cost and verification

When a contract is bound FFI-into-Lean, every call marshals its inputs across the C ABI: the
Rust value is **promoted** into the Lean object representation on the way in and the result
**lowered** back on the way out. For `StateTransition` and `ForkChoiceDecision` that means the
full state or fork-choice view crosses the seam per call. This layer deserves explicit
attention, because it is the weakest trusted link in the whole chain: the Lean theorems stop
at Lean values, so a conversion bug (a transposed field, an endianness slip, a truncated
list) makes the proven function compute *correctly on the wrong input* — and no proof, on
either side, can see it.

Two obligations follow:

- **Verification.** The promote/lower code is boundary code in the Runtime Shell and is the
  primary target of the boundary harnesses (round-trip properties, no-panic-on-any-input,
  range enforcement — see the
  [Model-Checking Strategy](https://github.com/NyxFoundation/verity/blob/main/docs/design/model-check.md)).
  Cross-language behavioral equivalence is additionally evidenced by shared specification
  vectors run on both sides.
- **Measurement.** Adopting a Lean implementation behind a contract is gated on measured
  cost, not assumed cost. One data set exists today:
  [leanSSZ](https://github.com/NyxFoundation/leanSSZ)'s C ABI PoC (Rust-caller round-trip
  and `hash_tree_root` match): STF+HTR 27.5 ms at V=4096, within budget; per-op on a
  ~526 KB state, serialize 33 ms / `hash_tree_root` 58 ms / deserialize 54 ms
  (list-based codec, uncached merkleization). These numbers are inputs to the migration
  triggers below: a capability moves into the Verified Core only when its measured seam cost
  fits the slot-time budget.

**Interchange shape — a conditional design, not an adoption decision.** Nothing here decides
*whether* any capability is bound to Lean — that remains gated per capability (stable, proved,
measured-within-budget). What is fixed now is only the **shape** the seam takes *if* a binding
happens, so that a future adoption is a re-binding rather than a redesign:

- **Long-lived values stay resident.** The consensus state and fork-choice view do not round-trip
  per call. The Rust side holds an opaque handle to a Lean-resident value
  (`process_block(state_handle, block) -> new_state_handle`), which fits Lean's immutable,
  reference-counted values and eliminates the per-call state marshalling cost entirely. The
  single-writer discipline makes ownership simple: the store is the only holder. Persistence and
  crash recovery are defined by SSZ export/import at the DB, not by the handle.
- **Inputs cross as SSZ bytes, decoded by the callee.** Per-call inputs (blocks, votes) are
  passed in their SSZ wire form and decoded on the Lean side. This deliberately avoids
  constructing Lean objects field-by-field from Rust (`lean_alloc_ctor`-style), which would
  couple the shell to the Lean object layout and concentrate `unsafe` exactly where a
  conversion bug is least detectable. Bytes-as-interchange means the conversion is the
  consensus-critical wire format itself — already fixture-tested on both sides — and, if the
  Lean side ever ships a proven decoder, the Lean half of the seam becomes proven code.

Field-by-field construction is not banned outright; it is the last resort, admitted only where
measurement shows the byte path cannot fit the budget.

## Boundary migration

Because a zone is a guarantee level and placement is a snapshot, components are expected to cross the
Verified Core ↔ Runtime Shell boundary over the life of the project — the [verification boundary moves](../design-philosophy.md).
The [capability contracts](#capability-contracts) are what make this affordable: a migration is a
**re-binding plus a move of the proof obligation**, not a redesign.

**Cost model — what a migration touches, and what it must not.** A migration may change:

- which implementation is bound behind the capability contract (native-Rust ↔ FFI-into-Lean);
- where the proof obligation sits (a Lean proof vs. a language-level / external-library guarantee);
- the `verity-consensus-sys` export set (it grows or shrinks);
- which crate the implementation lives in.

A migration must **not** change:

- consumer code (`verity-chain`, `verity-validator`) — it depends on the contract, not the placement;
- consensus container **shapes** (the `verity-types` shared model) — shape is separable from the
  serialization *behavior* that may move (see the
  [Domain Model](https://github.com/NyxFoundation/verity/blob/main/docs/design/domain-model.md));
- the zone **definitions** (the guarantee levels);
- the inward invariant (calls still flow toward higher assurance; Verified Core still never calls outward).

**Anticipated migrations.** One is foreseen — inward — alongside two partial placements
already in the design:

| Capability | Today | Anticipated move | Trigger | Effect |
|---|---|---|---|---|
| SSZ / `hash_tree_root` | Runtime Shell | Runtime Shell → Verified Core | A Lean-verified merkleization becomes available | Verified Core computes its own roots; "Verity Consensus receives precomputed roots" no longer holds; `verity-types` calls inward to Verified Core for the `Serialization` contract |
| Fork choice | Verified Core (decision) + Runtime Shell (`Store`) | — | — | The worked example of a capability split across the boundary: a pure decision in Verified Core over a mutable `Store` owned in Runtime Shell |
| Proposer selection | Runtime Shell (pure function, chain-side) | Runtime Shell → Verified Core (candidate) | Verified in Lean and pulled into the export set | Same pattern as SSZ: a pure decision whose shape is already what the core requires |

## Notes

- What "proven" means — the artifact chain, the proposition catalog, and the trust base — is defined
  in [Formal Verification](../concepts/formal-verification.md). The Lean model there was written
  against leanSpec; it has not been carried over to pq-orbit.
- Function names in the diagrams (`process_block`, `on_block`, `get_head`, …) are the
  specification's.
