# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project state

Verity is a formally verified Ethereum consensus client to be written in **Lean 4**, by Nyx Foundation. The project is **pre-implementation**: there is no Lean or Rust source yet. The only working component today is the **mdBook documentation site** under `docs/`. Most pages in `docs/src/` are intentional placeholders that list "Planned topics" — treat them as a content roadmap, not finished docs.

The intended architecture (per the docs and README references) targets the [Lean Consensus specification](https://github.com/leanEthereum/leanSpec) and the [lean roadmap](https://leanroadmap.org/), including post-quantum signatures, with the verified Lean core compiled via Lean's C backend into a static library and consumed by the Rust runtime over a C ABI (no Aeneas). The Lean side already exists: [NyxFoundation/formal-leanSpec](https://github.com/NyxFoundation/formal-leanSpec) holds the Lean 4 model and its proposition catalog, and Verity Consensus is defined as that model's compiled, exported subset (see `docs/src/concepts/formal-verification.md`). The Rust runtime is not implemented yet — verify against actual code before treating any of it as present.

This repository is a **monorepo**, not a docs-only repo: the Rust implementation will live here alongside `docs/`.

## Implementation decisions (2026-07-22, pre-scaffold)

Owner-ratified ground rules for the first Rust code. Do not re-open these without an explicit owner conversation.

- **Strategy**: Rust-first. Everything runs in Rust initially; Lean-compiled logic is adopted per-logic later (stable / proved / measured-within-budget first; STF and fork choice last, as they track a volatile upstream spec).
- **Goal**: a full node from the start (networking included), not a fixtures-passing library. leanSpec fixture conformance is still the CI backbone.
- **Crates**: start with a single `verity-consensus` crate (no chain/validator split). Proposer selection lives chain-side as a pure function next to STF/fork choice. Shared types stay a module until a second crate exists.
- **Dependencies**:
  - XMSS: [`leansig`](https://github.com/leanEthereum/leanSig) as a git dependency on branch `devnet4`, with the revision pinned in `Cargo.lock` (see below for why the manifest cannot hold it), for per-validator sign / verify. Aggregation and aggregate-proof verification come from [`leanVM`](https://github.com/leanEthereum/leanVM) (renamed upstream from `leanMultisig` on 2026-08-14; the old URL redirects) — both sit behind `verity-crypto`'s one capability contract, so a doc naming only one of them is incomplete, not contradictory.
  - SSZ: `libssz` 0.3.0 (lambdaclass; bumped from 0.2.2 on 2026-12-20 because 0.2.2 merkleizes EIP-7688 progressive containers with the subtree and remainder swapped — every Gloas root came out wrong — and 0.3.0 adds `#[ssz(progressive_container)]`). [NyxFoundation/leanSSZ](https://github.com/NyxFoundation/leanSSZ) (proven Lean SSZ, C ABI PoC complete) is deliberately NOT adopted initially — it is the future Lean-adoption candidate for SSZ.
  - Networking: upstream `rust-libp2p` (QUIC, gossipsub, reqresp). Fork only if a concrete need materializes, as lambdaclass did for ethlambda. `libp2p` 0.57, `enr` 0.14 and `discv5` 0.12 share one RustCrypto generation: move the three together, and `libp2p-stream` with them.
    - **Gossipsub 0.50's own limits are too low for a beacon network, and fail silently.** A peer on more than 100 topics counts as subscribed to nothing; an RPC with more than 16 KiB of control messages, or more messages than the limit, closes the stream, after which a go-libp2p peer counts *this* node as subscribed to nothing until it reconnects. So the messages one RPC may publish must stay at or above what one `IWANT` asks for (5,000). `verity_p2p::gossip::limits` sets every one of them, the send queue and the accepted topic names included; build a behaviour through its `anonymous_behaviour`.
    - **Gossip can stop when a peer has more than one connection, and is left so — owner decision 2027-01-01** (#98). Gossipsub 0.50.1 sends nothing after the older one closes until something wakes the other, which the beacon node's `Ping` does every 30 s, and tells a peer its subscriptions once. A go-libp2p-pubsub peer (Prysm) forgets them with a stream, and may not be heard again before every connection to it has closed. `publish` succeeds all the while; the log may warn `one of several connections to a peer closed`, or show only `another connection to a connected peer`. Stopping the node for 45 s and starting it cures it; starting it at once over QUIC does not. Do not work around it in `verity-p2p`: two layers around gossipsub were tried, and each brought stops of its own. A patched gossipsub is on the branch `proto/gossipsub-one-sender`.
    - **Two TLS providers are in the tree.** libp2p's QUIC names `aws-lc-rs` (X25519MLKEM768 first); the HTTP clients install `ring`. rustls picks no default when both are there, so an HTTPS client built before the install fails at runtime.
    - **Never set `SSLKEYLOGFILE` in production**: libp2p's TLS then writes the secrets of every QUIC connection to that file. The binary warns at startup when it is set.
  - Snappy: `snap`, except for reading req/resp messages on x86-64 Linux with PCLMULQDQ, where
    [`snappy-asm`](https://github.com/NyxFoundation/snappy-asm)'s proved receive step is used
    (`docs/design/snappy-receive.md`). `read_in_rust` in `reqresp/codec.rs` is the reader on any
    other CPU, and a test compares the two: change both or neither. Gossip and all writing stay with `snap`.
    This branch builds for no other target, because of `verity-consensus-sys` (WOOF), not of `snappy-asm`.
  - Storage: **RocksDB** behind a backend trait with an in-memory sibling implementation (ethlambda's `StorageBackend` split). Decided 2026-08-10 — see **Storage** below.
  - **leanSig pins Plonky3 to nothing — `Cargo.lock` is load-bearing here.** leanSig's manifest declares `p3-* = { git = ".../Plonky3.git" }` with neither rev nor branch, so a fresh resolve floats to Plonky3's default-branch HEAD. That HEAD (v0.6.0) moved to `num-bigint` 0.5 while leanSig's code is written against 0.4, so leanSig stops compiling with no change on our side. The pin that holds it is `3f67d136c71bec40f180c85d0bb2b654acddef22` (v0.5.1) — the rev ethlambda locks against the same leanSig rev.
    - The pin was re-established when `verity-crypto` landed (2026-08-27), with `cargo update p3-field --precise 3f67d136c71bec40f180c85d0bb2b654acddef22`. It had been pruned from the lockfile when the day-one canary crate was retired and nothing depended on leanSig any more.
    - `[patch]` does **not** work for this: cargo rejects a patch resolving to the same source, and a patch pointing at a textually different URL is silently dropped as "not used in the crate graph" because the pinned v0.5.1 cannot satisfy the v0.6.0 intra-workspace requirements. Use `cargo update p3-field --precise <rev>`, which moves every crate from that git source at once.
    - Consequence: never run a bare `cargo update`. It refloats Plonky3 to HEAD and breaks the build. The failure is loud (a `num_bigint` type mismatch inside leanSig), not silent — if you see it, this is why.
  - **leanSig is referenced by branch, and that is forced, not a preference.** leanVM depends on leanSig by branch (`devnet4`). Cargo keys a git package by URL *and* reference, so `?branch=devnet4` and `?rev=<sha>` become two distinct packages in the graph even when both resolve to the same commit — and every leanSig type crossing the leanSig/leanVM boundary then fails to match. `[patch]` cannot merge them either. So `Cargo.toml` matches leanVM's reference exactly and `Cargo.lock` carries the revision, exactly as it already does for Plonky3.
    - **Bump leanSig and leanVM in matched pairs.** The leanVM rev decides which leanSig commit enters the graph. `e2592df4e30fdddbbf8ae26a333116c68cec7026` is the leanVM commit whose own lockfile resolves leanSig to `15cbdd43ec8525aa43fea2f42cafc5ed366084ae`. Moving one without re-checking the other splits leanSig in two again.
    - **CI builds `--locked`.** With two revisions living only in `Cargo.lock`, a build allowed to re-resolve is a build that silently follows whatever those branches moved to. `--locked` makes any drift show up as a lockfile diff in review instead.
  - `leanSig`, `leanVM`, `Plonky3`, and `TomWambsgans/leanSig` (a fast-keygen fork of leanSig that leanVM depends on, unmerged upstream) are unpublished git sources, so `deny.toml` lists them under `[sources] allow-git`. That entry allows the *host*; the revisions are pinned in `Cargo.lock`. leanVM's crates are workspace members with no `license` field and no per-crate LICENSE file, so `deny.toml` carries a `[[licenses.clarify]]` entry for each stating the repository's Apache-2.0.
- **Storage** (2026-08-10): aggregate proofs are persisted and pruned on a **21,600-slot (~1 day)** window, in their own table keyed `slot ‖ root` so pruning is a slot-ordered range delete. Two facts fix this:
  - Measured from leanSpec's `fixtures-prod-scheme.tar.gz`: an aggregate block proof is 155–236 KB (median 190 KB) against ~100–800 B for everything else. At 4 s slots that is ~4.1 GB/day of proofs vs ~5 MB/day of blocks and states — the large-value, bulk-delete workload is what selects an LSM engine.
  - leanSpec sets `MIN_SLOTS_FOR_BLOCK_REQUESTS = 3600` (4 hours) and a `BlocksByRange` responder MUST serve that window. One day is an operational choice 6× above that floor: it is how far a peer can fall behind and still catch up over P2P instead of needing a checkpoint. leanSpec's reference node meets the requirement in memory and persists no proofs at all; we persist so the guarantee survives a restart.
  - Do not re-derive these numbers from the devnet-scheme fixtures in the leanSpec source tree — those are much smaller (XMSS signature 424 B there vs 2,536 B in the production scheme) and will mislead.
- **Differential testing**: consume leanSpec's release asset `fixtures-prod-scheme.tar.gz` in CI, sha256-pinned in `crates/verity-types/fixtures.sha256` and bumped manually. The Rust `fixtures` job is separate from the fast gate. Locally, set `VERITY_FIXTURES` to an extracted tree to run the SSZ vectors; without it, `cargo test` skips them. [leansig-test-keys](https://github.com/leanEthereum/leansig-test-keys)' `prod_scheme.tar.gz` supplies pre-generated production-scheme keys so signing tests do not pay key generation; it is sha256-pinned in `crates/verity-crypto/test-keys.sha256`, consumed by the same fixtures job, and reached through `VERITY_TEST_KEYS`.
- **Toolchain**: Rust edition 2024, resolver 3, latest stable pinned via `rust-toolchain.toml` (external floor: leanSig requires ≥1.87; no nightly needed).
- **License**: MIT (Nyx Foundation copyright).
- **Devnet**: always track the latest devnet generation; never hardcode a generation in docs or code comments.
- **Verification harness**: introduced per `docs/design/model-check.md`'s tool-to-zone mapping, not on day one. Today (2026-10-14): proptest is scoped to the SSZ round trip in `verity-types`, and **Kani** supplies 51 bounded checks across seven crates with Verity-owned decision, arithmetic, and closed state-mutation logic (see **Kani** below). bolero, Loom, Shuttle and Miri are still to come.
- Known caveat: leanSig internally depends on `ethereum_ssz`, so two SSZ implementations coexist transitively — harmless, but mind type conversions at the signature boundary.

## Kani (2026-10-14)

Bounded model checking of Verity's own pure logic; external crates (libssz, leanSig, leanVM,
rust-libp2p, RocksDB, snap) are never the subject of a harness. Facts that are easy to get wrong:

- **Harnesses live next to the code**, in a `#[cfg(kani)] mod harnesses` at the bottom of the file,
  the way `#[cfg(test)] mod tests` does. `cfg(kani)` is declared in the workspace lints
  (`unexpected_cfgs`), so clippy under `-D warnings` accepts it. The chain crate's `testing`
  builders are gated `#[cfg(any(test, kani))]` so harnesses can build a small concrete `State`.
- **Kani is not in CI — owner decision 2026-09-23.** Run it locally on the branch that carries the
  change, before the PR:
  `cargo kani --workspace -j 4 --output-format terse -Z unstable-options --harness-timeout 300s`
  (`cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup` once; it brings its
  own nightly and CBMC, and ignores `rust-toolchain.toml`). `-p <crate>` and `--harness <name>`
  narrow it. Detach a full run (`setsid nohup … &`) — it outlives an agent session that way. State
  the result (`N successfully verified harnesses, 0 failures`) in the PR body.
- **Stubbing is on workspace-wide** (`[workspace.metadata.kani.flags] unstable = ["stubbing"]`).
  The chain harnesses stub `verity_chain::merkle::hash_tree_root` with an arbitrary root: SHA-256
  over a `State` is outside the solver's budget and its value never steers the logic under proof.
- **Bound the symbolic input, not the property.** Bitlists, vectors and slot walks are capped by a
  named constant in the harness plus `#[kani::unwind(n)]`; the scalar arguments stay fully
  symbolic. A harness that times out is a harness with too large a container, not a bug.
- **Name Lean overlap at the harness.** A direct or partial match to the formal-leanSpec catalog
  carries a `Lean overlap: <IDs>` comment and is listed in `docs/design/model-check.md`. It remains
  useful while the production path is separately transcribed Rust, but is a future Lean-adoption
  deletion candidate.
- **`cargo kani` has no `--locked`.** Check `git diff --exit-code -- Cargo.lock` after a run: a
  resolve that moved the leanSig or Plonky3 pins would otherwise pass silently.
- **What does not fit the budget** (found 2026-09-22, each tried and timed out at 300 s): anything
  that constructs a libssz bitlist or list (their `SmallVec<[u8; 64]>` backing is a 64-iteration
  loop per operation), symbolic indexing into a `Vec<Bytes32>` followed by a 32-byte compare,
  equalities between two `u64` divisions by a constant (`total_intervals == slot * 5 + interval`),
  `Duration` comparisons (two divisions per `from_millis`), `u128::isqrt`, `sort_unstable`, and
  `str::strip_prefix`, and mutation through `BTreeSet`, `BTreeMap`, or `HashMap`. Direct harnesses
  over `MemoryBackend`, fork-choice `Store`, and a full `BlockCommit` each timed out at 300 s; the
  repository instead proves pure batch-construction helpers directly, while backend and map
  semantics stay under unit/integration tests. A harness over the excluded paths is proving std or libssz, not Verity;
  state the property on the decision or mutation boundary underneath instead, or leave it to the
  leanSpec vectors.
- **Logging is not a Kani-reachable path.** `tracing::info!` reaches `catch_unwind`, which Kani
  0.68 cannot compile (an ICE in `intrinsics.rs`; stubbing `dispatcher::get_default` does not
  help because the callsite registration reaches it too). A decision that must be proved lives in
  a `const fn` next to the method that logs it — `LagGate::closes`, `SyncMachine::next_state`.
- The arithmetic the proofs assume rather than prove is stated in each harness: a genesis time
  whose millisecond rendering fits a `u64`, and a slot whose interval count does. Both are far
  beyond any chain; the assumptions exist so the proofs speak about the code, not about `u64::MAX`.
- The catalog audit found one Rust arithmetic defect: attestation-history retention used
  `seen + retention`, which overflows near `u64::MAX`. It now compares the subtraction only after
  establishing `current > seen`; `attestation_retention_is_total_at_the_slot_boundary` proves the
  boundary behavior.

## Gloas interop (2026-12-20, branch `gloas`)

Moving Verity onto the beacon chain's Gloas fork in stages, **additive** to the lean client
(which is untouched and still passes). Stage 1 is wire-level interop with Lighthouse;
stage 2 follows the chain: BLS, the Gloas state transition, fork choice, range sync and
gossip import, with head and finality agreeing with Lighthouse; stage 3 adds the Engine API
and validator duties; stage 4 adds aggregation, builders' bids, data columns, gossip relay
and discovery. The design record is `docs/design/gloas-interop.md`; read it before
extending this. Facts that break interop silently when wrong:

- **Layout**: containers in `verity_types::beacon`; the transition, fork choice, the pure
  derivation of validator duties (`validator.rs`: what is owed, what is signed, the vote
  pool), gossip validation (`gossip.rs`) and data-availability sampling (`das.rs`) in
  `verity_chain::beacon`, with BLS, KZG and the execution engine passed in as the `Bls`,
  `das::Kzg` and `ExecutionEngine` traits; `blst` behind `verity_crypto::bls` and
  `rust_eth_kzg` behind `verity_crypto::kzg`; beacon wire in `verity_p2p::beacon`; runtime
  in `verity_node::beacon` — `chain.rs` is the single-writer chain task, `engine.rs` the
  Engine API client, `duties.rs` the slot-clock duty task, `signer.rs` the keys and
  slashing protection, `discovery.rs` discv5. Started by the `verity beacon` subcommand
  (`--network-config`, `--checkpoint-sync-url`, `--data-dir`, `--peer`, `--bootnode`,
  `--disable-discovery`, `--listen-port`, `--enr-address`, and for a validator
  `--execution-endpoint`, `--jwt-secret`, `--validator-keys`, `--slashing-protection`,
  `--fee-recipient`, `--target-gas-limit`).
- **Joining is checkpoint sync from a Gloas state only** (owner instruction). No pre-Gloas
  container exists and none should be added. Mainnet preset only.
- **Spec revision is consensus-specs v1.7.0** (since 2026-12-22; v1.7.0-beta.5, what
  Lighthouse `v8.4.0-rc.2` tracks, before) — not `master`. The devnet runs recorded here
  were made at beta.5.
- **A list's `LIMIT` is its type's, held at the decoder** (`verity_types::beacon::limit`,
  `Limited<ProgressiveList<T>, N>`, aliased as the specification names them:
  `Attestations`, `Withdrawals`, `Deposits` with limit 0, …). v1.7.0 moved the bounds
  there from `process_operations` and gossip; do not put the counting back, and give a
  new bounded progressive list its alias instead of a bare `ProgressiveList`.
- **Engine API shapes come from the Lighthouse and geth sources**, not a published text:
  `engine_newPayloadV5` (payload with `blockAccessList` and `slotNumber`, versioned hashes,
  parent beacon block root, EIP-7685 request list with types 0x00–0x04),
  `engine_forkchoiceUpdatedV4` (attributes with `slotNumber` and `targetGasLimit`, and a
  third `custodyColumns` parameter sent as null), `engine_getPayloadV6`. Re-read both
  sources when either image moves.
- **Without an engine the node only follows.** Every payload is then admitted
  optimistically, and no duty is performed on an optimistic head. `--validator-keys`
  without `--execution-endpoint` is refused.
- **Duties are gated three ways**: no range sync running, head within an epoch of the
  clock, head not optimistic. The sync lock is held until the node is level with the
  peer's *current* head (it re-asks `Status`); releasing it earlier makes a restarting node
  propose on a half-synced head (seen twice on the devnet: the block is orphaned).
- **The head's state at the next slot is reached ahead, on a thread of its own**
  (`verity_node::beacon::chain::ahead`, `Store::advanced`, `docs/design/gloas-interop.md`
  decision 23). Take a state from `Store::advanced` and do not call `process_slots` again:
  across an epoch it takes 1 s at 45,000 validators. Never let a peer choose both the block
  and the slot of it, and check the signature of a bid or a block first. The chain task crosses
  no epoch for a block: it is held while another thread does (`chain/distant.rs`).
- **A file that must not be forgotten is replaced with `verity_crypto::durable::replace` and
  `Outlasts::PowerCut`**, which syncs the file, then the directory after the rename. Without
  the second a power cut can bring the signing record before back, and a leanXMSS leaf would
  sign twice. Do not write one by hand.
- **Slashing protection is a file, and it is load-bearing**: `<keys>.protection` by
  default, one line per validator (`index block_slot source_epoch target_epoch`), synced
  before each signature. A validator it has never seen signs nothing for the slot and
  epoch of first sight. It is not EIP-3076 and imports none. Keys are raw hex secret keys,
  one per line — devnet key handling.
- **Gossip is relayed on the chain task's verdict, and the verdict is accept or ignore.**
  The wire crate hands each message out with its message ID and forwards it only when
  `BeaconHandle::report` accepts; `verity_chain::beacon::gossip` is the validation. There is
  no peer scoring, so `REJECT` and `IGNORE` are one thing. A verdict later than gossipsub's
  message cache (about four seconds) forwards nothing.
- **A gossip verdict older than three seconds is not reported** (`VERDICT_WINDOW`), and
  the chain task recomputes the head at once only for a block or a payload (a column
  counts when it released a held payload) — for votes, when its queue is empty. Both exist because a slow chain task forwarded
  stale sync messages, which Lighthouse counts as invalid (`PastSlot`). Do not put
  `refresh()` back after every command.
- **The duty task hands a slot's sync-committee messages to the chain task together**, not
  one at a time: each waits behind every other validator's messages for that slot, and
  paid per message that wait made the vote seconds late on a busy host.
- **`Ping` carries the node's `MetaData` sequence number** (`METADATA_SEQ`). Prysm drops a
  peer whose ping names a lower number than its metadata; Lighthouse does not check.
- **Beside other clients** (default-branch images, 2026-12-21): Prysm, Grandine,
  Lodestar and Nimbus work as peers, for following and for validating — the last two
  only since blocks and envelopes are served (below). Teku left the chain before Verity
  joined. Details in the design record.
- **A by-root request for envelopes or columns is waited on, up to four seconds, while
  less is held than it asks for.** Nimbus asks for the envelope before the proposer has
  revealed it and drops a peer after a few empty answers; Lighthouse scores a short
  column answer down and disconnects at the third. Do not answer `ResourceUnavailable`
  instead: Lighthouse accepts it, Nimbus drops the peer at once.
- **A proposer reveals its payload two seconds after its block, the envelope ahead of the
  columns** (`verity_node::beacon::duties::reveal`; less behind a late block). Do not take
  the wait out: Lighthouse passes on no envelope that it has before the block is imported,
  and Prysm and Lodestar hold one with blobs for up to four seconds. It is a task of its
  own, so that the slot's votes are on time. The payload is signed once the block is out, and
  is in `<slashing protection>.payload` until it is revealed, for a node that stops in between.
- **A proposer publishes its envelope and columns before verifying its own columns.**
  Verifying first cost 2.7 s for 21 blobs and the payload missed the PTC deadline.
- **A blob devnet needs `supernode: true` on every Lighthouse participant.** With one
  supernode the Lighthouse nodes ban each other (`NotEnoughResponsesReturned`) and
  finality is lost, with or without Verity on the network.
- **The import of a payload waits for its data columns, its relay does not**
  (`chain/payloads.rs`): an envelope is judged and passed on once its block is here, and
  then held, verified and served by root (`ChainHandle::payload_progress` says which of the
  two it is), until every custody column of the block is verified; the node asks
  the forwarding peer by root for the ones gossip did not bring. An envelope ahead of its
  block is kept unjudged, so what is kept is bounded per peer (`chain/early.rs`): do not
  keep one per block or a shared handful, a forgery then takes the real one's place. A
  **column** ahead of its block is kept likewise, one per peer and subnet
  (`chain/columns.rs`). A payload
  fetched *by range* is imported with whatever columns the peer served — deliberate, and
  the one place availability is not enforced.
- **Custody is fixed at startup**: eight columns for a follower, one per 32 ETH of the
  validators' effective balance (at least eight) for a validator, derived from the ENR node
  id. The node joins those `data_column_sidecar_{subnet}` topics. **Attestation subnets
  are by role** (`Wire` in `verity_node::beacon`): a validating node joins every one of
  its fork's and, before PQ, the four sync-committee ones — aggregation needs to hear
  them; a follower joins only the long-lived ones its node id gives
  (`validator::subscribed_subnets`).
- **Builders' bids are opt-in through `--target-gas-limit`.** That flag is what makes the
  node announce `SignedProposerPreferences`, and a bid validates only against announced
  preferences. A bid is taken when `bid.value` exceeds the engine's `blockValue`; the node
  then reveals no envelope and publishes no column for that slot.
- **Discovery is discv5 0.12 on UDP `--listen-port`** (QUIC stays one port up). 0.12 is the
  line on `enr` 0.14 and the RustCrypto generation libp2p brings; another line would
  duplicate both. Without `--enr-address` the record has no address until ten peers agree
  on one, and a node without an address in its record is not put in anyone's table.
- **Blocks and envelopes are served, from the finalized block on.** All four protocols
  (`beacon_blocks_by_range`/`_by_root`, `execution_payload_envelopes_by_range`/`_by_root`)
  are answered from what the chain task kept as it imported, pruned with the store at
  finalization; `Status.earliest_available_slot` says so. Envelopes by range are only
  those the canonical chain went on with (`Store::canonical_payloads`) — the spec forbids
  serving an empty node's. Refusing these is what made Lodestar ban and Nimbus drop the
  node.
- **It is still a devnet node.** It never re-orgs as proposer, limits no peer's requests,
  scores no peer, picks no peer by the subnets or custody it advertises, and — without
  `--data-dir` — serves nothing older than its finalized block and holds everything in
  memory.
- **`--data-dir` persists what is finalized, and only that** (2026-12-21,
  `verity_db::beacon`, RocksDB at `<dir>/beacon`): at each finalization one fsynced batch
  of the finalized blocks, the envelopes and custody columns of the payloads that chain
  went on with, a slot index, and the finalized state. A directory that holds a state is
  **resumed from and `--checkpoint-sync-url` is not asked**; remove the directory to take
  a fresh checkpoint (nothing checks weak subjectivity). The finalized block's own
  payload is written at the *next* finalization — its child settles whether the chain
  went on with it. Its tables are `ColumnFamily::BEACON`, a separate set from the lean
  repository's `ALL`: do not merge them, each database refuses the other's directory.
  Unfinalized blocks, the fork-choice store and the per-block states stay in memory.
- **Fork choice omits** `get_proposer_head` and the justified checkpoint's state (weights
  come from the justified block's state); `is_data_available` is the chain task's gate,
  not the store's. Do not read their absence as a bug. A *target's* checkpoint state is
  kept only for an attestation whose block is more than an epoch older than its target
  (`Store::target_state`); every other attestation is read from its block's own state.
- **A payload envelope's block hash is recomputed** (`verity_chain::beacon::block_hash`:
  RLP, Keccak-256, the ordered trie root) and its transaction, withdrawal and request
  counts checked before it is passed on, engine or no engine
  (`gossip::verify_execution_payload_envelope`). The hash is verified against the
  specification's computation and its vectors, **not yet against a live geth**: if a node
  refuses every payload with `the payload's block hash is not the hash of its header`,
  compare the header field list with geth's at the devnet's image first.
- **Devnet scale only**: every unfinalized block keeps its post-state in memory; what is
  persisted is the slashing-protection record and, with `--data-dir`, the finalized chain.
- **Untested against real blocks**: deposits, exits, slashings, consolidations, builder
  flows — a builder's bid included, no devnet so far has had a builder — and
  sync-committee rotation. The consensus-spec vectors (next bullet) do exercise them.
- **The consensus-spec vectors are wired in** (2026-12-21): release `v1.7.0`,
  `mainnet.tar.gz` and `general.tar.gz`, sha256-pinned in
  `crates/verity-chain/consensus-spec-tests.sha256`. Run with
  `VERITY_CONSENSUS_SPEC_TESTS=<extracted dir> cargo test --release -p verity-chain
  -p verity-crypto -p verity-p2p` (the `beacon_spec_*` tests; they skip without the
  variable). **They are not in CI — owner decision 2026-12-21**: run them locally on the
  branch that carries the change, as Kani is. `fork`, `transition` and
  `light_client` are not run — no pre-Gloas container, no light client — and the
  harnesses fail on any handler nobody names. Gossip validation is compared as
  forward-or-not, and 50 of its 270 cases are pinned in `KNOWN_DIFFERENCES`
  (`beacon_spec_networking.rs`) by cause; the test fails when one closes as well as when
  one opens, so edit that list with the code. What remains is the slot clock (gossip
  takes no time in milliseconds), blocks relayed only after their transition, and cases
  the harness cannot set up; none is a message Verity forwards and the spec rejects.
- **The anchor has a FULL fork-choice node only when a stored block builds on one.**
  The spec's store starts with no payload verified (head at the anchor is EMPTY); a
  checkpoint-synced node must still follow the chain built on the anchor's payload. Do
  not "simplify" this back to always-verified: 55 fork-choice vectors fail.
- **An empty req/resp message is written as `00` and the Snappy stream identifier, and read
  with or without it.** Lighthouse and Prysm write `00` alone, but Prysm fails to read that
  over QUIC: do not "simplify" the writer to match them. Empty messages are read in
  `reqresp::lookahead`, outside of `read_chunk_payload_with_total`.
- **A request is read to the end of its stream**, and an unreadable one is answered with
  `InvalidRequest`. A peer that does not close its side after writing gets no answer.
- **`MetaData.custody_group_count` must be ≥ 4** or Lighthouse bans the peer 20 s after the
  handshake. The fork digest needs `BLOB_SCHEDULE` (EIP-7892), not just the fork version.
- **Conformance** is checked against a live Lighthouse: `VERITY_GLOAS_VECTORS=<dir>
  cargo test -p verity-types --test gloas_devnet_vectors` (skips without the variable), and
  by running `verity beacon` beside it — as a follower comparing `finality_checkpoints` and
  the head root, and as a validator by taking over one participant's keys and checking its
  blocks are canonical and its attestations included (steps in the design record). A
  state-root mismatch stops the sync loudly.

## Heze (2026-12-22, branch `heze`)

The fork after Gloas, on top of the Gloas node and in the same modules. The design record
is `docs/design/heze.md`. Facts that are easy to get wrong:

- **Heze at consensus-specs v1.7.0 is EIP-8015, EIP-8365 and EIP-8483, and not FOCIL.**
  Inclusion lists (EIP-7805) were in Heze in the `v1.7.0-beta` line and are now in
  `specs/_features/eip7805`. The client images tagged `heze-devnet-*` are FOCIL builds
  and do not speak this revision.
- **One type per container serves both forks** (`verity_types::beacon::layout`). A value
  is a Heze one exactly when it holds the lists Heze adds (`Option`, `Some` in Heze):
  `BeaconState::is_heze`, `ExecutionRequests::is_heze`, and a body is of the fork its
  `parent_execution_requests` are. The fields Heze removes stay in the struct at their
  defaults and are neither serialized nor hashed. Do not add a per-fork type or an enum
  over forks; put a new fork difference in the layouts.
- **Decoding picks the fork from the first SSZ offset** (the fixed part's length):
  `HEZE_REQUESTS_FIXED_LENGTH`, `GLOAS_BODY_FIXED_LENGTH`, `HEZE_STATE_FIXED_LENGTH`.
  A field added to either fork's fixed part moves these constants; the `ssz_static`
  vectors of both forks catch a wrong one.
- **Fork differences sit beside the Gloas line they change**, switched on
  `state.is_heze()` and marked as the specification marks them. There is no `heze` module
  tree; `verity_chain::beacon::pq_registration` is the one new file.
- **`process_block` and the envelope check require the block's and the envelope's fork to
  be the state's.** A client with a type per fork gets that from decoding; here it is an
  explicit `ensure!`. Do not remove it as redundant.
- **`process_slots` performs `upgrade_to_heze`** at the first slot of `HEZE_FORK_EPOCH`
  (`ChainConfig::heze_fork_epoch`, `u64::MAX` when the network config names no
  `HEZE_FORK_VERSION`). The first Heze block after a full Gloas parent is checked against
  the root of the *Gloas* `ExecutionRequests`.
- **A response chunk is typed by its own slot's fork digest** (`ForkDigests`), not the
  node's current one. **Gossip topics, `MetaData` and the ENR move at the fork** (since
  2026-12-22: the peer task's `rejoin`, at every slot's start). **Around the change the node
  is on both digests' gossip topics** (an epoch ahead, two epochs after: `Wire`), publishes
  on the topic of the message's own slot, and takes a `Status` that names the digest of two
  slots earlier or later. Do not compare a peer's digest with the one in force alone: that
  sent good peers away (#120). Run across `BLOB_SCHEDULE` changes beside Silver, not
  across a live fork.
- **Run the vectors for both forks**: `VERITY_CONSENSUS_SPEC_FORK=heze` selects the Heze
  ones, unset is Gloas. Same release, same pin, same harnesses, not in CI.
- **The devnet generation for this revision is `hegota-devnet-1`** (Heze with the
  execution layer's Bogota fork; `ethpandaops/<client>:hegota-devnet-1`, ethereum-package
  branch `qu0b/hegota-devnet-1`). Run on 2026-12-22 beside Lighthouse and Lodestar over
  reth, as a follower and as the validator of 32 of 160: head and finality agreed, every
  proposed block was canonical on both; and across a fork at epoch 6, restarted after
  it (the gossip limit above). The Engine API calls are the Gloas ones with
  request types 0x05 and 0x06 added, and reth answers them.
- **No real block has carried a registration request.** The handlers have the vectors
  and unit tests only.
- **Lodestar closes a TCP connection dialled from the host at once** (before any
  request); its blocks arrive through Lighthouse. Not a Heze matter, and not diagnosed.

## leanXMSS on the beacon chain (2026-12-22, branch `pq-devnet-5`)

The fork after Heze, on top of the Heze node and in the same modules. The design record is
`docs/design/xmss.md`. Facts that are easy to get wrong:

- **`pq` is the specification's placeholder for the fork's name — owner instruction: no
  `pq` module or file.** What the fork adds is placed by what it is
  (`xmss`, `vrf`, `aggregation`, `preregistration`, in `verity_types::beacon`,
  `verity_chain::beacon` and `verity_crypto`). Only what mirrors the network config
  (`PQ_FORK_VERSION`, `PQ_FORK_EPOCH`), the fork predicate (`is_pq()`), the layout names
  and the specification's `[New in PQ:EIP…]` markers carry it.
- **The spec is `ethereum/consensus-specs` branch `pq`, commit `4aa9b2e5`**
  (`specs/_features/pq`): EIP-8530 (leanXMSS, VRF reveal, STARK-proved attestations),
  EIP-8390 (no sync committee), EIP-8205 (preregistration), EIP-8531 (exit as an
  execution request). Heze on that branch is not Heze at v1.7.0; Verity's Heze stays
  v1.7.0's. There are no consensus-spec vectors for this fork.
- **The generation's plan is Gloas at genesis, Heze at epoch 1, this fork at epoch 5**, keys
  registered through the EIP-8483 contract in between. It cannot be run locally: Silver's
  package patches refuse `pq_fork_epoch` other than 0. And the Heze under the `pq` branch
  is not Verity's (v1.7.0): the registration containers differ, so a network that spends
  epochs in Heze diverges at the first registration. `upgrade_to_pq` reads v1.7.0's and
  takes a consolidation registration as none. Which Heze the fork stands on is open
  upstream (`docs/design/xmss.md`).
- **Never read Silver's source — owner instruction.** Its README, Dockerfile, `kurtosis/`
  and `scripts/` only; what it does is learned by running it.
- **The beacon leanXMSS is a second leanVM revision**, depended on as `lean-vm` (the
  repository's package `lean-pq`, rev `8b49ee6b`, binding release 0.24: a 2264-byte
  signature). It shares no type with the lean client's leanVM/leanSig, has no git
  dependency of its own, and sets jemalloc as the global allocator. `deny.toml` clarifies
  the license of each of its workspace crates.
- **`.cargo/config.toml` names a compiler wrapper, and proofs are 25 times slower without
  it** (`scripts/tier-rustc`, `docs/design/xmss.md` decision 9): 5 s instead of 0.15 s for a
  block, which made proposals late and lost them. Nothing else breaks, so do not take it out
  as unused. leanVM prints `this build of the prover does not use …` when it is missing: an
  environment `RUSTC_WRAPPER` overrides it, and `cargo install --git` does not read it.
- **A public key is 48 bytes in every fork's Rust type**: `XMSS_DEPOSIT_PREFIX` and the
  40-byte key from this fork on, the layout storing the 40. A signed container has
  `signature` and `xmss_signature: Option<_>`; `xmss::verify` accepts only the pair the
  state's fork expects.
- **A proposer merges the aggregates it received and proves the votes they lack, in one
  proof** (`Pool::on_chain_parts`, `Bls::stark_merge_proofs` inside `produce_block`): per
  committee the widest received aggregate only when it has more voters than the votes
  heard, else those votes. The votes win a tie on purpose: a merged child proof costs
  seconds, and preferring aggregates made blocks 3–4 s late (one orphaned).
  Do not drop the votes: an aggregate may not arrive, and without them a Verity block
  carries only what did. **An aggregator does its duty** (`duties.rs`,
  `prove_and_vote`): cutoff and broadcast by its position in the aggregation committee,
  the proof on a blocking thread, never on the chain task.
- **Aggregates travel over Waggle, in chunks (EIP-8529 "WOOF", since 2026-12-23)**, not
  on gossipsub's `beacon_aggregate_and_proof`, which this fork neither joins nor
  publishes on. Read decision 8 of `docs/design/xmss.md` before touching it. What breaks
  interop silently:
  - **The aggregator signs the `AggregateHeader`** (`verity_chain::beacon::woof::header`:
    the proof replaced by the root over its 64 chunks), same leaf, same domain. An
    aggregate stays a `SignedAggregateAndProof` in memory; duty and gossip validation
    both derive the header. Do not sign or verify the `AggregateAndProof` itself.
  - **This node writes its messages for a peer on the stream that peer opened**, and
    only the subscription on the one it opened. Silver resets a stream its subscriber
    writes on (seen: every request lost). Neither that nor the framing (varint length,
    then protobuf) is in the Waggle draft.
  - **The specs are drafts pinned by commit**: EIP-8529 at `ethereum/EIPs` PR 12792
    `2d8a5963`, Waggle at `libp2p/specs` PR 732 `9328b68f`. `XMSS_SIGNATURE_SIZE` stays
    this repository's 2,264 where the EIP's text says 2,404.
  - **`libp2p-stream` is pinned `=0.5.0-alpha`**: the release on libp2p 0.57's swarm.
    Another one brings a second swarm: move it with libp2p.
  - **The stream a node subscribes with is opened again when it ends**, after 0.5 s and then
    ever longer (`waggle::subscribe`). A subscription is refused in passing at every fork,
    by the peer that has not moved yet, and dropped when several arrive at once. Do not
    read a reset as a fault of the peer's. One that brings nothing for three and a half
    slots is opened again as well: that is the only way a dead TCP connection is noticed.
    Keep that off a whole number of slots, or the gap falls on the next aggregate.
  - **Silver stays on the Waggle topic of the digest it started with** (#112). After a
    change of fork digest it takes no aggregate from anybody until it is restarted. Verity
    cannot cure that: when its stream is closed, Silver opens another for the old topic. So
    a stream a peer opened counts for the topic it names alone. Once the node has left that
    topic nothing is written on it, it is left open, and the peer is asked for no chunk.
  - **Around a change of fork digest the node is on both Waggle topics** (gossip moves at
    the change, all at once): the next one's from an epoch ahead, the former one's for two
    epochs after. An aggregate goes on the topic of its slot's digest, and one that comes on
    another is ignored. **Insist on the topic of the digest in force alone**: the others are
    subscribed to once, and their silence means nothing. Silver keeps one subscription for a
    peer and ends it when another comes, whatever the digests. With two that are both made
    again when they end, they end each other without an end.
  - Seen on the devnet, both ways: Verity verifies Silver's aggregates, and Silver logs
    Verity's whole (`aggregate from segments … received=64`). To check again:
    `RUST_LOG=info,verity_node::beacon::woof=debug` prints `aggregate pushed` and
    `aggregate received`, and Silver's own log has a `woof:` line per message.
- **`proposer_slashing` and `attester_slashing` are validated by running the operation**
  on a copy of the head's state (`gossip::on_proposer_slashing`, `on_attester_slashing`),
  for every fork; valid ones go into this node's blocks.
- **Preregistration and the exit are not signed by Verity.** The contract defines the
  signed message and no published text does (EIP-8205 as published is BLS; EIP-8531 is
  not published). `verity deposit-data` prints a deposit's four fields from seeds.
- **Validator keys are seeds**: a line of `--validator-keys` is `<leanXMSS seed> <VRF seed>`
  in hex, and `--xmss-leaves`/`--vrf-slots` (`first:last`) are the ranges the network's
  keys were built over — the public key and the VRF root depend on them. On a kurtosis
  devnet the seeds come from `eth2-val-tools pq-seeds --mnemonic … --chain-id …` in the
  key-generation container, and the ranges are `0:65535` and `0:1048575`.
- **A leaf signs once.** The slashing-protection record has a fifth column, the next
  unused leaf, synced before each signature. Taking keys over from another signer needs
  `--xmss-first-leaf` above every leaf it used; nothing can check that.
- **One process signs with a key** (`verity_crypto::lock`, `flock`): beacon locks the keys file
  and `<record>.lock`, lean the public key file of each validator it loads, before reading what
  is signed with. A lock stays with an inode, so never lock a file that `durable::replace`
  replaces, and never remove `<record>.lock`. Whatever writes a key or the record holds the lock
  until it has written. A lock that cannot be had stops the node: do not make that a warning.
- **Silver's QUIC port (9001/udp) is not published to the host.** From the host, relay
  it: `docker run -d --network kt-<enclave> -p 19001:19001/udp alpine/socat -T 120
  UDP4-LISTEN:19001,fork,reuseaddr UDP4:<cl ip>:9001`, then `--peer
  /ip4/127.0.0.1/udp/19001/quic-v1/p2p/<peer id>`. The beacon API and geth's engine port
  are published.
- **The devnet needs disk the checks do not.** Three geth containers take about 1.2 GB
  each inside the Docker VM and shut themselves down when it runs low — the consensus
  nodes keep going and the chain stops finalizing. The VM's disk grows only while the
  host has room, so a full host is a full VM. Check both before a run; `docker start`
  the geth containers afterwards (their host ports change).
- **Peer with every Silver node, not one.** A Silver node subscribes only to the
  attestation subnets its own validators need, and a vote for a subnet no peer is on is
  not published.
- **`Store::head` weighs nodes from chains built once per call** (voters merged by
  supported node, each chain walked into a map). Do not put the per-node `is_ancestor`
  walk back: without finality a head then takes most of a second and every duty is late.
  A slot's attestations are handed to the chain task together for the same reason.
- **Verify by replay**: `VERITY_GLOAS_VECTORS=<dir> cargo test --release -p verity-types
  --test gloas_devnet_vectors` and `-p verity-node --test beacon_devnet_replay`, `<dir>`
  holding a genesis `state.ssz`, `config.yaml`, and `block_<slot>.ssz` /
  `envelope_<slot>.ssz` from a node. Both skip without the variable.

## Devnet interop (2026-09-11)

Verity is started by [lean-quickstart](https://github.com/blockblaz/lean-quickstart) exactly as
every other client is (`docs/adding-a-new-client.md` there): `--genesis config.yaml`,
`--bootnodes nodes.yaml` (ENRs), `--node-key <node>.key`, `--validator-keys <genesis dir>`
(holds `validators.yaml` and `hash-sig-keys/`), `--node-id`, `--listen-port`, `--api-port`,
`--metrics-port`, `--is-aggregator`, `--checkpoint-sync-url`. Facts that were only found by
reading the tooling, and that break interop silently when wrong:

- **The gossip topic segment is `12345678`**, leanSpec's `GOSSIP_DIGEST` (`spec/forks/lstar/spec.py`),
  transcribed as `verity_types::config::GOSSIP_DIGEST` and the `--network-name` default. A node
  with any other value subscribes to topics nobody publishes on and hears nothing.
- **The generator spells the genesis keys `attestation_pubkey` / `proposal_pubkey`**, bare hex,
  where leanSpec's own reader spells them `attestation_public_key` / `proposal_public_key`.
  `GenesisFile` accepts both. `ATTESTATION_COMMITTEE_COUNT` is read (absent means the fork
  constant 1); `VALIDATOR_COUNT` and `ACTIVE_EPOCH` are ignored.
- **leanpoint probes `/v0/health`**, not `/lean/v0/health` (`convert-validator-config.py`);
  the `verity-rpc` crate inside the `verity` binary serves both on `--api-port`. "Healthy" means
  the process answered; it says nothing about sync.
- **Bootnode ENRs are reduced to `/ip4/<ip>/udp/<quic port>/quic-v1/p2p/<peer id>`**, the peer id
  derived from the record's secp256k1 key. Every lean client derives its libp2p identity from the
  key that signs its record, which is what makes the `/p2p/` suffix safe to add.
- Committee count comes from the genesis file's `ATTESTATION_COMMITTEE_COUNT` (absent means
  the fork constant 1). `--attestation-committee-count` must match it or the node refuses to
  start. `--aggregate-subnet-ids` are checked against that count and not applied: a node
  subscribes to its own validators' subnets (`index % count`) only.
- `Dockerfile` builds the image lean-quickstart's docker mode and hive run
  (`ghcr.io/nyxfoundation/verity`); it builds `--locked` for the reasons above.
  `.github/workflows/docker.yml` publishes it to GHCR on pushes to `develop` and `main`,
  tagged `latest` and with the current devnet generation. That workflow file is the one
  place the generation is named.
- **Running it locally** (what the 2026-09-11 verification did; needs docker, yq, curl, jq):
  1. Clone lean-quickstart. In `client-cmds/ethlambda-cmd.sh` and `client-cmds/ream-cmd.sh` change the
     image tags to `ethlambda:devnet5` / `ream:latest-devnet5` (see next bullet for why).
  2. Add `client-cmds/verity-cmd.sh` (six touch points in `docs/adding-a-new-client.md` there; the
     script is on the `add-verity-client` branch of the local clone until it is upstreamed). Its
     `node_setup="docker"` runs `ghcr.io/nyxfoundation/verity:latest` — `docker build -t
     ghcr.io/nyxfoundation/verity:latest .` first, spin-node tolerates a failed pull and runs the local
     tag. Or set `node_setup="binary"`: it then runs `$scriptDir/../verity/target/release/verity`
     (a `verity` checkout beside lean-quickstart, `cargo build --release --locked`), or the path in
     `VERITY_BINARY`.
  3. Replace the `validators:` list in `local-devnet/genesis/validator-config.yaml` with exactly three
     entries: the upstream `ethlambda_0` and `ream_0` entries unchanged, plus `verity_0` with
     `privkey: "<openssl rand -hex 32>"`, `enrFields: {ip: "127.0.0.1", quic: 9011}`, `metricsPort:
     8091`, `apiPort: 5061`, `isAggregator: false`, `count: 1`. Every entry is a validator and
     finality needs two thirds of them online, so entries you do not run must go. Each node's REST
     port is its `apiPort` (upstream: ethlambda_0 8087, ream_0 5052).
  4. `NETWORK_DIR=local-devnet ./spin-node.sh --node all --generateGenesis --skip-leanpoint --skip-nemo`
     — `all` is every entry in that file; the two skips leave out the leanpoint and Nemo containers,
     which need a tooling server. `--attestation-committee-count` and the node key are passed by
     the script; `--network-name` is left at its default.
  5. Verify, after two or three minutes (finalized reached slot 42 at 4.5 min in the run above):
     `for p in 5061 8087 5052; do curl -s http://127.0.0.1:$p/lean/v0/fork_choice | jq -c .finalized; done`
     prints one `{"slot":N,"root":"0x…"}` per node; they must be identical and `slot` must keep
     growing. `/lean/v0/checkpoints/justified` is the same shape for justification, and
     `/metrics` on the metrics port exposes `lean_latest_finalized_slot`. Verity's own log prints
     `imported slot=… finalized=…` per block.
- **The latest devnet generation is devnet5** (leanSpec #717 "Aggregated block proof", the
  `SignedBlock { block, proof: MultiMessageAggregate }` shape Verity transcribes). lean-quickstart's
  `client-cmds/*.sh` still pin devnet4 images (`ethlambda:devnet4`, `ream:latest-devnet4`), whose
  `SignedBlock` carries per-attestation proofs plus an XMSS proposer signature: Verity discards their
  blocks as `undecodable` and they discard Verity's. Run it against `ethlambda:devnet5` and
  `ream:latest-devnet5` (both published), which is how the 2026-09-11 three-node run reached
  agreement on head and justification.

## Documentation site (`docs/`)

The docs are an [mdBook](https://rust-lang.github.io/mdBook/). All commands run from the `docs/` directory.

```bash
# CI pins these exact versions — match them locally to avoid drift.
# mdbook-mermaid 0.16.2 is the newest release compatible with mdBook 0.4.40
# (0.17.0 targets the mdBook 0.5 JSON protocol and fails to parse).
cargo install mdbook --version 0.4.40
cargo install --locked mdbook-mermaid --version 0.16.2

cd docs           # preprocessors use paths relative to docs/ — always build from here
mdbook build    # outputs to docs/book/ (gitignored)
mdbook serve     # live-reload preview at http://localhost:3000
```

- `docs/book.toml` — mdBook config (title, theme `navy`, GitHub edit links pointing at `NyxFoundation/verity`).
- `docs/src/SUMMARY.md` — the table of contents. **Every page must be registered here** or mdBook will not render it.
- `docs/preprocessors/strip-frontmatter.py` — mdBook preprocessor (needs `python3` on PATH) that strips the required YAML frontmatter before rendering, so it never shows on the published site.
- `docs/mermaid.min.js`, `docs/mermaid-init.js` — vendored mdbook-mermaid assets; regenerate with `mdbook-mermaid install .` when bumping mdbook-mermaid.
- `docs/wrangler.toml` — serves the built `book/` as Cloudflare Workers static assets (`verity-docs`).

### Editing docs frontmatter

Per global rules, every `.md` under `docs/` requires YAML frontmatter (`title`, `last_updated`, `tags`) — except `docs/generated/` and `docs/vendor/`. The existing `docs/src/` pages predate this rule and lack it; **add frontmatter when you next edit a page**, and include it in any new page from creation.

## Branches

- `develop` — DEV. Default branch. Feature PRs land here.
- `main` — PRD. Receives `develop` via release; docs.verityclient.com deploys from here only.

## CI / deployment

Checks (Rust, Quality, Secret Scan, Docs build) run on pull requests and on pushes to both `develop` and `main`.

`.github/workflows/docs.yml` runs only when `docs/**` or the workflow file changes:

- **build** (PRs + pushes to `develop` or `main`): `mdbook build` with mdBook `0.4.40`, uploads the site as an artifact.
- **deploy** (push to `main` / PRD only): downloads the artifact and deploys to Cloudflare Workers (`docs.verityclient.com`) via `wrangler deploy`. Requires `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` secrets.

Because the workflow is path-filtered, changes outside `docs/` do not trigger it.
