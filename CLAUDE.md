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
  - Networking: upstream `rust-libp2p` (QUIC, gossipsub, reqresp). Fork only if a concrete need materializes, as lambdaclass did for ethlambda. `libp2p` 0.57, `enr` 0.14 and `discv5` 0.12 share one RustCrypto generation: move the three together.
    - **Gossipsub 0.50's own limits are too low for a beacon network, and fail silently.** A peer on more than 100 topics counts as subscribed to nothing; an RPC with more than 16 KiB of control messages, or more messages than the limit, closes the stream, after which a go-libp2p peer counts *this* node as subscribed to nothing until it reconnects. So the messages one RPC may publish must stay at or above what one `IWANT` asks for (5,000). `verity_p2p::gossip::limits` sets every one of them, the send queue and the accepted topic names included; build a behaviour through its `anonymous_behaviour`.
    - **Two TLS providers are in the tree.** libp2p's QUIC names `aws-lc-rs` (X25519MLKEM768 first); the HTTP clients install `ring`. rustls picks no default when both are there, so an HTTPS client built before the install fails at runtime.
    - **Never set `SSLKEYLOGFILE` in production**: libp2p's TLS then writes the secrets of every QUIC connection to that file. The binary warns at startup when it is set.
  - Snappy: `snap`, except for reading req/resp messages on x86-64 Linux with PCLMULQDQ, where
    [`snappy-asm`](https://github.com/NyxFoundation/snappy-asm)'s proved receive step is used
    (`docs/design/snappy-receive.md`). `read_in_rust` in `reqresp/codec.rs` is the reader everywhere
    else, and a test compares the two: change both or neither. Gossip and all writing stay with `snap`.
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
- **A proposer publishes its columns and envelope before verifying its own columns.**
  Verifying first cost 2.7 s for 21 blobs and the payload missed the PTC deadline.
- **A blob devnet needs `supernode: true` on every Lighthouse participant.** With one
  supernode the Lighthouse nodes ban each other (`NotEnoughResponsesReturned`) and
  finality is lost, with or without Verity on the network.
- **A payload from gossip waits for its data columns** (`DATA_UNAVAILABLE`): the chain
  task holds the envelope until every custody column of its block is verified, and the
  node asks the forwarding peer by root for the ones gossip did not bring. A payload
  fetched *by range* is imported with whatever columns the peer served — deliberate, and
  the one place availability is not enforced.
- **Custody is fixed at startup**: eight columns for a follower, one per 32 ETH of the
  validators' effective balance (at least eight) for a validator, derived from the ENR node
  id. The node joins those `data_column_sidecar_{subnet}` topics, and all 64 attestation
  and 4 sync-committee subnets — aggregation needs to hear them, and the long-lived subnet
  selection by node id is not implemented.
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
  The same map keeps the state a proposer's preferences are checked in
  (`Store::checkpoint_state`): advanced per message, it cost an epoch transition for
  each of an epoch's proposers at the epoch's first slot.
- **A payload envelope's block hash is recomputed** (`verity_chain::beacon::block_hash`:
  RLP, Keccak-256, the ordered trie root) and its transaction, withdrawal and request
  counts checked before its handler runs, engine or no engine
  (`gossip::on_execution_payload_envelope`). The hash is verified against the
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
  node's current one. **Gossip topics do not move at the fork**: a node running across it
  must be restarted to hear gossip again.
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
  request); its blocks arrive through Lighthouse. Not a Heze matter: it refuses yamux on
  a TCP connection it did not dial (diagnosed 2026-12-24, see **Izar** below).

## Izar (2026-12-24, branch `orb-devnet-1`; 2027-01-02, branch `orb-devnet`)

The fork after Heze — leanXMSS signatures, a VRF RANDAO reveal, attesting sets, no sync
committee — on top of the Heze node and in the same modules. The design record is
`docs/design/izar.md`. Facts that are easy to get wrong:

- **Izar is consensus-specs v1.7.5 plus the Orbit measurements commit `3da78e0f`; Gloas
  and Heze stay at v1.7.0.** Two pins: `consensus-spec-tests.sha256` (v1.7.0) and
  `consensus-spec-tests-izar.sha256` (v1.7.5 — the commit has no vectors of its own).
  Run all three forks: `VERITY_CONSENSUS_SPEC_FORK=izar` with the v1.7.5 tree, `heze` and
  unset with the v1.7.0 tree. Not in CI. What later releases change in Gloas and Heze is
  switched on `is_izar()`, not taken for them.
- **No two releases of this line interoperate** (v1.7.2, v1.7.3, v1.7.5): each gives
  execution request types 0x07 and 0x08 another meaning or none, and the root of even an
  empty `ExecutionRequests` differs. In v1.7.5 they are EIP-8394's deposits — a
  validator's, with a leanXMSS key and a VRF root, and a builder's — and a deposit
  through a legacy contract creates nothing: it is refunded or dropped. A validator
  leaves by a withdrawal request.
- **The sweep of the core is read from the network's `config.yaml`**
  (`CORE_SIZE_MAX`, `CORE_SIZE_CYCLE_EPOCHS`, `CORE_SIZE_HOLD_EPOCHS`) and a network that
  names none has v1.7.5's fixed core and churn. The measurements commit also moves two
  *preset* values that no `config.yaml` carries: `ATTESTING_SET_LIMIT` is 2^15 for every
  network (it only bounds decoding), and `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` is 576
  unless the configuration names it or sweeps the core, then 1,600. Do not make either a
  constant of one network.
- **`upgrade_to_izar` is not transcribed** — the devnet starts in Izar. `process_slots`
  refuses to cross `IZAR_FORK_EPOCH` with an earlier state, and the Izar `fork` and
  `transition` vectors are not replayed.
- **`pq` is the specification's placeholder for the fork's name — owner instruction: no
  `pq` module or file.** What the fork adds is placed by feature (`xmss`, `vrf`).
- **Same one-type rule as Heze.** `is_izar()` is a state holding `attesting_sets`, and
  execution requests holding EIP-8394's two lists (`builder_deposits` is Izar's
  `legacy_builder_deposits`). A signed container carries both `signature` (BLS) and
  `xmss_signature: Option<_>`, `Some` exactly in Izar. A pubkey stays 48 bytes in memory
  — eight zero bytes then the 40-byte `XMSSPubkey`; the Izar layout writes the 40.
  `ProposerSlashing` is fixed-size and cannot say its fork, so its Izar form is
  `Izar<ProposerSlashing>`.
- **leanXMSS and the VRF tree are `eth-xmss-vrf`, pinned by `rev` at `v0.7.0`**
  (`9fecc3ce`) — the release the devnet names and ERC-8519 fixes its caches to; do not
  move ahead of it. It replaced leanVM's `lean_xmss` and `lean_vrf` at `bindings-v0.25.0`
  (`orb-devnet-1`): the same schemes, byte for byte. It brings no prover and no git
  dependency; the lockfile lost `keccak256`, `lean_vrf`, `lean_xmss` and gained it.
- **A pruned key is a different key, and a key is over leaves `0..=2^b - 1` only.** The
  public key and the VRF root depend on the ranges, so `--xmss-leaves` and `--vrf-slots`
  are network parameters; a key whose VRF root is not the state's is refused at startup.
  `verity_crypto::{xmss,vrf}` hold known answers from `eth2-val-tools pq-keys` and from
  ERC-8519.
- **`--validator-keys` is a directory of ERC-8519 version 5 keystores, or a file of
  seeds** (`verity_node::beacon::keystore`, `signer.rs`). A keystore directory needs
  `--validator-secrets` and a `DEPOSIT_CHAIN_ID` in the network configuration, and a
  pruned keystore needs the two range flags, which must be its ranges. Passwords are
  verified before anything is built. A seeds line is `xmss_seed vrf_seed`. Verity
  derives nothing from a mnemonic and signs for no builder.
- **A cache is a hint, never the authority.** `.xmsscache` is read at level 13 and
  `.vrfcache` at `ceil(vrf_log_lifetime / 2)`, the levels ERC-8519 has every signer
  read, and only when its header is the keystore's range; whatever is built from it must
  be the keystore's public key or root. Anything else — the level-10 caches of
  `orb-devnet-1` included — is logged and the key built from its seed. A refused file is
  not overwritten. Do not let a cache decide a range or skip the comparison.
- **A leaf signs once.** The slashing-protection record's fifth field is the next unused
  leaf, written and synced before the signature exists. Taking keys over from another
  signer needs `--xmss-first-leaf`: neither a keystore nor a cache holds signing state.
- **Votes are not aggregated.** `beacon_attestation_0` is the only attestation topic;
  the pool keeps each `SingleAttestation` (`Pool::insert_single`) and a proposer groups
  them (`Pool::block_attestations`). There is no aggregate topic, no sync-committee
  topic, no `syncnets`, and `MetaData` is version 4 (version 3 is still answered).
- **The fork digest is the last fork's whose epoch has come** (`NetworkSpec::fork_version`):
  on a network that starts in Izar three forks share epoch 0.
- **Lodestar is dialled over QUIC.** It refuses `/yamux/1.0.0` on a TCP connection it
  did not dial and closes it; `discovery::dialable` takes a record's `quic` port when it
  has one. From the host only TCP is published, so run Verity on the enclave's docker
  network (`docker build -t <tag> .`, `--network kt-<enclave>`).
- **The devnet generation for this revision is `orb-devnet-2`**
  (`ethpandaops/<client>:orb-devnet-2` over `ethpandaops/geth:hegota-devnet-1`), and
  `devnet/izar/up.sh` starts one from nothing, scaled down — 384 validators, a core swept
  over 64 to 160 — with `check.sh` and `down.sh` beside it and the parameters in
  `network_params.yaml`. Run on 2027-01-02 beside Lighthouse, Teku, Prysm and Lodestar,
  Verity the validator of 32, for 84 epochs: head and finality agreed and all 242 of its
  blocks were canonical. `orb-devnet-1` (v1.7.3, 9,216 validators) was run on 2026-12-28.
  Nothing is built locally but Verity.
- **The devnet's tooling is pinned to fit the client images**: ethereum-package at a
  commit of `izar-v1.7.5`, and `eth2-val-tools` at the build that commit names
  (`erc8519-5ef4917`, by digest in `up.sh`) — the one writing ERC-8519 version 5
  keystores. Move them together, and only once every client opens what the newer tool
  writes. The sweep and `ATTESTER_SLASHINGS_DISABLED_EPOCH` reach `config.yaml` through
  the generator's `extra_env`.
- **`genesis_delay` there is five minutes, for 384 keys.** It must grow with the
  validator count (35 minutes for 9,216): a client that is not ready at genesis builds a
  chain of its own.
- **`Store::head` sums the votes per fork-choice node before it descends.** One entry
  per voter made a head computation a second long with an attesting set of 8,192, and
  the chain task then answers gossip and its own duties late. Do not hand `voters` back
  to one entry a validator.
- **A beacon node that will be restarted needs `--node-key`.** Without it each start is
  a new peer ID at the old address, and the other clients keep dialling the old one
  (seen as failed inbound connections). `devnet/izar/up.sh` makes one per network.
- **Never read Lodestar's source — owner instruction.** What it does is learned by
  running it.
- **Untested against real blocks**: slashings, deposits, withdrawal and registration
  requests, blobs and builders in Izar, a fork into Izar.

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
