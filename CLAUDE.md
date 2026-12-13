# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project state

Verity is a formally verified Ethereum consensus client by Nyx Foundation, with a Rust runtime under `crates/` and an **mdBook documentation site** under `docs/`. The Rust side was ported from lean-spec to pq-orbit — read **pq-orbit port** below first; it overrides what the older sections say about the code. Most pages in `docs/src/` are intentional placeholders that list "Planned topics" — treat them as a content roadmap, not finished docs.

The intended architecture (per the docs and README references) targets the [Lean Consensus specification](https://github.com/leanEthereum/leanSpec) and the [lean roadmap](https://leanroadmap.org/), including post-quantum signatures, with the verified Lean core compiled via Lean's C backend into a static library and consumed by the Rust runtime over a C ABI (no Aeneas). The Lean side already exists: [NyxFoundation/formal-leanSpec](https://github.com/NyxFoundation/formal-leanSpec) holds the Lean 4 model and its proposition catalog, and Verity Consensus is defined as that model's compiled, exported subset (see `docs/src/concepts/formal-verification.md`). The Rust runtime is not implemented yet — verify against actual code before treating any of it as present.

This repository is a **monorepo**, not a docs-only repo: the Rust implementation will live here alongside `docs/`.

## pq-orbit port (2026-12-13, branch `pq-orbit`)

Verity was moved from lean-spec to **pq-orbit**: `ethereum/consensus-specs`, branch
`pq-orbit`, pinned at `db79612ac83480ac57630f7dd2828418689a12c7` (the pin lives in
`tools/pq-orbit/consensus-specs.rev`). PQ is a beacon-chain fork on top of Heze that replaces
BLS with leanXMSS and does not aggregate. The client runs **Heze and PQ** and upgrades from one
to the other at `PQ_FORK_EPOCH` as it runs (2026-12-14); earlier forks are not implemented, so
a chain starts from a Heze or PQ genesis. Every crate is ported and a workspace member; the
lean-spec code was replaced in place. **Every section below this one describes the lean-spec
client and is history**: the leanSig / Plonky3 pins, the leanSpec fixtures, lean-quickstart
interop and the `/lean/v0` API are gone from the code, and of the Kani harnesses only the three
over the wire helpers (`verity-p2p/src/wire/`) remain, not re-run since the port. The published
`docs/src/` pages describe the pq-orbit client; the records under `docs/design/` are marked as
lean-spec history. `Dockerfile` / `docker.yml` have not been built since the port.

- **Two forks, one code base.** The functions Heze and PQ share are written once under
  `verity-chain/src/common/` and mounted twice with `#[path]`, once per fork's containers
  (`heze/` and the crate root). `forks.rs` holds the `Any*` enums and `process_slots` with the
  upgrade. The fork choice boundary carries a fork code (`FC_FORK_HEZE`, `FC_FORK_PQ`); the
  network subscribes to the next fork's topics two epochs ahead, enters it at the fork slot and
  leaves the old topics two epochs after. `tests/upgrade.rs` (opt-in, like `local_network`)
  starts in Heze and finalizes across the upgrade, with a follower restarted after it.

- **SSZ is asm-ssz** (`bitminetech/asm-ssz` at `17375d1`), vendored byte-identical under
  `crates/verity-ssz/vendor/` (`SHA256SUMS` is checked in CI) and assembled by that crate's
  `build.rs` with the C compiler. `verity-ssz` is the only crate that calls it. asm-ssz is
  descriptor-driven and reads values in its own `Value` layout; it checks neither, so
  `verity-ssz` builds both, and `tests/layout.rs` plus the `ssz_static` runner hold the Rust
  layout byte-equal to the one asm-ssz itself produces when decoding.
- **One SSZ rule is checked in Rust, not in asm-ssz:** the declared `LIMIT` of a progressive
  list or bit list (ssz-specs 0.2.0, which pq-orbit uses; asm-ssz at this commit follows 0.1.0).
- **A `BeaconState`'s root is cached; every other `hash_tree_root` is computed whole.**
  `verity-chain/src/state_root.rs` keeps the trees of the large state fields (block and state
  roots, validators, balances, randao mixes, slashings, participation, inactivity scores) and
  rehashes only the elements that changed, with asm-ssz for each element and for the small
  fields. Its tests compare it with asm-ssz's whole-value root. Shufflings are memoized
  (`compute_shuffled_permutation`, 16 kept) and the balance-weighted selection shuffles per
  index, as the specification does. At 1,000,000 validators (mainnet preset, M4,
  `examples/state_scale.rs`): first root 6.2 s, then a slot 12 ms, an epoch boundary 1.4 s.
  Above `ATTESTING_SET_LIMIT` validators, the genesis core is the `CORE_SIZE` best by
  `get_core_rank` (the specification's helper assumes it fits; Verity's decision).
- **leanXMSS costs 12.3 µs a verification** (Keccak, n=18, w=2, 72 chains, height 32, 1,894-byte
  signatures; one parameter set at both presets). 1,024 distinct signatures, the most a block
  carries: 12.6 ms on one thread (`verity-crypto/examples/xmss_time.rs`). Verification stays
  serial.
- **The largest mainnet block is 3.70 MiB** (`verity-node/tests/large_block.rs`): within the
  10 MiB `MAX_PAYLOAD_SIZE`, over gossip and req/resp and through RocksDB. A range sync batch
  whose answers outgrow `MAX_SYNC_BATCH_BYTES` is asked again with half the slots.
- **libp2p 0.57, discv5 0.12, enr 0.14** (2026-12-14): cargo-deny's advisories are clear and
  `deny.toml` ignores none.
- **Hashing is asm-crypto** (`bitminetech/asm-crypto`, vendored once under
  `crates/verity-crypto/vendor/`; `verity-ssz` links that copy). leanXMSS and the VRF tree come
  from leanVM's `lean-pq` (git rev in `Cargo.toml`, the release the specification's Python pins);
  nothing here implements them. KZG cell proofs are asm-crypto's too, over the specification's
  trusted setup (`verity-crypto/src/kzg.rs`), but the node fetches no data columns, so a
  payload whose block commits to blobs is never imported.
- **`verity-types` is generated, not written.** `containers.rs`, `constants.rs`, `preset.rs`
  and `config.rs` come from the specification's built Python modules via
  `tools/pq-orbit/gen_containers.py` and `gen_spec_values.py` (run with the consensus-specs
  checkout's `.venv` Python, then `cargo fmt`). To follow a spec bump: change the `.rev` file,
  regenerate, re-run the reference tests. Do not hand-edit the generated files.
- **Presets are a compile-time feature**: `mainnet` by default, `minimal` through
  `verity-types/minimal`. It is not additive, so never use `--all-features`. The other crates'
  `minimal` features pass it on and switch on the tests that need it; a workspace command names
  them all (`MINIMAL` in `.github/workflows/rust.yml`), a single crate takes `--features minimal`.
- **`verity-chain` is the specification, function for function**: `state_transition/`,
  `fork_choice/store.rs`, `gossip.rs` (the `validate_*_gossip` rules), `validator.rs` (the
  honest validator's functions), `genesis.rs`. Change it only to follow the specification.
- **Two boundaries are the replaceable parts.** `ForkChoice`
  (`verity-chain/src/fork_choice/boundary.rs`) and `Network` (`verity-p2p/src/boundary.rs`):
  bytes, fixed-width integers and status codes only, no async, no trait objects or ownership
  across them, no I/O inside fork choice. The node calls nothing else of either. The Rust
  implementations are the default; `--fork-choice goldilocks-asm` / `--network p2p-asm` are
  accepted and refused at start, because NyxFoundation/goldilocks-asm and NyxFoundation/p2p-asm
  are not linked (and are not yet whole implementations). Each boundary has one differential
  entry point (`boundary::differential`).
- **The node is one thread** (`verity-node/src/node.rs`): it owns fork choice, the store, the
  network handle, the execution engine and the duties, and takes one event at a time. Nothing
  unvalidated is applied or forwarded: gossip gets its verdict from `validate_gossip`, and a
  payload is imported only when the execution engine answers `VALID`.
- **A block's attestations must be given to fork choice after `on_block`**
  (`Node::apply_block`), on import and on replay alike. Without them the store lacks the
  checkpoint state of a checkpoint that only blocks justified, `get_head` fails, and every
  later block is refused. Found the hard way, twice.
- **No execution client implements the PQ fork.** `--dev-execution` selects `DevEngine`, which
  executes nothing and accepts exactly the transaction-less payloads it could have built; a
  network of it proves consensus only. `EngineApi` (JSON-RPC, JWT) is written from the
  containers and has never met a peer. One of the two must be named; there is no default.
- **Genesis is this client's own.** The specification defines no PQ genesis, so
  `verity testnet` builds the state of the specification's test helper, every fork at epoch 0,
  with XMSS and VRF keys *pruned* to a range (a full key hashes `2^32` leaves). A pruned key's
  public key is not the full key's. Used leaves and signed slots are recorded in the database,
  synced, before a signature is made.
- **Reference tests are generated, not downloaded.** `tools/pq-orbit/reftests.sh WORK_DIR all`
  generates every runner at `minimal` (about half an hour; needs `uv` >= 0.13.4) and
  `ssz_static` at `mainnet`; without `all`, `ssz_static` only. The generator's own suite has
  four failing tests at the pinned commit (phase0 fast_confirmation), so its exit status is
  printed, not passed on. Run with
  `VERITY_PQ_REFTESTS=WORK_DIR/consensus-specs/reftests cargo test ...`; without the variable
  the reference tests skip. Result at the port (minimal): ssz_static 7,607 cases, operations
  443, epoch_processing 175, sanity 82, rewards 46, fork 38, finality 5, fork_choice 99
  (6 not run: they begin in Heze), networking 236 (19 not run: data columns), 0 failed. The
  `transition` and `fast_confirmation` runners have no runner here.
  **At the mainnet preset** (2026-12-14; generate with `make test reftests=true fork=pq
  preset=mainnet k="not fast_confirmation"` in the checkout, about 50 min for PQ and 90 for
  Heze; the generator's own suite fails 5 tests at mainnet, whose vectors are simply not
  written): pq fork_choice 63, operations 391, epoch_processing 165, sanity 66, rewards 46,
  fork 36, transition 7, finality 5, networking 236; heze fork_choice 55, operations 470,
  epoch_processing 160, sanity 93, rewards 46, random 16, finality 5, networking 322;
  ssz_static 403; 0 failed.
- **The local network test is opt-in**:
  `cargo test -p verity-node --features minimal --release --test local_network -- --ignored`
  runs two validating nodes and a late joiner on the wall clock for about two minutes; a debug
  build cannot keep up with its slots. By hand: `verity testnet --dir D ...` then one
  `verity run --config D/config.yaml --genesis D/genesis.ssz --datadir ... --validator-keys
  D/nodeN/keys --node-key D/nodeN/node.key --dev-execution [--bootnode <multiaddr>]` per node.
- **`interop/` holds the network tests** (`interop/README.md`): `python3 interop/verity/run.py`
  (Verity alone: discovery over QUIC and over TCP, req/resp, finality, sync, restart, invalid
  gossip, measurements; about three minutes) and `python3 interop/prysm/run.py` (Prysm's
  `pq-orbit` at a pinned commit, fetched and built by the script). Neither is in CI. Facts they
  turned up:
  - **Every libp2p dial leaves from a new port** (`allocate_new_port`, `verity-p2p/src/rust.rs`).
    rust-libp2p's TCP otherwise dials from the listening port, and a node restarted after a
    kill asks for the connection its last run left in TIME_WAIT: "address in use" for about
    half a minute, no TCP peer meanwhile.
  - **`Status.finalized_root` is the zero root while the finalized epoch is 0** (phase0
    p2p-interface), not the genesis block root the store holds. Prysm disconnects on the
    latter.
  - **Prysm at `93a26b2` shares no state with the specification**: 32-byte XMSS keys and
    2404-byte signatures (leanVM Go v0.19.0), `Eth1Data` and deposits still in the containers,
    PQ scheduled before Heze, `metadata/3` and no `metadata/4`, and no tool that writes a PQ
    genesis. Only discovery, Status, Ping and Goodbye can be exchanged, and only with
    `--interop-fork-digest` (hidden, off by default: it changes the fork digest the node names
    and nothing it validates). Remove the switch when Prysm reads the specification's genesis.
  - **A Status can fail on the losing half of a concurrent dial.** A node dialing a peer's
    QUIC and TCP addresses at once keeps one connection; the peer may already have sent its
    Status on the other, and logs `request failed ... connection lost`. Harmless: the Status
    is asked again on the connection that stays. That is two of the three failed exchanges
    `run.py`'s V2 reports; the network's own Ping and MetaData failures carry no reason.
  - The network pings each peer every 15 s and asks for its MetaData when the sequence number
    is new; `/eth/v1/node/identity`, `/eth/v1/node/peers`, `/eth/v1/beacon/genesis` and the
    `verity_rpc_total` / `verity_gossip_messages_total` metrics exist for these tests.
- **A gossip block with an unknown parent** within 32 slots of the head is fetched by
  `BeaconBlocksByRoot`, then `BeaconBlocksByHead` for the rest of the gap, then
  `ExecutionPayloadEnvelopesByRoot`; further behind, range sync. A failed request is logged
  with its protocol, code and reason (`request failed`).
- **Not implemented**: data column and blob gossip, req/resp and custody (PeerDAS); the
  builder role; weak subjectivity sync; most of the Beacon API; slashing inclusion in
  proposals; Heze's sync committee and aggregator duties; forks before Heze.

## Implementation decisions (2026-07-22, pre-scaffold)

Owner-ratified ground rules for the first Rust code. Do not re-open these without an explicit owner conversation.

- **Strategy**: Rust-first. Everything runs in Rust initially; Lean-compiled logic is adopted per-logic later (stable / proved / measured-within-budget first; STF and fork choice last, as they track a volatile upstream spec).
- **Goal**: a full node from the start (networking included), not a fixtures-passing library. leanSpec fixture conformance is still the CI backbone.
- **Crates**: start with a single `verity-consensus` crate (no chain/validator split). Proposer selection lives chain-side as a pure function next to STF/fork choice. Shared types stay a module until a second crate exists.
- **Dependencies**:
  - XMSS: [`leansig`](https://github.com/leanEthereum/leanSig) as a git dependency on branch `devnet4`, with the revision pinned in `Cargo.lock` (see below for why the manifest cannot hold it), for per-validator sign / verify. Aggregation and aggregate-proof verification come from [`leanVM`](https://github.com/leanEthereum/leanVM) (renamed upstream from `leanMultisig` on 2026-08-14; the old URL redirects) — both sit behind `verity-crypto`'s one capability contract, so a doc naming only one of them is incomplete, not contradictory.
  - SSZ: `libssz` 0.2.2 (lambdaclass). [NyxFoundation/leanSSZ](https://github.com/NyxFoundation/leanSSZ) (proven Lean SSZ, C ABI PoC complete) is deliberately NOT adopted initially — it is the future Lean-adoption candidate for SSZ.
  - Networking: upstream `rust-libp2p` (QUIC, gossipsub, reqresp). Fork only if a concrete need materializes, as lambdaclass did for ethlambda.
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
- **Verification harness**: introduced per `docs/design/model-check.md`'s tool-to-zone mapping, not on day one. Today (2026-10-14): proptest is scoped to the SSZ round trip in `verity-types`, and **Kani** supplies 50 bounded checks across seven crates with Verity-owned decision, arithmetic, and closed state-mutation logic (see **Kani** below). bolero, Loom, Shuttle and Miri are still to come.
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
