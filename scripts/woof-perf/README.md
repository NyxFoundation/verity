# WOOF performance experiment

This manual workflow compares the current committed assembly integration against
the Rust implementation after the libp2p and Waggle renewal updates. It does not run on ordinary pull-request CI.
The Rust source snapshot is `3c0468e662396f311537432fe4c16b2a647f3e1d`
(`pq-devnet-5` after #108/#109), before any of the five assembly replacements. The assembly snapshot is
the exact checked-out `HEAD`; uncommitted edits are not measured.
Both use Rust 1.97.1, the default release profile and their committed lockfiles.
Both snapshots share the same third-party package versions; assembly adds only
the workspace FFI crate and its dependency edges. The microbenchmark isolates
the Rust algorithms (unchanged by #108/#109) in the same binary and dependency graph. No SSZ dependency is added.
The workflow fails if any warm-delivery size has a descriptive 95% interval
upper bound above **1.02** for assembly/Rust. Each runner must pass independently;
CPU models must be checked in the artifacts to establish hardware diversity.

Run `python3 scripts/woof-perf/prepare.py /tmp/new-experiment`, then
`scripts/woof-perf/run.sh /tmp/new-experiment /tmp/new-evidence` and
`python3 scripts/woof-perf/analyze.py /tmp/new-evidence`.
Use a new directory for each preparation. CPU affinity is pinned to the first
available CPU; model, compiler, kernel, affinity and load are recorded. Builds
finish before timing starts. Rust and assembly use separate Cargo output trees,
`<experiment>/target/rust` and `<experiment>/target/asm`, including the assembly
microbenchmark. This prevents source variants with identical dependencies from
reusing one another's compiled crates. The two network binaries are also copied
into the evidence directory after building; copying alone does not prevent stale
build reuse. Keep using a fresh experiment directory for each comparison.

Microbenchmarks assert equal results on canonical jointly valid inputs first.
They report 25 alternating paired blocks, after calibration/warmup. Original
protobuf field parsing and topic codecs are extracted from the baseline; the
ObjectPieces microbenchmark omits Snappy in both variants to isolate protobuf.
Borrowing and normalized owned results are separate rows. Original lazy chunk
slices are materialized to the same 64-view array as the new safe API. FFI rows
reuse the actual FFI source, avoid output allocation where possible, and include
context/scratch setup and metadata checks; they are not pure instruction timings.
The chunk FFI diagnostic now borrows a caller-owned descriptor array; the public
comparison still materializes the same 64-slice result on both sides.
The old encoder in those diagnostic FFI rows still allocates: use the public API
rows for the equal-output comparison, and the new public/FFI delta only as a cost
indicator rather than an additive decomposition.

Network measurements exercise actual loopback TCP/Noise/Yamux services, Waggle,
Snappy, SSZ, splitting, Merkle branch checks and typed reconstruction. All 64
chunks are transferred sequentially. Inputs are empty, 65 bytes and 1 MiB of
seeded incompressible bytes. The signatures/proof are synthetic transport
fixtures; cryptographic signature/proof verification, multi-hop scheduling and
real network latency are outside this measurement. The harness calls the actual
split/transport/decode/branch-check/join implementations, but does not invoke the
node's Tracker/WoofHandle/ChainHandle task or its chain validation. NETWORK excludes
connection setup; COLD starts before service creation and includes connection/subscription.
Both validate exact reconstructed messages. One hundred separate process runs alternate
Rust/asm order. The first two samples of each size/process are excluded. Inner
samples form a process median; bootstrap intervals use these hundred block medians
and are descriptive, not a universal no-regression guarantee on shared runners.
`PHASE` records split and join timings for diagnosis; its small stdout overhead
is included equally in the enclosing path timing. Never interpret noise as proof
of equal speed. Actual CPU models, not runner OS labels, determine hardware diversity.

The first optimized revision used 20 blocks and failed the 1-MiB upper-bound gate
on two AMD EPYC 9V74 runners despite median ratios below 1.01. That failed run is
retained as evidence (52905748830). After removing output zeroing and intermediate
descriptor-array copies, the next independent run fixes 100 blocks in advance.
The original 1.02 threshold and bootstrap procedure are unchanged; additional
blocks address the wider process-to-process spread on those runners.
A failed threshold is a failed result, including noisy or inconclusive runs.

Start a comparison with
`gh workflow run woof-performance.yml --repo NyxFoundation/verity --ref <branch>`.
Direct dispatch succeeded for this feature branch before the file was on develop;
the earlier claim that a default-branch merge was required was incorrect.

## Historical checked-slice results before the libp2p update

These historical values use Rust baseline `abdf7597` and do not establish
performance against the updated libp2p/Waggle stack. The new comparison must run
once on all four runners, retaining every result without rerolling failures.

[Run 52918113148](https://github.com/NyxFoundation/verity/actions/runs/52918113148)
measured `08fcad499f7c6bc71042b263e54ec03030e7137c` directly, with checked chunk
addition and indexing restored. The first attempt obtained two EPYC 9V74 runners,
so no additional attempt was made. All four runners passed the 1.02 gate:

| CPU / runner | Empty upper95 | 65-byte upper95 | 1-MiB upper95 |
|---|---:|---:|---:|
| Xeon 8573C / ubuntu-22.04-1 | 0.999207 | 0.996929 | 1.002435 |
| EPYC 9V74 / ubuntu-22.04-2 | 1.007146 | 1.006073 | 1.012888 |
| Xeon 6975P-C / ubuntu-24.04-1 | 0.998878 | 0.996993 | 1.003248 |
| EPYC 9V74 / ubuntu-24.04-2 | 0.997286 | 0.997242 | 1.002057 |

The first 9V74 runner's 1-MiB median ratio is 1.00549 (95% interval
1.00100–1.01289): the gate passes, but this does not mean assembly is always faster.
Slower standalone conditions for this same checked-slice revision are:

| Condition | Assembly/Rust ratio across four runners |
|---|---:|
| Chunk API, empty | 2.44–2.62 |
| Chunk API, 65 bytes | 2.58–2.93 |
| Chunk API, 1 MiB | 2.44–2.63 |
| Topic encode, empty | 1.31–1.43 |
| Topic encode, 28,204 bytes | 1.05–1.38 |
| ObjectPieces encode, 16 KiB, Intel only | 1.15–1.32 |

The previous `cd6b4e5` results are historical and must not stand in for this
checked-slice revision. Review verified the CI build records: changed crates were
built separately, so the shared-target defect did not invalidate run 52918113148.
The later output-directory isolation change above hardens future comparisons;
it is not a new performance measurement. All attempts, raw data and failures are
retained in the linked runs, including runners other than the requested CPU.
