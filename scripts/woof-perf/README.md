# WOOF performance experiment

This manual workflow compares the current committed assembly integration against
the original Rust implementation. It does not run on ordinary pull-request CI.
The Rust source snapshot is `abdf7597eac67712b98f88bcd137b9b5def43d9b`, before
any of the five assembly replacements. The assembly snapshot is
the exact checked-out `HEAD`; uncommitted edits are not measured.
Both use Rust 1.97.1, the default release profile and their committed lockfiles.
Minor registry dependency updates between the commits remain an end-to-end
comparison confound; the microbenchmark isolates the old algorithms in the same
binary and dependency graph. No SSZ dependency is added.
The workflow fails if any warm-delivery size has a descriptive 95% interval
upper bound above **1.02** for assembly/Rust. Each runner must pass independently;
CPU models must be checked in the artifacts to establish hardware diversity.

Run `python3 scripts/woof-perf/prepare.py /tmp/new-experiment`, then
`scripts/woof-perf/run.sh /tmp/new-experiment /tmp/new-evidence` and
`python3 scripts/woof-perf/analyze.py /tmp/new-evidence`.
Use a new directory for each preparation. CPU affinity is pinned to the first
available CPU; model, compiler, kernel, affinity and load are recorded. Builds
finish before timing starts. The two network binaries are copied after their
builds so a shared Cargo target directory cannot overwrite the earlier binary.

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

After this workflow exists on the default branch, use the Actions UI or
`gh workflow run woof-performance.yml --ref <branch>` to start a comparison.
Until then, an isolated benchmark branch can register a temporary push trigger;
its measurement code and production commit must be recorded with the evidence.

The pre-review `cd6b4e5` run is historical, not the final checked-slice revision.
Its standalone chunk ratios were 1.67-1.80x for empty input, 1.94-2.13x for
65 bytes, and 1.67-1.89x for 1 MiB. Topic encoding was 1.30-1.67x for empty
input and 1.08-1.35x for 28,204 bytes. These cases remain in the archived raw
data; larger payload performance does not imply every condition is faster.
The review revision restores checked addition and checked slice indexing.
All subsequent CPU-search attempts must be retained, including failures and
runners other than EPYC 9V74, with at most ten workflow attempts before reporting
that the requested CPU was not obtained.
