---
title: Snappy receive performance and validation
last_updated: 2026-12-31
tags:
  - snappy
  - performance
  - testing
---

# Snappy receive performance and validation

This document preserves the orbit implementation's measurements and review
history. The pq-devnet-5 port uses the identical crate, but has a distinct
pre-replacement baseline and libp2p version. Its own results and overlap analysis
are in [PQ integration](snappy-pq-integration.md); orbit timings are not pq results.

## Reproduction and scope

Measured on AMD Ryzen 9 PRO 8945HS, Linux x86-64, Rust 1.97.1, GCC 16.2.0;
Clang 21.1.8 independently passes the native/FFI checks. SSE4.2 is available:
unchanged snap 1.1.2 selects hardware CRC, while the proved producer uses its
CPU-independent slicing table. This comparison retains the real old path,
including its hardware dispatch; it is not the producer's software-only CRC gate.

```sh
export SNAPPY_CORPUS_DIR=/tmp/verity-snappy-receive-corpus
python3 scripts/check-snappy-corpus.py "$SNAPPY_CORPUS_DIR"
python3 scripts/check-snappy-interop.py --benchmark
cargo run --locked --release -p verity-snappy-sys --example receive_bench
SNAPPY_FUZZ_CASES=500000 cargo test --locked --release -p verity-snappy-sys --test differential -- --nocapture
```

The subprocess fixture is compiled unchanged against pre-replacement Verity
`16f84f7e10fd636fef4fbb554cb819afdc24a408` for the orbit measurements below.
On this pq branch the script instead pins `abdf7597eac67712b98f88bcd137b9b5def43d9b`
and compares it with the current pq checkout. It first
exchanges real req/resp and gossip over TCP and QUIC, both old/new directions.
The beacon fixture uses both transports; the lean fixture adds old/new QUIC
exchanges, including the error response. The public lean service constructs
only QUIC, so a lean TCP test would require an unrelated transport change.
Req/resp includes empty, 65,535/65,536/65,537-byte and 10 MiB chunks; gossip
includes 1 byte, 64 KiB, 1 MiB and 10 MiB, plus sender rejection above 10 MiB.
The separate cap tests reject an oversized receiver prefix before any body read.
No consensus-spec vectors or consensus validation are part of these tests.

For public receive measurements, the real req/resp codec includes response-code
and varint reads, all frame I/O, allocation, CRC, decompression, aggregate limits
and response assembly. Gossip includes message-ID calculation (and its decode)
followed by the payload decode, as the service does. Networking scheduling and
application consensus work are outside these timed sections; live exchanges above
exercise the transport separately. The two binaries each take 400 samples after
eight warmups; the second round reverses the binary order. Each sample batches
up to 1 MiB/100 calls, with at least one call. Minima, medians and every raw
sample are logged. Each class visits 64 different inputs sequentially, including
across sample boundaries, with a full-pool uniqueness assertion. Compression is
outside timing; every decoded payload is checked before timing.

The owner approved an explicit public receive-path gate on 2026-12-31:
for decoded payloads of at least 4,096 bytes, new/old throughput must reach
0.4 in both rounds; for smaller payloads, new minus old latency must be at
most **25 ns per call**, tightened from 50 ns after final review. The checker records the signed addition, ratio and
verdict for every class/round. This replaces record-only consumer comparisons;
the producer previously enforced an all-size 0.5 ratio and failed on some
Intel CPUs. Those failed measurements remain documented in the producer PR.
No input class, warmup, sample count or timing boundary is changed. The
isolated adapter remains a separate diagnostic benchmark, not this public gate.
The current minimums and added latencies, including the CPU model, are emitted
by the CI checker. The partial-context-initialization proposal is rejected;
all native contexts retain full initialization and the unsafe boundary is unchanged.

The 25 ns consumer limit uses the approximately **8.7 ns** measured addition
cited in the owner's decision as its sizing reference: it leaves about 16 ns
of runner noise allowance (nearly three times that reference), while rejecting
the review's +35 ns delayed-entry case that passed 50 ns. This changes the
acceptance policy, not the implementation speed. The producer remains at 50 ns;
its historical cross-CPU maximum below is a separate measurement population.

Historical producer CI under the former all-size **0.5** gate (15 jobs, initial
and retry measurements included) is retained here to make the failures explicit:

| CPU | Jobs | Minimum ratio >=4 KiB | Maximum addition <4 KiB | Minimum all-size ratio | Former gate result |
| --- | ---: | ---: | ---: | ---: | --- |
| EPYC 9V74 | 4 | 0.508936 | 8.21 ns | 0.508936 | Pass; only 1.79% minimum margin |
| EPYC 7763 | 2 | 0.547272 | 6.42 ns | 0.547272 | Pass |
| EPYC 9V45 | 3 | 0.541649 | 5.67 ns | 0.541649 | Pass |
| Xeon 6975P-C | 4 | 0.526475 | 8.74 ns | 0.425443 | Fail on short inputs; later job passes |
| Xeon Platinum 8573C | 2 | 0.491788 | 15.07 ns | 0.308299 | Fail on short inputs and lcet10 64 KiB |

The [producer record](https://github.com/NyxFoundation/snappy-asm/blob/feat/block-decompression-x64/docs/design/block-performance.md)
links the underlying runs. These are producer measurements, not Verity timings;
the old failures are not reclassified as passes under their original contract.

The two benchmarks cover different regressions. Final independent review found
that byte-at-a-time copy still passes Verity (ratio 0.415) but fails the producer
block gate (0.307). **Only snappy-asm's gate detects that copy degradation**;
before changing the native pin, require the producer CI for identical artifacts,
including its varied-block benchmark. The current `157f67e` artifacts pass at
`24d3386`; no producer changes accompany this consumer follow-up.

The latency-difference gate also has a known small req/resp blind spot: replacing
the old per-call snap buffers makes the native path about 915 ns faster in the
review measurement. A substantial regression can consume that headroom and
still pass even the tightened 25 ns difference. This gate is not an absolute
latency bound; no new absolute req/resp limit is introduced in this follow-up.

The shared std-only fixture is `scripts/fixtures/snappy_corpus.rs`. Google
Snappy's Alice text and URL list are fetched at commit
`946606459314e55d029c85f9a8c46f8809467f0f` and checked against fixed SHA-256
values, then sampled at 4 KiB and 64 KiB. Synthetic inputs add signature-heavy
SSZ-shaped 64 KiB/2 MiB signed blocks, 256-byte votes, 46 KiB columns, varied
incompressible sizes and period-7 repetitions. Opaque signature/root bytes and
field/padding patterns are generated locally; these are not captured traffic,
consensus-spec vectors or valid signed consensus objects. The helper is a
repository benchmark fixture; the production crate has no dependency on it.

The isolated adapter benchmark keeps both readers in one executable and alternates
old/new calls in each of 400 pairs after eight warmups, then reverses their order.
Each sample batches up to 2 MiB/500 calls. It includes allocation, exact framed
reads, CRC and decode, but not the outer codec or gossip hash. These are distinct
benchmarks with distinct code generation; their ratios must not be interchanged.

## Public receive path

These measurements use snappy-asm `f6c139ab86eab559cd367b1e1ea2e1f575f23356`.
Ratios are new throughput divided by old throughput (old latency / new latency),
reported as first/second round using minima. Larger is faster.

| Bytes | Class | Req/resp ratio | Gossip ratio |
| --- | --- | --- | --- |
| 4,096 | alice29.txt | 0.800/0.744 | 0.745/0.746 |
| 65,536 | alice29.txt | 0.610/0.583 | 0.724/0.734 |
| 4,096 | urls.10K | 1.156/1.186 | 0.976/0.963 |
| 65,536 | urls.10K | 0.586/0.593 | 0.756/0.757 |
| 65,536 | signed-block | 0.579/0.584 | 0.834/0.857 |
| 2,097,152 | signed-block | 0.637/0.634 | 0.743/0.745 |
| 256 | vote | 4.789/4.837 | 1.144/1.186 |
| 47,104 | column-46k | 0.593/0.618 | 0.978/0.995 |
| 80 | random | 6.232/6.535 | 0.957/0.995 |
| 4,096 | random | 1.227/1.283 | 1.003/0.982 |
| 65,536 | random | 0.589/0.607 | 0.985/0.984 |
| 2,097,152 | random | 0.698/0.700 | 0.997/1.005 |
| 65,536 | repeat7 | 0.664/0.658 | 0.850/0.822 |
| 2,097,152 | repeat7 | 0.662/0.648 | 0.837/0.827 |

## Isolated adapter

The raw-block and framed modes include their own safe-boundary validation and
allocation. The framed mode also includes Rust I/O and the proved software CRC.

| Bytes | Class | Framed ratio | Raw-block ratio |
| --- | --- | --- | --- |
| 4,096 | alice29.txt | 0.789/0.791 | 0.569/0.565 |
| 65,536 | alice29.txt | 0.600/0.606 | 0.613/0.624 |
| 4,096 | urls.10K | 1.172/1.171 | 0.916/0.899 |
| 65,536 | urls.10K | 0.589/0.584 | 0.624/0.615 |
| 65,536 | signed-block | 0.579/0.574 | 0.621/0.620 |
| 2,097,152 | signed-block | 0.624/0.626 | 0.613/0.608 |
| 256 | vote | 5.927/5.888 | 1.467/1.476 |
| 47,104 | column-46k | 0.597/0.595 | 0.836/0.820 |
| 80 | random | 7.827/7.938 | 0.935/0.954 |
| 4,096 | random | 1.248/1.254 | 0.894/0.893 |
| 65,536 | random | 0.579/0.580 | 0.960/0.964 |
| 2,097,152 | random | 0.683/0.688 | 0.976/1.006 |
| 65,536 | repeat7 | 0.647/0.647 | 0.745/0.744 |
| 2,097,152 | repeat7 | 0.641/0.642 | 0.743/0.743 |

The minimum public-path ratio is 0.579; the minimum isolated ratio is
0.565. These are measured comparisons, not a universal speed guarantee.
The real old path retains snap's hardware CRC dispatch. Native raw-block and
CRC producer acceptance use their separate documented gates. These historical
tables predate the new public receive gate described above. Compression and
the exact error-prefix guarantee remain unchanged.

## Superseded measurements

The earlier consumer at `85ca6b3`/producer `dcfb327` repeated one payload in
each class and reported minima of 0.580 (public path) and 0.523 (isolated large
payload), with an earlier 100-pair adapter run at 0.487. Producer review showed
why repeated inputs can train branch prediction and overstate performance.
Those numbers are retained as historical observations, not acceptance evidence;
the varied-input tables above supersede them. The later owner-approved gate
change is explicit above; none of the old failed measurements is removed.

## Verification results

- 500,000 framed mutations and 500,000 raw mutations agree with the pinned old
  implementation on acceptance and payload. Framed success consumption is exact;
  failure consumes no farther than the old collector. Inputs include fragmentation,
  Pending, injected I/O failure, CRC/tag/header corruption, truncation and padding.
- Unit tests cover all frame type classes, repeated identifiers, empty data, exact
  and exceeded output/compressed/block caps, all truncation positions and preserved
  I/O error kinds. The old path remains a test-only oracle, never a fallback.
- Both GCC and Clang pass Rust/native tests. The actual Cargo-linked CRC table's
  full 16 KiB matches the pinned source, is read-only, resolves through the emitted
  RIP address and needs no table/code relocation. A one-byte image mutant fails.
- Six provenance tests include authenticated ancestor checks, unlisted artifacts,
  altered native bytes and a rehashed manifest that still disagrees with upstream.
- All five new Kani harnesses pass: header classification, nonwrapping accounting
  and completeness of all three native-result validators. Kani does not execute
  native assembly. The moved/expanded inventory has 54 harnesses in nine crates.
- After the allocation follow-up, safe-boundary line coverage is 95.52%
  (213/223); all four modules exceed 80% (frame.rs: 91.94%),
  with no exclusions. The unchanged workspace gate and separate producer-ancestry
  jobs remain independent; unmerged producer pins deliberately fail ancestry.

Producer machine proofs and audits are pinned by the vendor manifest; they do
not prove the Rust frame state machine. Independent review of `2632b58` found
the allocation-timing issue below; re-review of `61adc95` found the fixes
mergeable. The subsequent incremental-body and gate changes have not yet
received an independent review.
Pi `implementation_done` is unavailable in this worker, so the panel was skipped
and no panel approval is claimed.

## Review follow-up: stalled peers and allocation timing

The review of `2632b58` found a resource regression: an identifier-only peer
caused the entire declared output to be allocated and zeroed. The new allocator
test first failed with a 10,485,760-byte allocation after ten input bytes.
Output now grows only after a complete, length-checked data frame arrives,
and decode/CRC verification completes before the next await. The identifier
test now records **zero heap allocation**. The skip scratch storage reuses the
body vector; `read_framed`'s future is **248 bytes**, versus 4,304 in the review.
This is the `61adc95` size; the later incremental-body reader is measured below.
The second regression test stops after one complete compressed or uncompressed
64 KiB frame and checks that allocation follows received frames, not the
10 MiB declared section.

`check-snappy-interop.py --benchmark` also runs `check-snappy-memory.py` with
identical old/new release fixtures. Each establishes **40 real loopback QUIC
connections**, sends 13 bytes (varint 136,192 plus identifier) on **100 streams
per connection**, and confirms all **4,000 writes** before sampling the receiver
RSS twenty times over two seconds. No data frame is transmitted. The local
result before the alignment repin is:

| Receiver | Idle RSS, KiB | Peak sampled RSS, KiB | Retained increase, KiB |
| --- | ---: | ---: | ---: |
| Pre-replacement `16f84f7e` | 10,836 | 28,528 | 17,692 |
| Incremental allocation fix | 10,520 | 28,100 | 17,580 |

The CI comparison permits 8 MiB of fixed allocator/runtime noise over the old
retained increase; it does not permit declared output per stalled stream.
The independent review's unmodified `2632b58` reached about 576 MiB under the
same 40-by-100 scenario. Request timeouts and stream limits are unchanged.

The expanded differential suite constructs all three copy forms directly,
including overlapping and greater-than-65,535-byte offsets, then mutates tags
and truncates them. Multi-frame checks cover up to 196,609 decoded bytes with
fragmentation, Pending, faults and truncation. Consumer CI also checks the
table/permissions/relocations in the actual release `verity` executable.
After the allocation fix (before the alignment repin), all 56 public receive
comparisons passed with minimum 0.575005. The tables above describe the earlier
revision and must not be read as measurements of the allocation fix.

At the final alignment pin `157f67e`, the same 4,000-stream check measured
27,724 KiB old RSS and 28,048 KiB new RSS (retained increases 17,256/17,172 KiB).
The six old/new beacon TCP/QUIC and lean QUIC exchanges passed. All 56 public
receive comparisons completed with minimum 0.559394; all 56 isolated raw/framed
comparisons completed with minimum 0.588637. The actual release `verity`
executable passes the full table/permission/RIP/relocation check and its one-byte
negative control. GCC and Clang crate tests, clippy and all five Kani harnesses
pass. These consumer results do not override the producer's Intel speed failures
or its marginal 9V74 measurements recorded in the producer PR.

## Additional review: partial frame bodies and compressed prefixes

Re-review of `61adc95` found that a data header still allocated and initialized
the complete body (up to 76,490 bytes). The new regression first failed with
76,490 bytes retained after just the compressed header. `read_body` now grows
and initializes in chunks of at most 8 KiB before each exact read, retaining
previously received buffer capacity and growing geometrically only when needed.
Capacity remains capped by the validated frame length. With a fresh reader,
both compressed/uncompressed headers and 1,024-byte partial bodies retain
only **8,192 bytes**. No whole-body reservation occurs at the first header.
The future is now **280 bytes**, still below the 1 KiB regression bound;
identifier-only allocation remains zero.

The A-shaped residual resource behavior is also an explicit regression: after
two zero-filled 64 KiB frames arrive in **6,180 framed bytes** (plus the outer
three-byte length varint), a declared 136,192-byte section stalls. The allocator
meter records **134,153 live requested heap bytes** (131,072 output capacity
plus 3,081 body capacity), and **199,689 cumulative requested bytes** including
reallocations. The test caps retained bytes at 131,072 + 8,192 and records both
quantities; these are per-stream heap requests, not process RSS. Validated output
is retained expanded, unlike the old compressed collector, so this amplification
is intentional and not hidden. Limiting simultaneous streams is a separate
owner-directed task; this PR does not change that limit or the timeout.

Local verification after the incremental-body change passes GCC/Clang, 500,000
framed and 500,000 raw mutations, the constructed-tag/multiple-frame cases,
all five Kani harnesses and clippy. Boundary line coverage is **95.69% (222/232)**;
the actual release executable still passes the table/permissions/relocation check.
All six old/new transport exchanges pass. The 4,000 identifier-stalled streams
measure old/new RSS **27,744 / 27,996 KiB** (retained **17,008 / 17,356 KiB**).
The revised public receive gate passes all 56 conditions: minimum large ratio
**0.564438**, maximum small added latency **-1.10 ns**. The corpus and old binary
baseline remain unchanged; these are local results, with CI reported in the PR.
