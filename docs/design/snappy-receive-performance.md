---
title: Snappy receive performance and validation
last_updated: 2026-12-31
tags:
  - snappy
  - performance
  - testing
---

# Snappy receive performance and validation

## Reproduction and scope

Measured on AMD Ryzen 9 PRO 8945HS, Linux x86-64, Rust 1.97.1, GCC 16.2.0;
Clang 21.1.8 independently passes the native/FFI checks. SSE4.2 is available:
unchanged snap 1.1.2 selects hardware CRC, while the proved producer uses its
CPU-independent slicing table. This comparison retains the real old path,
including its hardware dispatch; it is not the producer's software-only CRC gate.

```sh
python3 scripts/check-snappy-interop.py --benchmark
cargo run --locked --release -p verity-snappy-sys --example receive_bench
SNAPPY_FUZZ_CASES=500000 cargo test --locked --release -p verity-snappy-sys --test differential -- --nocapture
```

The subprocess fixture is compiled unchanged against pre-replacement Verity
`16f84f7e10fd636fef4fbb554cb819afdc24a408` and the current checkout. It first
exchanges real req/resp and gossip over TCP and QUIC, both old/new directions.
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
up to 1 MiB/100 calls, with at least one call. Minima and medians are logged.

The isolated adapter benchmark keeps both readers in one executable and alternates
old/new calls in each of 400 pairs after eight warmups, then reverses their order.
Each sample batches up to 2 MiB/500 calls. It includes allocation, exact framed
reads, CRC and decode, but not the outer codec or gossip hash. These are distinct
benchmarks with distinct code generation; their ratios must not be interchanged.

## Public receive path

Ratios are new throughput divided by old throughput (old latency / new latency),
reported as first/second round. Larger is faster. Payload generation is fixed in
`snappy_receive.rs`; random bytes use a deterministic test generator.

| Bytes | Class | Req/resp ratio | Gossip ratio |
| --- | --- | --- | --- |
| 80 | random | 9.116/9.284 | 1.013/1.000 |
| 80 | text | 9.086/9.134 | 1.008/1.001 |
| 80 | repeat7 | 7.925/7.956 | 1.002/0.965 |
| 65,536 | random | 1.933/1.853 | 0.990/0.967 |
| 65,536 | text | 1.887/1.928 | 1.010/1.014 |
| 65,536 | repeat7 | 1.217/1.245 | 0.846/0.841 |
| 2,097,152 | random | 2.768/2.719 | 0.942/0.950 |
| 2,097,152 | text | 0.586/0.580 | 1.002/1.034 |
| 2,097,152 | repeat7 | 0.641/0.656 | 0.824/0.827 |

## Isolated framed adapter

| Bytes | Class | Framed ratio | New minimum latency, first round |
| --- | --- | --- | --- |
| 0 | random | 189.921/189.049 | 0.034 microseconds |
| 80 | random | 10.882/11.016 | 0.100 microseconds |
| 65,536 | random | 0.909/0.906 | 17.627 microseconds |
| 65,536 | text | 0.564/0.564 | 18.195 microseconds |
| 65,536 | repeat1 | 1.607/1.639 | 19.793 microseconds |
| 65,536 | repeat3 | 0.718/0.715 | 46.568 microseconds |
| 65,536 | repeat7 | 0.657/0.655 | 43.727 microseconds |
| 2,097,152 | random | 0.628/0.628 | 605.950 microseconds |
| 2,097,152 | text | 0.526/0.523 | 620.066 microseconds |
| 2,097,152 | repeat1 | 1.536/1.572 | 655.532 microseconds |
| 2,097,152 | repeat3 | 0.720/0.710 | 1487.644 microseconds |
| 2,097,152 | repeat7 | 0.657/0.654 | 1407.544 microseconds |

The final public-path minimum ratio was 0.580, and the isolated large-payload
minimum was 0.523. These are measurements, not a universal speed guarantee.
An earlier 100-pair adapter run measured 0.487 for 2 MiB text; the final run uses
400 pairs and the factored body reader. Do not conceal that sensitivity or infer
that every host/workload clears one-half. Compression and the error-prefix
contract were not weakened. Large repeated text remains slower than the old
path; eliminating collection/copy overhead especially helps small sections.
No new consumer speed gate or relaxed producer gate is introduced: CI records
both comparisons, and producer CI retains its existing relative thresholds.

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
- Safe-boundary line coverage is 97.60% (203/208); all four modules exceed 80%,
  with no exclusions. The unchanged workspace gate and separate producer-ancestry
  jobs remain independent; unmerged producer pins deliberately fail ancestry.

Producer machine proofs and audits are pinned by the vendor manifest; they do
not prove the Rust frame state machine. Independent review of this consumer is
still required. Pi `implementation_done` is unavailable in this worker, so the
panel was skipped and no panel approval is claimed.
