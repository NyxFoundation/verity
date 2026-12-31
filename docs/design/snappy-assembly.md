---
title: Snappy assembly receive boundary
last_updated: 2026-12-31
tags:
  - snappy
  - verification
  - networking
---

# Snappy assembly receive boundary

## Scope and producer

`verity-snappy-sys` owns the pinned assembly, safe FFI and asynchronous framed
reader. It depends on `futures`, not on libp2p, protocol types or a Verity branch.
This pq-devnet-5 port copies the crate byte-for-byte from reviewed Verity #104
plus its incremental-body follow-up at `08a19489aa26fc34ca6e947e07c7dac1e37f43c2`.
It branches directly from `abdf7597eac67712b98f88bcd137b9b5def43d9b`, without the
WOOF PR stack or a libp2p update. Compression and Waggle pieces remain Rust;
gossip (including message IDs) and req/resp receive use this native boundary.
See [PQ integration and overlap](snappy-pq-integration.md) for the exact split.

The producer is NyxFoundation/snappy-asm at
`157f67e3700ba4880816dd905a7c08a25f171929` (PR #3, stacked on #2).
Its u24, masked CRC-32C, raw length and block routines have all-input Kraken
machine refinement, including rejection, termination, memory and SysV return.
Cargo assembles exact vendored `.s` without Lean. The manifest records source
paths and SHA-256 digests; upstream byte checks and authenticated master ancestry
checks are separate jobs. The consumer stays draft until producer ancestry is
resolved. No merge, coverage or audit threshold
change is made. The owner-approved performance gate is described below.

The pinned block decoder includes proved bounded first/last 8-/4-/2-byte tails,
direct singleton completion and baseline SSE2 literal groups. It preserves the
same all-input, exact error-prefix, memory and SysV contracts. Compared with
reviewed `f6c139a`, the only assembly delta is `.p2align 6` before each public
entry: padding and placement, with identical instruction/table bytes. Producer
CI compares GCC/Clang PIE and shared images against that exact reviewed commit.
[CI at this pin](https://github.com/NyxFoundation/snappy-asm/actions/runs/52851548300)
passes proof/audit/native checks, but its expanded multi-runner speed sampling
finds failures on Intel 6975P-C and Xeon Platinum 8573C, and less than 5%
margin on some EPYC 9V74 samples under the former all-size 0.5 gate.
8573C reaches only 0.308299 overall and 0.491788 for inputs >=4 KiB;
the [performance record](snappy-receive-performance.md) retains the CPU table.
The owner subsequently approved a 0.4 ratio for decoded inputs >=4 KiB and
50 ns added latency per call for smaller producer inputs. Verity now tightens
its public receive limit to **25 ns** for smaller inputs; the producer's
50 ns contract is unchanged. Workloads and the large-input 0.4 limit are
unchanged, and the earlier failures remain documented. Full context initialization is retained;
the partial-initialization experiment was explicitly rejected.
SSE2 is part of the x86-64 target;
there is no optional feature dispatch or Rust decompression fallback.

Only the producer's block benchmark detects the reviewed copy-loop regression:
the consumer's public-path ratio still passes when copy is reduced to one byte
at a time. Check the producer CI for the exact native artifacts before repinning;
consumer success alone is insufficient. The pinned `157f67e` artifacts pass at
producer `24d3386` under the revised policy. The performance record also explains
the short req/resp latency-difference blind spot.

## Framed reader contract

The wire reference is Google's
[framing format at 9466064](https://github.com/google/snappy/blob/946606459314e55d029c85f9a8c46f8809467f0f/framing_format.txt).
The compatibility baseline is Verity #100 at
`16f84f7e10fd636fef4fbb554cb819afdc24a408`, using `snap` 1.1.2.
This is a declared-length req/resp reader, not a reader of an EOF-terminated file.

| Input or boundary | Required behavior |
| --- | --- |
| First frame | Exactly type `ff`, length 6, body `sNaPpY`; reject missing/wrong identifier |
| Repeated identifier | Accept the same six bytes while more output is needed |
| Declared output zero | Consume exactly the ten-byte identifier; do not inspect the next byte |
| Physically empty or interrupted stream | `UnexpectedEof` from an incomplete required header/body; preserve other I/O errors |
| Type `00` | CRC plus a raw block; query length before decoding; at most 65,536 decoded bytes |
| Type `01` | CRC plus at most 65,536 uncompressed bytes |
| Types `02` through `7f` | Reject as unsupported |
| Types `80` through `fe` | Consume and ignore payload, including nonzero padding |
| Every payload length | At most 76,490 bytes, preserving the old snap buffer limit even for padding |
| CRC | Compare the masked CRC-32C of all decoded data, including empty data; reject mismatch |
| Overall limits | Caller supplies output and compressed caps; check before allocation and before reading each body |
| Protocol compressed cap | Keep `n + n/6 + 1024`, with saturating arithmetic, including every header/identifier/skipped byte |
| Output accumulation | Never exceed declared length; accept only when it is reached exactly |
| Successful stop | Immediately after the frame completing the output, before any byte of the next req/resp chunk |
| Zero-output frames | Allow while output is still needed, bounded by the cumulative compressed cap |
| Error output | Return only an error; discard the whole output allocation, including completed prefixes |
| Cancellation | The caller closes/discards the stream; resuming a partially consumed frame is unsupported |

The 76,490-byte limit is a retained implementation restriction: the generic
format permits larger compressed/skippable payloads. It is not silently lifted
in this integration. Raw gossip uses the same length/decompression entries,
retaining the caller's payload cap before allocation and rejecting trailing raw
bytes. Nonminimal headers up to five bytes remain accepted; empty raw input is
rejected, and `00` is a valid zero-length block.

## Intentional differences from the old receive path

Successful payloads and consumed bytes must be identical. Compression bytes,
protocol caps and transport behavior remain unchanged. Failure differences are:

- Validate frame header/type/size before reading a known-invalid body. The old
  collector could read that body and report its truncation first.
- Decode and verify CRC immediately per data frame. The old collector deferred
  these checks until all declared output was collected. A corrupt earlier frame
  now wins over later truncation/other errors and consumes fewer bytes.
- Errors use stable short messages owned by this crate instead of snap's detailed
  messages. Malformed data is `InvalidData`, native invariant failures are `Other`,
  allocation failure is `OutOfMemory`, and actual I/O errors retain their kind.
- The public raw length query rejects empty input; snap's query alone reports zero,
  but its actual raw decoder also rejects it, so gossip acceptance does not change.
- Grow output only after a complete data frame arrives and its decoded length
  passes both the block and remaining-output caps. Capacity requests grow
  geometrically up to the declared section length. Decode and CRC validation
  finish without an intervening await; at every suspension, retained output
  consists only of previously verified frames. An invalid frame returns an
  error and discards the allocation. The old collector deferred all output
  allocation until the entire section arrived.

Failures provide no resumable next-chunk position. Callers must discard the
stream, as existing req/resp error handling already does. No partial output is
exposed. A fragmented or pending reader is allowed; there is no buffering beyond
the exact current header/body. An identifier-only stalled peer allocates no
output. Body allocation is bounded by 76,490 bytes; skippable frames reuse that
same buffer in at-most-4,096-byte pieces, without an inline future scratch array.
Existing req/resp timeouts and concurrent-stream limits remain the caller's.

## Porting the identical crate to pq-devnet-5

The production crate has no libp2p or branch-specific dependency. Its workspace
manifest conventions and benchmark fixtures still require these explicit steps;
copying its directory alone is not sufficient:

1. Copy `crates/verity-snappy-sys` unchanged and declare `cc = "1.4.4"` plus
   `verity-snappy-sys = { path = "crates/verity-snappy-sys" }` under the target
   workspace's dependencies. Keep the existing workspace package metadata,
   `futures`, `snap` and lints; resolve and review the target lockfile.
2. Copy `scripts/fixtures/snappy_corpus.rs` at the same relative path. Both the
   crate's `receive_bench` example and the public service benchmark use this
   std-only fixture, including when Cargo compiles examples during tests.
   `scripts/check-snappy-corpus.py` fetches the two checksum-pinned files; set
   `SNAPPY_CORPUS_DIR` to its output directory when running benchmarks.
3. Apply the small `verity-p2p` dependency and `wire/snappy.rs` delegation changes.
   Retain the target branch's compression, libp2p version and protocol code.
4. Copy the Snappy provenance/image/interop/memory scripts, `snappy_speed.py`,
   `test-snappy-speed.py`, the Snappy CI workflow,
   and the `snappy_peer`, `snappy_lean_peer`, `snappy_stall`, `snappy_receive`
   public-API fixtures if reproducing the complete integration checks. The
   pre-replacement interop baseline must be a fixed commit on that target
   branch, not the orbit baseline baked into this PR's comparison script.

This port follows those steps, pins its own pre-replacement pq baseline, and
keeps its entire crate identical to the orbit source commit named above.
Waggle's existing Rust decoder has an explicit dedicated name so importing the
common gossip adapter cannot silently replace pieces decompression.

## Trust and Rust obligations

Native contexts are 256-byte, eight-aligned local values. Rust borrows establish
input/output/context disjointness and live, nonwrapping spans. Output is initialized
before native writes, and no pointer is retained. The CRC table is private read-only
assembly data, disjoint from Rust allocations and stacks; the linker must retain
the producer's table bytes at its RIP-relative address. Producer CI checks linked
C and Rust images; consumer CI checks the actual linked Rust image as well.

The machine proofs do not prove this Rust frame state machine, allocator, I/O,
FFI declarations, assembler/linker/loader or protocol specification. Rust owns
these obligations explicitly. Pure checks receive Kani harnesses; native calls
are never replaced by a Rust fallback or claimed to execute inside Kani. The old
Rust framed reader is retained only as a test/benchmark oracle with its base pin.

## Validation and delivery

Use deterministic mutation fuzzing against the old raw/framed path, including
fragmentation, Pending and I/O failures. Check successful consumption, sentinel
bytes, all type classes, exact/exceeded caps, CRC failures, 65,536-byte blocks,
invalid block tags and every truncation. Run real TCP/QUIC req/resp and gossip,
and both directions with the pinned pre-replacement service. Compare the entire
receive path (allocation, framing, CRC and decode included) before/after on the
same workloads and host; report latency separately for small messages.

Coverage stays at the existing 80% floor with no exclusions; producer ancestry
can fail independently while the producer stack is unmerged. Consensus-spec
vectors are not added. Independent review is assigned separately.

The [receive performance and validation record](snappy-receive-performance.md)
includes reproducible old/new service exchanges, complete receive-path timings,
the isolated adapter comparison, and observed performance regressions.
