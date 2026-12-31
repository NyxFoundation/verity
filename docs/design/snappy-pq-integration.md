---
title: Snappy integration on pq-devnet-5
last_updated: 2026-12-31
tags:
  - snappy
  - integration
  - networking
  - verification
---

# Snappy integration on pq-devnet-5

## Base and shared boundary

This port starts directly from pq-devnet-5 commit
`abdf7597eac67712b98f88bcd137b9b5def43d9b`. It does not import WOOF PRs
#95, #96, #101 or #102 and does not update libp2p (still 0.56.0), cryptographic
dependencies or the Rust toolchain version (still 1.97.1). The pinned toolchain
now requests its `llvm-tools` component: the existing leanVM dependency needs
`llvm-objcopy` even in workspace clippy, and a fresh CI runner otherwise fails
before checking this integration. No dependency or native artifact changes.

All 23 files under `crates/verity-snappy-sys` are byte-identical to Verity #104
at `08a19489aa26fc34ca6e947e07c7dac1e37f43c2`, including tests, examples, the
MIT license and producer pin `157f67e3700ba4880816dd905a7c08a25f171929`.
That pin differs from reviewed producer `f6c139a` only by entry alignment in
the distributed native artifacts. Later producer commits change measurements
and performance policy, not assembly or theorems. The complete crate can be
compared against that source commit; no branch-specific code is inside it.

Gossip payload decoding and message IDs use the native block reader; req/resp
uses the same incremental Rust frame adapter as orbit, with native length,
CRC and block decoding. Compression remains Rust. Native full context
initialization is retained. Linux GNU x86-64 and assembler/linker requirements
are documented in CONTRIBUTING; Cargo does not need Lean.

The raw length check precedes output allocation. Identifier-only stalls allocate
no output; fresh data-body stalls allocate at most 8 KiB before the next read.
Validated expanded prefixes remain live on a later stall: the shared regression
records 134,153 requested heap bytes after 6,180 bytes of two highly compressible
frames. Concurrent-stream limits are a separate task, not changed by this port.
The detailed accepted/rejected framing contracts remain in
[the shared boundary document](snappy-assembly.md).

## Waggle pieces stay on the existing Rust decoder

The pq base uses the same `wire::snappy::decompress_block` name for gossip and
Waggle pieces. Replacing that function without separating its callers would
silently migrate pieces too. This port preserves the old Rust function body as
`decompress_waggle_block`, and changes only Waggle's import to alias that name.
Its declared-length cap, snap decoder, error mapping and ObjectPieces logic
are unchanged. This is a dedicated protocol path, never a fallback after an
assembly error. No new pieces decompressor is implemented.

Recommendation for a later, separately approved change: wait for #102's
ObjectPieces boundary to settle, then replace its `check_compressed_pieces`
length inspection and `decode_pieces` call together. Keep the 23,276-byte
declared-length budget and `max_compressed_len(declared)` check before any
decompression allocation. Preserve #102's full protobuf validation and
last-pieces-field selection; overwritten fields must remain opaque. The
Snappy machine theorem covers raw decompression, not protobuf selection or
EIP-8529 budgeting. Compression stays Rust unless separately approved.

## Expected overlap with the WOOF stack

Inspection used #95 `0546c8c`, #96 `a1ff77c`, #101 `3e92ff4` and #102 `78faa89`.
This port neither merges nor rewrites those branches.

| PR | Shared files or concern | Resolution to preserve when combining |
| --- | --- | --- |
| #95 | Root Cargo.toml/lockfile, CONTRIBUTING host requirements, rust-toolchain.toml | Retain both independent sys crates; deduplicate the identical cc 1.4.4 declaration and combine host wording. Keep one LLVM tools component spelling (`llvm-tools` or `llvm-tools-preview`) in the unchanged Rust version. Do not alter third-party pins or audit exclusions. |
| #96 | p2p Cargo.toml/lockfile; Waggle import vicinity | Keep both sys dependencies and the Rust Waggle Snappy alias. Its subscription/varint adoption is outside this port. |
| #101 | p2p Cargo.toml/lockfile; Waggle changes | Preserve the Rust pieces decoder while subscription encoding changes independently. |
| #102 | The same Waggle Snappy import and ObjectPieces decode vicinity | Resolve the import explicitly: keep `decompress_waggle_block as decompress_block` until the later pieces decision. Do not replace #102's native protobuf decoder or its budget checks. |

#96, #101 and #102 include the lower WOOF PRs and inherit #95's
`rust-toolchain.toml` conflict: `llvm-tools` versus `llvm-tools-preview`.
Retain one spelling, not both, without changing the pinned Rust version.

The native namespaces and vendor directories are separate (`nyx_snappy_*`
versus `nyx_woof_*`, snappy-sys versus consensus-sys). This PR adds no WOOF
native artifact or workflow and does not touch `wire/varint.rs`.

## Validation and performance policy

The port has its own fixed old/new interop baseline, the pq base commit above.
It copies the public-API fixtures into a read-only archived old tree and builds
both without changing an existing checkout. Two fixture adjustments reflect
the unchanged pq APIs: its request-response Codec needs `async_trait`, and its
Rust `write_varint` returns unit. They affect neither the shared crate nor the
measured workload. Real beacon TCP/QUIC and lean QUIC exchanges, exact/oversized
limits, stalled-stream RSS, tag-based and multi-frame differential cases are
required, as on orbit. Existing Waggle tests must also pass on the retained Rust path.

The approved public receive gate is ratio >=0.4 for decoded inputs >=4 KiB,
and new minus old latency <=25 ns per call for smaller inputs (tightened from
50 ns after review; the producer remains at 50 ns). The measured reference and
noise allowance are in [the shared history](snappy-receive-performance.md). Both rounds
record every raw sample and verdict. This explicitly replaces the producer's
former all-size 0.5 gate, which failed on some Intel CPUs and left narrow
EPYC 9V74 margins; [the producer measurement record](https://github.com/NyxFoundation/snappy-asm/blob/feat/block-decompression-x64/docs/design/block-performance.md)
retains CPU-specific results and the old `dcfb327` negative control. Orbit
timings retained in [the shared history](snappy-receive-performance.md) are
not claimed as measurements of this pq port.

The shared crate's 5 Kani harnesses replace one framed-accounting harness,
bringing this branch to 55 harnesses in 8 crates; Rust varint harnesses stay.
Producer ancestry remains an authenticated separate CI job and deliberately
fails while the pin is unmerged. Workspace coverage and pre-existing dependency
audit findings keep their existing policy; no threshold or exclusion changes.
The PR remains draft and is not merged automatically.

## Local verification of this port

On Ryzen 9 PRO 8945HS / GCC 16.2.0 / Rust 1.97.1, crate and p2p tests pass,
including existing Waggle tests. Clang independently passes the crate tests.
The framed/raw differential suites each run 500,000 mutations, plus the direct
copy-tag and large multiple-frame cases. All 5 shared Kani harnesses pass;
safe-boundary line coverage is 95.69% (222/232), and clippy/format checks pass.
The real release `verity` executable passes the complete 16 KiB table,
read-only/RIP/no-relocation and one-byte mutation checks. Vendor bytes and
all provenance negative controls pass. Every external Cargo.lock entry is
identical to the pq base; only the local crate and p2p dependency are added.

All six old/new beacon TCP/QUIC and lean QUIC exchanges pass. With 40 real
connections and 100 identifier-stalled streams each, old/new RSS is
48,236 / 48,788 KiB (retained increases 38,632 / 39,184 KiB). These are pq's
own paired results, not the orbit numbers. The public gate passes all 56
conditions: minimum large-payload ratio 0.563491; maximum short-call addition
5.61 ns. The separate 56-row adapter diagnostic has minimum ratio 0.576540.

Independent review of orbit `61adc95` was mergeable; its incremental-body
follow-up and this pq integration have not yet received independent review.
Pi `implementation_done` is unavailable, so that panel is skipped and no panel
approval is claimed. Final CI outcomes are recorded in the PR.
