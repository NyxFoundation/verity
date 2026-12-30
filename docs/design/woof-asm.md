---
title: WOOF assembly integration
last_updated: 2026-12-30
tags:
  - woof
  - assembly
  - ffi
  - verification-boundary
---

# WOOF assembly integration

The Linux GNU x86-64 WOOF chunk splitter and topic subscription encoder/decoder are
assembled from the three vendored `.s` files by `verity-consensus-sys/build.rs`,
using the workspace's `cc` crate. Cargo does not execute Lean or regenerate assembly.
Other targets fail explicitly; rejected calls are not replaced by a Rust implementation.

The producer is [p2p-asm PR 19](https://github.com/NyxFoundation/p2p-asm/pull/19),
stacked on [PR 16](https://github.com/NyxFoundation/p2p-asm/pull/16) and
[PR 15](https://github.com/NyxFoundation/p2p-asm/pull/15), provisional
commit `1ed35a94a1b24b3119b110306f8710a2eee8499f`. The consumer remains draft
until the approved producer merge and final pin are complete.
`crates/verity-consensus-sys/vendor/UPSTREAM.json` records the exact source paths
and SHA-256 digests of all three assemblies and the ABI header. CI checks those
digests and compares the files with that immutable producer commit. A separate
`producer-ancestry` job requires the exact pin to be an ancestor of producer
`master`; its failure while the producer is unmerged does not suppress tests.
CI supplies `GITHUB_TOKEN` to authenticate the ancestry API request.

## Contract and call path

`Waggle::open` now sends the output of the safe assembly topic encoder. Its
required field 1 remains present for an empty topic, and nonempty payload bytes
are copied unchanged after the shortest protobuf length varint. The generic
encoder enforces a complete body below 2 GiB; the largest topic is 2,147,483,641
bytes. `topic_subscription_encoded_len` checks that bound before allocation.
Verity additionally checks its existing operational subscription budget of
28,211 bytes, including the outer stream prefix, before allocation. This is
not a Waggle topic-length requirement. A topic of 28,204 bytes fits exactly;
one additional byte is rejected. Encoding failure stops the handshake and is
logged; no Rust encoding substitutes for the assembly.

The producer's `TopicEncoding.encodeTopicSubscription_spec` proves termination,
exact wire bytes, result words, input preservation, rejected-output preservation
and SysV frame preservation. `end_to_end` also connects the executable encoding,
public wire specification and subscription decoder roundtrip. Allocation, the
Rust adapter, outer framing and application names remain outside that theorem.
The first two assemblies are byte-identical to the previous pin; the ABI header
adds the encoder declaration. ObjectPieces and Snappy are unchanged in this PR.

`verity-chain::beacon::woof::slices` calls the safe FFI facade. It produces
64 borrowed slices, width `ceil(length / 64)`, a short last nonempty slice,
and empty trailing slices. Empty input returns 64 empty slices. The descriptor
output is exactly 1024 bytes and the context is 32 u64 words.

The Rust baseline at `abdf7597eac67712b98f88bcd137b9b5def43d9b` agrees with
the abstract Lean splitter on valid inputs. Its unbounded `chunks` helper used
`filter_map`, which could silently discard chunks over the per-chunk limit.
It now rejects a proof above 1,048,576 bytes as a whole. ABI rejection and
inconsistent descriptor results are also explicit errors, propagated through
header construction, gossip validation, signing, and broadcast preparation.
The existing hash, Merkle root, and inclusion-proof code remains Rust; this
unit establishes no hash choice or proof for those operations.

The [producer contract](https://github.com/NyxFoundation/p2p-asm/blob/70e867c56538fb5d4253ca5f666c04804a34a196/docs/woof-x64-contract.md)
defines rejection precedence, pointer geometry, empty descriptors, and the
caller ownership assumptions. It pins consensus-specs at
`4aa9b2e5dcb4062f6314ec48a780c80ff5673287` (2264-byte signatures, 40-byte keys),
EIP-8529 at `2d8a5963`, and waggle at `9328b68f`; the deleted `pq` branch is unused.

## Topic subscription contract and call path

`verity-p2p::beacon::waggle::accept` passes the received body through the safe
`decode_topic_subscription` FFI facade before selecting a joined topic. The
result borrows the last top-level LEN field 1 after the entire body validates.
The [producer contract](https://github.com/NyxFoundation/p2p-asm/blob/70e867c56538fb5d4253ca5f666c04804a34a196/docs/topic-subscription-x64-contract.md)
derives these corrections from pinned Waggle and protobuf, independently of
both previous implementations:

| Case | Previous Rust | Previous Lean | Corrected contract |
| --- | --- | --- | --- |
| Unknown fields | LEN only | Rejected | Validate and skip every valid wire type |
| Duplicate topic | First value | Rejected | Last top-level LEN field 1 |
| Integer widths | u64 everywhere | uint32 everywhere | uint32 tags, int31 lengths, uint64 payloads |

Bounded nonminimal varints and empty opaque topics are accepted. Field 1 with
another valid wire type is skipped as unknown. Missing topics, overflow,
truncation, invalid tags and malformed suffixes are explicit errors. Groups
must close with the matching field number. Depth 100 is a local resource
policy, not a protobuf validity rule; exceeding it has its own error.

The facade supplies a fixed 816-byte scratch and a 16-byte output descriptor,
with the same 32-word context ABI as chunk splitting. Only success publishes
the descriptor; every rejection preserves output. Scratch may change on a
wire rejection. Rust checks status/result agreement and slice bounds, and
returns an explicit error without a parser fallback. All unsafe code stays in
`verity-consensus-sys/src/ffi.rs`.

There is no generic topic-length cap. Before allocation, `read_frame` enforces
28,211 bytes including the actual length prefix, even when it is nonminimal.
For subscriptions this is Verity's operational policy, not a Waggle topic
limit; for ObjectPieces the framing-inclusive budget comes from EIP-8529.
The framing correction is a separate commit. After decoding, the existing
joined-topic check rejects empty, malformed, unjoined and other-fork names.
Silver's boundary-input behavior has not been measured.

## Proven and trusted parts

The producer's Kraken procedure theorem proves results, termination, modeled
SysV preservation, and frame preservation for accepted and rejected calls.
Its byte-level refinement yields the abstract Lean chunks; its axiom audit
allows only Lean's standard `propext`, `Classical.choice`, and `Quot.sound`.
The [producer CI](https://github.com/NyxFoundation/p2p-asm/actions/runs/52587527380)
checks proofs, deterministic generation, GCC/Clang native execution, all
1,048,577 accepted chunk lengths, 5007 chunk Lean vectors, and ABI/error cases.
The decoder theorem connects its unfuelled parser, executable specification,
public wire decoder and actual machine result. All accepted/rejected paths
terminate and preserve modeled SysV state and the memory frame, including
output preservation on rejection. The audit checks 1,503 declarations with
private declarations/definitions/instances included; 16 injected holes fail.
For the decoder, GCC and Clang each pass 109,733 differential cases, 39 ABI
rejections and 34 guard-page cases; four corrupted binaries are rejected.
The audited roundtrip theorem covers every topic whose full encoding fits the
protobuf size limit. A further 129,736 cases compare native/Lean results with
ordinary official Go protobuf v1.36.12: topic bytes agree on all 11,120 jointly
accepted cases. Go's acceptance of some oversized tags inside unknown groups
and its larger group-depth budget are counted as explicit known differences;
unrelated disagreements fail. The legacy RV64 decoder retains its old policy
and does not match the current Lean subscription specification.

The topic encoder's local evidence adds 4,876 comparisons per native compiler,
including actual copies across the 2^21 varint boundary, 44 ABI/boundary cases,
11 guarded successes and two inaccessible-buffer rejections. Official Go
protobuf agrees on all 4,873 compared encodings. Three corrupted encoders are
detected. Its audit covers 1,109 imported/new declarations and the combined
three-entry audit suite rejects 24 injected holes. The maximum body boundary is
proved and exercised through guards without a native 2-GiB allocation; Silver
boundary behavior is unmeasured. The encoder evidence is also green in
[producer CI](https://github.com/NyxFoundation/p2p-asm/actions/runs/52773249292/job/163343126303).

The Lean kernel, pinned Kraken instruction semantics and layout assumptions,
printer, assembler, linker, hardware, and Rust FFI implementation remain trusted
at their respective boundaries. OS mapping and ownership are caller obligations.
The FFI module uses separate live context/output allocations, checks return
metadata, and creates views with checked slice indexing. It neither retains
pointers nor exposes a public unsafe call.

## Consumer validation

```sh
python3 scripts/test-woof-vendor.py
python3 scripts/check-woof-vendor.py --upstream
python3 scripts/check-woof-vendor.py --ancestry
cargo test --locked -p verity-consensus-sys
cargo test --locked -p verity-p2p --lib
cargo test --locked -p verity-chain -p verity-node beacon::woof --lib
cargo test --locked -p verity-node --test woof_asm_network
cargo build --locked -p verity-node
```

The dedicated GitHub workflow makes `lean` and `lake` fail if invoked during
Cargo builds. Rust differential tests keep the original splitter only in test
code. Subscription tests compare an independent Rust contract parser with the
assembled symbol for 196,608 exhaustive two-byte/body-prefix/body-suffix cases
and 60,000 seeded/truncated/mutated cases, plus directed boundaries. Tests
against the original Rust parser show agreement on the shared valid domain
and the three intentional specification corrections. Application tests reject
empty and invalid names after successful generic decoding. Frame tests cover
the exact cap, one extra byte before body reads, nonminimal prefixes and the
largest structural PQ ObjectPieces with incompressible chunk data.
WOOF tests exercise chunk construction, branch verification, reconstruction,
and the node's dissemination logic through the actual assembled symbol.
The network integration test starts two real TCP services, subscribes through
the assembly encoder and decoder, and exchanges all
64 chunks in both directions for empty, 65-byte, and maximum-size proofs,
then reconstructs the original typed aggregates. Signatures in this transport
fixture are placeholders; it does not claim cross-client or cryptographic validation.
The existing workspace workflow also builds, lints, and measures coverage.

The existing two dependency advisories and baseline workspace coverage deficit
remain accepted exceptions for this unit. Their policies and the 80% threshold
are unchanged. Producer ancestry is an additional explicit merge dependency,
not a replacement for checksum, pinned-byte comparison or native execution.
