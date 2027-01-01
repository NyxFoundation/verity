---
title: WOOF assembly integration
last_updated: 2027-01-01
tags:
  - woof
  - assembly
  - ffi
  - verification-boundary
---

# WOOF assembly integration

The Linux GNU x86-64 WOOF chunk splitter, topic subscription codecs and
ObjectPieces codecs are assembled from the five vendored `.s` files by `verity-consensus-sys/build.rs`,
using the workspace's `cc` crate. Cargo does not execute Lean or regenerate assembly.
Other targets fail explicitly; rejected calls are not replaced by a Rust implementation.

The producer is [p2p-asm PR 21](https://github.com/NyxFoundation/p2p-asm/pull/21),
stacked on [PR 20](https://github.com/NyxFoundation/p2p-asm/pull/20),
[PR 19](https://github.com/NyxFoundation/p2p-asm/pull/19),
[PR 16](https://github.com/NyxFoundation/p2p-asm/pull/16) and
[PR 15](https://github.com/NyxFoundation/p2p-asm/pull/15), provisional
commit `dde8f3ff52c19c86a52733ec0fcb640b40fe097e`. The consumer remains draft
until the approved producer merge and final pin are complete.
`crates/verity-consensus-sys/vendor/UPSTREAM.json` records the exact source paths
and SHA-256 digests of all five assemblies, the ABI header and the producer
`SHA256SUMS`. CI checks exact agreement between the assembly file list and
checksum entries, rejects missing/duplicate/extra entries, and checks those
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
The two encoders now use proved SSE2 block copies; the other three assemblies
and the ABI header are unchanged from PR 20. Snappy remains Rust.

`verity-chain::beacon::woof::slices` calls the safe FFI facade. It produces
64 borrowed slices, width `ceil(length / 64)`, a short last nonempty slice,
and empty trailing slices. Empty input returns 64 empty slices. The descriptor
output is exactly 1024 bytes and the context is 32 u64 words.

The Rust baseline at `abdf7597eac67712b98f88bcd137b9b5def43d9b` agrees with
the abstract Lean splitter on valid inputs. Its unbounded `chunks` helper used
`filter_map`, which could silently discard chunks over the per-chunk limit.
It now rejects a proof above 1,048,576 bytes as a whole. ABI rejection and
inconsistent status/count/width metadata, descriptor addition overflow, and
out-of-bounds descriptors are explicit errors, propagated through
header construction, gossip validation, signing, and broadcast preparation.
The existing hash, Merkle root, and inclusion-proof code remains Rust; this
unit establishes no hash choice or proof for those operations.

The descriptor buffer is caller-owned `MaybeUninit` storage. Successful full
initialization relies on `ProofChunks.computeProofChunks_spec` and its exact
`outputPrefix` result, plus the linked assembly implementing that specification.
`ProofChunks.end_to_end` alone equates list views and does not establish descriptor
bounds: out-of-range list slicing can still yield the correct empty view. Rust
therefore uses checked addition and `proof.get(start..end)` for all 64 descriptors
before returning any slices. It does not independently check contiguity. No
unchecked slice construction remains. The encoder Vec allocations likewise
publish their length only after successful exact-written-length validation.

The [producer contract](https://github.com/NyxFoundation/p2p-asm/blob/dde8f3ff52c19c86a52733ec0fcb640b40fe097e/docs/woof-x64-contract.md)
defines rejection precedence, pointer geometry, empty descriptors, and the
caller ownership assumptions. It pins consensus-specs at
`4aa9b2e5dcb4062f6314ec48a780c80ff5673287` (2264-byte signatures, 40-byte keys),
EIP-8529 at `2d8a5963`, and waggle at `9328b68f`; the deleted `pq` branch is unused.

## Topic subscription contract and call path

`verity-p2p::beacon::waggle::accept` passes the received body through the safe
`decode_topic_subscription` FFI facade before selecting a joined topic. The
result borrows the last top-level LEN field 1 after the entire body validates.
The [producer contract](https://github.com/NyxFoundation/p2p-asm/blob/dde8f3ff52c19c86a52733ec0fcb640b40fe097e/docs/topic-subscription-x64-contract.md)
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

## ObjectPieces contract and call path

`ObjectPieces::encode` and `ObjectPieces::decode` now call the assembled codecs
through `ObjectPiecesRef`, whose fields borrow opaque input bytes. The
[fixed producer contract](https://github.com/NyxFoundation/p2p-asm/blob/dde8f3ff52c19c86a52733ec0fcb640b40fe097e/docs/object-pieces-x64-contract.md)
uses required LEN field 2 and optional LEN fields 3 and 4. The complete body is
validated before the last top-level occurrence of each field is returned.
Required-empty is valid, and absent optional values differ from present-empty.
Tags, lengths, nonminimal varints, wrong-wire known fields, group matching and
the depth-100 resource policy follow the topic decoder contract. The old Rust
LEN-only parser survives solely in the subscription differential tests.

This corrects the previous Rust receiver's rejection of valid unknown non-LEN
fields and its interpretation of every earlier pieces occurrence. Unknown
VARINT/fixed/group fields no longer terminate an otherwise valid stream; an
overwritten malformed Snappy block is opaque, while malformed protobuf anywhere
still rejects the whole message. Only the selected final pieces bytes reach
Snappy. The decoder uses 848 bytes of fixed aligned scratch and publishes three
16-byte offset/length descriptors only on success; all rejection paths preserve
the output. Rust validates the returned mask, consumed length and checked ranges.

On send, raw pieces above 23,276 bytes are rejected before compression. The
sender checks object/metadata size before compression and the complete body plus
its shortest outer prefix before output allocation. On receive, `read_frame`
checks the actual prefix-inclusive 28,211-byte budget before allocation. Both
directions check the compressed pieces length against
`max_compressed_len(declared Snappy size)` and the declared size against 23,276;
receive checks precede decompression allocation. Encoding rejection is logged
and that message is not written; subsequent valid messages can still be sent.
These are EIP-8529 bounds, not limits on generic protobuf field sizes. All Rust
varint width calculations for allocation and framing share `varint_encoded_len`.

The encoder theorem permits arbitrarily overlapping read-only input fields,
checks the complete protobuf size before accessing input, emits canonical field
order/shortest varints and preserves rejected output. The decoder's total theorem
covers malformed suffixes, missing required fields, resource rejection and every
ABI guard. End-to-end theorems connect the machine execution, executable
specification and public wire functions; a roundtrip theorem covers all encodings
below 2 GiB. Snappy compression/decompression, outer framing, Rust allocation,
SSZ validation, hashing and network behavior remain outside these machine proofs.
Receive deadlines and additional resource budgets are not changed here.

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

ObjectPieces native evidence adds 113,582 decoder comparisons per compiler,
39 ABI rejections, 34 guard-page cases and four rejected binary mutations;
113,585 official Go protobuf comparisons have only the already documented
unknown-group oversized-tag and depth-policy differences. Encoding adds 6,960
comparisons per compiler, 60 ABI cases, 20 aliased-input cases, 88 guarded
successes and 28 inaccessible-memory rejections; official Go agrees on 6,957
cases and four mutated encoders are rejected. All five entry points pin full
expected types for total correctness, end-to-end and context-preservation
theorems. Thirty deletion/weakening/vacuity controls fail and ten unchanged
controls pass. The aggregate audit covers 4,700 declarations and checks that
all 227 local x86-64/Waggle/WOOF Lean source modules are actually imported;
an orphan-source fixture and 44 injected axiom/proof-hole controls fail.
Both decoders also have concrete ABI-rejection and parser-rejection callers;
a negative control detects an empty ABI-rejection branch of `dataFrame`.
Each entry also proves a concrete caller precondition and applies its actual
`end_to_end` theorem. Replacing either decoder's data-frame definition with
`False` still passes the unchanged type checks but fails these concrete examples.
The aggregate audit is a test module, so importing the public library no longer
imports a test executable's `main`. The producer derives expected `.s` membership
from its emitter registry and rejects an extra assembly with a matching checksum.
The contract also records the independent review's two upb differences: long
nonminimal tag/LEN encodings and overflowing tenth-byte VARINT payloads.
Official Go comparisons remain the automated third-party CI oracle.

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
cargo test --locked -p verity-p2p --test waggle_subscription_wire
cargo test --locked -p verity-p2p --test waggle_object_wire
cargo test --locked -p verity-chain -p verity-node beacon::woof --lib
cargo test --locked -p verity-node --test woof_asm_network
cargo build --locked -p verity-node
```

The dedicated GitHub workflow makes `lean` and `lake` fail if invoked during
Cargo builds. Rust differential tests keep the original splitter only in test
code. Both subscription and ObjectPieces tests compare independent Rust contract parsers with the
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
then reconstructs the original typed aggregates. ObjectPieces now crosses both
assembly codecs on that path. Additional tests verify all optional presence
combinations, raw/complete/compressed size bounds, overwritten invalid Snappy,
malformed suffixes and continued stream reception after valid unknown fields. Signatures in this transport
fixture are placeholders; it does not claim cross-client or cryptographic validation.
A separate raw TCP peer injects thirteen independently constructed ObjectPieces
bodies. Valid unknown wire types, overwritten malformed Snappy, empty optionals,
incompressible maximum pieces and depth 100 deliver the exact expected fields
and the following good frame. Missing object, malformed suffixes, overflowing
LEN, depth 101, empty raw Snappy and oversized decompression declarations deliver
nothing and close the stream. This exercises the real TCP/Noise/Yamux receive
path; it does not add a production receive deadline or resource-budget policy.
The existing workspace workflow also builds, lints, and measures coverage.

The libp2p update in `pq-devnet-5` at `3c0468e6` removes the two previous
dependency advisories: cargo-deny must pass with no advisory exception. Only the
baseline workspace coverage deficit remains an accepted exception; the 80%
threshold is unchanged. Producer ancestry is an additional explicit merge dependency,
not a replacement for checksum, pinned-byte comparison or native execution.


The integration preserves #109's subscription renewal: replace and abort older
tasks, renew after 42 seconds of silence, double the wait from 500 ms to 32 s
with a factor in [1, 2), reset after a stream lasts 32 s, and stop on disconnect.
Fallible assembly subscription encoding happens before spawning the renewing
task. Accepted subscribers retain unlimited receive patience, while outgoing
ObjectPieces keep their size checks and explicit encoding-error handling.
The WOOF workflow runs the upstream TCP/QUIC `waggle_renewal` tests explicitly.
