---
title: Orbit p2p assembly migration
last_updated: 2026-12-31
tags:
  - networking
  - assembly
  - formal-verification
  - orbit
---

# Orbit p2p assembly migration

The owner selected `orb-devnet-1` for the non-PQ p2p-asm integration. WOOF,
Waggle and `pq-devnet-5` are outside this change. The recommendation is to
replace wire leaves first, retaining the existing Rust networking runtime
until each larger protocol has its own implementation and refinement proof.
This document records a code inspection, not a claim that the family already
provides a drop-in replacement for rust-libp2p.

## Reproducible baselines

| Repository / branch | Inspected commit |
| --- | --- |
| Verity `orb-devnet-1` | `ea4a3b72bb5a5f93a458f156935a8a557e2d615c` |
| p2p-asm `master` | `4a9a3af04e957fbc1027ce0f543056e350fac2b6` |
| p2p-asm PR #16, implementation base | `70e867c56538fb5d4253ca5f666c04804a34a196` |
| codec-asm, resolved family dependency | `60bbd9a3fc2943774c654fd00e481e5b284c2387` |
| crypto-asm, resolved family dependency | `cd525d8fc678929393c6e09daa757f7d73d785ee` |
| quic-asm, resolved family dependency | `4703e430ec84b53b88e2485581d1fae4eb76f63f` |
| goldilocks-asm, sole architecture reference | `bc925c1a35a77a0c6babf1a7dde0df4e81d3f900` |
| Kraken semantics / printer | `58b530af382b0739e72531ff0a153f284b792873` |
| Verity PR #95, vendor/build reference | `74e0dea24c1fdca1bfa0f7226dbb6b30faa54598` |

PRs [p2p-asm #15](https://github.com/NyxFoundation/p2p-asm/pull/15),
[#16](https://github.com/NyxFoundation/p2p-asm/pull/16),
[Verity #95](https://github.com/NyxFoundation/verity/pull/95) and
[#97](https://github.com/NyxFoundation/verity/pull/97) were open at inspection.
The p2p-asm implementation PR stacks on `feat/woof-topic-subscription-x64`;
the Verity PR targets `orb-devnet-1`. Neither shared branch is pushed or merged.
PR #97 separately upgrades libp2p 0.56 to 0.57 and discovery dependencies;
the first leaf does not vendor or fork libp2p. After #97 merged, this consumer
branch incorporated `orb-devnet-1@334d2cec` (libp2p 0.57, discv5 0.12 and ENR
0.14) and repeats dependency, native and live TCP/QUIC validation. The original
inspection and initial evidence below are retained as historical baselines.

## What Verity actually executes

The authoritative entry points are `crates/verity-p2p/src/{behaviour,service}.rs`,
`src/beacon/{behaviour,service,messages}.rs`, and
`crates/verity-node/src/beacon/{discovery,enr}.rs`.

| Function | Lean network | Beacon / Orbit network |
| --- | --- | --- |
| Gossip | Anonymous gossipsub, application topics, Snappy block payloads | Anonymous gossipsub, application validation before forwarding, block/attestation/envelope/column topics |
| Request / response | Status, blocks by root, blocks by range | Status v2, Goodbye v1, Ping v1, metadata v3/v4, blocks v2, payload envelopes v1, data columns v1; range and root variants |
| Identify | `leanconsensus`; enables interoperability | `eth2/1.0.0`; consumes the remote agent string |
| Transport | UDP QUIC v1; implicit TLS and stream multiplexing | TCP with Noise and yamux, plus UDP QUIC v1 with TLS |
| Discovery | Configured static addresses | discv5 discovery, ENR secp256k1 identity, fork filtering, advertised TCP/QUIC addresses |
| Stream negotiation | libp2p multistream-select | libp2p multistream-select |
| Framing | u64 LEB128 length prefix, framed Snappy, SSZ request/response containers | Same common varint/Snappy helpers; response code and fork context |
| Identity / hashes | libp2p keys and PeerId; SHA-256 gossip ID | Same, plus ENR identity |
| Runtime | Tokio, futures, libp2p swarm and connection handlers, bounded command/event channels | Same; node drives discovery, sync and peer policies |

Beacon's Ping is an Ethereum req/resp protocol. Neither composed behaviour
instantiates libp2p's `/ipfs/ping/1.0.0` behaviour. The latter exists in
quic-asm and is not a replacement for beacon Ping. There are no active
Kademlia, mDNS, relay or WOOF/Waggle behaviours in these entry points.
The inspected base has no p2p-asm Cargo dependency or vendored p2p assembly.

## Existing family assets and proof limits

Paths below are relative to each pinned repository. Proof means a theorem
about the implementation named, not the presence of a specification or a
passing differential test. RV64 theorems do not establish x86-64 correctness.

| Feature | Specification | RV64 implementation | Existing proof boundary / x86-64 gap |
| --- | --- | --- | --- |
| u64 LEB128 / protobuf uint64 | codec-asm `lean/CodecAsm/Spec/Codec/ProtobufVarint.lean` | `asm/rv64/CodecAsm/Asm/Codec/ProtobufVarint.lean` | `Refinement/AsmProtobuf/{Contract,ReadContract}.lean` proves total machine correspondence, ABI, memory and bounds. PR #16 contains an internal x86-64 decoder proof; no independent public non-PQ leaf yet. |
| Multiformats / QUIC varints | codec-asm `Spec/Codec/{UnsignedVarint,QuicVarint}.lean` | Corresponding `Asm/Codec` leaves | Full RV64 leaf contracts in `Refinement/AsmCodec`. Multiformats is canonical **63-bit**, QUIC is **62-bit**; neither matches Verity's u64 req/resp prefix. |
| Snappy | codec-asm `Spec/Snappy` | `Asm/Snappy` block encoder/decoder | Differential tests; full machine refinement deferred. Framed Snappy CRC and stream behaviour still need separate contracts. |
| Gossipsub RPC and mesh | No non-PQ gossipsub spec found in the pinned family | None | Waggle subscription code is a different protocol. Protobuf helpers can be reused, but RPC schemas, limits, cache, scoring, GRAFT/PRUNE and heartbeat semantics need new work. |
| Ethereum req/resp | Primitive codecs only | Primitive codecs only | No Ethereum protocol/session implementation; SSZ, response framing, negotiation, deadlines and chunk lifetime are Rust-owned. |
| Identify | crypto-asm public-key / PeerId codec specs | Codec leaves | Not the identify protocol, protobuf identify message or libp2p behaviour. New RPC and lifecycle work is needed. |
| Beacon Ping / discv5 / ENR | No matching protocol specs found | None | `/ipfs/ping` cannot substitute; discv5 handshake, routing and ENR require separate specifications and proofs. |
| TCP / Noise / yamux | No matching protocol specs found | None | TCP socket I/O remains host work; Noise transcript and yamux flow control require independent units. |
| Multistream and libp2p Ping | quic-asm `Spec/{Multistream,Ping}` | `Asm/{Multistream,Ping}` | State/invariant and leaf lemmas, native tests; not a proven live connection integration. |
| QUIC wire / recovery / streams | quic-asm `Spec/{Quic,Stream}` | `Asm/{Quic,Stream}` | Parser bounds, permissions, recovery arithmetic and stream invariants; selected leaf correspondence, not universal end-to-end transport refinement. |
| TLS and QUIC connection | quic-asm `Spec/{Tls,Connection}` including `Connection/{Conn,Tls}` | TLS codecs, schedule, packet protection leaves; no complete proven ASM connection runtime | Executable connection/loopback model exists. Whole-machine refinement, scheduler/resources, live interoperability and long-lived recovery remain separate work. |
| Hash / AEAD / curves / identity | crypto-asm `Spec/{Crypto,Identity}` | SHA, HMAC/HKDF, AES/GCM, curves, DER, certificates and PeerId leaves | DER has complete parser/header leaf proofs; most cryptography has arithmetic/construction lemmas and native tests, not complete machine correctness plus constant-time guarantees. No wholesale replacement is justified. |

The table was checked against the source trees, including the family
`Refinement` and `asm/rv64` directories. Historic status documents contain
older paths and narrower milestones; their headings alone are not evidence.

## Units, sequence and remaining Rust

Sizes are engineering estimates in focused person-days, including proofs,
tests and integration, not delivery commitments. Large state machines need
a separate design and acceptance boundary before a reliable estimate.

| Order | Deliverable and integration seam | Size / confidence | Rust retained |
| --- | --- | --- | --- |
| 1 | Public x86-64 u64 varint decoder; replace common slice/async decode | Small, 1–3 days / high, existing specification and internal proof | Async byte collection, write-varint, payload limits, all protocol/runtime code |
| 2 | Varint encoding, framed length/CRC and Snappy block leaves | Several units, 3–10 days each / medium | SSZ types, stream I/O, allocation, timeout handling |
| 3 | Gossipsub RPC decode/encode with borrowed descriptors and bounded resources | Several units, 1–3 weeks / medium | Mesh, scoring, cache, heartbeats, subscription policy and handler scheduling |
| 4 | Identify and Ethereum req/resp wire codecs, then explicit protocol transitions | Several units, 1–3 weeks per protocol group / medium | Rust behaviours and transport adapters until their replacements are proven |
| 5 | Gossipsub control/mesh transitions with explicit clocks, randomness and queues | Large, estimate after contract / low | Initially Rust scheduling, sockets, entropy and resource ownership |
| 6 | QUIC/TLS or TCP/Noise/yamux and discv5 migration | Separate multi-month programmes / low | Established transport/crypto/discovery libraries until each full boundary is proved and interoperable |

Gossipsub decoding is private inside upstream libp2p. Replacing it requires
an upstream seam or a deliberately maintained fork/patch; merely parsing a
second copy in Verity would not replace that path. Resolve this at unit 3,
after PR #97 settles the dependency version and changed RPC resource limits.
No current proof supports promising a quick full assembly stack conversion.
Cryptographic work must specify functional correctness, constant-time and
key/memory lifetime separately; protocol work must specify failures, timer
fairness, congestion, cancellation and resource bounds.

## Migration boundary decision

| Boundary | Result / trade-off |
| --- | --- |
| **Recommended: proven leaves, then protocol transitions** | Real replacement in production call paths with small proofs and native tests. Rust owns I/O and unported semantics explicitly. |
| Replace a whole behaviour first | Fewer mixed boundaries, but no existing gossipsub/identify implementation to port; requires a new behavioural specification and integration seam before useful delivery. |
| Replace the whole transport first | Potentially broad coverage, but incomplete crypto/connection proofs and absent Noise/yamux/discv5 make this unsuitable for the first deliverable. |

Unit 1 is required under every boundary: the deployed req/resp format uses
u64 varints regardless of who eventually owns the transport or behaviour.
It avoids choosing a libp2p fork, mesh policy or crypto proof boundary.
It is selected instead of the illustrative gossipsub RPC reader because it
has an actual replaceable public Verity call site and an existing exact spec.

## Unit 1 contract and acceptance

Use `CodecAsm.Spec.Codec.ProtobufVarint.decode`: at most ten bytes, accept
nonminimal bounded encodings, allow only 0 or 1 in byte ten, stop at the
first terminating byte, ignore the suffix. Preserve `UnexpectedEof` versus
`InvalidData` in Verity. Read only available bytes; do not allocate from an
untrusted decoded length. Existing req/resp payload caps remain authoritative.

The goldilocks-asm structure is executable spec → Kraken `Program` → total
procedure proof → deterministic `.s` → native differential test. Reuse #16's
generic arithmetic/machine techniques without importing WOOF/Waggle into the
non-PQ decoder. The public ABI, success/error outputs, caller ownership,
SysV preservation and trust boundary must be explicit. No `sorry`, custom
axioms, runtime fallback or unverified alternate backend is permitted.

Acceptance requires Lean kernel checking and a declaration-wide axiom audit
with negative controls; reproducible emission and checksums; GCC/Clang native
differential tests including malformed/overflow/truncated inputs, guard pages
and SysV preservation; a pinned vendor manifest and `cc` build derived from
PR #95; Cargo builds without Lean; FFI coverage; and real two-node exchanges
over the existing TCP and QUIC paths. Run the same checks in GitHub CI.
Keep the existing coverage/audit thresholds and exclusions. Do not add
consensus-spec vector archives to CI. Report baseline failures separately.

The first consumer target is Linux GNU x86-64, the platform supported by
the proven producer machinery. Other targets must fail explicitly while
their implementations remain absent. After the encoder unit, Rust runtime,
framing reads, Snappy, SSZ, libp2p/discv5, crypto, sync and consensus remain Rust.
The PR must not describe these remaining components as verified assembly.

## First implementation and evidence

The producer is [p2p-asm PR #17](https://github.com/NyxFoundation/p2p-asm/pull/17),
commit `fe70c345cb5ceed4a1d8de69d11c3f933d74fc40`, stacked on PR #16.
`verity-p2p-sys` vendors only its non-PQ decoder and C header. The manifest
pins their source paths and hashes, and `scripts/check-p2p-vendor.py --upstream`
compares them against the exact public commit. The build/verification pattern
comes from PR #95; its WOOF code is not imported. The existing leanVM build's
`llvm-tools-preview` requirement is also carried over for clean CI/Docker builds.

The public symbol `nyx_p2p_v1_decode_varint` uses a 32-word context. Words
10/11 are the input pointer/length; words 10/11/12 return status/value/count.
The symbol versions the ABI; no WOOF header or scratch fields are interpreted.
Every other context word and every input byte is preserved. Rust owns pointer
validity and lifetime. Unsupported targets fail in `build.rs` without fallback.

The shared async reader now collects at most ten bytes and invokes this
decoder. The slice decoder is re-exported from the FFI crate, with no Rust
production decoder left. The old decoder survives only as a differential
test oracle. Kani's decoder harnesses are replaced by the producer's total
machine theorem; after review of the first unit, the Rust encoder retained
Kani bound/termination-byte and
full-u64 value-readback harnesses. The latter decodes mathematically inside
the harness to verify the production Rust encoder without executing FFI.
Kani and Miri cannot execute native assembly, and no alternate
implementation is supplied to make those tools appear to cover the FFI.

Local evidence at the initial producer/consumer implementation:

| Check | Result |
| --- | --- |
| Producer proof | `decodeVarint_spec`, exact result bounds and context preservation pass; 408 declarations audited with only Lean's three standard axioms |
| Audit regression | All eight negative controls rejected |
| Native differential | GCC and Clang each pass 133,419 cases, with full context/input/ABI checks |
| Memory and binary regression | Each compiler passes 44 guard-page cases; three corrupted decoders rejected |
| Producer regression | Existing WOOF proof targets and `lake test` pass |
| Consumer tests | 55 p2p unit tests, four FFI tests and real TCP/QUIC service tests pass; optional fixture harnesses without fixture data are not counted as vector evidence |
| FFI coverage | 100% lines (30/30) and regions (49/49), using the unchanged 80% threshold |
| Formatting / Clippy | Changed crates, all targets/features, and changed-file pre-commit checks pass |
| Dependency audit | Head and a pristine archive of `ea4a3b72` both produce the same 10 advisory and four yanked-package errors; bans/licenses/sources pass |

The initial leaf's dependency lock diff added only the FFI crate and its edge
to the already locked `cc`. The subsequent base merge includes the dependency
updates from #97; the consumer adds no further dependency-version changes.
No advisory exclusions or coverage policies are changed here. The initial
dependency failures in the table above are historical; current results are
recorded against the updated head on the PR.
GitHub CI repeats the producer proof/native checks and consumer vendor,
Lean-free build, FFI coverage and live network tests. CI results are recorded
on the PRs; local results alone do not establish remote CI success.

Pi `implementation_done` is not exposed in this session, so no panel reviewer
started. The initial diff has no independent panel approval. This limitation
and any later review findings must be reported separately from test success.

Independent review of #17/#99 found no blocking, critical or high-severity
issue. The medium encoder-proof gap was addressed in #99 by restoring full-u64
Kani readback; harness names/counts and host build requirements were corrected.
`CONTRIBUTING.md` documents Linux GNU x86-64 and amd64 Docker selection.
The separate `producer-ancestry` CI job uses `GITHUB_TOKEN` and requires the
exact pinned producer commit to be an ancestor of p2p-asm master, independently
of artifact comparison and consumer tests. It intentionally fails while the
producer stack is unmerged, so #99 remains draft. Merge commits must preserve
the pin, or a new pin must receive producer validation before publication.

## Second implementation: u64 varint encoding

The owner selected integer writing, then frame length/CRC, then Snappy.
The encoder producer is [p2p-asm PR #18](https://github.com/NyxFoundation/p2p-asm/pull/18),
commit `348a46ccd65e8f9c8113d1f89df7f54d0b882027`, stacked on #17.
The [consumer PR #100](https://github.com/NyxFoundation/verity/pull/100)
stacks on Verity #99 and vendors both leaves and the header
from that exact commit. Goldilocks-asm remains the only architecture reference.
`nyx_p2p_v1_encode_varint` accepts any u64 in context word 10 and a ten-byte
writable output pointer in word 11. It returns status zero, count 1–10 and
reserved zero in words 10–12; other context words and the unused output tail
are preserved. The ABI is documented in the producer encoder contract.

`verity_p2p_sys::encode_varint` takes an exclusive fixed-size output array.
It checks status, count and encoding shape before returning the length.
`wire::write_varint` appends that prefix and propagates contract errors
through the existing request/response `io::Result` path. It computes no
varint digits in production. Allocation, async I/O and payload limits stay
in Rust. The original Rust encoder survives only under `#[cfg(test)]`,
providing an independent differential oracle for all u16 values, every u64
bit boundary and 40,000 seeded random values spread across all bit widths. Tests also cross-check the
native decoder and unchanged output tail. There is no runtime fallback.

The former `every_encoded_value_is_bounded` and
`every_encoded_value_decodes_back` Kani harnesses are removed because their
production implementation is now native assembly. Bounds and shortest length
move to `encode_total`/`encode_minimal`; mathematical readback moves to
`encode_value`, which recovers the input through the existing generic base-128
decoder and preserves an arbitrary suffix. `Encode.encodeVarint_spec` proves
that the machine writes exactly these specification bytes. The additional
`native_specs_round_trip` theorem connects those bytes to the production
`ProtobufVarint.decode` specification, recovering the original u64 and exact
count before any suffix. Each direction has its own machine refinement; a
single combined machine-state round-trip theorem is not claimed.
These proofs cover all u64 values,
exact bytes and length, termination, shortest encoding and value recovery,
with separate machine memory/SysV obligations. No symbolic Rust substitute
is used to imply that Kani checked native code. The separate
`every_canonical_encoding_is_accepted` Kani harness proves that the real Rust
validator accepts every canonical u64 encoding, with arbitrary unused bytes.
The inventory is 50 harnesses across eight crates. No exclusions or thresholds
were changed. Both #99 and #100 are draft pending producer ancestry and the
required producer/consumer merge order.

The producer audits 637 declarations against only Lean's three standard
axioms and rejects all 24 audit/kernel negative controls. The audit independently states
the complete decoder and encoder machine theorem types and rejects deleted
or weakened contracts. It applies both final theorems to concrete nonempty
calls with constructed memory, register and layout states; negative controls
recompile those witnesses against emptied call/frame predicates. The expected
assembly inventory comes from the shared emitter entrypoint registry, which
equals the list of independently typed certificates for those exact Programs.
Unproved entries, unregistered assembly sources and a false theorem inserted
with kernel checking disabled are rejected. Lean's `leanchecker` replays the
complete built non-PQ graph, imported codec helpers and audit applications.
This audit-only pin update leaves both assembly files
and the public header byte-for-byte unchanged. GCC and Clang each pass
103,725 encoder differential cases and 392 guard-page cases, including
ABI/context/tail checks; five intentionally corrupted encoders are rejected.
The decoder regression and `lake test` also pass. Consumer CI verifies
the pinned upstream bytes, builds with deliberately failing Lean executables
on PATH, runs FFI/codec tests and live TCP/QUIC services, and retains the
80% FFI line coverage gate. No consensus-spec vectors are added.

After merging `orb-devnet-1` at `334d2cec` (libp2p 0.57), local consumer
validation passes 62 p2p unit tests, seven FFI tests and ten live TCP/QUIC
service and gossipsub-limit tests. FFI coverage is 100% of 66 lines and 98 regions;
formatting, Clippy for all targets/features in both changed crates, and
changed-file pre-commit checks pass. The previously established workspace
coverage failure remains separate from these checks (64.21% against the
unchanged 80% gate at consumer commit `820a224`). Dependency audit now passes
with the updated base. Producer ancestry remains intentionally red while the
producer stack is unmerged.

## Boundaries for the next frame and Snappy units

The current `wire/snappy.rs` reads a one-byte frame type and a three-byte
little-endian length. Data frames carry a four-byte masked CRC-32C over
the **uncompressed** block. `snap` 1.1.2 owns CRC calculation/verification
inside its private framing implementation; it exposes no checksum hook.
Consequently, replacing CRC requires a Rust framing adapter around its raw
block API, not merely calling a new checksum beside `FrameDecoder`.

The recommended next proof boundary is pure u24 length reading/writing and
masked CRC-32C leaves, with exact reads/writes, totality and memory/SysV
refinement at the encoder's level. Rust would retain frame iteration,
allocation, stream identifiers, type classification, compressed/output caps
and exact stopping before the next req/resp chunk. The adapter must preserve
skippable chunks, CRC errors, empty streams and the 65,536-byte data-block
limit. This unit needs an explicit adapter acceptance contract; a checksum
leaf alone does not prove the framing state machine.

The pinned codec-asm RV64 Snappy encoder emits one literal, while its decoder
handles literals and all copy forms, including overlapping copies. Its native
comparison tests are not a machine refinement proof. Before replacing raw
Snappy, choose the assurance scope explicitly: total decoder refinement must
cover malformed blocks, offsets/overlap, lengths, capacities, errors and exact
output; porting and differential tests alone cannot be called verified assembly.
The literal-only encoder also changes compression ratio and output bytes
relative to `snap`; recommend keeping compression in Rust until its performance
and interoperability contract is agreed. No frame or Snappy code changes are
included in the encoder unit.
