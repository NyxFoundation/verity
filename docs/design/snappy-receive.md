---
title: Receiving Req/Resp Messages
last_updated: 2027-01-02
tags:
  - design
  - networking
  - snappy
  - verification
---

# Receiving Req/Resp Messages

A req/resp message is a length and the Snappy frames that carry that many bytes. On x86-64 Linux with
PCLMULQDQ it is read by [`snappy-asm`](https://github.com/NyxFoundation/snappy-asm), whose receive step
is assembly proved against a Lean specification. On a CPU without PCLMULQDQ it is read by the Rust reader
that was there before.

**This branch builds for x86-64 Linux GNU only**, with or without this reader: `verity-p2p` and
`verity-chain` depend on `verity-consensus-sys`, the WOOF assembly, whose `build.rs` refuses any other
target. The `cfg` around `snappy-asm` therefore decides nothing here yet. It is the same as on a branch
without WOOF, where other targets build and read in Rust.

## Where it sits

`read_chunk_payload_with_total` in `verity_p2p::reqresp::codec` is the one place. Requests, responses and
error chunks of the lean and the beacon codec go through it.

| Message | Reader |
| --- | --- |
| Length 0 | `reqresp::lookahead`, before this function |
| Any other, on a CPU with PCLMULQDQ | `read_proved` |
| Any other, on another CPU | `read_in_rust` |

The node says at startup which of the two it has: `req/resp reader: proved` or `req/resp reader: rust`. A
virtual machine can hide PCLMULQDQ from a CPU that has it.

`FrameLimit` reaches both readers. The step itself allows `n + n/6 + 1024` bytes of frames for a length
of `n`. `snappy-asm` compares the lower limit of consensus-specs, `32 + n + n/6`, in Rust after each frame
header.

Gossip, Waggle and everything Verity writes stay with `snap`.

## What is proved

For one call of the step: the program answers what the specification answers, writes only what it says,
and the calls of a message together accept exactly the messages of the framing grammar, checksums
included. The contract and its assumptions are in
[the document of the crate](https://github.com/NyxFoundation/snappy-asm/blob/master/docs/design/receive-step.md).

Not proved: the Rust that reads the stream and makes room (Kani, Miri and tests in `snappy-asm`), the
lower limit, and everything in Verity.

## What changes for a peer

Both readers accept the same messages and leave the stream at the same byte. They differ on what they
refuse, and on memory:

- A wrong checksum or a frame that is too large ends the stream at that frame, not after the whole
  message has arrived.
- A frame header reserves no memory. The Rust reader allocates what the header claims, up to the limit
  for the whole message, before a byte of the frame arrives.
- **A peer that stops inside a message can make the node hold more than before, most of all when its data
  compresses well.** The Rust reader keeps the frames as they arrived. The proved one keeps what it has
  decompressed, with room for up to as much again, and room for the largest frame so far. That is at most
  the declared length and 76,490 bytes. The table has the heap allocated for one stream that stops, for the
  largest request and the largest chunk of a response, with everything arriving in packets of 1,400 bytes.
- Errors can have another text, and a wrong checksum is `InvalidData` instead of the `Other` of `snap`.
  Nothing in Verity looks at either.

| Message, where it stops | Sent | Held: Rust | Held: proved |
| --- | ---: | ---: | ---: |
| 136,192 bytes of zeros, one byte before the end | 6.4 KB | 6.4 KB | 134 KB |
| 136,192 bytes that do not compress, one byte before the end | 136 KB | 136 KB | 197 KB |
| 136,192 bytes, the first frame zeros and the rest not, inside the second frame | 52 KB | 69 KB | 197 KB |
| The same with a skipped frame of 76,490 bytes after the first, inside the one behind it | 120 KB | 145 KB | 208 KB |
| 136,192 bytes announced, then skipped frames up to the limit | 154 KB | 310 KB | 0 |
| 136,192 bytes announced, then the header of a skipped frame that claims the limit | 17 B | 159 KB | refused |
| 10 MiB of zeros, one byte before the end | 0.49 MB | 0.80 MB | 10.5 MB |
| 10 MiB that do not compress, one byte before the end | 10.5 MB | 16.8 MB | 10.6 MB |

**The most a stream can make the node allocate did not grow.** For the proved reader it is the formula
above, 213 KB for the largest request and 10.6 MB for a response of 10 MiB. The Rust reader doubles its
buffer as frames arrive and allocates what a header claims, which came to 310 KB and 16.8 MB. A stream
that stops is dropped after 10 seconds, as before.

`should_read_the_same_with_the_proved_reader_and_the_rust_one` runs both on whole, cut, changed and padded
messages and compares what they accept, the data and the position.

## Measured with running nodes

2027-01-01, a Ryzen 9 PRO 8945HS that other work shared, every client and Verity on one machine. The same
source with the Rust reader and with the proved one, taking turns. Each network had transactions and
blobs.

**Ranges of 64 slots**, asked of a Verity node over TCP by a client that is this crate's beacon service and
nothing else. Medians of ten processes with 20 requests each:

| Network, request | Bytes | Time: Rust | Time: proved | CPU: Rust | CPU: proved |
| --- | ---: | ---: | ---: | ---: | ---: |
| `orb-devnet-1`, 59 blocks | 32,276,662 | 76.5 ms | 73.3 ms | 52.5 ms | 50.5 ms |
| `orb-devnet-1`, 51 envelopes | 11,683,244 | 26.0 ms | 25.0 ms | 13.0 ms | 12.0 ms |
| `orb-devnet-1`, 228 columns | 1,287,136 | 7.4 ms | 7.0 ms | 2.5 ms | 2.0 ms |
| `pq-devnet-5`, 33 blocks | 6,577,815 | 12.7 ms | 12.4 ms | 10.8 ms | 10.5 ms |
| `pq-devnet-5`, 33 envelopes | 6,463,401 | 13.6 ms | 12.7 ms | 8.0 ms | 7.5 ms |

The proved reader was faster in 7 or 8 of the 10 pairs of every row. The client's peak memory was 50.1 MB instead of 52.9,
and 19.4 to 20.0 MB instead of 21.5 to 21.7.

**A node that joins late**, from a saved checkpoint to the head, over Lighthouse's and Silver's ranges:

| Network | Runs of each | Blocks | Per block: Rust | Per block: proved | Peak memory: Rust | Peak memory: proved |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `orb-devnet-1` | 6 | 75 to 88 | 135 ms | 136 ms | 546 MB | 548 MB |
| `orb-devnet-1` | 6 | 144 to 190 | 141 ms | 139 ms | 630 MB | 642 MB |
| `pq-devnet-5` | 8 | 106 to 121 | 78 ms | 79 ms | 606 MB | 608 MB |

There is no difference here beyond the spread of the runs (127 to 214 and 133 to 242 ms a block in the second row).
The requests for 64 slots take about 0.11 s in the first table, and importing their blocks about 8 s. The
larger ratios in the document of the crate are for the reader alone, without a network.

Every node ended on the head root of the client it synced from, and both clients got the same bytes.

**Two validators at once**, 2027-01-02: the commit before this reader (`eaf3aca`) and the one after it
(`8ba7aad`) on one `orb-devnet-1` network beside two Lighthouse nodes, 640 validators and a geth each, for
490 slots with transactions and blobs. The machine was busy with other work all the time (median 77% of its
CPU), so the times are late for both; each row compares the same slots.

| Seconds after the start of the slot, median (90% of slots within) | Rust | Proved |
| --- | ---: | ---: |
| Another client's or own block imported | 0.76 (3.1) | 0.75 (3.2) |
| Attestations sent | 4.63 (10.4) | 4.66 (9.7) |
| Payload votes sent | 9.23 (11.1) | 9.21 (11.0) |
| Own block proposed | 0.98 (2.2) | 1.06 (2.1) |
| Own blocks proposed, and canonical | 23, 22 | 23, 22 |

The block the first node lost was proposed 4.5 s into its slot. The second lost the one of slot 233: it had
missed the payload of slot 232, left it out, and then could not follow until it was started again at slot
370. That is the range sync of #120, the same code in both commits and fixed since (#121, #122). The times
leave out the slots from there to 400.

## Moving the pin

`rev` in the root `Cargo.toml` names one commit of `snappy-asm`. `Cargo.lock` may change in that package
only. The crate needs a C compiler to assemble, and no Lean.
