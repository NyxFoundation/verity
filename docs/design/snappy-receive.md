---
title: Receiving Req/Resp Messages
last_updated: 2027-01-01
tags:
  - design
  - networking
  - snappy
  - verification
---

# Receiving Req/Resp Messages

A req/resp message is a length and the Snappy frames that carry that many bytes. On x86-64 Linux with
PCLMULQDQ it is read by [`snappy-asm`](https://github.com/NyxFoundation/snappy-asm), whose receive step
is assembly proved against a Lean specification. Everywhere else it is read by the Rust reader that was
there before.

## Where it sits

`read_chunk_payload_with_total` in `verity_p2p::reqresp::codec` is the one place. Requests, responses and
error chunks of the lean and the beacon codec go through it.

| Message | Reader |
| --- | --- |
| Length 0 | `reqresp::lookahead`, before this function |
| Any other, on a CPU with PCLMULQDQ | `read_proved` |
| Any other, on another CPU or target | `read_in_rust` |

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
- Errors can have another text, and a wrong checksum is `InvalidData` instead of the `Other` of `snap`.
  Nothing in Verity looks at either.

`should_read_the_same_with_the_proved_reader_and_the_rust_one` runs both on whole, cut, changed and padded
messages and compares what they accept, the data and the position.

## Moving the pin

`rev` in the root `Cargo.toml` names one commit of `snappy-asm`. `Cargo.lock` may change in that package
only. The crate needs a C compiler to assemble, and no Lean.
