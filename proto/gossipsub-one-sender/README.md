# One sender per peer in gossipsub: a prototype, not adopted

Issue #98: gossip with a peer can stop when it has more than one connection. On 2027-01-01 it was decided to leave that as a known limit. This branch keeps what was tried, for whoever takes it up again. It is not meant to be merged. It starts from `5863acb` (libp2p 0.57, before the Waggle fix).

| File | What it is |
|---|---|
| `gossipsub-0.50.1.patch` | The change to the published `libp2p-gossipsub` 0.50.1, about 500 lines with its unit tests |
| `second-connection-tests.patch` | 17 tests for it, in `verity-p2p` |
| `one-stream-layer-v1.patch` | The first layer around gossipsub, with the Waggle fix (applies to `5863acb`) |
| `one-stream-layer-v2.patch` | The second (applies to `c124a1d`, a commit of PR #109) |
| `setup.sh` | Builds the nodes and peers of `measure/` |
| `measure/` | The measurements; `python3 measure/x_three.py` and so on. `peers/` has the go-libp2p-pubsub peer and the malicious one |
| `results/` | What they printed. `summary.txt` has every condition; `fix` is the patched gossipsub |

`x_oneway.py` drops packets with iptables and runs in a namespace of its own: `unshare -Urn sh -c 'ip link set lo up; python3 measure/x_oneway.py'`. `results/` also has runs of later versions of the Waggle fix (`wag-*`).

## The change

- One connection of a peer, the *sender*, opens the outbound stream and waits on the send queue (`sending.rs`). Before, every connection of the peer could.
- When it closes, is disabled, or the peer does not answer on it, the youngest working one takes over. A handler tells the behaviour when it is disabled.
- While a peer has several connections, the sender asks for a sign of life every 5 s (`probe.rs`). TCP does not find a dead one for many minutes.
- The subscriptions are said again on every new stream, in place of an older copy that still waits.
- Five attempts disable a connection only when no minute passed between them.

## The outcome

No stop was left that did not end. Three conditions set beforehand were not met; issue #98 has the numbers. Not done: a run beside real clients, the tests of the whole workspace, and an independent review.
