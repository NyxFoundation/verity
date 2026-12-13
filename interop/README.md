# Local network tests

Two runs, one command each. Both build what they need, write only under `interop/work/`
(ignored by git), use loopback ports only, stop every process they started, and exit
non-zero when a stage failed.

```bash
python3 interop/verity/run.py   # Part 1: Verity with Verity, stages V1 to V7
python3 interop/prysm/run.py    # Part 2: Verity with Prysm's pq-orbit branch
python3 interop/verity/mainnet.py  # Verity alone at the mainnet preset, 12 s slots
```

## What is needed

| | Part 1 | Part 2 |
| --- | --- | --- |
| Rust (the repository's toolchain), a C compiler | yes | yes |
| Python 3.9 or later (standard library only) | yes | yes |
| Go 1.26 or later, git, network access to GitHub and the Go module proxy | no | yes |
| Free ports | 19000-19099 | 19300-19399 |
| Time after the builds | about 3 minutes | about 5 minutes |
| First build | Verity, a few minutes | Prysm as well, about 2 minutes |

No execution client is needed: Verity runs with `--dev-execution`, and the Prysm node of
Part 2 produces no blocks.

## Part 1: `interop/verity/run.py`

Networks of the minimal preset with 2-second slots and 16 validators, made by
`verity testnet` (the keys and `genesis.ssz` are throwaway and stay in `interop/work/`).

| Stage | What is checked |
| --- | --- |
| V1 | Three nodes that were given only the first node's ENR reach a full mesh through discv5: once with `--transport quic`, once with `--transport tcp`, and four nodes with both |
| V2 | Status, Ping, GetMetaData, Goodbye, BeaconBlocksByRange and ExecutionPayloadEnvelopesByRange were each asked and answered in both directions (`verity_rpc_total`, and the log for Goodbye) |
| V3 | Three nodes that share the validators finalize the same root, and are still doing so after the restarts and the invalid input |
| V4 | A node without validators holds the same finalized root; a node started after the first finalization reaches the head by range sync |
| V5 | A validating node is killed, and another stopped, each restarted on its database: it has a peer, is at the head and attests again. Per transport, a killed node reaches its bootnode again within 3 seconds |
| V6 | `crates/verity/examples/inject.rs` publishes seven invalid messages into one node (undecodable, altered signature, altered contents, future slot; blocks and attestations) and watches a second node's gossip: none may arrive there |
| V7 | Block propagation, attestation arrival, block verification time with the XMSS share, memory and database growth, printed under "V7 measurements" |

`ONLY=v1 python3 interop/verity/run.py` runs the discovery stages alone. `VERITY_LOG`
sets the nodes' log filter (default `info`).

## The mainnet preset: `interop/verity/mainnet.py`

Two validating nodes (64 validators) and a follower at the mainnet preset, built into
`target/mainnet` so the minimal build is left alone, on ports 19500-19529. It passes when all
three agree on a finalized checkpoint at epoch 2 or later, and stops the nodes. The
specification justifies nothing before the boundary after epoch 2, so that takes four epochs:
26 minutes on 2026-12-14 (finalized epoch 2 at slot 128 on every node). See
`NOTES-for-prysm.md` under `prysm/` for what stands between Verity and Prysm.

## Part 2: `interop/prysm/run.py`

Prysm is fetched at the commit pinned in the script (`PRYSM_COMMIT` overrides it) into
`interop/work/prysm-build/` and built with `-tags minimal`. Nothing of Prysm is kept in this
repository and nothing of it is modified. The script says when the branch has moved past
the pin.

A stage reports `PASS`, `FAIL`, or `NOT CHECKED (P)`: it could not be checked for a reason
on Prysm's side, which the line names.

What the run does at the pinned commit (`93a26b2`):

- **Prysm's genesis.** `prysmctl testnet generate-genesis` writes no PQ and no Gloas state.
  The Prysm node therefore runs on a Fulu genesis (`prysm-config.yaml`,
  `execution-genesis.json`) and never reaches PQ.
- **Stage 1** hands Prysm the `genesis.ssz` and `config.yaml` Verity starts from and records
  why it stops.
- **Stages 2 and 3** run Verity with `--interop-fork-digest <Prysm's digest>`, a hidden
  switch that is off by default: the two cannot share a genesis, so without it they are on
  different networks and never handshake. The switch changes the fork digest Verity names
  and nothing it validates. Each of TCP and QUIC is run twice, once with Verity given
  Prysm's ENR and once with Prysm given Verity's.
- **Stages 4 to 7** need a state both clients read and are reported as not checked.

## When a stage fails

Each node's output is in `interop/work/<part>/<node>.log`. For Verity, raise the detail
with `VERITY_LOG=info,verity_node=debug,libp2p_swarm=debug`.
