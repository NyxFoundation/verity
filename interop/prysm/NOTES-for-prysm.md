# Notes for the Prysm `pq-orbit` authors

From the Verity team (Nyx Foundation), 2026-12-14. Verity is a consensus client that follows
the specification's pq-orbit fork: `ethereum/consensus-specs`, branch `pq-orbit`, commit
`db79612ac83480ac57630f7dd2828418689a12c7` ("the specification" below). We tried to run it
against Prysm's `pq-orbit` branch at `93a26b21bdbced2bc22fbc4b9aa19123500a1562` (still the
branch head on 2026-12-14) on a local network, and could exchange only discovery, Status,
Ping and Goodbye. Below is each difference we found, where the specification says it, where
Prysm's code has it, and how to reproduce it.

We know the branch is a prototype: its changelog says "PQ fork prototype that carries
individual leanXMSS attestation signatures in blocks, with no aggregation"
(`changelog/terence_pq-fast-path.md`), and the specification itself marks its configuration
"not definitive". None of this is a complaint; it is a list of what stands between the two
clients, in case it helps. Where Prysm follows a newer design than the pinned specification,
we would be glad to hear which.

## 1. Key and signature sizes

- **Specification:** `specs/_features/pq/beacon-chain.md`, "New `XMSSPubkey`"
  (`class XMSSPubkey(Bytes36)`) and "Constants / XMSS" (`XMSS_SIGNATURE_SIZE = 1894`). The
  specification's Python takes leanXMSS from `py-lean-pq==0.23.0b3` (`pyproject.toml`).
- **Prysm:** `config/fieldparams/mainnet.go:21-22` and `minimal.go:21-22`
  (`XMSSSignatureLength = 2404`, `XMSSPubkeyLength = 32`); `proto/prysm/v1alpha1/pq.proto`
  (`ssz_size = "32"` on the public keys at lines 44, 62, 72; `"2404"` on the signatures at
  lines 102, 124, 129, 139); `go.mod:110` (`leanvm.org/go v0.19.0`).
- **Effect:** every container holding a key or a signature differs in size, so no block,
  attestation or state decodes on the other side.

## 2. The PQ block body still has `eth1_data` and `deposits`

- **Specification:** `specs/_features/pq/beacon-chain.md`, "Containers": PQ is built on Heze,
  whose `BeaconBlockBody` has neither field (they were removed before Gloas).
- **Prysm:** `proto/prysm/v1alpha1/pq.proto:182-192` (`message BeaconBlockBodyPQ`,
  `Eth1Data eth1_data = 2`, `repeated Deposit deposits = 7`).

## 3. PQ is scheduled before Heze

- **Specification:** `specs/_features/pq/beacon-chain.md`, "Introduction": "This
  specification is built upon Heze"; `specs/_features/pq/fork.md` upgrades a `heze.BeaconState`.
  So `HEZE_FORK_EPOCH <= PQ_FORK_EPOCH`, and the fork after Heze is PQ.
- **Prysm:** `config/params/config.go:719-721` lists the schedule as Gloas, PQ, Heze, and
  `:426-428` maps versions in that order.
- **Effect:** with both forks at the same epoch, the two clients compute different fork
  versions and digests (`compute_fork_version`, modified in
  `specs/_features/pq/p2p-interface.md`), so they cannot share gossip topics. We could only
  connect by making Verity name Prysm's digest (a hidden, test-only switch,
  `--interop-fork-digest`, which changes nothing Verity validates).

## 4. `GetMetaData` v4

- **Specification:** `specs/_features/pq/p2p-interface.md`, "MetaData" (the `syncnets` field
  removed: `seq_number`, `attnets`, `custody_group_count`) and "GetMetaData v4"
  (`/eth2/beacon_chain/req/metadata/4/`).
- **Prysm:** `beacon-chain/p2p/rpc_topic_mappings.go:89-134` defines metadata v1 to v3, no v4.
- **Effect:** after the fork, a node that follows the specification asks for v4 and Prysm
  does not answer it; Prysm asks for v3, whose shape still carries `syncnets`.

## 5. No PQ genesis

- **Specification:** defines no PQ genesis. Its test helper builds one (every fork at epoch 0);
  that is what Verity's `verity testnet` writes.
- **Prysm:** we found no tool on the branch that writes a PQ genesis state, and Prysm derives
  XMSS keys from BLS secret keys "as the ethPandaOps genesis tool and Lighthouse"
  (`changelog/nalepae_pq-keys.md`), which the specification does not describe.
- **Effect:** the two clients cannot start from one genesis state, so nothing past the
  handshake can be compared. This is the main blocker; items 1 to 3 would surface next.

## What did work

Discovery (discv5) over UDP, connection over QUIC and over TCP, `Status` (once the fork
digest was forced and `finalized_root` was the zero root at finalized epoch 0, as the phase0
p2p-interface says), `Ping` and `Goodbye`.

## Reproducing

Everything runs on loopback; nothing joins a public network.

```sh
git clone https://github.com/NyxFoundation/verity && cd verity && git checkout pq-orbit
python3 interop/prysm/run.py
```

The script builds Verity, fetches Prysm at `93a26b2` (set `PRYSM_COMMIT` to try another
commit) and builds it with `go build -tags minimal` under `interop/work/`, starts both on
ports 19300-19399, and prints one line per stage. It needs Go and Rust. It changes no Prysm
code.
