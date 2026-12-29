---
title: Izar
last_updated: 2027-01-01
tags:
  - izar
  - heze
  - xmss
  - vrf
  - state-transition
  - fork-choice
  - networking
  - validator
---

# Izar

> Status: the consensus-layer changes of Izar at consensus-specs **v1.7.3** are implemented
> on top of the Heze node (`heze.md`), in the same modules, and pass the Izar
> consensus-spec vectors. `upgrade_to_izar` is not transcribed: a chain is joined at an
> Izar state. Run on 2026-12-28 on a local devnet of the `orb-devnet-1` images —
> Lighthouse, Prysm and Lodestar over geth, 9,216 validators — as the validator of 32 of
> them: head and finality agreed with all three throughout ("On a devnet" below).

## What Izar is at this revision

Five EIPs. There is no aggregation and no proof system in it: every attester's signature
is in the block.

| EIP  | What changes |
| ---- | ------------ |
| 8530 | leanXMSS replaces BLS for every validator and builder signature. A signing root is padded from 32 to 40 bytes. The RANDAO reveal is a proof in the proposer's VRF tree (`Validator.vrf_root`), not a signature. Deposits carry no signature. `BLSToExecutionChange` and payload attestations leave the block. |
| 8558 | Each epoch has an *attesting set*: a core of `CORE_SIZE` validators and an orbit of `ORBIT_SIZE` drawn from the rest. Only they attest. Justification counts the core; fork choice weighs the core. One attestation subnet. A block holds at most 1,024 attestation signatures, 128 of them the orbit's. The PTC has 32 members. |
| 8390 | Sync committees are removed, with their two topics and `syncnets`. |
| 8148 | A validator's sweep threshold is its own (`Validator.max_effective_balance`), set by the credentials of its deposit. |
| 8561 | The maximum effective balance is 8,192 ETH. |

A block holds no voluntary exit: a validator leaves by a full-exit withdrawal request.
v1.7.2 had the exit (EIP-8531) and a change of the sweep threshold as execution request
types 0x07 and 0x08; v1.7.3 removes both, and with them the Izar `ExecutionRequests`
container — Izar's requests are the Heze container, so `ExecutionRequests` has no
`is_izar`. The two revisions do not interoperate: the root of even an empty container
differs.

## Decisions

### 1. Still one type per container

Izar is added to the layouts of `verity_types::beacon::layout` as Heze was (`heze.md`,
decision 1): a third layout per container, chosen by `is_izar()` — a state that holds
`attesting_sets`. Execution requests have no Izar layout (above). Three things are particular to it.

- **A signed container holds both signatures.** `signature` is the BLS one, and
  `xmss_signature: Option<XmssSignature>` is `Some` exactly in an Izar value; the layout
  of the fork serializes one of them. An `Attestation` has `xmss_signatures`, one per
  attester in the order of their indices.
- **A public key stays 48 bytes in memory.** Izar's `Validator.pubkey` is the 40-byte
  `XMSSPubkey`. Verity keeps the field as it is and holds the key behind
  `XMSS_DEPOSIT_PREFIX` — eight zero bytes — which is how an execution request names it.
  The Izar layout writes and hashes the 40. Code that compares keys does not change.
- **A fixed-size container cannot say its fork.** `ProposerSlashing` has no offset to
  read, so its Izar form is a type, `Izar<ProposerSlashing>`, used where the body's
  layout holds one.

`pq` is the specification's placeholder for this fork's name. Nothing is named after it:
what the fork adds is placed by feature — `xmss`, `vrf` — beside what it changes.

### 2. leanXMSS and the VRF tree come from leanVM's crates, without its prover

`verity_crypto::xmss` and `verity_crypto::vrf` wrap `lean_xmss` and `lean_vrf`, the two
pure-Rust crates of [leanVM](https://github.com/leanEthereum/leanVM) at the release the
devnet names (`bindings-v0.25.0`), as git dependencies pinned by revision. The `lean-pq`
binding the other tools use would bring the prover and a build step that assembles proved
code; Izar verifies signatures and nothing else. `Cargo.lock` gains three packages.

The chain crate asks for a signature through the `Bls` trait, which gains `xmss_verify`;
`helpers::is_valid_signature` picks the scheme by the state's fork and refuses a
signature of the other one. A VRF proof is plain hashing and is checked in the
transition (`block::is_valid_vrf_proof`).

### 3. The transition branches on the state, beside the Heze code

As in Heze there is no module tree for the fork. `active_indices` returns the attesting
set in an Izar state, so committees, the PTC and everything built on them follow without
a second code path; proposers are drawn from the attesting candidates;
`process_attesting_set_update` is the one new epoch step. Registration requests are kept
in the containers and not processed.

### 4. The upgrade is not transcribed

`process_slots` refuses to cross `IZAR_FORK_EPOCH` with a state that is not an Izar one.
The upgrade re-keys every validator from its registration and redraws three epochs of
committees; no network this node has met forks into Izar — the devnet starts in it. The
`fork` and `transition` vectors of Izar are therefore not replayed. Gloas and Heze stay
at consensus-specs v1.7.0, where their vectors are pinned; what later releases change in
them is not taken (in v1.7.3, `ATTESTER_SLASHINGS_DISABLED_EPOCH`, which Verity reads
from no config: a Gloas or Heze block with an attester slashing is refused at any epoch).

### 5. A block's attestations are made of the votes

leanXMSS signatures do not aggregate. A vote heard on `beacon_attestation_0` is verified,
counted by fork choice as a one-voter attestation, and kept in the pool as the
`SingleAttestation` it came in (`Pool::insert_single`). A proposer groups them by data
(`compute_block_attestations`): newest slot first, within the block's signature budgets,
keeping an attestation only if the block still transitions with it. The specification's
ordering by reward is not transcribed. This node includes no attester slashing.

### 6. On the wire

- One attestation subnet, no aggregate topic, no sync-committee topic, and a record
  without `syncnets` whose `attnets` has bit 0 only.
- `MetaData` version 4 is version 3 without `syncnets`. Both are spoken on one behaviour,
  version 4 first, so a request goes out as the newest the peer has.
- The fork digest is the last fork's whose epoch has come: on a network that starts in
  Izar, Gloas, Heze and Izar share epoch 0 (`NetworkSpec::fork_version`).
- The Engine API calls and the request types (0x00–0x06) are Heze's.
- A block whose attestation or slashing has not one signature per attester is refused by
  the transition, which is where Verity decides to relay a block; the specification
  refuses it in gossip validation as well.

### 7. Keys, leaves and the slashing-protection file

A line of `--validator-keys` is two seeds in Izar: the leanXMSS seed and the VRF seed.
A testnet's keys are built over a range of leaves and its VRF trees over a range of
slots, and the public key and the root depend on the range, so both are given
(`--xmss-leaves`, `--vrf-slots`). A key whose VRF root is not the one in the state is
refused at startup: its blocks would all be invalid.

A leaf signs once. The slashing-protection record holds the next unused leaf beside the
slots and epochs, and it is written and synced before a signature exists. Keys that
signed elsewhere are taken over with `--xmss-first-leaf`. The seeds are derived from a
mnemonic by ERC-8517 outside this node (`eth2-val-tools pq-seeds`).

## Verifying it

The Izar vectors are those of release `v1.7.3`, sha256-pinned in
`crates/verity-chain/consensus-spec-tests-izar.sha256` beside the v1.7.0 pin the other
two forks keep (`general.tar.gz` is the same file in both), run by the same harnesses:

```bash
VERITY_CONSENSUS_SPEC_FORK=izar VERITY_CONSENSUS_SPEC_TESTS=<v1.7.3 extracted dir> \
  cargo test --release --locked -p verity-chain -p verity-crypto -p verity-p2p
```

What differs from the other two forks is named in the harnesses:

- `ssz_static`: the leanXMSS and attesting-set containers; a slashing in its Izar form;
- `operations`: no `bls_to_execution_change`, `payload_attestation`, `sync_aggregate` or
  `voluntary_exit`; `randao` is added;
- `epoch_processing`: `attesting_set_update` is added;
- `fork_choice`: `payload_boost` is added;
- `fork`, `transition`: not replayed (decision 4);
- `networking`: the aggregate, sync-committee, exit and credential-change topics are
  gone; five more cases are in `KNOWN_DIFFERENCES`: three are limits of the harness, two
  are blocks the specification relays before a transition that then fails.

Like the other vectors, these are run locally and are not in CI.

## On a devnet

`orb-devnet-1` is the generation at consensus-specs `v1.7.3` and leanVM
`bindings-v0.25.0`, with Gloas, Heze and Izar all at epoch 0 and the execution layer at
`hegota-devnet-1`. Name the generation only when running one; it moves.

`devnet/izar/` starts one from nothing (needs docker, [Kurtosis](https://docs.kurtosis.com/),
jq and yq):

```bash
devnet/izar/up.sh              # about an hour: see genesis_delay in network_params.yaml
devnet/izar/check.sh           # one line per node: head, justified, finalized
devnet/izar/check.sh watch 10  # until finality advanced ten epochs in a row, or fails
devnet/izar/down.sh
```

`up.sh` runs [ethereum-package](https://github.com/ethpandaops/ethereum-package) at a
pinned commit of its `izar-v1.7.3` branch with `network_params.yaml`, then starts Verity
beside it. Nothing is built locally but Verity.

Two images of the tooling are held at the build that fits the clients. Upstream publishes
both as `:master`, which moved within days of the run below, and with either of the newer
builds the network starts but never has a block:

- **The key tool**, `eth2-val-tools`, at `a75bec2`. Later builds put the public key into a
  keystore's checksum; the validator clients of the `orb-devnet-1` images refuse that with
  "invalid password" and exit. The package pins the build by tag from commit `3541bc5a` on,
  and `up.sh` pins its own use of it by digest. Move both once the images of all three
  clients open the keystores of a later build.
- **The genesis generator**, by digest in `network_params.yaml`. From `c230146a` on it
  places the registration contracts of `hegota-devnet-2`, at other addresses than
  `geth:hegota-devnet-1` calls, and geth then builds no payload. Move it with `el_image`.

- **Network**: `preset: mainnet`, 12-second slots, the fork epochs at 0, and the
  specification's `CORE_SIZE` 7,168 and `ORBIT_SIZE` 1,024, with 9,216 validators of
  32 ETH so that the core is full and an orbit is drawn from the 2,048 outside it.
  Lighthouse, Prysm and Lodestar over geth hold 9,184 of them.
- **Keys** are built at launch over leaves and slots `0:16383`. The package can instead
  download published keys over `0:1048575`, 60 kB a validator; `xmss_leaves` and
  `vrf_slots` in the parameters are what selects building.
- **`genesis_delay` is 35 minutes**, and it is needed: the genesis of 9,216 keys takes
  13 minutes to generate and the validator clients as long again to load theirs. With
  five minutes the chain's first block came at slot 90, and Lodestar, still loading,
  did not take it and built a chain of its own.
- **Verity's validators** are accounts 9,184–9,215, in genesis with no client. Their seeds
  come from `eth2-val-tools pq-seeds`, one `xmss_seed vrf_seed` line each. A fourth
  participant with no validators is stopped and its geth becomes Verity's engine.
  `verity_crypto`'s unit tests hold one key and one root the tooling derived, so a
  disagreement shows before a devnet does.
- **Verity runs on the enclave's docker network**, found through discovery, as
  `gloas-interop.md` describes (stage 4), under a node key `up.sh` makes once.
- **Telemetry**: the three clients export the `cl`, `orbit` and `cl-attestation`
  families of `eth.telemetry` to the package's `weaver` service, which checks every
  record against the registry of pq-measurement-spec at the commit the devnet names.
  Verity exports none.

### Lodestar is dialled over QUIC

Lodestar closed every TCP connection Verity dialled within milliseconds: it answers
`/noise` and then refuses `/yamux/1.0.0`, which rust-libp2p reports as a failed
negotiation on the first read. A connection Lodestar dials — it dials QUIC — stays, and
so does one Verity dials over QUIC. `discovery::dialable` therefore takes a record's
`quic` port when it has one. This is also what `heze.md` records as Lodestar closing a
connection from the host: the package publishes no UDP port, so `--peer` from the host
can only be TCP.

### The run

On 2026-12-28, Verity as the validator of 32 of 9,216 beside Lighthouse, Prysm and
Lodestar, anchored on the genesis state before genesis time:

- all four nodes had the same head root at every comparison, and the same justified
  and finalized checkpoints;
- `check.sh watch 10` passed: finalized epochs 10 to 19, one after another, the
  finalized epoch never more than two behind any node's head;
- the three clients report `GLOAS_FORK_EPOCH`, `HEZE_FORK_EPOCH` and `IZAR_FORK_EPOCH`
  0, `CORE_SIZE` 7168, `ORBIT_SIZE` 1024 and `MAX_EFFECTIVE_BALANCE_IZAR` 8192 ETH, and
  serve blocks as `version: izar` whose `parent_execution_requests` hold seven lists;
- each of the state's three attesting sets is a core of 7,168 and an orbit of 1,024
  with no member in both; half an orbit's members are in the next epoch's too;
- the code at both registration contracts' addresses is sys-asm's at the commit the
  devnet names, geth's genesis has `bogotaTime: 0`, and `weaver` found no violation
  in the `eth.telemetry/0.6` records of the three clients;
- Verity's 32 keys were built in ten seconds and every VRF root was the state's; the
  blocks it proposed — slots 166, 514 and 587 — are `canonical` on the three clients;
  in the epoch counted at slot 405 every one of its 29 members of the attesting set had
  the target and head flags.

### What the run found

`Store::head` kept one entry per voter and walked the block tree once per entry for
every weight it took. With an attesting set of 8,192 that made one head computation
0.3 to 1.4 seconds and a block import up to 2.4 seconds; the chain task fell behind,
gossip verdicts aged past `VERDICT_WINDOW` (20,307 forwarded of 82,964 decoded), and
half of Verity's own votes missed their slot — 13 of 24 counted in one epoch. The votes
are now summed per fork-choice node before the descent, which is what every use of them
adds up anyway: a block import takes 0.16 to 0.33 seconds and no head computation
reaches a tenth of one. The network finalized either way; what suffered was Verity's
share of it.

Two more things that run showed were settled on a second network of the same
parameters, on 2026-12-30:

- **A proposer's preferences each paid an epoch transition.** They are announced at the
  first slot of an epoch against the last block of the one before, and each validation
  advanced that block's state to the epoch on a copy of its own: some twenty messages
  in a row at 0.3 to 0.6 seconds each, which in 65 minutes cost one slot's attestation
  and two PTC votes that came after their slot. The advanced state is now the store's
  (`Store::checkpoint_state`, the map an old target's state already lives in), computed
  once: two such validations took over a tenth of a second in three epochs, and in the
  42 minutes after, with finality advancing six epochs in a row, no vote of either kind
  was missed or late.
- **A restarted Verity was a new peer at the old address.** Without `--node-key` the
  node makes a key at each start, and the other clients went on dialling the peer that
  was gone — a few failed inbound connections a minute, Prysm's with a TLS
  `bad_certificate`. `up.sh` now makes one key for the network's life; the peer ID is
  the same after a restart. The identities that network had already been shown stayed
  in the others' tables and went on being dialled; a network started with the key has
  not been run through a restart.

### What the run did not exercise

- Teku and the other clients of the generation; a network of the devnet's own size and
  balance tiers.
- Blobs, a builder's bid, an attester or proposer slashing, a deposit, a withdrawal or
  registration request — nothing on the devnet sent one. They have the vectors and
  unit tests.
- A fork into Izar (decision 4).
- A leaf range running out, and `--xmss-first-leaf`.

## What this does not do

- Upgrade a Heze state (decision 4).
- Include attester slashings in its blocks, or order votes by reward (decision 5).
- Derive keys from a mnemonic, or read a keystore.
- Keep gossip going with a peer that has more than one connection: it can stop, with Prysm
  until the peer has disconnected (#98). [Gloas Interop](gloas-interop.md#what-stages-1-to-4-do-not-do)
  describes this known limit.
