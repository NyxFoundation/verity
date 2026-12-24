---
title: Izar
last_updated: 2026-12-24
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

> Status: the consensus-layer changes of Izar at consensus-specs **v1.7.2** are implemented
> on top of the Heze node (`heze.md`), in the same modules, and pass the Izar
> consensus-spec vectors. `upgrade_to_izar` is not transcribed: a chain is joined at an
> Izar state. Run on 2026-12-24 on a local devnet of the `orb-devnet-1` images — Lodestar
> over geth — as a follower from genesis and as the validator of 32 of 160 validators:
> head and finality agreed with Lodestar throughout ("On a devnet" below).

## What Izar is at this revision

Six EIPs. There is no aggregation and no proof system in it: every attester's signature
is in the block.

| EIP  | What changes |
| ---- | ------------ |
| 8530 | leanXMSS replaces BLS for every validator and builder signature. A signing root is padded from 32 to 40 bytes. The RANDAO reveal is a proof in the proposer's VRF tree (`Validator.vrf_root`), not a signature. Deposits carry no signature. `BLSToExecutionChange` and payload attestations leave the block. |
| 8558 | Each epoch has an *attesting set*: a core of `CORE_SIZE` validators and an orbit of `ORBIT_SIZE` drawn from the rest. Only they attest. Justification counts the core; fork choice weighs the core. One attestation subnet. A block holds at most 1,024 attestation signatures, 128 of them the orbit's. The PTC has 32 members. |
| 8390 | Sync committees are removed, with their two topics and `syncnets`. |
| 8531 | Voluntary exits become an execution request (type 0x07). |
| 8148 | A validator's sweep threshold is its own (`Validator.max_effective_balance`), set by the credentials of its deposit or by an execution request (type 0x08). |
| 8561 | The maximum effective balance is 8,192 ETH. |

## Decisions

### 1. Still one type per container

Izar is added to the layouts of `verity_types::beacon::layout` as Heze was (`heze.md`,
decision 1): a third layout per container, chosen by `is_izar()` — a state that holds
`attesting_sets`, requests that hold `voluntary_exits`. Three things are particular to it.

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
at consensus-specs v1.7.0, where their vectors are pinned; the three differences v1.7.2
makes to them are not taken.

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
- Execution request types 0x07 and 0x08 are added to the Engine API list and to the
  requests hash of the recomputed block hash. The calls are the Gloas ones.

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

The Izar vectors are those of release `v1.7.2`, sha256-pinned in
`crates/verity-chain/consensus-spec-tests-izar.sha256` beside the v1.7.0 pin the other
two forks keep (`general.tar.gz` is the same file in both), run by the same harnesses:

```bash
VERITY_CONSENSUS_SPEC_FORK=izar VERITY_CONSENSUS_SPEC_TESTS=<v1.7.2 extracted dir> \
  cargo test --release --locked -p verity-chain -p verity-crypto -p verity-p2p
```

What differs from the other two forks is named in the harnesses:

- `ssz_static`: the leanXMSS and attesting-set containers; a slashing in its Izar form;
- `operations`: no `bls_to_execution_change`, `payload_attestation`, `sync_aggregate` or
  `voluntary_exit`; `randao` and `voluntary_exit_request` are added;
- `epoch_processing`: `attesting_set_update` is added;
- `fork_choice`: `payload_boost` is added;
- `fork`, `transition`: not replayed (decision 4);
- `networking`: the aggregate, sync-committee, exit and credential-change topics are
  gone; three more cases are in `KNOWN_DIFFERENCES`, each a limit of the harness.

Like the other vectors, these are run locally and are not in CI.

## On a devnet

`orb-devnet-1` is the generation at consensus-specs `v1.7.2` and leanVM
`bindings-v0.25.0`, with Gloas, Heze and Izar all at epoch 0 and the execution layer at
`hegota-devnet-1`. Name the generation only when running one; it moves.

What the run below used (needs docker and [Kurtosis](https://docs.kurtosis.com/)). On
the day, no published tooling produced an Izar genesis at this revision, so two things
were local:

- the genesis generator, built from
  [ethereum-genesis-generator#369](https://github.com/ethpandaops/ethereum-genesis-generator/pull/369)
  (`docker build`), which pins
  [eth-beacon-genesis#133](https://github.com/ethpandaops/eth-beacon-genesis/pull/133);
- a copy of [ethereum-package](https://github.com/ethpandaops/ethereum-package) at
  lambdaclass's `orb-devnet-1` branch with three edits: the genesis environment exports
  `IZAR_FORK_EPOCH` (the branch exports `PQ_FORK_EPOCH`, which the generator does not
  read); `DEFAULT_XMSS_PUBKEY_URL` points nowhere, so the generator derives the keys
  instead of refusing a key file made with another leanVM release; and
  `DEFAULT_XMSS_LEAVES` / `DEFAULT_VRF_SLOTS` are `0:65535`, which builds a key in about
  a second where the default range takes twenty.

Parameters: `preset: mainnet`, `seconds_per_slot: 6`, the four fork epochs at 0,
`core_size: 96`, `orbit_size: 32`, `withdrawal_type: "0x02"`,
`preregistered_validator_count: 160`; one participant `lodestar` over `geth` with a
separate validator client and `validator_count: 128`, and a second with
`validator_count: 0` whose geth becomes Verity's engine. Accounts 128–159 are then in
genesis with no client: their seeds come from
`eth2-val-tools pq-seeds --mnemonic … --chain-id <DEPOSIT_CHAIN_ID> --source-min 128
--source-max 160`, one `xmss_seed vrf_seed` line each. `verity_crypto`'s unit tests hold
one key and one root the tooling derived, so a disagreement shows before a devnet does.

Verity runs **on the enclave's docker network**, found through discovery, as
`gloas-interop.md` describes (stage 4): `docker run --network kt-<enclave> --ip <free
address> … beacon --network-config /data/config.yaml --checkpoint-sync-url
http://<cl-1>:4000 --bootnode <cl-1's ENR> --enr-address <the same address>`, and for
the validator `--execution-endpoint http://<el-2>:8551 --jwt-secret … --validator-keys …
--xmss-leaves 0:65535 --vrf-slots 0:65535 --fee-recipient …` after `kurtosis service
stop <enclave> cl-2-lodestar-geth`.

### Lodestar is dialled over QUIC

Lodestar closed every TCP connection Verity dialled within milliseconds: it answers
`/noise` and then refuses `/yamux/1.0.0`, which rust-libp2p reports as a failed
negotiation on the first read. A connection Lodestar dials — it dials QUIC — stays, and
so does one Verity dials over QUIC. `discovery::dialable` therefore takes a record's
`quic` port when it has one. This is also what `heze.md` records as Lodestar closing a
connection from the host: the package publishes no UDP port, so `--peer` from the host
can only be TCP.

### From genesis, as a follower

Anchored on the genesis state through `--checkpoint-sync-url` (160 validators; the state
decodes as an Izar one and its root is the block's), synced 71 blocks and 70 payloads by
range, then followed gossip: every block's signature, VRF reveal and attestation
signatures verified, every recomputed state root matched. Justified epoch 2 at slot 96,
finalized epoch 2 at slot 128, with the roots Lodestar reported; head root identical at
each comparison. Of 243 gossip messages decoded in four and a half minutes, 224 were
accepted and forwarded; why the other 19 were not was not logged in that run.

### As a validator

Validators 128–159 of 160, with geth as the engine, anchored on the finalized state at
epoch 2 and run from slot 144:

- the 32 keys and VRF trees were built in eight seconds and every VRF root was the
  state's;
- in the first epoch the node proposed and voted in the PTC and did not attest — the
  slashing-protection rule for a validator first seen (`gloas-interop.md`);
- in epoch 5, counted at slot 187, 28 of Verity's 29 assigned attesters were included;
  in epoch 6, 29 of 29,
  with 128 of 128 over all validators and a block in all 32 slots, nine of them
  Verity's;
- every block Verity proposed that was looked up — slots 148, 154, 177, 180, 181 — was
  `canonical` on Lodestar with the logged root, and Lodestar reports them as
  `version: izar`;
- finalized epochs 3 to 8 with the same roots as Lodestar, one epoch after another, the
  head root identical at every one-minute comparison over ten minutes; the node logged
  no warning other than the ten first-sight refusals;
- of the first 1,048 gossip messages decoded, 1,013 were accepted and forwarded. The 35
  refused all arrived in the first minute, before the range sync had the blocks they
  name.

### What the run did not exercise

- A second consensus client: the network was Lodestar and Verity.
- Blobs, a builder's bid, an attester or proposer slashing, a deposit, and request types
  0x07 and 0x08 — nothing on the devnet sent one. They have the vectors and unit tests.
- A fork into Izar (decision 4).
- A leaf range running out, and `--xmss-first-leaf`.

## What this does not do

- Upgrade a Heze state (decision 4).
- Include attester slashings in its blocks, or order votes by reward (decision 5).
- Derive keys from a mnemonic, or read a keystore.
