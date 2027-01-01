---
title: Izar
last_updated: 2027-01-02
tags:
  - izar
  - heze
  - xmss
  - vrf
  - state-transition
  - fork-choice
  - networking
  - validator
  - keystore
---

# Izar

> Status: the consensus-layer changes of Izar at consensus-specs **v1.7.5**, and the one
> commit the Orbit measurements devnet adds to it (`3da78e0f`, the sweep of the core's
> size), are implemented on top of the Heze node (`heze.md`), in the same modules, and
> pass the Izar consensus-spec vectors of v1.7.5. `upgrade_to_izar` is not transcribed: a
> chain is joined at an Izar state. The revision before, v1.7.3, was run on 2026-12-28 on
> a local devnet of the `orb-devnet-1` images — Lighthouse, Prysm and Lodestar over geth,
> 9,216 validators — as the validator of 32 of them: head and finality agreed with all
> three throughout. This revision was run on 2027-01-02 on a local devnet of the
> `orb-devnet-2` images, scaled down — Lighthouse, Teku, Prysm and Lodestar over geth,
> 384 validators, the core swept over four sizes — as the validator of 32: head and
> finality agreed with all four over 84 epochs ("On a devnet" below).

## What Izar is at this revision

Six EIPs. There is no aggregation and no proof system in it: every attester's signature
is in the block.

| EIP  | What changes |
| ---- | ------------ |
| 8530 | leanXMSS replaces BLS for every validator and builder signature. A signing root is padded from 32 to 40 bytes. The RANDAO reveal is a proof in the proposer's VRF tree (`Validator.vrf_root`), not a signature. Deposits carry no signature. `BLSToExecutionChange` and payload attestations leave the block. |
| 8558 | Each epoch has an *attesting set*: a core of `CORE_SIZE` validators and an orbit of `ORBIT_SIZE` drawn from the rest. Only they attest. Justification counts the core; fork choice weighs the core. One attestation subnet. A validator enters the core through a churn budget (`CORE_ENTRY_CHURN_LIMIT_QUOTIENT`), best-ranked first, and the core is kept in the order of the validators' indices. A block holds at most 576 attestation signatures, 96 of them the orbit's. The PTC has 64 members. |
| 8390 | Sync committees are removed, with their two topics and `syncnets`. |
| 8148 | A validator's sweep threshold is its own (`Validator.max_effective_balance`), set by the credentials of its deposit. |
| 8561 | The maximum effective balance is 8,192 ETH. |
| 8394 | Deposits come from two new contracts, as two new request types: a validator's deposit (0x07), which names a leanXMSS key and a VRF root and waits in `pending_validator_deposits`, and a builder's with a leanXMSS key (0x08). A deposit through a legacy contract (0x00, 0x03) creates nothing: its amount is refunded to the execution address of its withdrawal credentials, through the builders' pending withdrawals, or dropped when the credentials name none. |

A block holds no voluntary exit: a validator leaves by a full-exit withdrawal request.
Attester slashings are refused from `ATTESTER_SLASHINGS_DISABLED_EPOCH` on (EIP-8560), by
`on_block` and so by the `beacon_block` topic; Gloas and Heze, held to v1.7.0, do not have
the rule.

The releases of this line do not interoperate with one another, and the request types
are where it shows. v1.7.2 had the exit (EIP-8531) and a change of the sweep threshold
as types 0x07 and 0x08; v1.7.3 removed both, and Izar's requests were the Heze
container; v1.7.5 gives the two numbers to EIP-8394's deposits, and Izar has an
`ExecutionRequests` of its own again (`ExecutionRequests::is_izar`: a value that holds
the two new lists). The root of even an empty container differs between them.

What v1.7.5 changes beside EIP-8394, each where the code it changes is: the churn of
activations, exits and consolidations is counted on the core's balance
(`helpers::total_core_balance`), a consolidation request is no longer ignored for
leaving its target above its maximum effective balance, a builder's bid is checked
against the gas limit of its parent *payload*, a data-column sidecar at or before the
finalized slot is ignored, and `Validator.version` is a named version — 3,
`PQ_VALIDATOR_VERSION`, for a validator made from a deposit.

## Decisions

### 1. Still one type per container

Izar is added to the layouts of `verity_types::beacon::layout` as Heze was (`heze.md`,
decision 1): a third layout per container, chosen by `is_izar()` — a state that holds
`attesting_sets` — and, for execution requests, one that holds the deposits of EIP-8394.
Three things are particular to it.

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

### 2. leanXMSS and the VRF tree come from `eth-xmss-vrf`

`verity_crypto::xmss` and `verity_crypto::vrf` wrap
[eth-xmss-vrf](https://github.com/ethereum/eth-xmss-vrf) at the release the devnet names
and ERC-8519 fixes its keys and caches to (`v0.7.0`, `9fecc3ce`), as a git dependency
pinned by revision: pure Rust over `keccak`, `sha3` and `zeroize`, with no prover in it —
Izar verifies signatures and nothing else. Its `gpu` feature is not taken.

Until `orb-devnet-2` the two were `lean_xmss` and `lean_vrf` of leanVM at
`bindings-v0.25.0`. The schemes are the same — a key, a signature, a root and a proof
made by one verify under the other, checked before the move — and what changed is what
a key may be built over: `eth-xmss-vrf` makes a leanXMSS key over leaves `0..=2^b - 1`
only, which is also all ERC-8519 allows. `--xmss-leaves 4:5` is therefore refused now.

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
them is not taken: `ATTESTER_SLASHINGS_DISABLED_EPOCH` is applied to an Izar block only,
the exemption of registered builders' deposits (Heze, v1.7.4) not at all, and the gossip
rules v1.7.5 changes in Fulu and Gloas are switched on the state being an Izar one.
`UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY` is read by the upgrade alone and so by
nothing here.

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
- The Engine API calls are Heze's, with request types 0x07 and 0x08 added to the list a
  payload's requests are sent and hashed as.
- A block whose attestation or slashing has not one signature per attester is refused by
  the transition, which is where Verity decides to relay a block; the specification
  refuses it in gossip validation as well.

### 7. Keys, leaves and the slashing-protection file

`--validator-keys` is one of two things in Izar.

**A directory of keystores** (`verity_node::beacon::keystore`): ERC-8519 version 5 at
`ethereum/ERCs@6604c3ba`, each holding the account seed of ERC-8517 (`@7bfb4399`), as
`eth2-val-tools pq-keys` lays them out — `<name>/voting-keystore.json`, or `<name>.json`,
with the password in a file `<name>` of `--validator-secrets`. A keystore is opened in
the order the standard gives: the password, verified against a checksum that also covers
the public key, the VRF root, the network, the role and the two lifetimes; then the
network (`DEPOSIT_CHAIN_ID` of the network's configuration) and the role, which must be
a validator's; then whether a pruned key is wanted; then the secret, and the two seeds
expanded from it. A keystore says its own ranges, `xmss_log_lifetime` and
`vrf_log_lifetime`. `--xmss-leaves` and `--vrf-slots` are what allows a pruned key at
all — a development network's — and a keystore over other ranges than they name is
refused.

Beside a keystore may lie its caches, `.xmsscache` and `.vrfcache`: the nodes of one
level of each tree, which spare the start the hashing of every leaf and slot. Verity
reads the levels the standard has every signer read — 13 for the key,
`ceil(vrf_log_lifetime / 2)` for the tree — and no other: a cache at another level, of
another range, or whose nodes do not lead to the keystore's public key or root is said
so in the log and the key is built from its seed, which is always the check that
decides. A cache is written where none lies, and a file that was refused is left as it
is. The keys `orb-devnet-1` left behind have level-10 caches: they must be exported at
level 13 to be read here, or the start pays the build.

**A file of seeds**, one `xmss_seed vrf_seed` line each, as before: the two seeds
ERC-8517 expands from an account seed, with the ranges given by the two flags.

Either way a key whose public key is not in the registry is unused, and one whose VRF
root is not the registry's is refused at startup: its blocks would all be invalid.

A leaf signs once. The slashing-protection record holds the next unused leaf beside the
slots and epochs, and it is written and synced before a signature exists. Keys that
signed elsewhere are taken over with `--xmss-first-leaf`. The keystore holds no signing
state and a cache says nothing of it either.

Two things the standard asks of a signer are done differently. The public parameter `P`
is to be compared before the tree is built; Verity compares the whole public key after
— `eth-xmss-vrf` does not give `P` alone — so a keystore with a wrong `pubkey` is
refused after the build instead of before, unless a cache is there, whose reading
checks `P` first. And Verity walks no path from a mnemonic: the tool that wrote the
keystore did, and what is decrypted is the account seed at its end.

### 8. The sweep of the core is the network's configuration

The Orbit measurements commit is a change of the specification, not of a network: it
adds `compute_core_size` and `compute_ranked_core`, and moves four values. Verity keeps
it behind the configuration so that a network without it is what v1.7.5 says.

- `CORE_SIZE_MAX`, `CORE_SIZE_CYCLE_EPOCHS` and `CORE_SIZE_HOLD_EPOCHS` are read from
  the network's `config.yaml` and default to one size level, which is the fixed core and
  its churn. With more than one level the core of a level's first epoch is the
  best-ranked candidates, with no churn budget, and the level's other epochs copy it
  (`ChainConfig::core_size_at`, `epoch::compute_ranked_core`). What the specification
  asserts of a sweep is checked when the file is read.
- `ATTESTING_SET_LIMIT` is a preset value and in no `config.yaml`. It bounds what is
  decoded and nothing else, so it is 32,768 for every network.
- `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` is a preset value too, and a consensus rule:
  576 in v1.7.5, 1,600 in the measurements commit. It is 576 unless the configuration
  names the key, or sweeps the core — then it is 1,600, on the reading that a network
  with the sweep is a network at that commit.

## Verifying it

The Izar vectors are those of release `v1.7.5`, sha256-pinned in
`crates/verity-chain/consensus-spec-tests-izar.sha256` beside the v1.7.0 pin the other
two forks keep (`general.tar.gz` is the same file in both), run by the same harnesses.
The measurements commit has no released vectors; what it adds has unit tests
(`config.rs`, `epoch.rs`), and its wider `ATTESTING_SET_LIMIT` makes three `ssz_static`
cases of v1.7.5 — values over the old limit — decode, which the harness names:

```bash
VERITY_CONSENSUS_SPEC_FORK=izar VERITY_CONSENSUS_SPEC_TESTS=<v1.7.5 extracted dir> \
  cargo test --release --locked -p verity-chain -p verity-crypto -p verity-p2p
```

What differs from the other two forks is named in the harnesses:

- `ssz_static`: the leanXMSS and attesting-set containers; a proposer slashing in its
  Izar form; EIP-8394's requests, where `BuilderDepositRequest` is the leanXMSS one and
  `LegacyBuilderDepositRequest` the former;
- `operations`: no `bls_to_execution_change`, `payload_attestation`, `sync_aggregate`,
  `voluntary_exit` or `deposit_request`; `randao` is added, and
  `builder_deposit_request` runs the leanXMSS handler;
- `epoch_processing`: `attesting_set_update` is added, `pending_deposits_churn` is gone;
- `fork_choice`: `payload_boost` is added;
- `fork`, `transition`: not replayed (decision 4);
- `networking`: the aggregate, sync-committee, exit and credential-change topics are
  gone. The cases finalize their chain since v1.7.5, which closes 18 of the known
  differences for Izar (`FINALIZED_BY_BLOCKS_IN_IZAR`); what is left in
  `KNOWN_DIFFERENCES` are limits of the harness and blocks the specification relays
  before a transition that then fails.

Like the other vectors, these are run locally and are not in CI.

## On a devnet

`orb-devnet-2` is the generation at consensus-specs `3da78e0f` — `v1.7.5` and the sweep
of the core — with `eth-xmss-vrf` `v0.7.0` and ERC-8519 version 5 keystores, Gloas, Heze
and Izar all at epoch 0 and the execution layer at `hegota-devnet-1`. `orb-devnet-1`
before it was `v1.7.3` and leanVM `bindings-v0.25.0`. Name the generation only when
running one; it moves.

`devnet/izar/` starts one from nothing (needs docker, [Kurtosis](https://docs.kurtosis.com/),
jq and yq):

```bash
devnet/izar/up.sh              # a quarter of an hour, genesis five minutes after it starts
devnet/izar/check.sh           # one line per node: head, justified, finalized
devnet/izar/check.sh watch 10  # until finality advanced ten epochs in a row, or fails
devnet/izar/down.sh
```

`up.sh` runs [ethereum-package](https://github.com/ethpandaops/ethereum-package) at a
pinned commit of its `izar-v1.7.5` branch with `network_params.yaml`, then starts Verity
beside it. Nothing is built locally but Verity.

- **Network**: `orb-devnet-2` scaled down as the package's own
  `.github/tests/orb-devnet-2.yaml` scales it. `preset: mainnet`, 12-second slots, the
  fork epochs at 0, 384 validators of 32 ETH, `ORBIT_SIZE` 32, and a core swept over 64,
  96, 128 and 160 validators — `CORE_SIZE` 64, `CORE_SIZE_MAX` 160,
  `CORE_SIZE_CYCLE_EPOCHS` 4, `CORE_SIZE_HOLD_EPOCHS` 2 — so that a cycle is eight
  epochs. `ATTESTER_SLASHINGS_DISABLED_EPOCH` is 0. The devnet itself has 45,216
  validators, an orbit of 1,024 and sweeps 4,096 to 19,456 in sixteen levels. The
  generator writes the four keys into `config.yaml`, which is where Verity reads them.
  Lighthouse, Teku, Prysm and Lodestar over geth hold 352 of the validators.
- **The key tool** is `eth2-val-tools` at the build the package names for Izar
  (`erc8519-5ef4917`), pinned by digest in `up.sh`: the one that writes ERC-8519
  version 5 keystores and their caches. Move it with the package's commit.
- **Keys** are built at launch over leaves and slots `0:16383`. The package can instead
  download published keys over ranges of a million leaves; `xmss_leaves` and `vrf_slots`
  in the parameters are what selects building.
- **`genesis_delay` is five minutes**, which 384 keys fit in. The 35 minutes of the
  `orb-devnet-1` network were for 9,216: a client still loading its keys at genesis
  misses the first blocks, and Lodestar then built a chain of its own.
- **Verity's validators** are accounts 352–383, in genesis with no client. `up.sh` has
  the key tool write their keystores, passwords and caches
  (`pq-keys --devnet-pruning`), and gives Verity the two directories and the ranges. A
  fifth participant with no validators is stopped and its geth becomes Verity's engine.
  `verity_crypto`'s unit tests hold one key and one root the tooling derived, so a
  disagreement shows before a devnet does.
- **Verity runs on the enclave's docker network**, found through discovery, as
  `gloas-interop.md` describes (stage 4), under a node key `up.sh` makes once.
- **Telemetry**: the four clients export the `cl`, `orbit` and `cl-attestation`
  families of `eth.telemetry` to the package's `weaver` service. Verity exports none.

The `orb-devnet-1` network this directory started before — 9,216 validators, a fixed
core of 7,168, the tooling held at older builds — is in the history of these files.

### Lodestar is dialled over QUIC

Lodestar closed every TCP connection Verity dialled within milliseconds: it answers
`/noise` and then refuses `/yamux/1.0.0`, which rust-libp2p reports as a failed
negotiation on the first read. A connection Lodestar dials — it dials QUIC — stays, and
so does one Verity dials over QUIC. `discovery::dialable` therefore takes a record's
`quic` port when it has one. This is also what `heze.md` records as Lodestar closing a
connection from the host: the package publishes no UDP port, so `--peer` from the host
can only be TCP.

### The run at `orb-devnet-2`

On 2027-01-02, Verity as the validator of 32 of 384 beside Lighthouse, Teku, Prysm and
Lodestar, anchored on the genesis state before genesis time, for 84 epochs — ten cycles
of the sweep:

- the 32 keystores the key tool wrote were opened from their caches in under two
  seconds, and every public key and VRF root was the state's;
- all five nodes had the same head root at every comparison, and the same justified and
  finalized checkpoints, at slot 11 and at slot 2,718;
- `check.sh watch 9` passed: finalized epochs 3 to 11, one after another, the finalized
  epoch never more than two behind any node's head — a whole cycle of the core's sizes;
- the clients report `CORE_SIZE` 64, `CORE_SIZE_MAX` 160, `CORE_SIZE_CYCLE_EPOCHS` 4,
  `CORE_SIZE_HOLD_EPOCHS` 2, `ATTESTER_SLASHINGS_DISABLED_EPOCH` 0, and — which is not in
  `config.yaml` — `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` 1600 and `ATTESTING_SET_LIMIT`
  32768, the values Verity takes for a network that sweeps (decision 8);
- the state's attesting sets at slot 2,717 are cores of 96 (epoch 83) and 128 (epochs 84
  and 85, the same members), each in the order of the indices, with an orbit of 32 and
  no member in both;
- each of the 242 blocks Verity proposed is `canonical` on Lighthouse, none orphaned;
  in epoch 83 all nine of its members of the attesting set had the target and head
  flags.

What it showed beside: Teku answered Verity's `MetaData` request at first and, from two
hours in, let every one time out (86 in a row, one every five minutes), with the
connection and the chain unaffected; not looked into. And a validator signs no
attestation in the epoch the record first sees it (six refused in epoch 0), as the
slashing-protection rule has it.

Not exercised: what the `orb-devnet-1` list below names, a cache that is refused or
absent on a real key (unit tests only), and the devnet's own size — 640 votes a slot
and a core of 19,456 are a load this network does not come near.

### The run at `orb-devnet-1`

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

- A network of the devnet's own size and balance tiers.
- Blobs, a builder's bid, an attester or proposer slashing, a deposit, a withdrawal or
  registration request — nothing on the devnet sent one. They have the vectors and
  unit tests.
- A fork into Izar (decision 4).
- A leaf range running out, and `--xmss-first-leaf`.

## What this does not do

- Upgrade a Heze state (decision 4).
- Include attester slashings in its blocks, or order votes by reward (decision 5).
- Derive keys from a mnemonic, write a keystore, or sign for a builder's key.
- Read a cache at another level than the standard's, or a key over a range that does
  not start at leaf 0 (decisions 2 and 7).
- Process a deposit on a real chain: EIP-8394's requests have the vectors and unit
  tests only, as every request has.
- Keep gossip going with a peer that has more than one connection: it can stop, with Prysm
  until the peer has disconnected (#98). [Gloas Interop](gloas-interop.md#what-stages-1-to-4-do-not-do)
  describes this known limit.
