---
title: Heze
last_updated: 2027-01-01
tags:
  - heze
  - gloas
  - state-transition
  - ssz
  - fork
  - networking
  - engine-api
---

# Heze

> Status: the consensus-layer changes of Heze at consensus-specs **v1.7.0** are implemented
> on top of the Gloas node (`gloas-interop.md`), in the same modules, and pass the Heze
> consensus-spec vectors. Run on 2026-12-22 on a local devnet of the `hegota-devnet-1`
> images — Lighthouse and Lodestar over reth — as a follower and as the validator of 32
> of 160 validators: head and finality agreed with both clients throughout ("On a devnet"
> below), from a Heze genesis and across a Gloas-to-Heze fork.

## What Heze is at this revision

Three EIPs, and nothing else. FOCIL (EIP-7805) was part of Heze in the `v1.7.0-beta`
line and is not at `v1.7.0`: it lives in `specs/_features/eip7805`. There is no Heze
`fork-choice.md`, the bid is the Gloas bid, and the consensus specification names no new
Engine API method.

| EIP  | What changes |
| ---- | ------------ |
| 8015 | `eth1_data` and `deposits` leave `BeaconBlockBody`; `eth1_data`, `eth1_data_votes`, `eth1_deposit_index` and `deposit_requests_start_index` leave `BeaconState`. `process_eth1_data` and `process_eth1_data_reset` go with them. |
| 8365 | A pending deposit for a new validator whose withdrawal credentials have the BLS prefix is skipped, without a refund. A top-up is not affected. |
| 8483 | Validators and builders register post-quantum material through two new execution request types (0x05, 0x06). `ExecutionRequests` and `BeaconState` each gain two lists. A registration is removed when its validator exits, is the source of a consolidation, or its builder exits. |

## Decisions

### 1. One type per container, for both forks

`BeaconBlockBody`, `BeaconState` and `ExecutionRequests` differ between Gloas and Heze.
Verity keeps **one Rust type for each**, and the fork is a property of the value:

- the lists Heze adds are `Option`: `Some` in a Heze value, `None` in a Gloas one. That is
  the whole discriminator — `ExecutionRequests::is_heze`, `BeaconState::is_heze`, and a
  body is of the fork its `parent_execution_requests` are;
- the fields Heze removes stay in the struct. A Heze value holds their defaults, and they
  are neither serialized nor hashed;
- each container has two private *layouts* (`verity_types::beacon::layout`), one per fork,
  which derive SSZ with the fork's `active_fields`. Encoding and hashing go through the
  layout the value's fork names. Decoding reads the first SSZ offset, which is the length
  of the fixed part and differs between the two forks, and picks the layout from it.

The alternative — a type per fork and an enum over them, as other clients have — would
have put a `match` at every use of a state or a block across the transition, fork choice,
gossip, the store and the database. With one type, code that does not care which fork it
is in does not change, and the diff is where the specification's is.

The cost is that the types admit values no fork has (a Heze state with a non-default
`eth1_data`). Nothing reads those fields in Heze, and they do not reach the wire or a root.

### 2. The transition branches on the state, beside the Gloas code

There is no `heze` module tree. Each difference sits next to the Gloas line it changes,
marked `[Modified in Heze:EIP…]` or `[New in Heze:EIP…]` as the specification marks it,
and is switched on `state.is_heze()`. The one new file is
`verity_chain::beacon::pq_registration` — the two request handlers and the two removals.

`process_block` requires `block.body.is_heze() == state.is_heze()`, and
`verify_execution_payload_envelope` the same of the envelope's requests. A client with a
type per fork gets this from decoding; here it is an explicit check, and it is what keeps
a Gloas-shaped block out of a Heze slot.

### 3. The upgrade is part of `process_slots`

`upgrade_to_heze` runs at the first slot of `HEZE_FORK_EPOCH` on a state that is not yet
a Heze one. Verity can do this — unlike `upgrade_to_gloas` — because both sides of the
fork have containers. A node therefore follows the chain across the fork.

The first Heze block after a full Gloas parent carries that parent's requests in the Heze
container, while the parent's bid committed to the root of the Gloas one.
`process_parent_execution_payload` compares against the Gloas root in that case and
requires the two new lists to be empty; the proposer does the conversion
(`ExecutionRequests::into_heze`).

### 4. A response chunk is typed by its own slot's fork

Gloas alone had one fork digest. With two forks, a block served by range from before the
fork is typed by the Gloas digest whichever fork the node is on. `ForkDigests` holds every
digest of the network with the epoch it starts at; a served chunk takes the digest of its
slot, and a received chunk is accepted when its digest is one of the network's (the
container says by itself which fork it is).

**Gossip topics move at the fork** (since 2026-12-22; `docs/design/xmss.md`, decision 7).
The peer task joins the new digest's channels an epoch ahead and leaves the old one's two
epochs after, for a blob-parameter-only fork as well. Before that a node running across a
fork heard nothing on gossip until it was restarted, which is how the devnet run below
crossed it. The move has unit tests and has not yet been run across a live fork.

### 5. The Engine API calls are the Gloas ones

The specification adds request types 0x05 and 0x06 to the list `engine_newPayload`
carries and `engine_getPayload` returns, and changes nothing else. The client reads them
into a Heze `ExecutionRequests` and refuses them in a Gloas slot. Whether an execution
client expects a new method version at the fork is not in the consensus specification:
check the execution client's source when a devnet is set up, as `gloas-interop.md` says
of every Engine API shape.

### 6. Checkpoint sync takes a Gloas or a Heze state

The anchor is accepted when its fork version is the one its shape says: Gloas for a Gloas
state, `HEZE_FORK_VERSION` for a Heze one. The startup refusal for a network past the fork
after Gloas is gone.

## Verifying it

The Heze vectors are the same release as the Gloas ones (`gloas-interop.md`, "The
consensus-spec vectors") and are run by the same harnesses:

```bash
VERITY_CONSENSUS_SPEC_FORK=heze VERITY_CONSENSUS_SPEC_TESTS=<extracted dir> \
  cargo test --release --locked -p verity-chain -p verity-crypto -p verity-p2p
```

Without `VERITY_CONSENSUS_SPEC_FORK` the Gloas vectors are run. Run both: the layouts
share code. What differs between the two runs is named in the harnesses:

- `ssz_static`: Heze has no `Deposit`, `Deposits`, `Eth1Block` or `Eth1Data`, and adds the
  six registration containers and lists;
- `operations`: Heze adds `validator_pq_registration_request` and
  `builder_pq_registration_request`;
- `epoch_processing`: Heze has no `eth1_data_reset`;
- `fork` and `transition` are replayed for Heze (they start from a Gloas state) and not
  for Gloas (they start from a Fulu one);
- `networking`: a case one fork's vectors do not hold is dropped from
  `KNOWN_DIFFERENCES` for that fork.

Like the Gloas vectors and Kani, these are run locally on the branch that carries the
change and are not in CI. The unit tests that are in CI cover the fork discriminator, the
registration rules, the Engine API request types and the fork schedule.

## On a devnet

Heze is paired with the execution layer's Bogota fork as *Hegotá*, and the images of its
devnets are tagged for the pair. `hegota-devnet-1` is the generation at consensus-specs
`v1.7.0` (80-byte and 40-byte `pq_data`, `sweep_threshold`). The images tagged
`heze-devnet-*` are older builds with inclusion lists, which this revision does not have.
Name the generation only when running one; it moves.

What the runs below used (needs docker and [Kurtosis](https://docs.kurtosis.com/)):

- [ethereum-package](https://github.com/ethpandaops/ethereum-package) at the branch that
  generation's genesis needs (`qu0b/hegota-devnet-1` here: it deploys the EIP-8483
  predeploys), with `preset: mainnet`, `seconds_per_slot: 6`, `electra_fork_epoch`,
  `fulu_fork_epoch` and `gloas_fork_epoch` at 0, and `heze_fork_epoch` at 0 or later;
- participants `lighthouse` and `lodestar` over `reth`, all at
  `ethpandaops/<client>:hegota-devnet-1`, each with `supernode: true`.

From there the steps are `gloas-interop.md`'s, unchanged: copy `config.yaml` out of the
genesis artifact, wait for the first finalized epoch, start `verity beacon` with
`--checkpoint-sync-url` and a `--peer` for each node's published TCP port, and compare
`finality_checkpoints` and the head root. For the validator run, a third participant
(`lighthouse` over `reth`) is stopped — validator client first — and its keys, engine
port and the `jwt_file` artifact are given to Verity.

### Heze from genesis, as a follower

Anchored on the finalized Heze state at epoch 2 (the state decodes as a Heze one and its
root is the checkpoint's), synced 68 blocks and 67 payloads by range from Lighthouse —
every block's recomputed state root matched — then followed gossip. Finalized epochs 3
and 4 with the roots Lighthouse and Lodestar reported, head root identical at each
comparison. Lighthouse held the node `connected` with a `lighthouse_score` of 0 and a
positive gossipsub score; of 2,640 gossip messages in the first half minute 2,604 were
accepted and forwarded.

### Heze from genesis, as a validator

Validators 128–159 of 160, with reth as the engine, from slot 135 to slot 236:

- 14 blocks proposed, all 14 `canonical` on Lighthouse and on Lodestar with the logged
  roots. Lighthouse reports them as `version: heze`, their bodies without `eth1_data` and
  `deposits`;
- the Engine API calls are the Gloas ones (decision 5) and reth answered them: every
  payload imported was judged (`optimistic=false`), and 14 payloads were built and
  revealed;
- in the epoch checked (6), 32 of Verity's 32 attestations were included, and 160 of 160
  over all validators;
- finalized epochs 3, 4 and 5 with the same roots as both clients.

Of the 13 payloads whose successor was looked at, the next proposer built on 10. The
other three blocks stayed canonical with their payload voted absent by the other nodes'
PTC members: two were the first proposals seconds after the node started, one was the
first slot of an epoch. Verity
reveals the envelope within 50 ms of publishing the block; a Lighthouse node
that gets it before it has imported the block does not pass it on (12 of 12, 2027-01-01, #126). It is the
Gloas proposer's behaviour and not something Heze changes, and it is the first thing to
look at in a longer run.

Five attestations were not published (`no mesh peer subscribed to the topic`): the node
had one peer, and that peer was not on the subnet at that moment.

### Across the fork

A devnet with `heze_fork_epoch: 6` (slot 192), Lighthouse and Lodestar over reth:

- Started on the Gloas side from the finalized state at epoch 2, Verity followed gossip
  to slot 191 and finalized epoch 3. From slot 192 it heard nothing: its topics carry the
  Gloas digest (decision 4). It logged no error; the head simply stopped.
- Restarted at slot 205, it anchored on the finalized **Gloas** state at epoch 4 (slot
  128) with the Heze digest as its own, and synced 78 blocks and 77 payloads by range
  across the fork: chunks typed by the Gloas digest up to slot 191 and by the Heze digest
  from 192, the state upgraded on the way, and the first Heze block checked against its
  Gloas parent's requests (decision 3). It then followed Heze gossip.
- Finalized epochs 5, 6 — whose checkpoint block is the first Heze block, slot 192 — and
  7 with the roots both clients reported; head root identical at slot 290. Lighthouse
  held the node `connected` with a score of 0.

### What the runs did not exercise

- **A registration request.** Nothing on the devnet sent one: the two request handlers,
  the removals and request types 0x05 and 0x06 over the Engine API have the vectors and
  unit tests, and no real block.
- **A direct connection to Lodestar.** Lodestar closed the TCP connection from the host
  within milliseconds of it opening, before any request, in every run. Its blocks reached
  Verity through Lighthouse and were imported like any other. `gloas-interop.md` records
  Lodestar working as a peer from inside the docker network; that was not repeated here.
- Blobs, a builder's bid, and anything past a few epochs.

## What this does not do

- Move its gossip topics at the fork (decision 4).
- Anything with the registered material: Heze only stores it.
- EIP-7805 inclusion lists, which are not part of Heze at this revision.
