---
title: leanXMSS on the beacon chain
last_updated: 2027-01-02
tags:
  - xmss
  - waggle
  - vrf
  - stark
  - preregistration
  - heze
  - state-transition
  - networking
  - validator
---

# leanXMSS on the beacon chain

> Status: the consensus-layer changes of the fork after Heze — the one the specification
> calls `pq` for now — are implemented on top of the Heze node (`heze.md`), in the same
> modules. Run on 2026-12-22 on a local devnet of the `pq-devnet-5` generation, three
> Silver nodes over geth: as a follower Verity replayed the chain from genesis and agreed
> with Silver on head and finality; as the validator of 64 of 192 it brought a chain
> that had stopped finalizing back to finality and kept it there, every block it proposed
> canonical ("On a devnet" below). Since 2026-12-23 aggregates travel as that devnet's
> other client sends them — in chunks over Waggle (EIP-8529, decision 8): Verity
> received and verified Silver's that way, and Silver received and reconstructed
> Verity's. There are no consensus-spec vectors for this fork at the
> revision read; the Gloas and Heze vectors still pass.

## What is implemented, and from where

`ethereum/consensus-specs`, branch `pq`, commit `4aa9b2e5`, `specs/_features/pq/`. Four
EIPs:

| EIP  | What changes |
| ---- | ------------ |
| 8530 | leanXMSS replaces BLS for every validator and builder signature. An attestation carries no signature: a block's attestations are proved by one STARK (`body.proof`). The RANDAO reveal is the opening of a per-slot leaf of a VRF tree the validator committed to (`Validator.vrf_root`). Attestation committees shrink (`X_COMMITTEE_COUNTS`), each has an aggregation committee, and there are 16 attestation subnets (`ATTESTATION_SUBNET_COUNT_PQ`, a config value: `orb-devnet-0` had one). |
| 8390 | The sync committee is removed: no sync aggregate in the body, no sync committees in the state, no sync topics, no `syncnets`. |
| 8205 | Validators and builders preregister — bind a key and a VRF root to a deposit address before depositing. Three new execution request types (0x07–0x09) with the voluntary exit below. |
| 8531 | A voluntary exit is an execution request, not a gossiped operation: `voluntary_exit` and `bls_to_execution_change` leave the body and the wire. |

Beside that branch, and in no consensus-specs text yet, how an aggregate is broadcast:

| Text | Revision | What changes |
| ---- | -------- | ------------ |
| EIP-8529 (WOOF) | `ethereum/EIPs` pull request 12792, commit `2d8a5963` | The `beacon_aggregate_and_proof` gossipsub topic is replaced by a Waggle topic of the same name. The aggregator signs an `AggregateHeader` — the aggregate with the root of a Merkle tree over 64 chunks of its proof where the proof was — and peers push, announce and request the chunks. |
| Waggle | `libp2p/specs` pull request 732, commit `9328b68f` (tentative) | `/waggle/1.0`: a stream per peer and topic, and one message, `ObjectPieces`, whose fields the application defines. |

**`pq` is not a name to build on.** It is the specification's placeholder until the fork
has one, the way Heze and those after it are named. So nothing here is a `pq` module:
what the fork adds is placed by what it is — `xmss`, `vrf`, `aggregation`,
`preregistration` — where a later fork's name can be put on it without moving code. The
names that mirror the network configuration (`PQ_FORK_VERSION`, `PQ_FORK_EPOCH`), the
fork predicate (`is_pq()`, beside `is_heze()`) and the specification's own markers
(`[New in PQ:EIP8530]`) keep the placeholder, and are what a rename touches.

Heze at this commit of the `pq` branch is not Heze at v1.7.0 (`heze.md`). Verity's Heze
is left as it is; only the fork after it is read from this commit.

## Layout

| Where | What |
| ----- | ---- |
| `verity_types::beacon::xmss`, `::vrf` | `XmssPubkey`, `XmssSignature` (2264 bytes, leanVM 0.24), `AttestationProof`; `VrfRoot`, `VrfProof` |
| `verity_types::beacon::layout` | a third private layout per container, and `Pq<T>`: a value in this fork's form |
| `verity_chain::beacon::xmss` | what is signed, whose key signs, the statements a STARK proves |
| `verity_chain::beacon::vrf` | `is_valid_vrf_proof`, the VRF roots of legacy and deposited validators |
| `verity_chain::beacon::aggregation` | aggregation committees and their window |
| `verity_chain::beacon::preregistration` | the preregistration requests and their expiry |
| `verity_crypto::xmss`, `::vrf` | sign, verify, prove and verify an aggregate, the VRF tree — over leanVM |
| `verity_node::beacon::signer` | the seeds, the keys built from them, the leaf record |
| `verity_types::beacon::woof` | EIP-8529's containers: the signed header, and what peers exchange about an aggregate |
| `verity_chain::beacon::woof` | the chunks of a proof, their Merkle tree, the header an aggregate's signature is over |
| `verity_p2p::beacon::waggle` | `/waggle/1.0`: the streams, the framing, `ObjectPieces` — nothing of what it says |
| `verity_node::beacon::woof` | the task that tracks aggregates and decides every push, announcement, request and answer |

Everything else is a branch on `state.is_pq()` beside the Gloas or Heze line it changes.

## Decisions

### 1. The same one type per container, with a third layout

`heze.md`, decision 1, extended. A value is of this fork exactly when it holds what the
fork adds, and encoding, hashing and decoding go through the layout that names. Decoding
still reads the fixed part's length (`PQ_BODY_FIXED_LENGTH`, `PQ_REQUESTS_FIXED_LENGTH`,
`PQ_STATE_FIXED_LENGTH`, `PQ_AGGREGATE_AND_PROOF_FIXED_LENGTH`).

Two fields change type rather than appear or vanish, and both keep their Rust type:

- **A public key stays 48 bytes.** The state of this fork holds `XMSSPubkey`, 40 bytes.
  Verity holds it as the 48 bytes that name it in a deposit — `XMSS_DEPOSIT_PREFIX` and
  the key — and the layout stores the 40. A request's 48 bytes are then compared with the
  registry's as they are, and a BLS key never matches a validator.
- **A signed container has both signatures.** `signature` (BLS) and
  `xmss_signature: Option<XmssSignature>`; the layout writes the one the fork has.
  `xmss::verify` accepts only the pair the state's fork expects, which is also what holds
  a container of the wrong fork's shape out.

### 2. leanXMSS, the STARK and the VRF are asked of `Bls`

The capability trait the transition already takes gains `xmss_verify`,
`stark_verify_aggregates` and `stark_prove_aggregates`, with defaults that refuse. The
chain crate still links no cryptography; `verity_node` implements them over
`verity_crypto`. The VRF proof is SHAKE256 and a Merkle branch and is verified in
`verity_crypto::vrf`.

### 3. A second revision of leanVM, as `lean-vm`

The beacon specification fixes its sizes to leanVM's binding release 0.24 (a 2264-byte
signature); the lean devnets are on another revision of the same repository
(`Cargo.toml`, `leansig_wrapper` and `rec_aggregation`). Both are in the graph and share
no type. The binding is leanVM's package `lean-pq`, depended on under the name `lean-vm`
at rev `8b49ee6b`. It has no git dependency of its own, so it brings neither leanSig nor
Plonky3 and does not touch their pins. It declares jemalloc as the global allocator of
whatever links it.

### 4. A proposer merges the aggregates it received, and proves the votes they lack

An attestation of this fork has no signature, so a block's attestations need a proof of
the attesters' signatures. The specification's proposer takes network aggregates —
`compute_on_chain_aggregate` — and sets the block's proof to `stark_merge_proofs` over
theirs. The pool keeps each aggregate gossip validated with its proof
(`Pool::insert_aggregate`), and each single vote's leanXMSS signature by committee
position (`Pool::insert_vote`).

`Pool::on_chain_parts` builds, per attestation data, one aggregate of each committee and
says what proves it: the widest received aggregate's proof when it has more voters than
the node heard votes of, and otherwise the signatures of those votes. `produce_block` hands both to one call — `Bls::stark_merge_proofs(proofs,
statements, signatures)` — which leanVM proves as one aggregate over child aggregates and
raw signatures together. With aggregates only it is the specification's merge; with none
it is `stark_prove_aggregates` as before.

Proving the votes as well is this node's addition, and it is what keeps a Verity
proposer's blocks full beside Silver, whose aggregates do not come on gossipsub. When
proving fails the block carries no attestation and the empty proof, which is valid.

A proof takes at most sixteen children; more are merged in groups first
(`verity_crypto::xmss::merge`). Measured in a release build: two proofs of three
signatures each 1.0 s together, merging them with one more signature 0.6 s.

An attestation that sets no participation flag the chain lacks is left out, in every fork
(since 2027-01-02). Before, each block proved the votes of the last sixteen slots again,
though blocks before it had them.

The votes win a tie because a child proof is dear. With two Verity validators of 32 keys
each beside three Silver nodes (2026-12-22), preferring the aggregate on a tie merged six
to eight proofs into a block and took 1.8 to 15.9 s: the blocks left 2.9 to 4.1 s late
on average and one of 21 was orphaned. Preferring the votes, a block merged two proofs
in 0.75 to 0.9 s, left at most 1.3 s late, and 19 of 19 were canonical.

### 4a. An aggregator proves off the chain task, on the slot's one schedule

A validator in its committee's aggregation committee aggregates
(`AttesterDuty::aggregator` is its position there). From the attestation deadline on, the
duty task runs the slot as one list of deadlines: each aggregator's cutoff
(`aggregation_cutoff_bps`: 40 % of the slot and 5 % more per position), its broadcast
(`aggregate_due_bps`: 60 %, likewise), and the PTC vote at 75 %, which goes first when it
shares an instant with a broadcast.

At its cutoff an aggregator asks the chain task for what the pool heard from its committee
(`validator::aggregate_inputs`: the aggregate, `get_attestation_statements`, the
signatures in committee order) and proves it on a blocking thread — leanVM runs proofs one
at a time and the chain task must not wait for one. Two of this node's aggregators that
took the same votes share one proof. When it is due the aggregate is signed and handed to
the chain task as gossip, so that it passes the validation a peer's would: that is where
`should_broadcast_aggregate` is decided (`Pool::has_superset`: one received aggregate with
all its attesters, never several that have them between them), and what records it as
seen. A proof not there by the next deadline is left; the next duty is not held for it.
What it signs, and how the aggregate then leaves the node, is decision 8.

### 5. Keys are seeds, and a leaf is recorded before it signs

A validator of this fork is a leanXMSS seed and a VRF seed
(`--validator-keys`: two hex seeds a line). The key and the tree are built at startup
over the ranges the network's were made over — `--xmss-leaves first:last`,
`--vrf-slots first:last` — because the public key and the VRF root depend on the range;
a full key (2^32 leaves) is not something a devnet builds. A seed pair whose key is not
in the registry is unused; one whose VRF root is not the registered one is refused,
since its reveals would invalidate every block it proposes.

A leanXMSS leaf signs once. The slashing-protection record (`gloas-interop.md`) gains a
fifth column, the next unused leaf, and every signature takes one, written and synced
before the signature exists. `--xmss-first-leaf` states where unused leaves start when
the keys signed elsewhere before; it never moves a recorded leaf down. Nothing can
discover which leaves another signer used. Two nodes at once on one machine are kept apart by a
lock on the keys and on the record; how to move a record to another machine is in
[Validator Keys](../src/getting-started/validator-keys.md).

### 6. The wire

- `ATTESTATION_SUBNET_COUNT_PQ = 16`; the node subscribes to all 16, and to no sync
  topic. `voluntary_exit` and `bls_to_execution_change` were never subscribed.
- `MetaData` loses `syncnets` and is served as `/eth2/beacon_chain/req/metadata/4/`,
  beside version 3. The ENR has no `syncnets` and 16 `attnets` bits.
- A single attestation is validated against the state of the block it votes for,
  advanced when the attestation's epoch is past that state's lookahead, and its
  leanXMSS signature is verified. An aggregate must come from a member of the
  aggregation committee, carry that member's signature, and its proof must prove
  `get_attestation_statements`.
- The Engine API calls are the Heze ones with request types 0x07, 0x08 and 0x09 added.

### 7. The wire follows the clock

`Wire::at(epoch)` says what the node is on at an epoch: the fork digest, the gossip
channels, `MetaData` (`verity_node::beacon::wire`). The peer task asks it at the start of
every slot and, when the answer is not what it is on, moves there
(`BeaconHandle::rejoin`). A node does not have to be restarted across a fork.

- **Around a change of digest the node is on the topics of both**, over gossip as over
  Waggle (decision 8), as Altair's "Transitioning the gossip" asks: those of the next digest
  from an epoch ahead, each with the channels of its own fork, and those of the former one
  for two epochs after. What a peer publishes at the first moment is heard, whoever's clock
  is ahead. A validating node is then on 142 topics, below the 512 a peer may be on
  (`gossip::limits`).
- **A message goes out on the topic of its own slot's digest**, proposer preferences on that
  of the slot they are announced in. A block or a payload that comes on another's topic is
  ignored before it is looked at: taken, it would make a duplicate of the copy on the right
  one. Everything else is judged by its content and not by its topic.
- **`Status` names the digest in force by the clock**, and a peer may name that of two slots
  earlier or later. Nobody is sent away for a clock that differs. A record found by
  discovery may name the former digest for the same two epochs, since it gets around slowly.
- At the change the record's `eth2`, `nfd` and `attnets` are signed again, and `syncnets`
  removed where the fork has no sync committee. `MetaData`'s number goes up when what it
  says has changed, which it does not with the digest alone.

A follower joins `compute_subscribed_subnets` — two of 64 by its record's identifier,
`SUBNETS_PER_NODE_PQ` of `ATTESTATION_SUBNET_COUNT_PQ` from this fork on (one of sixteen
unless the network's config says otherwise), moving every 256 epochs. A validating node joins all
of its fork's: its attesters' subnets change with every slot and its aggregators must
hear theirs.

`proposer_slashing` and `attester_slashing` are joined, validated as the transition
would process them on the head's state (`gossip::on_proposer_slashing`,
`on_attester_slashing` — the topic's conditions are the operation's), relayed, applied
to fork choice, and kept for this node's own blocks. The Gloas and Heze networking
vectors run both.

Proposer preferences are signed and checked under `compute_fork_version(proposal_epoch)`
(`Signing::preferences_root`), not the state's fork: they are announced an epoch ahead,
which across a fork is before the upgrade.

### 8. Aggregates travel over Waggle, in chunks (EIP-8529)

From this fork on the node is not on gossipsub's `beacon_aggregate_and_proof` — it neither
joins it nor publishes on it — and is on the Waggle topic of the same name
(`Wire::at`: `Joined::waggle`). Four places, each knowing only its own part:

- **The signature is over the header.** `woof::header` derives the `AggregateHeader` of
  an `AggregateAndProof` — same aggregator, same attestation, `proof_chunks_root` for the
  proof — and that is what the duty task signs and what `gossip::on_aggregate_and_proof`
  verifies, at the same leaf and under the same domain as before. An aggregate stays one
  value in memory (`SignedAggregateAndProof`, proof whole): `woof::split` and
  `woof::join` are the only conversions. Since the root is recomputed from the proof to
  check the signature, a proof that was not chunked as the EIP chunks it fails there —
  the EIP's check after reconstruction, with no code of its own.
- **A header is validated before its proof exists** (`gossip::on_aggregate_header`): one
  committee, the attestation fits the store, the bits are the committee's, the signer
  is one of its aggregators, the signature. Nothing is recorded; the votes count when
  the proof is whole and the aggregate has passed the validation it always passed. A
  header whose attesters the pool already holds a superset of, or whose aggregator it
  has an aggregate of, is answered `SEEN` and its chunks are not fetched.
- **The transport carries and does not decide** (`verity_p2p::beacon::waggle`). It opens a
  stream per peer and topic and writes the subscription; it writes this node's messages
  for a peer on the stream *that peer* opened; it reads on both. Messages are length-
  prefixed protobuf, `pieces` Snappy-compressed and held to the EIP's limits before it
  is decompressed. Neither the direction nor the framing is in the draft; both are what
  the devnet's other client does (below). Streams are `libp2p-stream` 0.5.0-alpha —
  the release on the swarm libp2p 0.57 brings; Waggle has no behaviour upstream.
  A subscription lasts as long as its stream, and a stream ends for reasons that pass: its
  connection closed while another to the peer stays, the peer has not moved to the fork
  yet and refuses the new digest, or it dropped the stream because several arrived at
  once. So the stream is opened again when it ends, after half a second to a second, and
  after twice as long each time it ends again, up to 32 to 64 seconds. That bounds what a
  peer that never accepts can cost, and what this node costs it. A stream that brings
  nothing for three and a half slots is opened again too, because TCP takes many minutes to
  find a connection dead. It is not a whole number of slots: aggregates come at the same
  time in each, and the gap would fall on the next one. `libp2p-stream` takes any
  connection to the peer for the next stream, so while a dead one is left it may take
  several tries of ten seconds each.
- **Around a change of digest the node is on both topics**, as Altair's "Transitioning the
  gossip" asks and EIP-8529 takes over: on the next one's an epoch ahead, and on the former
  one's for two epochs after. An aggregate goes on the topic of its own slot's digest, and a
  message that comes on another topic is ignored. **Only the subscription to the topic of the
  digest in force is made again when it ends or is quiet.** Another is made once, and again
  when its digest comes into force: nothing comes on it before, and a peer may keep one
  subscription only, as Silver does (below). Two that were both made again would end each
  other without an end. With fifty peers the second topic doubles the streams for those
  three epochs or so, and takes about 1 MB for the 51 nodes of that test together.
- **One task tracks and decides** (`verity_node::beacon::woof`). Per aggregate: the
  header, the chunks held, and per peer what it holds, what it was sent and what it was
  told. Its own aggregate is pushed, each chunk to two subscribed peers spread over all
  of them, the first chunk to a peer carrying the header. Every 50 ms it tells up to six
  peers a `have` they have not been told, and requests again what timed out. A peer's
  announcement of chunks the node lacks is answered with a request — one outstanding per
  peer, never the same chunk from two, the rarest first — and a peer's request with the
  chunk, once. State is dropped two slots after the aggregate's.

What the task leaves out, on purpose and named in its module: no peer is penalized (a
`REJECT` is an `IGNORE`, as on gossipsub here), and an `AggregateID` is not held to the
aggregation committees before its header arrives — an unknown aggregate costs one
request and one of at most 1,024 entries until then.

**`XMSS_SIGNATURE_SIZE` is 2,264 here and 2,404 in the EIP's text.** The signature in a
header is the one every other container of this fork carries in this repository (leanVM
0.24), and it is the one Silver's headers carry: they verify.

### 9. The prover is built for every CPU it may run on

leanVM holds its prover once per CPU tier (AVX2, AVX-512, GFNI and what goes with them) and
runs the fastest one the machine has. Each is ordinary portable code until the compiler is
told otherwise, for those crates alone: that is `scripts/tier-rustc`, leanVM's own compiler
wrapper, which `.cargo/config.toml` names. The binary still runs on any x86-64 machine.

Until 2027-01-02 this repository built without it. leanVM said so on stderr at the first proof
and went on, some 25 times slower. Measured on one machine (Ryzen 9 8945HS, others working on
it), with the time in milliseconds:

| One proof of | Without the tiers | With |
| ------------ | ----------------- | ---- |
| 6 signatures | 1,000 | 42 |
| 96 signatures (16 attestations of 6 votes) | 4,900 | 133 |
| one received proof, merged | 3,100 | 143 |
| eight received proofs, merged | 22,800 | 1,290 |

On a machine that has AVX2 and no more, 6 signatures take about 100 ms and 96 about 600.
With the tiers a signature more costs about 1 ms: 1,024 of them took 1.0 s and 4,096 4.2 s.

- **A build can go without it unnoticed**: when the environment names another wrapper, and when
  cargo runs outside of the repository (`--manifest-path`, `cargo install --git`), since it
  looks for the file from the working directory upward. So three things ask
  `xmss::set_up` or the binary itself: a test in `verity-crypto`, the image's build, and a node
  with XMSS keys, which warns at startup.
- **The prover is set up as the duties start.** The first proof or check of a process took 1.4
  to 3.3 s longer for it, which a proposal right after a restart could meet.
- The wrapper is a copy, from the revision of `lean-vm`. It knows leanVM's layout of crates,
  so look at it again when that revision moves; the same test notices.

## Verifying it

No consensus-spec release carries vectors for this fork. What stands in for them is a
replay of a real chain:

```bash
VERITY_GLOAS_VECTORS=<dir> cargo test --release -p verity-types --test gloas_devnet_vectors
VERITY_GLOAS_VECTORS=<dir> cargo test --release -p verity-node --test beacon_devnet_replay
```

`<dir>` holds `state.ssz` (the genesis state), `config.yaml`, and `block_<slot>.ssz` and
`envelope_<slot>.ssz` fetched from a node of the devnet. The first test compares roots
and re-encodings; the second runs `state_transition` over every block with the real
verifier — leanXMSS signatures, VRF reveals and the blocks' STARKs — and checks each
state root. Both skip without the variable. The Gloas and Heze vectors must still pass
(`heze.md`).

## On a devnet

2026-12-22, generation `pq-devnet-5`: three Silver nodes (`gattaca-com/pq-silver`,
branch `pq-devnet-5`, built for linux/arm64) over geth, 64 validators each, every fork
at epoch 0, 12-second slots, started with the ethereum-package patches Silver's
repository ships. Silver was run and observed, never read.

- **Replay.** 65 blocks from genesis through `state_transition`: every state root, every
  signature, every VRF reveal and every block proof agreed.
- **Follower.** Checkpoint-synced from a Silver node's finalized state and, in another
  run, from genesis by range; followed by gossip. Head root, justified and finalized
  checkpoints were Silver's throughout (finalized epoch 3, then 4). With geth as its
  engine every payload was executed (`optimistic=false`).
- **Validator.** One Silver validator client stopped and its 64 keys given to Verity
  (seeds re-derived with the network's key tool, `eth2-val-tools pq-seeds`; leaves
  started at 32768), peered with all three Silver nodes, geth as its engine. Silver's
  128 validators are exactly two thirds, so nothing finalizes without Verity's votes
  being included. Its blocks carried attestations it had proved itself (up to 14); its
  attestations were in Silver's blocks (committees of six included in full); its PTC
  votes were accepted. Finalized epochs 21 to 24 followed one another, the four
  nodes agreed on the head root and the finalized checkpoint, and all 44 blocks Verity
  proposed in that stretch were canonical on Silver.

That stretch began from a chain that had not finalized for sixteen epochs: the host ran
out of disk, the three geth containers shut themselves down, and the validator had been
stopped. It is what found the two changes below.

### What the run changed

- **`Store::head` reads attestation scores from chains built once.** `get_weight` walked
  from every voter's block to every node it weighed; without finality the descent is as
  long as the store and so is each walk, and a head took most of a second with five
  hundred unfinalized blocks — every duty was late, and late votes miss Silver's
  aggregation cutoff. Voters are now merged by the node they support, and each supported
  node's chain is walked once into a map; the weight of a node is a lookup per chain. The
  fork-choice vectors of both forks pass unchanged.
- **A slot's attestations are handed to the chain task together** and awaited after, as
  its sync-committee messages already were.

Facts found by running, none in the specification:

- **Silver does not use gossipsub for aggregates.** It subscribes to no
  `beacon_aggregate_and_proof` topic; its aggregates travel over Waggle (EIP-8529,
  "WOOF"), which the pinned specification does not contain and Verity did not speak
  until 2026-12-23 (decision 8, and "Aggregates over Waggle" below). Until then single
  attestations on the subnets were all that crossed between the two clients.
- **Silver's QUIC port is not published to the host** by the package. A node outside
  the enclave's network reaches it through a UDP relay on that network, or runs inside it.
- **Silver's debug API serves the finalized state only**, and the genesis state until
  the first finalization.
- **A validator's keys are over leaves `0:65535` and VRF slots `0:1048575`** in the
  package's defaults. Building 64 of each takes about 35 seconds on ten cores.
- **A Silver node subscribes to the attestation subnets its own validators need.** A
  node whose validator client is stopped subscribes to few, so peer with every node: a
  vote for a subnet no peer is on is not published (`no mesh peer subscribed`). With
  three peers that still happened for one slot in about sixty.
- **Geth shuts itself down when the Docker VM's disk runs low**, and the consensus
  nodes go on without it: blocks keep coming, nothing finalizes. `docker start` on the
  three containers brings them back; their engine ports change. That is not always
  enough: left without an engine for twenty minutes, the Silver nodes stopped proposing
  (head optimistic) and did not start again when geth returned. The enclave was rebuilt.
- **Silver serves its finalized block's state, not the checkpoint's.** When the first
  slot of the finalized epoch is empty, `/eth/v2/debug/beacon/states/finalized` is at the
  block's slot. `fetch_anchor` advances such a state to the epoch's first slot
  (`process_slots`) instead of refusing it.
- **The aggregator's duty, run** (2026-12-22, a fresh enclave, validators 0–63 from
  slot 1): every aggregate was proved before it was due — none late, none refused by the
  node's own validation — and every one logged `published=false`, Silver not being on
  the topic. Head and finality agreed with the three Silver nodes and every proposed
  block was canonical.

- **Silver's aggregation is the first thing a busy host takes away.** While this machine
  ran release builds and the spec vectors beside the devnet, and while a second Verity
  used a Silver node's geth as its engine, Silver's blocks carried one attester of six
  instead of six; they were back to six within a few slots of both stopping. In that
  stretch finality rested on the blocks Verity proposed (sixteen attestations, all six
  votes each), and one epoch with few Verity proposals in its second half was justified
  an epoch late. Do not build on the host during a run that is meant to show finality,
  and give a follower no engine that a participant drives.

### Aggregates over Waggle

2026-12-23, the same enclave a day on (two Silver nodes left, slot 6,750 onward): a
Verity follower without keys or engine, peered with both.

- **Both Silver nodes subscribed at once**, and announced the aggregates they held.
  Verity requested the chunks, got each with its inclusion proof and the first with the
  header, and handed every completed aggregate to its gossip validation: 21 in the 23
  slots watched (6,759 to 6,781), all 21 with a header signature, chunks and a STARK
  that verified. Fifteen were accepted; six were refused past that point for voting a
  payload present that a node without an engine has not judged — the follower's rule,
  not the wire's. No stream was reset, and head and finality stayed Silver's.
- **Silver writes on the stream its subscriber opened, and resets one its subscriber
  writes on.** Verity first wrote its requests on the stream it had opened; both Silver
  nodes reset that stream (`error 1`) at the first one, and nothing arrived again. It
  now writes on the stream the peer opened. The discussion of libp2p/specs#732 lists
  this client under the other reading; the image on this devnet does this.
- **Messages are length-prefixed** with an unsigned varint, and an object ID is the 48
  bytes of the EIP's `AggregateID`.
- **Verity's aggregates arrive at Silver.** One of the two Verity validators on the
  enclave (32 keys) was then restarted on this build, same keys and leaf record. Its
  first four aggregates (slots 6,827, 6,830, 6,840 and 6,841; five or six voters) were
  pushed, 128 messages each to the two peers, and both Silver nodes logged all 64 chunks
  of each and `aggregate from segments … received=64 new=true` naming Verity as the
  peer, with no error on the topic. Silver also requested chunks of them from Verity
  one at a time and was served. Over the same fifteen slots Verity received eleven of
  Silver's, proposed three blocks, and finality advanced (justified 211, finalized 209).
  Whether a Silver proposer then *used* a Verity aggregate is not shown by this: Silver
  includes the votes it heard on the subnets either way.
- Between two Verity nodes the path is tested both ways (`beacon_two_nodes.rs`), and the
  whole task over real sockets (`woof/network_tests.rs`): pushed, relayed, reconstructed.
- **Again on libp2p 0.57** (2026-12-31, a fresh enclave, Silver at `a180a1f0`, on Linux and
  so without the UDP relay): Verity took the 64 validators of the third Silver node at slot
  14 and ran to slot 132, peered with the other two over QUIC. Both Silver nodes
  reconstructed all 58 of the aggregates it pushed; it reconstructed 85 of theirs and
  accepted every one. All 34 of its blocks were canonical, head and finality (epoch 2)
  were Silver's, and no stream or connection was lost.

- **Across a change of fork digest** (2026-12-31, the same generation, `BLOB_SCHEDULE`
  entries at epochs 2 and 4 put into the consensus configuration alone: the package cannot
  start a network that crosses into this fork). A validating Verity with 64 keys and a
  following one, beside two Silver nodes, slots 6 to 177. Both moved at the first slot of
  each epoch. At the second change the follower was first and its subscription refused; it
  was made again a second later. Aggregates went on between the two Verity nodes, and some
  of Silver's reached both (why not all is below). Finality (epoch 3) was the same on all
  four.
- **Silver received no aggregate after the first such change**, from the other Silver node
  either. It accepts subscriptions to the new topic. It opened no stream of its own at the
  change; after a later new connection it opened some, again and again at doubling
  intervals, for the old topic (below). Whether it does so at the fork itself is not known.
- The follower was then killed and started again with its key, inside the ten seconds its
  old QUIC connection takes to fail. The other Verity node subscribed at it again when that
  connection was gone, and aggregates arrived from it from the next slot on.
- **Silver stays on the topic of the digest it started with** (2027-01-01, #112). A bare
  libp2p peer read the topic of each stream Silver opened: the old one on a new connection,
  and the old one again each of the four times its stream was closed. A Silver node that was
  restarted after the change named the new one. So until a restart it takes nobody's
  aggregates, and drops what comes on the old topic (`why="fork digest"`), as EIP-8529 has
  it. It goes on pushing its own to whoever subscribes to the new topic.
- **Verity took the old subscription for one to the new topic**, which Waggle forbids: it
  wrote the new topic's messages on the old topic's stream, and asked Silver for chunks
  there. Each of those requests kept the chunk from being asked of another peer for about
  0.76 s. Beside a second Verity node it completed an aggregate in 59 of 86 slots that had
  Silver's alone, after a median of 821 ms, where before the change it was all of them
  after 28 ms. Votes came over gossip, so blocks and finality did not suffer.

  A peer is now subscribed to the topic its stream names and to no other. Once the node has
  left the old topic, the streams to it are left open and unused: closing them is the peers'
  to do, and Silver would open them again. Chunks are asked of subscribed peers alone.
  With that, on the same setup, Verity completed one in all 73 such slots after the change,
  after a median of 65 ms, and lost none in the slots around it. Neither Silver node had a
  message of Verity's to drop, and no stream was opened in turns. When one Silver node was
  restarted it took Verity's aggregates again, 83 of them in the 90 slots left. The other,
  once it was connected anew, asked for the old topic about every 32 s and was refused.
- **Silver keeps one Waggle subscription for a peer** (2027-01-01, a bare libp2p peer again).
  It takes one to the next topic before the change and one to the old topic after it, but
  ends the stream it had as soon as another comes, in either order. Everything it sends then
  goes on the one that is left, whatever the slot.
- **On both topics around the change** (2027-01-01, the same setup, the digest changing at
  slot 64). Both Verity nodes joined the next topic at slot 32 and left the former one at
  slot 128. Silver ended the subscription to the topic in force when the next one came, and
  the node made it again within a second; at the change it moved to the new one. No other
  stream was opened over this, and neither Silver node had a message of Verity's to drop.
- **Gossip moved all at once then, and what came meanwhile was lost** (#120). In that run Silver
  published the payload of slot 64 on gossip 0.2 s after the slot had begun, before the
  validating node was on the new topics. Its own block on top of 64 left the payload out,
  Silver's did not, and the node could not follow Silver's until its next sync from the
  finalized block, at slot 75.
- **On both gossip topics around the change** (2027-01-01, three runs, the digest changing at
  slots 64 and 128). A node that does this and one that moved all at once ran beside two
  Silver nodes in the same network, with 48 validators each. The first block of the new digest
  came by gossip six times of six, against one of six: the other node had it 6.5 to 30 s into
  the slot, by sync, and attested to the block before once. Neither had a message twice, and
  neither lost a peer.
- **A missed payload, by root and not** (2027-01-01, in two of those runs, with the payload of
  every third slot dropped on purpose). Asked for by root the node held it again 9 s into the
  slot, 13.8 s at the longest, and 11 of its 13 blocks right after one built on it and stayed.
  Left to the next block and the range sync it took 19 s in the median and 97 s at the
  longest, and none of nine did.
- **For six and a half hours on a network set up the same way** (2027-01-01, before that
  fix, slots 6 to 1,947, both changes in it). No connection was lost, and every epoch was
  finalized in turn. 618 of 624 blocks Verity proposed were canonical: all 543 from epoch 7
  on, and six lost before it, while other work kept the machine busy. Five of those followed
  a block of its own that was published 6.5 to 10.2 s into the slot.

## Compared with the specification again

2026-12-22, the same commit (`4aa9b2e5`; neither the branch nor Silver's had moved). Every
line of `beacon-chain.md`, `fork.md`, `fork-choice.md`, `p2p-interface.md`, `validator.md`
and `builder.md` was read against the code. Nothing was found that changes a state root,
a head, a signed message or what is accepted from the wire on a network that starts in
the fork — which is what the replay and the devnet had already said. What was found, and
changed:

- **`X_COMMITTEE_COUNTS` and `X_MAX_COMMITTEE_COUNT_PER_SLOT` are checked when read.**
  The specification has a client refuse an invalid list rather than repair it: an entry
  that is not a power of two, exceeds the cap or repeats, a cap outside
  `1..=MAX_COMMITTEES_PER_SLOT_PQ`, or a list on a network whose `PQ_FORK_EPOCH` is not 0.
- **A bid is ignored when the parent's payload names its builder by the last 40 bytes of
  an exit request's key**, as `process_builder_exit_request` names it. The comparison was
  over all 48.
- **`on_block` does not call `notify_ptc_messages` for a block of this fork**, and
  `AttestingIndices.LIMIT` counts `MAX_COMMITTEES_PER_SLOT_PQ` committees. Neither was
  reachable from the wire: the body's layout has no payload attestation.
- **`upgrade_to_pq` has unit tests**, and treats a Heze *consolidation* registration as no
  registration (next section).

Known to differ, and left:

- **The domain of `ProposerPreferences`** is `get_domain` of the head state, where the
  specification says `compute_fork_version(proposal_epoch)`. The two differ only for a
  proposal in the first epoch of a fork announced from the state before it. It is the
  Gloas code, signer and verifier alike.
- **`proposer_slashing` and `attester_slashing` are not subscribed**, as before this fork.
  Slashings arrive in blocks.
- **`AGGREGATE_DUE_BPS_PQ`, `AGGREGATION_CUTOFF_BPS`, `AGGREGATOR_DELAY_BPS`** are the
  specification's values in the code, not read from `config.yaml` — as every other
  deadline is.
- **One bad vote costs the block all its attestations.** It is a valid block.

### The devnet as planned, and the Heze under it

The generation's plan (ethpandaops, `pq-devnet-5`, a draft) is Gloas at genesis, Heze at
epoch 1 and this fork at epoch 5, with keys registered through the EIP-8483 contract in
between and every unregistered validator exited at the fork. That network cannot be
started locally yet: the package patches Silver ships refuse `x_committee_counts` unless
`pq_fork_epoch` is 0, and the plan lists the genesis generator and the registration step
as tooling still to be written. What runs locally is every fork at epoch 0.

Crossing the fork needs more than `upgrade_to_pq`. The Heze this fork is specified on is
the `pq` branch's, and it is not Heze at v1.7.0, which is Verity's (`heze.md`): there a
`ValidatorPQRegistration` is `validator_index` and `pq_data` and a request is 148 bytes;
at v1.7.0 they carry `target_index`, `sweep_threshold` and `slot` too, and a registration
may be a consolidation. A Heze state or block of one is not the other's, so on a network
that spends epochs in Heze the two disagree from the first registration. The plan lists
porting the v1.7.0 form to the `pq` branch as open; until the specification says which
Heze the fork stands on, Verity keeps v1.7.0's and `upgrade_to_pq` reads it: a
registration whose target is another validator has zero material and is taken as none.

## What is not done

- **Preregistering and exiting** (`validator.md`, "Preregister", "Voluntary exits"). Both
  are a message signed at a new leaf and given to a system contract that verifies it.
  The message is the contract's to define and this specification does not: the published
  EIP-8205 signs with BLS, and EIP-8531 is not published. `verity deposit-data` prints
  what a preregistered key deposits with; the transaction is the operator's.
- **Backfill** (`verify_backfilled_execution_payload_envelope_signature`). The node
  fetches nothing older than its anchor, so there is no envelope to check that way.
- **`get_committee_assignment`** as a function. `validator::slot_votes` finds each slot's
  duties from the same committees; nothing looks an epoch ahead.
- **Duty subnets joined for the length of a duty.** A validating node joins every
  attestation subnet instead (`Wire`, decision 7).
- **The full key.** `XMSS_KEY_LEAVES` is 2^32 and the VRF tree has a leaf for every slot
  of 2^32; keys and trees are built over the ranges the network's were (`--xmss-leaves`,
  `--vrf-slots`), which is what makes a public key and a VRF root match the registry's.
- **WOOF's peer rules that only penalize** — a chunk sent twice, a `have` that shrinks, a
  request for a chunk the peer announced — are not checked, and an `AggregateID` is not
  held to the aggregation committees before its header. Pushes do not prefer the peer
  with the fewest pending messages.
- **Gossip with a peer can stop when it has more than one connection** (#98), the votes
  included. This is a known limit, left as it is by decision (2027-01-01).
  - When the older connection closes, gossipsub sends nothing more until something wakes
    the other, which the `Ping` of every 30 s does: 22 s in the tests. When it dies without
    closing, on TCP, it took up to two minutes.
  - A go-libp2p-pubsub peer forgets what this node is subscribed to when a gossip stream
    closes, and gossipsub does not repeat it. Such a peer is then not heard again before
    every connection to it has closed. With two live connections under load, gossip with
    it can stop in both directions.
  - `publish` succeeds all the while. When a connection closed, the log warns `one of
    several connections to a peer closed`. When the older one died without closing, or
    both live and gossip stops all the same, there is no warning. The one hint then is
    `another connection to a connected peer`, from when the second was made.
  - **What to do: stop the node, wait 45 s, and start it.** Started again at once after a
    kill, over QUIC, it did not hear the go peer: the peer still held the old connection.
    Closing every connection to the peer and connecting again cures it as well, but the
    beacon node has no command for that.
  - Waggle goes on: its subscriptions are made again.
- **What peers say on Waggle waits without a bound** between the event buffer and the WOOF
  task (`WoofHandle`), which validates one header at a time. A peer that sends faster than
  that makes the queue grow.
- **The Waggle draft is tentative.** Which end writes on a stream and how a message is
  framed are not in it; a later revision, or a later Silver, may settle either the
  other way (`verity_p2p::beacon::waggle`, "Which end writes").
- **Kani**: the chunk arithmetic and the tracker's bit sets have no harness.
- **Proving runs on the chain task**, inside `produce_block`. It is a few votes on a
  devnet; a real committee would need it off that task and ahead of the slot.
- **Preregistration, the execution-layer exit and the builder flows have met no real
  block.** Unit tests only.
- **The fork transition itself** (`upgrade_to_pq`) has run on no chain: the devnet starts
  in the fork. Unit tests only, and see "The devnet as planned" above.
- **Keystores** (ERC-8519) are not read; seeds are given raw.
- **Kani**: no harness covers the new arithmetic yet.
