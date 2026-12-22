---
title: leanXMSS on the beacon chain
last_updated: 2026-12-22
tags:
  - xmss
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
> canonical ("On a devnet" below). There are no consensus-spec vectors for this fork at
> the revision read; the Gloas and Heze vectors still pass.

## What is implemented, and from where

`ethereum/consensus-specs`, branch `pq`, commit `4aa9b2e5`, `specs/_features/pq/`. Four
EIPs:

| EIP  | What changes |
| ---- | ------------ |
| 8530 | leanXMSS replaces BLS for every validator and builder signature. An attestation carries no signature: a block's attestations are proved by one STARK (`body.proof`). The RANDAO reveal is the opening of a per-slot leaf of a VRF tree the validator committed to (`Validator.vrf_root`). Attestation committees shrink (`X_COMMITTEE_COUNTS`), each has an aggregation committee, and there are 16 attestation subnets. |
| 8390 | The sync committee is removed: no sync aggregate in the body, no sync committees in the state, no sync topics, no `syncnets`. |
| 8205 | Validators and builders preregister — bind a key and a VRF root to a deposit address before depositing. Three new execution request types (0x07–0x09) with the voluntary exit below. |
| 8531 | A voluntary exit is an execution request, not a gossiped operation: `voluntary_exit` and `bls_to_execution_change` leave the body and the wire. |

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

### 4. A proposer proves the votes it heard

An attestation of this fork has no signature, so a block's attestations need a proof
made from the attesters' own signatures. The pool keeps each vote's leanXMSS signature
by committee position (`Pool::insert_vote`), and `produce_block` builds, per attestation
data, the aggregate of what it holds and one proof over all of them
(`stark_prove_aggregates`). When proving fails the block carries no attestation and the
empty proof, which is valid.

The specification's other route — merge the proofs of the aggregates heard on
`beacon_aggregate_and_proof` (`stark_merge_proofs`) — is not implemented, and neither is
the aggregator's duty. See "What is not done".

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
discover which leaves another signer used.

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
  `beacon_aggregate_and_proof` topic; its aggregates travel on a transport of its own
  (EIP-8529, "WOOF"), which the pinned specification does not contain and Verity does not
  speak. Single attestations on the subnets are what crosses between the two clients, in
  both directions.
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
  three containers brings them back; their engine ports change.

## What is not done

- **The aggregator's duty**, and merging received aggregates into a block
  (`stark_merge_proofs`). On this devnet nobody would hear the first and nothing would
  feed the second. A committee whose aggregators are all Verity's is aggregated by no one.
- **Proving runs on the chain task**, inside `produce_block`. It is a few votes on a
  devnet; a real committee would need it off that task and ahead of the slot.
- **Preregistration, the execution-layer exit and the builder flows have met no real
  block.** Unit tests only.
- **The fork transition itself** (`upgrade_to_pq`) has run on no chain: the devnet starts
  in the fork.
- **Keystores** (ERC-8519) are not read; seeds are given raw.
- **Kani**: no harness covers the new arithmetic yet.
