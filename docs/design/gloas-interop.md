---
title: Gloas Interop
last_updated: 2027-01-02
tags:
  - gloas
  - networking
  - p2p
  - interop
  - state-transition
  - fork-choice
  - engine-api
  - validator
  - gossip
  - data-availability
  - discovery
---

# Gloas Interop

> Status: stage 1 (wire level), stage 2 (following the chain), stage 3 (the Engine API
> and validator duties) and stage 4 (aggregation, builders' bids, data columns, gossip
> relay, discovery) implemented in `crates/verity-types/src/beacon/`,
> `crates/verity-chain/src/beacon/`, `crates/verity-crypto/src/bls.rs`,
> `crates/verity-p2p/src/beacon/` and `crates/verity-node/src/beacon/`, started with
> `verity beacon`. Read against consensus-specs **v1.7.0** (2026-12-22; `v1.7.0-beta.5`,
> the revision Lighthouse `v8.4.0-rc.2` tracks, until then), not `master`. The devnet
> verification below was made at `v1.7.0-beta.5` and has not been repeated since: what
> `v1.7.0` changes on the wire is that a list longer than the `LIMIT` its type declares no
> longer decodes. Verified against a Lighthouse + geth devnet on 2026-12-20, stage 3
> by running Verity as the validator client and beacon node of 32 of its 192 validators.
> Stage 4 (decisions 15 to 19) adds `crates/verity-chain/src/beacon/{gossip,das}.rs`,
> `crates/verity-crypto/src/kzg.rs` and `crates/verity-node/src/beacon/discovery.rs`, and
> was verified the same day on a devnet whose blocks carry blobs — everything but the
> builders' bids, which had no builder to come from.

## Why this exists, and why it is small

Verity was built as a leanSpec consensus client. Moving it to the beacon chain's Gloas fork
in one rewrite was tried and produced a change too large to hold in one head. This document
records the replacement: Gloas support arrives in stages, each one small enough to verify
against a real peer, and each one **additive** — the lean client beside it keeps building,
keeps passing its tests, and is removed only when the Gloas node can stand in for it.

Stage 1 is the outermost layer only: *Verity and a Gloas Lighthouse can talk to each other.*
Stage 2 puts a consensus client behind that wire: *Verity follows the chain Lighthouse
builds — same head, same justified and finalized checkpoints, epoch after epoch.* It is a
**follower**: it holds no validator keys and has no execution engine, and the sections
below say exactly what that leaves unverified. Stage 3 gives it an execution engine and
validator keys. Stage 4 makes it a participant in the network rather than a listener with
keys: *it aggregates, takes builders' bids, keeps, fetches and serves data columns, relays
the gossip it validated, and finds its peers by discovery.*

## Decisions

1. **Join from a Gloas checkpoint, and from nowhere else.** The node fetches the finalized
   `BeaconState` and `SignedBeaconBlock` over the Beacon API
   (`/eth/v2/debug/beacon/states/finalized`, `/eth/v2/beacon/blocks/finalized`) and refuses
   to start unless the state's fork version is Gloas. Consequently no pre-Gloas container
   exists in the tree, and none is planned. As in the [Sync Pipeline](sync.md), a failed
   checkpoint fetch is fatal.
2. **Mainnet preset only.** SSZ lengths are compile-time constants in
   `verity_types::beacon::preset`; a `config.yaml` whose `PRESET_BASE` is not `mainnet` is
   refused rather than misread.
3. **The lean code is not touched.** Beacon containers live in a `beacon` module of
   `verity-types`; the beacon wire in a `beacon` module of `verity-p2p`, reusing the lean
   req/resp framing helpers; the runtime in a `beacon` module of `verity-node`. The only
   shared-code changes are visibility, one generic parameter on `NetworkEvents`, and the
   libssz bump below.
4. **Nothing unverified is believed — and what is verified is stated.** Every block runs
   the Gloas state transition with its BLS checks and must reproduce its own `state_root`;
   every payload envelope must carry the builder's signature, match the bid its block
   committed to, and — since stage 3, given an engine — execute (decision 7). So `Status`
   reports the head fork choice picked and the finalized checkpoint the store holds. Until
   stage 4 neither data availability nor the gossip validation rules were checked, and so
   nothing was relayed: forwarding a message says "I validated this". Both are checked now
   (decisions 16 and 18). What remains withheld:
   - the block and envelope by-range protocols are still outbound-only, so a peer asking
     Verity for blocks is told "unsupported protocol".
5. **libssz 0.3.0.** Gloas containers are EIP-7688 progressive containers. libssz 0.2.2
   merkleized them with the subtree and the remainder swapped relative to the current
   EIP-7916 text; every Gloas root came out wrong while every byte round-tripped. 0.3.0
   fixes the order and adds `#[ssz(progressive_container)]`. A progressive list has no
   capacity, so `v1.7.0` puts a list's bound on its type (`class Attestations` with
   `LIMIT = MAX_ATTESTATIONS_ELECTRA`) and has decoders refuse a longer one, where
   `v1.7.0-beta.5` counted in `process_operations` and on gossip. libssz has no such
   type; `verity_types::beacon::limit::Limited` wraps the list and checks the count when
   it decodes, and the lists are named as the specification names them
   (`Attestations`, `Withdrawals`, …). The counting in the transition is gone with the
   specification's.

6. **The transition is a pure function in `verity-chain`, with its capabilities passed
   in.** `verity_chain::beacon` transcribes `process_slots`, `process_epoch`,
   `process_block`, `verify_execution_payload_envelope`, fork choice and the validator's
   duties. It stays free of crypto and network dependencies, as the lean STF beside it is:
   signature checks go through a `Bls` trait (`verify`, `fast_aggregate_verify`,
   `aggregate_pubkeys`, `aggregate_signatures`) that `verity-crypto` supplies from `blst`
   (`min_pk`, the proof-of-possession ciphersuite), and execution through an
   `ExecutionEngine` trait (decision 7). Network parameters the transition reads come from
   `config.yaml` as a `ChainConfig`; a key the file omits keeps its mainnet value.
7. **Execution is asked of an engine; without one the node follows optimistically.** An
   envelope is first checked for everything the beacon state can decide — signature, block
   root, bid `block_hash`, parent hash, `prev_randao`, timestamp, withdrawals root, the
   execution requests root — and then put to the engine (`engine_newPayloadV5`). The answer
   is one of three: valid; invalid, and the envelope is rejected; or *not judged* — the
   engine is syncing, unreachable, or absent — and the payload is admitted
   **optimistically**. The store knows which heads rest on an unjudged payload
   (`Store::is_optimistic`), and no duty is performed on one. The engine is told the head
   (`engine_forkchoiceUpdatedV4`) whenever the execution block it ends in moves, and a
   `VALID` answer clears the optimism of that whole chain. An `INVALID` answer *there*
   cannot be acted on — the store cannot unwind a payload it admitted — so the head stays
   optimistic and the node stops signing; that is safe and not live, and is a known gap.
   The client lives in `verity_node::beacon::engine` (JSON-RPC, HS256 JWT); the JSON shapes
   were read from the Lighthouse and geth sources, not from a published Gloas Engine API
   text, and will move when those do. Data availability is checked before the engine is
   asked (decision 18).
8. **One writer.** The fork-choice store is owned by a single chain task
   ([Concurrency](concurrency.md), Decision 1), on a blocking thread because an import is
   tens of milliseconds of CPU. Range sync and gossip reach it through a bounded channel
   and read its published view (`head`, `justified`, `finalized`) without a lock. There is
   no separate verification stage in front of it: the beacon transition cannot check
   signatures first and apply after (a deposit's signature decides whether a validator
   exists), so hoisting the signatures that *can* be batched is a later optimisation.
9. **Sync is by range, triggered two ways.** A peer whose `Status` is ahead is synced from
   the head's slot (inclusive — the head's own envelope may be the missing piece) in
   batches of blocks, then envelopes, each block imported before its envelope. A gossip
   block that does not link — unknown parent, or built on a parent payload not yet seen —
   triggers the same sync from the peer that forwarded it, then one retry. A peer whose
   chain does not link to what the node holds is synced once more from the finalized
   block: one on another fork, and one that went on with a payload this node missed and
   then left out of its own next block. That payload is below the head, so the range from
   the head does not bring it.
   That one is the last resort. When gossip has not brought a block's payload by the time
   the PTC votes, 9 s into the slot, the peer that forwarded the block is asked for it by
   root, and so is the peer whose block builds on a payload that is missing. The next
   block, this node's own included, then has its parent's payload. An envelope that
   overtakes its block on gossip is kept until the block arrives, and its verdict with it:
   what gossipsub is told to ignore it cannot pass on later (decision 22). Every one kept
   for the block is judged then, so a forged one cannot stand in the real one's place. What
   is kept cannot be checked yet, so it is bounded (`chain/early.rs`): sixteen envelopes and
   11 MiB a peer, 64 MiB in all, and nothing for a slot that is over. A peer over its share
   loses its own; when all is full the peer with the most gives way.
10. **Fork choice is the specification's, less proposer re-orgs.** Stage 2 had only the
    part needed to follow. A validator's votes and proposals depend on the rest, so stage 3
    added it: store time (`on_tick`, at slot granularity), block timeliness and the
    proposer boost with its `should_apply_proposer_boost` guard, unrealized justification
    and the `filter_node_tree` viability filter, PTC vote tracking from blocks and gossip
    with `should_extend_payload` and `should_build_on_full`, votes from gossip aggregates
    (counted from the slot after their own), and equivocating indices from the attester
    slashings blocks carry. Still omitted, and named so they are not mistaken for done:
    `get_proposer_head` (re-orging a late block is optional; a proposer here builds on
    `get_head`), and the justified checkpoint's state (weights are read from the justified
    block's state). A *target's* checkpoint state is kept, for one case only: an
    attestation whose block is more than an epoch older than its target — a chain with an
    epoch of empty slots — is read from the target block's state advanced to the target
    epoch (`Store::target_state`). Every other attestation is read from its block's own
    state, which already knows the shuffling, so nothing is copied on the ordinary path.
    `is_data_available` is the caller's gate in front of `on_execution_payload_envelope`,
    not the store's (decision 18).
11. **Duties are derived purely and performed on the clock.**
    `verity_chain::beacon::validator` answers, from the store alone, what is owed in a slot
    and exactly what is signed; it holds no key and reads no clock.
    `verity_node::beacon::duties` is one task driven by the slot clock
    ([Concurrency](concurrency.md): duties follow the clock, never an import). At each
    deadline it asks the chain task, signs, hands the product back to the chain task —
    through the same queue as everything else, but waiting for room instead of being
    dropped — and publishes it:

    | When in the slot | Duty |
    |---|---|
    | start | propose: `forkchoiceUpdated` with payload attributes, `engine_getPayloadV6`, a self-build bid or a builder's, the block filled from the pool, and two seconds later the payload's envelope and its data columns (decision 22); announce proposer preferences (once an epoch, decision 17) |
    | 25 % | attest to the head (`SingleAttestation` on its subnet); sign the head root as a sync-committee member |
    | 50 % | as a selected aggregator, broadcast the committee's aggregate or the sync subcommittee's contribution (decision 15) |
    | 75 % | as a PTC member, say whether the slot's payload arrived in time and its data is here |

    A node's own block goes through the same import as anyone's before it is published: a
    block this node would reject is never sent. Nothing is signed while a range sync is
    running — and a sync runs until the node stands level with the peer's *current* head,
    not the one it named at the handshake — while the head is more than an epoch behind
    the clock, or while the head is optimistic. This is a weaker notion of "synced" than a
    peer-wide one: it trusts the one peer being synced from.
12. **A proposal is filled from a pool the chain task owns.** Attestations, aggregates, PTC
    messages, sync-committee messages and contributions from gossip are verified as far as
    *including* them requires — the signature of the votes themselves — and kept until no
    block can carry them. That is decided before, and apart from, whether the message is
    relayed: an aggregate's votes are valid votes whoever aggregated them, so they are
    counted and pooled even when the aggregator's selection proof or outer signature then
    fails and the message goes no further (decision 16). Each candidate attestation is tried against the state before
    it enters the block, and if the filled block still does not transition the proposer
    falls back to a bare one — a bare block is a proposal, a missed slot is not. No check is
    made that an aggregate adds a vote the chain does not already have, so a block may
    carry attestations that earn its proposer nothing.
13. **Keys are a devnet's; slashing protection is not optional.** `--validator-keys` names
    a file of raw BLS secret keys, one per line: no EIP-2335 keystore, no remote signer.
    The lean node persists no signing state because the lean chain cannot slash
    ([Key Management](key-management.md)); the beacon chain can, so
    `verity_node::beacon::signer` keeps, per validator, the highest proposal slot and the
    highest attestation source and target, signs only above them, and syncs the record to
    disk before the signature leaves. A validator it has never seen starts at the slot and
    epoch of first sight, so nothing another signer did earlier in that epoch can be
    contradicted. It is not an EIP-3076 interchange and imports none. The keys and the record
    are locked for as long as the node runs, and a second node that is given either does not
    start ([Validator Keys](../src/getting-started/validator-keys.md)).
14. **What a validator here does not do.** Through stage 3 this list held aggregation,
    builders' bids, data-column sidecars and subnet subscription; stage 4 removed them
    (decisions 15 to 19). What is left: it never re-orgs as proposer (decision 10), it
    builds no payload *as a builder* for another proposer, and its key handling and
    slashing protection are a devnet's (decision 13). **It is still a devnet validator**:
    what it holds is in memory, and it has met no adversary.
15. **Aggregation needs the subnets, so the node joins all of them.** An aggregator
    aggregates what it heard. The node therefore subscribes to all 64
    `beacon_attestation_{subnet}` topics and the four `sync_committee_{subnet}` topics,
    validates what arrives on them like any gossip (decision 16), and pools it: a
    `SingleAttestation` as a one-voter aggregate merged with the disjoint ones already
    held, a `SyncCommitteeMessage` as a one-member contribution merged the same way (its
    signature once per seat the member holds, which is what a block's aggregate is
    verified against). Half way into the slot (`AGGREGATE_DUE_BPS_GLOAS`,
    `CONTRIBUTION_DUE_BPS_GLOAS`) each of the node's validators signs its selection proof
    — the slot under `DOMAIN_SELECTION_PROOF`, a `SyncAggregatorSelectionData` under
    `DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF` — and, where `is_aggregator` /
    `is_sync_committee_aggregator` selects it, broadcasts the widest aggregate the pool
    holds for its committee or subcommittee. Joining every subnet is a validating
    node's answer to its duty subnets, which the specification has it join one at a time.
    A follower joins the two long-lived subnets its identifier gives
    (`validator::subscribed_subnets`, since 2026-12-22) and no sync-committee subnet;
    `MetaData` and the ENR say truthfully what is joined.
16. **A message is relayed when its handler accepted it.** Gossipsub holds a received
    message until the application reports a verdict. The wire crate cannot give one — it
    has no chain — so the message leaves as an event with its message ID, the node decodes
    it and puts it to the chain task, and the task's answer is reported back
    (`BeaconHandle::report`). `verity_chain::beacon::gossip` transcribes
    `validate_*_gossip` for aggregates, attestations, sync messages, contributions,
    proposer preferences, bids and payload envelopes, each joined to the handler the
    message is for; blocks and PTC messages are validated by the fork-choice handlers
    themselves — a block is relayed once its whole transition held — with only their
    first-seen rules added (one block per proposer and slot, one PTC message per member
    and slot). An envelope is relayed once it was held to its block and bid, after the rules
    the store does not hold:
    first seen from its builder, request, withdrawal and transaction counts within their
    limits, no empty transaction, and a block hash that is the hash of the header the
    payload describes (`block_hash.rs`: RLP, Keccak-256 and the ordered trie root, checked
    against the libraries the specification itself calls). None of that needs an engine,
    so a node that only follows refuses such a payload too. Nor does it need the payload's
    data columns: the specification's rule names none, and the import waits for them, not
    the relay (decision 18). Three simplifications, each
    deliberate:
    - **Accept or ignore, never reject.** `REJECT` differs from `IGNORE` only in scoring
      the sender down, and no peer scoring is configured. A peer that sends invalid gossip
      is not forwarded and not penalized.
    - **An attestation's committees are read from its target's state**
      (`Store::target_state`), which is what fork choice counts the vote by, where the
      specification's gossip rules read the head's. Sync-committee messages and
      contributions are read from the head's, as specified: the block they sign need not
      be held.
    - **A vote that the payload is present is relayed only once an engine judged that
      payload**, so a node without an engine counts such votes and passes none on.

    A verdict is only worth something while gossipsub still holds the message, and a late
    one can do harm: a sync message forwarded a slot late is an invalid message to the
    peer that receives it. So the node reports no verdict older than
    `verity_p2p::beacon::VERDICT_WINDOW` (three seconds), and the chain task is kept fast
    enough to answer inside it — `get_head` runs at once after a block, a payload or a
    column, and after votes only when the queue is empty.

    **An epoch's proposer preferences are judged by one look at its proposers**
    (`gossip::EpochProposers`: who proposes each slot, and with what key), kept by epoch
    and dependent block. Reading them takes the dependent block's state across an epoch,
    and all of an epoch's messages come at once, in front of its first block. What a peer
    forges costs no more than that either: a message is looked at only when it names a
    block the chain holds and the epoch's shuffling can depend on.
17. **A builder's bid is taken when the operator asks for builders, and when it pays
    more.** A bid passes gossip validation only against the proposer's announced
    preferences, so announcing them is the switch: `--target-gas-limit` makes the node
    broadcast `SignedProposerPreferences` (fee recipient, target gas limit) for every slot
    the lookahead gives its validators, once an epoch, each through the same validation a
    peer's would pass. Validated bids are kept, the best per slot, parent block and parent
    payload. At proposal the engine still builds a payload; the best bid replaces it when
    `bid.value` exceeds the engine's `blockValue`, the block is produced around the
    builder's signed bid, and the node reveals nothing — the payload and its columns are
    the builder's. A bid the block does not transition with falls back to the self-built
    payload. Without the flag nothing is announced and every proposal is self-built, with
    the gas limit left where it is. Not done: trusted payments (`execution_payment` must
    be zero, as gossip requires), and choosing by anything but value.
18. **Data availability is sampled over the columns the node keeps.** A node samples
    `max(SAMPLES_PER_SLOT, custody_group_count)` columns; the custody count here is never
    below `SAMPLES_PER_SLOT` (8, and `VALIDATOR_CUSTODY_REQUIREMENT` or one group per 32 ETH
    of its validators' effective balance when it validates), so what it samples is what it
    keeps. The columns follow from the ENR's node identifier (`get_custody_groups`; one
    column per group). `verity_chain::beacon::das` holds the sidecars and the rule;
    `verity_crypto::kzg` checks each one (`verify_cell_kzg_proof_batch`, through
    `rust_eth_kzg`) against the commitments in its block's bid.
    - **In**: the node joins `data_column_sidecar_{subnet}` for its columns. A payload
      envelope from gossip is judged and passed on as soon as its block is here, and
      imported only when every kept column of that block is here and verified. Until then it
      waits in the chain task, verified (`chain/payloads.rs`), eight slots at most. Half a
      second after it was passed on the columns still missing are asked of the peer that
      forwarded it (`data_column_sidecars_by_root`). A range sync asks the peer for the node's columns
      over each batch that has a block with blobs (`data_column_sidecars_by_range`).
    - **Ahead of its block** a column is kept until the block comes, and then judged and
      passed on (`chain/columns.rs`): gossipsub does not bring it again. The specification
      says a node SHOULD queue at least one per peer and subnet, and one is what is kept,
      the newest: some 44 KB at 21 blobs. In all it is 8 MiB a peer and 32 MiB, by the rule
      for envelopes (decision 9). Kept is only what a block could make valid: on its own
      subnet, for this slot or the last, with no more cells than a block may have blobs and
      a proof for each. One whose block comes after `VERDICT_WINDOW` is kept for this node
      alone: gossipsub has let go of it, and takes no second copy to send. So the
      specification's MUST that a queued one is sent on holds within that window. Its MUST
      that whoever sent an invalid one is downscored does not: nothing here scores peers
      (decision 16).
    - **Before and after** (2027-01-02, #132 to #134). A relay that knows one node alone,
      and a follower behind it, once for the former build and once for this one, side by
      side. Most blocks had 6 to 15 blobs. Beside Lighthouse on Gloas (`orb-devnet-1` images), and
      beside Silver on `pq-devnet-5`, as the two share no fork:

      | | Before | After |
      |---|---|---|
      | Payload through the relay, Lighthouse sending 50 Mbit/s, median and most | 340, 1049 ms | 60, 603 ms |
      | The same at 5 Mbit/s: payloads the follower heard at all | 6 of 33 | 33 of 33 |
      | PTC votes for a payload seen in time whose last column came after 6 s | 0 of 16 present | 15 of 15 |
      | Columns that reached a relay behind Silver ahead of their block | 111 of 216, dropped | 112 of 216, kept |
      | The same slots: all eight columns heard behind the relay | 10 of 27 | 27 of 27 |
      | The same slots: requests for columns by root, of the relay | 17 | 0 |

      Resident memory was the same within its noise, 0.4 to 1.2 GB.
    - **Out**: both column protocols are served from what is held. A proposer that
      self-builds extends the engine's blobs into cells (`compute_cells`; the proofs come
      from `engine_getPayloadV6`'s bundle), publishes all 128 sidecars and keeps its own.
      Most of them may be out by then: a client whose execution client had the blobs sends
      the columns it keeps as soon as it has the block (`specs/fulu/p2p-interface.md`,
      "Distributed blob publishing"). `data columns published` counts those as
      `out_already`, and gossipsub's warning of a duplicate is kept for what should have no
      second sender, and for a column that was refused here.
      The envelope and the sidecars are published *before* the node verifies its own
      columns — the one place it publishes what it has not yet checked. The check takes
      seconds for a full block and the payload is due at the PTC's deadline; an engine
      whose proofs do not match its own blobs is found by every other node as well, and
      the payload is then left out as if it had never been revealed.
    - **PTC**: `blob_data_available` is that same rule for the slot's block.
      `payload_present` is about the envelope alone: whether it was *seen* before
      `PAYLOAD_DUE_BPS`. An envelope carries the time it arrived through every wait
      (`chain::SeenEnvelope`), so one seen at 4 s whose last column comes at 7 s is voted
      present, and so is one whose columns have not come by the vote, which then says
      `blob_data_available = false`. One fetched by root counts from when the answer came.
    - **The exception, stated**: a payload fetched *by range* is imported with whatever
      columns the serving peer had. The chain it is fetched from has already built on that
      payload, and one peer need not keep this node's columns; choosing sync peers by the
      custody they advertise is what closes this, and is not done. The custody count is
      fixed at startup; sidecars live in memory and go when their block is pruned at
      finalization, not after the specification's retention window.
19. **Peers are found by discv5.** `verity_node::beacon::discovery` runs sigp's `discv5`
    on the UDP port numbered as the TCP port, serving a record that carries `ip`, `tcp`,
    `udp`, `quic`, `eth2`, `nfd`, `attnets`, `syncnets` and `cgc`. `--bootnode <ENR>` seeds
    the table. While the node has fewer than sixteen peers it walks toward a random
    identifier every ten seconds and dials every record on its fork digest that names an
    IPv4 address and TCP port. Records are *not* chosen by the subnets or custody they
    advertise. `--disable-discovery` turns it off. `discv5` 0.12 is used because it is the
    line built on the `enr` and RustCrypto versions already in the tree.
20. **Blocks and envelopes are served from what the chain task holds.** A peer that
    missed a block on gossip asks for it by root, and one that is behind asks by range;
    a client that is refused either gives the peer up (Lodestar bans it, Nimbus drops
    it). All four protocols are answered — `beacon_blocks_by_range`,
    `beacon_blocks_by_root`, `execution_payload_envelopes_by_range` and
    `execution_payload_envelopes_by_root`. The chain task keeps each signed block the
    store took and each envelope whose payload it verified, as they arrived, and drops
    them with the store's own pruning at finalization. By range, blocks are those of the
    chain the head ends, and envelopes only those of payloads that chain went on with —
    the next block built on it, or the head is the full node
    (`Store::canonical_payloads`); by root, whatever is held, a verified payload that still
    waits for its columns included (since 2027-01-02, #146): it was passed on, so a peer may
    know that it is here. `Status` therefore names the
    finalized block's slot as `earliest_available_slot`, not the anchor's (and the slot
    after the anchor until finality passes it: the checkpoint brought the anchor's state,
    never its block). That is short of `MIN_EPOCHS_FOR_BLOCK_REQUESTS`: a node further
    behind than this node's finalized block cannot sync from it — unless the node was
    given a data directory, in which case what was finalized is served from there and
    `earliest_available_slot` is where that begins (decision 21). A request is answered
    with nothing while the chain task's queue is full, there is no limit on how often a
    peer may ask, and the node itself still asks by range only.
    - **By root, envelopes and columns are waited for, up to four seconds.** A peer asks
      the moment it has the block: Nimbus for the envelope within a few hundred
      milliseconds of the block, Lighthouse for the columns as soon as this node has
      handed it the block by root. The proposer publishes both seconds later, so "none
      held" is a true answer at that instant — and one both clients score down. Nimbus
      drops a peer after a handful of empty envelope answers; Lighthouse takes ten
      points for a column answer shorter than it expected
      (`NotEnoughResponsesReturned`) and disconnects at the third. The request is
      therefore looked at again every half second while less is held than it names
      (for columns, than it names of this node's custody), and answered with what is
      there when the wait ends. Answering `ResourceUnavailable` instead was tried:
      Lighthouse does not score it for this protocol, but Nimbus drops the peer at
      once.

21. **What is finalized is written to disk, and nothing before it is** (2026-12-21).
    With `--data-dir` the node keeps a RocksDB database (`<dir>/beacon`) through
    `verity_db::beacon` — the lean repository's byte-level backend, with five tables of
    its own in a directory of its own, so neither database's format moved for the other.
    At each finalization the chain task writes, as one fsynced batch: the blocks from
    the last one written up to the finalized block, the envelopes of the payloads that
    chain went on with and their custody columns, a slot index, and the finalized state
    advanced to the first slot of its epoch.
    - **Why only finalized.** Until then a block may be orphaned, and it lives with the
      fork-choice store in memory as before. A restart loses the unfinalized blocks
      either way: the store is rebuilt from the finalized state and they are imported
      again from peers. Writing them earlier would buy nothing and need a deletion path
      for every re-org.
    - **A payload is settled by its child.** The finalized block's own payload is
      written at the *next* finalization, when the block built on it (or not) is itself
      final — the rule `ExecutionPayloadEnvelopesByRange` serves by.
    - **Restart.** A data directory that holds a finalized state is resumed from, and
      `--checkpoint-sync-url` is then not asked; the node range-syncs forward from that
      state. An empty one needs the URL once. To take a fresh checkpoint, remove the
      directory. Nothing checks the stored state against the weak-subjectivity period:
      a node stopped for longer than that must be given a fresh checkpoint by hand.
    - **Serving.** By range, slots below the finalized block come from the slot index
      and the rest from the store; by root, memory first and then the database.
    - **Pruning.** Blocks and envelopes older than `MIN_EPOCHS_FOR_BLOCK_REQUESTS`
      (33,024 epochs) and columns older than `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`
      (4,096) are deleted at finalization, walking the slot index from where the last
      deletion stopped.
    - **Not written**: the fork-choice store, the per-block post-states, the vote pool,
      the first-seen records. The anchor block's envelope is never received by a node
      that resumed from it, so that one payload per restart is absent from what is
      served. A write that fails is logged and the node goes on; it then serves and
      restarts from the last finalization that was written.
    - Without `--data-dir` nothing changes: everything is in memory and each start is a
      checkpoint sync.
    - **Run on 2026-12-21** beside two Lighthouse nodes: a node with a data directory
      followed for two hours with Lighthouse's head and finalized root, announcing the
      slot after its anchor as `earliest_available_slot`; stopped and started again
      without `--checkpoint-sync-url` it resumed from its own finalized state and
      re-imported 66 blocks; and a second Verity, started from an older copy of that
      directory with the first as its only peer, took 131 blocks and 130 envelopes by
      range from it — 63 of those slots below the first node's finalized block, held
      nowhere but its database. That devnet carried no blobs: columns are written and
      served by the same path but only the storage tests have exercised it.
22. **A payload waits for its block to get around** (2027-01-02, #126). The proposer
    published the envelope some 15 ms after the block. What a client does with an envelope
    whose block it has not imported differs, and the specification lets it: the gossip rule
    is IGNORE, and the client may queue it.
    - **Lighthouse does not pass it on.** It tells gossipsub to ignore the message and then
      queues it. Gossipsub drops an ignored message, so the accept after the block's import
      has nothing left to forward (`gossip_methods.rs`, the same in `orb-devnet-1`,
      `orb-devnet-2` and the release; sigp/lighthouse#10906 is open for it). Its own peers
      hear the payload from someone else, or ask for it.
    - **Prysm, Lodestar and Silver do**, once they have the block. With blobs, Prysm and
      Lodestar took 0.3 to 4.2 s for it.

    Measured at a follower that knows that client alone, with the envelope sent at varied
    times after the block (2027-01-01, no delay on the links, a Gloas devnet of the
    `orb-devnet-1` images, and one of `pq-devnet-5` for Silver):

    | Envelope sent after the block | Lighthouse | Prysm | Lodestar | Silver |
    |---|---|---|---|---|
    | 0 to 15 ms | 0 of 9 | 9 of 9 | 9 of 9 | 5 of 5 |
    | 25 to 75 ms | 6 of 10 | 10 of 10 | 10 of 10 | 4 of 4 |
    | 100 ms and more | 35 of 35 | 35 of 35 | 35 of 35 | 9 of 9 |

    The block's size is what the wait is for. On an Izar devnet of 2,048 validators, whose
    blocks grew to 2.3 MB, Lighthouse took up to 0.4 s to import one, and an envelope 200 ms
    behind a block of 1.6 MB was not passed on. With each Lighthouse node sending 50 Mbit/s
    at 40 ms, blocks of 2.3 MB were behind the second one after 1.3 s, and at 25 Mbit/s one
    of 1.9 MB after 1.8 s. At 50 Mbit/s, 500 ms were too little in 4 of 5 proposals, and 1 s
    and 2 s were enough in all 9. One second has nothing to spare: the payload came at the
    same moment as the block. The payloads were all but empty here.

    So the payload is revealed **two seconds after the block**, or when half the time is gone
    that the block left until `PAYLOAD_DUE_BPS`, whichever is sooner (`duties/reveal.rs`).
    Behind a block that comes after that, the next slot's start is what counts. A fixed
    wait, because gossipsub gives no sign that a peer has imported a message: peers do not
    send a block back to where they had it from, `IHAVE` goes only to peers outside the
    mesh, and `IDONTWANT` is sent on receipt.
    - The envelope goes out **before the data columns**. It counts only if it was seen by
      `PAYLOAD_DUE_BPS`; the columns have until the PTC votes. Behind twelve blobs' columns
      it reached the followers 38 to 130 ms after it was sent (medians), ahead of them 5 to 18.
    - The cells are computed during the wait, and the wait is a task of its own: the
      attestation of a late proposer is not held up.
    - **The payload is signed when its block is out**, and not before (2027-01-02). Each
      signature waits for a record synced to disk, some 30 ms on an idle disk and up to a second on a
      busy one, and the block had waited for both. The record is still there before either
      signature is, and stays there through a power cut: the file is synced, renamed into place,
      and its directory synced (`verity_crypto::durable`, 9 ms on an idle disk, 4.6 ms before
      the directory was). One block can be signed for a slot, the block commits to its payload, and
      `Signer::sign_payload` signs for the block the record has last, so there is no second
      payload to sign.
    - **A payload whose block goes out is owed, and a stop in between does not lose it**
      (`duties/owed.rs`). It is written beside the slashing-protection record, as
      `<record>.payload`, before the block is sent, and its signature behind it before the
      payload is. A node that starts again finds it. While the block is the head it reveals the
      payload, with the signature that was made if there is one. Once the chain went on it
      logs `payload never revealed` and lets go of it. A payload that could not be signed or
      imported is tried again in the same way, twice a slot. The file is renamed into place and
      not synced: after a power cut the slot is over anyway.
    - **What the wait costs a large payload** (2027-01-02, this branch on a Gloas devnet of the
      `orb-devnet-1` images: Verity, one Lighthouse node, a second one behind it, each sending
      50 Mbit/s at 40 ms, 6 to 12 blobs in most slots, blocks of 1 to 4 KB out at 1.0 to 1.6 s).
      When the payload was there, in seconds into the slot, where 6 is the end:

      | Payload | At the two Lighthouse nodes | At a Verity node behind either | PTC "present" |
      |---|---|---|---|
      | 0.8 to 1.1 MB, 5 of them | 3.6 to 4.2 | 4.1 to 4.6 | 23 of 23 |
      | 2.2 to 2.3 MB, 3 | 4.0 to 4.7 | 5.1 to 5.7 | 13 of 13 |
      | 4.0 to 4.9 MB, 6 | 4.3 to 7.1, late at the first in 1 of 6 and at the second in 2 | 6.5 to 9.1, all late | 19 of 21 |

      The next block built on each of them. Sent after half a second instead, the six of 4.1
      to 4.8 MB were at the Verity nodes after 4.6 to 7.2 s, and 3 of 6 in time. So at this
      speed payloads up to some 2 MB have the time, and larger ones would be better off with a
      shorter wait. A wait that depends on the sizes would serve both and is not done.
    - Columns that come before the block have the same fate at Lighthouse, by its source;
      this was not measured. They are sent after the envelope, so the wait covers them.

    **Before and after**, on that Izar devnet without the slow links, with the same code on
    `orb-devnet-1`: a Verity proposer that knows one Lighthouse node, a second one behind it,
    and another Verity validator that knows the second alone.

    | | Before | After |
    |---|---|---|
    | Payloads heard by gossip behind one Lighthouse node, and behind two | 0 of 16 | 9 of 9 |
    | PTC votes that the payload was there, of the Verity validator behind Lighthouse | 0 of 49 | 32 of 32 |
    | The same, of the Lighthouse validators | 265 of 276 | 138 of 138 |
    | Next block built on the payload | 16 of 16 | 9 of 9 |

    Lighthouse's own nodes mostly had the payload in time even so, by asking for it, and a
    Verity node asks at 9 s, after the vote. Blocks sent 4.0, 5.0 and 5.5 s into the slot on
    purpose had their payloads pass both nodes 0.25 to 1 s later, and every PTC vote
    (100 of 100 in 5 slots) for them. Between two Silver nodes (`pq-devnet-5`), where this
    machine's blocks came 3.4 to 5.9 s into the slot, all 21 payloads were heard, voted
    there (85 of 85) and built on.

23. **The state a slot begins with is reached once, and before the slot** (2027-01-02,
    #138). A proposal, the import of its block, the bids for it and the votes of an epoch's
    first slot all read the head's state at that slot. Each used to carry it there itself.
    - `Store::advanced` keeps it, by block and slot, until the slot after its own is over. A
      block and the number of empty slots behind it decide the state, so it cannot go stale.
      The next slot's is reached from it when its own stays empty.
    - **The chain task begins on the next slot's state half way through this one**, on a thread
      of its own (`chain/ahead.rs`). The slot's block is mostly here by then, and its payload
      does not change the state. A slot whose head changed at the last moment begins as it did
      before. One state is on its way at a time: what has begun cannot be stopped, and a newer
      head's waits behind it. Four are kept at most, so a node that catches up, and goes
      through a head a block, holds no more.
    - An import reads what is kept and keeps nothing, since a peer may send a block for any
      slot, on any block held.
    - **A block's proposer and signature are checked before its state is reached** (#144), with
      what the parent's state says: empty slots change neither the proposers it knows nor
      anybody's key. Two epochs and more behind the block it knows no proposer, and any
      validator's signature will do. Across the upgrade to a fork nothing is checked there. The
      transition checks it all again.
    - **The chain task crosses no epoch for a block** (`chain/distant.rs`). A block whose state
      is not there is held, and its state is reached on a thread of its own, one at a time, of
      a block on the head first. Any validator could stop the task for 4 s at 45,000
      validators otherwise, with each block it signed on a parent two epochs old. Of gossip 16
      blocks are held, and one a validator. A block this node asked for always is. When the
      thread fails or cannot be begun, the blocks that wait for it are refused, and one that is
      given again is tried again: the rest of the chain may come after it.
    - **What was reached once tells whose turn it is from then on**
      (`Store::remember_proposers`, by block and epoch), so a block of somebody else is refused
      without a state.
    - **A bid's signature is checked before its state is reached.** The specification has it
      last, and the outcome is the same: a message passes when every check does, and empty
      slots change neither the registry of builders nor the fork. Across the upgrade to a fork
      they do, and there the signature is checked after. So nobody but a builder can have a
      state reached, save across such an upgrade, and for two slots on the head at most.
    - **A bid does not make the chain task wait.** While its state is on its way a signed bid is
      held, one of 64 at most, and judged when the state is here (`chain/bids.rs`). Any other is
      refused at once.

    Building and importing the first block of an epoch, in a release build, with all of the
    validators active, after one empty slot, without the engine and the proof:

    | Validators | Before | Reached once | Reached before the slot |
    |---|---|---|---|
    | 192 | 0.11 s | 0.08 s | 0.03 s |
    | 45,000 | 3.5 s | 1.3 s | 0.13 s |
    | 200,000 | 15.8 s | 5.7 s | 0.58 s |

## What the wire needs that is easy to get wrong

- **Fork digest** (Fulu, EIP-7892): `compute_fork_data_root(version, genesis_validators_root)`
  XOR `sha256(u64le(blob epoch) ‖ u64le(max blobs))`, first four bytes. It depends on the
  `BLOB_SCHEDULE` entry in force, so it is computed from `config.yaml`, not from the fork
  version alone. It is computed once at startup; a blob-parameter-only fork mid-run needs a
  restart.
- **`config.yaml` cannot be read as generic YAML.** Generated configs write
  `DEPOSIT_CONTRACT_ADDRESS` as an unquoted 160-bit hex integer. `NetworkSpec` deserializes
  a typed subset and skips the rest.
- **Protocol versions.** `status/2` (with `earliest_available_slot`), `metadata/3` (with
  `custody_group_count`), `beacon_blocks_by_range/2`, `execution_payload_envelopes_by_range/1`,
  `ping/1`, `goodbye/1`. Lighthouse treats an unsupported `Status`, `Ping` or `MetaData` as
  fatal for the peer.
- **A req/resp message of length 0 has two forms**, and both are read (issue #113). Observed
  2027-01-01 with the `orb-devnet-1` images and a Silver built from its `pq-devnet-5`
  branch, `00` being the length and `id` the ten bytes of the Snappy stream identifier:

  | Client | Writes | Reads `00` | Reads `00 id` |
  | --- | --- | --- | --- |
  | Lighthouse `8.4.0-rc.2` | `00` | yes | yes |
  | Prysm `7.5.0-rc.2` | `00` | over TCP; over QUIC only when the end of the stream comes later | yes |
  | Lodestar `2.0.0` | not seen | yes | yes |
  | Silver `0.1.0-alpha.27` | not seen | a request without roots no, an error not tried | a request without roots no, an error yes |

  What the first two write is from their code at the images' commits, Lighthouse's network
  service and Prysm's encoder, because neither node sends an empty message by itself.
  Prysm's QUIC stream reports the last byte and the end together, and its length reader
  takes that for a failure: a request `00` costs the peer score, and an error `03 00` reads
  as an empty success. So this node writes the identifier, and an error should have a text.
- **A request ends with the stream.** Bytes behind it make it invalid, and a request that
  cannot be read is answered with `InvalidRequest`. Reading one therefore waits for the
  requester to close its side, which all four clients above do at once, for the empty
  `MetaData` request too.
- **The frames of a payload of `n` bytes take at most `32 + n + n/6` bytes**, skipped frames
  and the identifier included. Writers add ten bytes and eight per 64 KiB, so the closest
  they come is 14 bytes, at `n = 1`. The lean network keeps leanSpec's `n + n/6 + 1024`.
- **`custody_group_count` must be at least `CUSTODY_REQUIREMENT` (4).** Lighthouse answers
  zero with `Goodbye(Fault)` and a ban, twenty seconds after the handshake. Verity
  advertises what it keeps (decision 18), which is never below eight.
- **A gossip verdict has a deadline.** Gossipsub keeps a message awaiting validation only
  while it is in the message cache (about four seconds at these parameters); a verdict
  reported later forwards nothing.
- **ENR values are RLP.** `eth2`, `nfd`, `attnets` and `syncnets` are byte strings holding
  SSZ; `cgc` is an integer (big-endian, no leading zeros). Decoding `eth2` as a list of
  bytes fails silently.
- **TCP as well as QUIC.** Containerized devnets publish the TCP port; the lean network is
  QUIC-only. The `tcp` feature of libp2p is enabled for the beacon swarm.
- **Being dialed needs an ENR.** With `--enr-address` the record carries the address from
  the start — the form Lighthouse's `POST /lighthouse/add_peer` and `--boot-nodes` take;
  without it discovery fills the address in from what peers report.

## Verifying it

Conformance of the containers is checked against a live Lighthouse rather than a fixture
release: `VERITY_GLOAS_VECTORS` names a directory holding `state.ssz` / `state.root`,
`block_<slot>.ssz` / `block_<slot>.root` and `envelope_<slot>.ssz` fetched from the Beacon
API, and `cargo test -p verity-types --test gloas_devnet_vectors` compares decode,
re-encode and `hash_tree_root` with Lighthouse's own. Without the variable the tests skip.

### The consensus-spec vectors

The specification's own vectors are replayed too: release `v1.7.0` of
`ethereum/consensus-specs`, assets `mainnet.tar.gz` and `general.tar.gz`, sha256-pinned in
`crates/verity-chain/consensus-spec-tests.sha256` and bumped by hand with the
specification revision. `VERITY_CONSENSUS_SPEC_TESTS` names the directory both were
extracted into (the one holding `tests/`); without it every harness skips. They are run
locally, in release mode, and not in CI (owner decision 2026-12-21): the archive is a
gigabyte and the run takes several minutes.

```bash
VERITY_CONSENSUS_SPEC_TESTS=<dir> cargo test --release \
  -p verity-chain -p verity-crypto -p verity-p2p
```

| Harness | Runner | Cases |
| --- | --- | --- |
| `verity-chain` `beacon_spec_ssz`, `verity-p2p` `beacon_spec_ssz` | `ssz_static` | 59 containers × 5 |
| `verity-chain` `beacon_spec_transition` | `operations`, `epoch_processing`, `rewards`, `sanity`, `finality`, `random` | 743 |
| `verity-chain` `beacon_spec_fork_choice` | `fork_choice` | 55 |
| `verity-chain` `beacon_spec_networking` | `networking` (custody, ten gossip topics) | 286 |
| `verity-crypto` `beacon_spec_bls` | `general/altair/bls` | 20 |

Every harness names each handler it runs and fails on one the archive holds and nobody
names, so a vector cannot go unrun unnoticed. What is deliberately not run is named in
the same place, with its reason:

- **`fork` and `transition`** start from a Fulu state. There is no pre-Gloas container
  (decision 1), so their inputs cannot be decoded.
- **`light_client`**, and the `LightClient*`, `Eth1Block`, `PowBlock`, `MatrixEntry`,
  `PartialDataColumn*` and `NewPayloadRequest` containers of `ssz_static`: protocols and
  machinery Verity does not have.
- **The gossip topics Verity does not subscribe to**: the four operation topics and
  partial data columns.
- **The minimal preset** (decision 2).

Gossip validation is compared on one question — is the message passed on — because that
is the only answer Verity gives (decision 15): `valid` must be accepted, `ignore` and
`reject` must both be refused. Of 270 gossip cases, 220 agree. The other 50 are listed by
name and cause in `KNOWN_DIFFERENCES` of `beacon_spec_networking.rs`, and the harness fails
when one of them starts agreeing as well as when a new one differs:

| Cause | Cases | Direction |
| --- | --- | --- |
| The case sets the finalized checkpoint by fiat, which the store cannot be told | 20 | harness limit; 17 are bids refused because no builder is active, 3 are taken that the specification ignores |
| The clock is the slot, not the millisecond: a message at the far edge of a disparity window | 10 | 8 refused that the specification takes, 2 taken that it ignores |
| The store's clock does not run backwards: the case holds a block of a later slot than its messages are heard in | 3 | harness limit; the bid's own rules are not reached |
| A block is relayed only once its whole transition held | 16 | refused that the specification forwards |
| A bid on the head's parent, beside an equivocating head (no `get_proposer_head`) | 1 | refused that the specification takes |

None of what remains is a message Verity vouches for and the specification rejects. The
two rows that are not harness limits are both design decisions of this record: the slot
clock (the gossip functions take no time of their own) and decision 15's rule for
blocks. Closing the first means passing the time in milliseconds to every
`validate_*_gossip`; closing the second means a `validate_beacon_block_gossip` of its
own, run before the transition.

Twenty-one cases that differed when the vectors were first wired in were closed by
changing the node (2026-12-21):

- **Ten envelopes forwarded that the specification rejects** — too many transactions or
  requests, an empty transaction, a block hash that is not the header's, a second copy.
  The envelope's gossip rules are now checked before its handler (decision 15).
- **Five sync contributions refused** because the block they sign was not held: the
  committee is read from the head's state, as it already was for a sync message.
- **Six attestations and aggregates refused** because the attested block was two epochs
  older than the target: the target's checkpoint state is computed for that case.

What the vectors found, and what changed for them:

- `DataColumnSidecar` is a plain `Container` in Gloas, not a `ProgressiveContainer`: its
  bytes were right and its root was not.
- `calculate_committee_fraction` leaves slashed validators out of the committee weight
  the proposer boost and the re-org thresholds are fractions of.
- `initiate_validator_exit` refuses a withdrawable epoch that overflows instead of
  wrapping.
- `compute_balance_weighted_selection` must terminate for candidates that all have a
  zero effective balance (a zero weight meets a zero random value); a guard that refused
  such a selection outright is gone.
- `on_payload_attestation_message` drops a vote whose slot is not its block's instead of
  refusing it; the chain task still refuses it for relay.
- **The anchor has a FULL node only when a block in the store builds on one.** The
  specification's store starts with no payload verified, so its head at the anchor is
  EMPTY; a node joined from a checkpoint must still accept the chain that built on the
  anchor's payload, which it can never verify. Both hold when the anchor's payload counts
  as present exactly once something is seen to build on it.
- `Store::on_attester_slashing` exists for a slashing from the wire, with its signature
  checks; nothing in the node calls it yet.
- `Store::on_execution_payload_envelope` holds a second copy of a payload it already
  verified to the block as it did the first, instead of answering `Ok` unread.

The execution block hash is checked against the specification's computation, not
against a running execution client: every envelope the vectors call valid passes it,
and the unit tests compare trie roots and a header hash with `rlp` and
`trie.HexaryTrie`. Whether geth's header at the devnet's image has the same field list
is the first thing to look at if a node refuses payloads with `the payload's block hash
is not the hash of its header`.

Running against Lighthouse (needs docker and [Kurtosis](https://docs.kurtosis.com/)):

1. Start a devnet with ethereum-package: two `lighthouse` (`ethpandaops/lighthouse:unstable`) and
   `geth` (`ethpandaops/geth:master`) participants, `gloas_fork_epoch: 0`, mainnet preset.
2. Copy `config.yaml` out of the enclave's genesis artifact; note a node's Beacon API port,
   its published TCP libp2p port, and its peer id (`/eth/v1/node/identity`).
3. Wait for the first finalized epoch, then:
   `verity beacon --network-config config.yaml --checkpoint-sync-url http://127.0.0.1:<api>
   --peer /ip4/127.0.0.1/tcp/<p2p>/p2p/<peer id>`.
4. Expect, in order: `anchored at a finalized checkpoint`, `peer identified
   agent=Lighthouse/…`, `peer status`, `peer metadata`, a burst of `imported slot=…` as the
   range sync catches up, `synced`, then one `imported` per slot from gossip. Once per
   epoch a `finalized epoch=… root=…` line follows. The peer must still be connected after
   a minute — the custody check above runs at twenty seconds.
5. For the other direction, start Verity with `--enr-address <address the container
   reaches the host at>` and no `--peer`, and post the logged ENR to
   `http://127.0.0.1:<api>/lighthouse/add_peer` as `{"enr": "…"}`.

6. Agreement is the test. Compare against the Lighthouse node, repeatedly:
   `curl -s http://127.0.0.1:<api>/eth/v1/beacon/states/head/finality_checkpoints` must show
   the `finalized` epoch and root Verity last logged, and
   `/eth/v1/beacon/headers/head` the root in Verity's latest `imported … head=…`. A
   transition bug cannot hide here: a block whose recomputed state root differs is rejected,
   the sync stops with `range sync stopped`, and the head stops moving.

On 2026-12-20 this was run from an anchor at epoch 4 (slot 128): Verity synced 80 slots by
range, then followed gossip, and finalized epochs 5, 6 and 7 with the same roots as
Lighthouse, head root identical at each comparison.

### As a validator (stage 3)

The same devnet, with one participant's validators moved to Verity. Needs a third
participant whose keys can be taken over; the run below used three `lighthouse` + `geth`
participants holding validators 0–79, 80–159 and 160–191, with `supernode: true` (the
package refuses a Fulu-or-later genesis without one).

1. Derive the BLS secret keys of the participant to replace from the package's validator
   mnemonic (EIP-2333, path `m/12381/3600/<index>/0/0`) into a file, one hex key per line.
   Download the `jwt_file` artifact. Note the engine port of that participant's `geth`.
2. Stop that participant's validator client **first**, then its beacon node
   (`kurtosis service stop <enclave> vc-3-…`, then `cl-3-…`). Two signers on one key is how
   a validator is slashed; Verity's record knows nothing of what Lighthouse signed, which
   is why it signs nothing for the epoch it first sees a key in.
3. `verity beacon --network-config config.yaml --checkpoint-sync-url http://127.0.0.1:<api>
   --peer … --peer … --execution-endpoint http://127.0.0.1:<engine> --jwt-secret jwtsecret
   --validator-keys keys.txt --fee-recipient 0x…`, with a `--peer` for each remaining
   Lighthouse node.
4. Expect `validator duties started count=…`, the range sync with `optimistic=false` on
   every `imported` line (the engine judged each payload), and nothing signed until
   `synced`. Then per slot: `voted … sync_messages=…`, `PTC voted` in the slots a validator
   sits in the PTC, `proposed` and `payload revealed` in its proposal slots — and, from the
   first slot of the next epoch, `voted … attested=…` above zero.
5. Inclusion is the test. On a Lighthouse node, `/eth/v1/beacon/headers/<slot>` for a slot
   Verity proposed must be `canonical: true` with the logged root; blocks from
   `/eth/v2/beacon/blocks/<slot>` must set the bits of Verity's validators in
   `attestations` (against `/eth/v1/beacon/states/head/committees`), and blocks Lighthouse
   proposed must show full `sync_committee_bits` and `payload_attestations` — those carry
   Verity's sync messages and PTC votes through Lighthouse's aggregation. Head and
   finality must keep agreeing as in step 6 above.

On 2026-12-20 this was run with Verity holding validators 160–191 of 192, from slot 262 to
slot 411, across three restarts of the node. In the three full epochs it attested through,
30, 31 and 32 of its 32 attestations were included (epochs 9, 10 and 11); the three it
missed fell in the seconds the node was down or re-syncing. Twenty-one blocks it proposed
were canonical on Lighthouse, twenty of them with 512 of 512 sync-committee participants
and a full PTC aggregate (the other was the first after a restart, built from an empty
pool); two more, proposed while still syncing, were orphaned (below). Of the 123 blocks
Lighthouse proposed in that window, 115 carried 512 of 512 in both — which includes
Verity's sync messages and PTC votes — and the eight that did not sit at Verity's start and
restarts, bar one that followed a block Lighthouse itself broadcast late. Head root,
justified and finalized checkpoints matched Lighthouse at every comparison, through
finalized epoch 10, and the final run logged no warning.

Three things that run found, all fixed:

- A node restarted near the tip proposed on a half-synced head, and its block was
  orphaned. Duties now wait for the range sync (decision 11).
- The same again, one step later: the sync ended at the head the peer had named at the
  handshake, two slots behind where the chain then was. A sync now asks the peer for its
  head again and goes on, holding the lock, until the node stands level with it. The final
  run restarted cleanly, but the chain had not moved during that sync, so this exact race
  was not seen to be closed — only not to recur.
- Telling the engine each head of a range sync made geth refuse the deep walk back
  (`Too deep reorg`). The engine is now told the head only within an epoch of the clock.

What it did **not** exercise: a payload with blob transactions, a builder's bid, a slot
with a late or missing payload (every `should_build_on_full` decision was the easy one), a
re-org, an attester slashing, an engine that is syncing or returns `INVALID`, and anything
past a few epochs. The proposer boost, the PTC thresholds and the optimistic path have
unit tests and no adversarial run.

### Aggregation, data columns, relay and discovery (stage 4)

The devnet needs blobs and needs to survive them. Add `additional_services: [spamoor]` with
a `blob-combined` spammer, and set `supernode: true` on **every** participant. With one
supernode and two ordinary nodes the Lighthouse nodes ban each other within minutes
(`NotEnoughResponsesReturned` on `data_column_sidecars_by_root`, peer counts falling to
0/1/1, finality lost) — seen twice with Verity attached and once, as a control, with no
Verity on the network at all. It is not something Verity does, and a devnet in that state
proves nothing about Verity.

1. **Discovery, following and relay.** Run the image on the enclave's docker network — the
   package publishes no UDP port to the host — with nothing but a bootnode:
   `docker run --network kt-<enclave> --ip <free address> -v <genesis dir>:/data:ro <image>
   beacon --network-config /data/config.yaml --checkpoint-sync-url http://<cl-1>:4000
   --bootnode <cl-1's ENR> --enr-address <the same address>`. Expect `data column custody`,
   `this node's record`, `dialing a discovered peer`, and within seconds `peer connected …
   direction=Inbound` from the nodes that were never named: they found the record through
   the bootnode. `synced … columns=N` shows columns fetched by range. Every thirty seconds
   a `network` line counts what gossip did: `gossip_forwarded` must track
   `gossip_accepted`, `gossip_columns` must grow, and `columns_served` grows as Lighthouse
   asks for columns. `--verbose` adds `held payload imported` each time an envelope that
   waited for its columns goes in.
2. **Lighthouse's opinion.** `/lighthouse/peers` on each node must show Verity `connected`
   with a `lighthouse_score` of 0 and a positive `gossipsub_score`; a node that relays
   stale or invalid messages loses both.
3. **As a validator.** The stage 3 steps, with `--target-gas-limit` added. Expect
   additionally `aggregated … voters=N`, `sync contribution aggregated … participants=N`,
   `proposer preferences announced` once an epoch per upcoming proposal, and at each
   proposal `data columns published … published=128` between `proposed` and `payload
   revealed`. The test for a payload is that the **next** block's
   `parent_block_hash` is the proposed block's `block_hash`: a payload revealed late or
   without its columns is voted absent by the PTC and built around, while the block stays
   canonical.

On 2026-12-20, on three all-supernode participants with 7 to 21 blobs in every block:

- A follower given only node 1's ENR dialled it, was dialled by the other two within six
  seconds, synced, and stayed connected to all three with a score of 0. In five minutes it
  accepted and forwarded 26,027 of 27,188 gossip messages (the rest duplicates of an
  aggregate or contribution already seen, and votes for a payload no engine had judged —
  it ran without one), verified 360 column sidecars from gossip, imported 44 payloads that
  had waited for their columns, and served 93 sidecars to Lighthouse. Head roots matched.
- As the validator of 160–191 of 192, from slot 195 to slot 269: 11 blocks proposed, all
  canonical on Lighthouse, each with 128 of 128 columns published and 9 to 19 blobs, and
  all 11 payloads built on by the next proposer. 32 of 32 attestations included in the
  first full epoch (27 of 32 in the epoch the sync ended in); 66 attestation aggregates
  and 719 sync contributions published, the contributions with 128 of 128 participants;
  48 PTC votes, all with `blob_data_available=true`. Lighthouse's gossipsub counted no
  invalid message on any topic and kept Verity's score at 0. Finalized epochs 5 and 6
  matched Lighthouse root for root; the run logged no warning.

Four things these runs found, all fixed:

- `get_head` after every gossip message. With every subnet subscribed a slot brings
  hundreds of votes, the chain task fell tens of seconds behind, and verdicts arrived after
  gossipsub had dropped the message (`Message not in cache`) — or, worse, in time to
  forward a sync message that had gone stale (Lighthouse: `PastSlot`). The head is now
  recomputed at once for a block, a payload or a column, and for votes when the queue is
  empty; sync-message validation reads the published head; a verdict older than three
  seconds is not reported at all.
- The chain task's queue and the network's event buffer were sized for a node that heard
  seven topics. Both are 2,048.
- A proposer verified its own custody columns before publishing the rest and the
  envelope: 2.7 seconds for 21 blobs, in a six-second slot. Four of seven payloads with
  blobs were built around. Columns and envelope now go out first and the node's own check
  follows (decision 18).
- `eth2` in an ENR is sixteen bytes of RLP string, not a list.

What it did **not** exercise: a builder's bid — nothing on the devnet bids, so `on_bid`,
the choice between a bid and the engine's payload, and a slot whose payload is someone
else's to reveal have unit tests only. Nor: a column that never arrives (every payload's
data became available), a by-root column fetch that returns anything (Lighthouse answered
each of the node's requests with nothing, the columns then arriving by gossip), a peer
that sends an invalid column, discovery beyond four nodes on one subnet, a record without
`--enr-address`, and the container image with the last fix in it — the validator run above
used the host binary with `--peer`, because the registry was unreachable when the image
was to be rebuilt.

### Beside other clients (stage 4)

The same two checks — a follower found by discovery, then a validator on one
participant's keys — on devnets where Lighthouse is not the only other client. Each client
was its default-branch image of the day (`ethpandaops/prysm-beacon-chain:develop`,
`grandine:develop`, `lodestar:unstable`, `teku:master`, `nimbus-eth2:unstable`), every
participant a supernode, blobs in every block. Seven participants at once did not hold
together on an 8 GiB docker host before Verity joined (Lodestar was killed for memory and
two more left the chain), so the clients were taken three at a time beside a Lighthouse
whose validators Verity took over.

On 2026-12-21:

- **Prysm and Grandine** (with two Lighthouse, six-second slots). A follower anchored at
  Grandine's finalized state with Prysm's record as its only bootnode, synced by range from
  Prysm, and was dialled by the other three within three seconds. As a validator on 160–191
  it proposed 15 blocks, all canonical with the payload built on and 128 of 128 columns
  published; 31 and 32 of 32 attestations were included in the two epochs Lighthouse still
  answered for; it logged no warning, and finalized epoch 15 with the same root as all three.
- **Lodestar** (with two Lighthouse and a Teku that had left). Verity follows from
  Lodestar's finalized state and its record, imports Lodestar's blocks, payloads and
  columns, and all nine blocks it proposed were canonical on Lodestar with the payload
  built on. But Lodestar banned Verity about a minute after each connection (`Goodbye`
  251): it asks the peer a message came from for the block by root, and Verity did not
  offer `beacon_blocks_by_root`. Everything then reached Verity through Lighthouse.
  Decision 20 is the answer to this and to Nimbus below.
- **Nimbus** (with two Lighthouse, twelve-second slots — Nimbus refuses less on the mainnet
  preset). Verity follows from Nimbus's finalized state and record, and syncs by range from
  it. Nimbus then closed the connection within seconds, each time: it asks for
  `execution_payload_envelopes_by_root`, which Verity did not offer. As a validator, with
  Lighthouse as its one lasting peer, the five blocks Verity proposed in 44 slots were
  canonical on Nimbus with the payload built on, and finalized epoch 4 agreed.
- **Teku** left the others' chain within the first epoch of both devnets it was on, before
  Verity was started, and said `Goodbye` (bad score) to Lighthouse; nothing can be said
  about Verity beside it, except that Teku connected to Verity and took columns from it.

- **Lodestar and Nimbus again, with blocks and envelopes served** (decision 20; two
  Lighthouse, twelve-second slots). As a follower for 25 minutes Verity kept one
  unbroken connection to each, both listed it as connected, both Lighthouse nodes held
  its score at zero, and it logged three warnings, all from its first seconds. It
  answered 919 envelope requests and 142 column requests from Nimbus. Then as a
  validator on 160–191, for 19 minutes: one unbroken connection to Lodestar and to
  Nimbus, Lighthouse's score for it at zero, 5,274 envelopes served to Nimbus (which
  asks up to fourteen times a second), all 14 blocks it proposed canonical on Lighthouse
  and Lodestar, 32 of 32 and 30 of 30 attestations included, and finalized epoch 9 with
  the same root on all three.
  - What ended that run is not explained. Twenty minutes in, Verity logged nothing for
    some twenty seconds of one slot and voted 34 seconds into it, and again eleven slots
    later (174 of its sync messages refused as stale; the payload of the block it had
    just proposed was not built on). At the same minute Nimbus lost every peer and
    stopped logging, and Lighthouse was using ten cores. That reads as the docker host
    running out of processor, but it was not shown to be, and the run was not repeated.
  - With one of the two Lighthouse nodes replaced by Verity, the one left can end up
    with Verity as its only peer: Lighthouse bans Lodestar (`NotEnoughResponsesReturned`)
    and Nimbus within the hour. Verity relays only its own custody's columns, so that
    Lighthouse then cannot complete a block's data and leaves the chain — seen once,
    before the waiting above was added. A node that is to bridge supernodes must
    custody every column.

Three things the first runs found in Verity, all fixed:

- `Ping` carried sequence number 0 while `MetaData` said 1. Prysm answers that with
  `invalid sequence number` and drops the peer at the fifth; Lighthouse does not look.
- The duty task handed its sync-committee messages to the chain task one at a time, each
  waiting behind every other validator's for the same slot. With four nodes on the host the
  vote step ended a median 3.5 seconds into a six-second slot and at worst 11.6, and
  messages handed in after 5.5 seconds were refused as stale — 674 in twenty minutes. They
  are now handed in together and awaited after.
- The chain task recomputed the head after every column, thirty-two times a block for this
  validator. It now does so only when the column released a held payload. With both, the
  vote step ends a median 2.1 seconds in, at worst 3.8, and nothing is refused.

And one in the network, not in Verity: Lighthouse scores Prysm and Grandine down for
`NotEnoughResponsesReturned` on column requests even when every node is a supernode, and
had banned Prysm on both Lighthouse nodes within twenty minutes. Finality held because
Grandine — and Verity, which no client scored below zero except Lodestar above — stayed
connected to both sides.

### What no run exercised

What these runs did **not** exercise, because a fresh devnet has none: deposits, exits,
slashings, consolidations, builder deposits and withdrawals, and the sync-committee
rotation at epoch 256. That code is transcribed from the specification and has not met a
block that uses it. The consensus-spec vectors above now exercise each of them through
the transition; what remains unexercised is their passage through a live network.

## Scale

Every block in the store keeps its post-state, and the store is in memory. With a devnet's
few hundred validators that is a few megabytes per block and two epochs of blocks; at
mainnet's validator count it would not fit. Committee shuffling is likewise computed per
epoch without a cache. What is finalized can be kept on disk (decision 21); the
unfinalized store cannot yet — state diffing and caching belong to the port of the lean
node's storage.

## What stages 1 to 4 do not do

Blocks, envelopes and columns are served only from the finalized block on (decision 20)
unless a data directory is given (decision 21), with no rate limit. No peer scoring, so no `REJECT`. No choice of peers by the subnets or custody they advertise. No column
reconstruction and no blobs fetched from the engine: a column comes from gossip or from a
peer, or the payload waits. No unfinalized chain state persisted: the slashing-protection
record and, with a data directory, the finalized chain are what is written to disk. No proposer re-orgs (decision 10). No builder of its own:
bids are taken, never made.

Stages 3 and 4 were taken out of the order this document first planned — duties,
aggregation and relay arrived before the consensus-spec tests and the port of the lean
pipeline — at the owner's direction. What that order was protecting is therefore still
owed. The first part has landed: the consensus-spec vectors for the transition, fork
choice and gossip validation run (see *The consensus-spec vectors*), with the gossip
differences they left listed there. Still owed: the port of the lean node pipeline
(verification stage, storage, sync) onto the Gloas types, and the removal of the lean
code.
