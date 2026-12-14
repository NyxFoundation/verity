//! The node: one task that owns fork choice, the store, the network, the execution engine
//! and the validator's duties.
//!
//! Nothing else holds chain state. The task reads the wall clock, performs the duties that
//! fell due, and takes one network event at a time. Fork choice and the network are reached
//! only through their boundaries ([`ForkChoice`], [`Network`]), so either can be replaced by
//! configuration.
//!
//! What is not validated is neither applied nor forwarded: a gossip message gets its verdict
//! from `validate_gossip`, a payload is imported only when the execution engine called it
//! `VALID`, and a payload whose block commits to blobs is not imported at all, because this
//! node does not fetch or check data columns.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use verity_chain::{
    Context,
    fork_choice::boundary::*,
    forks::{self, AnyBlock, AnySignedBlock, AnyState, ForkName},
    genesis::create_signed_genesis_block,
    gossip::{compute_fork_digest, compute_subnet_for_attestation},
    heze,
    state_transition::{
        compute_epoch_at_slot, compute_start_slot_at_epoch, get_committee_count_per_slot,
    },
};
use verity_crypto::{LeanXmss, Xmss};
use verity_db::{Repository, StorageBackend};
use verity_p2p::{boundary::*, config::NetworkConfig, new_network};
use verity_types::{
    Config, ExecutionAddress, ExecutionPayload, ExecutionRequests, Hash32, Root,
    SignedExecutionPayloadEnvelope, SingleAttestation, XMSSPubkey,
    constants::FAR_FUTURE_EPOCH,
    heze as heze_types,
    preset::SLOTS_PER_EPOCH,
    ssz::{decode, encode},
};
use verity_validator::{Duties, PayloadBuilder, SigningRecord, ValidatorKey};

use crate::{
    clock::{Phase, SlotClock},
    engine::{DevEngine, EngineApi, ExecutionEngine, PayloadVerdict},
};

/// `MAX_REQUEST_BLOCKS_DENEB`, which is also `MAX_REQUEST_PAYLOADS`.
const MAX_REQUEST_BLOCKS: u64 = 128;
/// The most bytes one range sync batch may hold before it is applied. The specification
/// bounds a chunk (`MAX_PAYLOAD_SIZE`) and the number of chunks, whose product is over a
/// gigabyte; a batch that large is dropped instead of buffered.
const MAX_SYNC_BATCH_BYTES: usize = 256 * 1024 * 1024;
/// A gossip block at most this many slots past the head whose parent is unknown is fetched
/// by its ancestry (BeaconBlocksByRoot, then BeaconBlocksByHead); one further ahead starts a
/// range sync.
const LOOKUP_SLOTS: u64 = 32;
/// The single attestations kept for the next proposals and for fork choice.
const ATTESTATION_POOL_LIMIT: usize = 8192;
/// Goodbye: client shut down.
const GOODBYE_SHUTDOWN: u64 = 1;
/// Goodbye: irrelevant network.
const GOODBYE_IRRELEVANT_NETWORK: u64 = 2;
/// Goodbye: fault or error.
const GOODBYE_FAULT: u64 = 3;
/// The longest the task waits for a network event before looking at the clock again.
const MAX_POLL_MS: u64 = 200;
/// `Status` v2: fork_digest, finalized_root, finalized_epoch, head_root, head_slot,
/// earliest_available_slot.
const STATUS_LEN: usize = 92;

/// Which execution engine a node runs.
#[derive(Clone, Debug)]
pub enum EngineChoice {
    /// The built-in stand-in for a development network. See [`DevEngine`].
    Dev,
    /// An execution client behind the Engine API.
    Api { url: String, jwt_secret: [u8; 32] },
}

/// What a node is started with.
pub struct NodeOptions {
    pub config: Config,
    /// The implementation behind the fork choice boundary.
    pub fork_choice: ForkChoiceKind,
    /// The implementation behind the network boundary.
    pub network: NetworkKind,
    /// The network's configuration. Its fork digest and duplicate cache lifetime are set by
    /// the node; a node with validators subscribes to every attestation subnet.
    pub network_config: NetworkConfig,
    pub engine: EngineChoice,
    pub keys: Vec<ValidatorKey>,
    pub fee_recipient: ExecutionAddress,
    pub target_gas_limit: u64,
    /// Interoperability switch, off unless set: speak under this fork digest instead of the
    /// one the genesis state and the configuration give. It exists to exchange handshakes
    /// with a client whose genesis this node cannot share (Prysm's `pq-orbit` branch at
    /// `93a26b2` has other containers, so no state is common to both). It changes what the
    /// node calls itself and nothing it validates: blocks and attestations of the other
    /// network still fail to decode or to verify. Remove it once that branch reads the
    /// specification's genesis state.
    pub interop_fork_digest: Option<[u8; 4]>,
}

/// A connected peer, as the API lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerInfo {
    /// Its address, as multiaddr text ending in `/p2p/<peer id>`.
    pub address: String,
    /// Whether the peer dialed this node.
    pub inbound: bool,
}

/// Counts and durations the node keeps of its own work. Durations are microseconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Gossip messages by topic (`NET_TOPIC_*`) and verdict (accept, ignore, reject).
    pub gossip: [[u64; 3]; NET_TOPIC_COUNT],
    /// Req/resp exchanges by protocol (`NET_PROTOCOL_*`): received and refused, received and
    /// answered, sent and failed, sent and answered.
    pub rpc: [[u64; 4]; 10],
    /// Gossip blocks this node imported, and what they took: the gossip rules, then
    /// `on_block` with the block's attestations, and the XMSS verifications inside both.
    pub blocks_timed: u64,
    pub block_validate_micros: u64,
    pub block_transition_micros: u64,
    pub block_xmss_micros: u64,
    pub block_xmss_verifications: u64,
    /// The milliseconds from the start of a gossip block's slot to its arrival, summed.
    pub block_arrival_ms: u64,
    /// Every XMSS verification the node made, for whatever message.
    pub xmss_verifications: u64,
    pub xmss_micros: u64,
    /// Range sync batches asked again, half as long, because their answers outgrew the
    /// batch byte limit.
    pub range_batches_halved: u64,
}

/// leanXMSS, counting its verifications and the time they take.
#[derive(Default)]
struct TimedXmss {
    inner: LeanXmss,
    verifications: AtomicU64,
    micros: AtomicU64,
}

impl Xmss for TimedXmss {
    fn xmss_verify(&self, pubkey: &[u8; 36], message: &[u8; 36], signature: &[u8; 1894]) -> bool {
        let start = Instant::now();
        let valid = self.inner.xmss_verify(pubkey, message, signature);
        self.micros
            .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        self.verifications.fetch_add(1, Ordering::Relaxed);
        valid
    }

    fn xmss_leaf_index(&self, signature: &[u8; 1894]) -> u64 {
        self.inner.xmss_leaf_index(signature)
    }
}

/// What the node shows of itself: to the log, the HTTP API, and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatus {
    pub current_slot: u64,
    pub head_slot: u64,
    pub head_root: [u8; 32],
    pub justified_epoch: u64,
    pub justified_root: [u8; 32],
    pub finalized_epoch: u64,
    pub finalized_root: [u8; 32],
    pub peers: u64,
    pub syncing: bool,
    pub blocks_imported: u64,
    pub payloads_imported: u64,
    pub blocks_proposed: u64,
    pub attestations_made: u64,
    /// The addresses the network listens on.
    pub listening: Vec<String>,
    /// The node's ENR, when discovery runs.
    pub enr: Option<String>,
    pub peer_list: Vec<PeerInfo>,
    pub genesis_time: u64,
    pub genesis_validators_root: [u8; 32],
    pub genesis_state_root: [u8; 32],
    /// The fork digest the node speaks under.
    pub fork_digest: [u8; 4],
    pub counters: Counters,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerStatus {
    fork_digest: [u8; 4],
    finalized_root: [u8; 32],
    finalized_epoch: u64,
    head_root: [u8; 32],
    head_slot: u64,
    earliest_available_slot: u64,
}

impl PeerStatus {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STATUS_LEN {
            return None;
        }
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]));
        let root = |at: usize| <[u8; 32]>::try_from(&bytes[at..at + 32]).unwrap_or([0; 32]);
        Some(Self {
            fork_digest: [bytes[0], bytes[1], bytes[2], bytes[3]],
            finalized_root: root(4),
            finalized_epoch: word(36),
            head_root: root(44),
            head_slot: word(76),
            earliest_available_slot: word(84),
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATUS_LEN);
        out.extend_from_slice(&self.fork_digest);
        out.extend_from_slice(&self.finalized_root);
        out.extend_from_slice(&self.finalized_epoch.to_le_bytes());
        out.extend_from_slice(&self.head_root);
        out.extend_from_slice(&self.head_slot.to_le_bytes());
        out.extend_from_slice(&self.earliest_available_slot.to_le_bytes());
        out
    }
}

/// `Status.finalized_root`: the store's finalized root, which "defaults to
/// `Root(b'\x00' * 32)` for the genesis finalized checkpoint" (phase0 p2p-interface). The
/// store itself names the genesis block there; a peer compares the field with the zero root.
fn status_finalized_root(finalized_epoch: u64, finalized_root: [u8; 32]) -> [u8; 32] {
    if finalized_epoch == 0 {
        [0; 32]
    } else {
        finalized_root
    }
}

#[derive(Default)]
struct Peer {
    status: Option<PeerStatus>,
    /// The slot the peer was last asked for its status at.
    asked_at_slot: u64,
    info: PeerInfo,
}

/// What a request the node sent was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    Status,
    Blocks,
    Envelopes,
    /// The parent lookup's BeaconBlocksByRoot.
    ByRoot,
    /// The parent lookup's BeaconBlocksByHead.
    ByHead,
    /// The parent lookup's ExecutionPayloadEnvelopesByRoot.
    EnvelopesByRoot,
}

/// One batch of a range sync: the blocks and the envelopes of `start..start + count` from
/// one peer. Both responses are collected whole, then applied in slot order.
struct RangeSync {
    peer: u64,
    start: u64,
    count: u64,
    /// Each chunk with the fork digest context it came under.
    blocks: Vec<([u8; 4], Vec<u8>)>,
    envelopes: Vec<([u8; 4], Vec<u8>)>,
    /// The bytes held in `blocks` and `envelopes`.
    bytes: usize,
    blocks_done: bool,
    envelopes_done: bool,
    failed: bool,
    /// The answers outgrew `MAX_SYNC_BATCH_BYTES`: the range is asked again, half as long.
    overflow: bool,
}

/// Fetching the ancestry of a gossip block whose parent this node lacks: the parent by
/// root, the blocks behind it by head when the parent's own parent is unknown too, then
/// the payloads of all of them by root. Then each is imported in slot order, and the gossip
/// block last.
struct ParentLookup {
    peer: u64,
    /// The gossip block, imported once its ancestry is.
    block: Vec<u8>,
    block_root: [u8; 32],
    /// Each chunk with the fork digest context it came under, as they arrive.
    blocks: Vec<([u8; 4], Vec<u8>)>,
    envelopes: Vec<([u8; 4], Vec<u8>)>,
    /// The chunks the request now answered may carry.
    limit: u64,
    bytes: usize,
    failed: bool,
}

/// A single attestation of either fork.
enum Single {
    Pq(Box<SingleAttestation>),
    Heze(Box<heze_types::SingleAttestation>),
}

impl Single {
    fn slot(&self) -> u64 {
        match self {
            Self::Pq(single) => single.data.slot,
            Self::Heze(single) => single.data.slot,
        }
    }

    fn fork(&self) -> u32 {
        match self {
            Self::Pq(_) => FC_FORK_PQ,
            Self::Heze(_) => FC_FORK_HEZE,
        }
    }
}

struct Pooled {
    attestation: Single,
    bytes: Vec<u8>,
    /// Whether fork choice has been given it. It can take it only once its slot is over.
    applied: bool,
}

/// A signed payload envelope of either fork.
enum SignedEnvelope {
    Pq(Box<SignedExecutionPayloadEnvelope>),
    Heze(Box<heze_types::SignedExecutionPayloadEnvelope>),
}

impl SignedEnvelope {
    /// The envelope in `bytes`. The two forks' encodings cannot be taken for each other:
    /// the signature's length sets the first offset.
    fn decode(bytes: &[u8]) -> Option<Self> {
        decode(bytes)
            .map(|signed| Self::Pq(Box::new(signed)))
            .or_else(|_| decode(bytes).map(|signed| Self::Heze(Box::new(signed))))
            .ok()
    }

    fn fork(&self) -> ForkName {
        match self {
            Self::Pq(_) => ForkName::Pq,
            Self::Heze(_) => ForkName::Heze,
        }
    }

    fn beacon_block_root(&self) -> [u8; 32] {
        match self {
            Self::Pq(signed) => signed.message.beacon_block_root.0,
            Self::Heze(signed) => signed.message.beacon_block_root.0,
        }
    }

    fn parent_beacon_block_root(&self) -> Root {
        match self {
            Self::Pq(signed) => signed.message.parent_beacon_block_root,
            Self::Heze(signed) => signed.message.parent_beacon_block_root,
        }
    }

    fn payload(&self) -> &ExecutionPayload {
        match self {
            Self::Pq(signed) => &signed.message.payload,
            Self::Heze(signed) => &signed.message.payload,
        }
    }

    /// The execution requests, in the container the execution engine is spoken to with.
    fn execution_requests(&self) -> ExecutionRequests {
        match self {
            Self::Pq(signed) => signed.message.execution_requests.clone(),
            Self::Heze(signed) => {
                forks::post_fork_execution_requests(&signed.message.execution_requests)
            }
        }
    }
}

struct Record<'a, B>(&'a mut Repository<B>);

impl<B: StorageBackend> SigningRecord for Record<'_, B> {
    fn next_leaf(&mut self, pubkey: &XMSSPubkey, first_leaf: u64) -> Option<u64> {
        self.0.reserve_xmss_leaves(&pubkey.0, first_leaf, 1).ok()
    }

    fn advance(&mut self, pubkey: &XMSSPubkey, kind: u8, slot: u64) -> bool {
        let mut name = vec![kind];
        name.extend_from_slice(&pubkey.0);
        self.0.advance_mark(&name, slot).unwrap_or(false)
    }
}

struct Builder<'a>(&'a mut dyn ExecutionEngine);

impl PayloadBuilder for Builder<'_> {
    fn build_payload(
        &mut self,
        head_block_hash: &Hash32,
        attributes: &verity_chain::validator::PayloadAttributes,
    ) -> Option<(ExecutionPayload, ExecutionRequests)> {
        self.0.build_payload(head_block_hash, attributes)
    }
}

/// The node.
pub struct Node<B> {
    config: Config,
    xmss: Arc<TimedXmss>,
    fork_choice: Box<dyn ForkChoice>,
    network: Box<dyn Network>,
    engine: Box<dyn ExecutionEngine>,
    store: Repository<B>,
    duties: Duties,
    clock: SlotClock,
    genesis_validators_root: [u8; 32],
    head: FcNode,
    fc_status: FcStatus,
    anchor_root: [u8; 32],
    pool: VecDeque<Pooled>,
    peers: BTreeMap<u64, Peer>,
    requests: BTreeMap<u64, Pending>,
    next_request: u64,
    sync: Option<RangeSync>,
    lookup: Option<ParentLookup>,
    next_duty: (u64, Phase),
    /// The peers dialed at start, dialed again whenever the node has no peer at all.
    bootnodes: Vec<String>,
    interop_fork_digest: Option<[u8; 4]>,
    /// The attestation subnets a node without validators was configured with.
    configured_subnets: Vec<u64>,
    /// The fork the network was last told the node is in.
    entered: ForkName,
    /// The fork digests whose topics the node is subscribed to, and the fork of each.
    subscriptions: Vec<([u8; 4], ForkName)>,
    status: NodeStatus,
    shared: Arc<Mutex<NodeStatus>>,
    /// Gossip blocks still to be lost on purpose: see [`Node::gossip_block_loss`].
    lose_blocks: Arc<AtomicU64>,
    /// The most bytes one range sync batch may hold: `MAX_SYNC_BATCH_BYTES` but in tests.
    sync_batch_bytes: usize,
    closed: bool,
}

fn text(error: impl core::fmt::Display) -> String {
    error.to_string()
}

/// The signed block in `bytes`: a block is of the fork of its slot, so it is the Heze block
/// these bytes decode to if that block's slot is before the upgrade, and else the PQ block.
fn decode_block(ctx: Context<'_>, bytes: &[u8]) -> Option<AnySignedBlock> {
    [ForkName::Heze, ForkName::Pq].into_iter().find_map(|fork| {
        AnySignedBlock::decode(fork, bytes)
            .ok()
            .filter(|block| forks::fork_at_slot(ctx, block.slot()) == fork)
    })
}

/// The attestation subnets of a node in `fork`. A validator attests on the subnet of
/// whatever committee it lands in, and before the upgrade its node also gathers the
/// attestations its proposals carry: a node with validators listens on every subnet instead
/// of following its duties from subnet to subnet. Another node keeps those it was
/// configured with.
fn attestation_subnets(
    config: &Config,
    fork: ForkName,
    validating: bool,
    configured: &[u64],
) -> Vec<u64> {
    let count = match fork {
        ForkName::Heze => verity_p2p::config::ATTESTATION_SUBNET_COUNT as u64,
        ForkName::Pq => config.attestation_subnet_count,
    };
    if validating {
        (0..count).collect()
    } else {
        configured
            .iter()
            .copied()
            .filter(|subnet| *subnet < count)
            .collect()
    }
}

/// The `next_fork_version` and `next_fork_epoch` of the `ENRForkID` and the `nfd` of a node
/// in `fork`: the upgrade when it is scheduled and ahead, and otherwise "the current fork
/// version", `FAR_FUTURE_EPOCH` and the default digest.
fn next_fork(
    config: &Config,
    fork: ForkName,
    digest_at: impl Fn(u64) -> Result<[u8; 4], String>,
) -> Result<([u8; 4], u64, [u8; 4]), String> {
    Ok(match fork {
        ForkName::Heze if config.pq_fork_epoch != FAR_FUTURE_EPOCH => (
            config.pq_fork_version.0,
            config.pq_fork_epoch,
            digest_at(config.pq_fork_epoch)?,
        ),
        ForkName::Heze => (config.heze_fork_version.0, FAR_FUTURE_EPOCH, [0; 4]),
        ForkName::Pq => (config.pq_fork_version.0, FAR_FUTURE_EPOCH, [0; 4]),
    })
}

impl<B: StorageBackend> Node<B> {
    /// Open the node on `backend`. An empty store starts from `genesis_state`; one that
    /// holds a chain continues from its anchor and replays the blocks stored after it.
    pub fn open(
        options: NodeOptions,
        backend: B,
        genesis_state: &[u8],
        now_ms: u64,
    ) -> Result<Self, String> {
        let config = options.config;
        let xmss = Arc::new(TimedXmss::default());
        let ctx = Context::new(&config, &*xmss);
        // The genesis state is of the fork of epoch 0.
        let genesis_fork = forks::fork_at_epoch(ctx, 0);
        let genesis = AnyState::decode(genesis_fork, genesis_state)
            .map_err(|e| format!("genesis state: {e}"))?;
        let genesis_validators_root = genesis.genesis_validators_root().0;
        let genesis_state_root = genesis.hash_tree_root().map_err(text)?.0;
        let genesis_time = genesis.genesis_time();
        let mut store = Repository::open(backend, &genesis_validators_root).map_err(text)?;
        if store.anchor().map_err(text)?.is_none() {
            let block: AnySignedBlock = match &genesis {
                AnyState::Pq(genesis) => create_signed_genesis_block(genesis).map_err(text)?.into(),
                AnyState::Heze(genesis) => heze::genesis::create_signed_genesis_block(genesis)
                    .map_err(text)?
                    .into(),
            };
            let root = block.root().map_err(text)?.0;
            store
                .set_anchor(
                    &root,
                    block.slot(),
                    genesis_state.to_vec(),
                    block.encode().map_err(text)?,
                )
                .map_err(text)?;
        }
        let (anchor_root, anchor_state, anchor_block) = store
            .anchor()
            .map_err(text)?
            .ok_or("the store has no anchor")?;
        let anchor_block =
            decode_block(ctx, &anchor_block).ok_or("anchor block: not a block of its slot")?;
        let anchor_fork = anchor_block.fork();
        let mut fork_choice = new_fork_choice(
            options.fork_choice,
            config.clone(),
            xmss.clone() as Arc<dyn Xmss>,
            &anchor_state,
            &anchor_block.message().encode().map_err(text)?,
            fork_code(anchor_fork),
        )
        .map_err(text)?;

        // The anchor's state is its block's post-state: of the same fork.
        let anchor = AnyState::decode(anchor_fork, &anchor_state)
            .map_err(|e| format!("anchor state: {e}"))?;
        let (latest_block_hash, gas_limit) = match &anchor {
            AnyState::Pq(state) => (
                state.latest_block_hash,
                state.latest_execution_payload_bid.gas_limit,
            ),
            AnyState::Heze(state) => (
                state.latest_block_hash,
                state.latest_execution_payload_bid.gas_limit,
            ),
        };
        let engine: Box<dyn ExecutionEngine> = match options.engine {
            EngineChoice::Dev => Box::new(DevEngine::new(latest_block_hash, gas_limit, 0)),
            EngineChoice::Api { url, jwt_secret } => Box::new(EngineApi::new(url, jwt_secret)?),
        };
        let clock = SlotClock {
            genesis_time_ms: genesis_time.saturating_mul(1000),
            slot_duration_ms: config.slot_duration_ms,
            attestation_due_bps: config.attestation_due_bps_gloas,
            payload_attestation_due_bps: config.payload_attestation_due_bps,
        };
        if now_ms >= clock.genesis_time_ms {
            fork_choice.on_tick(now_ms);
        }

        // The network starts in the fork of the clock.
        let current_slot = clock.slot_at(now_ms).unwrap_or(0);
        let entered = forks::fork_at_slot(ctx, current_slot);
        let digest_at = |epoch: u64| {
            options.interop_fork_digest.map_or_else(
                || {
                    compute_fork_digest(
                        ctx,
                        verity_types::ssz::ByteVector(genesis_validators_root),
                        epoch,
                    )
                    .map_err(text)
                },
                Ok,
            )
        };
        let mut network_config = options.network_config;
        let configured_subnets = network_config.attestation_subnets.clone();
        network_config.fork_digest = digest_at(compute_epoch_at_slot(current_slot))?;
        network_config.heze = entered == ForkName::Heze;
        network_config.attestation_subnets = attestation_subnets(
            &config,
            entered,
            !options.keys.is_empty(),
            &configured_subnets,
        );
        let (version, epoch, digest) = next_fork(&config, entered, digest_at)?;
        network_config.next_fork_version = version;
        network_config.next_fork_epoch = epoch;
        network_config.next_fork_digest = digest;
        if let Some(digest) = options.interop_fork_digest {
            tracing::warn!(
                spoken = %hex::encode(digest),
                "interop: speaking under another network's fork digest"
            );
        }
        let fork_digest = network_config.fork_digest;
        tracing::info!(
            genesis_time,
            genesis_validators_root = %hex::encode(genesis_validators_root),
            genesis_state_root = %hex::encode(genesis_state_root),
            fork_digest = %hex::encode(fork_digest),
            fork = ?entered,
            "genesis"
        );
        network_config.seen_ttl_ms = config.slot_duration_ms * SLOTS_PER_EPOCH * 2;
        let bootnodes = network_config.bootnodes.clone();
        let network = new_network(options.network, network_config)?;

        let mut node = Self {
            config,
            xmss,
            fork_choice,
            network,
            engine,
            store,
            duties: Duties::new(
                options.keys,
                options.fee_recipient,
                options.target_gas_limit,
            ),
            clock,
            genesis_validators_root,
            head: FcNode {
                root: anchor_root,
                slot: anchor_block.slot(),
                payload_status: 0,
            },
            fc_status: FcStatus::default(),
            anchor_root,
            pool: VecDeque::new(),
            peers: BTreeMap::new(),
            requests: BTreeMap::new(),
            next_request: 1,
            sync: None,
            lookup: None,
            next_duty: clock.next_at(now_ms),
            bootnodes,
            interop_fork_digest: options.interop_fork_digest,
            configured_subnets,
            entered,
            subscriptions: vec![(fork_digest, entered)],
            status: NodeStatus {
                current_slot,
                genesis_time,
                genesis_validators_root,
                genesis_state_root,
                fork_digest,
                ..NodeStatus::default()
            },
            shared: Arc::new(Mutex::new(NodeStatus::default())),
            lose_blocks: Arc::new(AtomicU64::new(0)),
            sync_batch_bytes: MAX_SYNC_BATCH_BYTES,
            closed: false,
        };
        node.replay()?;
        node.update_head();
        node.follow_fork(current_slot);
        Ok(node)
    }

    fn ctx(&self) -> Context<'_> {
        Context::new(&self.config, &*self.xmss)
    }

    /// A handle on the node's status, refreshed as the node runs.
    #[must_use]
    pub fn status_handle(&self) -> Arc<Mutex<NodeStatus>> {
        self.shared.clone()
    }

    /// For tests: setting the counter makes the node drop that many of the next gossip blocks
    /// it receives, unvalidated and unforwarded, as if the network had lost them. Nothing else
    /// sets it; it starts at zero.
    #[must_use]
    pub fn gossip_block_loss(&self) -> Arc<AtomicU64> {
        self.lose_blocks.clone()
    }

    /// For tests: the most bytes a range sync batch may hold, so that a test can make
    /// batches overflow without blocks of mainnet size.
    pub fn set_sync_batch_bytes(&mut self, bytes: usize) {
        self.sync_batch_bytes = bytes;
    }

    /// The node's status now.
    #[must_use]
    pub fn status(&self) -> &NodeStatus {
        &self.status
    }

    /// Whether the network stopped: the node cannot go on.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Give fork choice the blocks and payloads stored after the anchor, in slot order.
    fn replay(&mut self) -> Result<(), String> {
        // The specification's store starts without the anchor's payload, and then refuses a
        // child that builds on it. The anchor's own envelope puts it there.
        if let Some(envelope) = self.store.envelope(&self.anchor_root).map_err(text)? {
            self.import_envelope(&envelope, false);
        }
        for (_, root) in self.store.replay_list().map_err(text)? {
            let Some(block) = self.store.block(&root).map_err(text)? else {
                continue;
            };
            // It was accepted once; it is refused now only if it no longer descends from the
            // anchor.
            let Some(signed) = decode_block(self.ctx(), &block) else {
                continue;
            };
            if !self.apply_block(&signed, &block) {
                continue;
            }
            if let Some(envelope) = self.store.envelope(&root).map_err(text)? {
                self.import_envelope(&envelope, false);
            }
        }
        Ok(())
    }

    /// One turn: the duties that fell due, then at most one network event.
    pub fn step(&mut self, now_ms: u64) {
        if now_ms >= self.clock.genesis_time_ms {
            self.fork_choice.on_tick(now_ms);
        }
        while self.clock.time_of(self.next_duty.0, self.next_duty.1) <= now_ms {
            let (slot, phase) = self.next_duty;
            self.next_duty = SlotClock::after(slot, phase);
            // A duty whose slot is over is not performed late.
            if self.clock.slot_at(now_ms) == Some(slot) {
                self.on_duty(slot, phase);
            }
        }
        let due = self.clock.time_of(self.next_duty.0, self.next_duty.1);
        let wait = due.saturating_sub(now_ms).clamp(1, MAX_POLL_MS);
        match poll_owned(&mut *self.network, wait) {
            Ok(Some(event)) => self.on_event(&event),
            Ok(None) => {}
            Err(_) => self.closed = true,
        }
        self.share();
    }

    /// Bring the status others read up to date.
    fn share(&mut self) {
        self.status.peers = self.peers.len() as u64;
        self.status.syncing = self.sync.is_some();
        self.status.counters.xmss_verifications = self.xmss.verifications.load(Ordering::Relaxed);
        self.status.counters.xmss_micros = self.xmss.micros.load(Ordering::Relaxed);
        if let Ok(mut shared) = self.shared.lock()
            && *shared != self.status
        {
            shared.clone_from(&self.status);
        }
    }

    /// Say goodbye to every peer and give the messages a moment to leave.
    pub fn shutdown(&mut self) {
        let peers: Vec<u64> = self.peers.keys().copied().collect();
        for peer in peers {
            self.disconnect(peer, GOODBYE_SHUTDOWN);
        }
        let until = Instant::now() + std::time::Duration::from_millis(400);
        while Instant::now() < until {
            if poll_owned(&mut *self.network, 50).is_err() {
                break;
            }
        }
    }

    fn count_rpc(&mut self, protocol: u32, outbound: bool, ok: bool) {
        if let Some(row) = self.status.counters.rpc.get_mut(protocol as usize) {
            row[usize::from(outbound) * 2 + usize::from(ok)] += 1;
        }
    }

    fn on_duty(&mut self, slot: u64, phase: Phase) {
        if phase == Phase::Propose {
            self.on_slot(slot);
        }
        // A node that is fetching a chain does not yet know what to build on or vote for.
        if self.sync.is_some() || self.duties.is_empty() {
            return;
        }
        // Nor does a node that was told whom to join and has reached nobody: its head may
        // be as old as its last run.
        if self.peers.is_empty() && !self.bootnodes.is_empty() {
            return;
        }
        match (self.fork_at(slot), phase) {
            (ForkName::Pq, Phase::Propose) => self.propose(slot),
            (ForkName::Pq, Phase::Attest) => self.attest(slot),
            (ForkName::Pq, Phase::AttestPayload) => self.attest_payload(slot),
            (ForkName::Heze, Phase::Propose) => self.heze_propose(slot),
            (ForkName::Heze, Phase::Attest) => self.heze_attest(slot),
            (ForkName::Heze, Phase::AttestPayload) => self.heze_attest_payload(slot),
        }
    }

    fn fork_at(&self, slot: u64) -> ForkName {
        forks::fork_at_slot(self.ctx(), slot)
    }

    /// The upgrade on the wire, by the clock (Altair networking, "transitioning the
    /// gossip"): two epochs ahead of it the node subscribes to the topics after it, at its
    /// first slot the node enters it, and two epochs past it the node leaves the topics from
    /// before it.
    fn follow_fork(&mut self, slot: u64) {
        let fork_epoch = self.config.pq_fork_epoch;
        if fork_epoch == FAR_FUTURE_EPOCH || fork_epoch == 0 {
            return;
        }
        let fork_slot = fork_epoch.saturating_mul(SLOTS_PER_EPOCH);
        let margin = 2 * SLOTS_PER_EPOCH;
        let pq_digest = self.fork_digest(fork_slot);
        let validating = !self.duties.is_empty();
        if slot.saturating_add(margin) >= fork_slot
            && slot < fork_slot.saturating_add(margin)
            && !self
                .subscriptions
                .iter()
                .any(|(_, fork)| *fork == ForkName::Pq)
        {
            let subnets: Vec<u8> = attestation_subnets(
                &self.config,
                ForkName::Pq,
                validating,
                &self.configured_subnets,
            )
            .into_iter()
            .map(|subnet| subnet as u8)
            .collect();
            let action = NetAction {
                kind: NET_ACTION_SUBSCRIBE_FORK,
                a: NET_FORK_PQ,
                digest: pq_digest,
                ..NetAction::default()
            };
            if self.network.submit(&action, &subnets) == NET_OK {
                self.subscriptions.push((pq_digest, ForkName::Pq));
                tracing::info!(digest = %hex::encode(pq_digest), "subscribed to the topics after the upgrade");
            }
        }
        if slot >= fork_slot && self.entered == ForkName::Heze {
            let digest_at =
                |epoch: u64| Ok(self.fork_digest(epoch.saturating_mul(SLOTS_PER_EPOCH)));
            let Ok((version, epoch, next_digest)) =
                next_fork(&self.config, ForkName::Pq, digest_at)
            else {
                return;
            };
            let mut payload = version.to_vec();
            payload.extend_from_slice(&epoch.to_le_bytes());
            payload.extend_from_slice(&next_digest);
            let action = NetAction {
                kind: NET_ACTION_ENTER_FORK,
                a: NET_FORK_PQ,
                digest: pq_digest,
                ..NetAction::default()
            };
            if self.network.submit(&action, &payload) == NET_OK {
                self.entered = ForkName::Pq;
                self.status.fork_digest = pq_digest;
                // What was gathered for the chain before the upgrade has no block to go into.
                self.pool
                    .retain(|pooled| matches!(pooled.attestation, Single::Pq(_)));
                tracing::info!(slot, digest = %hex::encode(pq_digest), "entered PQ");
            }
        }
        if slot >= fork_slot.saturating_add(margin) {
            let left: Vec<[u8; 4]> = self
                .subscriptions
                .iter()
                .filter(|(_, fork)| *fork == ForkName::Heze)
                .map(|(digest, _)| *digest)
                .collect();
            for digest in left {
                let action = NetAction {
                    kind: NET_ACTION_UNSUBSCRIBE_FORK,
                    digest,
                    ..NetAction::default()
                };
                if self.network.submit(&action, &[]) == NET_OK {
                    self.subscriptions.retain(|(known, _)| *known != digest);
                    tracing::info!(digest = %hex::encode(digest), "left the topics from before the upgrade");
                }
            }
        }
    }

    /// The start of a slot: attestations of earlier slots reach fork choice, the head is
    /// read again, and peers are asked where they stand.
    fn on_slot(&mut self, slot: u64) {
        self.status.current_slot = slot;
        self.follow_fork(slot);
        for pooled in &mut self.pool {
            if !pooled.applied && pooled.attestation.slot() < slot {
                pooled.applied = true;
                self.fork_choice
                    .on_single_attestation(&pooled.bytes, pooled.attestation.fork());
            }
        }
        // An attestation can be included while its target is the current or the previous
        // epoch.
        self.pool
            .retain(|pooled| pooled.attestation.slot() + 2 * SLOTS_PER_EPOCH > slot);
        self.update_head();

        if self.peers.is_empty() {
            for bootnode in &self.bootnodes {
                let action = NetAction {
                    kind: NET_ACTION_DIAL,
                    ..NetAction::default()
                };
                self.network.submit(&action, bootnode.as_bytes());
            }
        }
        let stale: Vec<u64> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.asked_at_slot + SLOTS_PER_EPOCH <= slot)
            .map(|(id, _)| *id)
            .collect();
        for peer in stale {
            self.send_status(peer);
        }
        self.start_sync();
        tracing::info!(
            slot,
            head_slot = self.head.slot,
            head = %hex::encode(&self.head.root[..4]),
            justified = self.fc_status.justified_epoch,
            finalized = self.fc_status.finalized_epoch,
            peers = self.peers.len(),
            "slot"
        );
    }

    /// Publish a message of `slot` under the fork digest of that slot.
    fn publish(&mut self, topic: u32, subnet: u64, slot: u64, payload: &[u8]) {
        let action = NetAction {
            kind: NET_ACTION_PUBLISH,
            a: topic,
            b: subnet,
            digest: self.fork_digest(slot),
            ..NetAction::default()
        };
        let code = self.network.submit(&action, payload);
        if code != NET_OK {
            tracing::debug!(topic, code, "not published");
        }
    }

    fn propose(&mut self, slot: u64) {
        let attestations: Vec<SingleAttestation> = self
            .pool
            .iter()
            .filter_map(|pooled| match &pooled.attestation {
                Single::Pq(single) => Some((**single).clone()),
                Single::Heze(_) => None,
            })
            .collect();
        let proposal = self.duties.propose(
            Context::new(&self.config, &*self.xmss),
            &mut *self.fork_choice,
            &mut Record(&mut self.store),
            &mut Builder(&mut *self.engine),
            slot,
            &attestations,
        );
        let proposal = match proposal {
            Ok(Some(proposal)) => proposal,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(slot, %error, "no block proposed");
                return;
            }
        };
        let (Ok(block), Ok(envelope)) = (
            encode(&proposal.signed_block),
            encode(&proposal.signed_envelope),
        ) else {
            return;
        };
        // The node's own block takes the path every block takes.
        if self.import_block(&block).is_none() {
            tracing::warn!(slot, "fork choice refused the node's own block");
            return;
        }
        self.published(
            slot,
            &block,
            &envelope,
            attestations.len(),
            proposal.signed_block.message.body.attestations.len(),
        );
    }

    /// The node's own block was imported: publish it, then import and reveal its payload.
    fn published(
        &mut self,
        slot: u64,
        block: &[u8],
        envelope: &[u8],
        pooled: usize,
        attestations: usize,
    ) {
        self.status.blocks_proposed += 1;
        self.publish(NET_TOPIC_BEACON_BLOCK, 0, slot, block);
        let now = crate::clock::now_ms();
        tracing::info!(
            slot,
            unix_ms = now,
            delay_ms = now.saturating_sub(self.clock.time_of(slot, Phase::Propose)),
            pooled,
            attestations,
            bytes = block.len(),
            "block published"
        );
        if self.import_envelope(envelope, true) {
            self.publish(NET_TOPIC_EXECUTION_PAYLOAD, 0, slot, envelope);
        } else {
            tracing::warn!(
                slot,
                "the node's own payload was not imported; not revealed"
            );
        }
        self.update_head();
    }

    /// The duties before the upgrade, with BLS: see [`verity_validator::heze`].
    fn heze_propose(&mut self, slot: u64) {
        let attestations: Vec<heze_types::SingleAttestation> = self
            .pool
            .iter()
            .filter_map(|pooled| match &pooled.attestation {
                Single::Heze(single) => Some((**single).clone()),
                Single::Pq(_) => None,
            })
            .collect();
        let proposal = self.duties.heze_propose(
            Context::new(&self.config, &*self.xmss),
            &mut *self.fork_choice,
            &mut Record(&mut self.store),
            &mut Builder(&mut *self.engine),
            slot,
            &attestations,
        );
        let proposal = match proposal {
            Ok(Some(proposal)) => proposal,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(slot, %error, "no block proposed");
                return;
            }
        };
        let (Ok(block), Ok(envelope)) = (
            encode(&proposal.signed_block),
            encode(&proposal.signed_envelope),
        ) else {
            return;
        };
        if self.import_block(&block).is_none() {
            tracing::warn!(slot, "fork choice refused the node's own block");
            return;
        }
        self.published(
            slot,
            &block,
            &envelope,
            attestations.len(),
            proposal.signed_block.message.body.attestations.len(),
        );
    }

    fn heze_attest(&mut self, slot: u64) {
        let attestations = match self.duties.heze_attest(
            Context::new(&self.config, &*self.xmss),
            &mut *self.fork_choice,
            &mut Record(&mut self.store),
            slot,
        ) {
            Ok(attestations) => attestations,
            Err(error) => {
                tracing::warn!(slot, %error, "no attestation");
                return;
            }
        };
        if attestations.is_empty() {
            return;
        }
        tracing::debug!(slot, count = attestations.len(), "attesting");
        let committees = self.committees_per_slot(slot);
        for attestation in attestations {
            let Ok(bytes) = encode(&attestation) else {
                continue;
            };
            let subnet = committees.and_then(|committees| {
                heze::gossip::compute_subnet_for_attestation(
                    self.ctx(),
                    committees,
                    slot,
                    attestation.committee_index,
                )
                .ok()
            });
            if let Some(subnet) = subnet {
                self.publish(NET_TOPIC_BEACON_ATTESTATION, subnet, slot, &bytes);
            }
            self.status.attestations_made += 1;
            self.pool_attestation(Single::Heze(Box::new(attestation)), bytes);
        }
    }

    fn heze_attest_payload(&mut self, slot: u64) {
        let messages = match self.duties.heze_attest_payload(
            Context::new(&self.config, &*self.xmss),
            &mut *self.fork_choice,
            &mut Record(&mut self.store),
            slot,
        ) {
            Ok(messages) => messages,
            Err(error) => {
                tracing::warn!(slot, %error, "no payload attestation");
                return;
            }
        };
        for message in messages {
            let Ok(bytes) = encode(&message) else {
                continue;
            };
            self.fork_choice
                .on_payload_attestation_message(&bytes, FC_FORK_HEZE);
            self.publish(NET_TOPIC_PAYLOAD_ATTESTATION_MESSAGE, 0, slot, &bytes);
        }
    }

    fn attest(&mut self, slot: u64) {
        let attestations = match self.duties.attest(
            Context::new(&self.config, &*self.xmss),
            &mut *self.fork_choice,
            &mut Record(&mut self.store),
            slot,
        ) {
            Ok(attestations) => attestations,
            Err(error) => {
                tracing::warn!(slot, %error, "no attestation");
                return;
            }
        };
        if attestations.is_empty() {
            return;
        }
        tracing::debug!(slot, count = attestations.len(), "attesting");
        let committees = self.committees_per_slot(slot);
        for attestation in attestations {
            let Ok(bytes) = encode(&attestation) else {
                continue;
            };
            let subnet = committees.and_then(|committees| {
                compute_subnet_for_attestation(
                    self.ctx(),
                    committees,
                    slot,
                    attestation.committee_index,
                )
                .ok()
            });
            if let Some(subnet) = subnet {
                self.publish(NET_TOPIC_BEACON_ATTESTATION, subnet, slot, &bytes);
            }
            self.status.attestations_made += 1;
            self.pool_attestation(Single::Pq(Box::new(attestation)), bytes);
        }
    }

    fn attest_payload(&mut self, slot: u64) {
        let messages = match self.duties.attest_payload(
            Context::new(&self.config, &*self.xmss),
            &mut *self.fork_choice,
            &mut Record(&mut self.store),
            slot,
        ) {
            Ok(messages) => messages,
            Err(error) => {
                tracing::warn!(slot, %error, "no payload attestation");
                return;
            }
        };
        for message in messages {
            let Ok(bytes) = encode(&message) else {
                continue;
            };
            self.fork_choice
                .on_payload_attestation_message(&bytes, FC_FORK_PQ);
            self.publish(NET_TOPIC_PAYLOAD_ATTESTATION_MESSAGE, 0, slot, &bytes);
        }
    }

    /// `store.block_states[root]`.
    fn fork_state(&self, root: &[u8; 32]) -> Option<AnyState> {
        let (bytes, fork) =
            read_value(|out, len, fork| self.fork_choice.block_state(root, out, len, fork)).ok()?;
        AnyState::decode(fork_of(fork)?, &bytes).ok()
    }

    /// `get_committee_count_per_slot` at `slot`, in the head's state. A head from before the
    /// upgrade is first taken across it when `slot` is past it: the committees after the
    /// upgrade are counted in the upgraded state.
    fn committees_per_slot(&self, slot: u64) -> Option<u64> {
        let mut state = self.fork_state(&self.head.root)?;
        if state.fork() != self.fork_at(slot) {
            forks::process_slots(self.ctx(), &mut state, slot).ok()?;
        }
        let epoch = compute_epoch_at_slot(slot);
        match &state {
            AnyState::Pq(state) => get_committee_count_per_slot(state, epoch).ok(),
            AnyState::Heze(state) => heze::get_committee_count_per_slot(state, epoch).ok(),
        }
    }

    fn pool_attestation(&mut self, attestation: Single, bytes: Vec<u8>) {
        if self.pool.len() >= ATTESTATION_POOL_LIMIT {
            self.pool.pop_front();
        }
        self.pool.push_back(Pooled {
            attestation,
            bytes,
            applied: false,
        });
    }

    /// Whether fork choice holds the block with this root.
    fn knows(&self, root: &[u8; 32]) -> bool {
        let mut len = 0u64;
        matches!(
            self.fork_choice.block(root, &mut [], &mut len, &mut 0),
            FC_OK | FC_BUFFER_TOO_SMALL
        )
    }

    fn fork_block(&self, root: &[u8; 32]) -> Option<AnyBlock> {
        let (bytes, fork) =
            read_value(|out, len, fork| self.fork_choice.block(root, out, len, fork)).ok()?;
        AnyBlock::decode(fork_of(fork)?, &bytes).ok()
    }

    /// Give fork choice a block and store it. The root of a block fork choice holds.
    fn import_block(&mut self, bytes: &[u8]) -> Option<[u8; 32]> {
        let signed = decode_block(self.ctx(), bytes)?;
        let root = signed.root().ok()?.0;
        if self.knows(&root) {
            return Some(root);
        }
        if !self.apply_block(&signed, bytes) {
            return None;
        }
        if let Err(error) = self.store.put_block(&root, signed.slot(), bytes.to_vec()) {
            // A block that cannot be stored cannot be served or replayed: stop rather than
            // run on a chain the disk does not hold.
            tracing::error!(%error, "the store refused a block");
            self.closed = true;
            return None;
        }
        self.status.blocks_imported += 1;
        // What the block carries no longer waits for a proposal.
        match &signed {
            AnySignedBlock::Pq(signed) => {
                for included in signed.message.body.attestations.iter() {
                    self.pool.retain(|pooled| match &pooled.attestation {
                        Single::Pq(single) => {
                            single.data != included.data
                                || !included.committee_bits.get(single.committee_index as usize)
                        }
                        Single::Heze(_) => true,
                    });
                }
            }
            AnySignedBlock::Heze(signed) => {
                for included in signed.message.body.attestations.iter() {
                    self.pool.retain(|pooled| match &pooled.attestation {
                        Single::Heze(single) => {
                            single.data != included.data
                                || !included.committee_bits.get(single.committee_index as usize)
                        }
                        Single::Pq(_) => true,
                    });
                }
            }
        }
        Some(root)
    }

    /// `on_block`, then the block's own fork choice messages: its attestations and its
    /// slashings. Without them the store would lack the checkpoint state of a checkpoint
    /// that only blocks justified, and could not weigh its tree. Past the upgrade fork
    /// choice refuses those of a block from before it, as the specification has it.
    fn apply_block(&mut self, signed: &AnySignedBlock, bytes: &[u8]) -> bool {
        let fork = fork_code(signed.fork());
        if self.fork_choice.on_block(bytes, fork) != FC_OK {
            return false;
        }
        let (slashings, attestations): (Vec<_>, Vec<_>) = match signed {
            AnySignedBlock::Pq(signed) => {
                let body = &signed.message.body;
                (
                    body.attester_slashings.iter().map(encode).collect(),
                    body.attestations.iter().map(encode).collect(),
                )
            }
            AnySignedBlock::Heze(signed) => {
                let body = &signed.message.body;
                (
                    body.attester_slashings.iter().map(encode).collect(),
                    body.attestations.iter().map(encode).collect(),
                )
            }
        };
        for bytes in slashings.into_iter().flatten() {
            self.fork_choice.on_attester_slashing(&bytes, fork);
        }
        for bytes in attestations.into_iter().flatten() {
            self.fork_choice.on_attestation(&bytes, 1, fork);
        }
        true
    }

    /// Give fork choice a payload envelope, if the execution engine calls its payload valid,
    /// and store it. `true` when fork choice holds the payload afterwards.
    fn import_envelope(&mut self, bytes: &[u8], count: bool) -> bool {
        let Some(signed) = SignedEnvelope::decode(bytes) else {
            return false;
        };
        let root = signed.beacon_block_root();
        let mut verified = 0u32;
        if self.fork_choice.is_payload_verified(&root, &mut verified) == FC_OK && verified != 0 {
            return true;
        }
        let Some(block) = self.fork_block(&root) else {
            return false;
        };
        // An envelope is of the fork of its block.
        if block.fork() != signed.fork() {
            return false;
        }
        if !block.bid().blob_kzg_commitments.is_empty() {
            // Its data columns would have to be fetched and checked. This node does neither,
            // so it cannot say the data is available.
            tracing::warn!(slot = block.slot(), "a payload with blobs is not imported");
            return false;
        }
        let verdict = self.engine.notify_new_payload(
            signed.payload(),
            &[],
            &signed.parent_beacon_block_root(),
            &signed.execution_requests(),
        );
        if verdict != PayloadVerdict::Valid {
            tracing::debug!(slot = block.slot(), ?verdict, "payload not imported");
            return false;
        }
        let flags = FC_PAYLOAD_EXECUTION_VALID | FC_PAYLOAD_COLUMNS_RETRIEVED;
        if self.fork_choice.on_execution_payload_envelope(
            bytes,
            &[],
            flags,
            fork_code(signed.fork()),
        ) != FC_OK
        {
            return false;
        }
        if let Err(error) = self.store.put_envelope(&root, bytes.to_vec()) {
            tracing::error!(%error, "the store refused a payload");
            self.closed = true;
            return false;
        }
        if count {
            self.status.payloads_imported += 1;
        }
        true
    }

    /// Read the head and the checkpoints again, and follow what changed: the canonical index,
    /// the execution engine's fork choice, and the anchor.
    fn update_head(&mut self) {
        let mut head = FcNode::default();
        let mut fc_status = FcStatus::default();
        if self.fork_choice.get_head(&mut head) != FC_OK
            || self.fork_choice.status(&mut fc_status) != FC_OK
        {
            return;
        }
        let previous = self.head;
        let finalized_changed = fc_status.finalized_root != self.fc_status.finalized_root;
        self.head = head;
        self.fc_status = fc_status;
        if head.root != previous.root {
            self.index_canonical(previous.slot);
        }
        if head != previous || finalized_changed {
            self.notify_engine();
        }
        if finalized_changed && fc_status.finalized_root != self.anchor_root {
            self.advance_anchor();
        }
        self.status.head_slot = head.slot;
        self.status.head_root = head.root;
        self.status.justified_epoch = fc_status.justified_epoch;
        self.status.justified_root = fc_status.justified_root;
        self.status.finalized_epoch = fc_status.finalized_epoch;
        self.status.finalized_root = fc_status.finalized_root;
        self.share();
    }

    /// Record the head's chain by slot, back to the first slot that already names it.
    fn index_canonical(&mut self, previous_head_slot: u64) {
        let mut blocks = Vec::new();
        let mut root = self.head.root;
        let mut slot = self.head.slot;
        let mut empty: Vec<u64> = (slot.saturating_add(1)..=previous_head_slot).collect();
        loop {
            let recorded = self
                .store
                .canonical_range(slot, slot + 1)
                .ok()
                .and_then(|range| range.first().copied());
            if recorded == Some((slot, root)) {
                break;
            }
            blocks.push((slot, root));
            let Some(block) = self.fork_block(&root) else {
                break;
            };
            let Some(parent) = self.fork_block(&block.parent_root().0) else {
                break;
            };
            empty.extend(parent.slot() + 1..slot);
            root = block.parent_root().0;
            slot = parent.slot();
        }
        if let Err(error) = self.store.set_canonical(&blocks, &empty) {
            tracing::error!(%error, "the store refused the canonical index");
            self.closed = true;
        }
    }

    /// The execution block hash the chain stands on at `root`: the block's own payload when
    /// `full`, else the payload it was built on.
    fn execution_hash(&self, root: &[u8; 32], full: bool) -> Option<Hash32> {
        let block = self.fork_block(root)?;
        let bid = block.bid();
        Some(if full && bid.block_hash != Hash32::default() {
            bid.block_hash
        } else {
            bid.parent_block_hash
        })
    }

    fn notify_engine(&mut self) {
        let mut finalized_full = 0u32;
        self.fork_choice
            .is_payload_verified(&self.fc_status.finalized_root, &mut finalized_full);
        let (Some(head), Some(finalized)) = (
            self.execution_hash(&self.head.root, self.head.payload_status == 1),
            self.execution_hash(&self.fc_status.finalized_root, finalized_full != 0),
        ) else {
            return;
        };
        // No safe block is computed here; the finalized one is safe.
        self.engine
            .notify_forkchoice_updated(&head, &finalized, &finalized);
    }

    /// Make the finalized block the store's anchor and let fork choice forget what finality
    /// left behind.
    fn advance_anchor(&mut self) {
        let root = self.fc_status.finalized_root;
        let Ok((state, _)) =
            read_value(|out, len, fork| self.fork_choice.block_state(&root, out, len, fork))
        else {
            return;
        };
        let (Some(block), Ok(Some(signed))) = (self.fork_block(&root), self.store.block(&root))
        else {
            return;
        };
        match self.store.set_anchor(&root, block.slot(), state, signed) {
            Ok(()) => {
                self.anchor_root = root;
                self.fork_choice.prune();
            }
            Err(error) => {
                tracing::error!(%error, "the store refused the anchor");
                self.closed = true;
            }
        }
    }

    fn fork_digest(&self, slot: u64) -> [u8; 4] {
        if let Some(digest) = self.interop_fork_digest {
            return digest;
        }
        compute_fork_digest(
            self.ctx(),
            verity_types::ssz::ByteVector(self.genesis_validators_root),
            compute_epoch_at_slot(slot),
        )
        .unwrap_or_default()
    }

    fn own_status(&self) -> PeerStatus {
        PeerStatus {
            fork_digest: self.fork_digest(self.status.current_slot),
            finalized_root: status_finalized_root(
                self.fc_status.finalized_epoch,
                self.fc_status.finalized_root,
            ),
            finalized_epoch: self.fc_status.finalized_epoch,
            head_root: self.head.root,
            head_slot: self.head.slot,
            earliest_available_slot: self
                .store
                .earliest_canonical_slot()
                .ok()
                .flatten()
                .unwrap_or(0),
        }
    }

    fn request(&mut self, peer: u64, protocol: u32, kind: Pending, payload: &[u8]) -> bool {
        let id = self.next_request;
        self.next_request += 1;
        let action = NetAction {
            kind: NET_ACTION_REQUEST,
            a: protocol,
            peer,
            id,
            ..NetAction::default()
        };
        if self.network.submit(&action, payload) != NET_OK {
            return false;
        }
        self.requests.insert(id, kind);
        true
    }

    fn send_status(&mut self, peer: u64) {
        let status = self.own_status().encode();
        let slot = self.status.current_slot;
        if self.request(peer, NET_PROTOCOL_STATUS, Pending::Status, &status)
            && let Some(peer) = self.peers.get_mut(&peer)
        {
            peer.asked_at_slot = slot;
        }
    }

    fn disconnect(&mut self, peer: u64, reason: u64) {
        let action = NetAction {
            kind: NET_ACTION_DISCONNECT,
            peer,
            b: reason,
            ..NetAction::default()
        };
        let sent = self.network.submit(&action, &[]) == NET_OK;
        self.count_rpc(NET_PROTOCOL_GOODBYE, true, sent);
        tracing::info!(peer, reason, "goodbye sent");
    }

    fn on_peer_status(&mut self, peer: u64, bytes: &[u8]) {
        let Some(status) = PeerStatus::decode(bytes) else {
            self.disconnect(peer, GOODBYE_FAULT);
            return;
        };
        if status.fork_digest != self.fork_digest(self.status.current_slot) {
            self.disconnect(peer, GOODBYE_IRRELEVANT_NETWORK);
            return;
        }
        if let Some(peer) = self.peers.get_mut(&peer) {
            peer.status = Some(status);
        }
        self.start_sync();
    }

    /// Start fetching from the peer that says it is furthest ahead, if any is ahead.
    fn start_sync(&mut self) {
        if self.sync.is_some() {
            return;
        }
        let best = self
            .peers
            .iter()
            .filter_map(|(id, peer)| Some((*id, peer.status?.head_slot)))
            .filter(|(_, head_slot)| *head_slot > self.head.slot)
            .max_by_key(|(_, head_slot)| *head_slot);
        let Some((peer, _)) = best else {
            return;
        };
        // From the first slot after the finalized block: a peer on another branch still
        // shares that much.
        let start = self
            .fork_block(&self.fc_status.finalized_root)
            .map_or(0, |block| block.slot())
            .saturating_add(1);
        self.request_range(peer, start, MAX_REQUEST_BLOCKS);
    }

    /// Ask `peer` for `count` slots of blocks and payloads from `start`. A batch whose answers
    /// outgrow `MAX_SYNC_BATCH_BYTES` is asked again with half the count: at the mainnet
    /// preset a block can be 3.7 MiB and a payload envelope 10 MiB, so 128 slots of them do
    /// not fit, and a batch that always overflowed would never finish.
    fn request_range(&mut self, peer: u64, start: u64, count: u64) {
        let mut blocks = start.to_le_bytes().to_vec();
        blocks.extend_from_slice(&count.to_le_bytes());
        let envelopes = blocks.clone();
        // `step`, deprecated: 1.
        blocks.extend_from_slice(&1u64.to_le_bytes());
        if !self.request(
            peer,
            NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE,
            Pending::Blocks,
            &blocks,
        ) || !self.request(
            peer,
            NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE,
            Pending::Envelopes,
            &envelopes,
        ) {
            return;
        }
        tracing::debug!(peer, start, count, "range sync: asked");
        self.sync = Some(RangeSync {
            peer,
            start,
            count,
            blocks: Vec::new(),
            envelopes: Vec::new(),
            bytes: 0,
            blocks_done: false,
            envelopes_done: false,
            failed: false,
            overflow: false,
        });
    }

    /// Apply a finished batch: each block, then its payload, in slot order.
    fn finish_range(&mut self) {
        let Some(sync) = self.sync.take() else {
            return;
        };
        tracing::debug!(
            start = sync.start,
            blocks = sync.blocks.len(),
            envelopes = sync.envelopes.len(),
            failed = sync.failed,
            "range sync: answered"
        );
        if sync.overflow && !sync.failed && sync.count > 1 {
            tracing::info!(
                start = sync.start,
                count = sync.count / 2,
                "range sync: the batch outgrew its byte limit; asking for fewer slots"
            );
            self.status.counters.range_batches_halved += 1;
            self.request_range(sync.peer, sync.start, sync.count / 2);
            return;
        }
        if sync.failed || sync.overflow {
            self.forget_claim(sync.peer);
            return;
        }
        // A chunk's context is the fork digest of its slot (`ForkDigest`-context): one under
        // another context is not what was asked for.
        let mut envelopes: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        for (digest, bytes) in sync.envelopes {
            if let Some(signed) = SignedEnvelope::decode(&bytes)
                && digest == self.fork_digest(signed.payload().slot_number)
            {
                envelopes.insert(signed.beacon_block_root(), bytes);
            }
        }
        let before = self.status.blocks_imported;
        // The anchor's payload may be the one the first block builds on.
        if let Some(envelope) = envelopes.get(&self.fc_status.finalized_root) {
            self.import_envelope(envelope, true);
        }
        for (digest, block) in &sync.blocks {
            let in_context = decode_block(self.ctx(), block)
                .is_some_and(|signed| *digest == self.fork_digest(signed.slot()));
            let Some(root) = in_context.then(|| self.import_block(block)).flatten() else {
                tracing::debug!("range sync: a block was refused");
                // A block of this range that fork choice refuses: the peer is on a chain this
                // node cannot follow, or is lying.
                self.forget_claim(sync.peer);
                break;
            };
            if let Some(envelope) = envelopes.get(&root) {
                self.import_envelope(envelope, true);
            }
        }
        self.update_head();
        let peer_head = self
            .peers
            .get(&sync.peer)
            .and_then(|peer| peer.status)
            .map_or(0, |s| s.head_slot);
        let next = sync.start + sync.count;
        if self.status.blocks_imported == before && peer_head < next {
            // Nothing new although the peer said it was ahead.
            self.forget_claim(sync.peer);
        } else if peer_head >= next {
            // A batch that fit: the next may be as long again, up to the protocol's limit.
            self.request_range(
                sync.peer,
                next,
                sync.count.saturating_mul(2).min(MAX_REQUEST_BLOCKS),
            );
        }
        if self.sync.is_none() {
            self.start_sync();
        }
    }

    /// Ask `peer` for the parent of the gossip block `signed`. `false` if it could not ask.
    fn start_lookup(&mut self, peer: u64, signed: &AnySignedBlock, bytes: &[u8]) -> bool {
        let Ok(root) = signed.root() else {
            return false;
        };
        let parent = signed.parent_root().0;
        if !self.request(
            peer,
            NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT,
            Pending::ByRoot,
            &parent,
        ) {
            return false;
        }
        tracing::info!(peer, slot = signed.slot(), parent = %hex::encode(parent), "parent lookup: by root");
        self.lookup = Some(ParentLookup {
            peer,
            block: bytes.to_vec(),
            block_root: root.0,
            blocks: Vec::new(),
            envelopes: Vec::new(),
            limit: 1,
            bytes: 0,
            failed: false,
        });
        true
    }

    /// The next step of the parent lookup, once the request of `done` has ended.
    fn continue_lookup(&mut self, done: Pending) {
        let Some(lookup) = self.lookup.as_ref() else {
            return;
        };
        let peer = lookup.peer;
        if lookup.failed {
            tracing::info!(peer, "parent lookup: failed");
            self.lookup = None;
            self.forget_claim(peer);
            return;
        }
        // The blocks fetched, oldest last, as they came: by root the parent, by head its
        // ancestors, newest first.
        let ctx = self.ctx();
        let decoded: Vec<AnySignedBlock> = lookup
            .blocks
            .iter()
            .filter_map(|(_, bytes)| decode_block(ctx, bytes))
            .collect();
        let oldest_parent = decoded.last().map(|block| block.parent_root().0);
        let oldest_slot = decoded.last().map(AnySignedBlock::slot);
        match done {
            Pending::ByRoot | Pending::ByHead => {
                let Some(oldest_parent) = oldest_parent else {
                    tracing::info!(peer, "parent lookup: the peer has no such block");
                    self.lookup = None;
                    return;
                };
                if done == Pending::ByRoot && !self.knows(&oldest_parent) {
                    // The parent's parent is missing too: the blocks behind it, by head.
                    let count = oldest_slot
                        .unwrap_or(0)
                        .saturating_sub(self.head.slot)
                        .clamp(1, LOOKUP_SLOTS);
                    let mut request = oldest_parent.to_vec();
                    request.extend_from_slice(&count.to_le_bytes());
                    if let Some(lookup) = self.lookup.as_mut() {
                        lookup.limit = count;
                    }
                    if self.request(
                        peer,
                        NET_PROTOCOL_BEACON_BLOCKS_BY_HEAD,
                        Pending::ByHead,
                        &request,
                    ) {
                        tracing::info!(peer, count, "parent lookup: by head");
                    } else {
                        self.lookup = None;
                    }
                    return;
                }
                // The payloads of every block fetched, and of the gossip block.
                let mut roots: Vec<u8> = Vec::new();
                let mut count = 0u64;
                for block in &decoded {
                    if let Ok(root) = block.root() {
                        roots.extend_from_slice(&root.0);
                        count += 1;
                    }
                }
                if let Some(lookup) = self.lookup.as_mut() {
                    roots.extend_from_slice(&lookup.block_root);
                    lookup.limit = count + 1;
                }
                if !self.request(
                    peer,
                    NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT,
                    Pending::EnvelopesByRoot,
                    &roots,
                ) {
                    self.lookup = None;
                }
            }
            Pending::EnvelopesByRoot => self.finish_lookup(),
            _ => {}
        }
    }

    /// Import what the parent lookup fetched, in slot order, then the gossip block.
    fn finish_lookup(&mut self) {
        let Some(lookup) = self.lookup.take() else {
            return;
        };
        let mut envelopes: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        for (digest, bytes) in lookup.envelopes {
            if let Some(signed) = SignedEnvelope::decode(&bytes)
                && digest == self.fork_digest(signed.payload().slot_number)
            {
                envelopes.insert(signed.beacon_block_root(), bytes);
            }
        }
        let mut blocks: Vec<(u64, Vec<u8>)> = Vec::new();
        for (digest, bytes) in lookup.blocks {
            match decode_block(self.ctx(), &bytes) {
                Some(signed) if digest == self.fork_digest(signed.slot()) => {
                    blocks.push((signed.slot(), bytes));
                }
                _ => {
                    // Not what was asked for.
                    self.forget_claim(lookup.peer);
                    return;
                }
            }
        }
        blocks.sort_by_key(|(slot, _)| *slot);
        blocks.push((u64::MAX, lookup.block));
        let mut imported = 0;
        for (_, bytes) in &blocks {
            let Some(root) = self.import_block(bytes) else {
                tracing::info!(
                    peer = lookup.peer,
                    imported,
                    "parent lookup: a block was refused"
                );
                break;
            };
            imported += 1;
            if let Some(envelope) = envelopes.get(&root) {
                self.import_envelope(envelope, true);
            }
        }
        tracing::info!(
            peer = lookup.peer,
            blocks = imported,
            payloads = envelopes.len(),
            "parent lookup: imported"
        );
        self.update_head();
    }

    /// Stop believing what `peer` said about its head until it says it again.
    fn forget_claim(&mut self, peer: u64) {
        if let Some(peer) = self.peers.get_mut(&peer) {
            peer.status = None;
        }
    }

    fn on_event(&mut self, event: &OwnedEvent) {
        let header = event.event;
        match header.kind {
            NET_EVENT_LISTENING => {
                let address = String::from_utf8_lossy(&event.payload).into_owned();
                if address.starts_with("enr:") {
                    tracing::info!(enr = %address, "discovery");
                    self.status.enr = Some(address);
                } else {
                    tracing::info!(%address, "listening");
                    self.status.listening.push(address);
                }
            }
            NET_EVENT_PEER_CONNECTED => {
                let info = PeerInfo {
                    address: String::from_utf8_lossy(&event.payload).into_owned(),
                    inbound: header.a == 1,
                };
                tracing::info!(peer = header.peer, address = %info.address, inbound = info.inbound, "peer connected");
                self.status.peer_list.push(info.clone());
                self.peers.insert(
                    header.peer,
                    Peer {
                        info,
                        ..Peer::default()
                    },
                );
                self.send_status(header.peer);
            }
            NET_EVENT_PEER_DISCONNECTED => {
                if let Some(peer) = self.peers.remove(&header.peer) {
                    tracing::info!(peer = header.peer, address = %peer.info.address, "peer disconnected");
                    if let Some(at) = self
                        .status
                        .peer_list
                        .iter()
                        .position(|info| *info == peer.info)
                    {
                        self.status.peer_list.remove(at);
                    }
                }
                if self
                    .sync
                    .as_ref()
                    .is_some_and(|sync| sync.peer == header.peer)
                {
                    self.sync = None;
                }
            }
            NET_EVENT_GOSSIP => self.on_gossip(header, &event.payload),
            NET_EVENT_REQUEST => self.on_request(header, &event.payload),
            NET_EVENT_RESPONSE_CHUNK => self.on_response_chunk(header, &event.payload),
            NET_EVENT_RESPONSE_END => self.on_response_end(header, &event.payload),
            NET_EVENT_GOODBYE => {
                tracing::info!(peer = header.peer, reason = header.b, "goodbye received");
                self.count_rpc(NET_PROTOCOL_GOODBYE, false, true);
            }
            NET_EVENT_EXCHANGE => {
                self.count_rpc(
                    header.a,
                    header.b & NET_EXCHANGE_OUTBOUND != 0,
                    header.b & NET_EXCHANGE_OK != 0,
                );
            }
            _ => {}
        }
    }

    fn on_gossip(&mut self, header: NetEvent, payload: &[u8]) {
        // The topics share their numbers across the two boundaries.
        let topic = header.a;
        if topic == NET_TOPIC_BEACON_BLOCK
            && self
                .lose_blocks
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
        {
            tracing::info!("a gossip block lost on purpose");
            let action = NetAction {
                kind: NET_ACTION_GOSSIP_VERDICT,
                a: NET_VERDICT_IGNORE,
                id: header.id,
                ..NetAction::default()
            };
            self.network.submit(&action, &[]);
            return;
        }
        let now = crate::clock::now_ms();
        let xmss_before = (
            self.xmss.verifications.load(Ordering::Relaxed),
            self.xmss.micros.load(Ordering::Relaxed),
        );
        let started = Instant::now();
        // The topic's fork digest names the fork of the message.
        let fork = self
            .subscriptions
            .iter()
            .find(|(digest, _)| *digest == header.digest)
            .map(|(_, fork)| *fork);
        let fork_code = fork.map_or(u32::MAX, fork_code);
        let mut verdict = match fork {
            Some(_) => self
                .fork_choice
                .validate_gossip(topic, payload, now, header.b, fork_code),
            None => FC_GOSSIP_IGNORE,
        };
        let validated = started.elapsed();
        if verdict == FC_GOSSIP_ACCEPT {
            match topic {
                NET_TOPIC_BEACON_BLOCK => {
                    if self.import_block(payload).is_some() {
                        self.time_block(payload, now, validated, started.elapsed(), xmss_before);
                        self.update_head();
                    } else {
                        // It passed the gossip rules and failed the state transition.
                        verdict = FC_GOSSIP_REJECT;
                    }
                }
                NET_TOPIC_BEACON_ATTESTATION => {
                    let single = match fork {
                        Some(ForkName::Pq) => decode(payload)
                            .ok()
                            .map(|single| Single::Pq(Box::new(single))),
                        Some(ForkName::Heze) => decode(payload)
                            .ok()
                            .map(|single| Single::Heze(Box::new(single))),
                        None => None,
                    };
                    if let Some(single) = single {
                        self.pool_attestation(single, payload.to_vec());
                    }
                }
                NET_TOPIC_BEACON_AGGREGATE_AND_PROOF => {
                    // Another client's aggregate: its attestation, for fork choice. Fork
                    // choice takes it only once its slot is over.
                    if let Ok(aggregate) = decode::<heze_types::SignedAggregateAndProof>(payload)
                        && let Ok(bytes) = encode(&aggregate.message.aggregate)
                    {
                        self.fork_choice.on_attestation(&bytes, 0, fork_code);
                    }
                }
                NET_TOPIC_EXECUTION_PAYLOAD => {
                    if self.import_envelope(payload, true) {
                        self.update_head();
                    }
                }
                NET_TOPIC_PAYLOAD_ATTESTATION_MESSAGE => {
                    self.fork_choice
                        .on_payload_attestation_message(payload, fork_code);
                }
                NET_TOPIC_ATTESTER_SLASHING => {
                    self.fork_choice.on_attester_slashing(payload, fork_code);
                }
                _ => {}
            }
        } else if topic == NET_TOPIC_BEACON_BLOCK
            && verdict == FC_GOSSIP_IGNORE
            && let Some(signed) = decode_block(self.ctx(), payload)
            && signed.slot() > self.head.slot
            && !self.knows(&signed.parent_root().0)
        {
            // A block whose parent this node lacks: its sender has a chain to fetch. A short
            // gap is fetched by the block's ancestry, a longer one by range.
            if signed.slot() <= self.head.slot.saturating_add(LOOKUP_SLOTS)
                && self.sync.is_none()
                && self.lookup.is_none()
                && self.start_lookup(header.peer, &signed, payload)
            {
                // Asked.
            } else if let Some(peer) = self.peers.get_mut(&header.peer) {
                let status = peer.status.get_or_insert(PeerStatus {
                    fork_digest: [0; 4],
                    finalized_root: [0; 32],
                    finalized_epoch: 0,
                    head_root: [0; 32],
                    head_slot: 0,
                    earliest_available_slot: 0,
                });
                status.head_slot = status.head_slot.max(signed.slot());
                self.start_sync();
            }
        }
        let verdict = match verdict {
            FC_GOSSIP_ACCEPT => NET_VERDICT_ACCEPT,
            FC_GOSSIP_REJECT => NET_VERDICT_REJECT,
            _ => NET_VERDICT_IGNORE,
        };
        if let Some(row) = self.status.counters.gossip.get_mut(topic as usize) {
            row[verdict as usize] += 1;
        }
        if verdict != NET_VERDICT_ACCEPT {
            tracing::debug!(
                topic,
                verdict,
                peer = header.peer,
                bytes = payload.len(),
                "gossip not accepted"
            );
        }
        let action = NetAction {
            kind: NET_ACTION_GOSSIP_VERDICT,
            a: verdict,
            id: header.id,
            ..NetAction::default()
        };
        self.network.submit(&action, &[]);
    }

    /// Record what a gossip block took, from its arrival to the end of its import.
    fn time_block(
        &mut self,
        block: &[u8],
        arrived_ms: u64,
        validated: std::time::Duration,
        whole: std::time::Duration,
        xmss_before: (u64, u64),
    ) {
        let Some(signed) = decode_block(self.ctx(), block) else {
            return;
        };
        let slot = signed.slot();
        let attestations = match &signed {
            AnySignedBlock::Pq(signed) => signed.message.body.attestations.len(),
            AnySignedBlock::Heze(signed) => signed.message.body.attestations.len(),
        };
        let delay_ms = arrived_ms.saturating_sub(self.clock.time_of(slot, Phase::Propose));
        let verifications = self.xmss.verifications.load(Ordering::Relaxed) - xmss_before.0;
        let xmss_micros = self.xmss.micros.load(Ordering::Relaxed) - xmss_before.1;
        let validate_micros = validated.as_micros() as u64;
        let transition_micros = (whole - validated).as_micros() as u64;
        let counters = &mut self.status.counters;
        counters.blocks_timed += 1;
        counters.block_validate_micros += validate_micros;
        counters.block_transition_micros += transition_micros;
        counters.block_xmss_micros += xmss_micros;
        counters.block_xmss_verifications += verifications;
        counters.block_arrival_ms += delay_ms;
        tracing::info!(
            slot,
            unix_ms = arrived_ms,
            delay_ms,
            validate_micros,
            transition_micros,
            xmss_micros,
            xmss_verifications = verifications,
            attestations,
            bytes = block.len(),
            "block received"
        );
    }

    fn respond_chunk(&mut self, id: u64, digest: [u8; 4], payload: &[u8]) -> bool {
        let action = NetAction {
            kind: NET_ACTION_RESPONSE_CHUNK,
            id,
            digest,
            ..NetAction::default()
        };
        self.network.submit(&action, payload) == NET_OK
    }

    fn respond_end(&mut self, id: u64, result: u32) {
        let action = NetAction {
            kind: NET_ACTION_RESPONSE_END,
            a: result,
            id,
            ..NetAction::default()
        };
        self.network.submit(&action, &[]);
    }

    fn on_request(&mut self, header: NetEvent, payload: &[u8]) {
        let id = header.id;
        let word = |at: usize| {
            payload
                .get(at..at + 8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
        };
        let roots = || -> Option<Vec<[u8; 32]>> {
            (payload.len().is_multiple_of(32) && payload.len() / 32 <= MAX_REQUEST_BLOCKS as usize)
                .then(|| {
                    payload
                        .chunks_exact(32)
                        .filter_map(|root| root.try_into().ok())
                        .collect()
                })
        };
        let result = match header.a {
            NET_PROTOCOL_STATUS => {
                self.on_peer_status(header.peer, payload);
                let status = self.own_status().encode();
                self.respond_chunk(id, [0; 4], &status).then_some(())
            }
            NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE
            | NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE => {
                let blocks = header.a == NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE;
                let expected = if blocks { 24 } else { 16 };
                match (word(0), word(8), payload.len() == expected) {
                    (Some(start), Some(count), true) => {
                        let end = start.saturating_add(count.min(MAX_REQUEST_BLOCKS));
                        for (slot, root) in
                            self.store.canonical_range(start, end).unwrap_or_default()
                        {
                            let stored = if blocks {
                                self.store.block(&root)
                            } else {
                                self.store.envelope(&root)
                            };
                            if let Ok(Some(bytes)) = stored
                                && !self.respond_chunk(id, self.fork_digest(slot), &bytes)
                            {
                                break;
                            }
                        }
                        Some(())
                    }
                    _ => None,
                }
            }
            NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT
            | NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT => {
                let blocks = header.a == NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT;
                roots().map(|roots| {
                    for root in roots {
                        let stored = if blocks {
                            self.store.block(&root)
                        } else {
                            self.store.envelope(&root)
                        };
                        let Ok(Some(bytes)) = stored else {
                            continue;
                        };
                        let slot = if blocks {
                            decode_block(self.ctx(), &bytes).map(|signed| signed.slot())
                        } else {
                            SignedEnvelope::decode(&bytes)
                                .map(|signed| signed.payload().slot_number)
                        };
                        if let Some(slot) = slot
                            && !self.respond_chunk(id, self.fork_digest(slot), &bytes)
                        {
                            break;
                        }
                    }
                })
            }
            NET_PROTOCOL_BEACON_BLOCKS_BY_HEAD => {
                match (payload.get(..32), word(32), payload.len() == 40) {
                    (Some(root), Some(count), true) => {
                        let mut root: [u8; 32] = root.try_into().unwrap_or([0; 32]);
                        for _ in 0..count.min(MAX_REQUEST_BLOCKS) {
                            let Ok(Some(bytes)) = self.store.block(&root) else {
                                break;
                            };
                            let Some(signed) = decode_block(self.ctx(), &bytes) else {
                                break;
                            };
                            if !self.respond_chunk(id, self.fork_digest(signed.slot()), &bytes) {
                                break;
                            }
                            root = signed.parent_root().0;
                        }
                        Some(())
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        self.count_rpc(header.a, false, result.is_some());
        self.respond_end(
            id,
            if result.is_some() {
                NET_RESPONSE_SUCCESS
            } else {
                NET_RESPONSE_INVALID_REQUEST
            },
        );
    }

    fn on_response_chunk(&mut self, header: NetEvent, payload: &[u8]) {
        match self.requests.get(&header.id).copied() {
            Some(Pending::Status) => self.on_peer_status(header.peer, payload),
            Some(Pending::ByRoot | Pending::ByHead | Pending::EnvelopesByRoot) => {
                let Some(lookup) = self.lookup.as_mut() else {
                    return;
                };
                if lookup.failed {
                    return;
                }
                let envelopes = self.requests.get(&header.id) == Some(&Pending::EnvelopesByRoot);
                let list = if envelopes {
                    &mut lookup.envelopes
                } else {
                    &mut lookup.blocks
                };
                lookup.bytes += payload.len();
                if lookup.limit == 0 || lookup.bytes > MAX_SYNC_BATCH_BYTES {
                    // More chunks than were asked for.
                    lookup.failed = true;
                    return;
                }
                lookup.limit -= 1;
                list.push((header.digest, payload.to_vec()));
            }
            Some(kind) => {
                let Some(sync) = self.sync.as_mut() else {
                    return;
                };
                if sync.failed || sync.overflow {
                    return;
                }
                let list = if kind == Pending::Blocks {
                    &mut sync.blocks
                } else {
                    &mut sync.envelopes
                };
                if list.len() as u64 >= sync.count {
                    // More chunks than were asked for.
                    sync.failed = true;
                    let peer = sync.peer;
                    self.disconnect(peer, GOODBYE_FAULT);
                    return;
                }
                list.push((header.digest, payload.to_vec()));
                sync.bytes += payload.len();
                if sync.bytes > self.sync_batch_bytes {
                    // Not the peer's fault: the batch was too long for blocks this large.
                    sync.overflow = true;
                    sync.blocks = Vec::new();
                    sync.envelopes = Vec::new();
                }
            }
            None => {}
        }
    }

    fn on_response_end(&mut self, header: NetEvent, message: &[u8]) {
        let Some(kind) = self.requests.remove(&header.id) else {
            return;
        };
        let protocol = match kind {
            Pending::Status => NET_PROTOCOL_STATUS,
            Pending::Blocks => NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE,
            Pending::Envelopes => NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE,
            Pending::ByRoot => NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT,
            Pending::ByHead => NET_PROTOCOL_BEACON_BLOCKS_BY_HEAD,
            Pending::EnvelopesByRoot => NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT,
        };
        self.count_rpc(protocol, true, header.a == NET_RESPONSE_SUCCESS);
        if header.a != NET_RESPONSE_SUCCESS {
            // A failure is counted in `verity_rpc_total`; this says why.
            tracing::info!(
                peer = header.peer,
                protocol = ?kind,
                code = header.a,
                reason = %String::from_utf8_lossy(message),
                "request failed"
            );
        }
        if matches!(
            kind,
            Pending::ByRoot | Pending::ByHead | Pending::EnvelopesByRoot
        ) {
            if header.a != NET_RESPONSE_SUCCESS
                && let Some(lookup) = self.lookup.as_mut()
            {
                lookup.failed = true;
            }
            self.continue_lookup(kind);
            return;
        }
        let Some(sync) = self.sync.as_mut() else {
            return;
        };
        match kind {
            Pending::Status | Pending::ByRoot | Pending::ByHead | Pending::EnvelopesByRoot => {
                return;
            }
            Pending::Blocks => sync.blocks_done = true,
            Pending::Envelopes => sync.envelopes_done = true,
        }
        if header.a != NET_RESPONSE_SUCCESS {
            tracing::debug!(code = header.a, "range sync: a response failed");
            sync.failed = true;
        }
        if sync.blocks_done && sync.envelopes_done {
            self.finish_range();
        }
    }

    /// The slot a known block root is at, for tests and the API.
    #[must_use]
    pub fn block_slot(&self, root: &[u8; 32]) -> Option<u64> {
        self.fork_block(root).map(|block| block.slot())
    }

    /// `compute_start_slot_at_epoch` of the finalized epoch.
    #[must_use]
    pub fn finalized_slot(&self) -> u64 {
        compute_start_slot_at_epoch(self.fc_status.finalized_epoch).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_of_a_chain_at_genesis_carries_the_zero_finalized_root() {
        assert_eq!(status_finalized_root(0, [7; 32]), [0; 32]);
        assert_eq!(status_finalized_root(3, [7; 32]), [7; 32]);
    }

    #[test]
    fn a_status_survives_its_encoding() {
        let status = PeerStatus {
            fork_digest: [1, 2, 3, 4],
            finalized_root: [5; 32],
            finalized_epoch: 6,
            head_root: [7; 32],
            head_slot: 8,
            earliest_available_slot: 9,
        };
        let bytes = status.encode();
        assert_eq!(bytes.len(), STATUS_LEN);
        assert_eq!(PeerStatus::decode(&bytes), Some(status));
    }
}
