//! A Gloas beacon node: checkpoint anchor, sync, import, head — and validator duties.
//!
//! # What this is
//!
//! Verity's Gloas node (`docs/design/gloas-interop.md`). It starts from a finalized Gloas
//! state fetched over the Beacon API, syncs forward from it by range, and then follows
//! gossip: every block runs the Gloas state transition with its BLS checks, every payload
//! envelope is matched against the bid its block committed to and put to the execution
//! engine, fork choice picks the head, and finality advances as the chain's does.
//!
//! Given an execution engine (`engine`) and validator keys (`signer`), it also performs
//! those validators' duties (`duties`): it proposes blocks — around its own payload or a
//! builder's bid — attests, aggregates, votes in the payload-timeliness committee and
//! signs sync-committee messages. Without an engine it follows optimistically and signs
//! nothing.
//!
//! Toward its peers it is a participant, not only a listener: gossip it validated is
//! passed on (`verity_chain::beacon::gossip` decides, `verity_p2p::beacon` forwards), the
//! data columns it keeps are served and a proposer's are published
//! (`verity_chain::beacon::das`), the blocks and payload envelopes it holds are served by
//! range and by root, and peers are found by discovery (`discovery`).
//!
//! # What this is not
//!
//! A node for a large network:
//!
//! - what it holds — blocks, envelopes and columns — is held in memory and goes at
//!   finalization, so it serves from its finalized block on, not the window the
//!   specification asks for;
//! - it joins every attestation and sync-committee subnet rather than the few a node of
//!   its identity owes, and picks no peer by the subnets or custody it advertises;
//! - no peer is scored, so one that sends invalid gossip is ignored, not dropped.
//!
//! # Tasks
//!
//! The chain task (`chain`) is the single writer of the fork-choice store, and the only
//! caller of the engine for anything the store depends on. [`BeaconNode`] runs one more
//! task that owns the peer table and reads network events; a conversation with a peer
//! (handshake, then a range sync) and each gossip import run in tasks of their own and
//! reach the chain only through its handle. The duty task is driven by the slot clock and
//! reaches the chain the same way.

pub mod anchor;
pub mod chain;
pub mod config;
pub mod discovery;
pub mod duties;
pub mod engine;
pub mod enr;
pub mod range;
pub mod signer;
pub mod woof;

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ::enr::EnrKey as _;
use libssz::{SszDecode, SszEncode};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use verity_chain::beacon::fork_choice::{PARENT_PAYLOAD_UNVERIFIED, UNKNOWN_PARENT};
use verity_chain::beacon::gossip::SEEN;
use verity_chain::beacon::{Invalid, Store, das};
use verity_crypto::kzg::Kzg;
use verity_db::{BeaconRepository, ColumnFamily, RocksBackend};
use verity_p2p::beacon::{
    BeaconConfig, BeaconEvent, BeaconEvents, BeaconHandle, Chunk, GOODBYE_CLIENT_SHUTDOWN,
    GOODBYE_IRRELEVANT_NETWORK, GossipKind, GossipTopic, MAX_REQUEST_BLOCKS, MessageId, MetaData,
    Request, Response, Status, StatusChannel, VERDICT_WINDOW,
};
use verity_p2p::gossip::limits::MAX_PUBLISH_MESSAGES;
use verity_p2p::multiaddr::Protocol;
use verity_p2p::{Multiaddr, PeerId, identity::Keypair};
use verity_types::beacon::{Epoch, ExecutionAddress, ForkDigest, SignedBeaconBlock};
use verity_types::{Bytes32, Slot};

pub use anchor::{Anchor, fetch_anchor};
pub use chain::{ChainHandle, ChainView};
pub use config::NetworkSpec;

use chain::{BlocksQuery, Clock, ColumnsQuery, DATA_UNAVAILABLE, Gossip};
use discovery::Discovery;
use duties::Duties;
use engine::EngineClient;
use signer::Signer;
use woof::WoofHandle;

use crate::error::{ConfigError, NodeError};
use crate::sync::checkpoint::CheckpointError;
use config::{ForkDigests, epoch_of};

/// How often every connected peer is pinged.
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// The sequence number of this node's `MetaData`, which never changes while it runs. A
/// `Ping` carries it: Prysm refuses one that names a number below the `MetaData` it holds.
const METADATA_SEQ: u64 = 1;

/// How many times one sync asks the peer where its head is now and goes on to it. A peer
/// that keeps naming a head it does not serve is given up on.
const SYNC_ROUNDS: usize = 8;

/// How often, and how far apart, a by-root request for envelopes or columns is looked at
/// again while less is held than it asks for: four seconds in all.
///
/// A peer asks for these the moment it has the block — Nimbus for the envelope within a
/// few hundred milliseconds, Lighthouse for the columns as soon as this node hands it the
/// block — and the proposer publishes them seconds later. "None held" is then a true
/// answer that both score down: Nimbus drops a peer after a handful of empty envelope
/// answers, Lighthouse disconnects at the third short column answer.
const BY_ROOT_WAITS: usize = 8;
const BY_ROOT_WAIT: Duration = Duration::from_millis(500);

/// Asks `held` for `query` until it answers with `wanted` items or the wait is over, and
/// returns the last answer whatever it holds.
async fn settled<Q: Clone, C, T, F>(query: Q, wanted: usize, held: impl Fn(Q) -> F) -> (C, Vec<T>)
where
    F: Future<Output = (C, Vec<T>)>,
{
    for _ in 0..BY_ROOT_WAITS {
        let answer = held(query.clone()).await;
        if answer.1.len() >= wanted {
            return answer;
        }
        tokio::time::sleep(BY_ROOT_WAIT).await;
    }
    held(query).await
}

/// How long to wait before asking again for a head the peer named and could not yet serve.
const SYNC_RETRY: Duration = Duration::from_millis(500);

/// How long shutdown waits for goodbyes to be written before closing connections anyway.
const GOODBYE_GRACE: Duration = Duration::from_millis(500);

/// How often discovery is asked for more peers while the node has fewer than it wants.
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(10);

/// How many peers the node looks for. Past this, discovery rests.
const TARGET_PEERS: usize = 16;

/// How long a discovered peer is left alone after a dial, answered or not.
const REDIAL_AFTER: Duration = Duration::from_secs(60);

/// How many network events may wait for the peer task: the burst the chain task's queue is
/// sized for, and beside it the most messages one gossip RPC brings. An event over this is
/// lost for good, because gossipsub has already counted its message as seen. What the chain
/// task then has no room for is dropped at its own queue.
const EVENT_BUFFER: usize = chain::QUEUE + MAX_PUBLISH_MESSAGES;

/// How long a payload waits for its columns to arrive by gossip before the peer that
/// forwarded it is asked for them: they are published alongside it.
const COLUMN_GRACE: Duration = Duration::from_millis(500);

/// A gossip message that is not the SSZ its topic promises.
const UNDECODABLE: Invalid = Invalid("not the SSZ its topic promises");
/// A gossip block imported only after a range sync fetched what it builds on: valid, and
/// too old by then to be worth passing on.
const LATE: Invalid = Invalid("imported after a sync, too late to pass on");

/// Everything a beacon node needs to start.
#[derive(Debug)]
pub struct BeaconNodeConfig {
    /// The parsed `config.yaml`.
    pub spec: NetworkSpec,
    /// Base URL of the beacon node to fetch the finalized anchor from. Not asked when the
    /// data directory already holds a finalized state; required otherwise.
    pub checkpoint_sync_url: Option<String>,
    /// Where the finalized chain is kept, and restarted from. Without one nothing
    /// outlives the process.
    pub data_dir: Option<PathBuf>,
    /// TCP port to listen on, on every interface. Zero asks the OS for one.
    pub tcp_port: u16,
    /// UDP port QUIC listens on. Zero asks the OS for one.
    pub quic_port: u16,
    /// The IPv4 address peers reach this node at. When given, the node signs and logs an
    /// ENR carrying it and the two ports, for clients that take a peer in that form.
    pub enr_address: Option<Ipv4Addr>,
    /// Peers to dial at startup.
    pub peers: Vec<Multiaddr>,
    /// The UDP port discovery listens on, on every interface. `None` runs no discovery:
    /// the node then knows the peers it was given and those that dial it.
    pub discovery_port: Option<u16>,
    /// Records discovery starts its walk from.
    pub bootnodes: Vec<String>,
    /// The node's libp2p identity.
    pub keypair: Keypair,
    /// The execution engine. Without one the node follows optimistically.
    pub engine: Option<EngineConfig>,
    /// The validators to perform duties for. Needs an engine.
    pub validator: Option<ValidatorConfig>,
}

/// Where the execution engine is, and the secret that authenticates to it.
#[derive(Debug)]
pub struct EngineConfig {
    /// The engine's authenticated JSON-RPC endpoint.
    pub endpoint: String,
    /// File holding the JWT secret as hex.
    pub jwt_secret: PathBuf,
}

/// What validator duties need.
#[derive(Debug)]
pub struct ValidatorConfig {
    /// File holding one BLS secret key per line, as hex — or, from the fork that replaces
    /// BLS, a leanXMSS seed and a VRF seed.
    pub keys: PathBuf,
    /// What keys made from seeds are built over, and where their unused leaves start.
    pub key_ranges: signer::KeyRanges,
    /// File the slashing-protection record is kept in. Created when absent.
    pub slashing_protection: PathBuf,
    /// Where a proposed payload's fees go.
    pub fee_recipient: ExecutionAddress,
    /// What a proposed block carries as graffiti.
    pub graffiti: Bytes32,
    /// The gas limit the validators' proposals steer toward. When set, their preferences
    /// are announced to builders and a builder's bid may be taken (`duties`).
    pub target_gas_limit: Option<u64>,
}

/// What the node has exchanged, for logs and tests. Every counter only grows.
#[derive(Debug, Default)]
pub struct BeaconCounters {
    /// `Status` requests this node sent and had answered by a peer on its fork.
    pub statuses_sent: AtomicU64,
    /// `Status` requests peers sent and this node answered.
    pub statuses_answered: AtomicU64,
    /// `Ping` requests this node sent and had answered.
    pub pings_answered_by_peers: AtomicU64,
    /// `MetaData` responses received.
    pub metadata_received: AtomicU64,
    /// Peers turned away for being on another fork or network.
    pub irrelevant_peers: AtomicU64,
    /// Blocks fetched by range and imported.
    pub blocks_synced: AtomicU64,
    /// Payload envelopes fetched by range and imported.
    pub envelopes_synced: AtomicU64,
    /// Range syncs that stopped on an error.
    pub syncs_failed: AtomicU64,
    /// Gossip blocks and envelopes the chain task rejected.
    pub gossip_rejected: AtomicU64,
    /// Gossip messages that passed validation and were passed on to peers.
    pub gossip_relayed: AtomicU64,
    /// Data-column sidecars from gossip that were verified.
    pub gossip_columns: AtomicU64,
    /// Data-column sidecars served to peers that asked.
    pub columns_served: AtomicU64,
    /// Blocks served to peers that asked.
    pub blocks_served: AtomicU64,
    /// Payload envelopes served to peers that asked.
    pub envelopes_served: AtomicU64,
    /// Dials to peers discovery found.
    pub discovered_dials: AtomicU64,
    /// Gossip votes — attestations, aggregates, PTC messages, sync messages and
    /// contributions — the chain task took.
    pub gossip_votes: AtomicU64,
    /// Gossip messages decoded, all kinds.
    pub gossip_decoded: AtomicU64,
    /// Gossip blocks decoded.
    pub gossip_blocks: AtomicU64,
    /// Gossip payload envelopes decoded.
    pub gossip_envelopes: AtomicU64,
    /// Gossip messages that were not the SSZ their topic promises.
    pub gossip_undecodable: AtomicU64,
}

impl BeaconCounters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// A running beacon node.
pub struct BeaconNode {
    anchor: Anchor,
    fork_digest: ForkDigest,
    enr: Option<String>,
    handle: BeaconHandle,
    chain: ChainHandle,
    counters: Arc<BeaconCounters>,
    listening: watch::Receiver<Vec<Multiaddr>>,
    shutdown: watch::Sender<bool>,
    peers: JoinHandle<()>,
    duties: Option<JoinHandle<()>>,
    network: verity_p2p::NetworkTask,
}

impl BeaconNode {
    /// Fetches the anchor, joins the network, and starts the peer task.
    ///
    /// # Errors
    ///
    /// [`NodeError::Checkpoint`] when the anchor cannot be had, [`NodeError::Config`] when
    /// the network has already left Gloas behind, and [`NodeError::Network`] when the swarm
    /// cannot bind or dial.
    pub async fn start(config: BeaconNodeConfig) -> Result<Self, NodeError> {
        let db = match &config.data_dir {
            Some(directory) => Some(BeaconRepository::new(RocksBackend::open_tables(
                directory.join("beacon"),
                &ColumnFamily::BEACON,
            )?)),
            None => None,
        };
        // What this node finalized itself outranks a checkpoint from elsewhere: it is the
        // chain the rest of the database continues.
        let stored = match &db {
            Some(db) => db.anchor()?,
            None => None,
        };
        let (anchor, anchor_state) = match (stored, &config.checkpoint_sync_url) {
            (Some(state), _) => {
                let anchor = Anchor::of_state(&state, &config.spec).map_err(|reason| {
                    NodeError::Checkpoint(CheckpointError::Rejected {
                        url: "the data directory".to_string(),
                        reason,
                    })
                })?;
                tracing::info!(
                    slot = state.slot.0,
                    "resuming from the finalized state in the data directory"
                );
                (anchor, state)
            }
            (None, Some(url)) => fetch_anchor(url, &config.spec)
                .await
                .map_err(NodeError::Checkpoint)?,
            (None, None) => {
                return Err(NodeError::Config(ConfigError::UnsupportedSetting {
                    setting: "--checkpoint-sync-url",
                    reason: "the data directory holds no finalized state to resume from, so \
                             a checkpoint is needed"
                        .to_string(),
                }));
            }
        };

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        let current_slot = config.spec.slot_at(anchor.genesis_time, now_ms);
        let current_epoch = epoch_of(current_slot);
        // Computed once. A fork — Heze, or a blob-parameter-only one — changes the digest
        // at its epoch. The chain is followed across it, but the topics are not moved: a
        // node still running then must be restarted to be heard, which is stated rather
        // than handled.
        let fork_digest = config
            .spec
            .fork_digest(anchor.genesis_validators_root, current_epoch);

        tracing::info!(
            anchor_slot = anchor.block_slot.0,
            anchor_root = %hex::encode(anchor.block_root),
            finalized_epoch = anchor.finalized_epoch(),
            fork_digest = %hex::encode(fork_digest),
            "anchored at a finalized checkpoint"
        );

        let engine = match &config.engine {
            Some(engine) => Some(
                EngineClient::new(engine.endpoint.clone(), &engine.jwt_secret)
                    .map_err(NodeError::Config)?,
            ),
            None => None,
        };
        let signer = match (&config.validator, &engine) {
            (Some(validator), Some(_)) => Some(
                Signer::load(
                    &validator.keys,
                    &validator.slashing_protection,
                    &anchor_state,
                    current_slot,
                    &validator.key_ranges,
                )
                .map_err(NodeError::Config)?,
            ),
            (Some(_), None) => {
                return Err(NodeError::Config(ConfigError::UnsupportedSetting {
                    setting: "validator keys",
                    reason: "a validator needs an execution engine: a payload nobody executed \
                             must not be voted for or built on"
                        .to_string(),
                }));
            }
            (None, _) => None,
        };

        // What the node keeps of the chain's blob data follows from who it validates for
        // and who it is: the count from the validators' balances, the columns from the
        // record's identifier. Both are fixed here for the life of the process; a count
        // that should grow with the validators' balances grows at the next start.
        let validators = signer.as_ref().map(Signer::indices).unwrap_or_default();
        let custody_group_count = das::custody_group_count(&anchor_state, &validators);
        let unsupported = |setting: &'static str| {
            move |reason: String| {
                NodeError::Config(ConfigError::UnsupportedSetting { setting, reason })
            }
        };
        // The record's identifier is its key's, so it is known before the record is
        // made — and the subnets the record names follow from it.
        let node_id: Bytes32 = ::enr::NodeId::from(
            enr::record_key(&config.keypair)
                .map_err(unsupported("ENR"))?
                .public(),
        )
        .raw();
        let custody = das::custody_columns(&node_id, custody_group_count);
        tracing::info!(custody_group_count, columns = ?custody, "data column custody");
        let wire = Wire {
            spec: config.spec.clone(),
            genesis_validators_root: anchor.genesis_validators_root,
            node_id,
            validating: signer.is_some(),
            custody: custody.clone(),
            custody_group_count,
        };
        let joined = wire.at(current_epoch, METADATA_SEQ);
        let fields = wire.record_fields(
            &joined,
            current_epoch,
            enr::RecordFields {
                address: config.enr_address,
                tcp_port: config.tcp_port,
                udp_port: config.discovery_port.unwrap_or(config.tcp_port),
                quic_port: config.quic_port,
                epoch: current_epoch,
                fork_digest,
                next_fork_digest: [0; 4],
                custody_group_count,
                attnets: [0; 8],
                syncnets: None,
            },
        );
        let (record, record_key) = enr::local_record(&config.keypair, &fields, &config.spec)
            .map_err(unsupported("ENR"))?;

        let listen = vec![
            Multiaddr::from(Ipv4Addr::UNSPECIFIED).with(Protocol::Tcp(config.tcp_port)),
            Multiaddr::from(Ipv4Addr::UNSPECIFIED)
                .with(Protocol::Udp(config.quic_port))
                .with(Protocol::QuicV1),
        ];
        let update_key = enr::record_key(&config.keypair).map_err(unsupported("ENR"))?;
        let mut network = BeaconConfig::new(config.keypair, listen, fork_digest);
        network.peers = config.peers;
        network.event_buffer = EVENT_BUFFER;
        network.topics = joined.topics.clone();
        network.waggle = joined.waggle.clone();
        network.metadata = joined.metadata.clone();
        let (handle, events, network_task) = verity_p2p::beacon::spawn(network)
            .await
            .map_err(NodeError::Network)?;
        tracing::info!(peer_id = %handle.local_peer_id(), "beacon network started");

        let discovery = match config.discovery_port {
            Some(port) => Some(
                Discovery::start(
                    record.clone(),
                    record_key,
                    port,
                    &config.bootnodes,
                    fork_digest,
                    update_key,
                )
                .await
                .map_err(unsupported("discovery"))?,
            ),
            None => None,
        };
        let enr = (discovery.is_some() || config.enr_address.is_some()).then(|| record.to_base64());
        if let Some(enr) = &enr {
            tracing::info!(%enr, discovery = discovery.is_some(), "this node's record");
        }

        // The trusted setup is expanded once and shared: the chain task verifies columns
        // with it, the duty task extends a proposal's blobs.
        let kzg = Arc::new(Kzg::new());
        // The chain task stops by itself when the last handle to it is dropped.
        let (chain, _chain_task) = chain::spawn(
            Store::new(anchor_state),
            &config.spec,
            anchor.genesis_time,
            engine.clone(),
            custody,
            Arc::clone(&kzg),
            db,
        );

        let woof = woof::spawn(
            chain.clone(),
            handle.clone(),
            Clock::new(anchor.genesis_time, config.spec.clone()),
            config.spec.fork_digests(anchor.genesis_validators_root),
        );
        let counters = Arc::new(BeaconCounters::default());
        let syncing = Arc::new(Mutex::new(()));
        let (listening_tx, listening) = watch::channel(Vec::new());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = PeerTask {
            handle: handle.clone(),
            events,
            fork_digest,
            fork_digests: config.spec.fork_digests(anchor.genesis_validators_root),
            clock: Clock::new(anchor.genesis_time, config.spec.clone()),
            wire,
            record: fields,
            joined,
            chain: chain.clone(),
            woof: woof.clone(),
            counters: Arc::clone(&counters),
            connected: HashSet::new(),
            discovery,
            dialed: HashMap::new(),
            syncing: Arc::clone(&syncing),
            listening: listening_tx,
            shutdown: shutdown_rx,
        };

        let duties = match (signer, engine, config.validator) {
            (Some(signer), Some(engine), Some(validator)) => {
                let duties = Duties {
                    clock: Clock::new(anchor.genesis_time, config.spec.clone()),
                    chain: chain.clone(),
                    network: handle.clone(),
                    woof,
                    engine,
                    signer,
                    fee_recipient: validator.fee_recipient,
                    graffiti: validator.graffiti,
                    syncing,
                    kzg,
                    target_gas_limit: validator.target_gas_limit,
                    announced: None,
                };
                Some(tokio::spawn(duties.run(shutdown.subscribe())))
            }
            _ => None,
        };

        Ok(Self {
            anchor,
            fork_digest,
            enr,
            handle,
            chain,
            counters,
            listening,
            shutdown,
            peers: tokio::spawn(task.run()),
            duties,
            network: network_task,
        })
    }

    /// The checkpoint the node started from.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// The head and checkpoints the chain task last published.
    #[must_use]
    pub fn view(&self) -> ChainView {
        self.chain.view()
    }

    /// A receiver that wakes when the head or a checkpoint moves.
    #[must_use]
    pub fn watch_view(&self) -> watch::Receiver<ChainView> {
        self.chain.watch()
    }

    /// The fork digest the node is on.
    #[must_use]
    pub const fn fork_digest(&self) -> ForkDigest {
        self.fork_digest
    }

    /// This node's peer ID.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        self.handle.local_peer_id()
    }

    /// This node's signed record as it was at startup, when it runs discovery or was given
    /// an address to advertise.
    #[must_use]
    pub fn enr(&self) -> Option<&str> {
        self.enr.as_deref()
    }

    /// What the node has exchanged so far.
    #[must_use]
    pub fn counters(&self) -> Arc<BeaconCounters> {
        Arc::clone(&self.counters)
    }

    /// The addresses the node is listening on, as they are bound.
    #[must_use]
    pub fn listening(&self) -> watch::Receiver<Vec<Multiaddr>> {
        self.listening.clone()
    }

    /// Resolves when the network task has stopped on its own, which is always a failure.
    pub async fn wait_for_runtime_error(&mut self) -> NodeError {
        match (&mut self.network).await {
            Ok(Err(error)) => NodeError::Network(error),
            Ok(Ok(())) | Err(_) => NodeError::Network(verity_p2p::BuildError::Listen(
                "the network task stopped".to_string(),
            )),
        }
    }

    /// Says goodbye to every peer and stops.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        if let Some(duties) = self.duties {
            let _ = duties.await;
        }
        let _ = self.peers.await;
        self.network.abort();
    }
}

/// How often the fork and the subnets the node is on are checked against the clock: well
/// inside a slot, so that a fork's first slot is heard.
const REJOIN_INTERVAL: Duration = Duration::from_secs(1);

/// How many epochs before a change of digest the Waggle topics of the next are joined.
const JOIN_AHEAD: Epoch = 1;
/// How many epochs after it those of the former are left.
const STAY_AFTER: Epoch = 2;

/// What decides the fork and the subnets a node is on at an epoch.
struct Wire {
    spec: NetworkSpec,
    genesis_validators_root: Bytes32,
    /// The record's identifier: the long-lived attestation subnets follow from it.
    node_id: Bytes32,
    /// Whether the node performs duties. An attester's committee and its subnet change
    /// with every slot and an aggregator must hear its own, so a validating node joins
    /// every attestation subnet — and before PQ every sync-committee one — where the
    /// specification has it join each for the length of a duty.
    validating: bool,
    custody: Vec<u64>,
    custody_group_count: u64,
}

/// The fork and the channels a node is on.
struct Joined {
    fork_digest: ForkDigest,
    topics: Vec<GossipKind>,
    /// The topics joined over Waggle instead, those of a digest to come or gone included.
    waggle: Vec<GossipTopic>,
    metadata: MetaData,
}

impl Wire {
    /// What the node is on at `epoch`, its `MetaData` numbered `seq_number`.
    fn at(&self, epoch: Epoch, seq_number: u64) -> Joined {
        // [Modified in PQ:EIP8390:EIP8530] Sixteen attestation subnets and no sync
        // committee, on the wire as in the state.
        let pq = self.spec.is_pq(epoch);
        let attestation_subnets: Vec<u8> = if self.validating {
            let count = if pq {
                verity_chain::beacon::validator::ATTESTATION_SUBNET_COUNT_PQ as u8
            } else {
                verity_p2p::beacon::topic::ATTESTATION_SUBNET_COUNT
            };
            (0..count).collect()
        } else {
            verity_chain::beacon::validator::subscribed_subnets(&self.node_id, epoch, pq)
        };
        let sync_subnets = if self.validating && !pq {
            verity_p2p::beacon::topic::SYNC_COMMITTEE_SUBNET_COUNT
        } else {
            0
        };

        let mut topics = GossipKind::ALL.to_vec();
        // [Modified in PQ:EIP8529] Aggregates are on a Waggle topic of the same name, and
        // the gossipsub one is neither joined nor published on.
        if pq {
            topics.retain(|kind| {
                !matches!(
                    kind,
                    GossipKind::SyncContribution | GossipKind::AggregateAndProof
                )
            });
        }
        topics.extend(
            attestation_subnets
                .iter()
                .copied()
                .map(GossipKind::Attestation),
        );
        topics.extend((0..sync_subnets).map(GossipKind::SyncCommittee));
        topics.extend(
            self.custody
                .iter()
                .map(|column| GossipKind::DataColumnSidecar(*column as u8)),
        );

        let mut metadata = MetaData {
            seq_number,
            custody_group_count: self.custody_group_count,
            ..MetaData::default()
        };
        for subnet in attestation_subnets {
            let _ = metadata.attnets.set(usize::from(subnet), true);
        }
        for subnet in 0..usize::from(sync_subnets) {
            let _ = metadata.syncnets.set(subnet, true);
        }
        Joined {
            fork_digest: self.spec.fork_digest(self.genesis_validators_root, epoch),
            topics,
            waggle: self.waggle_topics(epoch),
            metadata,
        }
    }

    /// The Waggle topics to be on at `epoch`: that of the digest in force, the next one's
    /// from [`JOIN_AHEAD`] before it is, and a former one's for [`STAY_AFTER`] after it was
    /// (`specs/altair/p2p-interface.md`, "Transitioning the gossip", which EIP-8529 refers
    /// to). Oldest first.
    fn waggle_topics(&self, epoch: Epoch) -> Vec<GossipTopic> {
        let mut topics = Vec::new();
        for epoch in epoch.saturating_sub(STAY_AFTER)..=epoch.saturating_add(JOIN_AHEAD) {
            let digest = self.spec.fork_digest(self.genesis_validators_root, epoch);
            let topic = GossipTopic::new(GossipKind::AggregateAndProof, digest);
            if self.spec.is_pq(epoch) && !topics.contains(&topic) {
                topics.push(topic);
            }
        }
        topics
    }

    /// `fields` as a record made at `epoch` on `joined` has them: the fork, the next
    /// one, and the subnets. Addresses and ports are kept.
    fn record_fields(
        &self,
        joined: &Joined,
        epoch: Epoch,
        fields: enr::RecordFields,
    ) -> enr::RecordFields {
        let mut attnets = [0u8; 8];
        let mut syncnets = 0u8;
        for kind in &joined.topics {
            match kind {
                GossipKind::Attestation(subnet) => {
                    attnets[usize::from(subnet / 8)] |= 1 << (subnet % 8)
                }
                GossipKind::SyncCommittee(subnet) => syncnets |= 1 << subnet,
                _ => {}
            }
        }
        enr::RecordFields {
            epoch,
            fork_digest: joined.fork_digest,
            next_fork_digest: self
                .spec
                .next_fork_digest(self.genesis_validators_root, epoch),
            attnets,
            syncnets: (!self.spec.is_pq(epoch)).then_some(syncnets),
            ..fields
        }
    }
}

/// The task that owns the peer table.
struct PeerTask {
    handle: BeaconHandle,
    events: BeaconEvents,
    fork_digest: ForkDigest,
    fork_digests: ForkDigests,
    clock: Clock,
    /// What decides the fork and the subnets the node is on at an epoch.
    wire: Wire,
    /// The record's fields as they were last made.
    record: enr::RecordFields,
    /// The fork and the channels the node is on now.
    joined: Joined,
    chain: ChainHandle,
    /// The task that exchanges aggregates over Waggle.
    woof: WoofHandle,
    counters: Arc<BeaconCounters>,
    connected: HashSet<PeerId>,
    /// Where more peers come from.
    discovery: Option<Discovery>,
    /// When each discovered peer was last dialed.
    dialed: HashMap<PeerId, Instant>,
    /// Held for the length of a range sync, so that two peers connecting together, or a
    /// burst of gossip that does not link, start one sync and not several.
    syncing: Arc<Mutex<()>>,
    listening: watch::Sender<Vec<Multiaddr>>,
    shutdown: watch::Receiver<bool>,
}

impl PeerTask {
    async fn run(mut self) {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping.tick().await;
        let mut discover = tokio::time::interval(DISCOVERY_INTERVAL);
        discover.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut epoch = tokio::time::interval(REJOIN_INTERVAL);
        epoch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = self.shutdown.changed() => break,
                event = self.events.recv() => match event {
                    Some(event) => self.on_event(event).await,
                    None => return,
                },
                _ = ping.tick() => self.ping_all(),
                _ = discover.tick() => self.discover(),
                _ = epoch.tick() => self.rejoin().await,
            }
        }
        self.say_goodbye().await;
    }

    async fn on_event(&mut self, event: BeaconEvent) {
        match event {
            BeaconEvent::NewListenAddr(address) => {
                tracing::info!(%address, "listening");
                self.listening
                    .send_modify(|addresses| addresses.push(address));
            }
            BeaconEvent::PeerConnected { peer, direction } => {
                tracing::info!(%peer, ?direction, "peer connected");
                self.connected.insert(peer);
                // The dialer opens the handshake; a peer that dialed us will send its
                // status, and that arrives as a `StatusRequest`.
                if direction == verity_p2p::Direction::Outbound {
                    tokio::spawn(self.conversation().open(peer));
                }
            }
            BeaconEvent::PeerDisconnected { peer, reason, .. } => {
                tracing::info!(%peer, ?reason, "peer disconnected");
                self.connected.remove(&peer);
            }
            BeaconEvent::ConnectionFailed {
                peer,
                direction,
                failure,
            } => tracing::warn!(?peer, ?direction, ?failure, "connection failed"),
            BeaconEvent::PeerIdentified { peer, agent } => {
                tracing::info!(%peer, %agent, "peer identified");
            }
            BeaconEvent::Goodbye { peer, reason } => {
                tracing::info!(%peer, reason, "peer said goodbye");
            }
            BeaconEvent::StatusRequest {
                peer,
                status,
                channel,
            } => {
                let ours = self.conversation().status();
                if self.handle.respond_status(channel, ours).await.is_ok() {
                    BeaconCounters::bump(&self.counters.statuses_answered);
                }
                tokio::spawn(self.conversation().after_status(peer, status));
            }
            BeaconEvent::DataRequest {
                peer,
                request,
                channel,
            } => {
                tokio::spawn(self.conversation().serve(peer, request, channel));
            }
            BeaconEvent::Gossip {
                kind,
                source,
                id,
                payload,
            } => {
                tokio::spawn(self.conversation().on_gossip(kind, source, id, payload));
            }
            // Aggregates are the one thing on Waggle.
            BeaconEvent::Waggle {
                topic,
                source,
                message,
            } => self.woof.message(topic.fork_digest, source, message),
            BeaconEvent::WaggleSubscription {
                topic,
                peer,
                subscribed,
            } => self.woof.subscription(topic.fork_digest, peer, subscribed),
        }
    }

    /// Asks discovery for peers while the node has fewer than it wants, and dials what
    /// it knows of that is neither connected nor recently tried.
    fn discover(&mut self) {
        let Some(discovery) = &self.discovery else {
            return;
        };
        if self.connected.len() >= TARGET_PEERS {
            return;
        }
        let now = Instant::now();
        self.dialed
            .retain(|_, dialed| now.duration_since(*dialed) < REDIAL_AFTER);
        let local = self.handle.local_peer_id();
        for (peer, address) in discovery.known() {
            if peer == local || self.connected.contains(&peer) || self.dialed.contains_key(&peer) {
                continue;
            }
            self.dialed.insert(peer, now);
            BeaconCounters::bump(&self.counters.discovered_dials);
            tracing::info!(%peer, %address, "dialing a discovered peer");
            let handle = self.handle.clone();
            tokio::spawn(async move {
                if let Err(error) = handle.dial(address).await {
                    tracing::debug!(%peer, %error, "discovered peer not dialed");
                }
            });
        }
        // The walk's finds enter the table, and are dialed from it at the next tick.
        tokio::spawn(discovery.walk());
    }

    /// Moves the node to the fork and the subnets of the epoch the clock is in, when
    /// they are not the ones it is on: the topics, `MetaData`, the record, and the digest
    /// `Status` and discovery go by. A fork changes all of them; the long-lived
    /// attestation subnets move every 256 epochs.
    async fn rejoin(&mut self) {
        let epoch = epoch_of(self.clock.position().0);
        let next = self.wire.at(epoch, self.joined.metadata.seq_number);
        let moved =
            next.fork_digest != self.joined.fork_digest || next.topics != self.joined.topics;
        if !moved && next.waggle == self.joined.waggle {
            return;
        }
        // What a peer was told changed with a move, so the number that says so moves too.
        let seq_number = self.joined.metadata.seq_number + u64::from(moved);
        let next = self.wire.at(epoch, seq_number);
        if self
            .handle
            .rejoin(
                next.fork_digest,
                next.topics.clone(),
                next.waggle.clone(),
                next.metadata.clone(),
            )
            .await
            .is_err()
        {
            return;
        }
        tracing::info!(
            epoch,
            topics = ?next.waggle.iter().map(GossipTopic::to_string).collect::<Vec<_>>(),
            "on these waggle topics"
        );
        if !moved {
            self.joined = next;
            return;
        }
        self.record = self.wire.record_fields(&next, epoch, self.record);
        if let Some(discovery) = &mut self.discovery
            && let Err(reason) = discovery.rejoin(&self.record, &self.wire.spec)
        {
            tracing::warn!(%reason, "the record was not moved to the fork");
        }
        tracing::info!(
            epoch,
            fork_digest = %hex::encode(next.fork_digest),
            was = %hex::encode(self.joined.fork_digest),
            topics = next.topics.len(),
            "rejoined the network"
        );
        self.fork_digest = next.fork_digest;
        self.joined = next;
    }

    fn conversation(&self) -> Conversation {
        Conversation {
            handle: self.handle.clone(),
            fork_digest: self.fork_digest,
            fork_digests: self.fork_digests.clone(),
            chain: self.chain.clone(),
            counters: Arc::clone(&self.counters),
            syncing: Arc::clone(&self.syncing),
        }
    }

    fn ping_all(&self) {
        let network = self.handle.counters();
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        tracing::info!(
            peers = self.connected.len(),
            mesh_peers = network.mesh_peers(),
            gossip_decoded = load(&self.counters.gossip_decoded),
            gossip_accepted = load(&self.counters.gossip_relayed),
            gossip_forwarded = network.gossip_forwarded(),
            gossip_columns = load(&self.counters.gossip_columns),
            columns_served = load(&self.counters.columns_served),
            blocks_served = load(&self.counters.blocks_served),
            envelopes_served = load(&self.counters.envelopes_served),
            "network"
        );
        let seq_number = self.joined.metadata.seq_number;
        for peer in self.connected.iter().copied() {
            let handle = self.handle.clone();
            let counters = Arc::clone(&self.counters);
            tokio::spawn(async move {
                match handle.request(peer, Request::Ping(seq_number)).await {
                    Ok(Response::Pong(seq_number)) => {
                        BeaconCounters::bump(&counters.pings_answered_by_peers);
                        tracing::debug!(%peer, seq_number, "pong");
                    }
                    other => tracing::debug!(%peer, ?other, "ping went unanswered"),
                }
            });
        }
    }

    async fn say_goodbye(&self) {
        for peer in self.connected.iter().copied() {
            let handle = self.handle.clone();
            tokio::spawn(async move {
                let _ = handle
                    .request(peer, Request::Goodbye(GOODBYE_CLIENT_SHUTDOWN))
                    .await;
            });
        }
        if !self.connected.is_empty() {
            tokio::time::sleep(GOODBYE_GRACE).await;
        }
    }
}

/// One peer's handshake and what follows it. Owns nothing but handles.
struct Conversation {
    handle: BeaconHandle,
    /// The digest of the fork the node is on: its topics, and its `Status`.
    fork_digest: ForkDigest,
    /// Every digest of the network: what a response chunk is typed by.
    fork_digests: ForkDigests,
    chain: ChainHandle,
    counters: Arc<BeaconCounters>,
    syncing: Arc<Mutex<()>>,
}

impl Conversation {
    /// What this node tells a peer about itself: the head and finalized checkpoint the
    /// chain task holds, and the first slot it serves.
    fn status(&self) -> Status {
        self.chain.view().status(self.fork_digest)
    }

    /// Answers a peer's request for blocks, payload envelopes or data-column sidecars
    /// with what the chain task holds of them.
    ///
    /// A chain task too busy to answer serves nothing, which is a legal answer: each is
    /// served as far as it is had.
    async fn serve(self, peer: PeerId, request: Request, channel: StatusChannel) {
        let range = |start: Slot, count: u64| BlocksQuery::Range {
            start,
            count: count.min(MAX_REQUEST_BLOCKS),
        };
        let blocks = |query| async {
            let held = self.chain.blocks(query).await.unwrap_or_default();
            (
                &self.counters.blocks_served,
                held.iter()
                    .map(|block| (block.message.slot, block.to_ssz()))
                    .collect::<Vec<_>>(),
            )
        };
        let envelopes = |query| async {
            let held = self.chain.envelopes(query).await.unwrap_or_default();
            (
                &self.counters.envelopes_served,
                held.iter()
                    .map(|envelope| {
                        (
                            Slot(envelope.message.payload.slot_number),
                            envelope.to_ssz(),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let columns = |query| async {
            let held = self.chain.columns(query).await.unwrap_or_default();
            (
                &self.counters.columns_served,
                held.iter()
                    .map(|sidecar| (sidecar.slot, sidecar.to_ssz()))
                    .collect::<Vec<_>>(),
            )
        };
        let protocol = request.protocol();
        let (served, payloads) = match request {
            Request::BlocksByRange(by) => blocks(range(by.start_slot, by.count)).await,
            Request::BlocksByRoot(roots) => blocks(BlocksQuery::Roots(roots.to_vec())).await,
            Request::EnvelopesByRange(by) => envelopes(range(by.start_slot, by.count)).await,
            Request::EnvelopesByRoot(roots) => {
                settled(BlocksQuery::Roots(roots.to_vec()), roots.len(), envelopes).await
            }
            Request::ColumnsByRange(by) => {
                columns(ColumnsQuery::Range {
                    start: by.start_slot,
                    count: by.count.min(MAX_REQUEST_BLOCKS),
                    columns: by.columns.to_vec(),
                })
                .await
            }
            Request::ColumnsByRoot(identifiers) => {
                let custody = self.chain.custody();
                let kept = identifiers
                    .iter()
                    .flat_map(|identifier| identifier.columns.iter())
                    .filter(|column| custody.binary_search(column).is_ok())
                    .count();
                let query = ColumnsQuery::Roots(
                    identifiers
                        .iter()
                        .map(|identifier| (identifier.block_root, identifier.columns.to_vec()))
                        .collect(),
                );
                settled(query, kept, columns).await
            }
            // The service raises the event for the six protocols above only.
            Request::Status(_) | Request::Goodbye(_) | Request::Ping(_) | Request::MetaData => {
                return;
            }
        };
        served.fetch_add(payloads.len() as u64, Ordering::Relaxed);
        tracing::debug!(%peer, ?protocol, chunks = payloads.len(), "request served");
        let chunks = payloads
            .into_iter()
            // `compute_fork_version(epoch)` of the chunk's own slot.
            .map(|(slot, payload)| Chunk {
                fork_digest: self.fork_digests.at(slot),
                payload,
            })
            .collect();
        let _ = self.handle.respond(channel, Response::Chunks(chunks)).await;
    }

    /// One gossip message: decoded, put to the chain task, and — on its verdict — passed
    /// on to this node's peers or dropped here.
    async fn on_gossip(self, kind: GossipKind, source: PeerId, id: MessageId, payload: Vec<u8>) {
        let received = Instant::now();
        let result = self.judge(kind, source, &payload).await;
        if let Err(reason) = result {
            tracing::debug!(?kind, %reason, %source, "gossip not passed on");
        }
        // A verdict that took longer than gossipsub holds the message — the chain task
        // was busy with a sync — forwards nothing, and is not reported.
        if received.elapsed() < VERDICT_WINDOW {
            if result.is_ok() {
                BeaconCounters::bump(&self.counters.gossip_relayed);
            }
            let _ = self.handle.report(id, source, result.is_ok()).await;
        }
    }

    fn decode<T: SszDecode>(
        &self,
        kind: GossipKind,
        source: PeerId,
        payload: &[u8],
    ) -> Result<T, Invalid> {
        let Ok(message) = T::from_ssz_bytes(payload) else {
            BeaconCounters::bump(&self.counters.gossip_undecodable);
            tracing::warn!(?kind, bytes = payload.len(), %source, "undecodable gossip");
            return Err(UNDECODABLE);
        };
        BeaconCounters::bump(&self.counters.gossip_decoded);
        Ok(message)
    }

    /// Whether a gossip message may be passed on: the verdict of the handler it is for.
    async fn judge(&self, kind: GossipKind, source: PeerId, payload: &[u8]) -> Result<(), Invalid> {
        let vote = |result: Result<(), Invalid>| {
            if result.is_ok() {
                BeaconCounters::bump(&self.counters.gossip_votes);
            }
            result
        };
        match kind {
            GossipKind::BeaconBlock => {
                let block = self.decode(kind, source, payload)?;
                BeaconCounters::bump(&self.counters.gossip_blocks);
                self.on_gossip_block(source, block).await
            }
            GossipKind::ExecutionPayload => {
                let envelope = self.decode(kind, source, payload)?;
                BeaconCounters::bump(&self.counters.gossip_envelopes);
                self.on_gossip_envelope(source, envelope).await
            }
            GossipKind::PayloadAttestationMessage => {
                let message = self.decode(kind, source, payload)?;
                vote(self.chain.offer_payload_attestation(message).await)
            }
            GossipKind::AggregateAndProof => {
                let signed = self.decode(kind, source, payload)?;
                vote(self.chain.gossip(Gossip::Aggregate(signed)).await)
            }
            GossipKind::Attestation(subnet) => {
                let single = self.decode(kind, source, payload)?;
                vote(self.chain.gossip(Gossip::Attestation(single, subnet)).await)
            }
            GossipKind::SyncCommittee(subnet) => {
                let message = self.decode(kind, source, payload)?;
                vote(
                    self.chain
                        .gossip(Gossip::SyncMessage(message, subnet))
                        .await,
                )
            }
            GossipKind::SyncContribution => {
                let signed = self.decode(kind, source, payload)?;
                vote(self.chain.gossip(Gossip::Contribution(signed)).await)
            }
            GossipKind::ProposerPreferences => {
                let signed = self.decode(kind, source, payload)?;
                self.chain.gossip(Gossip::Preferences(signed)).await
            }
            GossipKind::ProposerSlashing => {
                let slashing = self.decode(kind, source, payload)?;
                self.chain.gossip(Gossip::ProposerSlashing(slashing)).await
            }
            GossipKind::AttesterSlashing => {
                let slashing = self.decode(kind, source, payload)?;
                self.chain.gossip(Gossip::AttesterSlashing(slashing)).await
            }
            GossipKind::ExecutionPayloadBid => {
                let signed: verity_types::beacon::SignedExecutionPayloadBid =
                    self.decode(kind, source, payload)?;
                let (slot, builder, value) = (
                    signed.message.slot.0,
                    signed.message.builder_index,
                    signed.message.value,
                );
                let result = self.chain.gossip(Gossip::Bid(signed)).await;
                tracing::debug!(
                    slot,
                    builder,
                    value,
                    valid = result.is_ok(),
                    "gossip payload bid"
                );
                result
            }
            GossipKind::DataColumnSidecar(subnet) => {
                let sidecar = self.decode(kind, source, payload)?;
                let result = self
                    .chain
                    .gossip(Gossip::Column(sidecar, Some(subnet)))
                    .await;
                if result.is_ok() {
                    BeaconCounters::bump(&self.counters.gossip_columns);
                }
                result
            }
        }
    }

    /// A gossip block: imported, or — when it does not link to what the store holds — the
    /// cue to fetch the gap from the peer that forwarded it and then try once more. The
    /// peer forwards a block before it can serve it by range, so the gap ends one slot
    /// short of the block itself.
    async fn on_gossip_block(
        &self,
        source: PeerId,
        block: SignedBeaconBlock,
    ) -> Result<(), Invalid> {
        let slot = block.message.slot;
        let unlinked =
            |reason: Invalid| reason == UNKNOWN_PARENT || reason == PARENT_PAYLOAD_UNVERIFIED;
        let mut result = self.chain.offer_block(block.clone()).await.map(|_| ());
        if matches!(result, Err(reason) if unlinked(reason)) {
            tracing::debug!(slot = slot.0, %source, "gossip block does not link; syncing");
            self.sync(source, Slot(slot.0.saturating_sub(1))).await;
            result = self.chain.import_block(block).await.and(Err(LATE));
        }
        match result {
            // Still unlinked: a sync that was already running owns the gap and will reach
            // this slot by range.
            Err(reason) if unlinked(reason) => {
                tracing::debug!(slot = slot.0, %reason, %source, "gossip block left to the running sync");
            }
            Err(reason) if reason != SEEN && reason != LATE => {
                BeaconCounters::bump(&self.counters.gossip_rejected);
                tracing::warn!(slot = slot.0, %reason, %source, "gossip block rejected");
            }
            Ok(()) | Err(_) => {}
        }
        result
    }

    /// A gossip payload envelope. One that arrives ahead of its block, or of its block's
    /// data columns, is kept by the chain task and applied when they are here; columns
    /// that gossip does not bring are asked of the peer that forwarded the envelope. One
    /// that is lost is fetched by range when the next block turns out to build on it.
    async fn on_gossip_envelope(
        &self,
        source: PeerId,
        envelope: verity_types::beacon::SignedExecutionPayloadEnvelope,
    ) -> Result<(), Invalid> {
        let block_root = envelope.message.beacon_block_root;
        let mut result = self.chain.offer_envelope(envelope.clone()).await;
        if result == Err(DATA_UNAVAILABLE) {
            tokio::time::sleep(COLUMN_GRACE).await;
            let missing = self
                .chain
                .missing_columns(block_root)
                .await
                .unwrap_or_default();
            if !missing.is_empty() {
                let asked = missing.len();
                let kept = range::fetch_columns(
                    &self.handle,
                    &self.chain,
                    source,
                    &self.fork_digests,
                    block_root,
                    missing,
                )
                .await;
                tracing::debug!(block_root = %hex::encode(block_root), asked, kept, %source, "columns fetched by root");
            }
            // Applied already if the last column brought it in.
            result = match self.chain.import_envelope(envelope).await {
                Err(reason) if reason == SEEN => Ok(()),
                other => other,
            };
        }
        match result {
            Ok(()) => {}
            Err(reason) if reason == SEEN => {}
            Err(reason) => {
                BeaconCounters::bump(&self.counters.gossip_rejected);
                tracing::debug!(
                    block_root = %hex::encode(block_root),
                    %reason,
                    %source,
                    "gossip payload envelope not imported"
                );
            }
        }
        result
    }

    /// Opens the handshake with a peer this node dialed.
    async fn open(self, peer: PeerId) {
        let ours = self.status();
        match self.handle.request(peer, Request::Status(ours)).await {
            Ok(Response::Status(theirs)) => {
                if theirs.fork_digest == self.fork_digest {
                    BeaconCounters::bump(&self.counters.statuses_sent);
                }
                self.after_status(peer, theirs).await;
            }
            other => tracing::warn!(%peer, ?other, "status handshake failed"),
        }
    }

    /// What follows once the peer's status is known, whoever asked first.
    async fn after_status(self, peer: PeerId, theirs: Status) {
        if theirs.fork_digest != self.fork_digest {
            BeaconCounters::bump(&self.counters.irrelevant_peers);
            tracing::warn!(
                %peer,
                theirs = %hex::encode(theirs.fork_digest),
                ours = %hex::encode(self.fork_digest),
                "peer is on another fork; saying goodbye"
            );
            let _ = self
                .handle
                .request(peer, Request::Goodbye(GOODBYE_IRRELEVANT_NETWORK))
                .await;
            let _ = self.handle.disconnect(peer).await;
            return;
        }
        tracing::info!(
            %peer,
            head_slot = theirs.head_slot.0,
            head_root = %hex::encode(theirs.head_root),
            finalized_epoch = theirs.finalized_epoch,
            "peer status"
        );

        match self.handle.request(peer, Request::MetaData).await {
            Ok(Response::MetaData(metadata)) => {
                BeaconCounters::bump(&self.counters.metadata_received);
                tracing::info!(
                    %peer,
                    seq_number = metadata.seq_number,
                    custody_group_count = metadata.custody_group_count,
                    "peer metadata"
                );
            }
            other => tracing::warn!(%peer, ?other, "metadata request failed"),
        }

        if theirs.head_slot > self.chain.view().head.slot {
            self.sync(peer, theirs.head_slot).await;
        }
    }

    /// Range-syncs from `peer` up to `to_slot`, unless a sync is already running — and then
    /// on to wherever the peer's head has moved meanwhile, until this node stands level
    /// with it.
    ///
    /// The lock is what tells the duty task the head is not the tip (`duties`), so it must
    /// not be released on reaching a head the peer named seconds ago: a sync of a few dozen
    /// blocks takes slots, and a validator released there proposes on a stale parent.
    async fn sync(&self, peer: PeerId, mut to_slot: Slot) {
        // A sync already in progress is covering the same history; let it.
        let Ok(_guard) = self.syncing.try_lock() else {
            return;
        };
        for _ in 0..SYNC_ROUNDS {
            if !self.sync_range(peer, to_slot).await {
                return;
            }
            let head_slot = self.chain.view().head.slot;
            match self
                .handle
                .request(peer, Request::Status(self.status()))
                .await
            {
                Ok(Response::Status(theirs)) if theirs.head_slot > head_slot => {
                    // The peer names a block before it can serve it by range.
                    if theirs.head_slot == to_slot {
                        tokio::time::sleep(SYNC_RETRY).await;
                    }
                    to_slot = theirs.head_slot;
                }
                _ => return,
            }
        }
    }

    /// One range sync up to `to_slot`. Says whether it completed.
    async fn sync_range(&self, peer: PeerId, to_slot: Slot) -> bool {
        let from_slot = self.chain.view().head.slot;
        match range::sync(&self.handle, &self.chain, peer, &self.fork_digests, to_slot).await {
            Ok(report) => {
                self.counters
                    .blocks_synced
                    .fetch_add(report.blocks, Ordering::Relaxed);
                self.counters
                    .envelopes_synced
                    .fetch_add(report.envelopes, Ordering::Relaxed);
                let view = self.chain.view();
                tracing::info!(
                    %peer,
                    blocks = report.blocks,
                    envelopes = report.envelopes,
                    columns = report.columns,
                    from_slot = from_slot.0,
                    head_slot = view.head.slot.0,
                    head_root = %hex::encode(view.head.root),
                    finalized_epoch = view.finalized.epoch,
                    "synced"
                );
                true
            }
            Err(error) => {
                BeaconCounters::bump(&self.counters.syncs_failed);
                tracing::warn!(%peer, %error, "range sync stopped");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(validating: bool) -> Wire {
        Wire {
            spec: NetworkSpec {
                pq_fork_epoch: 5,
                pq_fork_version: Some([0xe0, 0, 0, 0x38]),
                gloas_fork_version: [0x80, 0, 0, 0x38],
                gloas_fork_epoch: 0,
                next_fork_version: Some([0x90, 0, 0, 0x38]),
                next_fork_epoch: 1,
                blob_schedule: Vec::new(),
                electra_blob_parameters: verity_types::beacon::BlobParameters {
                    epoch: 0,
                    max_blobs_per_block: 9,
                },
                slot_duration_ms: 12_000,
                chain: verity_chain::beacon::ChainConfig::default(),
            },
            genesis_validators_root: [7; 32],
            node_id: [0xb4; 32],
            validating,
            custody: vec![3, 9],
            custody_group_count: 8,
        }
    }

    fn attestation_subnets(joined: &Joined) -> usize {
        joined
            .topics
            .iter()
            .filter(|kind| matches!(kind, GossipKind::Attestation(_)))
            .count()
    }

    #[test]
    fn should_move_to_each_fork_s_digest_and_channels_at_its_epoch() {
        let wire = wire(true);
        let (gloas, heze, pq) = (wire.at(0, 1), wire.at(1, 1), wire.at(5, 1));
        assert_ne!(gloas.fork_digest, heze.fork_digest);
        assert_ne!(heze.fork_digest, pq.fork_digest);
        assert_eq!(wire.at(4, 1).fork_digest, heze.fork_digest);

        // A validating node hears every subnet of its fork: 64 and four, then sixteen and
        // no sync committee at all.
        assert_eq!(attestation_subnets(&heze), 64);
        assert!(heze.topics.contains(&GossipKind::SyncCommittee(3)));
        assert!(heze.topics.contains(&GossipKind::SyncContribution));
        assert_eq!(attestation_subnets(&pq), 16);
        assert!(!pq.topics.contains(&GossipKind::SyncCommittee(0)));
        assert!(!pq.topics.contains(&GossipKind::SyncContribution));
        assert!(pq.topics.contains(&GossipKind::AttesterSlashing));
        assert!(pq.topics.contains(&GossipKind::DataColumnSidecar(9)));
        assert_eq!(pq.metadata.syncnets.count_ones(), 0);

        let fields = enr::RecordFields {
            address: None,
            tcp_port: 9000,
            udp_port: 9000,
            quic_port: 9001,
            epoch: 0,
            fork_digest: [0; 4],
            next_fork_digest: [0; 4],
            custody_group_count: 8,
            attnets: [0; 8],
            syncnets: None,
        };
        let before = wire.record_fields(&heze, 4, fields);
        assert_eq!(before.syncnets, Some(0x0f));
        assert_eq!(before.attnets, [0xff; 8]);
        assert_eq!(before.next_fork_digest, pq.fork_digest);
        let after = wire.record_fields(&pq, 5, before);
        assert_eq!(after.syncnets, None);
        assert_eq!(after.attnets, [0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        assert_eq!(after.fork_digest, pq.fork_digest);
    }

    #[test]
    fn should_be_on_the_next_waggle_topic_an_epoch_ahead_and_on_the_former_two_epochs_more() {
        let mut wire = wire(true);
        wire.spec.blob_schedule = vec![verity_types::beacon::BlobParameters {
            epoch: 20,
            max_blobs_per_block: 15,
        }];
        let topic = |epoch| {
            let digest = wire.at(epoch, 1).fork_digest;
            GossipTopic::new(GossipKind::AggregateAndProof, digest)
        };
        // Before this fork there is no such topic, and its first one is joined ahead of it.
        let (pq, blobs) = (topic(5), topic(20));
        assert_ne!(pq, blobs);
        for (epoch, expected) in [
            (3, vec![]),
            (4, vec![pq]),
            (5, vec![pq]),
            (18, vec![pq]),
            (19, vec![pq, blobs]),
            (20, vec![pq, blobs]),
            (21, vec![pq, blobs]),
            (22, vec![blobs]),
        ] {
            assert_eq!(wire.at(epoch, 1).waggle, expected, "epoch {epoch}");
        }
    }

    #[test]
    fn should_keep_a_follower_on_its_long_lived_subnets_only() {
        let wire = wire(false);
        let (heze, pq) = (wire.at(1, 1), wire.at(5, 1));
        assert_eq!(attestation_subnets(&heze), 2);
        assert_eq!(heze.metadata.attnets.count_ones(), 2);
        assert!(!heze.topics.contains(&GossipKind::SyncCommittee(0)));
        assert_eq!(attestation_subnets(&pq), 1);
        assert_eq!(pq.metadata.attnets.count_ones(), 1);
    }
}
