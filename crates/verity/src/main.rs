//! The `verity` executable.
//!
//! `verity run` starts a beacon node of Heze and the PQ fork after it. `verity testnet` writes what a local
//! network of this client starts from: a configuration, a genesis state and each node's
//! keys.

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use verity_chain::fork_choice::boundary::ForkChoiceKind;
use verity_db::{MemoryBackend, RocksBackend, StorageBackend};
use verity_metrics::Metrics;
use verity_node::{EngineChoice, Node, NodeOptions, NodeStatus, now_ms, testnet};
use verity_p2p::{boundary::NetworkKind, config::NetworkConfig};
use verity_rpc::Snapshot;
use verity_types::{Config, ssz::ByteVector};
use verity_validator::KeyFile;

const VERSION: &str = concat!("verity/", env!("CARGO_PKG_VERSION"));

#[derive(Parser)]
#[command(
    name = "verity",
    version,
    about = "The Verity consensus client (PQ fork)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a beacon node.
    Run(Box<RunArgs>),
    /// Write a local network's configuration, genesis state and keys.
    Testnet(TestnetArgs),
}

#[derive(Args)]
struct RunArgs {
    /// Configuration file: `KEY: value` lines over this build's preset.
    #[arg(long)]
    config: Option<PathBuf>,
    /// The SSZ genesis `BeaconState`.
    #[arg(long)]
    genesis: PathBuf,
    /// Where the node keeps its database.
    #[arg(long, required_unless_present = "in_memory")]
    datadir: Option<PathBuf>,
    /// Keep the chain in memory only. Validator keys are refused: what a validator signed
    /// must survive a restart.
    #[arg(long, conflicts_with = "datadir")]
    in_memory: bool,
    /// A directory of validator key files (`*.key`).
    #[arg(long)]
    validator_keys: Option<PathBuf>,
    /// The node's secp256k1 secret key, 32 bytes of hex. Without it the node has a new
    /// identity on every start.
    #[arg(long)]
    node_key: Option<PathBuf>,
    #[arg(long, default_value = "0.0.0.0")]
    listen_address: IpAddr,
    #[arg(long, default_value_t = 9000)]
    tcp_port: u16,
    #[arg(long, default_value_t = 9001)]
    quic_port: u16,
    /// The transports to listen and dial on: `both`, `quic` or `tcp`.
    #[arg(long, default_value = "both", value_parser = ["both", "quic", "tcp"])]
    transport: String,
    /// The discv5 port; 0 leaves discovery off.
    #[arg(long, default_value_t = 0)]
    discovery_port: u16,
    /// A peer to dial at start: a multiaddr or an `enr:` record. Repeatable.
    #[arg(long = "bootnode")]
    bootnodes: Vec<String>,
    #[arg(long, default_value_t = 64)]
    max_peers: usize,
    /// The implementation behind the fork choice boundary: `rust` or `goldilocks-asm`.
    #[arg(long, default_value = "rust")]
    fork_choice: ForkChoiceKind,
    /// The implementation behind the network boundary: `rust` or `p2p-asm`.
    #[arg(long, default_value = "rust")]
    network: NetworkKind,
    /// The execution client's Engine API endpoint.
    #[arg(long, requires = "jwt_secret", conflicts_with = "dev_execution")]
    execution_endpoint: Option<String>,
    /// The Engine API's shared secret: 32 bytes of hex.
    #[arg(long)]
    jwt_secret: Option<PathBuf>,
    /// Run without an execution client: the built-in stand-in builds and accepts only
    /// payloads without transactions. For development networks.
    #[arg(long)]
    dev_execution: bool,
    /// The fee recipient of payloads this node's validators build: 20 bytes of hex.
    #[arg(long, default_value = "0x0000000000000000000000000000000000000000")]
    fee_recipient: String,
    #[arg(long, default_value_t = 60_000_000)]
    target_gas_limit: u64,
    /// The HTTP API's port; 0 leaves it off.
    #[arg(long, default_value_t = 5052)]
    api_port: u16,
    /// The metrics port; 0 leaves it off (`/metrics` is on the API port too).
    #[arg(long, default_value_t = 0)]
    metrics_port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    api_address: IpAddr,
    /// Interoperability testing only: speak under this fork digest (4 bytes of hex) instead
    /// of the network's own. See `NodeOptions::interop_fork_digest`.
    #[arg(long, hide = true)]
    interop_fork_digest: Option<String>,
}

#[derive(Args)]
struct TestnetArgs {
    /// The directory to write; it must not exist.
    #[arg(long)]
    dir: PathBuf,
    #[arg(long, default_value_t = 16)]
    validators: u64,
    /// The validators are dealt to this many nodes in turn.
    #[arg(long, default_value_t = 2)]
    nodes: u64,
    /// Seconds from now to genesis.
    #[arg(long, default_value_t = 30)]
    genesis_delay: u64,
    /// `SLOT_DURATION_MS`, when not the preset's.
    #[arg(long)]
    slot_duration_ms: Option<u64>,
    /// `PQ_FORK_EPOCH`. Above 0 the network starts in Heze, its validators sign with BLS
    /// keys until that epoch, and it upgrades as it runs.
    #[arg(long, default_value_t = 0)]
    pq_fork_epoch: u64,
    /// Each validator's XMSS key covers leaves `1..=LEAVES`. A validator signs about four
    /// times an epoch.
    #[arg(long, default_value_t = 65_536)]
    leaves: u32,
    /// Each validator's VRF key covers slots `0..=SLOTS`. The network cannot outlive it.
    #[arg(long, default_value_t = 1_048_575)]
    slots: u32,
    /// 32 bytes of hex every key of the network is derived from. Whoever knows it knows the
    /// keys; without it one is drawn from the system clock, which is no secret either.
    #[arg(long)]
    seed: Option<String>,
}

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    hex::decode_to_slice(text.trim().trim_start_matches("0x"), &mut out)
        .map_err(|_| format!("expected {N} bytes of hex"))?;
    Ok(out)
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn write(path: &Path, contents: impl AsRef<[u8]>) -> Result<(), String> {
    fs::write(path, contents).map_err(|error| format!("{}: {error}", path.display()))
}

fn testnet(args: &TestnetArgs) -> Result<(), String> {
    if args.nodes == 0 || args.validators < args.nodes {
        return Err("a network needs a node, and a validator for each".to_string());
    }
    let seed: [u8; 32] = match &args.seed {
        Some(seed) => hex_array(seed)?,
        None => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos());
            let mut seed = [0u8; 32];
            seed[..16].copy_from_slice(&nanos.to_le_bytes());
            seed
        }
    };
    fs::create_dir(&args.dir).map_err(|error| format!("{}: {error}", args.dir.display()))?;
    let overrides = testnet::config_overrides(args.slot_duration_ms, args.pq_fork_epoch);
    let config = Config::preset()
        .with_yaml(&overrides)
        .map_err(|error| error.to_string())?;
    write(
        &args.dir.join("config.yaml"),
        format!("PRESET_BASE: '{}'\n{overrides}", config.preset_base),
    )?;

    let files: Vec<KeyFile> = (0..args.validators)
        .map(|index| testnet::key_file(&seed, index, args.leaves, args.slots))
        .collect();
    let mut keys = Vec::new();
    for file in &files {
        keys.push(file.grow().map_err(|error| error.to_string())?);
    }
    let genesis_time = now_ms() / 1000 + args.genesis_delay;
    write(
        &args.dir.join("genesis.ssz"),
        testnet::genesis_state(&config, genesis_time, &keys)?,
    )?;

    for node in 0..args.nodes {
        let dir = args.dir.join(format!("node{node}"));
        let keys_dir = dir.join("keys");
        fs::create_dir_all(&keys_dir)
            .map_err(|error| format!("{}: {error}", keys_dir.display()))?;
        let mut node_key = testnet::key_file(&seed, u64::MAX - node, 1, 0).xmss_seed;
        // A secp256k1 secret key must be below the group order; a cleared top bit is.
        node_key[0] &= 0x7f;
        write(&dir.join("node.key"), hex::encode(node_key))?;
        for (index, file) in files
            .iter()
            .enumerate()
            .filter(|(index, _)| *index as u64 % args.nodes == node)
        {
            write(
                &keys_dir.join(format!("validator_{index}.key")),
                file.to_text(),
            )?;
        }
    }
    println!(
        "{}: {} validators on {} nodes, genesis at {genesis_time} (in {} s)",
        args.dir.display(),
        args.validators,
        args.nodes,
        args.genesis_delay
    );
    Ok(())
}

fn snapshot(status: &NodeStatus, genesis_fork_version: [u8; 4]) -> Snapshot {
    Snapshot {
        current_slot: status.current_slot,
        head_slot: status.head_slot,
        head_root: status.head_root,
        justified_epoch: status.justified_epoch,
        justified_root: status.justified_root,
        finalized_epoch: status.finalized_epoch,
        finalized_root: status.finalized_root,
        peers: status.peers,
        syncing: status.syncing,
        p2p_addresses: status.listening.clone(),
        enr: status.enr.clone(),
        peer_list: status
            .peer_list
            .iter()
            .map(|peer| (peer.address.clone(), peer.inbound))
            .collect(),
        genesis_time: status.genesis_time,
        genesis_validators_root: status.genesis_validators_root,
        genesis_state_root: status.genesis_state_root,
        genesis_fork_version,
        fork_digest: status.fork_digest,
    }
}

const TOPICS: [&str; verity_p2p::boundary::NET_TOPIC_COUNT] = [
    "beacon_block",
    "beacon_attestation",
    "attester_slashing",
    "proposer_slashing",
    "execution_payload",
    "execution_payload_bid",
    "payload_attestation_message",
    "proposer_preferences",
    "beacon_aggregate_and_proof",
    "voluntary_exit",
    "bls_to_execution_change",
    "sync_committee_contribution_and_proof",
    "sync_committee",
];
const VERDICTS: [&str; 3] = ["accept", "ignore", "reject"];
/// By `NET_PROTOCOL_*`.
const PROTOCOLS: [&str; 10] = [
    "",
    "status",
    "goodbye",
    "ping",
    "metadata",
    "beacon_blocks_by_range",
    "beacon_blocks_by_root",
    "execution_payload_envelopes_by_range",
    "execution_payload_envelopes_by_root",
    "beacon_blocks_by_head",
];

fn record(metrics: &Metrics, status: &NodeStatus) {
    let gauge = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    metrics.slot.set(gauge(status.current_slot));
    metrics.head_slot.set(gauge(status.head_slot));
    metrics
        .current_justified_epoch
        .set(gauge(status.justified_epoch));
    metrics.finalized_epoch.set(gauge(status.finalized_epoch));
    metrics.peers.set(gauge(status.peers));
    metrics.syncing.set(i64::from(status.syncing));
    verity_metrics::raise(&metrics.blocks_imported, status.blocks_imported);
    verity_metrics::raise(&metrics.payloads_imported, status.payloads_imported);
    verity_metrics::raise(&metrics.blocks_proposed, status.blocks_proposed);
    verity_metrics::raise(&metrics.attestations_made, status.attestations_made);
    let counters = &status.counters;
    for (topic, row) in TOPICS.iter().zip(counters.gossip) {
        for (verdict, total) in VERDICTS.iter().zip(row) {
            if total != 0 {
                verity_metrics::raise_labelled(&metrics.gossip, &[topic, verdict], total);
            }
        }
    }
    for (protocol, row) in PROTOCOLS.iter().zip(counters.rpc) {
        for (at, total) in row.into_iter().enumerate() {
            if total != 0 {
                let direction = if at < 2 { "in" } else { "out" };
                let result = if at % 2 == 1 { "ok" } else { "failed" };
                verity_metrics::raise_labelled(&metrics.rpc, &[protocol, direction, result], total);
            }
        }
    }
    verity_metrics::raise(&metrics.blocks_timed, counters.blocks_timed);
    verity_metrics::raise(
        &metrics.block_validate_micros,
        counters.block_validate_micros,
    );
    verity_metrics::raise(
        &metrics.block_transition_micros,
        counters.block_transition_micros,
    );
    verity_metrics::raise(&metrics.block_xmss_micros, counters.block_xmss_micros);
    verity_metrics::raise(
        &metrics.block_xmss_verifications,
        counters.block_xmss_verifications,
    );
    verity_metrics::raise(&metrics.block_arrival_ms, counters.block_arrival_ms);
    verity_metrics::raise(&metrics.xmss_verifications, counters.xmss_verifications);
    verity_metrics::raise(&metrics.xmss_micros, counters.xmss_micros);
}

fn options(args: &RunArgs) -> Result<NodeOptions, String> {
    let mut config = Config::preset();
    if let Some(path) = &args.config {
        config = config
            .with_yaml(&read(path)?)
            .map_err(|error| error.to_string())?;
    }
    let mut keys = Vec::new();
    if let Some(dir) = &args.validator_keys {
        if args.in_memory {
            return Err(
                "validator keys need a database: what was signed must survive a restart"
                    .to_string(),
            );
        }
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|error| format!("{}: {error}", dir.display()))?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| path.extension().is_some_and(|extension| extension == "key"))
            .collect();
        paths.sort();
        for path in paths {
            let file = KeyFile::from_text(&read(&path)?)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            keys.push(
                file.grow()
                    .map_err(|error| format!("{}: {error}", path.display()))?,
            );
        }
        tracing::info!(count = keys.len(), "validator keys");
    }
    let secret_key = match &args.node_key {
        Some(path) => {
            hex_array(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))?
        }
        None => {
            // Not a secret worth keeping: the identity lasts as long as the process.
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(1, |since| since.as_nanos());
            let mut key = [0u8; 32];
            key[8..24].copy_from_slice(&nanos.to_le_bytes());
            key[31] = 1;
            key
        }
    };
    let engine = match (
        &args.execution_endpoint,
        &args.jwt_secret,
        args.dev_execution,
    ) {
        (Some(url), Some(secret), false) => EngineChoice::Api {
            url: url.clone(),
            jwt_secret: hex_array(&read(secret)?)
                .map_err(|error| format!("{}: {error}", secret.display()))?,
        },
        (None, _, true) => EngineChoice::Dev,
        _ => return Err(
            "name the execution engine: --execution-endpoint with --jwt-secret, or --dev-execution"
                .to_string(),
        ),
    };
    let mut network_config = NetworkConfig::local(secret_key, [0; 4]);
    network_config.listen_address = args.listen_address.to_string();
    network_config.tcp_port = args.tcp_port;
    network_config.quic_port = args.quic_port;
    network_config.discovery_port = args.discovery_port;
    network_config.tcp = args.transport != "quic";
    network_config.quic = args.transport != "tcp";
    network_config.bootnodes.clone_from(&args.bootnodes);
    network_config.max_peers = args.max_peers;
    Ok(NodeOptions {
        config,
        fork_choice: args.fork_choice,
        network: args.network,
        network_config,
        engine,
        keys,
        fee_recipient: ByteVector(hex_array(&args.fee_recipient)?),
        target_gas_limit: args.target_gas_limit,
        interop_fork_digest: args
            .interop_fork_digest
            .as_deref()
            .map(hex_array)
            .transpose()?,
    })
}

fn run_node<B: StorageBackend + Send + 'static>(
    options: NodeOptions,
    backend: B,
    genesis: &[u8],
    args: &RunArgs,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let metrics = Metrics::new().map_err(|error| error.to_string())?;

    // The ports are taken before the node opens anything: a port in use stops it here.
    let mut listeners = Vec::new();
    for port in [args.api_port, args.metrics_port] {
        listeners.push(if port == 0 {
            None
        } else {
            let address = SocketAddr::new(args.api_address, port);
            Some(
                runtime
                    .block_on(verity_rpc::bind(address))
                    .map_err(|error| format!("{address}: {error}"))?,
            )
        });
    }

    let genesis_fork_version = options.config.genesis_fork_version.0;
    let mut node = Node::open(options, backend, genesis, now_ms())?;
    let status = node.status_handle();
    if let Some(listener) = listeners[0].take() {
        let source = status.clone();
        let router = verity_rpc::api_router(
            Arc::new(move || {
                source
                    .lock()
                    .map(|status| snapshot(&status, genesis_fork_version))
                    .unwrap_or_default()
            }),
            metrics.clone(),
            VERSION,
        );
        runtime.spawn(verity_rpc::serve(listener, router));
    }
    if let Some(listener) = listeners[1].take() {
        runtime.spawn(verity_rpc::serve(
            listener,
            verity_rpc::metrics_router(metrics.clone()),
        ));
    }

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        runtime.spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            stop.store(true, Ordering::Relaxed);
        });
    }
    #[cfg(unix)]
    {
        let stop = stop.clone();
        runtime.spawn(async move {
            if let Ok(mut term) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                term.recv().await;
                stop.store(true, Ordering::Relaxed);
            }
        });
    }

    // The node's task is this thread.
    while !stop.load(Ordering::Relaxed) {
        node.step(now_ms());
        if node.is_closed() {
            return Err("the node stopped: its network or its store failed".to_string());
        }
        record(&metrics, node.status());
    }
    tracing::info!("stopping");
    node.shutdown();
    Ok(())
}

fn run(args: &RunArgs) -> Result<(), String> {
    let options = options(args)?;
    let genesis =
        fs::read(&args.genesis).map_err(|error| format!("{}: {error}", args.genesis.display()))?;
    match &args.datadir {
        Some(datadir) => {
            fs::create_dir_all(datadir)
                .map_err(|error| format!("{}: {error}", datadir.display()))?;
            let backend =
                RocksBackend::open(datadir.join("chain")).map_err(|error| error.to_string())?;
            run_node(options, backend, &genesis, args)
        }
        None => run_node(options, MemoryBackend::new(), &genesis, args),
    }
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let result = match Cli::parse().command {
        Command::Run(args) => run(&args),
        Command::Testnet(args) => testnet(&args),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
