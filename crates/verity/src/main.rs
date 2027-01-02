//! The `verity` binary: parse arguments, start the node, wait for a signal, stop it.
//!
//! # The command line is the cross-client one
//!
//! The flags are the set lean-quickstart drives every client with (`docs/adding-a-new-client.md`
//! there), so that a Verity process can be dropped into a devnet in place of any other client:
//! the same `config.yaml` behind `--genesis`, the same `nodes.yaml` behind `--bootnodes`, the
//! same `<node>.key` behind `--node-key`, the same `validators.yaml` and `hash-sig-keys/`
//! layout behind `--validator-keys`, the same `--node-id` lookup. Two flags are Verity's own:
//! `--data-dir`, because Verity persists what the reference node keeps in memory, and
//! `--network-name`, which defaults to the fork's gossip digest and exists only so that a
//! private network can partition itself off.
//!
//! `--attestation-committee-count` must match the genesis file's `ATTESTATION_COMMITTEE_COUNT`
//! (a file that omits it uses the fork constant of 1). A mismatch is refused at startup.
//! `--aggregate-subnet-ids` is checked against that count and not applied: this node
//! subscribes to its own validators' subnets, `index % count`, and to no others.
//!
//! Sync has exactly one flag, `--checkpoint-sync-url`, and that is deliberate: every other
//! number the sync service uses is a constant in the code, because `docs/design/sync.md` puts
//! the thresholds outside the design's commitments. An operator can choose where the node
//! starts; the rate at which it catches up is not a choice the wire format leaves open.
//!
//! # `verity beacon`
//!
//! The subcommand joins a Gloas beacon network instead — the network Lighthouse and the
//! other beacon clients are on. It is a separate grammar because it is a separate network:
//! `config.yaml` there is the beacon chain's, the anchor comes from the Beacon API, and the
//! transport is TCP as well as QUIC. What it does and, more to the point, does not do yet is
//! stated in `verity_node::beacon`.

use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use verity_node::beacon::signer::KeyRanges;
use verity_node::beacon::{
    BeaconNode, BeaconNodeConfig, EngineConfig, NetworkSpec, ValidatorConfig,
};
use verity_node::{
    ASSIGNMENT_FILE_NAME, ConfigError, GOSSIP_DIGEST, GenesisFile, Multiaddr, Node, NodeConfig,
    assigned_validators, check_aggregate_subnets, check_committee_count, config::KEY_SUBDIRECTORY,
    identity::Keypair, parse_bootnode, read_bootnodes, read_node_key,
};

/// A lean consensus node.
#[derive(Debug, Parser)]
#[command(
    name = "verity",
    version,
    about = "The Verity lean consensus client",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Path to the genesis file (`config.yaml`).
    #[arg(long, value_name = "PATH", required = true)]
    genesis: Option<PathBuf>,

    /// Directory the chain database lives in.
    #[arg(long, value_name = "DIR", default_value = "verity-data")]
    data_dir: PathBuf,

    /// Address to listen on for inbound QUIC connections.
    #[arg(
        long,
        value_name = "MULTIADDR",
        default_value = "/ip4/0.0.0.0/udp/9001/quic-v1",
        conflicts_with = "listen_port"
    )]
    listen: Multiaddr,

    /// UDP port to listen on for inbound QUIC connections, on every interface.
    #[arg(long, value_name = "PORT")]
    listen_port: Option<u16>,

    /// Peer to dial at startup, as a multiaddr or an ENR. Repeatable, and may be combined
    /// with --bootnodes: the file's entries are dialled first, then these.
    #[arg(long = "bootnode", value_name = "MULTIADDR|ENR")]
    bootnode: Vec<String>,

    /// File listing peers to dial at startup: lean-quickstart's `nodes.yaml`, a YAML list of
    /// ENRs or multiaddrs.
    #[arg(long, value_name = "PATH")]
    bootnodes: Option<PathBuf>,

    /// The network segment of every gossip topic. Peers that disagree exchange no gossip.
    #[arg(long, value_name = "NAME", default_value = GOSSIP_DIGEST)]
    network_name: String,

    /// File holding this node's secp256k1 secret as hex (`<node>.key`). Omit for a fresh
    /// identity each run.
    #[arg(long, value_name = "PATH")]
    node_key: Option<PathBuf>,

    /// The genesis directory lean-quickstart generated, shared by every node: it holds
    /// `validators.yaml` (node id -> validator indices) and `hash-sig-keys/`. Omit to follow
    /// without signing.
    #[arg(long, value_name = "DIR")]
    validator_keys: Option<PathBuf>,

    /// This node's identifier, looked up in `validators.yaml` to find its validator indices.
    /// An identifier the file does not name runs no validators and follows the chain.
    #[arg(long, value_name = "ID", default_value = "verity_0")]
    node_id: String,

    /// Run the interval-2 aggregation round.
    #[arg(long)]
    is_aggregator: bool,

    /// Subnets to aggregate for, comma-separated. Checked against the genesis committee
    /// count and otherwise ignored: this node subscribes to its own validators' subnets.
    #[arg(
        long,
        value_name = "IDS",
        value_delimiter = ',',
        requires = "is_aggregator"
    )]
    aggregate_subnet_ids: Vec<u64>,

    /// The deployment's attestation committee count. A value other than the genesis file's
    /// stops the node at startup rather than joining a network it disagrees with.
    #[arg(long, value_name = "N")]
    attestation_committee_count: Option<u64>,

    /// Base URL of a node to fetch the finalized anchor from, instead of replaying from
    /// genesis. A fetch or verification failure stops the node; there is no fallback.
    #[arg(long, value_name = "URL")]
    checkpoint_sync_url: Option<String>,

    /// Address the REST API and the metrics endpoint bind to.
    #[arg(long, value_name = "IP", default_value = "0.0.0.0")]
    http_address: IpAddr,

    /// Port of the REST API: `/lean/v0/*` (health, finalized state and block, justified
    /// checkpoint, fork_choice, admin), `/v0/health` for leanpoint, and `/metrics`. Omit to
    /// serve none.
    #[arg(long, value_name = "PORT")]
    api_port: Option<u16>,

    /// Port of the Prometheus scrape endpoint (`/metrics`, plus `/lean/v0/health`). Omit to
    /// serve none.
    #[arg(long, value_name = "PORT")]
    metrics_port: Option<u16>,

    /// Log at DEBUG instead of INFO.
    #[arg(short, long)]
    verbose: bool,
}

/// The networks other than the lean one.
#[derive(Debug, Subcommand)]
enum Command {
    /// Follow a Gloas beacon network from a finalized checkpoint and, given an execution
    /// engine and validator keys, perform those validators' duties on it.
    Beacon(Box<BeaconArgs>),
    /// Print what leanXMSS validator keys deposit with (EIP-8530): one JSON object a seed
    /// pair, the deposit contract's four arguments. Each key must be preregistered first.
    DepositData(DepositArgs),
}

/// The deposits of a file of validator seeds.
#[derive(Debug, clap::Args)]
struct DepositArgs {
    /// File of `<leanXMSS seed> <VRF seed>` lines in hex, as `verity beacon` takes.
    #[arg(long, value_name = "PATH")]
    validator_keys: PathBuf,

    /// The leaves the keys are built over, `first:last`, both included.
    #[arg(long, value_name = "FIRST:LAST", value_parser = parse_range)]
    xmss_leaves: RangeInclusive<u32>,

    /// The slots the VRF trees are built over, `first:last`, both included.
    #[arg(long, value_name = "FIRST:LAST", value_parser = parse_range)]
    vrf_slots: RangeInclusive<u32>,

    /// The 32-byte withdrawal credentials every deposit names, in hex.
    #[arg(long, value_name = "HEX", value_parser = parse_bytes32)]
    withdrawal_credentials: [u8; 32],

    /// The amount of each deposit, in Gwei.
    #[arg(long, value_name = "GWEI", default_value_t = 32_000_000_000)]
    amount: u64,
}

/// A Gloas beacon node.
#[derive(Debug, clap::Args)]
struct BeaconArgs {
    /// Path to the network's `config.yaml` — the file `--testnet-dir` holds for other clients.
    #[arg(long, value_name = "PATH")]
    network_config: PathBuf,

    /// Base URL of a beacon node to fetch the finalized Gloas state and block from. Needed
    /// the first time: this node starts from a Gloas checkpoint and from nowhere else.
    /// With a `--data-dir` that already holds a finalized state the node resumes from
    /// that state and does not ask.
    #[arg(long, value_name = "URL", required_unless_present = "data_dir")]
    checkpoint_sync_url: Option<String>,

    /// Directory the finalized chain is kept in: blocks, payloads and data columns, to
    /// serve them, and the finalized state, to restart from. Without it the node keeps
    /// everything in memory and starts from a checkpoint every time.
    #[arg(long, value_name = "PATH")]
    data_dir: Option<PathBuf>,

    /// TCP port to listen on, on every interface. QUIC listens on the next UDP port up, the
    /// convention beacon clients share.
    #[arg(long, value_name = "PORT", default_value_t = 9000)]
    listen_port: u16,

    /// The IPv4 address peers reach this node at. When given, the node signs and logs its
    /// ENR, the form other clients take a peer in (Lighthouse: `POST /lighthouse/add_peer`).
    #[arg(long, value_name = "IPV4")]
    enr_address: Option<std::net::Ipv4Addr>,

    /// Peer to dial at startup, as a multiaddr ending in `/p2p/<peer id>` or an ENR.
    /// Repeatable.
    #[arg(long = "peer", value_name = "MULTIADDR|ENR")]
    peer: Vec<String>,

    /// Record discovery starts from, as an ENR. Repeatable. Discovery (discv5) listens on
    /// the UDP port numbered as `--listen-port`; a node given neither a bootnode nor a
    /// peer waits to be found.
    #[arg(long = "bootnode", value_name = "ENR")]
    bootnode: Vec<String>,

    /// Run no discovery: know only the peers given and those that dial in.
    #[arg(long)]
    disable_discovery: bool,

    /// File holding this node's secp256k1 secret as hex. Omit for a fresh identity each run.
    #[arg(long, value_name = "PATH")]
    node_key: Option<PathBuf>,

    /// The execution engine's authenticated JSON-RPC endpoint (its `--authrpc` address).
    /// Without it payloads are never executed: the node follows optimistically.
    #[arg(long, value_name = "URL", requires = "jwt_secret")]
    execution_endpoint: Option<String>,

    /// File holding the JWT secret shared with the execution engine, as hex.
    #[arg(long, value_name = "PATH", requires = "execution_endpoint")]
    jwt_secret: Option<PathBuf>,

    /// File holding one BLS secret key per line, as hex: the validators to perform duties
    /// for. From the fork that replaces BLS a line is a leanXMSS seed and a VRF seed
    /// instead. Devnet key handling — there is no keystore and no remote signer.
    #[arg(long, value_name = "PATH", requires = "execution_endpoint")]
    validator_keys: Option<PathBuf>,

    /// The leaves the network's leanXMSS keys are built over, `first:last`, both included.
    /// A key's public key depends on it. Needed with seeds in `--validator-keys`.
    #[arg(long, value_name = "FIRST:LAST", requires = "validator_keys", value_parser = parse_range)]
    xmss_leaves: Option<RangeInclusive<u32>>,

    /// The slots the network's VRF trees are built over, `first:last`, both included. A
    /// tree's root depends on it. Needed with seeds in `--validator-keys`.
    #[arg(long, value_name = "FIRST:LAST", requires = "validator_keys", value_parser = parse_range)]
    vrf_slots: Option<RangeInclusive<u32>>,

    /// The first leanXMSS leaf no signer of these keys has signed at. Give it when the
    /// keys signed elsewhere before: a leaf used twice lets anyone forge at it. Defaults
    /// to the first leaf of `--xmss-leaves`, and never moves a recorded leaf down.
    #[arg(long, value_name = "LEAF", requires = "xmss_leaves")]
    xmss_first_leaf: Option<u32>,

    /// File the slashing-protection record is kept in; created when absent. Defaults to
    /// the keys file's path with `.protection` appended. Losing it while the keys stay in
    /// use is how a validator gets slashed. One node at a time can use it.
    #[arg(long, value_name = "PATH", requires = "validator_keys")]
    slashing_protection: Option<PathBuf>,

    /// The execution address a proposed payload's fees go to, as hex.
    #[arg(long, value_name = "ADDRESS", requires = "validator_keys", value_parser = parse_address)]
    fee_recipient: Option<[u8; 20]>,

    /// The gas limit this node's proposals steer toward. Giving it also announces the
    /// validators' proposer preferences, which is what lets a builder bid for their slots;
    /// a bid that pays more than the node's own payload is then taken. Without it every
    /// proposal is self-built and leaves the gas limit where it is.
    #[arg(long, value_name = "GAS", requires = "validator_keys")]
    target_gas_limit: Option<u64>,

    /// Log at DEBUG instead of INFO.
    #[arg(short, long)]
    verbose: bool,
}

/// A range of leaves or slots, `first:last`, both included.
fn parse_range(text: &str) -> Result<RangeInclusive<u32>, String> {
    let bounds = text
        .split_once(':')
        .and_then(|(first, last)| Some((first.parse::<u32>().ok()?, last.parse::<u32>().ok()?)));
    match bounds {
        Some((first, last)) if first <= last => Ok(first..=last),
        _ => Err("a range is first:last, both included".to_string()),
    }
}

/// An execution address: 20 bytes of hex, with or without `0x`.
fn parse_bytes32(text: &str) -> Result<[u8; 32], String> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let mut bytes = [0u8; 32];
    if digits.len() != 64 || !digits.is_ascii() {
        return Err("expected 32 bytes of hex".to_string());
    }
    for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks_exact(2)) {
        let pair = core::str::from_utf8(pair).map_err(|error| error.to_string())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|error| error.to_string())?;
    }
    Ok(bytes)
}

/// Prints the deposits of the seeds in `args`, one JSON object a line.
fn print_deposit_data(args: &DepositArgs) -> Result<(), verity_node::error::NodeError> {
    let hex = |bytes: &[u8]| {
        let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("0x{digits}")
    };
    let deposits = verity_node::beacon::signer::deposit_data(
        &args.validator_keys,
        &args.xmss_leaves,
        &args.vrf_slots,
        args.withdrawal_credentials,
        args.amount,
    )?;
    for (data, root) in deposits {
        println!(
            r#"{{"pubkey":"{}","withdrawal_credentials":"{}","amount":{},"signature":"{}","deposit_data_root":"{}"}}"#,
            hex(&data.pubkey),
            hex(&data.withdrawal_credentials),
            data.amount,
            hex(&data.signature),
            hex(&root),
        );
    }
    Ok(())
}

fn parse_address(text: &str) -> Result<[u8; 20], String> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let mut address = [0u8; 20];
    if digits.len() != 40 || !digits.is_ascii() {
        return Err("an address is 20 bytes of hex".to_string());
    }
    for (byte, pair) in address.iter_mut().zip(digits.as_bytes().chunks(2)) {
        let pair = core::str::from_utf8(pair).map_err(|error| error.to_string())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|error| error.to_string())?;
    }
    Ok(address)
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = Args::parse();
    let result = match args.command.take() {
        Some(Command::Beacon(beacon)) => {
            init_logging(beacon.verbose);
            warn_about_key_logging();
            log_reqresp_reader();
            run_beacon(*beacon).await
        }
        Some(Command::DepositData(deposit)) => {
            init_logging(false);
            print_deposit_data(&deposit)
        }
        None => {
            init_logging(args.verbose);
            warn_about_key_logging();
            log_reqresp_reader();
            run(args).await
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "verity stopped with an error");
            ExitCode::FAILURE
        }
    }
}

/// Starts the node and runs it until interrupted or a fatal runtime error occurs.
async fn run(args: Args) -> Result<(), verity_node::error::NodeError> {
    // clap enforces the flag whenever no subcommand is given, which is the only way here.
    let genesis_path = args.genesis.clone().unwrap_or_default();
    let genesis = GenesisFile::read(&genesis_path)?;
    let committee_count = genesis.committee_count()?;

    if let Some(count) = args.attestation_committee_count {
        check_committee_count(count, committee_count)?;
    }
    check_aggregate_subnets(&args.aggregate_subnet_ids, committee_count)?;
    if !args.aggregate_subnet_ids.is_empty() {
        tracing::warn!(
            "aggregate subnet ids are checked against the genesis committee count and not \
             subscribed; this node subscribes only to its own validators' subnets"
        );
    }

    // The keys directory decides whether this node signs at all: with no directory there is
    // no assignment to read and no key to load, which is a follower.
    let (validator_indices, key_directory) = match &args.validator_keys {
        Some(base) => (
            assigned_validators(&base.join(ASSIGNMENT_FILE_NAME), &args.node_id)?,
            Some(base.join(KEY_SUBDIRECTORY)),
        ),
        None => (Vec::new(), None),
    };

    // A configured key is what lets peers dial this node by the identity in `nodes.yaml`.
    // Without one, a fresh identity per run is fine: nothing upstream depends on this node
    // keeping the same peer id across restarts when it is only ever the dialler.
    let keypair = match &args.node_key {
        Some(path) => read_node_key(path)?,
        None => Keypair::generate_secp256k1(),
    };

    let listen = listen_address(&args);
    let bootnodes = bootnodes(&args)?;

    let mut node = Node::start(NodeConfig {
        genesis,
        data_directory: args.data_dir,
        listen,
        bootnodes,
        network_name: args.network_name,
        keypair,
        validator_indices,
        key_directory,
        is_aggregator: args.is_aggregator,
        checkpoint_sync_url: args.checkpoint_sync_url,
        api_address: args
            .api_port
            .map(|port| SocketAddr::new(args.http_address, port)),
        metrics_address: args
            .metrics_port
            .map(|port| SocketAddr::new(args.http_address, port)),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
    .await?;

    let runtime_error = tokio::select! {
        interrupt = tokio::signal::ctrl_c() => {
            if let Err(error) = interrupt {
                tracing::error!(%error, "cannot listen for an interrupt; stopping");
            }
            tracing::info!("interrupted; shutting down");
            None
        }
        error = node.wait_for_runtime_error() => Some(error),
    };

    node.shutdown().await;
    match runtime_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Starts a beacon node and runs it until interrupted or its network task stops.
async fn run_beacon(args: BeaconArgs) -> Result<(), verity_node::error::NodeError> {
    let spec = NetworkSpec::read(&args.network_config)?;
    let keypair = match &args.node_key {
        Some(path) => read_node_key(path)?,
        None => Keypair::generate_secp256k1(),
    };
    let mut peers = Vec::new();
    for entry in &args.peer {
        peers.push(
            parse_bootnode(entry).map_err(|reason| ConfigError::MalformedBootnode {
                source: "--peer".to_string(),
                entry: entry.clone(),
                reason,
            })?,
        );
    }
    let engine = match (args.execution_endpoint, args.jwt_secret) {
        (Some(endpoint), Some(jwt_secret)) => Some(EngineConfig {
            endpoint,
            jwt_secret,
        }),
        _ => None,
    };
    let validator = args.validator_keys.map(|keys| {
        let mut graffiti = [0u8; 32];
        graffiti[..6].copy_from_slice(b"verity");
        ValidatorConfig {
            slashing_protection: args.slashing_protection.unwrap_or_else(|| {
                let mut path = keys.clone().into_os_string();
                path.push(".protection");
                PathBuf::from(path)
            }),
            keys,
            key_ranges: KeyRanges {
                xmss_leaves: args.xmss_leaves.clone(),
                vrf_slots: args.vrf_slots.clone(),
                first_leaf: args.xmss_first_leaf,
            },
            fee_recipient: args.fee_recipient.unwrap_or_default(),
            graffiti,
            target_gas_limit: args.target_gas_limit,
        }
    });
    if validator
        .as_ref()
        .is_some_and(|validator| validator.fee_recipient == [0; 20])
    {
        tracing::warn!("no --fee-recipient: the fees of proposed payloads are burnt");
    }
    let mut node = BeaconNode::start(BeaconNodeConfig {
        engine,
        validator,
        discovery_port: (!args.disable_discovery).then_some(args.listen_port),
        bootnodes: args.bootnode,
        spec,
        checkpoint_sync_url: args.checkpoint_sync_url,
        data_dir: args.data_dir,
        tcp_port: args.listen_port,
        quic_port: args.listen_port.saturating_add(1),
        enr_address: args.enr_address,
        peers,
        keypair,
    })
    .await?;

    let runtime_error = tokio::select! {
        interrupt = tokio::signal::ctrl_c() => {
            if let Err(error) = interrupt {
                tracing::error!(%error, "cannot listen for an interrupt; stopping");
            }
            tracing::info!("interrupted; shutting down");
            None
        }
        error = node.wait_for_runtime_error() => Some(error),
    };

    node.shutdown().await;
    match runtime_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// The bind address: the port flag when given, the full multiaddr otherwise.
fn listen_address(args: &Args) -> Multiaddr {
    match args.listen_port {
        Some(port) => format!("/ip4/0.0.0.0/udp/{port}/quic-v1")
            .parse()
            .expect("a port number always forms a valid multiaddr"),
        None => args.listen.clone(),
    }
}

/// Every peer to dial at startup: the file's entries first, then the flag's.
fn bootnodes(args: &Args) -> Result<Vec<Multiaddr>, ConfigError> {
    let mut addresses = match &args.bootnodes {
        Some(path) => read_bootnodes(path)?,
        None => Vec::new(),
    };
    for entry in &args.bootnode {
        addresses.push(
            parse_bootnode(entry).map_err(|reason| ConfigError::MalformedBootnode {
                source: "--bootnode".to_string(),
                entry: entry.clone(),
                reason,
            })?,
        );
    }
    Ok(addresses)
}

/// Installs the subscriber. A library never does this — it takes the choice from whoever
/// embeds it — so it happens here, once, before anything can log.
fn init_logging(verbose: bool) {
    let default = if verbose { "debug" } else { "info" };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

/// Says so when the environment makes libp2p's TLS write its session secrets to a file:
/// whoever holds that file can decrypt this node's QUIC traffic. It is a debugging aid, and
/// one left over in a service's environment is otherwise silent.
fn warn_about_key_logging() {
    if let Some(file) = std::env::var_os("SSLKEYLOGFILE") {
        tracing::warn!(
            file = %file.to_string_lossy(),
            "SSLKEYLOGFILE is set: the secrets of every QUIC connection are written to this \
             file; unset it outside debugging"
        );
    }
}

/// Names the reader of req/resp messages: the proved one needs a CPU feature, and without it
/// the node reads with the Rust one and works just the same (`docs/design/snappy-receive.md`).
fn log_reqresp_reader() {
    tracing::info!("req/resp reader: {}", verity_node::reqresp_reader());
}

#[cfg(test)]
mod tests {
    use std::fs;

    use clap::Parser;
    use tempfile::tempdir;

    use super::{Args, GOSSIP_DIGEST, bootnodes, listen_address};

    fn args(extra: &[&str]) -> Args {
        let mut argv = vec!["verity", "--genesis", "genesis.yaml"];
        argv.extend_from_slice(extra);
        Args::try_parse_from(argv).expect("valid arguments")
    }

    #[test]
    fn should_apply_safe_cli_defaults_for_a_follower() {
        let parsed = args(&[]);
        assert_eq!(parsed.data_dir.to_string_lossy(), "verity-data");
        assert_eq!(parsed.network_name, GOSSIP_DIGEST);
        assert_eq!(parsed.node_id, "verity_0");
        assert_eq!(parsed.http_address.to_string(), "0.0.0.0");
        assert!(!parsed.is_aggregator);
        assert!(parsed.validator_keys.is_none());
        assert!(parsed.api_port.is_none());
        assert!(parsed.metrics_port.is_none());
    }

    #[test]
    fn should_let_the_port_flag_override_the_default_listen_multiaddr() {
        let parsed = args(&["--listen-port", "9011"]);
        assert_eq!(
            listen_address(&parsed).to_string(),
            "/ip4/0.0.0.0/udp/9011/quic-v1"
        );

        let parsed = args(&["--listen", "/ip4/127.0.0.1/udp/0/quic-v1"]);
        assert_eq!(
            listen_address(&parsed).to_string(),
            "/ip4/127.0.0.1/udp/0/quic-v1"
        );
    }

    #[test]
    fn should_reject_conflicting_or_incomplete_cli_options() {
        assert!(
            Args::try_parse_from([
                "verity",
                "--genesis",
                "genesis.yaml",
                "--listen",
                "/ip4/127.0.0.1/udp/0/quic-v1",
                "--listen-port",
                "9011",
            ])
            .is_err()
        );
        assert!(
            Args::try_parse_from([
                "verity",
                "--genesis",
                "genesis.yaml",
                "--aggregate-subnet-ids",
                "0",
            ])
            .is_err()
        );
    }

    #[test]
    fn should_append_flag_bootnodes_after_file_bootnodes() {
        let directory = tempdir().expect("temporary directory");
        let file = directory.path().join("nodes.yaml");
        fs::write(&file, "- /ip4/127.0.0.1/udp/9001/quic-v1\n").expect("nodes file");
        let parsed = args(&[
            "--bootnodes",
            file.to_str().expect("utf8 path"),
            "--bootnode",
            "/ip4/127.0.0.2/udp/9002/quic-v1",
        ]);

        let addresses = bootnodes(&parsed).expect("valid bootnodes");
        assert_eq!(addresses.len(), 2);
        assert!(addresses[0].to_string().contains("127.0.0.1"));
        assert!(addresses[1].to_string().contains("127.0.0.2"));
    }

    #[test]
    fn should_name_the_flag_when_a_bootnode_argument_is_invalid() {
        let parsed = args(&["--bootnode", "not-an-address"]);
        let error = bootnodes(&parsed).expect_err("invalid bootnode");
        assert!(error.to_string().contains("--bootnode"));
        assert!(error.to_string().contains("not-an-address"));
    }
}
