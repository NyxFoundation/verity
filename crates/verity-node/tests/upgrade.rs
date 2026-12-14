//! A network of this client alone that starts in Heze and upgrades to PQ as it runs.
//!
//! Two validating nodes start from a Heze genesis with `PQ_FORK_EPOCH` a few epochs ahead.
//! They must finalize before the upgrade, signing with BLS, and go on finalizing after it,
//! signing with XMSS, under the new fork digest. A third node, without validators, follows
//! them, is stopped before the upgrade and is started again after it on the store it left:
//! it must fetch the blocks of both forks and agree.
//!
//! Needs the minimal preset (`--features minimal`); slots are shortened so the run takes
//! about four minutes. It is ignored by default; run it in release mode:
//! `cargo test -p verity-node --features minimal --release --test upgrade -- --ignored`.

#![cfg(feature = "minimal")]

use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use verity_chain::fork_choice::boundary::ForkChoiceKind;
use verity_db::{MemoryBackend, RocksBackend, StorageBackend};
use verity_node::{EngineChoice, Node, NodeOptions, NodeStatus, now_ms, testnet};
use verity_p2p::{boundary::NetworkKind, config::NetworkConfig};
use verity_types::{Config, preset::SLOTS_PER_EPOCH, ssz::ByteVector};

const VALIDATORS: u64 = 16;
const NODES: u64 = 2;
const SLOT_DURATION_MS: u64 = 2000;
const PQ_FORK_EPOCH: u64 = 5;

fn options(config: &Config, node: u64, bootnodes: Vec<String>) -> NodeOptions {
    let keys = (0..VALIDATORS)
        .filter(|index| index % NODES == node)
        .map(|index| {
            testnet::key_file(&[7; 32], index, 2048, 4095)
                .grow()
                .expect("keys")
        })
        .collect();
    let mut network_config = NetworkConfig::local([node as u8 + 1; 32], [0; 4]);
    network_config.bootnodes = bootnodes;
    NodeOptions {
        config: config.clone(),
        fork_choice: ForkChoiceKind::Rust,
        network: NetworkKind::Rust,
        network_config,
        engine: EngineChoice::Dev,
        keys,
        fee_recipient: ByteVector([0x11; 20]),
        target_gas_limit: 30_000_000,
        interop_fork_digest: None,
    }
}

fn spawn<B: StorageBackend + Send + 'static>(
    options: NodeOptions,
    backend: B,
    genesis: &[u8],
    stop: Arc<AtomicBool>,
) -> (Arc<Mutex<NodeStatus>>, thread::JoinHandle<()>) {
    let mut node = Node::open(options, backend, genesis, now_ms()).expect("node");
    let status = node.status_handle();
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) && !node.is_closed() {
            node.step(now_ms());
        }
        node.shutdown();
    });
    (status, handle)
}

fn read(status: &Arc<Mutex<NodeStatus>>) -> NodeStatus {
    status.lock().expect("status").clone()
}

fn follower(config: &Config, address: &str) -> NodeOptions {
    let mut options = options(config, 0, vec![address.to_owned()]);
    options.keys = Vec::new();
    options.network_config.secret_key = [9; 32];
    options
}

fn open_store(path: &Path) -> RocksBackend {
    RocksBackend::open(path).expect("a store")
}

#[test]
#[ignore = "runs on the wall clock for about four minutes; run in release with --ignored"]
fn a_network_crosses_the_upgrade() {
    // `VERITY_LOG=debug` shows what the nodes say.
    if let Ok(filter) = std::env::var("VERITY_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_test_writer()
            .try_init();
    }
    let seconds = std::env::var("VERITY_TEST_SECONDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(420);
    let mut config = testnet::all_forks_at_genesis(Config::minimal());
    config.pq_fork_epoch = PQ_FORK_EPOCH;
    config.slot_duration_ms = SLOT_DURATION_MS;
    let fork_slot = PQ_FORK_EPOCH * SLOTS_PER_EPOCH;

    let started = Instant::now();
    let all_keys: Vec<_> = (0..VALIDATORS)
        .map(|index| {
            testnet::key_file(&[7; 32], index, 2048, 4095)
                .grow()
                .expect("keys")
        })
        .collect();
    let genesis_time = now_ms() / 1000 + 20;
    let genesis = testnet::genesis_state(&config, genesis_time, &all_keys).expect("genesis");
    drop(all_keys);

    let stop = Arc::new(AtomicBool::new(false));
    let (first, first_thread) = spawn(
        options(&config, 0, Vec::new()),
        MemoryBackend::new(),
        &genesis,
        stop.clone(),
    );
    let address = loop {
        if let Some(address) = read(&first)
            .listening
            .iter()
            .find(|a| a.contains("quic"))
            .cloned()
        {
            break address;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the first node never listened"
        );
        thread::sleep(Duration::from_millis(50));
    };
    let (second, second_thread) = spawn(
        options(&config, 1, vec![address.clone()]),
        MemoryBackend::new(),
        &genesis,
        stop.clone(),
    );
    // The follower keeps its chain on disk, to be started on it again.
    let datadir = tempfile::tempdir().expect("a directory");
    let follower_stop = Arc::new(AtomicBool::new(false));
    let (third, third_thread) = spawn(
        follower(&config, &address),
        open_store(datadir.path()),
        &genesis,
        follower_stop.clone(),
    );
    assert!(
        now_ms() / 1000 < genesis_time,
        "the nodes were not up before genesis"
    );
    let heze_digest = read(&first).fork_digest;

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut last_slot = u64::MAX;
    let mut wait_for = |what: &str, done: &dyn Fn(&NodeStatus, &NodeStatus) -> bool| loop {
        let (a, b) = (read(&first), read(&second));
        if a.current_slot != last_slot {
            last_slot = a.current_slot;
            println!(
                "slot {} | a: head {} justified {} finalized {} peers {} | b: head {} justified {} finalized {} peers {}",
                a.current_slot,
                a.head_slot,
                a.justified_epoch,
                a.finalized_epoch,
                a.peers,
                b.head_slot,
                b.justified_epoch,
                b.finalized_epoch,
                b.peers
            );
        }
        if done(&a, &b) {
            break (a, b);
        }
        assert!(Instant::now() < deadline, "{what}: {a:?} / {b:?}");
        thread::sleep(Duration::from_millis(200));
    };

    // Before the upgrade: the chain finalizes in Heze, and the follower follows.
    let (a, b) = wait_for("no finality before the upgrade", &|a, b| {
        a.finalized_epoch >= 2 && a.finalized_epoch == b.finalized_epoch
    });
    assert!(
        a.current_slot < fork_slot,
        "finality came only at slot {}, past the upgrade",
        a.current_slot
    );
    assert_eq!(a.finalized_root, b.finalized_root);
    assert_eq!(a.fork_digest, heze_digest);
    assert!(a.blocks_proposed > 0 && b.blocks_proposed > 0);
    assert!(a.payloads_imported > 0 && b.payloads_imported > 0);
    let c = read(&third);
    assert!(
        c.blocks_imported > 0 && c.head_slot + 4 >= a.head_slot,
        "the follower followed before the upgrade: {c:?}"
    );

    // Stop the follower while the chain is still Heze's.
    follower_stop.store(true, Ordering::Relaxed);
    third_thread.join().expect("follower");
    let stopped = read(&third);
    let stopped_at = read(&first).current_slot;
    println!(
        "follower stopped at slot {stopped_at}: head {} finalized {}",
        stopped.head_slot, stopped.finalized_epoch
    );
    assert!(stopped_at < fork_slot, "the follower was stopped too late");

    // After the upgrade: a checkpoint of PQ is finalized, under another fork digest.
    let (a, b) = wait_for("no finality after the upgrade", &|a, b| {
        a.finalized_epoch > PQ_FORK_EPOCH && a.finalized_epoch == b.finalized_epoch
    });
    assert_eq!(a.finalized_root, b.finalized_root);
    assert_ne!(a.fork_digest, heze_digest, "the fork digest changed");
    assert_eq!(a.fork_digest, b.fork_digest);

    // The follower starts again on its store: its head is Heze's, the network is PQ's.
    let follower_stop = Arc::new(AtomicBool::new(false));
    let (third, third_thread) = spawn(
        follower(&config, &address),
        open_store(datadir.path()),
        &genesis,
        follower_stop.clone(),
    );
    let before = read(&third);
    println!(
        "follower restarted at slot {}: head {} finalized {}",
        read(&first).current_slot,
        before.head_slot,
        before.finalized_epoch
    );
    assert!(before.head_slot < fork_slot);
    let (a, _) = wait_for("the follower did not catch up", &|a, _| {
        let c = read(&third);
        if std::env::var("VERITY_LOG").is_ok() {
            println!(
                "c: head {} finalized {} peers {} syncing {} blocks {}",
                c.head_slot, c.finalized_epoch, c.peers, c.syncing, c.blocks_imported
            );
        }
        c.finalized_epoch > PQ_FORK_EPOCH
            && c.finalized_root == a.finalized_root
            && c.head_root == a.head_root
    });
    let c = read(&third);
    println!(
        "follower: head {} finalized {} blocks {} payloads {}",
        c.head_slot, c.finalized_epoch, c.blocks_imported, c.payloads_imported
    );
    assert_eq!(c.fork_digest, a.fork_digest);

    stop.store(true, Ordering::Relaxed);
    follower_stop.store(true, Ordering::Relaxed);
    first_thread.join().expect("first node");
    second_thread.join().expect("second node");
    third_thread.join().expect("follower");
}
