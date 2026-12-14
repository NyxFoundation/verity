//! A network of this client alone: nodes with validators, joined over the loopback
//! interface through the real network, on the wall clock. It must finalize, and the nodes
//! must agree on what they finalized; a node that joins late must fetch the chain and agree
//! too. That node then loses four gossip blocks: the next block's parent is unknown, and it
//! must fetch them by BeaconBlocksByRoot and BeaconBlocksByHead, their payloads by
//! ExecutionPayloadEnvelopesByRoot, and stay at the head.
//!
//! Needs the minimal preset (`--features minimal`); slots are shortened so the run takes
//! about two minutes. It is ignored by default; run it in release mode, where the node keeps
//! up with the slots:
//! `cargo test -p verity-node --features minimal --release --test local_network -- --ignored`.

#![cfg(feature = "minimal")]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use verity_chain::fork_choice::boundary::ForkChoiceKind;
use verity_db::MemoryBackend;
use verity_node::{EngineChoice, Node, NodeOptions, NodeStatus, now_ms, testnet};
use verity_p2p::{boundary::NetworkKind, config::NetworkConfig};
use verity_types::{Config, ssz::ByteVector};

const VALIDATORS: u64 = 16;
const NODES: u64 = 2;
const SLOT_DURATION_MS: u64 = 2000;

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

type Spawned = (
    Arc<Mutex<NodeStatus>>,
    thread::JoinHandle<()>,
    Arc<std::sync::atomic::AtomicU64>,
);

fn spawn(options: NodeOptions, genesis: Vec<u8>, stop: Arc<AtomicBool>) -> Spawned {
    spawn_with(options, genesis, stop, |_| {})
}

fn spawn_with(
    options: NodeOptions,
    genesis: Vec<u8>,
    stop: Arc<AtomicBool>,
    prepare: impl FnOnce(&mut Node<MemoryBackend>),
) -> Spawned {
    let mut node = Node::open(options, MemoryBackend::new(), &genesis, now_ms()).expect("node");
    prepare(&mut node);
    let status = node.status_handle();
    let loss = node.gossip_block_loss();
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) && !node.is_closed() {
            node.step(now_ms());
        }
    });
    (status, handle, loss)
}

fn read(status: &Arc<Mutex<NodeStatus>>) -> NodeStatus {
    status.lock().expect("status").clone()
}

#[test]
#[ignore = "runs on the wall clock for about two minutes; run in release with --ignored"]
fn a_local_network_finalizes() {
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
        .unwrap_or(300);
    let mut config = testnet::all_forks_at_genesis(Config::minimal());
    config.slot_duration_ms = SLOT_DURATION_MS;

    let started = Instant::now();
    let all_keys: Vec<_> = (0..VALIDATORS)
        .map(|index| {
            testnet::key_file(&[7; 32], index, 2048, 4095)
                .grow()
                .expect("keys")
        })
        .collect();
    println!(
        "keys for {VALIDATORS} validators in {:?}",
        started.elapsed()
    );
    let genesis_time = now_ms() / 1000 + 20;
    let genesis = testnet::genesis_state(&config, genesis_time, &all_keys).expect("genesis");
    drop(all_keys);

    let stop = Arc::new(AtomicBool::new(false));
    let (first, first_thread, _) = spawn(
        options(&config, 0, Vec::new()),
        genesis.clone(),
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
    let (second, second_thread, _) = spawn(
        options(&config, 1, vec![address.clone()]),
        genesis.clone(),
        stop.clone(),
    );
    assert!(
        now_ms() / 1000 < genesis_time,
        "the nodes were not up before genesis"
    );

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

    // The two validating nodes finalize, and agree.
    let (a, b) = wait_for("no finality", &|a, b| {
        a.finalized_epoch >= 2 && a.finalized_epoch == b.finalized_epoch
    });
    assert_eq!(
        a.finalized_root, b.finalized_root,
        "the nodes finalized different blocks"
    );
    assert!(
        a.blocks_proposed > 0 && b.blocks_proposed > 0,
        "both nodes proposed"
    );
    assert!(
        a.payloads_imported > 0 && b.payloads_imported > 0,
        "payloads were imported"
    );

    // A node without validators joins late, from genesis: it fetches the chain by range and
    // then follows gossip. Its range batches may hold 64 KiB only: a batch of 128 slots
    // outgrows that, and is asked again with fewer slots until it fits.
    let mut late = options(&config, 0, vec![address]);
    late.keys = Vec::new();
    late.network_config.secret_key = [9; 32];
    let (third, third_thread, third_loss) = spawn_with(late, genesis, stop.clone(), |node| {
        node.set_sync_batch_bytes(64 * 1024);
    });
    let (a, _) = wait_for("the late node did not catch up", &|a, _| {
        let c = read(&third);
        if std::env::var("VERITY_LOG").is_ok() {
            println!(
                "c: head {} finalized {} peers {} syncing {} blocks {}",
                c.head_slot, c.finalized_epoch, c.peers, c.syncing, c.blocks_imported
            );
        }
        c.finalized_epoch >= 3 && c.finalized_root == a.finalized_root && c.head_root == a.head_root
    });
    let c = read(&third);
    println!(
        "late node: head {} finalized {} blocks {} payloads {}",
        c.head_slot, c.finalized_epoch, c.blocks_imported, c.payloads_imported
    );
    assert!(
        c.blocks_imported >= a.head_slot / 2,
        "the late node imported the chain"
    );
    println!(
        "late node: range batches halved {}",
        c.counters.range_batches_halved
    );
    assert!(
        c.counters.range_batches_halved > 0,
        "a batch outgrew its byte limit and was asked again"
    );
    assert_eq!(
        c.blocks_proposed + c.attestations_made,
        0,
        "the late node has no validators"
    );

    // The late node loses the next four gossip blocks. The block after them has a parent it
    // lacks, a short way past its head: it fetches the parent by root, the blocks before it
    // by head, and their payloads by root.
    const BY_ROOT: usize = 6;
    const ENVELOPES_BY_ROOT: usize = 8;
    const BY_HEAD: usize = 9;
    const OUT_OK: usize = 3;
    let lost_from = c.head_slot;
    third_loss.store(4, Ordering::Relaxed);
    let (a, _) = wait_for("the late node did not fetch the lost blocks", &|a, _| {
        let c = read(&third);
        c.counters.rpc[BY_ROOT][OUT_OK] > 0
            && c.counters.rpc[BY_HEAD][OUT_OK] > 0
            && c.head_slot > lost_from + 3
            && c.head_root == a.head_root
    });
    let c = read(&third);
    println!(
        "late node after losing four blocks: head {} (network {}), by root {:?}, by head {:?}, payloads by root {:?}",
        c.head_slot,
        a.head_slot,
        c.counters.rpc[BY_ROOT],
        c.counters.rpc[BY_HEAD],
        c.counters.rpc[ENVELOPES_BY_ROOT]
    );
    assert!(c.counters.rpc[ENVELOPES_BY_ROOT][OUT_OK] > 0);
    // The other nodes answered them.
    let served = |status: &NodeStatus, protocol: usize| status.counters.rpc[protocol][1];
    assert!(served(&a, BY_ROOT) + served(&read(&second), BY_ROOT) > 0);
    assert!(served(&a, BY_HEAD) + served(&read(&second), BY_HEAD) > 0);

    stop.store(true, Ordering::Relaxed);
    first_thread.join().expect("first node");
    second_thread.join().expect("second node");
    third_thread.join().expect("third node");
}
