//! The node's HTTP surface.
//!
//! A few routes of the Beacon API, enough to ask a node where it stands, and `/metrics`.
//! The rest of the Beacon API is not served: an unknown route is a 404, never a made-up
//! answer.
//!
//! Every answer comes from the [`Snapshot`] the node last published. There is no query into
//! the node's task and nothing here can block it.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use verity_metrics::Metrics;

/// What the node says of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub current_slot: u64,
    pub head_slot: u64,
    pub head_root: [u8; 32],
    pub justified_epoch: u64,
    pub justified_root: [u8; 32],
    pub finalized_epoch: u64,
    pub finalized_root: [u8; 32],
    pub peers: u64,
    pub syncing: bool,
    /// The addresses the node listens on, each ending in `/p2p/<peer id>`.
    pub p2p_addresses: Vec<String>,
    pub enr: Option<String>,
    /// Each peer's address and whether it dialed this node.
    pub peer_list: Vec<(String, bool)>,
    pub genesis_time: u64,
    pub genesis_validators_root: [u8; 32],
    pub genesis_state_root: [u8; 32],
    pub genesis_fork_version: [u8; 4],
    pub fork_digest: [u8; 4],
}

/// Where the handlers read the snapshot from.
pub type SnapshotSource = Arc<dyn Fn() -> Snapshot + Send + Sync>;

#[derive(Clone)]
struct Api {
    snapshot: SnapshotSource,
    metrics: Metrics,
    version: &'static str,
}

fn root(bytes: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(bytes))
}

async fn health(State(api): State<Api>) -> StatusCode {
    // 206: syncing, as the Beacon API says.
    if (api.snapshot)().syncing {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    }
}

async fn node_version(State(api): State<Api>) -> Json<Value> {
    Json(json!({"data": {"version": api.version}}))
}

async fn syncing(State(api): State<Api>) -> Json<Value> {
    let snapshot = (api.snapshot)();
    Json(json!({"data": {
        "head_slot": snapshot.head_slot.to_string(),
        "sync_distance": snapshot.current_slot.saturating_sub(snapshot.head_slot).to_string(),
        "is_syncing": snapshot.syncing,
    }}))
}

async fn peer_count(State(api): State<Api>) -> Json<Value> {
    Json(json!({"data": {"connected": (api.snapshot)().peers.to_string()}}))
}

fn peer_id_of(address: &str) -> &str {
    address.rsplit_once("/p2p/").map_or("", |(_, peer)| peer)
}

async fn identity(State(api): State<Api>) -> Json<Value> {
    let snapshot = (api.snapshot)();
    let peer_id = snapshot
        .p2p_addresses
        .first()
        .map_or("", |address| peer_id_of(address));
    // `fork_digest` is not a field of the Beacon API's identity; it is what the node's
    // `eth2` ENR field and its Status carry.
    Json(json!({"data": {
        "peer_id": peer_id,
        "enr": snapshot.enr.clone().unwrap_or_default(),
        "p2p_addresses": snapshot.p2p_addresses,
        "fork_digest": format!("0x{}", hex::encode(snapshot.fork_digest)),
    }}))
}

async fn peers(State(api): State<Api>) -> Json<Value> {
    let snapshot = (api.snapshot)();
    let data: Vec<Value> = snapshot
        .peer_list
        .iter()
        .map(|(address, inbound)| {
            json!({
                "peer_id": peer_id_of(address),
                "last_seen_p2p_address": address,
                "state": "connected",
                "direction": if *inbound { "inbound" } else { "outbound" },
            })
        })
        .collect();
    Json(json!({"data": data, "meta": {"count": snapshot.peer_list.len()}}))
}

async fn genesis(State(api): State<Api>) -> Json<Value> {
    let snapshot = (api.snapshot)();
    Json(json!({"data": {
        "genesis_time": snapshot.genesis_time.to_string(),
        "genesis_validators_root": root(&snapshot.genesis_validators_root),
        "genesis_fork_version": format!("0x{}", hex::encode(snapshot.genesis_fork_version)),
    }}))
}

async fn state_root(
    State(api): State<Api>,
    Path(state_id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    // Only the genesis state's root is kept where this surface can read it.
    if state_id != "genesis" {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(
        json!({"data": {"root": root(&(api.snapshot)().genesis_state_root)}}),
    ))
}

async fn head_root(
    State(api): State<Api>,
    Path(block_id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    let snapshot = (api.snapshot)();
    let bytes = match block_id.as_str() {
        "head" => snapshot.head_root,
        "finalized" => snapshot.finalized_root,
        "justified" => snapshot.justified_root,
        // Any other block id needs the block index, which this surface does not read.
        _ => return Err(StatusCode::NOT_FOUND),
    };
    Ok(Json(json!({"data": {"root": root(&bytes)}})))
}

async fn finality_checkpoints(
    State(api): State<Api>,
    Path(state_id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    if state_id != "head" {
        return Err(StatusCode::NOT_FOUND);
    }
    let snapshot = (api.snapshot)();
    // The store's checkpoints. The state's previous justified checkpoint is not in the
    // snapshot and is left out rather than guessed.
    Ok(Json(json!({"data": {
        "current_justified": {"epoch": snapshot.justified_epoch.to_string(), "root": root(&snapshot.justified_root)},
        "finalized": {"epoch": snapshot.finalized_epoch.to_string(), "root": root(&snapshot.finalized_root)},
    }})))
}

async fn metrics(State(api): State<Api>) -> String {
    api.metrics.render()
}

/// The API's routes, with `/metrics`.
pub fn api_router(snapshot: SnapshotSource, metrics: Metrics, version: &'static str) -> Router {
    Router::new()
        .route("/eth/v1/node/health", get(health))
        .route("/eth/v1/node/version", get(node_version))
        .route("/eth/v1/node/syncing", get(syncing))
        .route("/eth/v1/node/peer_count", get(peer_count))
        .route("/eth/v1/node/identity", get(identity))
        .route("/eth/v1/node/peers", get(peers))
        .route("/eth/v1/beacon/genesis", get(genesis))
        .route("/eth/v1/beacon/states/{state_id}/root", get(state_root))
        .route("/eth/v1/beacon/blocks/{block_id}/root", get(head_root))
        .route(
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            get(finality_checkpoints),
        )
        .route("/metrics", get(self::metrics))
        .with_state(Api {
            snapshot,
            metrics,
            version,
        })
}

/// `/metrics` alone, for the port Prometheus is pointed at.
pub fn metrics_router(metrics: Metrics) -> Router {
    Router::new()
        .route("/metrics", get(self::metrics))
        .with_state(Api {
            snapshot: Arc::new(Snapshot::default),
            metrics,
            version: "",
        })
}

/// Bind `address`. Binding is its own step so that a port in use fails the node before it
/// starts anything else.
pub async fn bind(address: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(address).await
}

/// Serve `router` on `listener` until the task is dropped.
pub async fn serve(listener: TcpListener, router: Router) -> std::io::Result<()> {
    axum::serve(listener, router).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn get_text(address: SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let request = format!("GET {path} HTTP/1.1\r\nhost: node\r\nconnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
    }

    #[tokio::test]
    async fn the_routes_answer_from_the_snapshot() {
        let metrics = Metrics::new().expect("metrics");
        metrics.head_slot.set(9);
        let snapshot = Snapshot {
            current_slot: 12,
            head_slot: 9,
            head_root: [0xab; 32],
            finalized_epoch: 1,
            syncing: true,
            peers: 3,
            p2p_addresses: vec!["/ip4/127.0.0.1/tcp/9000/p2p/16Uself".to_string()],
            enr: Some("enr:abc".to_string()),
            peer_list: vec![("/ip4/127.0.0.1/tcp/9001/p2p/16Uother".to_string(), true)],
            genesis_time: 77,
            genesis_validators_root: [0xcd; 32],
            genesis_state_root: [0xef; 32],
            fork_digest: [1, 2, 3, 4],
            ..Snapshot::default()
        };
        let source: SnapshotSource = Arc::new(move || snapshot.clone());
        let listener = bind("127.0.0.1:0".parse().expect("address"))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(serve(listener, api_router(source, metrics, "verity/test")));

        assert!(
            get_text(address, "/eth/v1/node/health")
                .await
                .starts_with("HTTP/1.1 206")
        );
        let syncing = get_text(address, "/eth/v1/node/syncing").await;
        assert!(
            syncing.contains(r#""head_slot":"9""#) && syncing.contains(r#""sync_distance":"3""#)
        );
        assert!(
            get_text(address, "/eth/v1/beacon/blocks/head/root")
                .await
                .contains(&"ab".repeat(32))
        );
        assert!(
            get_text(address, "/eth/v1/beacon/blocks/12/root")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let checkpoints =
            get_text(address, "/eth/v1/beacon/states/head/finality_checkpoints").await;
        assert!(checkpoints.contains(r#""finalized":{"epoch":"1""#));
        assert!(
            get_text(address, "/eth/v1/node/peer_count")
                .await
                .contains(r#""connected":"3""#)
        );
        assert!(
            get_text(address, "/metrics")
                .await
                .contains("beacon_head_slot 9")
        );
        let genesis = get_text(address, "/eth/v1/beacon/genesis").await;
        assert!(genesis.contains(r#""genesis_time":"77""#) && genesis.contains(&"cd".repeat(32)));
        assert!(
            get_text(address, "/eth/v1/beacon/states/genesis/root")
                .await
                .contains(&"ef".repeat(32))
        );
        let identity = get_text(address, "/eth/v1/node/identity").await;
        assert!(identity.contains(r#""peer_id":"16Uself""#) && identity.contains("enr:abc"));
        assert!(identity.contains(r#""fork_digest":"0x01020304""#));
        let peers = get_text(address, "/eth/v1/node/peers").await;
        assert!(peers.contains(r#""peer_id":"16Uother""#) && peers.contains(r#""inbound""#));
        assert!(
            get_text(address, "/eth/v1/beacon/states/head/root")
                .await
                .starts_with("HTTP/1.1 404")
        );
    }
}
