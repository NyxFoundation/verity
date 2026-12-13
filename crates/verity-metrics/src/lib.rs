//! The node's Prometheus metrics.
//!
//! The names are those of the beacon-metrics convention every beacon node exposes
//! (`beacon_head_slot`, `beacon_finalized_epoch`, `libp2p_peers`, …), so an existing
//! dashboard reads this node too. Only what the node can state today is registered; the
//! rest of that convention is not here yet.

use prometheus::{Encoder, IntCounter, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};

/// The node's metrics and the registry they live in.
#[derive(Clone)]
pub struct Metrics {
    registry: Registry,
    /// The wall clock's slot.
    pub slot: IntGauge,
    pub head_slot: IntGauge,
    pub current_justified_epoch: IntGauge,
    pub finalized_epoch: IntGauge,
    pub peers: IntGauge,
    /// 1 while the node fetches a chain from a peer.
    pub syncing: IntGauge,
    pub blocks_imported: IntCounter,
    pub payloads_imported: IntCounter,
    pub blocks_proposed: IntCounter,
    pub attestations_made: IntCounter,
    /// Gossip messages by `topic` and `verdict` (accept, ignore, reject).
    pub gossip: IntCounterVec,
    /// Req/resp exchanges by `protocol`, `direction` (in, out) and `result` (ok, failed).
    pub rpc: IntCounterVec,
    /// Gossip blocks imported, and the microseconds they took by stage.
    pub blocks_timed: IntCounter,
    pub block_validate_micros: IntCounter,
    pub block_transition_micros: IntCounter,
    pub block_xmss_micros: IntCounter,
    pub block_xmss_verifications: IntCounter,
    pub block_arrival_ms: IntCounter,
    pub xmss_verifications: IntCounter,
    pub xmss_micros: IntCounter,
}

fn counter_vec(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
) -> Result<IntCounterVec, prometheus::Error> {
    let counter = IntCounterVec::new(Opts::new(name, help), labels)?;
    registry.register(Box::new(counter.clone()))?;
    Ok(counter)
}

/// Raise the child of `counter` with these label values to `total`.
pub fn raise_labelled(counter: &IntCounterVec, labels: &[&str], total: u64) {
    if let Ok(child) = counter.get_metric_with_label_values(labels) {
        raise(&child, total);
    }
}

fn gauge(registry: &Registry, name: &str, help: &str) -> Result<IntGauge, prometheus::Error> {
    let gauge = IntGauge::new(name, help)?;
    registry.register(Box::new(gauge.clone()))?;
    Ok(gauge)
}

fn counter(registry: &Registry, name: &str, help: &str) -> Result<IntCounter, prometheus::Error> {
    let counter = IntCounter::new(name, help)?;
    registry.register(Box::new(counter.clone()))?;
    Ok(counter)
}

/// Raise `counter` to `total`. A total that fell (the node restarted) leaves it alone.
pub fn raise(counter: &IntCounter, total: u64) {
    counter.inc_by(total.saturating_sub(counter.get()));
}

impl Metrics {
    pub fn new() -> Result<Self, prometheus::Error> {
        let registry = Registry::new();
        let r = &registry;
        Ok(Self {
            slot: gauge(r, "beacon_slot", "Latest slot of the wall clock")?,
            head_slot: gauge(
                r,
                "beacon_head_slot",
                "Slot of the head block of the beacon chain",
            )?,
            current_justified_epoch: gauge(
                r,
                "beacon_current_justified_epoch",
                "Current justified epoch",
            )?,
            finalized_epoch: gauge(r, "beacon_finalized_epoch", "Current finalized epoch")?,
            peers: gauge(r, "libp2p_peers", "Number of connected libp2p peers")?,
            syncing: gauge(
                r,
                "verity_syncing",
                "1 while the node fetches a chain from a peer",
            )?,
            blocks_imported: counter(
                r,
                "verity_blocks_imported_total",
                "Blocks fork choice accepted",
            )?,
            payloads_imported: counter(
                r,
                "verity_payloads_imported_total",
                "Execution payloads the engine validated and fork choice accepted",
            )?,
            blocks_proposed: counter(
                r,
                "verity_blocks_proposed_total",
                "Blocks this node proposed",
            )?,
            attestations_made: counter(
                r,
                "verity_attestations_made_total",
                "Attestations this node made",
            )?,
            gossip: counter_vec(
                r,
                "verity_gossip_messages_total",
                "Gossip messages by topic and verdict",
                &["topic", "verdict"],
            )?,
            rpc: counter_vec(
                r,
                "verity_rpc_total",
                "Req/resp exchanges by protocol, direction and result",
                &["protocol", "direction", "result"],
            )?,
            blocks_timed: counter(
                r,
                "verity_gossip_blocks_timed_total",
                "Gossip blocks imported and timed",
            )?,
            block_validate_micros: counter(
                r,
                "verity_gossip_block_validate_micros_total",
                "Microseconds in the gossip rules of imported gossip blocks",
            )?,
            block_transition_micros: counter(
                r,
                "verity_gossip_block_transition_micros_total",
                "Microseconds in on_block and the attestations of imported gossip blocks",
            )?,
            block_xmss_micros: counter(
                r,
                "verity_gossip_block_xmss_micros_total",
                "Microseconds of XMSS verification within both stages of gossip blocks",
            )?,
            block_xmss_verifications: counter(
                r,
                "verity_gossip_block_xmss_verifications_total",
                "XMSS verifications made for imported gossip blocks",
            )?,
            block_arrival_ms: counter(
                r,
                "verity_gossip_block_arrival_ms_total",
                "Milliseconds from slot start to the arrival of imported gossip blocks",
            )?,
            xmss_verifications: counter(
                r,
                "verity_xmss_verifications_total",
                "XMSS verifications made",
            )?,
            xmss_micros: counter(
                r,
                "verity_xmss_verify_micros_total",
                "Microseconds of XMSS verification",
            )?,
            registry,
        })
    }

    /// The metrics in the Prometheus text format.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = Vec::new();
        if TextEncoder::new()
            .encode(&self.registry.gather(), &mut out)
            .is_err()
        {
            return String::new();
        }
        String::from_utf8(out).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_metrics_render_under_their_names() {
        let metrics = Metrics::new().expect("metrics");
        metrics.head_slot.set(42);
        raise(&metrics.blocks_imported, 7);
        raise(&metrics.blocks_imported, 5);
        let text = metrics.render();
        assert!(text.contains("beacon_head_slot 42"));
        assert!(text.contains("verity_blocks_imported_total 7"));
        assert!(text.contains("libp2p_peers 0"));
    }
}
