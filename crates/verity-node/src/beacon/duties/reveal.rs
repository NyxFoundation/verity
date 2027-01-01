//! Revealing a self-built payload: when, and in what order, once its block is out.

use std::sync::Arc;
use std::time::Duration;

use libssz::SszEncode;
use tokio::time::Instant;
use verity_chain::beacon::das;
use verity_chain::beacon::fork_choice::PAYLOAD_DUE_BPS;
use verity_chain::beacon::gossip::SEEN;
use verity_crypto::kzg::Kzg;
use verity_p2p::beacon::{BeaconHandle, GossipKind, GossipTopic};
use verity_types::beacon::{
    DataColumnSidecar, KzgProof, NUMBER_OF_COLUMNS, SignedExecutionPayloadEnvelope,
};
use verity_types::{Bytes32, Slot};

use super::super::chain::{ChainHandle, Clock, Gossip, SeenEnvelope};
use super::super::config::ForkDigests;

/// How long after its block the payload is revealed, when the slot leaves the time.
///
/// A node that has the envelope before it has imported the block may keep it to itself:
/// Lighthouse does. Behind two nodes that send 50 Mbit/s a block of 2.3 MB was there after
/// 1.3 s, and an import took up to 0.4 s (`docs/design/gloas-interop.md`, decision 22).
const AFTER_BLOCK: Duration = Duration::from_secs(2);

/// A self-built payload whose block has just been published, and what revealing it takes.
pub struct Reveal {
    pub clock: Clock,
    pub chain: ChainHandle,
    pub network: BeaconHandle,
    pub fork_digests: ForkDigests,
    pub kzg: Arc<Kzg>,
    pub slot: Slot,
    pub block_root: Bytes32,
    pub envelope: SignedExecutionPayloadEnvelope,
    pub blobs: Vec<Vec<u8>>,
    /// The proofs of the blobs' cells, blob after blob.
    pub cell_proofs: Vec<KzgProof>,
}

impl Reveal {
    /// Reveals the payload, and then hands it to this node's own chain task.
    pub async fn run(self) {
        if let Err(reason) = self.reveal().await {
            tracing::error!(slot = self.slot.0, reason, "payload not revealed");
        }
    }

    /// How long the payload waits behind its block. It has until it is due to get around, or
    /// else until the next proposer chooses what to build on, and keeps at least half of that:
    /// the later the block, the shorter the wait.
    fn wait(&self) -> Duration {
        let until_due = self.clock.until(self.slot, PAYLOAD_DUE_BPS);
        let left = if until_due.is_zero() {
            self.clock.until(Slot(self.slot.0 + 1), 0)
        } else {
            until_due
        };
        AFTER_BLOCK.min(left / 2)
    }

    /// Published before this node has checked its own columns, unlike the block: the check
    /// costs seconds for a full block's blobs, and what it could find — an engine whose
    /// proofs do not match its own blobs — every other node finds too, and leaves the
    /// payload out as if it had never been revealed.
    async fn reveal(&self) -> Result<(), String> {
        let at = Instant::now() + self.wait();
        let sidecars = self.sidecars().await?;
        tokio::time::sleep_until(at).await;
        // The envelope first: it is due before the columns are, and is far smaller.
        let envelope = SeenEnvelope::now(self.envelope.clone());
        let topic = self.topic(GossipKind::ExecutionPayload);
        if let Err(error) = self.network.publish(topic, self.envelope.to_ssz()).await {
            tracing::warn!(slot = self.slot.0, %error, "payload envelope not published");
        }
        self.publish_columns(&sidecars).await;
        self.import(sidecars, envelope).await
    }

    fn topic(&self, kind: GossipKind) -> GossipTopic {
        GossipTopic::new(kind, self.fork_digests.at(self.slot))
    }

    /// The data columns of the payload's blobs, one sidecar each.
    async fn sidecars(&self) -> Result<Vec<DataColumnSidecar>, String> {
        let columns = NUMBER_OF_COLUMNS as usize;
        if self.cell_proofs.len() != self.blobs.len() * columns {
            return Err("the engine's blobs bundle does not hold a proof per cell".to_string());
        }
        if self.blobs.is_empty() {
            return Ok(Vec::new());
        }
        let (blobs, kzg) = (self.blobs.clone(), Arc::clone(&self.kzg));
        let cells = tokio::task::spawn_blocking(move || {
            blobs
                .iter()
                .map(|blob| kzg.compute_cells(blob))
                .collect::<Option<Vec<_>>>()
        })
        .await
        .ok()
        .flatten()
        .ok_or("the engine's blobs cannot be extended into cells")?;
        let proofs: Vec<Vec<KzgProof>> = self
            .cell_proofs
            .chunks(columns)
            .map(<[_]>::to_vec)
            .collect();
        Ok(das::sidecars(self.block_root, self.slot, &cells, &proofs))
    }

    async fn publish_columns(&self, sidecars: &[DataColumnSidecar]) {
        if sidecars.is_empty() {
            return;
        }
        let mut published = 0usize;
        for sidecar in sidecars {
            // A subnet none of this node's peers is on has nobody to publish to.
            let topic = self.topic(GossipKind::DataColumnSidecar(sidecar.index as u8));
            if self.network.publish(topic, sidecar.to_ssz()).await.is_ok() {
                published += 1;
            }
        }
        tracing::info!(
            slot = self.slot.0,
            blobs = self.blobs.len(),
            published,
            "data columns published"
        );
    }

    /// Gives the chain task the columns this node keeps, and then the payload, which waits
    /// for them like anyone's.
    async fn import(
        &self,
        sidecars: Vec<DataColumnSidecar>,
        envelope: SeenEnvelope,
    ) -> Result<(), String> {
        for sidecar in sidecars {
            let index = sidecar.index;
            if !self.chain.custody().contains(&index) {
                continue;
            }
            if let Err(reason) = self.chain.submit(Gossip::Column(sidecar, None)).await
                && reason != SEEN
            {
                tracing::warn!(slot = self.slot.0, index, %reason, "own data column refused");
            }
        }
        self.chain
            .import_envelope(envelope)
            .await
            .map_err(|reason| format!("own payload rejected: {reason}"))?;
        let payload = &self.envelope.message.payload;
        tracing::info!(
            slot = self.slot.0,
            block_hash = %hex::encode(payload.block_hash),
            transactions = payload.transactions.len(),
            "payload revealed"
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "reveal_tests.rs"]
mod tests;
