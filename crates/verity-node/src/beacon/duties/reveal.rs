//! Revealing a self-built payload: when, and in what order, once its block is out.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use libssz::SszEncode;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use verity_chain::beacon::das;
use verity_chain::beacon::fork_choice::PAYLOAD_DUE_BPS;
use verity_chain::beacon::gossip::SEEN;
use verity_crypto::kzg::Kzg;
use verity_p2p::PublishError;
use verity_p2p::beacon::{BeaconHandle, GossipKind, GossipTopic};
use verity_types::Slot;
use verity_types::beacon::{
    DataColumnSidecar, KzgProof, NUMBER_OF_COLUMNS, SignedExecutionPayloadEnvelope,
};

use super::super::chain::{BlocksQuery, ChainHandle, Clock, Gossip, PayloadProgress, SeenEnvelope};
use super::super::config::ForkDigests;
use super::super::signer::{Signature, Signer};
use super::owed::{File, Payload};

/// How long after its block the payload is revealed, when the slot leaves the time.
///
/// A node that has the envelope before it has imported the block may keep it to itself:
/// Lighthouse does. Behind two nodes that send 50 Mbit/s a block of 2.3 MB was there after
/// 1.3 s, and an import took up to 0.4 s (`docs/design/gloas-interop.md`, decision 22).
const AFTER_BLOCK: Duration = Duration::from_secs(2);

/// How long a payload is owed when its block does not turn up: as long as a node may be
/// behind and still have duties.
const OWED_FOR_SLOTS: u64 = 32;

/// The payloads this node's proposers owe: one at a time, from before its block is out until
/// it is revealed or nobody can build on it any longer.
///
/// The block is not held up by the payload's signature, which like every other waits for a
/// record on disk. What the signature is for cannot change meanwhile: the block commits to
/// the payload, and the record lets one block be signed for a slot.
pub struct Payloads {
    clock: Clock,
    chain: ChainHandle,
    network: BeaconHandle,
    fork_digests: ForkDigests,
    kzg: Arc<Kzg>,
    file: File,
    owed: Option<Owed>,
}

struct Owed {
    payload: Arc<Payload>,
    signature: Option<Signature>,
    /// When its block went out. `None` for a payload owed from before this process.
    block_out: Option<Instant>,
    /// Ends with whether the payload was revealed.
    revealing: Option<JoinHandle<bool>>,
}

/// What is to become of a payload that was not revealed at once.
enum Standing {
    /// Its block is the head, and the next may still build on it.
    Wanted,
    /// Its block is not here yet.
    Unknown,
    /// It is out already.
    Revealed,
    /// The chain went on without it.
    Passed,
}

impl Payloads {
    /// Takes up what is owed from before, as the file beside the slashing-protection record
    /// at `protection` has it.
    pub fn open(
        clock: Clock,
        chain: ChainHandle,
        network: BeaconHandle,
        fork_digests: ForkDigests,
        kzg: Arc<Kzg>,
        protection: &Path,
    ) -> Self {
        let file = File::beside(protection);
        let owed = file.read().map(|(payload, signature)| Owed {
            payload: Arc::new(payload),
            signature,
            block_out: None,
            revealing: None,
        });
        Self {
            clock,
            chain,
            network,
            fork_digests,
            kzg,
            file,
            owed,
        }
    }

    /// Owes `payload`, whose block is signed and about to go out.
    pub fn owe(&mut self, payload: Payload) {
        if let Some(Owed {
            payload,
            revealing: None,
            ..
        }) = &self.owed
        {
            never_revealed(payload);
        }
        if let Err(error) = self.file.write(&payload) {
            tracing::warn!(slot = payload.slot().0, %error, "a restart would not know of this payload");
        }
        self.owed = Some(Owed {
            payload: Arc::new(payload),
            signature: None,
            block_out: None,
            revealing: None,
        });
    }

    /// Signs and reveals the payload whose block has just gone out.
    pub fn reveal_after_block(&mut self, signer: &mut Signer) {
        if let Some(owed) = &mut self.owed {
            owed.block_out = Some(Instant::now());
        }
        self.reveal(signer);
    }

    /// Looks after a payload that is still owed: one that could not be signed or revealed, or
    /// one from before a restart. Nothing else is done for most slots.
    pub async fn look_after(&mut self, signer: &mut Signer) {
        let Some(owed) = &mut self.owed else {
            return;
        };
        let slot = owed.payload.slot();
        if let Some(revealing) = &mut owed.revealing {
            if !revealing.is_finished() {
                return;
            }
            if revealing.await.unwrap_or(false) {
                return self.forget();
            }
            owed.revealing = None;
        }
        let payload = Arc::clone(&owed.payload);
        match self.standing(&payload).await {
            Standing::Wanted => {
                tracing::warn!(slot = slot.0, "revealing a payload that is still owed");
                self.reveal(signer);
            }
            Standing::Unknown => {}
            Standing::Revealed => self.forget(),
            Standing::Passed => {
                never_revealed(&payload);
                self.forget();
            }
        }
    }

    fn forget(&mut self) {
        self.file.remove();
        self.owed = None;
    }

    async fn standing(&self, payload: &Payload) -> Standing {
        let root = payload.block_root();
        // A chain task too busy to answer is asked again the next time.
        let (Ok(progress), Ok(blocks)) = (
            self.chain.payload_progress(root).await,
            self.chain.blocks(BlocksQuery::Roots(vec![root])).await,
        ) else {
            return Standing::Unknown;
        };
        // One that waits for its columns is not out: nobody else may have them.
        if progress == PayloadProgress::Imported {
            return Standing::Revealed;
        }
        let (now, _) = self.clock.position();
        if blocks.is_empty() && now.0 <= payload.slot().0 + OWED_FOR_SLOTS {
            return Standing::Unknown;
        }
        if self.chain.view().head.root == root {
            return Standing::Wanted;
        }
        Standing::Passed
    }

    /// Signs the payload owed, unless it is, and has a task reveal it: the slot's next duties
    /// do not wait for that.
    fn reveal(&mut self, signer: &mut Signer) {
        let Some(owed) = &mut self.owed else {
            return;
        };
        let payload = &owed.payload;
        let slot = payload.slot();
        if owed.signature.is_none() {
            let signature = signer.sign_payload(payload.proposer, slot, &payload.signing_root());
            let Some(signature) = signature else {
                tracing::error!(slot = slot.0, "the payload could not be signed");
                return;
            };
            if let Err(error) = self.file.sign(payload, &signature) {
                tracing::warn!(slot = slot.0, %error, "a restart would sign this payload again");
            }
            owed.signature = Some(signature);
        }
        let Some(signature) = owed.signature.clone() else {
            return;
        };
        let reveal = Reveal {
            clock: self.clock.clone(),
            chain: self.chain.clone(),
            network: self.network.clone(),
            fork_digests: self.fork_digests.clone(),
            kzg: Arc::clone(&self.kzg),
            envelope: payload.signed(signature),
            payload: Arc::clone(payload),
            block_out: owed.block_out,
        };
        owed.revealing = Some(tokio::spawn(reveal.run()));
    }
}

fn never_revealed(payload: &Payload) {
    tracing::error!(
        slot = payload.slot().0,
        "payload never revealed: the chain went on without it"
    );
}

/// A signed payload, and what revealing it takes.
struct Reveal {
    clock: Clock,
    chain: ChainHandle,
    network: BeaconHandle,
    fork_digests: ForkDigests,
    kzg: Arc<Kzg>,
    payload: Arc<Payload>,
    envelope: SignedExecutionPayloadEnvelope,
    block_out: Option<Instant>,
}

impl Reveal {
    /// Reveals the payload, and then hands it to this node's own chain task. Returns whether
    /// both went well.
    async fn run(self) -> bool {
        let result = self.reveal().await;
        if let Err(reason) = &result {
            tracing::error!(slot = self.payload.slot().0, reason, "payload not revealed");
        }
        result.is_ok()
    }

    /// How long the payload still waits behind its block. It has until it is due to get
    /// around, or else until the next proposer chooses what to build on, and keeps at least
    /// half of what the block left of that: the later the block, the shorter the wait.
    fn wait(&self) -> Duration {
        // Peers have had the block for as long as a restart takes.
        let Some(block_out) = self.block_out else {
            return Duration::ZERO;
        };
        let behind = block_out.elapsed();
        let slot = self.payload.slot();
        let until_due = self.clock.until(slot, PAYLOAD_DUE_BPS);
        let left = if until_due.is_zero() {
            self.clock.until(Slot(slot.0 + 1), 0)
        } else {
            until_due
        };
        AFTER_BLOCK.min((behind + left) / 2).saturating_sub(behind)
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
            tracing::warn!(slot = self.payload.slot().0, %error, "payload envelope not published");
        }
        self.publish_columns(&sidecars).await;
        self.import(sidecars, envelope).await
    }

    fn topic(&self, kind: GossipKind) -> GossipTopic {
        GossipTopic::new(kind, self.fork_digests.at(self.payload.slot()))
    }

    /// The data columns of the payload's blobs, one sidecar each.
    async fn sidecars(&self) -> Result<Vec<DataColumnSidecar>, String> {
        let columns = NUMBER_OF_COLUMNS as usize;
        if self.payload.cell_proofs.len() != self.payload.blobs.len() * columns {
            return Err("the engine's blobs bundle does not hold a proof per cell".to_string());
        }
        if self.payload.blobs.is_empty() {
            return Ok(Vec::new());
        }
        let (payload, kzg) = (Arc::clone(&self.payload), Arc::clone(&self.kzg));
        let cells = tokio::task::spawn_blocking(move || {
            payload
                .blobs
                .iter()
                .map(|blob| kzg.compute_cells(blob))
                .collect::<Option<Vec<_>>>()
        })
        .await
        .ok()
        .flatten()
        .ok_or("the engine's blobs cannot be extended into cells")?;
        let proofs: Vec<Vec<KzgProof>> = self
            .payload
            .cell_proofs
            .chunks(columns)
            .map(<[_]>::to_vec)
            .collect();
        let (root, slot) = (self.payload.block_root(), self.payload.slot());
        Ok(das::sidecars(root, slot, &cells, &proofs))
    }

    async fn publish_columns(&self, sidecars: &[DataColumnSidecar]) {
        if sidecars.is_empty() {
            return;
        }
        let (mut published, mut out_already, mut without_peer) = (0usize, 0usize, 0usize);
        for sidecar in sidecars {
            let topic = self.topic(GossipKind::DataColumnSidecar(sidecar.index as u8));
            match self.network.publish(topic, sidecar.to_ssz()).await {
                Ok(()) => published += 1,
                // A peer whose execution client had the blobs was first.
                Err(PublishError::ColumnOut) => out_already += 1,
                // A subnet none of this node's peers is on has nobody to publish to.
                Err(PublishError::InsufficientPeers) => without_peer += 1,
                Err(error) => tracing::warn!(
                    slot = self.payload.slot().0,
                    index = sidecar.index,
                    %error,
                    "data column not published"
                ),
            }
        }
        tracing::info!(
            slot = self.payload.slot().0,
            blobs = self.payload.blobs.len(),
            published,
            out_already,
            without_peer,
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
            if let Err(reason) = self.chain.submit(Gossip::Column(sidecar)).await
                && reason != SEEN
            {
                tracing::warn!(slot = self.payload.slot().0, index, %reason, "own data column refused");
            }
        }
        self.chain
            .import_envelope(envelope)
            .await
            .map_err(|reason| format!("own payload rejected: {reason}"))?;
        let payload = &self.envelope.message.payload;
        tracing::info!(
            slot = self.payload.slot().0,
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
