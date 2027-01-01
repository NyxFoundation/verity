//! The data columns gossip brings the chain task, and those of them that come before their
//! block.
//!
//! A column can overtake its block: it is a fraction of the block's size, and some clients
//! pass it on before they have the block. Gossipsub does not bring it a second time, so one
//! that is dropped has to be asked for, here and by every peer behind this node.

use libssz::SszEncode;

use super::early::{About, Limits};
use super::*;

/// What is kept of columns that came before their block: the one sidecar per peer and
/// subnet the specification asks for (`validate_data_column_sidecar_gossip`). One takes
/// some 44 KB at most, at 21 blobs.
pub(super) const EARLY_COLUMNS: Limits = Limits {
    per_subnet: 1,
    peer_bytes: 8 * 1024 * 1024,
    bytes: 32 * 1024 * 1024,
};

impl ChainTask {
    /// A sidecar from gossip. `reply` is the gossip verdict; for one that came first it is
    /// given when the block is here.
    pub(super) fn on_gossip_column(
        &mut self,
        from: PeerId,
        sidecar: Box<DataColumnSidecar>,
        subnet: u8,
        reply: Reply<()>,
    ) {
        let root = sidecar.beacon_block_root;
        if self.store.contains(&root) {
            let verdict = self.keep_column(*sidecar, Some(subnet));
            let _ = reply.send(verdict);
            // After the answer, as the import it may start takes longer than the check.
            if verdict.is_ok() {
                self.release(&root);
            }
            return;
        }
        let max_blobs = self
            .config
            .max_blobs_per_block(helpers::epoch_at(sidecar.slot));
        if let Err(reason) = das::check_early(&sidecar, subnet, max_blobs) {
            let _ = reply.send(Err(reason));
            return;
        }
        let about = About {
            from,
            root,
            slot: sidecar.slot,
            subnet,
            bytes: size_of::<DataColumnSidecar>() + sidecar.encoded_len(),
        };
        let now = self.store.current_slot();
        self.early_columns.keep(now, about, sidecar, reply);
    }

    /// Checks a sidecar against its block, and keeps it if its column is one of this node's.
    pub(super) fn keep_column(
        &mut self,
        sidecar: DataColumnSidecar,
        subnet: Option<u8>,
    ) -> Result<(), Invalid> {
        self.columns
            .on_sidecar(&self.kzg, &self.store, sidecar, subnet)
    }

    /// Judges the columns that came before the block just imported, and lets their senders
    /// know. The last of them brings the payload in, if that is here.
    pub(super) fn judge_early_columns(&mut self, root: &Bytes32) {
        for (sidecar, from, reply) in self.early_columns.take(root) {
            let subnet = sidecar.index as u8;
            self.on_gossip_column(from, sidecar, subnet, reply);
        }
    }
}
