//! A chain for tests that judges only what a block builds on, and of a payload only whether
//! its signature is [`envelope`]'s and its column is here: no state, no engine. It answers
//! the commands that following a chain takes and leaves the others unanswered, which their
//! callers read as a chain task that stopped.

use std::collections::{HashMap, HashSet};

use libssz_types::{ProgressiveList, SszBitvector, SszList};
use tokio::sync::{mpsc, watch};
use verity_chain::beacon::fork_choice::{PARENT_PAYLOAD_UNVERIFIED, UNKNOWN_PARENT};
use verity_types::ValidatorIndex;
use verity_types::beacon::{
    BeaconBlockBody, Eth1Data, ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope,
    ExecutionRequests, SyncAggregate,
};

use super::*;

/// What the chain took, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// The block of this root.
    Block(Bytes32),
    /// The payload of this root's block.
    Payload(Bytes32),
}

/// The one column this chain keeps of a block with blobs.
pub const COLUMN: u64 = 0;

struct Scripted {
    blocks: HashMap<Bytes32, SignedBeaconBlock>,
    envelopes: HashMap<Bytes32, SignedExecutionPayloadEnvelope>,
    /// The blocks with blobs whose one custody column is here.
    columns: HashSet<Bytes32>,
    /// Envelopes ahead of their block, kept as the chain task keeps them.
    early: Early<Box<SeenEnvelope>>,
    /// The senders of columns ahead of their block, likewise.
    early_columns: Early<()>,
    /// Payloads whose column is not here.
    held: HashMap<Bytes32, SignedExecutionPayloadEnvelope>,
    view: watch::Sender<ChainView>,
    taken: mpsc::UnboundedSender<Taken>,
}

/// Starts a chain that holds `anchor` and its payload.
pub fn spawn(anchor: SignedBeaconBlock) -> (ChainHandle, mpsc::UnboundedReceiver<Taken>) {
    let root = helpers::root(&anchor.message);
    let hash = bid(&anchor).block_hash[0];
    let (commands, mut queue) = mpsc::channel(QUEUE);
    let (taken, taken_rx) = mpsc::unbounded_channel();
    let (view, view_rx) = watch::channel(ChainView {
        head: Head {
            root,
            slot: anchor.message.slot,
            payload_status: PayloadStatus::Full,
        },
        justified: Checkpoint::default(),
        finalized: Checkpoint::default(),
        finalized_slot: anchor.message.slot,
        served_from: anchor.message.slot,
        optimistic: false,
    });
    let mut chain = Scripted {
        blocks: HashMap::from([(root, anchor)]),
        envelopes: HashMap::from([(root, envelope(root, hash))]),
        columns: HashSet::new(),
        early: Early::new(payloads::EARLY_ENVELOPES, UNKNOWN_BLOCK),
        early_columns: Early::new(columns::EARLY_COLUMNS, das::UNKNOWN_BLOCK),
        held: HashMap::new(),
        view,
        taken,
    };
    tokio::spawn(async move {
        while let Some(command) = queue.recv().await {
            chain.handle(command);
        }
    });
    let handle = ChainHandle {
        commands,
        view: view_rx,
        custody: Arc::from(vec![COLUMN]),
    };
    (handle, taken_rx)
}

const fn bid(block: &SignedBeaconBlock) -> &ExecutionPayloadBid {
    &block.message.body.signed_execution_payload_bid.message
}

impl Scripted {
    fn handle(&mut self, command: Command) {
        match command {
            Command::Block(block, gossiped, reply) => {
                let result = self.on_block(*block, gossiped);
                let _ = reply.send(result);
                if let Ok(root) = result {
                    for (seen, from, reply) in self.early.take(&root) {
                        self.on_gossip_envelope(from, seen, reply);
                    }
                    for ((), _, reply) in self.early_columns.take(&root) {
                        self.on_column(root);
                        let _ = reply.send(Ok(()));
                    }
                }
            }
            Command::Envelope(seen, _, reply) => {
                let result = self
                    .judge(&seen.envelope)
                    .and_then(|()| self.import_or_hold(seen.envelope));
                let _ = reply.send(result);
            }
            Command::GossipEnvelope(from, seen, reply) => {
                self.on_gossip_envelope(from, seen, reply);
            }
            Command::GossipColumn(from, sidecar, subnet, reply) => {
                let root = sidecar.beacon_block_root;
                if self.blocks.contains_key(&root) {
                    self.on_column(root);
                    let _ = reply.send(Ok(()));
                } else {
                    let about = early::About {
                        from,
                        root,
                        slot: sidecar.slot,
                        subnet,
                        bytes: 1,
                    };
                    self.early_columns.keep(sidecar.slot, about, (), reply);
                }
            }
            Command::Blocks(BlocksQuery::Roots(roots), reply) => {
                let held = roots.iter().filter_map(|root| self.blocks.get(root));
                let _ = reply.send(Ok(held.cloned().map(Arc::new).collect()));
            }
            Command::Envelopes(BlocksQuery::Roots(roots), reply) => {
                let held = roots
                    .iter()
                    .filter_map(|root| self.envelopes.get(root).or_else(|| self.held.get(root)));
                let _ = reply.send(Ok(held.cloned().map(Arc::new).collect()));
            }
            Command::PayloadProgress(root, reply) => {
                let progress = if self.held.contains_key(&root) {
                    PayloadProgress::AwaitsColumns
                } else if self.envelopes.contains_key(&root) {
                    PayloadProgress::Imported
                } else {
                    PayloadProgress::Missing
                };
                let _ = reply.send(Ok(progress));
            }
            Command::MissingColumns(root, reply) => {
                let missing = self.lacks_column(&root).then_some(COLUMN);
                let _ = reply.send(Ok(missing.into_iter().collect()));
            }
            Command::Gossip(message, reply) => {
                if let Gossip::Column(sidecar) = *message {
                    self.on_column(sidecar.beacon_block_root);
                    let _ = reply.send(Ok(()));
                }
            }
            _ => {}
        }
    }

    fn on_column(&mut self, root: Bytes32) {
        self.columns.insert(root);
        if let Some(held) = self.held.remove(&root) {
            let _ = self.import_or_hold(held);
        }
    }

    fn lacks_column(&self, root: &Bytes32) -> bool {
        let held = self.blocks.get(root);
        held.is_some_and(|block| !bid(block).blob_kzg_commitments.is_empty())
            && !self.columns.contains(root)
    }

    fn on_block(&mut self, block: SignedBeaconBlock, gossiped: bool) -> Result<Bytes32, Invalid> {
        let root = helpers::root(&block.message);
        if self.blocks.contains_key(&root) {
            return if gossiped { Err(SEEN) } else { Ok(root) };
        }
        let parent_root = block.message.parent_root;
        let parent = self.blocks.get(&parent_root).ok_or(UNKNOWN_PARENT)?;
        if bid(&block).parent_block_hash == bid(parent).block_hash
            && !self.envelopes.contains_key(&parent_root)
        {
            return Err(PARENT_PAYLOAD_UNVERIFIED);
        }
        let slot = block.message.slot;
        self.blocks.insert(root, block);
        self.view.send_modify(|view| {
            if slot > view.head.slot {
                view.head = Head {
                    root,
                    slot,
                    payload_status: PayloadStatus::Empty,
                };
            }
        });
        let _ = self.taken.send(Taken::Block(root));
        Ok(root)
    }

    fn on_gossip_envelope(&mut self, from: PeerId, seen: Box<SeenEnvelope>, reply: Reply<()>) {
        let message = &seen.envelope.message;
        if !self.blocks.contains_key(&message.beacon_block_root) {
            let slot = Slot(message.payload.slot_number);
            let about = early::About {
                from,
                root: message.beacon_block_root,
                slot,
                subnet: 0,
                bytes: 1,
            };
            self.early.keep(slot, about, seen, reply);
            return;
        }
        let verdict = was_just_now(seen.seen_ms).and_then(|()| self.judge(&seen.envelope));
        let _ = reply.send(verdict);
        if verdict.is_ok() {
            let _ = self.import_or_hold(seen.envelope);
        }
    }

    /// Whether the payload is the first valid one of its block.
    fn judge(&self, envelope: &SignedExecutionPayloadEnvelope) -> Result<(), Invalid> {
        let root = envelope.message.beacon_block_root;
        if self.envelopes.contains_key(&root) {
            return Err(SEEN);
        }
        if !self.blocks.contains_key(&root) {
            return Err(UNKNOWN_BLOCK);
        }
        if envelope.signature != SIGNATURE {
            return Err(Invalid("the envelope's signature is invalid"));
        }
        Ok(())
    }

    fn import_or_hold(&mut self, envelope: SignedExecutionPayloadEnvelope) -> Result<(), Invalid> {
        let root = envelope.message.beacon_block_root;
        if self.lacks_column(&root) {
            self.held.insert(root, envelope);
            return Err(DATA_UNAVAILABLE);
        }
        self.envelopes.insert(root, envelope);
        let _ = self.taken.send(Taken::Payload(root));
        Ok(())
    }
}

/// A payload is voted on by when it arrived, so gossip has to say when.
fn was_just_now(seen_ms: u64) -> Result<(), Invalid> {
    (Clock::now_ms().abs_diff(seen_ms) < 10_000)
        .then_some(())
        .ok_or(Invalid("the envelope did not arrive just now"))
}

/// The signature this chain takes for a payload's.
const SIGNATURE: BlsSignature = [0; 96];

fn requests() -> ExecutionRequests {
    ExecutionRequests {
        builder_preregistrations: None,
        validator_preregistrations: None,
        voluntary_exits: None,
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        deposits: ProgressiveList::new(),
        withdrawals: Default::default(),
        consolidations: Default::default(),
        builder_deposits: Default::default(),
        builder_exits: Default::default(),
    }
}

/// A block at `slot` on `parent` whose payload is `hash` and builds on `built_on`.
pub fn block(slot: u64, parent: Bytes32, hash: u8, built_on: u8) -> SignedBeaconBlock {
    SignedBeaconBlock {
        xmss_signature: None,
        message: BeaconBlock {
            slot: Slot(slot),
            proposer_index: ValidatorIndex(0),
            parent_root: parent,
            state_root: [0; 32],
            body: BeaconBlockBody {
                proof: None,
                vrf_reveal: None,
                randao_reveal: [0; 96],
                eth1_data: Eth1Data::default(),
                graffiti: [0; 32],
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                sync_aggregate: SyncAggregate {
                    sync_committee_bits: SszBitvector::new(),
                    sync_committee_signature: [0; 96],
                },
                bls_to_execution_changes: Default::default(),
                signed_execution_payload_bid: SignedExecutionPayloadBid {
                    xmss_signature: None,
                    message: ExecutionPayloadBid {
                        parent_block_hash: [built_on; 32],
                        parent_block_root: parent,
                        block_hash: [hash; 32],
                        prev_randao: [0; 32],
                        fee_recipient: [0; 20],
                        gas_limit: 0,
                        builder_index: 0,
                        slot: Slot(slot),
                        value: 0,
                        execution_payment: 0,
                        blob_kzg_commitments: Default::default(),
                        execution_requests_root: [0; 32],
                    },
                    signature: [0; 96],
                },
                payload_attestations: Default::default(),
                parent_execution_requests: requests(),
            },
        },
        signature: [0; 96],
    }
}

/// The envelope of `root`'s payload, whose hash is `hash`.
pub fn envelope(root: Bytes32, hash: u8) -> SignedExecutionPayloadEnvelope {
    SignedExecutionPayloadEnvelope {
        xmss_signature: None,
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: [0; 32],
                fee_recipient: [0; 20],
                state_root: [0; 32],
                receipts_root: [0; 32],
                logs_bloom: [0; 256],
                prev_randao: [0; 32],
                block_number: 0,
                gas_limit: 0,
                gas_used: 0,
                timestamp: 0,
                extra_data: SszList::new(),
                base_fee_per_gas: [0; 32],
                block_hash: [hash; 32],
                transactions: Default::default(),
                withdrawals: Default::default(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: ProgressiveList::new(),
                slot_number: 0,
            },
            execution_requests: requests(),
            builder_index: 0,
            beacon_block_root: root,
            parent_beacon_block_root: [0; 32],
        },
        signature: SIGNATURE,
    }
}
