//! The chain task itself for tests, over a state of one validator: real signatures, block
//! hashes and KZG proofs, and one proposal with a blob in the slot the wall clock is in.

use std::sync::OnceLock;

use libssz_types::{ProgressiveList, SszBitvector, SszList};
use verity_chain::beacon::block_hash::execution_block_hash;
use verity_chain::beacon::helpers::{
    DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO, FAR_FUTURE_EPOCH,
};
use verity_crypto::bls::SecretKey;
use verity_crypto::kzg::BYTES_PER_BLOB;
use verity_types::ValidatorIndex;
use verity_types::beacon::{
    BeaconBlockHeader, BeaconState, Eth1Data, ExecutionPayload, ExecutionPayloadBid,
    ExecutionRequests, Fork, NUMBER_OF_COLUMNS, SyncCommittee, Validator,
};

use super::*;
use crate::beacon::peer_tests::spec;

/// The slot the proposal is for, and the wall clock is in.
pub const SLOT: Slot = Slot(1);
/// The columns the chain task keeps.
pub const CUSTODY: [u64; 2] = [3, 77];
const SLOT_MS: u64 = 12_000;
const BALANCE: u64 = 32_000_000_000;

fn kzg() -> Arc<Kzg> {
    static KZG: OnceLock<Arc<Kzg>> = OnceLock::new();
    Arc::clone(KZG.get_or_init(|| Arc::new(Kzg::new())))
}

/// The point at infinity: the commitment to a blob of zeros, and the proof of each cell.
const fn infinity() -> [u8; 48] {
    let mut point = [0; 48];
    point[0] = 0xc0;
    point
}

fn vector<T: Clone, V: TryFrom<Vec<T>>>(value: T, length: usize) -> V {
    V::try_from(vec![value; length])
        .ok()
        .expect("the length is the type's")
}

/// A Gloas state at slot 0 whose one validator proposes every slot and is the whole PTC.
pub fn genesis(genesis_time: u64, pubkey: BlsPubkey) -> BeaconState {
    let committee = SyncCommittee {
        pubkeys: vector(pubkey, 512),
        aggregate_pubkey: pubkey,
    };
    let validator = Validator {
        pubkey,
        withdrawal_credentials: [0; 32],
        effective_balance: BALANCE,
        slashed: false,
        activation_eligibility_epoch: 0,
        activation_epoch: 0,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
        vrf_root: [0; 40],
    };
    BeaconState {
        genesis_time,
        genesis_validators_root: [0; 32],
        slot: Slot(0),
        fork: Fork::default(),
        latest_block_header: BeaconBlockHeader::default(),
        block_roots: vector([0; 32], 8192),
        state_roots: vector([0; 32], 8192),
        historical_roots: SszList::new(),
        eth1_data: Eth1Data::default(),
        eth1_data_votes: SszList::new(),
        eth1_deposit_index: 0,
        validators: ProgressiveList::from(vec![validator]),
        balances: ProgressiveList::from(vec![BALANCE]),
        randao_mixes: vector([0; 32], 65_536),
        slashings: vector(0, 8192),
        previous_epoch_participation: ProgressiveList::from(vec![0]),
        current_epoch_participation: ProgressiveList::from(vec![0]),
        justification_bits: SszBitvector::new(),
        previous_justified_checkpoint: Checkpoint::default(),
        current_justified_checkpoint: Checkpoint::default(),
        finalized_checkpoint: Checkpoint::default(),
        inactivity_scores: ProgressiveList::from(vec![0]),
        current_sync_committee: committee.clone(),
        next_sync_committee: committee,
        latest_block_hash: [0; 32],
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: ValidatorIndex(0),
        historical_summaries: SszList::new(),
        deposit_requests_start_index: 0,
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: 0,
        earliest_exit_epoch: 0,
        consolidation_balance_to_consume: 0,
        earliest_consolidation_epoch: 0,
        pending_deposits: ProgressiveList::new(),
        pending_partial_withdrawals: ProgressiveList::new(),
        pending_consolidations: ProgressiveList::new(),
        proposer_lookahead: vector(ValidatorIndex(0), 64),
        builders: ProgressiveList::new(),
        next_withdrawal_builder_index: 0,
        execution_payload_availability: SszBitvector::new(),
        builder_pending_payments: vector(Default::default(), 64),
        builder_pending_withdrawals: ProgressiveList::new(),
        latest_execution_payload_bid: ExecutionPayloadBid {
            parent_block_hash: [0; 32],
            parent_block_root: [0; 32],
            block_hash: [0xe0; 32],
            prev_randao: [0; 32],
            fee_recipient: [0; 20],
            gas_limit: 30_000_000,
            builder_index: 0,
            slot: Slot(0),
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: Default::default(),
            execution_requests_root: [0; 32],
        },
        payload_expected_withdrawals: Default::default(),
        ptc_window: vector(vector(ValidatorIndex(0), 512), 96),
        validator_pq_registrations: None,
        builder_pq_registrations: None,
        validator_preregistrations: None,
        builder_preregistrations: None,
        aggregation_committee_window: None,
    }
}

/// When a chain began that is a second into `slot` now.
pub fn genesis_time(slot: Slot) -> u64 {
    Clock::now_ms() / 1000 - slot.0 * SLOT_MS / 1000 - 1
}

/// The key of every validator of [`silent_chain`].
pub fn key() -> SecretKey {
    SecretKey::from_bytes(&[1; 32]).expect("a scalar")
}

/// A chain task that holds the anchor alone, of 64 validators with one key, in `slot` of the
/// chain that began at `genesis_time`.
pub fn silent_chain(genesis_time: u64, slot: Slot) -> (ChainHandle, ChainTask) {
    const VALIDATORS: usize = 64;
    let spec = NetworkSpec {
        slot_duration_ms: SLOT_MS,
        ..spec()
    };
    let mut state = genesis(genesis_time, key().public_key());
    let validator = state.validators[0].clone();
    state.validators = ProgressiveList::from(vec![validator; VALIDATORS]);
    state.balances = ProgressiveList::from(vec![BALANCE; VALIDATORS]);
    state.inactivity_scores = ProgressiveList::from(vec![0; VALIDATORS]);
    state.previous_epoch_participation = ProgressiveList::from(vec![0; VALIDATORS]);
    state.current_epoch_participation = ProgressiveList::from(vec![0; VALIDATORS]);
    let custody = CUSTODY.to_vec();
    let store = Store::new(state);
    let (handle, mut task) = build(store, &spec, genesis_time, None, custody, kzg(), None);
    task.store.on_tick(slot);
    (handle, task)
}

/// The payload a proposal of `context` carries.
fn payload(context: &ProposalContext, requests: &ExecutionRequests) -> ExecutionPayload {
    let mut payload = ExecutionPayload {
        parent_hash: context.execution.head,
        fee_recipient: [0; 20],
        state_root: [0; 32],
        receipts_root: [0; 32],
        logs_bloom: [0; 256],
        prev_randao: context.prev_randao,
        block_number: 1,
        gas_limit: context.parent_gas_limit,
        gas_used: 0,
        timestamp: context.timestamp,
        extra_data: SszList::new(),
        base_fee_per_gas: [0; 32],
        block_hash: [0; 32],
        transactions: Default::default(),
        withdrawals: context.withdrawals.clone().into(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        block_access_list: ProgressiveList::new(),
        slot_number: context.slot.0,
    };
    payload.block_hash = execution_block_hash(&payload, &context.parent_root, requests);
    payload
}

/// An answer of the task that may still be waited for.
pub struct Answer<T>(oneshot::Receiver<Result<T, Invalid>>);

impl<T> Answer<T> {
    /// What it was, when it was given.
    pub fn now(&mut self) -> Option<Result<T, Invalid>> {
        self.0.try_recv().ok()
    }
}

/// A chain task that holds the anchor alone, and the proposal of [`SLOT`] with one blob.
pub struct World {
    pub task: ChainTask,
    pub block: SignedBeaconBlock,
    pub root: Bytes32,
    pub envelope: SignedExecutionPayloadEnvelope,
    /// The sidecar of every column.
    pub sidecars: Vec<DataColumnSidecar>,
    /// Reaches the task only while it runs.
    pub handle: ChainHandle,
}

impl World {
    /// The wall clock is `into_s` to `into_s + 1` seconds into [`SLOT`].
    pub fn new(into_s: u64) -> Self {
        let key = key();
        let spec = NetworkSpec {
            slot_duration_ms: SLOT_MS,
            ..spec()
        };
        // Takes a while, seconds on a busy machine, and the slot's clock runs from behind it.
        let cells = kzg()
            .compute_cells(&vec![0; BYTES_PER_BLOB])
            .expect("a blob of zeros");
        let genesis_time = Clock::now_ms() / 1000 - SLOT.0 * SLOT_MS / 1000 - into_s;
        let store = Store::new(genesis(genesis_time, key.public_key()));
        let custody = CUSTODY.to_vec();
        let (handle, mut task) = build(store, &spec, genesis_time, None, custody, kzg(), None);
        task.store.on_tick(SLOT);

        let (block, envelope) = propose(&mut task, &key, SLOT);
        let root = helpers::root(&block.message);
        let proofs = vec![infinity(); NUMBER_OF_COLUMNS as usize];
        Self {
            sidecars: das::sidecars(root, SLOT, &[cells], &[proofs]),
            task,
            block,
            root,
            envelope,
            handle,
        }
    }

    /// The moment `ms` milliseconds into [`SLOT`], in Unix milliseconds.
    pub fn at(&self, ms: u64) -> u64 {
        self.task.clock.start_ms(SLOT) + ms
    }

    /// Moves the wall clock to as far into `slot` as it is into its own now, and lets the
    /// task find that.
    pub fn move_to(&mut self, slot: Slot) {
        let now = self.task.clock.position().0;
        self.task.clock.genesis_time -= (slot.0 - now.0) * SLOT_MS / 1000;
        self.task.step(Command::Ahead);
    }

    /// Hands the task a command, and back where its answer comes, if not at once.
    pub fn send<T>(&mut self, command: impl FnOnce(Reply<T>) -> Command) -> Answer<T> {
        let (reply, answer) = oneshot::channel();
        self.task.handle(command(reply));
        Answer(answer)
    }

    /// Hands the task a command that it answers at once.
    pub fn ask<T>(&mut self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, Invalid> {
        self.send(command).now().expect("an answer")
    }

    pub fn import_block(&mut self) {
        let block = Box::new(self.block.clone());
        let root = self.ask(|reply| Command::Block(block, true, reply));
        assert_eq!(root, Ok(self.root));
    }

    /// Hands in the sidecar of the column `index`, as one fetched by root.
    pub fn give_column(&mut self, index: u64) {
        let sidecar = self.sidecars[index as usize].clone();
        let gossip = Box::new(Gossip::Column(sidecar));
        let verdict = self.ask(|reply| Command::Gossip(gossip, reply));
        assert_eq!(verdict, Ok(()));
    }

    /// `(payload_present, blob_data_available)` of this node's PTC vote, once the engine
    /// has judged what the head rests on.
    pub fn ptc_vote(&mut self) -> (bool, bool) {
        let head = self.task.store.head();
        self.task.store.on_valid_execution_head(&head);
        let vote = self
            .ask(|reply| Command::PtcVote(SLOT, Arc::from([0]), reply))
            .expect("the head is judged")
            .expect("the head is of the slot");
        assert_eq!(vote.members, [0]);
        (vote.data.payload_present, vote.data.blob_data_available)
    }
}

/// The signed block and envelope of a self-built proposal with one blob, on the head.
pub fn propose(
    task: &mut ChainTask,
    key: &SecretKey,
    slot: Slot,
) -> (SignedBeaconBlock, SignedExecutionPayloadEnvelope) {
    let (config, bls) = (&task.config, &BlstVerifier);
    let epoch = helpers::epoch_at(slot);
    let context = validator::proposal_context(config, bls, &mut task.store, slot, |_| true)
        .expect("the anchor advances")
        .expect("the slot is ahead of the head");
    let requests = ExecutionRequests::empty(false);
    let payload = payload(&context, &requests);
    let inputs = BlockInputs {
        randao_reveal: key.sign(&context.signing.root(DOMAIN_RANDAO, epoch, &epoch)),
        vrf_reveal: None,
        graffiti: [0; 32],
        bid: validator::self_build_bid(
            &context,
            &payload,
            &requests,
            vec![infinity()],
            payload.fee_recipient,
        ),
    };
    let block =
        validator::produce_block(config, bls, &mut task.store, &task.pool, &context, inputs)
            .expect("the block transitions");
    let envelope = validator::envelope(&block, payload, requests);
    let envelope = SignedExecutionPayloadEnvelope {
        xmss_signature: None,
        signature: key.sign(
            &context
                .signing
                .root(DOMAIN_BEACON_BUILDER, epoch, &envelope),
        ),
        message: envelope,
    };
    let block = SignedBeaconBlock {
        xmss_signature: None,
        signature: key.sign(&context.signing.root(DOMAIN_BEACON_PROPOSER, epoch, &block)),
        message: block,
    };
    (block, envelope)
}
