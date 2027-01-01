//! Gossip that came before the block it is about, kept with its sender still waiting for
//! the verdict: what gossipsub is told to ignore it cannot pass on later.
//!
//! Nothing here can be checked yet, so anyone can send it, for blocks that do not exist.
//! What is kept is bounded per peer as well as in all ([`Limits`]), and a peer that sends
//! more than its share pushes out its own. Gossipsub hands each message over once, from
//! the peer it came from first, and an honest peer passes on only what it has judged: a
//! forgery takes the place of its author's messages and of nobody else's.

use std::collections::{HashMap, VecDeque};

use verity_p2p::PeerId;
use verity_types::{Bytes32, Slot};

use super::{Reply, UNKNOWN_BLOCK};

/// How much is kept. Over a limit the oldest gives way.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Messages per peer.
    pub per_peer: usize,
    /// Bytes per peer.
    pub peer_bytes: usize,
    /// Bytes in all; the peer with the most gives way.
    pub bytes: usize,
}

/// Who sent a message and what it is about.
#[derive(Debug, Clone, Copy)]
pub struct About {
    /// The peer it came from.
    pub from: PeerId,
    /// The block it waits for.
    pub root: Bytes32,
    /// The slot it says that block is of.
    pub slot: Slot,
    /// What it takes in memory.
    pub bytes: usize,
}

struct Kept<T> {
    about: About,
    message: T,
    reply: Reply<()>,
}

/// What is kept, oldest first.
pub struct Early<T> {
    limits: Limits,
    kept: VecDeque<Kept<T>>,
}

impl<T> Early<T> {
    /// Nothing kept yet.
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            kept: VecDeque::new(),
        }
    }

    /// Keeps a message until its block is here ([`Self::take`]). One of a slot that is over,
    /// or has not begun, is not worth a place. `reply` is answered [`UNKNOWN_BLOCK`] for a
    /// message that is not kept, or not kept any longer.
    pub fn keep(&mut self, now: Slot, about: About, message: T, reply: Reply<()>) {
        if about.slot > now || is_over(about.slot, now) {
            let _ = reply.send(Err(UNKNOWN_BLOCK));
            return;
        }
        self.kept.push_back(Kept {
            about,
            message,
            reply,
        });
        let limits = self.limits;
        while {
            let (messages, bytes) = self.share_of(about.from);
            messages > limits.per_peer || bytes > limits.peer_bytes
        } {
            self.drop_oldest_of(about.from);
        }
        while let Some(heaviest) = self.heaviest_over(limits.bytes) {
            self.drop_oldest_of(heaviest);
        }
    }

    /// The messages that waited for the block `root`, oldest first, each with its sender.
    pub fn take(&mut self, root: &Bytes32) -> Vec<(T, PeerId, Reply<()>)> {
        let (taken, kept) = std::mem::take(&mut self.kept)
            .into_iter()
            .partition(|kept: &Kept<T>| kept.about.root == *root);
        self.kept = kept;
        taken
            .into_iter()
            .map(|kept| (kept.message, kept.about.from, kept.reply))
            .collect()
    }

    /// Drops what is about a slot that is over.
    pub fn prune(&mut self, now: Slot) {
        let (over, kept) = std::mem::take(&mut self.kept)
            .into_iter()
            .partition(|kept: &Kept<T>| is_over(kept.about.slot, now));
        self.kept = kept;
        over.into_iter().for_each(Kept::give_up);
    }

    /// How many messages of `peer` are kept, and their bytes.
    fn share_of(&self, peer: PeerId) -> (usize, usize) {
        self.kept
            .iter()
            .filter(|kept| kept.about.from == peer)
            .fold((0, 0), |(messages, bytes), kept| {
                (messages + 1, bytes + kept.about.bytes)
            })
    }

    /// The peer with the most bytes, when all together are over `limit`.
    fn heaviest_over(&self, limit: usize) -> Option<PeerId> {
        let mut shares: HashMap<PeerId, usize> = HashMap::new();
        for Kept { about, .. } in &self.kept {
            *shares.entry(about.from).or_default() += about.bytes;
        }
        (shares.values().sum::<usize>() > limit)
            .then(|| shares.into_iter().max_by_key(|(_, bytes)| *bytes))
            .flatten()
            .map(|(peer, _)| peer)
    }

    fn drop_oldest_of(&mut self, peer: PeerId) {
        let oldest = self.kept.iter().position(|kept| kept.about.from == peer);
        if let Some(dropped) = oldest.and_then(|oldest| self.kept.remove(oldest)) {
            dropped.give_up();
        }
    }
}

impl<T> Kept<T> {
    fn give_up(self) {
        let _ = self.reply.send(Err(UNKNOWN_BLOCK));
    }
}

/// A block may still come in the slot after its own.
const fn is_over(slot: Slot, now: Slot) -> bool {
    slot.0.saturating_add(1) < now.0
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot::{self, Receiver, error::TryRecvError};

    use super::super::Invalid;
    use super::*;

    const LIMITS: Limits = Limits {
        per_peer: 3,
        peer_bytes: 100,
        bytes: 150,
    };
    const NOW: Slot = Slot(10);
    type Answer = Receiver<Result<(), Invalid>>;

    fn early() -> Early<u8> {
        Early::new(LIMITS)
    }

    fn give(early: &mut Early<u8>, from: PeerId, root: u8, slot: u64, bytes: usize) -> Answer {
        let (reply, answer) = oneshot::channel();
        let about = About {
            from,
            root: [root; 32],
            slot: Slot(slot),
            bytes,
        };
        early.keep(NOW, about, root, reply);
        answer
    }

    fn waits(answer: &mut Answer) -> bool {
        match answer.try_recv() {
            Err(TryRecvError::Empty) => true,
            Ok(verdict) => {
                assert_eq!(verdict, Err(UNKNOWN_BLOCK));
                false
            }
            Err(TryRecvError::Closed) => panic!("dropped without an answer"),
        }
    }

    #[test]
    fn should_give_back_what_waited_for_a_block_and_leave_it_unanswered() {
        let (mut early, peer) = (early(), PeerId::random());
        let mut answers = [1, 2, 1].map(|root| give(&mut early, peer, root, 10, 1));
        let taken = early.take(&[1; 32]);
        assert_eq!(taken.len(), 2);
        assert!(
            taken
                .iter()
                .all(|(message, from, _)| (*message, *from) == (1, peer))
        );
        assert!(answers.iter_mut().all(waits));
        assert!(early.take(&[1; 32]).is_empty());
        assert_eq!(early.take(&[2; 32]).len(), 1);
    }

    #[test]
    fn should_make_a_peer_push_out_its_own_messages_only() {
        let (mut early, honest, other) = (early(), PeerId::random(), PeerId::random());
        let mut kept = give(&mut early, honest, 1, 10, 50);
        let mut many = [(); 5].map(|()| give(&mut early, other, 2, 10, 1));
        assert!(waits(&mut kept));
        assert_eq!(many.each_mut().map(waits), [false, false, true, true, true]);
        // By bytes likewise: one that is the whole share leaves room for no other.
        assert!(waits(&mut give(&mut early, other, 2, 10, 100)));
        assert!(!waits(&mut give(&mut early, other, 2, 10, 101)));
        assert!(waits(&mut kept));
    }

    #[test]
    fn should_make_the_peer_with_the_most_give_way_when_all_is_full() {
        let (mut early, honest) = (early(), PeerId::random());
        let mut kept = give(&mut early, honest, 1, 10, 20);
        let mut others = [90, 80].map(|bytes| give(&mut early, PeerId::random(), 2, 10, bytes));
        assert!(waits(&mut kept));
        assert_eq!(others.each_mut().map(waits), [false, true]);
    }

    #[test]
    fn should_keep_nothing_for_a_slot_that_is_over_or_to_come() {
        let (mut early, peer) = (early(), PeerId::random());
        let mut answers = [8, 9, 10, 11].map(|slot| give(&mut early, peer, 1, slot, 1));
        assert_eq!(answers.each_mut().map(waits), [false, true, true, false]);
        early.prune(Slot(11));
        assert!(!waits(&mut answers[1]));
        assert!(waits(&mut answers[2]));
    }
}
