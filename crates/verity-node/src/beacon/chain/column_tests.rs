//! What the chain task makes of a data column that comes before its block.

use super::world::{Answer, CUSTODY, SLOT, World};
use super::*;

impl World {
    /// Offers the sidecar of the column `index` as `from` would send it by gossip.
    fn gossip_column(&mut self, from: PeerId, index: u64) -> Answer<()> {
        let sidecar = self.sidecars[index as usize].clone();
        self.gossip_sidecar(from, sidecar)
    }

    fn gossip_sidecar(&mut self, from: PeerId, sidecar: DataColumnSidecar) -> Answer<()> {
        let subnet = sidecar.index as u8;
        let sidecar = Box::new(sidecar);
        self.send(|reply| Command::GossipColumn(from, sidecar, subnet, reply))
    }

    /// The sidecar of the column `index` with a cell the blob does not have.
    fn forged(&self, index: u64) -> DataColumnSidecar {
        let mut cell = [0; 2048];
        cell[31] = 1;
        DataColumnSidecar {
            column: vec![cell].into(),
            ..self.sidecars[index as usize].clone()
        }
    }
}

#[test]
fn should_keep_the_columns_that_came_before_their_block() {
    let (mut world, peer) = (World::new(1), PeerId::random());
    let mut answers = CUSTODY.map(|index| world.gossip_column(peer, index));
    assert!(answers.iter_mut().all(|answer| answer.now().is_none()));
    world.import_block();
    for mut answer in answers {
        assert_eq!(answer.now(), Some(Ok(())));
    }
    assert!(
        world
            .task
            .columns
            .is_available(&world.task.store, &world.root)
    );
    // And the payload has nothing to wait for.
    let envelope = Box::new(SeenEnvelope::now(world.envelope.clone()));
    let imported = world.ask(|reply| Command::Envelope(envelope, true, reply));
    assert_eq!(imported, Ok(()));
}

/// Both came first: the payload is judged with its block and imported with its last column.
#[test]
fn should_import_a_payload_that_came_before_its_block_with_its_columns() {
    let (mut world, peer) = (World::new(1), PeerId::random());
    let _answers = CUSTODY.map(|index| world.gossip_column(peer, index));
    let seen = Box::new(SeenEnvelope::now(world.envelope.clone()));
    let mut answer = world.send(|reply| Command::GossipEnvelope(peer, seen, reply));
    world.import_block();
    assert_eq!(answer.now(), Some(Ok(())));
    assert!(world.task.store.has_payload(&world.root));
}

#[test]
fn should_keep_a_column_beside_a_forged_one_that_was_first() {
    let mut world = World::new(1);
    let forged = world.forged(CUSTODY[0]);
    let mut first = world.gossip_sidecar(PeerId::random(), forged.clone());
    let mut answer = world.gossip_column(PeerId::random(), CUSTODY[0]);
    world.import_block();
    let invalid = Some(Err(Invalid("the sidecar's KZG proofs are invalid")));
    assert_eq!(first.now(), invalid);
    assert_eq!(answer.now(), Some(Ok(())));
    let held = world.task.columns.get(&world.root, CUSTODY[0]);
    assert_eq!(held, Some(&world.sidecars[CUSTODY[0] as usize]));
}

/// Nothing of it is kept, and no answer waits for a block that may never come.
#[test]
fn should_refuse_at_once_a_column_that_no_block_can_make_valid() {
    let (mut world, peer) = (World::new(1), PeerId::random());
    let good = world.sidecars[CUSTODY[0] as usize].clone();
    let cells = |count: usize| DataColumnSidecar {
        column: vec![[0; 2048]; count].into(),
        kzg_proofs: vec![[0; 48]; count].into(),
        ..good.clone()
    };
    let max_blobs = world.task.config.max_blobs_per_block(0) as usize;
    let later = DataColumnSidecar {
        slot: Slot(SLOT.0 + 1),
        ..good.clone()
    };
    let unproved = DataColumnSidecar {
        kzg_proofs: vec![].into(),
        ..good.clone()
    };
    for sidecar in [cells(0), cells(max_blobs + 1), later, unproved] {
        let answer = world.gossip_sidecar(peer, sidecar).now();
        assert!(matches!(answer, Some(Err(_))));
    }
    let other_subnet = Box::new(good.clone());
    let answer = world.ask(|reply| Command::GossipColumn(peer, other_subnet, 0, reply));
    assert!(answer.is_err());
    assert_eq!(world.gossip_sidecar(peer, cells(max_blobs)).now(), None);
}

/// Nobody can make this node keep more, nor push out what another peer sent.
#[test]
fn should_keep_the_columns_of_one_peer_when_another_floods() {
    let mut world = World::new(1);
    let honest = PeerId::random();
    let mut answers = CUSTODY.map(|index| world.gossip_column(honest, index));
    let flooder = PeerId::random();
    let mut flood = Vec::new();
    for nobody in 0..200 {
        for index in CUSTODY {
            let sidecar = DataColumnSidecar {
                beacon_block_root: [nobody; 32],
                ..world.sidecars[index as usize].clone()
            };
            flood.push(world.gossip_sidecar(flooder, sidecar));
        }
    }
    // One place on each subnet.
    let waiting = flood.iter_mut().filter_map(Answer::now).count();
    assert_eq!(flood.len() - waiting, CUSTODY.len());
    world.import_block();
    assert!(
        answers
            .iter_mut()
            .all(|answer| answer.now() == Some(Ok(())))
    );
}
