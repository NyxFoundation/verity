//! The RocksDB backend holds what the memory backend holds, and keeps it across a reopen.

use verity_db::{MemoryBackend, Repository, RocksBackend, StorageBackend, StorageError};

const NETWORK: [u8; 32] = [7; 32];

/// The same writes on any backend.
fn fill<B: StorageBackend>(store: &mut Repository<B>) {
    store
        .set_anchor(&[1; 32], 8, b"state".to_vec(), b"block 8".to_vec())
        .expect("anchor");
    for slot in 9..=12u8 {
        store
            .put_block(&[slot; 32], u64::from(slot), vec![slot; 3])
            .expect("block");
    }
    store
        .put_envelope(&[9; 32], b"envelope 9".to_vec())
        .expect("envelope");
    store
        .set_canonical(&[(9, [9; 32]), (11, [11; 32])], &[])
        .expect("canonical");
    assert_eq!(
        store.reserve_xmss_leaves(&[5; 36], 1, 8).expect("leaves"),
        1
    );
}

/// What a reader sees of them.
fn read<B: StorageBackend>(store: &mut Repository<B>) -> String {
    format!(
        "{:?} {:?} {:?} {:?} {:?} {:?}",
        store.anchor().expect("anchor"),
        store.replay_list().expect("replay"),
        store.block(&[10; 32]).expect("block"),
        store.envelope(&[9; 32]).expect("envelope"),
        store.canonical_range(0, 100).expect("canonical"),
        store.earliest_canonical_slot().expect("earliest"),
    )
}

#[test]
fn rocksdb_holds_what_memory_holds_and_keeps_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut memory = Repository::open(MemoryBackend::new(), &NETWORK).expect("memory");
    fill(&mut memory);
    let expected = read(&mut memory);

    {
        let backend = RocksBackend::open(directory.path()).expect("rocksdb");
        let mut rocks = Repository::open(backend, &NETWORK).expect("store");
        fill(&mut rocks);
        assert_eq!(read(&mut rocks), expected);
    }

    let backend = RocksBackend::open(directory.path()).expect("rocksdb reopens");
    let mut reopened = Repository::open(backend, &NETWORK).expect("store");
    assert_eq!(read(&mut reopened), expected);
    // The leaf record survived: the next reservation starts after the first.
    assert_eq!(
        reopened
            .reserve_xmss_leaves(&[5; 36], 1, 1)
            .expect("leaves"),
        9
    );
}

#[test]
fn a_database_of_another_network_is_not_opened() {
    let directory = tempfile::tempdir().expect("a directory");
    drop(Repository::open(
        RocksBackend::open(directory.path()).expect("rocksdb"),
        &NETWORK,
    ));
    let backend = RocksBackend::open(directory.path()).expect("rocksdb reopens");
    assert!(matches!(
        Repository::open(backend, &[8; 32]),
        Err(StorageError::Identity { .. })
    ));
}
