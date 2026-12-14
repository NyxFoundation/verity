//! The node's store: what is persisted, how it is keyed, and which writes commit together,
//! over a byte-level backend that can be swapped (RocksDB, or memory for tests).
//!
//! The store holds SSZ bytes under roots and slots and decodes none of them.

pub mod backend;
pub mod column;
pub mod error;
pub mod repository;

pub use backend::{
    Durability, MemoryBackend, RocksBackend, StorageBackend, StorageReader, WriteBatch,
};
pub use column::ColumnFamily;
pub use error::StorageError;
pub use repository::{Anchor, Repository, Root};
