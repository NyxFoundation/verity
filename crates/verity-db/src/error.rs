//! Storage errors.

use core::fmt;

use crate::column::ColumnFamily;

/// What can go wrong at the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// The backend refused or failed an operation.
    Backend(String),
    /// A database on disk does not hold exactly this build's tables.
    ColumnFamilySet {
        /// Tables this build needs and the database lacks.
        missing: Vec<String>,
        /// Tables the database holds and this build does not know.
        unexpected: Vec<String>,
    },
    /// A key of the wrong width for its table.
    KeyWidth {
        table: ColumnFamily,
        expected: usize,
        found: usize,
    },
    /// A stored value that is not what its table holds.
    Corrupt { table: ColumnFamily, key: Vec<u8> },
    /// A row that another row says exists is not there.
    MissingRow { table: ColumnFamily, key: Vec<u8> },
    /// The database was written by another network or another layout.
    Identity {
        what: &'static str,
        stored: Vec<u8>,
        expected: Vec<u8>,
    },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        match self {
            Self::Backend(reason) => write!(f, "storage backend: {reason}"),
            Self::ColumnFamilySet {
                missing,
                unexpected,
            } => write!(
                f,
                "the database's tables are not this build's (missing {missing:?}, unexpected {unexpected:?})"
            ),
            Self::KeyWidth {
                table,
                expected,
                found,
            } => {
                write!(
                    f,
                    "a key of {found} bytes in {table}, whose keys have {expected}"
                )
            }
            Self::Corrupt { table, key } => {
                write!(f, "a corrupt value in {table} at 0x{}", hex(key))
            }
            Self::MissingRow { table, key } => write!(f, "no row in {table} at 0x{}", hex(key)),
            Self::Identity {
                what,
                stored,
                expected,
            } => write!(
                f,
                "the database's {what} is 0x{}, this node's is 0x{}",
                hex(stored),
                hex(expected)
            ),
        }
    }
}

impl core::error::Error for StorageError {}
