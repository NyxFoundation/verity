//! Why a state transition was refused.

use verity_types::ssz;

/// The specification's function raised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// An `assert` failed. The text is the condition, as the specification writes it.
    Assert(&'static str),
    /// A `uint64` left its range, or a division by zero.
    Arithmetic,
    /// An index past the end of a list or vector.
    Index,
    /// A value could not be hashed or encoded: a list over its limit.
    Ssz(ssz::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Assert(condition) => write!(f, "assert {condition}"),
            Self::Arithmetic => f.write_str("uint64 out of range"),
            Self::Index => f.write_str("index out of range"),
            Self::Ssz(error) => write!(f, "ssz: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ssz::Error> for Error {
    fn from(error: ssz::Error) -> Self {
        Self::Ssz(error)
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// The specification's `assert`.
macro_rules! ensure {
    ($condition:expr) => {
        if !($condition) {
            return Err($crate::Error::Assert(stringify!($condition)));
        }
    };
}
pub(crate) use ensure;
