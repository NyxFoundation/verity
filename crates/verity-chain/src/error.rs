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

/// Why a gossip message is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipError {
    /// `GossipIgnore`: do not forward, do not penalize.
    Ignore(&'static str),
    /// `GossipReject`: do not forward, and the sender is at fault.
    Reject(&'static str),
}

/// A specification function raised something that is neither `GossipIgnore` nor
/// `GossipReject` (an overflow, a missing entry). The message is not accepted; since the
/// fault may be this node's missing data, the sender is not penalized.
impl From<Error> for GossipError {
    fn from(_: Error) -> Self {
        Self::Ignore("the specification's function raised")
    }
}

pub type GossipResult = core::result::Result<(), GossipError>;

pub(crate) fn ignore<T>(reason: &'static str) -> core::result::Result<T, GossipError> {
    Err(GossipError::Ignore(reason))
}

pub(crate) fn reject<T>(reason: &'static str) -> core::result::Result<T, GossipError> {
    Err(GossipError::Reject(reason))
}
