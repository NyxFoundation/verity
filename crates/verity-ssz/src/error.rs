//! Errors of the SSZ surface.

use crate::descriptor::DescriptorError;

/// A status asm-ssz returned other than `SSZ_OK`. The codes are `include/ssz.inc`'s; each
/// decode refusal is the ssz-specs `ValueFault` of the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u64);

impl Status {
    /// The constant's name in `include/ssz.inc`, without the `SSZ_` prefix.
    pub fn name(self) -> &'static str {
        match self.0 {
            1 => "BUFFER_TOO_SMALL",
            2 => "SCOPE",
            3 => "SCOPE_TOO_SMALL",
            4 => "SCOPE_UNDIVIDED",
            5 => "TRUNCATED",
            6 => "TRAILING_BYTES",
            7 => "FIRST_OFFSET",
            8 => "OFFSET_UNORDERED",
            9 => "OFFSET_PAST_SCOPE",
            10 => "OFFSET_UNALIGNED",
            11 => "OFFSET_BELOW_TABLE",
            12 => "EMPTY_ENCODING",
            13 => "NO_DELIMITER",
            14 => "TRAILING_ZEROS",
            15 => "PADDING_BITS",
            16 => "NOT_A_BIT",
            17 => "LIMIT",
            28 => "COUNT",
            31 => "RANGE",
            _ => "UNKNOWN",
        }
    }
}

/// Why an encoding was refused, or a value could not be encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// asm-ssz refused the encoding or the value.
    Refused(Status),
    /// A progressive list or bit list holds more than the limit its type declares.
    ///
    /// asm-ssz's descriptor has no bounded progressive type, so this one rule of ssz-specs
    /// is checked on the Rust side, after decoding and before encoding.
    Limit { limit: u64, actual: u64 },
    /// The type has no descriptor. A defect in the type definition.
    Descriptor(DescriptorError),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(status) => write!(f, "asm-ssz status {} ({})", status.0, status.name()),
            Self::Limit { limit, actual } => {
                write!(
                    f,
                    "a progressive type holds at most {limit} entries, got {actual}"
                )
            }
            Self::Descriptor(e) => write!(f, "no type descriptor: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Status> for Error {
    fn from(status: Status) -> Self {
        Self::Refused(status)
    }
}

impl From<DescriptorError> for Error {
    fn from(e: DescriptorError) -> Self {
        Self::Descriptor(e)
    }
}
