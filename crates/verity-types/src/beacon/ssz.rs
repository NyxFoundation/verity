//! The one place the beacon client decodes a container and takes a `hash_tree_root`.
//!
//! [`decode`] and [`hash_tree_root`] run ssz-asm's generated assembly for the types it was
//! generated for (`verity-ssz-sys`), and libssz for every other type and on every target the
//! assembly does not exist for. The Rust types and their libssz impls stay what they are: a
//! value is still read and written by libssz, and what the assembly decides is *whether
//! bytes are an encoding* and *what the root of an encoding is*.
//!
//! # Where the proof ends
//!
//! Proved, against the SSZ specification in Lean: that the validator accepts exactly the
//! encodings of the declared type, and that the root is that of the value the bytes encode.
//! Not proved: that libssz reads and writes the same value, that the declaration is the
//! specification's (`schemas.txt`), the Rust around the calls, and — on AArch64 — the
//! SHA-256 routine that uses the SHA instructions. The differential test
//! (`tests/beacon_ssz_differential.rs`) and the `ssz_static` vectors cover those.
//!
//! # Forks
//!
//! A container whose layout depends on the fork has a declaration per fork, and its value
//! says which one it is of. A fork without a declaration must answer `None` in
//! [`BeaconSsz::declaration`]: hashing its values under another fork's declaration would be
//! a wrong root, not an error.

#[cfg(any(
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
))]
mod state;

use std::sync::OnceLock;

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use libssz_types::SszVector;
use verity_ssz_sys::{Schema, root_of_encoding, validate};

use super::{
    AggregateAndProof, AttestationData, BeaconBlock, BeaconBlockBody, BeaconBlockHeader,
    BeaconState, BlsToExecutionChange, ContributionAndProof, DataColumnSidecar,
    ExecutionPayloadBid, ExecutionPayloadEnvelope, ExecutionRequests, ForkData,
    PayloadAttestationData, PayloadAttestationMessage, ProposerPreferences,
    SignedAggregateAndProof, SignedBeaconBlock, SignedContributionAndProof,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    SingleAttestation, SyncAggregatorSelectionData, SyncCommitteeMessage, VoluntaryExit,
    Withdrawals,
};
use crate::primitives::Bytes32;

/// A fork whose containers have declarations of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredFork {
    Gloas,
    Heze,
}

/// The generated functions of a type.
#[derive(Debug, Clone, Copy)]
pub enum Declarations {
    /// None were generated: the type is libssz's alone.
    Absent,
    /// The same in every fork.
    Same(&'static Schema),
    /// One declaration per fork.
    PerFork {
        gloas: &'static Schema,
        heze: &'static Schema,
    },
}

/// A type the beacon client decodes or takes the root of.
pub trait BeaconSsz: SszEncode + SszDecode + HashTreeRoot {
    /// The generated functions of the type.
    const DECLARATIONS: Declarations = Declarations::Absent;

    /// The fork this value is of, for a type with a declaration per fork.
    fn declared_fork(&self) -> Option<DeclaredFork> {
        None
    }

    /// The declaration this value is encoded under, when there is one.
    fn declaration(&self) -> Option<&'static Schema> {
        match (Self::DECLARATIONS, self.declared_fork()) {
            (Declarations::Absent, _) | (Declarations::PerFork { .. }, None) => None,
            (Declarations::Same(schema), _) => Some(schema),
            (Declarations::PerFork { gloas, .. }, Some(DeclaredFork::Gloas)) => Some(gloas),
            (Declarations::PerFork { heze, .. }, Some(DeclaredFork::Heze)) => Some(heze),
        }
    }

    /// The root by the generated functions, `schema` being the value's declaration; `None`
    /// when the value has no encoding under it.
    fn assembly_root(&self, schema: &'static Schema) -> Option<Bytes32> {
        root_of_encoding(schema, &self.to_ssz()).ok()
    }
}

/// `hash_tree_root`.
///
/// A value with no encoding under its declaration — a list built in memory past its
/// `LIMIT` — has no root in the specification; it keeps the one libssz gives.
#[must_use]
pub fn hash_tree_root<T: BeaconSsz>(value: &T) -> Bytes32 {
    if let Some(schema) = value.declaration()
        && roots_by_assembly()
        && let Some(root) = value.assembly_root(schema)
    {
        return root;
    }
    value.hash_tree_root(&Sha2Hasher)
}

/// Whether roots are taken by the assembly on this processor: when it has SHA instructions.
///
/// Without them the generated SHA-256 is the proved one in general-purpose instructions, and
/// roots take about twice libssz's time on AArch64. A node on such a processor keeps libssz;
/// `SSZ_ASM_VARIANT=plain` asks for the proved routine in spite of the cost, on any processor.
fn roots_by_assembly() -> bool {
    static CHOICE: OnceLock<bool> = OnceLock::new();
    *CHOICE.get_or_init(|| sha_instructions() || std::env::var_os("SSZ_ASM_VARIANT").is_some())
}

/// The value `bytes` encode: read by libssz, once the proved validator accepted them.
///
/// # Errors
///
/// A [`DecodeError`] when `bytes` are not an encoding of `T`.
pub fn decode<T: BeaconSsz>(bytes: &[u8]) -> Result<T, DecodeError> {
    let accepted = |schema| validate(schema, bytes).is_ok();
    match T::DECLARATIONS {
        Declarations::Absent => T::from_ssz_bytes(bytes),
        Declarations::Same(schema) if accepted(schema) => T::from_ssz_bytes(bytes),
        Declarations::PerFork { gloas, heze } => {
            let fork = if accepted(gloas) {
                DeclaredFork::Gloas
            } else if accepted(heze) {
                DeclaredFork::Heze
            } else {
                return Err(refused::<T>(bytes));
            };
            let value = T::from_ssz_bytes(bytes)?;
            // libssz tells the fork from the bytes by itself. Were it to read them as the
            // other one, the value would not be the one that was validated.
            if value.declared_fork() == Some(fork) {
                Ok(value)
            } else {
                Err(NOT_AN_ENCODING)
            }
        }
        Declarations::Same(_) => Err(refused::<T>(bytes)),
    }
}

/// The error for bytes the validator refused, which gives no reason. Every caller reports
/// that the bytes do not decode and not why.
const NOT_AN_ENCODING: DecodeError = DecodeError::EmptyInput;

/// libssz's own reason for refusing what the validator refused, when it has one.
fn refused<T: SszDecode>(bytes: &[u8]) -> DecodeError {
    T::from_ssz_bytes(bytes).err().unwrap_or(NOT_AN_ENCODING)
}

#[cfg(any(
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
))]
fn sha_instructions() -> bool {
    verity_ssz_sys::variant() == verity_ssz_sys::Variant::Sha
}

#[cfg(not(any(
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
)))]
fn sha_instructions() -> bool {
    false
}

#[cfg(any(
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
))]
macro_rules! declarations {
    (same $name:ident) => {
        Declarations::Same(&verity_ssz_sys::schemas::$name)
    };
    (per_fork $name:ident) => {
        Declarations::PerFork {
            gloas: &verity_ssz_sys::ns::gloas::$name,
            heze: &verity_ssz_sys::ns::heze::$name,
        }
    };
}

#[cfg(not(any(
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
)))]
macro_rules! declarations {
    ($kind:ident $name:ident) => {
        Declarations::Absent
    };
}

macro_rules! same {
    ($($name:ident,)*) => {
        $(impl BeaconSsz for $name {
            const DECLARATIONS: Declarations = declarations!(same $name);
        })*
    };
}

/// A container with a declaration per fork, and where its value says which.
macro_rules! per_fork {
    ($($name:ident: |$value:ident| $requests:expr,)*) => {
        $(impl BeaconSsz for $name {
            const DECLARATIONS: Declarations = declarations!(per_fork $name);

            fn declared_fork(&self) -> Option<DeclaredFork> {
                let $value = self;
                Some(if $requests.is_heze() {
                    DeclaredFork::Heze
                } else {
                    DeclaredFork::Gloas
                })
            }
        })*
    };
}

same! {
    AggregateAndProof,
    AttestationData,
    BeaconBlockHeader,
    BlsToExecutionChange,
    ContributionAndProof,
    DataColumnSidecar,
    ExecutionPayloadBid,
    ForkData,
    PayloadAttestationData,
    PayloadAttestationMessage,
    ProposerPreferences,
    SignedAggregateAndProof,
    SignedContributionAndProof,
    SignedExecutionPayloadBid,
    SignedProposerPreferences,
    SingleAttestation,
    SyncAggregatorSelectionData,
    SyncCommitteeMessage,
    VoluntaryExit,
    Withdrawals,
}

impl BeaconSsz for BeaconState {
    const DECLARATIONS: Declarations = declarations!(per_fork BeaconState);

    fn declared_fork(&self) -> Option<DeclaredFork> {
        Some(if self.is_heze() {
            DeclaredFork::Heze
        } else {
            DeclaredFork::Gloas
        })
    }

    /// From the trees of its validators and balances kept since the last state hashed.
    #[cfg(any(
        all(
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_os = "linux"
        ),
        all(target_arch = "aarch64", target_os = "macos"),
    ))]
    fn assembly_root(&self, schema: &'static Schema) -> Option<Bytes32> {
        state::root(schema, self.declared_fork()?, &self.to_ssz())
    }
}

per_fork! {
    ExecutionRequests: |requests| requests,
    BeaconBlockBody: |body| body,
    BeaconBlock: |block| block.body,
    SignedBeaconBlock: |signed| signed.message.body,
    ExecutionPayloadEnvelope: |envelope| envelope.execution_requests,
    SignedExecutionPayloadEnvelope: |signed| signed.message.execution_requests,
}

// What is hashed or decoded by itself and has no declaration: integers, byte strings, the
// state's root vectors.
impl BeaconSsz for u64 {}
impl<const N: usize> BeaconSsz for [u8; N] {}
impl<const N: usize> BeaconSsz for SszVector<Bytes32, N> {}
