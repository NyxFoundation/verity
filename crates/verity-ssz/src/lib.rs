//! SimpleSerialize for Verity.
//!
//! The codec and the Merkleization are [asm-ssz](https://github.com/bitminetech/asm-ssz),
//! vendored at commit `17375d1` under `vendor/` (see `vendor/README.md`) and assembled by the
//! build script. This crate adds what asm-ssz leaves to its caller:
//!
//! - [`descriptor`]: the `TypeDescriptor` of each type, built once per type.
//! - [`value`]: laying a Rust value out in asm-ssz's `Value` form, and reading one back.
//! - [`Ssz`] and the collection types in [`types`], which tie a Rust type to both.
//!
//! Encoding, decoding and hashing all go through asm-ssz; nothing here re-implements them.
//! The one rule checked on the Rust side is the declared limit of a progressive list or
//! bit list (ssz-specs 0.2.0), which asm-ssz's descriptor at this commit cannot express.

// asm-ssz calls `crypto_sha256`; the crate that assembles it has to be linked.
extern crate verity_crypto;

pub mod descriptor;
pub mod error;
mod macros;
mod raw;
pub mod types;
pub mod value;

use std::{
    any::TypeId,
    collections::HashMap,
    sync::{OnceLock, RwLock},
};

pub use descriptor::{Descriptor, TypeDef};
pub use error::{Error, Status};
pub use types::{
    Bitlist, Bitvector, ByteList, ByteVector, List, ProgressiveBitlist, ProgressiveList, U256,
    UNBOUNDED, Vector, active_fields,
};
use value::Writer;

/// An SSZ type, and its layout as an asm-ssz `Value`.
///
/// The three constants restate, at compile time, numbers [`descriptor::build`] computes for
/// the same type; `tests/` holds the two to each other.
pub trait Ssz: Sized + 'static {
    /// Whether the SSZ type is fixed size.
    const FIXED: bool;
    /// Bytes the type takes inside another value: its own bytes when fixed size, a `PartRef`
    /// otherwise.
    const MEM_SIZE: usize;
    const MEM_ALIGN: usize;

    fn def() -> TypeDef;

    /// Write the in-place form at `at`, inside the value that starts at `base`. A variable
    /// size type appends its part and writes the `PartRef`.
    fn store(&self, w: &mut Writer, base: usize, at: usize);

    /// Read the in-place form at `at`, inside the value that starts at `base`.
    fn load(buf: &[u8], base: usize, at: usize) -> Result<Self, Error>;

    /// Append a nested value. Variable size types only.
    fn store_value(&self, w: &mut Writer) {
        debug_assert!(!Self::FIXED);
        value::store_list_value(self, w);
    }

    /// Read the nested value at `at`. Variable size types only.
    fn load_value(buf: &[u8], at: usize) -> Result<Self, Error> {
        debug_assert!(!Self::FIXED);
        Self::load(buf, at, at + 8)
    }
}

/// The descriptor of `T`, built on first use and kept for the life of the process.
pub fn descriptor<T: Ssz>() -> Result<&'static Descriptor, Error> {
    static CACHE: OnceLock<RwLock<HashMap<TypeId, &'static Descriptor>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let id = TypeId::of::<T>();
    if let Some(found) = cache.read().unwrap_or_else(|e| e.into_inner()).get(&id) {
        return Ok(found);
    }
    let built: &'static Descriptor = Box::leak(Box::new(descriptor::build(&T::def())?));
    Ok(cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .entry(id)
        .or_insert(built))
}

/// The value buffer of `value`.
fn to_value<T: Ssz>(value: &T) -> Result<Vec<u64>, Error> {
    let mut w = Writer::new();
    if T::FIXED {
        let at = w.reserve(T::MEM_SIZE);
        value.store(&mut w, at, at);
    } else {
        value.store_value(&mut w);
    }
    w.finish()
}

/// The SSZ encoding of `value`.
pub fn encode<T: Ssz>(value: &T) -> Result<Vec<u8>, Error> {
    Ok(raw::serialize(descriptor::<T>()?, &to_value(value)?)?)
}

/// Decode an SSZ encoding. Accepts exactly the encodings ssz-specs accepts.
pub fn decode<T: Ssz>(bytes: &[u8]) -> Result<T, Error> {
    let words = raw::deserialize(descriptor::<T>()?, bytes)?;
    let buf = raw::as_bytes(&words);
    if T::FIXED {
        T::load(buf, 0, 0)
    } else {
        T::load_value(buf, 0)
    }
}

/// `hash_tree_root(value)`.
pub fn hash_tree_root<T: Ssz>(value: &T) -> Result<[u8; 32], Error> {
    Ok(raw::hash_tree_root(descriptor::<T>()?, &to_value(value)?)?)
}

/// The value buffer of `value`, as bytes. For tests that compare it with the one asm-ssz
/// builds from the encoding.
#[doc(hidden)]
pub fn value_bytes<T: Ssz>(value: &T) -> Result<Vec<u8>, Error> {
    Ok(raw::as_bytes(&to_value(value)?).to_vec())
}

/// The value buffer asm-ssz builds from `bytes`. For the same tests.
#[doc(hidden)]
pub fn decoded_value_bytes<T: Ssz>(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(raw::as_bytes(&raw::deserialize(descriptor::<T>()?, bytes)?).to_vec())
}
