//! The SSZ types that are not containers: basic types, byte and bit strings, sequences.
//!
//! Lengths and limits are const generics, so a type alias such as
//! `Vector<Root, SLOTS_PER_HISTORICAL_ROOT>` reads as the specification writes it.

use crate::{
    Ssz, TypeDef,
    error::Error,
    value::{PART_REF_SIZE, Writer, get_part_ref, load_entries, store_bytes, store_entries},
};

/// The limit of a progressive type that declares none (`LIMIT = None`).
pub const UNBOUNDED: usize = usize::MAX;

/// `ACTIVE_FIELDS` of a progressive container: `width` positions, all in use but `gaps`.
/// Mirrors the specification's `active_fields(width=..., gaps=(...))`.
pub fn active_fields(width: usize, gaps: &[usize]) -> Vec<bool> {
    (0..width).map(|i| !gaps.contains(&i)).collect()
}

fn check_limit(w: &mut Writer, limit: usize, actual: usize) {
    if actual > limit {
        w.fail(Error::Limit {
            limit: limit as u64,
            actual: actual as u64,
        });
    }
}

fn limit_ok(limit: usize, actual: usize) -> Result<(), Error> {
    if actual > limit {
        return Err(Error::Limit {
            limit: limit as u64,
            actual: actual as u64,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------- basic types

macro_rules! uint {
    ($t:ty, $width:expr) => {
        impl Ssz for $t {
            const FIXED: bool = true;
            const MEM_SIZE: usize = $width;
            const MEM_ALIGN: usize = $width;

            fn def() -> TypeDef {
                TypeDef::Uint($width)
            }

            fn store(&self, w: &mut Writer, _base: usize, at: usize) {
                w.bytes_mut(at, $width).copy_from_slice(&self.to_le_bytes());
            }

            fn load(buf: &[u8], _base: usize, at: usize) -> Result<Self, Error> {
                let mut bytes = [0u8; $width];
                bytes.copy_from_slice(&buf[at..at + $width]);
                Ok(<$t>::from_le_bytes(bytes))
            }
        }
    };
}

uint!(u8, 1);
uint!(u32, 4);
uint!(u64, 8);

/// `uint256`, as its 32 little-endian bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct U256(pub [u8; 32]);

impl Ssz for U256 {
    const FIXED: bool = true;
    const MEM_SIZE: usize = 32;
    const MEM_ALIGN: usize = 8;

    fn def() -> TypeDef {
        TypeDef::Uint(32)
    }

    fn store(&self, w: &mut Writer, _base: usize, at: usize) {
        w.bytes_mut(at, 32).copy_from_slice(&self.0);
    }

    fn load(buf: &[u8], _base: usize, at: usize) -> Result<Self, Error> {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&buf[at..at + 32]);
        Ok(Self(bytes))
    }
}

impl Ssz for bool {
    const FIXED: bool = true;
    const MEM_SIZE: usize = 1;
    const MEM_ALIGN: usize = 1;

    fn def() -> TypeDef {
        TypeDef::Boolean
    }

    fn store(&self, w: &mut Writer, _base: usize, at: usize) {
        w.bytes_mut(at, 1)[0] = u8::from(*self);
    }

    fn load(buf: &[u8], _base: usize, at: usize) -> Result<Self, Error> {
        Ok(buf[at] != 0)
    }
}

// ---------------------------------------------------------------- byte strings

/// `ByteVector[N]` (`BytesN`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ByteVector<const N: usize>(pub [u8; N]);

impl<const N: usize> ByteVector<N> {
    pub const ZERO: Self = Self([0u8; N]);

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> Default for ByteVector<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> From<[u8; N]> for ByteVector<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> AsRef<[u8]> for ByteVector<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn write_hex(f: &mut core::fmt::Formatter<'_>, bytes: &[u8]) -> core::fmt::Result {
    f.write_str("0x")?;
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

impl<const N: usize> core::fmt::Debug for ByteVector<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_hex(f, &self.0)
    }
}

impl<const N: usize> core::fmt::Display for ByteVector<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_hex(f, &self.0)
    }
}

impl<const N: usize> Ssz for ByteVector<N> {
    const FIXED: bool = true;
    const MEM_SIZE: usize = N;
    const MEM_ALIGN: usize = 1;

    fn def() -> TypeDef {
        TypeDef::ByteVector(N as u64)
    }

    fn store(&self, w: &mut Writer, _base: usize, at: usize) {
        w.bytes_mut(at, N).copy_from_slice(&self.0);
    }

    fn load(buf: &[u8], _base: usize, at: usize) -> Result<Self, Error> {
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(&buf[at..at + N]);
        Ok(Self(bytes))
    }
}

/// `ByteList[N]`.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct ByteList<const N: usize>(pub Vec<u8>);

impl<const N: usize> core::fmt::Debug for ByteList<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_hex(f, &self.0)
    }
}

impl<const N: usize> Ssz for ByteList<N> {
    const FIXED: bool = false;
    const MEM_SIZE: usize = PART_REF_SIZE;
    const MEM_ALIGN: usize = 8;

    fn def() -> TypeDef {
        TypeDef::ByteList(N as u64)
    }

    fn store(&self, w: &mut Writer, base: usize, at: usize) {
        check_limit(w, N, self.0.len());
        store_bytes(&self.0, self.0.len(), w, base, at);
    }

    fn load(buf: &[u8], base: usize, at: usize) -> Result<Self, Error> {
        let (part, count) = get_part_ref(buf, base, at);
        Ok(Self(buf[part..part + count].to_vec()))
    }
}

// ---------------------------------------------------------------- bit strings

/// Bits in SSZ order: bit `i` is bit `i % 8` of byte `i / 8`. Unused bits of the last byte
/// are zero.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Bits {
    bytes: Vec<u8>,
    len: usize,
}

impl Bits {
    fn zeros(len: usize) -> Self {
        Self {
            bytes: vec![0; len.div_ceil(8)],
            len,
        }
    }

    fn get(&self, i: usize) -> bool {
        i < self.len && self.bytes[i / 8] >> (i % 8) & 1 == 1
    }

    fn set(&mut self, i: usize, bit: bool) {
        assert!(
            i < self.len,
            "bit {i} is outside a bit string of {} bits",
            self.len
        );
        if bit {
            self.bytes[i / 8] |= 1 << (i % 8);
        } else {
            self.bytes[i / 8] &= !(1 << (i % 8));
        }
    }

    fn push(&mut self, bit: bool) {
        if self.len.is_multiple_of(8) {
            self.bytes.push(0);
        }
        self.len += 1;
        self.set(self.len - 1, bit);
    }

    fn from_bools(bits: &[bool]) -> Self {
        let mut out = Self::zeros(bits.len());
        for (i, bit) in bits.iter().enumerate() {
            out.set(i, *bit);
        }
        out
    }

    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for i in 0..self.len {
            f.write_str(if self.get(i) { "1" } else { "0" })?;
        }
        Ok(())
    }
}

macro_rules! bit_accessors {
    () => {
        pub fn len(&self) -> usize {
            self.0.len
        }

        pub fn is_empty(&self) -> bool {
            self.0.len == 0
        }

        /// Bit `i`; `false` past the end.
        pub fn get(&self, i: usize) -> bool {
            self.0.get(i)
        }

        /// Set bit `i`. Panics when `i` is past the end.
        pub fn set(&mut self, i: usize, bit: bool) {
            self.0.set(i, bit);
        }

        pub fn iter(&self) -> impl Iterator<Item = bool> + '_ {
            (0..self.0.len).map(|i| self.0.get(i))
        }

        pub fn count_ones(&self) -> usize {
            self.0.bytes.iter().map(|b| b.count_ones() as usize).sum()
        }

        /// The bits as bytes, in SSZ bit order, without a delimiter bit.
        pub fn as_bytes(&self) -> &[u8] {
            &self.0.bytes
        }
    };
}

/// `BitVector[N]`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Bitvector<const N: usize>(Bits);

impl<const N: usize> Bitvector<N> {
    bit_accessors!();

    pub fn from_bools(bits: [bool; N]) -> Self {
        Self(Bits::from_bools(&bits))
    }
}

impl<const N: usize> Default for Bitvector<N> {
    fn default() -> Self {
        Self(Bits::zeros(N))
    }
}

impl<const N: usize> core::fmt::Debug for Bitvector<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl<const N: usize> Ssz for Bitvector<N> {
    const FIXED: bool = true;
    const MEM_SIZE: usize = N.div_ceil(8);
    const MEM_ALIGN: usize = 1;

    fn def() -> TypeDef {
        TypeDef::BitVector(N as u64)
    }

    fn store(&self, w: &mut Writer, _base: usize, at: usize) {
        w.bytes_mut(at, Self::MEM_SIZE)
            .copy_from_slice(&self.0.bytes);
    }

    fn load(buf: &[u8], _base: usize, at: usize) -> Result<Self, Error> {
        Ok(Self(Bits {
            bytes: buf[at..at + Self::MEM_SIZE].to_vec(),
            len: N,
        }))
    }
}

fn store_bits(bits: &Bits, w: &mut Writer, base: usize, at: usize) {
    store_bytes(&bits.bytes, bits.len, w, base, at);
}

fn load_bits(buf: &[u8], base: usize, at: usize) -> Bits {
    let (part, len) = get_part_ref(buf, base, at);
    Bits {
        bytes: buf[part..part + len.div_ceil(8)].to_vec(),
        len,
    }
}

macro_rules! bit_list {
    ($(#[$meta:meta])* $name:ident, $limit:ident, $def:expr) => {
        $(#[$meta])*
        #[derive(Clone, Default, PartialEq, Eq, Hash)]
        pub struct $name<const $limit: usize>(Bits);

        impl<const $limit: usize> $name<$limit> {
            bit_accessors!();

            /// `len` zero bits. The limit is checked when the value is encoded or hashed.
            pub fn zeros(len: usize) -> Self {
                Self(Bits::zeros(len))
            }

            pub fn from_bools(bits: &[bool]) -> Self {
                Self(Bits::from_bools(bits))
            }

            pub fn push(&mut self, bit: bool) {
                self.0.push(bit);
            }
        }

        impl<const $limit: usize> core::fmt::Debug for $name<$limit> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                self.0.fmt(f)
            }
        }

        impl<const $limit: usize> Ssz for $name<$limit> {
            const FIXED: bool = false;
            const MEM_SIZE: usize = PART_REF_SIZE;
            const MEM_ALIGN: usize = 8;

            fn def() -> TypeDef {
                $def
            }

            fn store(&self, w: &mut Writer, base: usize, at: usize) {
                check_limit(w, $limit, self.0.len);
                store_bits(&self.0, w, base, at);
            }

            fn load(buf: &[u8], base: usize, at: usize) -> Result<Self, Error> {
                let bits = load_bits(buf, base, at);
                limit_ok($limit, bits.len)?;
                Ok(Self(bits))
            }
        }
    };
}

bit_list!(
    /// `BitList[N]`.
    Bitlist, N, TypeDef::BitList(N as u64)
);
bit_list!(
    /// `ProgressiveBitList` with `LIMIT`; [`UNBOUNDED`] for none.
    ProgressiveBitlist, LIMIT, TypeDef::ProgressiveBitList
);

// ---------------------------------------------------------------- sequences

/// `Vector[T, N]`. Holds exactly `N` entries.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Vector<T, const N: usize>(Vec<T>);

impl<T, const N: usize> Vector<T, N> {
    pub fn iter(&self) -> core::slice::Iter<'_, T> {
        self.0.iter()
    }

    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, T> {
        self.0.iter_mut()
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// The entries, to change in place. The length cannot change through a slice.
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Default + Clone, const N: usize> Default for Vector<T, N> {
    fn default() -> Self {
        Self(vec![T::default(); N])
    }
}

impl<T, const N: usize> TryFrom<Vec<T>> for Vector<T, N> {
    type Error = Error;

    fn try_from(entries: Vec<T>) -> Result<Self, Error> {
        if entries.len() != N {
            return Err(Error::Limit {
                limit: N as u64,
                actual: entries.len() as u64,
            });
        }
        Ok(Self(entries))
    }
}

impl<T, const N: usize> core::ops::Index<usize> for Vector<T, N> {
    type Output = T;

    fn index(&self, i: usize) -> &T {
        &self.0[i]
    }
}

impl<T, const N: usize> core::ops::IndexMut<usize> for Vector<T, N> {
    fn index_mut(&mut self, i: usize) -> &mut T {
        &mut self.0[i]
    }
}

impl<T: core::fmt::Debug, const N: usize> core::fmt::Debug for Vector<T, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: Ssz, const N: usize> Ssz for Vector<T, N> {
    const FIXED: bool = T::FIXED;
    const MEM_SIZE: usize = if T::FIXED {
        N * T::MEM_SIZE
    } else {
        PART_REF_SIZE
    };
    const MEM_ALIGN: usize = if T::FIXED { T::MEM_ALIGN } else { 8 };

    fn def() -> TypeDef {
        TypeDef::Vector(Box::new(T::def()), N as u64)
    }

    fn store(&self, w: &mut Writer, base: usize, at: usize) {
        if T::FIXED {
            for (i, entry) in self.0.iter().enumerate() {
                entry.store(w, base, at + i * T::MEM_SIZE);
            }
        } else {
            store_entries(&self.0, w, base, at);
        }
    }

    fn load(buf: &[u8], base: usize, at: usize) -> Result<Self, Error> {
        if T::FIXED {
            (0..N)
                .map(|i| T::load(buf, base, at + i * T::MEM_SIZE))
                .collect::<Result<_, _>>()
                .map(Self)
        } else {
            load_entries(buf, base, at).map(Self)
        }
    }
}

macro_rules! list {
    ($(#[$meta:meta])* $name:ident, $limit:ident, $def:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name<T, const $limit: usize>(pub Vec<T>);

        impl<T, const $limit: usize> Default for $name<T, $limit> {
            fn default() -> Self {
                Self(Vec::new())
            }
        }

        impl<T, const $limit: usize> From<Vec<T>> for $name<T, $limit> {
            /// The limit is checked when the value is encoded or hashed.
            fn from(entries: Vec<T>) -> Self {
                Self(entries)
            }
        }

        impl<T, const $limit: usize> core::ops::Deref for $name<T, $limit> {
            type Target = Vec<T>;

            fn deref(&self) -> &Vec<T> {
                &self.0
            }
        }

        impl<T, const $limit: usize> core::ops::DerefMut for $name<T, $limit> {
            fn deref_mut(&mut self) -> &mut Vec<T> {
                &mut self.0
            }
        }

        impl<T: core::fmt::Debug, const $limit: usize> core::fmt::Debug for $name<T, $limit> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                self.0.fmt(f)
            }
        }

        impl<T: Ssz, const $limit: usize> Ssz for $name<T, $limit> {
            const FIXED: bool = false;
            const MEM_SIZE: usize = PART_REF_SIZE;
            const MEM_ALIGN: usize = 8;

            fn def() -> TypeDef {
                let element = Box::new(T::def());
                $def(element)
            }

            fn store(&self, w: &mut Writer, base: usize, at: usize) {
                check_limit(w, $limit, self.0.len());
                store_entries(&self.0, w, base, at);
            }

            fn load(buf: &[u8], base: usize, at: usize) -> Result<Self, Error> {
                let entries = load_entries(buf, base, at)?;
                limit_ok($limit, entries.len())?;
                Ok(Self(entries))
            }
        }
    };
}

list!(
    /// `List[T, N]`.
    List, N, |element| TypeDef::List(element, N as u64)
);
list!(
    /// `ProgressiveList[T]` with `LIMIT`; [`UNBOUNDED`] for none.
    ProgressiveList, LIMIT, TypeDef::ProgressiveList
);
