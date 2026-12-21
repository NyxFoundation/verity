//! One Rust type, two wire layouts: how the containers Heze reshapes stay single types.
//!
//! Heze changes three Gloas containers and nothing else about them: `ExecutionRequests`
//! gains the two lists of post-quantum registration requests (EIP-8483), the beacon state
//! gains the two lists of registrations, and the block body and the state lose their eth1
//! fields (EIP-8015). They are progressive containers, so a removed field is a gap in
//! `active_fields` — the Heze root is the Gloas tree with those leaves zeroed and a
//! different bitvector mixed in.
//!
//! Verity keeps one type for each and lets the value say which fork it is of:
//! **a container is Heze exactly when it holds the lists Heze adds** — they are `Option`s,
//! `Some` in every Heze value and `None` in every Gloas one. The fields Heze removed stay
//! in the Rust type, hold their defaults in a Heze value, and are neither serialized nor
//! hashed. The transition therefore runs over one set of types, and no call site names a
//! fork.
//!
//! A *layout* is a private struct that borrows a container's fields in one fork's order
//! and derives the SSZ traits; the container's own impls pick the layout. Decoding picks
//! it from the bytes: the first offset of an SSZ container is the length of its fixed
//! part, and the two forks' fixed parts differ in length.

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Node, Sha256Hasher};

/// A layout's field: borrowed from a container to encode or hash it, owned when decoded.
pub(super) enum Field<'a, T> {
    Owned(T),
    Borrowed(&'a T),
}

impl<T: Clone> Field<'_, T> {
    pub(super) fn into_owned(self) -> T {
        match self {
            Self::Owned(value) => value,
            Self::Borrowed(value) => value.clone(),
        }
    }
}

impl<T> AsRef<T> for Field<'_, T> {
    fn as_ref(&self) -> &T {
        match self {
            Self::Owned(value) => value,
            Self::Borrowed(value) => value,
        }
    }
}

impl<T: SszEncode> SszEncode for Field<'_, T> {
    fn is_fixed_size() -> bool {
        T::is_fixed_size()
    }

    fn fixed_size() -> usize {
        T::fixed_size()
    }

    fn encoded_len(&self) -> usize {
        self.as_ref().encoded_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.as_ref().ssz_append(buf);
    }
}

impl<T: SszDecode> SszDecode for Field<'_, T> {
    fn is_fixed_size() -> bool {
        T::is_fixed_size()
    }

    fn fixed_size() -> usize {
        T::fixed_size()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        T::from_ssz_bytes(bytes).map(Self::Owned)
    }
}

impl<T: HashTreeRoot> HashTreeRoot for Field<'_, T> {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        self.as_ref().hash_tree_root(hasher)
    }

    fn is_basic_type() -> bool {
        T::is_basic_type()
    }
}

/// How a container holds a layout's field of type `T`: as itself, or — for a field Heze
/// adds — as an `Option` that is `Some` in every Heze value.
pub(super) trait Stored<T> {
    fn stored(&self) -> &T;
    fn store(value: T) -> Self;
}

impl<T> Stored<T> for T {
    fn stored(&self) -> &T {
        self
    }

    fn store(value: T) -> Self {
        value
    }
}

impl<T> Stored<T> for Option<T> {
    fn stored(&self) -> &T {
        match self {
            Some(value) => value,
            // The Heze layout is chosen only for a value that holds the field (`is_heze`).
            None => unreachable!("a layout that stores the field is chosen by its presence"),
        }
    }

    fn store(value: T) -> Self {
        Some(value)
    }
}

/// The little-endian offset at `position`, when the bytes reach that far.
pub(super) fn offset_at(bytes: &[u8], position: usize) -> Option<usize> {
    let raw: [u8; 4] = bytes.get(position..position + 4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(raw)).ok()
}

/// Declares one fork's layout of a container: its fields in that fork's order, and the
/// defaults of the container's fields the fork does not have.
macro_rules! layout {
    (
        $(#[$attr:meta])*
        $name:ident of $container:ident {
            $($field:ident: $ty:ty,)*
        }
        absent { $($absent:ident: $default:expr,)* }
    ) => {
        #[derive(libssz_derive::SszEncode, libssz_derive::SszDecode, libssz_derive::HashTreeRoot)]
        $(#[$attr])*
        struct $name<'a> {
            $($field: $crate::beacon::layout::Field<'a, $ty>,)*
        }

        impl<'a> $name<'a> {
            fn of(value: &'a $container) -> Self {
                Self {
                    $($field: $crate::beacon::layout::Field::Borrowed(
                        <_ as $crate::beacon::layout::Stored<$ty>>::stored(&value.$field),
                    ),)*
                }
            }

            fn into_container(self) -> $container {
                $container {
                    $($field: <_ as $crate::beacon::layout::Stored<$ty>>::store(
                        self.$field.into_owned(),
                    ),)*
                    $($absent: $default,)*
                }
            }
        }
    };
}
pub(super) use layout;

/// Implements the SSZ traits of a container over its two layouts. `$decode` is the
/// container's `from_ssz_bytes`: it tells the fork from the bytes.
macro_rules! forked {
    ($container:ident: $gloas:ident, $heze:ident, $decode:expr) => {
        impl libssz::SszEncode for $container {
            fn is_fixed_size() -> bool {
                false
            }

            fn fixed_size() -> usize {
                <$gloas<'static> as libssz::SszEncode>::fixed_size()
            }

            fn encoded_len(&self) -> usize {
                if self.is_heze() {
                    $heze::of(self).encoded_len()
                } else {
                    $gloas::of(self).encoded_len()
                }
            }

            fn ssz_append(&self, buf: &mut Vec<u8>) {
                if self.is_heze() {
                    $heze::of(self).ssz_append(buf);
                } else {
                    $gloas::of(self).ssz_append(buf);
                }
            }
        }

        impl libssz::SszDecode for $container {
            fn is_fixed_size() -> bool {
                false
            }

            fn fixed_size() -> usize {
                <$gloas<'static> as libssz::SszDecode>::fixed_size()
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
                let decode: fn(&[u8]) -> Result<Self, libssz::DecodeError> = $decode;
                decode(bytes)
            }
        }

        impl libssz_merkle::HashTreeRoot for $container {
            fn hash_tree_root(
                &self,
                hasher: &impl libssz_merkle::Sha256Hasher,
            ) -> libssz_merkle::Node {
                if self.is_heze() {
                    $heze::of(self).hash_tree_root(hasher)
                } else {
                    $gloas::of(self).hash_tree_root(hasher)
                }
            }
        }
    };
}
pub(super) use forked;
