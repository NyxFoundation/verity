//! One Rust type, one wire layout per fork: how the containers Heze and PQ reshape stay
//! single types.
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

/// How a container holds a layout's field of type `T`: as itself, as an `Option` that is
/// `Some` in every value of the forks that have the field, or — where PQ changes a nested
/// fixed-size shape — as the container's own form, converted on the way ([`Pq`]).
pub(super) trait Stored<T>: Sized {
    fn stored(&self) -> Field<'_, T>;
    fn store(value: T) -> Self;
}

impl<T> Stored<T> for T {
    fn stored(&self) -> Field<'_, T> {
        Field::Borrowed(self)
    }

    fn store(value: T) -> Self {
        value
    }
}

impl<T> Stored<T> for Option<T> {
    fn stored(&self) -> Field<'_, T> {
        match self {
            Some(value) => Field::Borrowed(value),
            // A layout is chosen only for a value that holds its fields (`is_heze`, `is_pq`).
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
                    $($field: <_ as $crate::beacon::layout::Stored<$ty>>::stored(&value.$field),)*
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

/// Implements the SSZ traits of a container over its layouts: the first whose predicate
/// the value satisfies, else the last. `$decode` is the container's `from_ssz_bytes`: it
/// tells the fork from the bytes.
macro_rules! forked {
    ($container:ident { $($is:ident => $layout:ident,)* _ => $base:ident }, $decode:expr) => {
        impl libssz::SszEncode for $container {
            fn is_fixed_size() -> bool {
                <$base<'static> as libssz::SszEncode>::is_fixed_size()
            }

            fn fixed_size() -> usize {
                <$base<'static> as libssz::SszEncode>::fixed_size()
            }

            fn encoded_len(&self) -> usize {
                $(if self.$is() {
                    return $layout::of(self).encoded_len();
                })*
                $base::of(self).encoded_len()
            }

            fn ssz_append(&self, buf: &mut Vec<u8>) {
                $(if self.$is() {
                    return $layout::of(self).ssz_append(buf);
                })*
                $base::of(self).ssz_append(buf);
            }
        }

        impl libssz::SszDecode for $container {
            fn is_fixed_size() -> bool {
                <$base<'static> as libssz::SszDecode>::is_fixed_size()
            }

            fn fixed_size() -> usize {
                <$base<'static> as libssz::SszDecode>::fixed_size()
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
                $(if self.$is() {
                    return $layout::of(self).hash_tree_root(hasher);
                })*
                $base::of(self).hash_tree_root(hasher)
            }
        }
    };
}
pub(super) use forked;

/// The two layouts and the SSZ traits of a `Signed*` container: a message and a BLS
/// signature before PQ, the message and a leanXMSS signature from it on. The signature's
/// length says which: it moves the first offset of a variable-size message, and the total
/// length of a fixed-size one.
macro_rules! signed {
    ($container:ident { message: $message:ty }, $gloas:ident, $pq:ident) => {
        $crate::beacon::layout::layout! {
            $gloas of $container {
                message: $message,
                signature: $crate::beacon::BlsSignature,
            }
            absent { xmss_signature: None, }
        }

        $crate::beacon::layout::layout! {
            $pq of $container {
                message: $message,
                xmss_signature: $crate::beacon::xmss::XmssSignature,
            }
            absent { signature: [0; 96], }
        }

        impl $container {
            /// Whether this carries a leanXMSS signature: the PQ form.
            #[must_use]
            pub const fn is_pq(&self) -> bool {
                self.xmss_signature.is_some()
            }
        }

        $crate::beacon::layout::forked!($container { is_pq => $pq, _ => $gloas }, |bytes| {
            let pq = if <$message as libssz::SszDecode>::is_fixed_size() {
                bytes.len()
                    == <$message as libssz::SszDecode>::fixed_size()
                        + $crate::beacon::xmss::XMSS_SIGNATURE_SIZE
            } else {
                $crate::beacon::layout::offset_at(bytes, 0)
                    == Some(4 + $crate::beacon::xmss::XMSS_SIGNATURE_SIZE)
            };
            if pq {
                $pq::from_ssz_bytes(bytes).map($pq::into_container)
            } else {
                $gloas::from_ssz_bytes(bytes).map($gloas::into_container)
            }
        });
    };
}
pub(super) use signed;

use libssz_types::{ProgressiveList, SszBitvector, SszVector};

use super::limit::Limited;
use super::preset::{
    MAX_COMMITTEES_PER_SLOT, MAX_COMMITTEES_PER_SLOT_PQ, PTC_SIZE, PTC_SIZE_PQ, PTC_WINDOW_LENGTH,
};
use crate::primitives::ValidatorIndex;

// --- The wire form of a fork inside a list --------------------------------------------------
//
// Where a fork changes a fixed-size shape that sits inside a list, the element type cannot
// say its fork — a list's element size is a property of the type. [`Pq`] wraps such a type
// as the wire form of the fork that `PQ_FORK_EPOCH` schedules, and a layout of that fork
// names `Pq<T>` where the container holds `T`.

/// A container in its PQ wire form, for the places a value cannot say its own fork: an
/// element of a list whose element size PQ changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pq<T>(pub T);

/// Implements the SSZ traits of `Pq<$container>` over the container's PQ layout.
macro_rules! pq_form {
    ($container:ident: $layout:ident) => {
        impl libssz::SszEncode for $crate::beacon::layout::Pq<$container> {
            fn is_fixed_size() -> bool {
                <$layout<'static> as libssz::SszEncode>::is_fixed_size()
            }

            fn fixed_size() -> usize {
                <$layout<'static> as libssz::SszEncode>::fixed_size()
            }

            fn encoded_len(&self) -> usize {
                $layout::of(&self.0).encoded_len()
            }

            fn ssz_append(&self, buf: &mut Vec<u8>) {
                $layout::of(&self.0).ssz_append(buf);
            }
        }

        impl libssz::SszDecode for $crate::beacon::layout::Pq<$container> {
            fn is_fixed_size() -> bool {
                <$layout<'static> as libssz::SszDecode>::is_fixed_size()
            }

            fn fixed_size() -> usize {
                <$layout<'static> as libssz::SszDecode>::fixed_size()
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
                <$layout<'static> as libssz::SszDecode>::from_ssz_bytes(bytes)
                    .map(|layout| Self(layout.into_container()))
            }
        }

        impl libssz_merkle::HashTreeRoot for $crate::beacon::layout::Pq<$container> {
            fn hash_tree_root(
                &self,
                hasher: &impl libssz_merkle::Sha256Hasher,
            ) -> libssz_merkle::Node {
                $layout::of(&self.0).hash_tree_root(hasher)
            }
        }
    };
}
pub(super) use pq_form;

impl<X: Clone> Stored<Pq<X>> for X {
    fn stored(&self) -> Field<'_, Pq<X>> {
        Field::Owned(Pq(self.clone()))
    }

    fn store(value: Pq<X>) -> Self {
        value.0
    }
}

impl<X: Clone> Stored<ProgressiveList<Pq<X>>> for ProgressiveList<X> {
    fn stored(&self) -> Field<'_, ProgressiveList<Pq<X>>> {
        Field::Owned(self.iter().cloned().map(Pq).collect::<Vec<_>>().into())
    }

    fn store(value: ProgressiveList<Pq<X>>) -> Self {
        value
            .into_iter()
            .map(|element| element.0)
            .collect::<Vec<_>>()
            .into()
    }
}

/// A list PQ bounds differently: the container keeps its own limit as a type, and the PQ
/// layout decodes against PQ's.
impl<X: Clone, const A: usize, const B: usize> Stored<Limited<ProgressiveList<Pq<X>>, B>>
    for Limited<ProgressiveList<X>, A>
{
    fn stored(&self) -> Field<'_, Limited<ProgressiveList<Pq<X>>, B>> {
        Field::Owned(self.iter().cloned().map(Pq).collect::<Vec<_>>().into())
    }

    fn store(value: Limited<ProgressiveList<Pq<X>>, B>) -> Self {
        value
            .into_iter()
            .map(|element| element.0)
            .collect::<Vec<_>>()
            .into()
    }
}

/// `CommitteeBits`: `MAX_COMMITTEES_PER_SLOT_PQ` bits in PQ, the first of the container's.
impl Stored<SszBitvector<MAX_COMMITTEES_PER_SLOT_PQ>> for SszBitvector<MAX_COMMITTEES_PER_SLOT> {
    fn stored(&self) -> Field<'_, SszBitvector<MAX_COMMITTEES_PER_SLOT_PQ>> {
        let mut bits = SszBitvector::new();
        for index in 0..MAX_COMMITTEES_PER_SLOT_PQ {
            let _ = bits.set(index, self.get(index) == Some(true));
        }
        Field::Owned(bits)
    }

    fn store(value: SszBitvector<MAX_COMMITTEES_PER_SLOT_PQ>) -> Self {
        let mut bits = Self::new();
        for index in 0..MAX_COMMITTEES_PER_SLOT_PQ {
            let _ = bits.set(index, value.get(index) == Some(true));
        }
        bits
    }
}

type PtcWindow<const SIZE: usize> = SszVector<SszVector<ValidatorIndex, SIZE>, PTC_WINDOW_LENGTH>;

/// `ptc_window`: PQ's committees have `PTC_SIZE_PQ` members. The container keeps each as
/// the first of `PTC_SIZE` entries, the rest zero.
impl Stored<PtcWindow<PTC_SIZE_PQ>> for PtcWindow<PTC_SIZE> {
    fn stored(&self) -> Field<'_, PtcWindow<PTC_SIZE_PQ>> {
        let window: Vec<SszVector<ValidatorIndex, PTC_SIZE_PQ>> = self
            .iter()
            .filter_map(|ptc| ptc[..PTC_SIZE_PQ].to_vec().try_into().ok())
            .collect();
        match window.try_into() {
            Ok(window) => Field::Owned(window),
            Err(_) => unreachable!("a vector's elements were mapped one for one"),
        }
    }

    fn store(value: PtcWindow<PTC_SIZE_PQ>) -> Self {
        let window: Vec<SszVector<ValidatorIndex, PTC_SIZE>> = value
            .iter()
            .filter_map(|ptc| {
                let mut members = ptc.to_vec();
                members.resize(PTC_SIZE, ValidatorIndex(0));
                members.try_into().ok()
            })
            .collect();
        match window.try_into() {
            Ok(window) => window,
            Err(_) => unreachable!("a vector's elements were mapped one for one"),
        }
    }
}
