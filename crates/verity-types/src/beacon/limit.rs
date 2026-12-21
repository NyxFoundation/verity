//! The `LIMIT` a progressive list or bitlist type declares.
//!
//! A `ProgressiveList` has no capacity in its Merkle shape, so where the specification
//! bounds one it does so on the type (`class Attestations(ProgressiveList[Attestation])`
//! with `LIMIT = MAX_ATTESTATIONS_ELECTRA`) and a decoder must refuse a longer value.
//! [`Limited`] is that: the list, and a decoder that refuses more than `LIMIT` elements.
//! Serialization and hashing are the list's own.
//!
//! The limit is held at the decoder and nowhere else. A value built in memory is not
//! checked: what this node builds it fills from pools it caps itself, and a block or
//! payload that arrives was decoded.

use core::ops::{Deref, DerefMut};

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Node, Sha256Hasher};
use libssz_types::{ProgressiveBitlist, ProgressiveList};

/// A progressive list or bitlist `L` of at most `LIMIT` elements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limited<L, const LIMIT: usize>(L);

/// How many elements a list holds: what a limit is counted in.
pub trait Length {
    /// The number of elements.
    fn length(&self) -> usize;
}

impl<T> Length for ProgressiveList<T> {
    fn length(&self) -> usize {
        self.len()
    }
}

impl Length for ProgressiveBitlist {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<L: Default, const LIMIT: usize> Limited<L, LIMIT> {
    /// The empty list.
    #[must_use]
    pub fn new() -> Self {
        Self(L::default())
    }
}

impl<L, const LIMIT: usize> Limited<L, LIMIT> {
    /// The list, without its limit.
    pub fn into_list(self) -> L {
        self.0
    }
}

impl<T, const LIMIT: usize> Limited<ProgressiveList<T>, LIMIT> {
    /// The elements.
    #[must_use]
    pub fn into_inner(self) -> Vec<T> {
        self.0.into_inner()
    }
}

impl<L, const LIMIT: usize> Deref for Limited<L, LIMIT> {
    type Target = L;

    fn deref(&self) -> &L {
        &self.0
    }
}

impl<L, const LIMIT: usize> DerefMut for Limited<L, LIMIT> {
    fn deref_mut(&mut self) -> &mut L {
        &mut self.0
    }
}

impl<T, const LIMIT: usize> From<Vec<T>> for Limited<ProgressiveList<T>, LIMIT> {
    fn from(elements: Vec<T>) -> Self {
        Self(ProgressiveList::from(elements))
    }
}

impl<T, const LIMIT: usize> From<ProgressiveList<T>> for Limited<ProgressiveList<T>, LIMIT> {
    fn from(list: ProgressiveList<T>) -> Self {
        Self(list)
    }
}

impl<const LIMIT: usize> From<ProgressiveBitlist> for Limited<ProgressiveBitlist, LIMIT> {
    fn from(bits: ProgressiveBitlist) -> Self {
        Self(bits)
    }
}

impl<T, const LIMIT: usize> IntoIterator for Limited<ProgressiveList<T>, LIMIT> {
    type Item = T;
    type IntoIter = <ProgressiveList<T> as IntoIterator>::IntoIter;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T, const LIMIT: usize> IntoIterator for &'a Limited<ProgressiveList<T>, LIMIT> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<L: SszEncode, const LIMIT: usize> SszEncode for Limited<L, LIMIT> {
    fn is_fixed_size() -> bool {
        L::is_fixed_size()
    }

    fn fixed_size() -> usize {
        L::fixed_size()
    }

    fn encoded_len(&self) -> usize {
        self.0.encoded_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.0.ssz_append(buf);
    }
}

impl<L: SszDecode + Length, const LIMIT: usize> SszDecode for Limited<L, LIMIT> {
    fn is_fixed_size() -> bool {
        L::is_fixed_size()
    }

    fn fixed_size() -> usize {
        L::fixed_size()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let list = L::from_ssz_bytes(bytes)?;
        // libssz has no error for a list that is too long; this one names both counts.
        if list.length() > LIMIT {
            return Err(DecodeError::InvalidByteLength {
                expected: LIMIT,
                got: list.length(),
            });
        }
        Ok(Self(list))
    }
}

impl<L: HashTreeRoot, const LIMIT: usize> HashTreeRoot for Limited<L, LIMIT> {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        self.0.hash_tree_root(hasher)
    }

    fn is_basic_type() -> bool {
        L::is_basic_type()
    }
}

#[cfg(test)]
mod tests {
    use libssz_merkle::Sha2Hasher;

    use super::*;

    type AtMostTwo = Limited<ProgressiveList<u64>, 2>;

    #[test]
    fn should_decode_a_list_at_its_limit_and_refuse_one_past_it() {
        let at_limit = ProgressiveList::from(vec![1u64, 2]);
        let decoded = AtMostTwo::from_ssz_bytes(&at_limit.to_ssz()).expect("at the limit");
        assert_eq!(decoded.len(), 2);

        let over_limit = ProgressiveList::from(vec![1u64, 2, 3]);
        assert!(AtMostTwo::from_ssz_bytes(&over_limit.to_ssz()).is_err());
    }

    #[test]
    fn should_serialize_and_hash_as_the_list_it_holds() {
        let list = ProgressiveList::from(vec![7u64, 9]);
        let limited = AtMostTwo::from(vec![7u64, 9]);
        assert_eq!(limited.to_ssz(), list.to_ssz());
        assert_eq!(
            limited.hash_tree_root(&Sha2Hasher),
            list.hash_tree_root(&Sha2Hasher)
        );
    }

    #[test]
    fn should_refuse_a_bitlist_past_its_limit() {
        type Bits = Limited<ProgressiveBitlist, 3>;
        assert!(Bits::from_ssz_bytes(&ProgressiveBitlist::with_length(3).to_ssz()).is_ok());
        assert!(Bits::from_ssz_bytes(&ProgressiveBitlist::with_length(4).to_ssz()).is_err());
    }
}
