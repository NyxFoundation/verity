/// Size of a shortest unsigned base-128 varint, including the zero value.
#[must_use]
pub fn varint_encoded_len(value: usize) -> usize {
    (usize::BITS - value.leading_zeros()).max(1).div_ceil(7) as usize
}
