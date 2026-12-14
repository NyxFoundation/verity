//! asm-ssz's `Value` form: how a Rust value is laid out in the buffer asm-ssz reads, and read
//! back from the buffer it writes.
//!
//! The rules are asm-ssz's `docs/reference/serialization.md`, "Type `Value`":
//!
//! - A fixed size type is stored in place, `MEM_SIZE` bytes at a multiple of `MEM_ALIGN`.
//! - A variable size type is stored in place as a `PartRef` (`offset`, `count`), 16 bytes at a
//!   multiple of 8. `offset` counts from the start of the value that holds it.
//! - A variable size *value* starts with its total size. A container value then holds its
//!   fields at their offsets; any other value holds one `PartRef` at byte 8. Parts follow, in
//!   field order, each starting at a multiple of 8.

use crate::{
    Ssz,
    descriptor::{LIST_VALUE_FIXED, PART_REF},
    error::Error,
    raw,
};

/// An append-only value buffer.
pub struct Writer {
    words: Vec<u64>,
    /// Bytes in use. Always a multiple of 8 between calls.
    len: usize,
    /// The first limit a value broke. asm-ssz does not check a value, so one is never
    /// handed to it once this is set.
    error: Option<Error>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self {
            words: Vec::new(),
            len: 0,
            error: None,
        }
    }

    pub(crate) fn finish(self) -> Result<Vec<u64>, Error> {
        match self.error {
            Some(e) => Err(e),
            None => Ok(self.words),
        }
    }

    /// Record that the value breaks a limit of its type.
    pub fn fail(&mut self, error: Error) {
        self.error.get_or_insert(error);
    }

    /// Append `bytes` zeroed bytes, rounded up to a multiple of 8, and return where they start.
    pub fn reserve(&mut self, bytes: usize) -> usize {
        let at = self.len;
        self.len += bytes.div_ceil(8) * 8;
        self.words.resize(self.len / 8, 0);
        at
    }

    /// The bytes of the buffer from `at`.
    pub fn bytes_mut(&mut self, at: usize, len: usize) -> &mut [u8] {
        &mut raw::as_bytes_mut(&mut self.words)[at..at + len]
    }

    pub fn put_u64(&mut self, at: usize, value: u64) {
        debug_assert_eq!(at % 8, 0);
        self.words[at / 8] = value;
    }

    /// Write the `PartRef` at `at` for a part that starts at `part`, inside the value at `base`.
    pub fn put_part_ref(&mut self, base: usize, at: usize, part: usize, count: usize) {
        self.put_u64(at, (part - base) as u64);
        self.put_u64(at + 8, count as u64);
    }

    /// Start a nested value with `fixed` bytes before its parts.
    pub fn begin(&mut self, fixed: usize) -> usize {
        self.reserve(fixed)
    }

    /// Close the nested value at `base`: everything appended since belongs to it.
    pub fn end(&mut self, base: usize) {
        let size = (self.len - base) as u64;
        self.put_u64(base, size);
    }
}

pub fn get_u64(buf: &[u8], at: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(word)
}

/// The `PartRef` at `at` inside the value at `base`: where the part starts in `buf`, and its
/// entry count.
pub fn get_part_ref(buf: &[u8], base: usize, at: usize) -> (usize, usize) {
    (
        base + get_u64(buf, at) as usize,
        get_u64(buf, at + 8) as usize,
    )
}

/// Store a variable size, non-container value: its size, one `PartRef`, the part.
pub fn store_list_value<T: Ssz>(value: &T, w: &mut Writer) {
    let base = w.begin(LIST_VALUE_FIXED as usize);
    value.store(w, base, base + 8);
    w.end(base);
}

/// Store the entries of a sequence as one part, and its `PartRef` at `at`.
pub fn store_entries<T: Ssz>(entries: &[T], w: &mut Writer, base: usize, at: usize) {
    let part = if T::FIXED {
        let part = w.reserve(entries.len() * T::MEM_SIZE);
        for (i, entry) in entries.iter().enumerate() {
            entry.store(w, part, part + i * T::MEM_SIZE);
        }
        part
    } else {
        let part = w.reserve(0);
        for entry in entries {
            entry.store_value(w);
        }
        part
    };
    w.put_part_ref(base, at, part, entries.len());
}

/// Load the entries of a sequence from the `PartRef` at `at`.
pub fn load_entries<T: Ssz>(buf: &[u8], base: usize, at: usize) -> Result<Vec<T>, Error> {
    let (part, count) = get_part_ref(buf, base, at);
    let mut entries = Vec::with_capacity(count);
    if T::FIXED {
        for i in 0..count {
            entries.push(T::load(buf, part, part + i * T::MEM_SIZE)?);
        }
    } else {
        let mut cursor = part;
        for _ in 0..count {
            entries.push(T::load_value(buf, cursor)?);
            cursor += get_u64(buf, cursor) as usize;
        }
    }
    Ok(entries)
}

/// Store raw bytes as one part, and its `PartRef` (with `count` entries) at `at`.
pub fn store_bytes(bytes: &[u8], count: usize, w: &mut Writer, base: usize, at: usize) {
    let part = w.reserve(bytes.len());
    w.bytes_mut(part, bytes.len()).copy_from_slice(bytes);
    w.put_part_ref(base, at, part, count);
}

/// Offsets of a container's fields in its value, where the fields end, and the largest
/// field alignment. `fields` holds each field's `(MEM_SIZE, MEM_ALIGN)`.
pub const fn container_layout<const N: usize>(
    fields: [(usize, usize); N],
    fixed: bool,
) -> ([usize; N], usize, usize) {
    let mut offsets = [0usize; N];
    let mut at: usize = if fixed { 0 } else { 8 };
    let mut largest = 1;
    let mut i = 0;
    while i < N {
        let (size, align) = fields[i];
        at = at.div_ceil(align) * align;
        offsets[i] = at;
        at += size;
        if align > largest {
            largest = align;
        }
        i += 1;
    }
    (offsets, at, largest)
}

/// `MEM_SIZE` of a variable size type.
pub const PART_REF_SIZE: usize = PART_REF as usize;
