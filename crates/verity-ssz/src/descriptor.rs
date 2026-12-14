//! Type descriptors: the structural description of an SSZ type, and its compilation into the
//! binary `TypeDescriptor` asm-ssz reads.
//!
//! [`build`] is a port of asm-ssz's reference builder (`tests/generator/descriptor.py`). The
//! layout rules are asm-ssz's `docs/reference/serialization.md`; the field offsets are
//! `include/ssz.inc`. asm-ssz does not check a descriptor, so everything it relies on is
//! established here.

use std::collections::HashMap;

/// The structure of an SSZ type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TypeDef {
    /// `uintN`, by byte width: 1, 4, 8 or 32.
    Uint(u64),
    Boolean,
    ByteVector(u64),
    ByteList(u64),
    BitVector(u64),
    BitList(u64),
    /// EIP-7916 progressive bit list. A declared limit is enforced by the Rust type.
    ProgressiveBitList,
    Vector(Box<TypeDef>, u64),
    List(Box<TypeDef>, u64),
    /// EIP-7916 progressive list. A declared limit is enforced by the Rust type.
    ProgressiveList(Box<TypeDef>),
    Container(Vec<TypeDef>),
    /// EIP-7495 progressive container: its fields, and its `ACTIVE_FIELDS` bits.
    ProgressiveContainer(Vec<TypeDef>, Vec<bool>),
}

const KIND_UINT: u64 = 1;
const KIND_BOOLEAN: u64 = 2;
const KIND_BYTE_VECTOR: u64 = 3;
const KIND_BYTE_LIST: u64 = 4;
const KIND_BIT_VECTOR: u64 = 5;
const KIND_BIT_LIST: u64 = 6;
const KIND_VECTOR: u64 = 7;
const KIND_LIST: u64 = 8;
const KIND_CONTAINER: u64 = 9;

/// So that the byte count `(bits + 7) / 8` fits in 64 bits.
const BIT_LENGTH_MAX: u64 = u64::MAX - 7;
/// `SSZ_CHUNKS_SPINE`: the leaves of a progressive type go on a spine.
const CHUNKS_SPINE: u64 = u64::MAX;
/// Length of a progressive list node.
const LIST_LENGTH_SPINE: u64 = u64::MAX;
/// Most chunks of a bounded type: tree depth at most 63.
const BOUNDED_CHUNKS_MAX: u64 = 1 << 63;
/// `SSZ_FIELD_POSITION_SHIFT`.
const POSITION_SHIFT: u64 = 8;
/// `SSZ_DEPTH_SPINE`.
const SPINE_DEPTH: u64 = 64;
const DESC_FIXED: u64 = 48;
const NODE_STRIDE: u64 = 72;
const FIELD_STRIDE: u64 = 32;
pub(crate) const PART_REF: u64 = 16;
pub(crate) const LIST_VALUE_FIXED: u64 = 24;
const CHUNK: u64 = 32;
/// `SSZ_LEVEL_SIZE`.
const LEVEL_SIZE: u64 = 96;
/// `SSZ_SCR_WORK`: the root level's work area starts here.
const SCRATCH_WORK: u64 = 256;
/// Nested types; this bounds asm-ssz's stack use.
const MAX_LEVELS: u64 = 12;

/// Why a type has no descriptor. Each is a defect in a type definition, not in a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    UintWidth(u64),
    ZeroLength,
    BitLength(u64),
    TooManyChunks,
    EmptyContainer,
    ActiveFields,
    TooManyLevels(u64),
    Overflow,
}

impl core::fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UintWidth(w) => write!(f, "a uint of {w} bytes is outside asm-ssz's scope"),
            Self::ZeroLength => f.write_str("a vector of length 0 has no descriptor"),
            Self::BitLength(n) => write!(f, "{n} bits exceed the bit length limit"),
            Self::TooManyChunks => f.write_str("a bounded type has more than 2^63 chunks"),
            Self::EmptyContainer => f.write_str("a container has no fields"),
            Self::ActiveFields => {
                f.write_str("ACTIVE_FIELDS does not match the fields of a progressive container")
            }
            Self::TooManyLevels(n) => write!(f, "{n} nested types, the limit is {MAX_LEVELS}"),
            Self::Overflow => f.write_str("a size does not fit in 64 bits"),
        }
    }
}

impl std::error::Error for DescriptorError {}

/// One field record: node of the field type, offset in the container value, offset in the SSZ
/// fixed part, flags.
#[derive(Clone, Copy, Debug)]
struct Field {
    node: usize,
    mem_offset: u64,
    ssz_offset: u64,
    flags: u64,
}

#[derive(Clone, Debug)]
struct Node {
    kind: u64,
    length: u64,
    /// Element node of a vector or list.
    element: Option<usize>,
    ssz: u64,
    mem: u64,
    align: u64,
    value_fixed: u64,
    chunks: u64,
    work: u64,
    levels: u64,
    fields: Vec<Field>,
    basic: bool,
}

/// A compiled descriptor: the buffer asm-ssz reads, plus the numbers of the root type the
/// caller needs to size its own buffers.
#[derive(Clone, Debug)]
pub struct Descriptor {
    words: Vec<u64>,
    /// Scratch bytes every function needs for the root type.
    pub scratch: u64,
    /// SSZ size of the root type when it is fixed size, else 0.
    pub ssz_size: u64,
    /// Bytes a fixed size root type takes as a value.
    pub mem_size: u64,
}

impl Descriptor {
    pub(crate) fn as_ptr(&self) -> *const u64 {
        self.words.as_ptr()
    }

    /// The descriptor as asm-ssz reads it, little endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

fn ceil_div(a: u128, b: u128) -> u128 {
    a.div_ceil(b)
}

fn round_up(a: u64, b: u64) -> u64 {
    a.div_ceil(b) * b
}

/// `ceil(log2(chunks))`, the depth of the tree at a type's own level.
fn tree_depth(chunks: u64) -> u64 {
    if chunks > 1 {
        u64::from(64 - (chunks - 1).leading_zeros())
    } else {
        0
    }
}

fn children(def: &TypeDef) -> Vec<&TypeDef> {
    match def {
        TypeDef::Container(fields) | TypeDef::ProgressiveContainer(fields, _) => {
            fields.iter().collect()
        }
        TypeDef::Vector(e, _) | TypeDef::List(e, _) | TypeDef::ProgressiveList(e) => vec![e],
        TypeDef::Uint(_)
        | TypeDef::Boolean
        | TypeDef::ByteVector(_)
        | TypeDef::ByteList(_)
        | TypeDef::BitVector(_)
        | TypeDef::BitList(_)
        | TypeDef::ProgressiveBitList => Vec::new(),
    }
}

/// Every type reachable from `root`, each once, children before the types that hold them.
fn post_order(root: &TypeDef) -> Vec<&TypeDef> {
    fn visit<'a>(
        def: &'a TypeDef,
        seen: &mut HashMap<&'a TypeDef, ()>,
        post: &mut Vec<&'a TypeDef>,
    ) {
        if seen.contains_key(def) {
            return;
        }
        seen.insert(def, ());
        for child in children(def) {
            visit(child, seen, post);
        }
        post.push(def);
    }
    let mut seen = HashMap::new();
    let mut post = Vec::new();
    visit(root, &mut seen, &mut post);
    post
}

fn chunk_count(n: u128) -> Result<u64, DescriptorError> {
    u64::try_from(n).map_err(|_| DescriptorError::TooManyChunks)
}

/// Compile `root` into a descriptor.
pub fn build(root: &TypeDef) -> Result<Descriptor, DescriptorError> {
    // `post` has children first. asm-ssz wants a holder at a lower node index than what it
    // holds, so node index = position in the reversed order.
    let post = post_order(root);
    let count = post.len();
    let index: HashMap<&TypeDef, usize> = post
        .iter()
        .enumerate()
        .map(|(i, def)| (*def, count - 1 - i))
        .collect();

    // Indexed by node index; filled from the highest index (children) down.
    let mut nodes: Vec<Option<Node>> = vec![None; count];
    for (i, def) in post.iter().enumerate() {
        let at = count - 1 - i;
        let get = |d: &TypeDef| -> &Node {
            nodes[index[d]]
                .as_ref()
                .expect("children are built before their holder")
        };
        let mut n = Node {
            kind: 0,
            length: 0,
            element: None,
            ssz: 0,
            mem: PART_REF,
            align: 8,
            value_fixed: 0,
            chunks: 0,
            work: 0,
            levels: 0,
            fields: Vec::new(),
            basic: false,
        };
        let mut value_fixed = None;
        match def {
            TypeDef::Boolean => {
                (n.kind, n.length, n.ssz, n.mem, n.align, n.chunks) = (KIND_BOOLEAN, 1, 1, 1, 1, 1);
                n.basic = true;
            }
            TypeDef::Uint(w) => {
                if ![1, 4, 8, 32].contains(w) {
                    return Err(DescriptorError::UintWidth(*w));
                }
                (n.kind, n.length, n.ssz, n.mem, n.align, n.chunks) =
                    (KIND_UINT, *w, *w, *w, (*w).min(8), 1);
                n.basic = true;
            }
            TypeDef::ByteVector(length) => {
                if *length == 0 {
                    return Err(DescriptorError::ZeroLength);
                }
                (n.kind, n.length, n.ssz, n.mem, n.align) =
                    (KIND_BYTE_VECTOR, *length, *length, *length, 1);
                n.chunks = length.div_ceil(CHUNK);
            }
            TypeDef::ByteList(limit) => {
                (n.kind, n.length) = (KIND_BYTE_LIST, *limit);
                n.chunks = limit.div_ceil(CHUNK);
            }
            TypeDef::BitVector(length) => {
                if *length == 0 {
                    return Err(DescriptorError::ZeroLength);
                }
                if *length > BIT_LENGTH_MAX {
                    return Err(DescriptorError::BitLength(*length));
                }
                let width = length.div_ceil(8);
                (n.kind, n.length, n.ssz, n.mem, n.align) =
                    (KIND_BIT_VECTOR, *length, width, width, 1);
                n.chunks = length.div_ceil(256);
            }
            TypeDef::ProgressiveBitList => {
                (n.kind, n.length, n.chunks) = (KIND_BIT_LIST, BIT_LENGTH_MAX, CHUNKS_SPINE);
            }
            TypeDef::BitList(limit) => {
                if *limit > BIT_LENGTH_MAX {
                    return Err(DescriptorError::BitLength(*limit));
                }
                (n.kind, n.length) = (KIND_BIT_LIST, *limit);
                n.chunks = limit.div_ceil(256);
            }
            TypeDef::ProgressiveList(element) => {
                (n.kind, n.length, n.chunks) = (KIND_LIST, LIST_LENGTH_SPINE, CHUNKS_SPINE);
                n.element = Some(index[&**element]);
            }
            TypeDef::Vector(element, length) | TypeDef::List(element, length) => {
                let e = get(element);
                let is_vector = matches!(def, TypeDef::Vector(..));
                if is_vector && *length == 0 {
                    return Err(DescriptorError::ZeroLength);
                }
                n.kind = if is_vector { KIND_VECTOR } else { KIND_LIST };
                n.length = *length;
                n.element = Some(index[&**element]);
                n.chunks = if e.basic {
                    chunk_count(ceil_div(
                        u128::from(*length) * u128::from(e.ssz),
                        u128::from(CHUNK),
                    ))?
                } else {
                    *length
                };
                if is_vector && e.ssz != 0 {
                    n.ssz = length.checked_mul(e.ssz).ok_or(DescriptorError::Overflow)?;
                    n.mem = length.checked_mul(e.mem).ok_or(DescriptorError::Overflow)?;
                    n.align = e.align;
                }
            }
            TypeDef::Container(fields) | TypeDef::ProgressiveContainer(fields, _) => {
                if fields.is_empty() {
                    return Err(DescriptorError::EmptyContainer);
                }
                let positions: Option<Vec<u64>> = match def {
                    TypeDef::ProgressiveContainer(_, active) => {
                        let positions: Vec<u64> = active
                            .iter()
                            .enumerate()
                            .filter(|(_, bit)| **bit)
                            .map(|(i, _)| i as u64)
                            .collect();
                        // The last field sits at the last layout position, and positions
                        // stay below 256.
                        if positions.len() != fields.len()
                            || active.last() != Some(&true)
                            || active.len() > 256
                        {
                            return Err(DescriptorError::ActiveFields);
                        }
                        Some(positions)
                    }
                    _ => None,
                };
                let variable = fields.iter().any(|f| get(f).ssz == 0);
                let mut at_mem = if variable { 8 } else { 0 };
                let (mut ssz_at, mut largest) = (0u64, 1u64);
                for (k, f) in fields.iter().enumerate() {
                    let field = get(f);
                    at_mem = round_up(at_mem, field.align);
                    let position = positions.as_ref().map_or(0, |p| p[k] << POSITION_SHIFT);
                    n.fields.push(Field {
                        node: index[f],
                        mem_offset: at_mem,
                        ssz_offset: ssz_at,
                        flags: u64::from(field.ssz == 0) | position,
                    });
                    at_mem = at_mem
                        .checked_add(field.mem)
                        .ok_or(DescriptorError::Overflow)?;
                    ssz_at = ssz_at
                        .checked_add(if field.ssz != 0 { field.ssz } else { 4 })
                        .ok_or(DescriptorError::Overflow)?;
                    largest = largest.max(field.align);
                }
                n.kind = KIND_CONTAINER;
                n.length = fields.len() as u64;
                n.chunks = if positions.is_some() {
                    CHUNKS_SPINE
                } else {
                    fields.len() as u64
                };
                if variable {
                    value_fixed = Some(round_up(at_mem, 8));
                } else {
                    n.ssz = ssz_at;
                    n.align = largest;
                    n.mem = round_up(at_mem, largest);
                }
            }
        }

        let progressive = matches!(
            def,
            TypeDef::ProgressiveList(_)
                | TypeDef::ProgressiveBitList
                | TypeDef::ProgressiveContainer(..)
        );
        if progressive != (n.chunks == CHUNKS_SPINE)
            || (!progressive && n.chunks > BOUNDED_CHUNKS_MAX)
        {
            return Err(DescriptorError::TooManyChunks);
        }
        n.value_fixed = value_fixed.unwrap_or(if n.ssz != 0 { n.mem } else { LIST_VALUE_FIXED });

        // Work area `ssz_level_root` needs: a size header, a frontier of depth + 1 nodes
        // (depth 64 on a spine) and the node h; and, when leaves are child values, a size
        // header, a child Level and the child's own work area.
        let depth = if n.chunks == CHUNKS_SPINE {
            SPINE_DEPTH
        } else {
            tree_depth(n.chunks)
        };
        let mut work = 8 + 32 * (depth + 2);
        let is_container = matches!(
            def,
            TypeDef::Container(_) | TypeDef::ProgressiveContainer(..)
        );
        let leaves = children(def)
            .into_iter()
            .map(get)
            .filter(|c| is_container || !c.basic);
        if let Some(child_work) = leaves.map(|c| c.work).max() {
            work += 8 + LEVEL_SIZE + child_work;
        }
        n.work = work;
        n.levels = 1 + children(def)
            .into_iter()
            .map(|c| get(c).levels)
            .max()
            .unwrap_or(0);
        if n.levels > MAX_LEVELS {
            return Err(DescriptorError::TooManyLevels(n.levels));
        }
        nodes[at] = Some(n);
    }
    let nodes: Vec<Node> = nodes
        .into_iter()
        .map(|n| n.expect("every node is built"))
        .collect();

    let mut first_field = vec![0u64; count];
    let mut field_records: Vec<Field> = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        if !n.fields.is_empty() {
            first_field[i] = field_records.len() as u64;
            field_records.extend(n.fields.iter().copied());
        }
    }

    let nodes_offset = DESC_FIXED;
    let fields_offset = nodes_offset + NODE_STRIDE * count as u64;
    let size = fields_offset + FIELD_STRIDE * field_records.len() as u64;
    let root_index = index[root];
    let mut words: Vec<u64> = Vec::with_capacity((size / 8) as usize);
    words.extend([
        size,
        nodes_offset,
        count as u64,
        fields_offset,
        field_records.len() as u64,
        root_index as u64,
    ]);
    for (i, n) in nodes.iter().enumerate() {
        let element = match n.kind {
            KIND_CONTAINER => first_field[i],
            KIND_VECTOR | KIND_LIST => n.element.expect("a sequence has an element") as u64,
            _ => 0,
        };
        words.extend([
            n.kind,
            n.length,
            element,
            n.ssz,
            n.mem,
            n.align,
            n.value_fixed,
            n.chunks,
            SCRATCH_WORK + n.work,
        ]);
    }
    for f in &field_records {
        words.extend([f.node as u64, f.mem_offset, f.ssz_offset, f.flags]);
    }
    debug_assert_eq!(words.len() as u64 * 8, size);

    let root_node = &nodes[root_index];
    Ok(Descriptor {
        words,
        scratch: SCRATCH_WORK + root_node.work,
        ssz_size: root_node.ssz,
        mem_size: root_node.mem,
    })
}
