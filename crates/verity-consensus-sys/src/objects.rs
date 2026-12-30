use super::{ffi, varint_encoded_len};

/// Borrowed opaque protobuf fields. `None` differs from a present empty value.
/// Snappy, SSZ interpretation and application limits belong to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectPiecesRef<'a> {
    pub object_id: &'a [u8],
    pub metadata: Option<&'a [u8]>,
    pub pieces: Option<&'a [u8]>,
}

/// Explicit errors from the proved ObjectPieces codecs and allocation boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectPiecesError {
    MessageTooLarge,
    AllocationFailed,
    Malformed,
    MissingObject,
    ResourceLimit,
    AbiRejected,
    InvalidOutput,
}

impl std::fmt::Display for ObjectPiecesError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MessageTooLarge => "ObjectPieces exceeds the protobuf message limit",
            Self::AllocationFailed => "ObjectPieces output allocation failed",
            Self::Malformed => "malformed ObjectPieces message",
            Self::MissingObject => "ObjectPieces has no object ID",
            Self::ResourceLimit => "ObjectPieces exceeds the group depth limit",
            Self::AbiRejected => "ObjectPieces codec call was rejected",
            Self::InvalidOutput => "ObjectPieces codec output is invalid",
        })
    }
}

impl std::error::Error for ObjectPiecesError {}

/// Complete protobuf body size; no wire bytes are written by this calculation.
///
/// # Errors
/// Rejects a complete body of 2 GiB or more before allocation or integer overflow.
pub fn object_pieces_encoded_len(
    object_id: usize,
    metadata: Option<usize>,
    pieces: Option<usize>,
) -> Result<usize, ObjectPiecesError> {
    [Some(object_id), metadata, pieces]
        .into_iter()
        .flatten()
        .try_fold(0, |size, length| {
            if length > 2_147_483_641 {
                return Err(ObjectPiecesError::MessageTooLarge);
            }
            let total = size + 1 + varint_encoded_len(length) + length;
            if total > i32::MAX as usize {
                return Err(ObjectPiecesError::MessageTooLarge);
            }
            Ok(total)
        })
}

/// Encode with the proved Linux GNU x86-64 assembly. Read-only inputs may alias.
///
/// # Errors
/// Rejects excessive whole-message size, allocation failure or ABI inconsistency.
pub fn encode_object_pieces(value: ObjectPiecesRef<'_>) -> Result<Vec<u8>, ObjectPiecesError> {
    let length = object_pieces_encoded_len(
        value.object_id.len(),
        value.metadata.map(<[u8]>::len),
        value.pieces.map(<[u8]>::len),
    )?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| ObjectPiecesError::AllocationFailed)?;
    output.resize(length, 0);
    ffi::encode_objects(value, &mut output)?;
    Ok(output)
}

fn read_span(bytes: &[u8], span: ffi::Span) -> Result<&[u8], ObjectPiecesError> {
    let start = usize::try_from(span.offset).map_err(|_| ObjectPiecesError::InvalidOutput)?;
    let length = usize::try_from(span.length).map_err(|_| ObjectPiecesError::InvalidOutput)?;
    let end = start
        .checked_add(length)
        .ok_or(ObjectPiecesError::InvalidOutput)?;
    bytes
        .get(start..end)
        .ok_or(ObjectPiecesError::InvalidOutput)
}

/// Validate the complete body and borrow the last top-level LEN fields 2, 3 and 4.
///
/// Unknown fields and known field numbers of another wire type are checked and
/// skipped. A fixed scratch supports matched groups up to depth 100; this is a
/// resource policy, not a protobuf format rule. There is no Rust fallback.
///
/// # Errors
/// Rejects excessive message size, malformed fields, missing field 2, excessive
/// group depth or an inconsistent ABI result. Required empty field 2 is valid.
pub fn decode_object_pieces(bytes: &[u8]) -> Result<ObjectPiecesRef<'_>, ObjectPiecesError> {
    if bytes.len() > i32::MAX as usize {
        return Err(ObjectPiecesError::MessageTooLarge);
    }
    let (spans, mask) = ffi::decode_objects(bytes)?;
    Ok(ObjectPiecesRef {
        object_id: read_span(bytes, spans[0])?,
        metadata: (mask & 1 != 0)
            .then(|| read_span(bytes, spans[1]))
            .transpose()?,
        pieces: (mask & 2 != 0)
            .then(|| read_span(bytes, spans[2]))
            .transpose()?,
    })
}
