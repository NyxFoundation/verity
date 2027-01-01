// Extracted from abdf7597 waggle.rs; these codecs are unchanged in 3c0468e6.
use super::{decode_varint, write_varint};
use std::io;
const TOPIC_ID: u64 = 1;
/// Appends a length-delimited protobuf field.
pub fn put(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    write_varint(out, field << 3 | 2);
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The length-delimited fields of a protobuf message, in order. A field of another wire
/// type ends it with an error: neither message has one.
pub fn fields(mut bytes: &[u8]) -> io::Result<Vec<(u64, &[u8])>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed waggle message");
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let (key, read) = decode_varint(bytes)?;
        let (len, more) = decode_varint(&bytes[read..])?;
        let start = read + more;
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| start.checked_add(len))
            .filter(|end| key & 7 == 2 && *end <= bytes.len())
            .ok_or_else(malformed)?;
        fields.push((key >> 3, &bytes[start..end]));
        bytes = &bytes[end..];
    }
    Ok(fields)
}

/// `TopicSubscription`.
pub fn encode_subscription(topic: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, TOPIC_ID, topic);
    out
}

pub fn decode_subscription(bytes: &[u8]) -> io::Result<Vec<u8>> {
    fields(bytes)?
        .into_iter()
        .find(|(field, _)| *field == TOPIC_ID)
        .map(|(_, topic)| topic.to_vec())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no topic"))
}
