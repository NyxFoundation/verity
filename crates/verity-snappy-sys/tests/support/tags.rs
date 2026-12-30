//! Construct every copy form directly, independently of the snap encoder.
use super::Random;

fn literal(raw: &mut Vec<u8>, bytes: &[u8]) {
    let n = bytes.len() - 1;
    if n < 60 {
        raw.push((n << 2) as u8);
    } else {
        let count = (usize::BITS - n.leading_zeros()).div_ceil(8) as usize;
        raw.push(((59 + count) << 2) as u8);
        raw.extend_from_slice(&n.to_le_bytes()[..count]);
    }
    raw.extend_from_slice(bytes);
}

fn header(mut length: usize) -> Vec<u8> {
    let mut raw = Vec::new();
    while length >= 128 {
        raw.push(length as u8 | 128);
        length >>= 7;
    }
    raw.push(length as u8);
    raw
}

pub fn block(index: usize) -> (Vec<u8>, Vec<u8>) {
    let mut rng = Random(0xa4315b974dd4f819 ^ index as u64);
    let prefix = if index.is_multiple_of(32) {
        65537
    } else {
        1 + rng.below(1024)
    };
    let mut data: Vec<u8> = (0..prefix).map(|_| rng.next() as u8).collect();
    let mut tags = Vec::new();
    literal(&mut tags, &data);
    for tag in 0..32 {
        let kind = 1 + tag % 3;
        let count = if kind == 1 {
            4 + rng.below(8)
        } else {
            1 + rng.below(64)
        };
        let cap = match kind {
            1 => 2047,
            2 => 65535,
            _ => data.len(),
        };
        let offset = if kind == 3 && prefix > 65536 {
            65537
        } else {
            1 + rng.below(data.len().min(cap))
        };
        if kind == 1 {
            tags.push((1 | ((count - 4) << 2) | ((offset >> 8) << 5)) as u8);
            tags.push(offset as u8);
        } else {
            tags.push((kind | ((count - 1) << 2)) as u8);
            tags.extend_from_slice(&(offset as u32).to_le_bytes()[..if kind == 2 { 2 } else { 4 }]);
        }
        for _ in 0..count {
            data.push(data[data.len() - offset]);
        }
    }
    let mut raw = header(data.len());
    raw.extend(tags);
    (raw, data)
}
