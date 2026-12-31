//! Benchmark-only baseline and current public/FFI boundaries, not a fallback.
use std::{hint::black_box, time::Instant};
use verity_consensus_sys::*;
use verity_p2p::wire::varint::{decode_varint, write_varint};
#[allow(unsafe_code)]
#[path = "../../verity-consensus-sys/src/ffi.rs"]
mod ffi;
mod original;

fn batch<T>(f: &mut impl FnMut() -> T, n: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..n {
        black_box(f());
    }
    start.elapsed().as_nanos() as f64 / n as f64
}
fn compare<A, B>(name: &str, size: usize, mut old: impl FnMut() -> A, mut new: impl FnMut() -> B) {
    let old_ns = batch(&mut old, 1000).max(1.0);
    let new_ns = batch(&mut new, 1000).max(1.0);
    let n = (10_000_000.0 / old_ns.max(new_ns)).clamp(100.0, 1_000_000.0) as usize;
    for sample in 0..25 {
        let (a, b) = if sample % 2 == 0 {
            (batch(&mut old, n), batch(&mut new, n))
        } else {
            let b = batch(&mut new, n);
            (batch(&mut old, n), b)
        };
        println!("MICRO,{name},{size},{sample},{n},{a:.3},{b:.3}");
    }
}
fn encode_objects(v: ObjectPiecesRef<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    original::put(&mut out, 2, v.object_id);
    if let Some(m) = v.metadata {
        original::put(&mut out, 3, m);
    }
    if let Some(p) = v.pieces {
        original::put(&mut out, 4, p);
    }
    out
}
fn decode_objects(b: &[u8]) -> (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>) {
    let (mut o, mut m, mut p) = (None, None, None);
    for (tag, bytes) in original::fields(b).unwrap() {
        match tag {
            2 => o = Some(bytes.to_vec()),
            3 => m = Some(bytes.to_vec()),
            4 => p = Some(bytes.to_vec()),
            _ => {}
        }
    }
    (o.unwrap(), m, p)
}
fn owned(v: ObjectPiecesRef<'_>) -> (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        v.object_id.to_vec(),
        v.metadata.map(<[u8]>::to_vec),
        v.pieces.map(<[u8]>::to_vec),
    )
}
fn chunks(b: &[u8]) -> [&[u8]; 64] {
    let size = b.len().div_ceil(64);
    std::array::from_fn(|i| {
        let start = (i * size).min(b.len());
        &b[start..(start + size).min(b.len())]
    })
}
fn bench_chunks() {
    for size in [0, 65, 1 << 20] {
        let b = vec![7; size];
        assert_eq!(chunks(&b), compute_proof_chunks(&b).unwrap());
        compare(
            "chunks_safe",
            size,
            || chunks(black_box(&b)),
            || compute_proof_chunks(black_box(&b)).unwrap(),
        );
        let mut spans = std::mem::MaybeUninit::uninit();
        compare(
            "chunks_ffi",
            size,
            || chunks(black_box(&b)),
            || ffi::compute(black_box(&b), &mut spans).map(|s| black_box(s).len()).unwrap(),
        );
    }
}
fn bench_topics() {
    for size in [0, 52, 256, 28_204] {
        let b = vec![b'a'; size];
        let wire = original::encode_subscription(&b);
        assert_eq!(wire, encode_topic_subscription(&b).unwrap());
        assert_eq!(
            original::decode_subscription(&wire).unwrap(),
            decode_topic_subscription(&wire).unwrap()
        );
        compare(
            "topic_encode",
            size,
            || original::encode_subscription(black_box(&b)),
            || encode_topic_subscription(black_box(&b)).unwrap(),
        );
        compare(
            "topic_decode_borrowed",
            size,
            || original::decode_subscription(black_box(&wire)).unwrap(),
            || decode_topic_subscription(black_box(&wire)).unwrap(),
        );
        compare(
            "topic_decode_owned",
            size,
            || original::decode_subscription(black_box(&wire)).unwrap(),
            || {
                decode_topic_subscription(black_box(&wire))
                    .unwrap()
                    .to_vec()
            },
        );
        let mut out = vec![std::mem::MaybeUninit::new(0); wire.len()];
        compare(
            "topic_encode_ffi",
            size,
            || original::encode_subscription(black_box(&b)),
            || ffi::encode_subscription(black_box(&b), black_box(&mut out)).unwrap(),
        );
    }
}
fn bench_objects() {
    for size in [0, 64, 512, 16_384, 23_276] {
        let b = vec![7; size];
        let v = ObjectPiecesRef {
            object_id: &[9; 48],
            metadata: Some(&[1; 16]),
            pieces: Some(&b),
        };
        let wire = encode_objects(v);
        assert_eq!(wire, encode_object_pieces(v).unwrap());
        assert_eq!(
            decode_objects(&wire),
            owned(decode_object_pieces(&wire).unwrap())
        );
        compare(
            "objects_encode",
            size,
            || encode_objects(black_box(v)),
            || encode_object_pieces(black_box(v)).unwrap(),
        );
        compare(
            "objects_decode_borrowed",
            size,
            || decode_objects(black_box(&wire)),
            || decode_object_pieces(black_box(&wire)).unwrap(),
        );
        compare(
            "objects_decode_owned",
            size,
            || decode_objects(black_box(&wire)),
            || owned(decode_object_pieces(black_box(&wire)).unwrap()),
        );
        let mut out = vec![std::mem::MaybeUninit::new(0); wire.len()];
        compare(
            "objects_encode_ffi",
            size,
            || encode_objects(black_box(v)),
            || ffi::encode_objects(black_box(v), black_box(&mut out)).unwrap(),
        );
    }
}

fn main() {
    bench_chunks();
    bench_topics();
    bench_objects();
}
