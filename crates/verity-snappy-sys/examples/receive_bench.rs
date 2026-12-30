//! Before/after receive-path benchmark, including allocation and frame CRCs.
#[path = "../tests/support/mod.rs"]
mod support;

use futures::{executor::block_on, io::Cursor};
use std::hint::black_box;
use std::time::Instant;
use support::{Random, legacy, limits};

fn receive(wire: &[u8], size: usize, framed: bool, native: bool) -> Vec<u8> {
    match (framed, native) {
        (true, true) => block_on(verity_snappy_sys::read_framed(
            &mut Cursor::new(wire),
            size,
            limits(size),
        ))
        .unwrap(),
        (true, false) => block_on(legacy::read_framed(&mut Cursor::new(wire), size)).unwrap(),
        (false, true) => verity_snappy_sys::decompress_block(wire, size).unwrap(),
        (false, false) => legacy::decompress_block(wire, size).unwrap(),
    }
}

fn sample(wire: &[u8], size: usize, framed: bool, native: bool, calls: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..calls {
        black_box(receive(black_box(wire), size, framed, native));
    }
    start.elapsed().as_secs_f64() / calls as f64
}

fn measure(data: &[u8], class: &str, framed: bool) {
    let wire = if framed {
        legacy::compress_framed(data).unwrap()
    } else {
        legacy::compress_block(data)
    };
    assert_eq!(receive(&wire, data.len(), framed, true), data);
    assert_eq!(receive(&wire, data.len(), framed, false), data);
    let calls = (2 * 1024 * 1024 / data.len().max(1)).clamp(1, 500);
    for round in 0..2 {
        let (mut old, mut new) = (Vec::new(), Vec::new());
        for trial in 0..408 {
            for native in [round == 0, round != 0] {
                let time = sample(&wire, data.len(), framed, native, calls);
                if trial >= 8 {
                    if native {
                        new.push(time);
                    } else {
                        old.push(time);
                    }
                }
            }
        }
        old.sort_by(f64::total_cmp);
        new.sort_by(f64::total_cmp);
        println!(
            "{{\"class\":\"{class}\",\"size\":{},\"framed\":{framed},\"round\":{round},\"ratio\":{},\"new_mbps\":{},\"old_mbps\":{},\"new_ns\":{},\"old_ns\":{},\"new_median_ns\":{},\"old_median_ns\":{}}}",
            data.len(),
            old[0] / new[0],
            data.len() as f64 / new[0] / 1e6,
            data.len() as f64 / old[0] / 1e6,
            new[0] * 1e9,
            old[0] * 1e9,
            new[200] * 1e9,
            old[200] * 1e9
        );
    }
}

fn main() {
    for size in [0, 80, 65536, 2 * 1024 * 1024] {
        for class in ["random", "text", "repeat1", "repeat3", "repeat7"] {
            let mut rng = Random(0x123456789abcdef);
            let data: Vec<u8> = (0..size)
                .map(|i| match class {
                    "random" => rng.next() as u8,
                    "text" => {
                        b"Snappy network payload with repeated fields and varying records. "[i % 64]
                    }
                    "repeat1" => 42,
                    "repeat3" => b"abc"[i % 3],
                    _ => b"1234567"[i % 7],
                })
                .collect();
            for framed in [false, true] {
                measure(&data, class, framed);
            }
        }
    }
}
