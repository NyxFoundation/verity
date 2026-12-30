//! Before/after receive-path benchmark, including allocation and frame CRCs.
#[path = "../tests/support/mod.rs"]
mod support;

use futures::{executor::block_on, io::Cursor};
use std::hint::black_box;
use std::time::Instant;
use support::{legacy, limits};
#[path = "../../../scripts/fixtures/snappy_corpus.rs"]
mod corpus;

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

fn sample(
    wires: &[Vec<u8>],
    size: usize,
    framed: bool,
    native: bool,
    calls: usize,
    trial: usize,
) -> f64 {
    let start = Instant::now();
    for call in 0..calls {
        let wire = &wires[(trial * calls + call) % wires.len()];
        black_box(receive(black_box(wire), size, framed, native));
    }
    start.elapsed().as_secs_f64() / calls as f64
}

fn measure(case: &corpus::Case, framed: bool) {
    let size = case.blocks[0].len();
    let wires: Vec<_> = case
        .blocks
        .iter()
        .map(|data| {
            if framed {
                legacy::compress_framed(data).unwrap()
            } else {
                legacy::compress_block(data)
            }
        })
        .collect();
    for (wire, data) in wires.iter().zip(&case.blocks) {
        assert_eq!(receive(wire, size, framed, true), *data);
        assert_eq!(receive(wire, size, framed, false), *data);
    }
    let calls = (2 * 1024 * 1024 / size.max(1)).clamp(1, 500);
    for round in 0..2 {
        let (old, new) = pairs(&wires, size, framed, calls, round);
        report(case, framed, round, &old, &new);
    }
}

fn pairs(
    wires: &[Vec<u8>],
    size: usize,
    framed: bool,
    calls: usize,
    round: usize,
) -> (Vec<f64>, Vec<f64>) {
    let (mut old, mut new) = (Vec::new(), Vec::new());
    for trial in 0..408 {
        let first = (trial + round).is_multiple_of(2);
        for native in [first, !first] {
            let time = sample(wires, size, framed, native, calls, trial);
            if trial < 8 {
                continue;
            }
            if native {
                new.push(time);
            } else {
                old.push(time);
            }
        }
    }
    (old, new)
}

fn report(case: &corpus::Case, framed: bool, round: usize, old: &[f64], new: &[f64]) {
    let size = case.blocks[0].len();
    let (mut old_sorted, mut new_sorted) = (old.to_vec(), new.to_vec());
    old_sorted.sort_by(f64::total_cmp);
    new_sorted.sort_by(f64::total_cmp);
    println!(
        "{{\"class\":\"{}\",\"size\":{size},\"framed\":{framed},\"round\":{round},\"blocks\":{},\"ratio\":{},\"new_mbps\":{},\"old_mbps\":{},\"new_ns\":{},\"old_ns\":{},\"new_median_ns\":{},\"old_median_ns\":{},\"new_seconds\":{new:?},\"old_seconds\":{old:?}}}",
        case.name,
        case.blocks.len(),
        old_sorted[0] / new_sorted[0],
        size as f64 / new_sorted[0] / 1e6,
        size as f64 / old_sorted[0] / 1e6,
        new_sorted[0] * 1e9,
        old_sorted[0] * 1e9,
        new_sorted[200] * 1e9,
        old_sorted[200] * 1e9
    );
}

fn main() {
    for case in corpus::cases() {
        for framed in [false, true] {
            measure(&case, framed);
        }
    }
}
