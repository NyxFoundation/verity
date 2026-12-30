//! Benchmark the public response codec and both gossip receive decodes, unchanged
//! when compiled against the pinned old and new service implementations.
use std::hint::black_box;
use std::time::Instant;

use futures::{executor::block_on, io::Cursor};
use libp2p::request_response::Codec as _;
use verity_p2p::gossip::message_id::compute_message_id;
use verity_p2p::wire::{snappy, varint};
use verity_p2p::{Protocol, Response};

fn payload(size: usize, class: &str) -> Vec<u8> {
    let mut state = 0x123456789abcdef_u64;
    let text = b"Snappy network payload with repeated fields and varying records. ";
    (0..size)
        .map(|i| match class {
            "text" => text[i % text.len()],
            "repeat7" => b"1234567"[i % 7],
            _ => {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            }
        })
        .collect()
}

fn wire(data: &[u8], gossip: bool) -> Vec<u8> {
    if gossip {
        return snappy::compress_block(data);
    }
    let mut wire = vec![0];
    varint::write_varint(&mut wire, data.len() as u64).unwrap();
    wire.extend(snappy::compress_framed(data).unwrap());
    wire
}

fn receive(wire: &[u8], size: usize, gossip: bool) -> Vec<u8> {
    if gossip {
        black_box(compute_message_id(
            "/leanconsensus/0badf00d/block/ssz_snappy",
            wire,
        ));
        return snappy::decompress_block(wire, verity_p2p::config::MAX_PAYLOAD_SIZE).unwrap();
    }
    let response = block_on(
        verity_p2p::reqresp::codec::Codec
            .read_response(&Protocol::BlocksByRange, &mut Cursor::new(wire)),
    )
    .unwrap();
    let Response::Blocks(mut blocks) = response else {
        panic!("blocks expected")
    };
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].len(), size);
    blocks.pop().unwrap()
}

fn measure(data: &[u8], class: &str, gossip: bool) {
    let wire = wire(data, gossip);
    assert_eq!(receive(&wire, data.len(), gossip), data);
    let calls = (1024 * 1024 / data.len().max(1)).clamp(1, 100);
    let mut samples = Vec::new();
    for trial in 0..408 {
        let start = Instant::now();
        for _ in 0..calls {
            black_box(receive(black_box(&wire), data.len(), gossip));
        }
        if trial >= 8 {
            samples.push(start.elapsed().as_secs_f64() / calls as f64);
        }
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{{\"class\":\"{class}\",\"size\":{},\"gossip\":{gossip},\"min_ns\":{},\"median_ns\":{}}}",
        data.len(),
        samples[0] * 1e9,
        samples[200] * 1e9
    );
}

fn main() {
    for size in [80, 65536, 2 * 1024 * 1024] {
        for class in ["random", "text", "repeat7"] {
            let data = payload(size, class);
            for gossip in [false, true] {
                measure(&data, class, gossip);
            }
        }
    }
}
