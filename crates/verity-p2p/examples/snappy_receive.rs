//! Benchmark the public response codec and both gossip receive decodes, unchanged
//! when compiled against the pinned old and new service implementations.
#[path = "../../../scripts/fixtures/snappy_corpus.rs"]
mod corpus;

use std::hint::black_box;
use std::time::Instant;

use futures::{executor::block_on, io::Cursor};
use libp2p::request_response::Codec as _;
use verity_p2p::gossip::message_id::compute_message_id;
use verity_p2p::wire::{snappy, varint};
use verity_p2p::{Protocol, Response};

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

fn measure(case: &corpus::Case, gossip: bool) {
    let size = case.blocks[0].len();
    let wires: Vec<_> = case.blocks.iter().map(|data| wire(data, gossip)).collect();
    for (wire, data) in wires.iter().zip(&case.blocks) {
        assert_eq!(receive(wire, size, gossip), *data);
    }
    let calls = (1024 * 1024 / size.max(1)).clamp(1, 100);
    let mut samples = Vec::new();
    for trial in 0..408 {
        let start = Instant::now();
        for call in 0..calls {
            let wire = &wires[(trial * calls + call) % wires.len()];
            black_box(receive(black_box(wire), size, gossip));
        }
        if trial >= 8 {
            samples.push(start.elapsed().as_secs_f64() / calls as f64);
        }
    }
    let mut sorted = samples.clone();
    sorted.sort_by(f64::total_cmp);
    println!(
        "{{\"class\":\"{}\",\"size\":{size},\"gossip\":{gossip},\"blocks\":{},\"calls\":{calls},\"min_ns\":{},\"median_ns\":{},\"seconds\":{samples:?}}}",
        case.name,
        wires.len(),
        sorted[0] * 1e9,
        sorted[200] * 1e9
    );
}

fn main() {
    for case in corpus::cases() {
        for gossip in [false, true] {
            measure(&case, gossip);
        }
    }
}
