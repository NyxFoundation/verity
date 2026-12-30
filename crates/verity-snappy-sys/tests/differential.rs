mod support;

use futures::{executor::block_on, io::Cursor};
use support::*;
use verity_snappy_sys::{decompress_block, read_framed};

fn compare(wire: Vec<u8>, length: usize, fragment: usize, fault: Option<usize>) {
    let mut old = Reader::new(wire.clone(), fragment, true);
    let mut new = Reader::new(wire.clone(), fragment, true);
    old.fault = fault;
    new.fault = fault;
    let a = block_on(legacy::read_framed(&mut old, length));
    let b = block_on(read_framed(&mut new, length, limits(length)));
    assert_eq!(
        a.is_ok(),
        b.is_ok(),
        "acceptance: length={length} wire={wire:02x?}"
    );
    if let (Ok(a), Ok(b)) = (a, b) {
        assert_eq!(a, b);
        assert_eq!(
            old.position, new.position,
            "success must stop at the same byte"
        );
    } else {
        assert!(
            new.position <= old.position,
            "early validation must not read farther"
        );
    }
}

#[test]
fn should_match_the_pinned_reader_when_frames_and_raw_blocks_are_mutated() {
    let count = std::env::var("SNAPPY_FUZZ_CASES").map_or(30_000, |s| s.parse().unwrap());
    let mut rng = Random(0xfedcba987654321);
    for index in 0..count {
        let size = rng.below(512);
        let data: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
        let mut wire = if index % 2 == 0 {
            legacy::compress_framed(&data).unwrap()
        } else {
            stream(&data, true)
        };
        let mut declared = size;
        match index % 6 {
            0 => {
                let at = rng.below(wire.len());
                wire[at] ^= 1 << rng.below(8);
            }
            1 => wire.truncate(rng.below(wire.len() + 1)),
            2 => declared = rng.below(1024),
            3 => {
                let skip = frame(0x80 + rng.below(127) as u8, &[1, 2, 3]);
                wire.splice(10..10, skip);
            }
            4 => {
                let at = rng.below(wire.len());
                wire[at] = rng.next() as u8;
            }
            _ => wire.extend(b"NEXT"),
        }
        let fault = (index % 7 == 0).then(|| rng.below(wire.len() + 1));
        compare(wire, declared, 1 + rng.below(16), fault);
        let mut raw = legacy::compress_block(&data);
        match index % 4 {
            0 => {
                let at = rng.below(raw.len());
                raw[at] ^= 1 << rng.below(8);
            }
            1 => raw.truncate(rng.below(raw.len() + 1)),
            2 => raw.push(rng.next() as u8),
            _ => {}
        }
        let a = legacy::decompress_block(&raw, 1024);
        let b = decompress_block(&raw, 1024);
        assert_eq!(a.is_ok(), b.is_ok(), "raw={raw:02x?}");
        if let (Ok(a), Ok(b)) = (a, b) {
            assert_eq!(a, b);
        }
    }
    println!("{count} framed and {count} raw differential mutations passed");
}

#[test]
fn should_stop_on_bad_crc_when_the_old_collector_would_read_the_next_frame() {
    let mut wire = stream(b"hello", false);
    wire[14] ^= 1;
    let stop = wire.len();
    wire.extend(stream(b"world", false));
    let mut old = Cursor::new(&wire);
    let mut new = Cursor::new(&wire);
    assert!(block_on(legacy::read_framed(&mut old, 10)).is_err());
    assert!(block_on(read_framed(&mut new, 10, limits(10))).is_err());
    assert_eq!(new.position(), stop as u64);
    assert_eq!(old.position(), wire.len() as u64);
}
