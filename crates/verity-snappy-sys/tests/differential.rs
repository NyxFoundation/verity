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

#[test]
fn should_match_all_copy_forms_when_constructed_tags_are_mutated() {
    let mut rng = Random(0xcfa14d1d53f913);
    for index in 0..3000 {
        let (raw, data) = tags::block(index);
        assert_eq!(decompress_block(&raw, 200_000).unwrap(), data);
        assert_eq!(legacy::decompress_block(&raw, 200_000).unwrap(), data);
        if data.len() <= 65536 {
            let mut body = crc(&data).to_le_bytes().to_vec();
            body.extend_from_slice(&raw);
            let mut wire = IDENTIFIER.to_vec();
            wire.extend(frame(0, &body));
            wire.extend(b"NEXT");
            compare(wire, data.len(), 1 + rng.below(64), None);
        }
        let mut changed = raw;
        match index % 3 {
            0 => changed.truncate(rng.below(changed.len())),
            1 => {
                let at = rng.below(changed.len());
                changed[at] ^= 1 << rng.below(8);
            }
            _ => changed.push(rng.next() as u8),
        }
        let old = legacy::decompress_block(&changed, 200_000);
        let new = decompress_block(&changed, 200_000);
        assert_eq!(old.is_ok(), new.is_ok());
        if let (Ok(old), Ok(new)) = (old, new) {
            assert_eq!(old, new);
        }
    }
}

#[test]
fn should_match_multiple_large_frames_when_the_stream_stalls_or_is_truncated() {
    for size in [65535, 65536, 65537, 131072, 196609] {
        let data: Vec<u8> = (0..size).map(|i| ((i / 7) % 251) as u8).collect();
        for compressed in [false, true] {
            let wire = stream(&data, compressed);
            for fragment in [1, 8192] {
                compare(wire.clone(), size, fragment, None);
                for at in [10, wire.len() / 2, wire.len() - 1] {
                    compare(wire[..at].to_vec(), size, fragment, None);
                    compare(wire.clone(), size, fragment, Some(at));
                }
            }
        }
    }
}
