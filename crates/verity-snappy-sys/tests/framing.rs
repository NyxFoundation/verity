mod support;

use futures::{executor::block_on, io::Cursor};
use std::io::ErrorKind;
use support::*;
use verity_snappy_sys::{FrameLimits, read_framed};

fn decode(bytes: Vec<u8>, length: usize) -> std::io::Result<Vec<u8>> {
    block_on(read_framed(&mut Cursor::new(bytes), length, limits(length)))
}

#[test]
fn should_stop_exactly_at_section_end_when_input_is_fragmented_or_empty() {
    for size in [0, 1, 255, 65535, 65536, 65537, 131072] {
        let data = vec![0x5a; size];
        for compressed in [false, true] {
            let mut wire = stream(&data, compressed);
            let end = wire.len();
            wire.extend(b"NEXT");
            for fragment in [1, 3, 8192] {
                let mut reader = Reader::new(wire.clone(), fragment, true);
                assert_eq!(
                    block_on(read_framed(&mut reader, size, limits(size))).unwrap(),
                    data
                );
                assert_eq!(reader.position, end);
            }
        }
    }
}

#[test]
fn should_accept_identifiers_empty_data_and_skippable_types_when_within_caps() {
    for kind in 0x80..=0xfe {
        let mut wire = IDENTIFIER.to_vec();
        wire.extend(frame(kind, &[0x9a; 17]));
        wire.extend(IDENTIFIER);
        wire.extend(data_frame(&[], false));
        wire.extend(data_frame(&[], true));
        wire.extend(data_frame(b"x", true));
        assert_eq!(decode(wire, 1).unwrap(), b"x");
    }
}

#[test]
fn should_reject_known_invalid_headers_before_reading_their_bodies() {
    for kind in 0..=255_u8 {
        let wire = frame(kind, &[0; 1]);
        assert!(decode(wire, 1).is_err());
    }
    for kind in 2..=0x7f {
        let mut wire = IDENTIFIER.to_vec();
        wire.extend([kind, 1, 0, 0]);
        let mut reader = Cursor::new(wire);
        assert_eq!(
            block_on(read_framed(&mut reader, 1, limits(1)))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(reader.position(), 14);
    }
    for (kind, length) in [(0xff, 5_u32), (0, 3), (1, 3), (1, 65541), (0x80, 76491)] {
        let mut wire = IDENTIFIER.to_vec();
        wire.push(kind);
        wire.extend(&length.to_le_bytes()[..3]);
        assert_eq!(
            decode(wire, 100_000).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[test]
fn should_reject_crc_and_block_errors_without_returning_partial_output() {
    for compressed in [false, true] {
        let mut wire = stream(b"hello", compressed);
        wire[14] ^= 1;
        assert_eq!(decode(wire, 5).unwrap_err().kind(), ErrorKind::InvalidData);
    }
    let mut wire = stream(b"first", true);
    wire.extend(frame(0, &[0; 4]));
    assert_eq!(decode(wire, 6).unwrap_err().kind(), ErrorKind::InvalidData);
    let mut wire = stream(b"first", true);
    wire.extend(frame(0, &[0, 0, 0, 0, 1, 1, 0]));
    assert_eq!(decode(wire, 6).unwrap_err().kind(), ErrorKind::InvalidData);
    let mut identifier = IDENTIFIER.to_vec();
    identifier[4] ^= 1;
    assert_eq!(
        decode(identifier, 0).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn should_enforce_exact_caps_when_output_or_wire_is_one_byte_too_large() {
    for compressed in [false, true] {
        let wire = stream(&vec![42; 65536], compressed);
        let exact = FrameLimits {
            max_output: 65536,
            max_compressed: wire.len(),
        };
        assert_eq!(
            block_on(read_framed(&mut Cursor::new(&wire), 65536, exact))
                .unwrap()
                .len(),
            65536
        );
        let short_wire = FrameLimits {
            max_compressed: wire.len() - 1,
            ..exact
        };
        assert!(block_on(read_framed(&mut Cursor::new(&wire), 65536, short_wire)).is_err());
        let short_output = FrameLimits {
            max_output: 65535,
            ..exact
        };
        let mut reader = Cursor::new(&wire);
        assert!(block_on(read_framed(&mut reader, 65536, short_output)).is_err());
        assert_eq!(reader.position(), 0);
        assert!(decode(wire, 65535).is_err());
        let mut over = IDENTIFIER.to_vec();
        over.extend(data_frame(&vec![42; 65537], compressed));
        assert!(decode(over, 65537).is_err());
    }
}

#[test]
fn should_enforce_cumulative_caps_when_padding_or_empty_frames_repeat() {
    let mut wire = IDENTIFIER.to_vec();
    wire.extend(frame(0x80, &vec![0; 76490]));
    wire.extend(stream(&vec![4; 131072], true));
    assert_eq!(decode(wire, 131072).unwrap().len(), 131072);
    let mut empty = IDENTIFIER.to_vec();
    for _ in 0..300 {
        empty.extend(frame(0x80, &[]));
    }
    assert_eq!(decode(empty, 1).unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn should_report_required_truncation_and_io_faults_at_every_position() {
    let wire = stream(b"a complete payload", true);
    for position in 0..wire.len() {
        assert_eq!(
            decode(wire[..position].to_vec(), 18).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        let mut reader = Reader::new(wire.clone(), 2, true);
        reader.fault = Some(position);
        assert_eq!(
            block_on(read_framed(&mut reader, 18, limits(18)))
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionReset
        );
    }
}
