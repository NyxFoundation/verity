use super::*;

// Original orb-devnet-1 decoder, retained only as an independent test oracle.
fn reference(bytes: &[u8]) -> Result<(u64, usize), io::ErrorKind> {
    let mut value = 0_u64;
    for (index, byte) in bytes.iter().enumerate().take(10) {
        let group = u64::from(byte & 0x7f);
        if index == 9 && group > 1 {
            return Err(io::ErrorKind::InvalidData);
        }
        value |= group << (7 * index);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err(if bytes.len() < 10 {
        io::ErrorKind::UnexpectedEof
    } else {
        io::ErrorKind::InvalidData
    })
}

fn check(bytes: &[u8]) {
    assert_eq!(decode_varint(bytes).map_err(|e| e.kind()), reference(bytes));
}

#[test]
fn should_match_original_decoder_when_inputs_are_short_or_at_tenth_byte_boundaries() {
    check(&[]);
    for first in 0..=255_u8 {
        check(&[first]);
        for second in 0..=255_u8 {
            check(&[first, second]);
        }
        for width in 1..=10 {
            for prefix in [0x80, 0xff] {
                let mut bytes = vec![prefix; width];
                bytes[width - 1] = first;
                check(&bytes);
            }
        }
    }
}

#[test]
fn should_match_original_decoder_when_inputs_are_seeded_random_bytes() {
    let mut state = 0x7e57_0b17_0123_4567_u64;
    for length in 0..32 {
        for _ in 0..256 {
            let bytes: Vec<u8> = (0..length)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            check(&bytes);
        }
    }
}

#[test]
fn should_accept_nonminimal_and_maximum_values_when_bounded_and_ignore_suffixes() {
    assert_eq!(decode_varint(&[0x80, 0, 0xff]).unwrap(), (0, 2));
    let mut maximum = vec![0xff; 9];
    maximum.extend([1, 0xff, 0xff]);
    assert_eq!(decode_varint(&maximum).unwrap(), (u64::MAX, 10));
    let mut nonminimal = vec![0x80; 9];
    nonminimal.push(0);
    assert_eq!(decode_varint(&nonminimal).unwrap(), (0, 10));
}

#[test]
fn should_reject_inconsistent_results_when_native_contract_is_violated() {
    for (bytes, status, result) in [
        (&[0][..], 0, [1, 0, 1]),
        (&[0][..], 0, [0, 0, 0]),
        (&[0][..], 0, [0, 0, 2]),
        (&[0x80][..], 0, [0, 0, 1]),
        (&[0][..], 1, [1, 1, 0]),
        (&[0][..], 2, [2, 0, 0]),
    ] {
        assert_eq!(
            validate_result(bytes, status, result).unwrap_err().kind(),
            io::ErrorKind::Other
        );
    }
}
