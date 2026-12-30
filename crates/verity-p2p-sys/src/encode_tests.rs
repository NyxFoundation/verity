use super::*;

// Original orb-devnet-1 encoder, retained only as an independent test oracle.
fn reference(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            bytes.push(byte);
            return bytes;
        }
        bytes.push(byte | 0x80);
    }
}

fn check(value: u64) {
    let expected = reference(value);
    let mut bytes = [0xa5; MAX_VARINT_LEN];
    let count = encode_varint(value, &mut bytes).unwrap();
    assert_eq!(&bytes[..count], expected);
    assert_eq!(&bytes[count..], &[0xa5; MAX_VARINT_LEN][count..]);
    assert_eq!(decode_varint(&bytes[..count]).unwrap(), (value, count));
}

#[test]
fn should_match_original_encoder_when_values_cover_all_u16_and_u64_boundaries() {
    for value in 0..=u16::MAX {
        check(u64::from(value));
    }
    for bit in 0..64 {
        let value = 1_u64 << bit;
        check(value - 1);
        check(value);
        check(value + 1);
    }
    check(u64::MAX - 1);
    check(u64::MAX);
}

#[test]
fn should_match_original_encoder_when_seeded_values_cover_every_bit_width() {
    let mut state = 0x7e57_0b17_efed_0123_u64;
    for i in 0..40_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        check(state >> (i % 64));
    }
}

#[test]
fn should_reject_inconsistent_encoder_results_when_native_contract_is_violated() {
    for (prefix, status, result) in [
        (&[0][..], 1, [1, 1, 0]),
        (&[0][..], 0, [1, 1, 0]),
        (&[0][..], 0, [0, 1, 1]),
        (&[0][..], 0, [0, 0, 0]),
        (&[0][..], 0, [0, 11, 0]),
        (&[0x80][..], 0, [0, 1, 0]),
        (&[0x80, 0][..], 0, [0, 2, 0]),
        (&[0, 1][..], 0, [0, 2, 0]),
        (
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2][..],
            0,
            [0, 10, 0],
        ),
    ] {
        let mut bytes = [0; MAX_VARINT_LEN];
        bytes[..prefix.len()].copy_from_slice(prefix);
        assert_eq!(
            validate_encoded_result(&bytes, status, result)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
    }
}
