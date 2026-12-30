use super::*;

#[test]
fn should_read_lengths_and_crc_when_native_entries_are_called() {
    for value in [0, 1, 255, 256, 65535, 65536, 0xff_ffff_u32] {
        let bytes = value.to_le_bytes();
        assert_eq!(
            read_u24_le(&[bytes[0], bytes[1], bytes[2]]).unwrap(),
            value as usize
        );
    }
    // RFC 3720 known CRCs, with the Snappy mask applied independently.
    for (bytes, crc) in [
        (vec![], 0_u32),
        (vec![0; 32], 0x8a9136aa),
        (vec![0xff; 32], 0x62a8ab43),
        ((0..32).collect(), 0x46dd794e),
    ] {
        assert_eq!(
            masked_crc32c(&bytes).unwrap(),
            crc.rotate_right(15).wrapping_add(0xa282ead8)
        );
    }
}

#[test]
fn should_check_capacity_before_allocation_when_raw_header_is_large() {
    assert_eq!(
        block_length(&[0xff, 0xff, 0xff, 0xff, 15]).unwrap(),
        u32::MAX as usize
    );
    assert_eq!(
        decompress_block(&[0xff, 0xff, 0xff, 0xff, 15], 100)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        allocate(usize::MAX).unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
}

#[test]
fn should_decode_only_complete_blocks_when_native_errors_occur() {
    for bytes in [vec![], vec![0x80; 5], vec![1], vec![1, 1, 0], vec![0, 0]] {
        assert!(decompress_block(&bytes, 16).is_err());
    }
    assert_eq!(decompress_block(&[0], 0).unwrap(), Vec::<u8>::new());
    assert_eq!(decompress_block(&[0x80, 0], 0).unwrap(), Vec::<u8>::new());
    assert_eq!(decompress_block(&[5, 0, 65, 1, 1], 5).unwrap(), b"AAAAA");
    assert!(decompress_into(&[5, 0, 65, 1, 1], &mut [0; 4]).is_err());
}

#[test]
fn should_reject_inconsistent_results_when_native_contract_is_violated() {
    let bad = [
        NativeResult {
            status: 9,
            words: [9, 0, 0],
        },
        NativeResult {
            status: 0,
            words: [1, 0, 0],
        },
        NativeResult {
            status: 0,
            words: [0, u64::MAX, 3],
        },
        NativeResult {
            status: 0,
            words: [0, 0, u64::MAX],
        },
    ];
    for result in bad {
        assert_eq!(
            validate::scalar(result, 3, u32::MAX.into())
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            validate::length(result, 3).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            validate::decoded(result, 3, 3).unwrap_err().kind(),
            io::ErrorKind::Other
        );
    }
    assert_eq!(
        validate::decoded(
            NativeResult {
                status: 2,
                words: [2, 1, 0]
            },
            3,
            3
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Other
    );
}
