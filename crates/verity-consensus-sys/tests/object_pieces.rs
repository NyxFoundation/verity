use verity_consensus_sys::{
    ObjectPiecesError as Error, ObjectPiecesRef, decode_object_pieces as decode,
    encode_object_pieces as encode, object_pieces_encoded_len,
};

#[path = "support/objects_reference.rs"]
mod reference;

fn varint(mut value: u64) -> Vec<u8> {
    let mut output = Vec::new();
    while value >= 128 {
        output.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    output.push(value as u8);
    output
}

// The former Rust encoder, with opaque pieces: compression is outside this ABI.
fn field(number: u64, bytes: &[u8]) -> Vec<u8> {
    [
        varint(number << 3 | 2),
        varint(bytes.len() as u64),
        bytes.to_vec(),
    ]
    .concat()
}

fn original_encoding(value: ObjectPiecesRef<'_>) -> Vec<u8> {
    let mut output = field(2, value.object_id);
    if let Some(metadata) = value.metadata {
        output.extend(field(3, metadata));
    }
    if let Some(pieces) = value.pieces {
        output.extend(field(4, pieces));
    }
    output
}

fn compare(bytes: &[u8]) {
    assert_eq!(
        decode(bytes),
        reference::decode(bytes),
        "input: {bytes:02x?}"
    );
}

#[test]
fn should_match_the_rust_encoder_when_optional_inputs_alias_and_lengths_cross_boundaries() {
    for size in (0..513).chain([1023, 16_383, 16_384, 28_211, 65_536, 2_097_151, 2_097_152]) {
        let data = (0..size).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        for mask in 0..4 {
            let value = ObjectPiecesRef {
                object_id: &data,
                metadata: (mask & 1 != 0).then_some(data.as_slice()),
                pieces: (mask & 2 != 0).then_some(data.as_slice()),
            };
            let bytes = encode(value).unwrap();
            assert_eq!(bytes, original_encoding(value));
            assert_eq!(decode(&bytes).unwrap(), value);
        }
    }
}

#[test]
fn should_distinguish_absence_from_empty_when_optional_fields_are_present() {
    for (metadata, pieces, expected) in [
        (None, None, vec![18, 0]),
        (Some(&b""[..]), None, vec![18, 0, 26, 0]),
        (None, Some(&b""[..]), vec![18, 0, 34, 0]),
        (Some(&b""[..]), Some(&b""[..]), vec![18, 0, 26, 0, 34, 0]),
    ] {
        let value = ObjectPiecesRef {
            object_id: b"",
            metadata,
            pieces,
        };
        assert_eq!(encode(value).unwrap(), expected);
        assert_eq!(decode(&expected).unwrap(), value);
    }
}

#[test]
fn should_borrow_only_the_last_top_level_values_when_fields_repeat() {
    let body = [
        field(2, b"old"),
        field(3, b"old-meta"),
        field(4, b"old-piece"),
        vec![0x2b],
        field(2, b"nested"),
        vec![0x2c],
        field(2, b"last"),
        field(3, b""),
        field(4, b"last-piece"),
    ]
    .concat();
    let value = decode(&body).unwrap();
    assert_eq!(
        value,
        ObjectPiecesRef {
            object_id: b"last",
            metadata: Some(b""),
            pieces: Some(b"last-piece"),
        }
    );
    assert_eq!(
        value.pieces.unwrap().as_ptr(),
        body[body.len() - 10..].as_ptr()
    );
}

#[test]
fn should_validate_unknown_wire_types_and_nonminimal_varints_before_returning() {
    let unknown = [
        0x08, 0x80, 0, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0x1d, 0, 0, 0, 0, 0x23, 18, 0, 0x24, 0x2a, 0,
    ];
    let body = [unknown.to_vec(), vec![0x92, 0x80, 0, 0x80, 0]].concat();
    assert_eq!(decode(&body).unwrap().object_id, b"");
    for end in 0..body.len() {
        compare(&body[..end]);
    }
    for number in [19_000, 19_999, (1 << 29) - 1] {
        compare(&[field(number, b"opaque"), field(2, b"ok")].concat());
    }
}

#[test]
fn should_distinguish_missing_malformed_and_resource_rejections() {
    for body in [vec![], vec![16, 0], vec![26, 0], vec![0x13, 18, 0, 0x14]] {
        assert_eq!(decode(&body), Err(Error::MissingObject));
    }
    for suffix in [
        vec![0],
        vec![0x16],
        vec![0x17],
        vec![0x80],
        vec![18, 2, 0],
        vec![0x13],
        vec![0x14],
        vec![0x13, 0x1c],
        varint(1 << 32),
        [vec![18], varint(1 << 31)].concat(),
        [vec![8], vec![0xff; 10]].concat(),
    ] {
        assert_eq!(
            decode(&[field(2, b"ok"), suffix].concat()),
            Err(Error::Malformed)
        );
    }
    let at_limit = [vec![0x13; 100], vec![0x14; 100], field(2, b"ok")].concat();
    assert_eq!(decode(&at_limit).unwrap().object_id, b"ok");
    assert_eq!(decode(&[0x13; 101]), Err(Error::ResourceLimit));
}

#[test]
fn should_match_the_rust_contract_for_every_two_byte_body_prefix_and_suffix() {
    for value in 0..=u16::MAX {
        let bytes = value.to_le_bytes();
        compare(&bytes);
        compare(&[&[18, 0][..], &bytes].concat());
        compare(&[&bytes[..], &[18, 0]].concat());
    }
}

#[test]
fn should_match_the_rust_contract_when_seeded_inputs_are_truncated_or_mutated() {
    let mut seed = 8529_u64;
    for index in 0..20_000 {
        let mut bytes = [field(2, b"object"), field(3, b"meta"), field(4, b"piece")].concat();
        for _ in 0..index % 127 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            bytes.push((seed >> 32) as u8);
        }
        compare(&bytes);
        compare(&bytes[..index % (bytes.len() + 1)]);
        let offset = index % bytes.len();
        bytes[offset] ^= 0xff;
        compare(&bytes);
    }
}

#[test]
fn should_reject_the_complete_message_limit_before_allocation_is_planned() {
    assert_eq!(
        object_pieces_encoded_len(2_147_483_641, None, None),
        Ok(i32::MAX as usize)
    );
    assert_eq!(
        object_pieces_encoded_len(2_147_483_639, Some(0), None),
        Ok(i32::MAX as usize)
    );
    for lengths in [
        (2_147_483_642, None, None),
        (2_147_483_641, Some(0), None),
        (0, None, Some(2_147_483_641)),
        (usize::MAX, None, None),
        (0, Some(usize::MAX), None),
        (0, None, Some(usize::MAX)),
    ] {
        assert_eq!(
            object_pieces_encoded_len(lengths.0, lengths.1, lengths.2),
            Err(Error::MessageTooLarge)
        );
    }
}

#[test]
fn should_count_unsigned_varint_bytes_when_values_cross_every_width_boundary() {
    for value in [
        0,
        1,
        127,
        128,
        16_383,
        16_384,
        2_097_151,
        2_097_152,
        268_435_455,
        268_435_456,
        usize::MAX,
    ] {
        assert_eq!(
            verity_consensus_sys::varint_encoded_len(value),
            varint(value as u64).len()
        );
    }
}
