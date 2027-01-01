use verity_consensus_sys::{TopicSubscriptionError as Error, decode_topic_subscription as decode};

#[path = "support/topic_reference.rs"]
mod reference;

fn varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 128 {
        bytes.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

fn field(number: u64, value: &[u8]) -> Vec<u8> {
    [
        varint(number << 3 | 2),
        varint(value.len() as u64),
        value.to_vec(),
    ]
    .concat()
}

fn compare(bytes: &[u8]) {
    assert_eq!(
        decode(bytes),
        reference::decode(bytes),
        "input: {bytes:02x?}"
    );
}

#[test]
fn should_borrow_the_last_top_level_topic_when_fields_repeat() {
    let body = [
        field(1, b"first"),
        vec![0x13],
        field(1, b"nested"),
        vec![0x14],
        field(1, b"last"),
    ]
    .concat();
    let topic = decode(&body).unwrap();
    assert_eq!(topic, b"last");
    assert_eq!(topic.as_ptr(), body[body.len() - 4..].as_ptr());
    let empty_last = [body, field(1, b"")].concat();
    assert_eq!(decode(&empty_last), Ok(&b""[..]));
}

#[test]
fn should_accept_opaque_and_large_topics_without_an_application_limit() {
    for size in [0, 1, 127, 128, 16_383, 16_384, 28_211, 65_536] {
        let topic = (0..size).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        assert_eq!(decode(&field(1, &topic)), Ok(topic.as_slice()));
    }
}

#[test]
fn should_skip_every_valid_unknown_wire_type_and_accept_nonminimal_varints() {
    let unknown = [
        0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0x19, 0, 0, 0, 0, 0, 0, 0,
        0, 0x22, 0, 0x2b, 0x08, 0, 0x2c, 0x35, 0, 0, 0, 0,
    ];
    for number in [19_000, 19_999, (1 << 29) - 1] {
        let body = [unknown.to_vec(), field(number, b"opaque"), field(1, b"ok")].concat();
        assert_eq!(decode(&body), Ok(&b"ok"[..]));
    }
    let mut tag = vec![0x8a];
    tag.extend([0x80; 8]);
    tag.extend([0, 0x80, 0]);
    assert_eq!(decode(&tag), Ok(&b""[..]));
}

#[test]
fn should_distinguish_missing_malformed_and_resource_errors() {
    for body in [
        vec![],
        vec![0x12, 0],
        vec![8, 0],
        vec![0x13, 10, 0, 0x14],
        vec![11, 12],
    ] {
        assert_eq!(decode(&body), Err(Error::MissingTopic));
    }
    for suffix in [
        vec![0],
        vec![0x16],
        vec![0x17],
        vec![0x80],
        vec![0x12, 2, 0],
        vec![0x13],
        vec![0x14],
        vec![0x13, 0x1c],
        varint(1_u64 << 32),
        [vec![10], varint(1_u64 << 31)].concat(),
        [vec![0x10], vec![0xff; 10]].concat(),
    ] {
        assert_eq!(
            decode(&[field(1, b"ok"), suffix].concat()),
            Err(Error::Malformed)
        );
    }
    let at_limit = [vec![0x13; 100], vec![0x14; 100], field(1, b"ok")].concat();
    assert_eq!(decode(&at_limit), Ok(&b"ok"[..]));
    assert_eq!(decode(&[0x13; 101]), Err(Error::ResourceLimit));
}

#[test]
fn should_match_the_rust_contract_for_every_two_byte_body_and_suffix() {
    for value in 0..=u16::MAX {
        let bytes = value.to_le_bytes();
        compare(&bytes);
        compare(&[&[10, 0][..], &bytes].concat());
        compare(&[&bytes[..], &[10, 0]].concat());
    }
}

#[test]
fn should_match_the_rust_contract_when_seeded_inputs_are_truncated_or_mutated() {
    let mut seed = 8529_u64;
    for index in 0..20_000 {
        let mut bytes = field(1, b"topic");
        for _ in 0..index % 127 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            bytes.push((seed >> 32) as u8);
        }
        compare(&bytes);
        let end = index % (bytes.len() + 1);
        compare(&bytes[..end]);
        let offset = index % bytes.len();
        bytes[offset] ^= 0xff;
        compare(&bytes);
    }
}
