use super::*;
use crate::wire::varint::decode_varint;

// Legacy LEN-only parser, confined to the differential tests.
fn original_fields(mut bytes: &[u8]) -> io::Result<Vec<(u64, &[u8])>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed waggle message");
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let (key, read) = decode_varint(bytes)?;
        let (len, more) = decode_varint(&bytes[read..])?;
        let start = read + more;
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| start.checked_add(len))
            .filter(|end| key & 7 == 2 && *end <= bytes.len())
            .ok_or_else(malformed)?;
        fields.push((key >> 3, &bytes[start..end]));
        bytes = &bytes[end..];
    }
    Ok(fields)
}

#[test]
fn should_match_the_previous_rust_encoder_when_topic_bytes_are_opaque() {
    for size in (0..513).chain([1024, 16_383, 16_384, 28_204]) {
        let topic = (0..size).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        let mut original = Vec::new();
        put(&mut original, TOPIC_ID, &topic);
        assert_eq!(encode_subscription(&topic).unwrap(), original);
    }
}

#[tokio::test]
async fn should_enforce_the_local_subscription_budget_when_encoding_a_full_frame() {
    let topic = vec![0xA5; MAX_MESSAGE_LENGTH - 7];
    let body = encode_subscription(&topic).unwrap();
    let mut writer = futures::io::Cursor::new(Vec::new());
    write_frame(&mut writer, &body).await.unwrap();
    let frame = writer.into_inner();
    assert_eq!(frame.len(), MAX_MESSAGE_LENGTH);
    assert_eq!(
        read_frame(&mut futures::io::Cursor::new(frame))
            .await
            .unwrap(),
        body
    );
    assert_eq!(
        encode_subscription(&vec![0; topic.len() + 1])
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

// The previous Rust subscription decoder, retained only for comparison on the
// common input domain. Its three spec mismatches are exercised separately.
fn original_subscription(bytes: &[u8]) -> io::Result<&[u8]> {
    original_fields(bytes)?
        .into_iter()
        .find(|(field, _)| *field == TOPIC_ID)
        .map(|(_, value)| value)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no topic"))
}

#[test]
fn should_match_the_original_rust_decoder_when_fields_are_valid_and_unique() {
    for size in [0, 1, 52, 127, 128, 16_383, 28_211] {
        let topic = (0..size).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        let mut body = Vec::new();
        put(&mut body, 19_000, b"unknown");
        put(&mut body, TOPIC_ID, &topic);
        put(&mut body, (1 << 29) - 1, b"unknown");
        assert_eq!(
            decode_subscription(&body).unwrap(),
            original_subscription(&body).unwrap()
        );
    }
    let nonminimal = [0x8a, 0, 0x81, 0, b'x'];
    assert_eq!(
        decode_subscription(&nonminimal).unwrap(),
        original_subscription(&nonminimal).unwrap()
    );
}

#[test]
fn should_use_the_last_topic_when_the_old_decoder_would_select_the_first() {
    let body = [
        encode_subscription(b"first").unwrap(),
        encode_subscription(b"last").unwrap(),
    ]
    .concat();
    assert_eq!(original_subscription(&body).unwrap(), b"first");
    assert_eq!(decode_subscription(&body).unwrap(), b"last");
}

#[test]
fn should_skip_valid_unknown_fields_when_the_old_decoder_rejected_the_wire_type() {
    for unknown in [
        vec![8, 0],
        vec![0x19, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x13, 10, 0, 0x14],
        vec![0x25, 0, 0, 0, 0],
    ] {
        let body = [unknown, encode_subscription(b"topic").unwrap()].concat();
        assert!(original_subscription(&body).is_err());
        assert_eq!(decode_subscription(&body).unwrap(), b"topic");
    }
}

#[test]
fn should_reject_oversized_tags_when_the_old_decoder_treated_them_as_unknown() {
    let mut body = Vec::new();
    put(&mut body, 1 << 29, b"outside the protobuf field domain");
    body.extend(encode_subscription(b"topic").unwrap());
    assert_eq!(original_subscription(&body).unwrap(), b"topic");
    assert!(decode_subscription(&body).is_err());
}

#[test]
fn should_reject_empty_invalid_other_fork_and_unjoined_names_after_decoding() {
    let digest = [1, 2, 3, 4];
    let kind = GossipKind::AggregateAndProof;
    let joined = GossipTopic::new(kind, digest).to_string().into_bytes();
    let topics = [(kind, joined.clone())];
    assert_eq!(
        subscription_kind(&encode_subscription(&joined).unwrap(), &topics).unwrap(),
        kind
    );
    for topic in [
        vec![],
        vec![0xff],
        b"invalid".to_vec(),
        b"/eth2/01020304/beacon_aggregate_and_proof/ssz".to_vec(),
        GossipTopic::new(kind, [4, 3, 2, 1])
            .to_string()
            .into_bytes(),
        GossipTopic::new(GossipKind::Attestation(0), digest)
            .to_string()
            .into_bytes(),
    ] {
        let body = encode_subscription(&topic).unwrap();
        assert_eq!(decode_subscription(&body).unwrap(), topic);
        assert_eq!(
            subscription_kind(&body, &topics).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn should_validate_the_suffix_and_last_topic_before_accepting_a_subscription() {
    let kind = GossipKind::AggregateAndProof;
    let joined = GossipTopic::new(kind, [1, 2, 3, 4])
        .to_string()
        .into_bytes();
    let topics = [(kind, joined.clone())];
    for suffix in [
        vec![0],
        vec![0x13],
        vec![0x80],
        encode_subscription(b"").unwrap(),
    ] {
        let body = [encode_subscription(&joined).unwrap(), suffix].concat();
        assert!(subscription_kind(&body, &topics).is_err());
    }
    let body = [
        encode_subscription(b"").unwrap(),
        encode_subscription(&joined).unwrap(),
    ]
    .concat();
    assert_eq!(subscription_kind(&body, &topics).unwrap(), kind);
}
