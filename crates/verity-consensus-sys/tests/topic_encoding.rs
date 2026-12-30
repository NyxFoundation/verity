use verity_consensus_sys::{
    TopicEncodingError, decode_topic_subscription, encode_topic_subscription,
    topic_subscription_encoded_len,
};

// The previous Rust subscription encoding, retained only as a differential oracle.
fn original_encoding(topic: &[u8]) -> Vec<u8> {
    let mut output = vec![10];
    let mut length = topic.len();
    while length >= 128 {
        output.push((length as u8 & 127) | 128);
        length >>= 7;
    }
    output.push(length as u8);
    output.extend_from_slice(topic);
    output
}

#[test]
fn should_match_the_previous_rust_encoder_when_lengths_cross_varint_boundaries() {
    for length in (0..513).chain([
        1023, 1024, 16_383, 16_384, 16_385, 28_211, 65_535, 65_536, 2_097_151, 2_097_152,
    ]) {
        let topic = (0..length).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        let output = encode_topic_subscription(&topic).unwrap();
        assert_eq!(output, original_encoding(&topic));
        assert_eq!(
            output.len(),
            topic_subscription_encoded_len(length).unwrap()
        );
        assert_eq!(decode_topic_subscription(&output).unwrap(), topic);
    }
}

#[test]
fn should_preserve_required_presence_when_the_topic_is_empty_or_arbitrary_bytes() {
    assert_eq!(encode_topic_subscription(b"").unwrap(), [10, 0]);
    for byte in 0..=255 {
        let topic = [byte];
        assert_eq!(encode_topic_subscription(&topic).unwrap(), [10, 1, byte]);
    }
}

#[test]
fn should_check_the_complete_protobuf_size_when_allocation_is_planned() {
    for (length, size) in [
        (0, 2),
        (127, 129),
        (128, 131),
        (16_383, 16_386),
        (16_384, 16_388),
        (268_435_455, 268_435_460),
        (268_435_456, 268_435_462),
        (2_147_483_641, 2_147_483_647),
    ] {
        assert_eq!(topic_subscription_encoded_len(length), Ok(size));
    }
    for length in [2_147_483_642, 2_147_483_647, usize::MAX] {
        assert_eq!(
            topic_subscription_encoded_len(length),
            Err(TopicEncodingError::MessageTooLarge)
        );
    }
}
