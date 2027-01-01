use super::*;

fn object(metadata: Option<Vec<u8>>, pieces: Option<Vec<u8>>) -> ObjectPieces {
    ObjectPieces {
        object_id: vec![7; 48],
        metadata,
        pieces,
    }
}

#[test]
fn should_preserve_optional_presence_when_fields_are_absent_or_empty() {
    for metadata in [None, Some(vec![]), Some(vec![8; 16])] {
        for pieces in [None, Some(vec![]), Some(vec![9; 128])] {
            let value = object(metadata.clone(), pieces);
            assert_eq!(
                ObjectPieces::decode(&value.encode().unwrap()).unwrap(),
                value
            );
        }
    }
}

#[test]
fn should_decompress_only_the_last_top_level_pieces_when_fields_repeat() {
    let value = object(Some(vec![]), Some(vec![5; 1024]));
    let mut body = Vec::new();
    put(&mut body, OBJECT_ID, b"old");
    put(&mut body, PIECES_METADATA, b"old-meta");
    put(&mut body, PIECES, &[0xff]); // Invalid Snappy is superseded, not interpreted.
    body.extend([0x2b]);
    put(&mut body, PIECES, &[0xff]); // Nested known field is also opaque.
    body.extend([0x2c]);
    body.extend(value.encode().unwrap());
    assert_eq!(ObjectPieces::decode(&body).unwrap(), value);
    put(&mut body, PIECES, &[0xff]);
    assert!(ObjectPieces::decode(&body).is_err());
}

#[test]
fn should_reject_a_malformed_suffix_even_when_earlier_fields_are_valid() {
    let body = object(None, None).encode().unwrap();
    for suffix in [
        vec![0],
        vec![0x80],
        vec![0x2b],
        vec![0x2c],
        vec![34, 4, 1],
        vec![0x2b, 0x34],
    ] {
        assert!(ObjectPieces::decode(&[body.clone(), suffix].concat()).is_err());
    }
}

#[test]
fn should_apply_sender_limits_to_raw_pieces_and_complete_frames() {
    let maximum = object(Some(vec![0; 16]), Some(vec![0; MAX_PIECE_LENGTH]));
    assert_eq!(
        ObjectPieces::decode(&maximum.encode().unwrap()).unwrap(),
        maximum
    );
    assert_eq!(
        object(None, Some(vec![0; MAX_PIECE_LENGTH + 1]))
            .encode()
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let body_length = MAX_MESSAGE_LENGTH - 3;
    let exact = ObjectPieces {
        object_id: vec![0; body_length - 4],
        metadata: None,
        pieces: None,
    };
    assert_eq!(exact.encode().unwrap().len(), body_length);
    let mut over = exact;
    over.object_id.push(0);
    assert!(over.encode().is_err());
    assert!(
        object(Some(vec![0; MAX_MESSAGE_LENGTH]), None)
            .encode()
            .is_err()
    );
}

#[test]
fn should_enforce_compressed_and_declared_bounds_before_snappy_expansion() {
    let mut too_compressed = vec![0]; // Declared empty, with excessive trailing bytes.
    too_compressed.resize(max_compressed_len(0) + 1, 0);
    for pieces in [
        too_compressed,
        compress_block(&vec![0; MAX_PIECE_LENGTH + 1]),
    ] {
        assert_eq!(
            check_compressed_pieces(&pieces).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut body = Vec::new();
        put(&mut body, OBJECT_ID, b"ok");
        put(&mut body, PIECES, &pieces);
        assert!(ObjectPieces::decode(&body).is_err());
    }
}

#[tokio::test]
async fn should_keep_reading_the_stream_when_unknown_fields_have_non_len_wire_types() {
    let expected = object(None, Some(b"piece".to_vec()));
    let unknown = [
        0x08, 0, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0x1d, 0, 0, 0, 0, 0x2b, 18, 0, 0x2c,
    ];
    let first = [unknown.to_vec(), expected.encode().unwrap()].concat();
    let mut wire = Vec::new();
    write_frame(&mut wire, &first).await.unwrap();
    write_frame(&mut wire, &expected.encode().unwrap())
        .await
        .unwrap();
    let (events, mut receiver) = mpsc::channel(4);
    let peer = PeerId::random();
    read_pieces(
        &wire[..],
        peer,
        GossipKind::AggregateAndProof,
        events,
        QUIET,
    )
    .await;
    for _ in 0..2 {
        let event = receiver.recv().await.unwrap();
        let BeaconEvent::Waggle {
            source, message, ..
        } = event
        else {
            panic!("unexpected event")
        };
        assert_eq!(source, peer);
        assert_eq!(message, expected);
    }
    assert!(receiver.recv().await.is_none());
}

#[tokio::test]
async fn should_drop_an_oversized_outgoing_message_without_closing_the_subscription() {
    let (sender, messages) = mpsc::unbounded_channel();
    sender
        .send(object(None, Some(vec![0; MAX_PIECE_LENGTH + 1])))
        .unwrap();
    let valid = object(Some(vec![]), Some(b"next".to_vec()));
    sender.send(valid.clone()).unwrap();
    drop(sender);
    let mut wire = Vec::new();
    write_pieces(&mut wire, messages, PeerId::random()).await;
    let mut input = wire.as_slice();
    assert_eq!(
        ObjectPieces::decode(&read_frame(&mut input).await.unwrap()).unwrap(),
        valid
    );
    assert!(input.is_empty());
}
