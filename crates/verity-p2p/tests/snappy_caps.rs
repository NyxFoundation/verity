//! Production call sites keep protocol caps before the shared decoder allocates.
use futures::{executor::block_on, io::Cursor};
use libp2p::request_response::Codec as _;
use verity_p2p::config::MAX_PAYLOAD_SIZE;
use verity_p2p::wire::{snappy, varint};

#[test]
fn should_accept_the_exact_gossip_cap_and_reject_one_more_byte() {
    for size in [MAX_PAYLOAD_SIZE, MAX_PAYLOAD_SIZE + 1] {
        let compressed = snappy::compress_block(&vec![7; size]);
        let result = snappy::decompress_block(&compressed, MAX_PAYLOAD_SIZE);
        if size == MAX_PAYLOAD_SIZE {
            assert_eq!(result.unwrap(), vec![7; size]);
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn should_reject_an_oversized_response_before_reading_any_snappy_byte() {
    let mut wire = vec![0];
    varint::write_varint(&mut wire, (MAX_PAYLOAD_SIZE + 1) as u64).unwrap();
    let stop = wire.len();
    wire.extend(b"this body must stay unread");
    let mut reader = Cursor::new(wire);
    let result = block_on(
        verity_p2p::reqresp::codec::Codec
            .read_response(&verity_p2p::Protocol::BlocksByRange, &mut reader),
    );
    assert!(result.is_err());
    assert_eq!(reader.position(), stop as u64);
}
