use super::*;
use futures::io::Cursor;
use libssz::{SszDecode, SszEncode};
use libssz_types::{ProgressiveBitlist, SszList, SszVector};
use verity_types::beacon::{
    AggregateHeader, AggregateId, AggregatePiece, Attestation, AttestationData, Pq, ProofChunk,
    ProofChunkMetadata, SignedAggregateHeader, XmssSignature,
};
use verity_types::{Slot, ValidatorIndex};

fn framed(body: &[u8], prefix_bytes: usize) -> Vec<u8> {
    let mut wire = Vec::new();
    write_varint(&mut wire, body.len() as u64);
    while wire.len() < prefix_bytes {
        *wire.last_mut().unwrap() |= 0x80;
        wire.push(0);
    }
    wire.extend_from_slice(body);
    wire
}

#[tokio::test]
async fn should_accept_the_exact_limit_and_reject_one_extra_byte_before_reading_the_body() {
    for prefix_bytes in [3, 10] {
        let body = vec![5; MAX_MESSAGE_LENGTH - prefix_bytes];
        let wire = framed(&body, prefix_bytes);
        assert_eq!(wire.len(), MAX_MESSAGE_LENGTH);
        assert_eq!(read_frame(&mut &wire[..]).await.unwrap(), body);
        let oversized = framed(&vec![5; body.len() + 1], prefix_bytes);
        assert_eq!(oversized.len(), MAX_MESSAGE_LENGTH + 1);
        let mut reader = Cursor::new(oversized);
        let error = read_frame(&mut reader)
            .await
            .map(|_| ())
            .expect_err("oversized frame accepted");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(reader.position(), prefix_bytes as u64);
    }
}

#[tokio::test]
async fn should_count_the_actual_nonminimal_prefix_when_enforcing_the_frame_limit() {
    let body = vec![5; MAX_MESSAGE_LENGTH - 3];
    let wire = framed(&body, 10);
    let mut reader = Cursor::new(wire);
    let error = read_frame(&mut reader)
        .await
        .map(|_| ())
        .expect_err("oversized frame accepted");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(reader.position(), 10);
}

fn largest_piece() -> AggregatePiece {
    let aggregate = Attestation {
        aggregation_bits: ProgressiveBitlist::with_length(2048 * 16).into(),
        data: AttestationData::default(),
        signature: [0; 96],
        committee_bits: Default::default(),
    };
    let header = SignedAggregateHeader {
        message: AggregateHeader {
            aggregator_index: ValidatorIndex(0),
            aggregate: Pq(aggregate),
            proof_chunks_root: [0; 32],
        },
        signature: XmssSignature::default(),
    };
    let mut state = 1u64;
    let chunk = (0..16384)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect::<Vec<_>>();
    AggregatePiece {
        signed_header: SszList::try_from(vec![header]).unwrap(),
        chunk: ProofChunk {
            index: 63,
            chunk: SszList::try_from(chunk).unwrap(),
            chunk_inclusion_proof: SszVector::try_from(vec![[0; 32]; 6]).unwrap(),
        },
    }
}

#[tokio::test]
async fn should_accept_the_largest_structural_pq_object_when_framed_and_compressed() {
    // Maximum PQ participants, one header, maximum chunk and inclusion branch.
    // Signatures are fixtures: this checks transport/SSZ, not cryptographic validity.
    let piece = largest_piece();
    let bytes = piece.to_ssz();
    assert_eq!(bytes.len(), MAX_PIECE_LENGTH - (2404 - 2264));
    assert_eq!(AggregatePiece::from_ssz_bytes(&bytes).unwrap(), piece);
    let message = ObjectPieces {
        object_id: AggregateId {
            slot: Slot(0),
            aggregator_index: ValidatorIndex(0),
            header_root: [0; 32],
        }
        .to_ssz(),
        metadata: Some(
            ProofChunkMetadata {
                have: u64::MAX,
                request: 0,
            }
            .to_ssz(),
        ),
        pieces: Some(bytes),
    };
    let mut wire = Vec::new();
    write_frame(&mut wire, &message.encode().unwrap())
        .await
        .unwrap();
    assert!(wire.len() <= MAX_MESSAGE_LENGTH);
    let decoded = read_frame(&mut &wire[..]).await.unwrap();
    assert_eq!(ObjectPieces::decode(&decoded).unwrap(), message);
}
