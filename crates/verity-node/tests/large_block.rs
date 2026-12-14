//! The largest block the mainnet preset allows: every signature the per-block counts admit
//! (`MAX_ATTESTATION_SIGNATURES_PER_BLOCK` over attestations and attester slashings together,
//! of which at most `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` in slashings, and every
//! proposer slashing), and every execution request list full. It must fit
//! `MAX_PAYLOAD_SIZE`, cross a real connection as gossip and as a req/resp chunk, over QUIC
//! and TCP, and go into the store and come back.
//!
//! The signatures are not valid; size is what is under test. The deposit request list has no
//! limit of its own in PQ: it is filled to `MAX_DEPOSIT_REQUESTS_PER_PAYLOAD`, the bound the
//! execution layer keeps.

#![cfg(not(feature = "minimal"))]

use std::time::{Duration, Instant};

use verity_chain::state_transition::{
    get_attestation_signature_count, get_attester_slashing_signature_count,
    has_valid_signature_counts,
};
use verity_db::{RocksBackend, repository::Repository};
use verity_p2p::{NetworkConfig, RustNetwork, boundary::*, config::MAX_PAYLOAD_SIZE};
use verity_types::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconBlockBody, BeaconBlockHeader,
    BuilderDepositRequest, BuilderExitRequest, BuilderPQRegistrationRequest,
    BuilderPreregistrationRequest, ConsolidationRequest, DepositRequest, IndexedAttestation,
    ProposerSlashing, SignedBeaconBlock, SignedBeaconBlockHeader, ValidatorPQRegistrationRequest,
    ValidatorPreregistrationRequest, VoluntaryExitRequest, WithdrawalRequest,
    preset::*,
    ssz::{ByteVector, ProgressiveBitlist, encode},
};

const SIGNATURE: ByteVector<1894> = ByteVector([0xab; 1894]);

fn largest_block() -> SignedBeaconBlock {
    let slashing_signatures = MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK;
    let attestation_signatures = MAX_ATTESTATION_SIGNATURES_PER_BLOCK - slashing_signatures;
    let per_attestation = attestation_signatures / MAX_ATTESTATIONS_PQ;
    let attestations = (0..MAX_ATTESTATIONS_PQ)
        .map(|_| Attestation {
            aggregation_bits: ProgressiveBitlist::from_bools(&vec![true; per_attestation as usize]),
            signature: vec![SIGNATURE; per_attestation as usize].into(),
            ..Attestation::default()
        })
        .collect::<Vec<_>>();
    // One index and one signature per side: the most slashings the signature count allows.
    let indexed = || IndexedAttestation {
        attesting_indices: vec![0u64].into(),
        signature: vec![SIGNATURE].into(),
        ..IndexedAttestation::default()
    };
    let attester_slashings = (0..(slashing_signatures / 2).min(MAX_ATTESTER_SLASHINGS_PQ))
        .map(|_| AttesterSlashing {
            attestation_1: indexed(),
            attestation_2: indexed(),
        })
        .collect::<Vec<_>>();
    let header = || SignedBeaconBlockHeader {
        message: BeaconBlockHeader::default(),
        signature: SIGNATURE,
    };
    let proposer_slashings = (0..MAX_PROPOSER_SLASHINGS)
        .map(|_| ProposerSlashing {
            signed_header_1: header(),
            signed_header_2: header(),
        })
        .collect::<Vec<_>>();

    let mut body = BeaconBlockBody {
        attestations: attestations.into(),
        attester_slashings: attester_slashings.into(),
        proposer_slashings: proposer_slashings.into(),
        ..BeaconBlockBody::default()
    };
    let requests = &mut body.parent_execution_requests;
    requests.deposits =
        vec![DepositRequest::default(); MAX_DEPOSIT_REQUESTS_PER_PAYLOAD as usize].into();
    requests.withdrawals =
        vec![WithdrawalRequest::default(); MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD as usize].into();
    requests.consolidations =
        vec![ConsolidationRequest::default(); MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD as usize]
            .into();
    requests.builder_deposits =
        vec![BuilderDepositRequest::default(); MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD as usize]
            .into();
    requests.builder_exits =
        vec![BuilderExitRequest::default(); MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD as usize].into();
    requests.validator_pq_registrations = vec![
        ValidatorPQRegistrationRequest::default();
        MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD
            as usize
    ]
    .into();
    requests.builder_pq_registrations = vec![
        BuilderPQRegistrationRequest::default();
        MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD
            as usize
    ]
    .into();
    requests.validator_preregistrations = vec![
        ValidatorPreregistrationRequest::default();
        MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD
            as usize
    ]
    .into();
    requests.builder_preregistrations = vec![
        BuilderPreregistrationRequest::default();
        MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD
            as usize
    ]
    .into();
    requests.voluntary_exits =
        vec![VoluntaryExitRequest::default(); MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD as usize]
            .into();

    SignedBeaconBlock {
        message: BeaconBlock {
            body,
            ..BeaconBlock::default()
        },
        signature: SIGNATURE,
    }
}

const DIGEST: [u8; 4] = [0x50, 0x51, 0x4f, 0x52];

fn wait(
    network: &mut dyn Network,
    what: &str,
    mut want: impl FnMut(&OwnedEvent) -> bool,
) -> OwnedEvent {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(event) = poll_owned(network, 100).expect("a running network")
            && want(&event)
        {
            return event;
        }
    }
    panic!("no {what} within 30 s");
}

fn action(kind: u32) -> NetAction {
    NetAction {
        kind,
        ..NetAction::default()
    }
}

/// Two networks joined over `transport`; the second dialed the first.
fn connect(transport: &str, seed: u8) -> (RustNetwork, RustNetwork, u64) {
    let start =
        |seed: u8| RustNetwork::start(NetworkConfig::local([seed; 32], DIGEST)).expect("a network");
    let (mut a, mut b) = (start(seed), start(seed + 1));
    let address = wait(&mut a, "a listen address", |event| {
        event.event.kind == NET_EVENT_LISTENING
            && String::from_utf8_lossy(&event.payload).contains(transport)
    })
    .payload;
    assert_eq!(b.submit(&action(NET_ACTION_DIAL), &address), NET_OK);
    let at_b = wait(&mut b, "a connection", |e| {
        e.event.kind == NET_EVENT_PEER_CONNECTED
    });
    wait(&mut a, "a connection", |e| {
        e.event.kind == NET_EVENT_PEER_CONNECTED
    });
    (a, b, at_b.event.peer)
}

#[test]
fn the_largest_block_fits_every_limit() {
    let block = largest_block();
    let body = &block.message.body;
    assert!(has_valid_signature_counts(body).expect("counts"));
    assert_eq!(
        get_attestation_signature_count(body).expect("count"),
        MAX_ATTESTATION_SIGNATURES_PER_BLOCK
    );
    assert_eq!(
        get_attester_slashing_signature_count(body).expect("count"),
        MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK
    );
    let bytes = encode(&block).expect("an encoding");
    println!(
        "largest block: {} bytes ({:.2} MiB) of MAX_PAYLOAD_SIZE {} MiB",
        bytes.len(),
        bytes.len() as f64 / (1024.0 * 1024.0),
        MAX_PAYLOAD_SIZE / (1024 * 1024)
    );
    assert!(bytes.len() <= MAX_PAYLOAD_SIZE);

    for (transport, seed) in [("quic-v1", 10u8), ("tcp", 20)] {
        let (mut a, mut b, a_at_b) = connect(transport, seed);

        // Gossip, until the mesh has formed: each try differs in its last byte.
        let mut received = None;
        for attempt in 0u8..100 {
            let mut payload = bytes.clone();
            *payload.last_mut().expect("bytes") ^= attempt;
            let mut publish = action(NET_ACTION_PUBLISH);
            publish.a = NET_TOPIC_BEACON_BLOCK;
            assert_eq!(b.submit(&publish, &payload), NET_OK, "{transport}: publish");
            if let Some(event) = poll_owned(&mut a, 300).expect("running")
                && event.event.kind == NET_EVENT_GOSSIP
            {
                received = Some((payload, event));
                break;
            }
        }
        let (sent, event) = received.expect("the block as gossip");
        assert_eq!(event.payload, sent, "{transport}: gossip bytes");

        // A range request answered with the block as its one chunk.
        let mut request = action(NET_ACTION_REQUEST);
        request.a = NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE;
        request.peer = a_at_b;
        request.id = 1;
        let mut range = 0u64.to_le_bytes().to_vec();
        range.extend_from_slice(&1u64.to_le_bytes());
        range.extend_from_slice(&1u64.to_le_bytes());
        assert_eq!(b.submit(&request, &range), NET_OK);
        let asked = wait(&mut a, "the request", |e| e.event.kind == NET_EVENT_REQUEST);
        let mut chunk = action(NET_ACTION_RESPONSE_CHUNK);
        chunk.id = asked.event.id;
        chunk.digest = DIGEST;
        assert_eq!(a.submit(&chunk, &bytes), NET_OK, "{transport}: chunk");
        let mut end = action(NET_ACTION_RESPONSE_END);
        end.id = asked.event.id;
        assert_eq!(a.submit(&end, &[]), NET_OK);
        let answer = wait(&mut b, "the chunk", |e| {
            e.event.kind == NET_EVENT_RESPONSE_CHUNK
        });
        assert_eq!(answer.payload, bytes, "{transport}: chunk bytes");
        let ended = wait(&mut b, "the end", |e| {
            e.event.kind == NET_EVENT_RESPONSE_END
        });
        assert_eq!(ended.event.a, NET_RESPONSE_SUCCESS);
    }

    let dir = tempfile::tempdir().expect("a directory");
    let backend = RocksBackend::open(dir.path().join("chain")).expect("a store");
    let mut store = Repository::open(backend, &[1; 32]).expect("a repository");
    store
        .put_block(&[2; 32], 1, bytes.clone())
        .expect("the block stored");
    assert_eq!(store.block(&[2; 32]).expect("read"), Some(bytes));
}
