//! Two networks on the loopback address, driven only through the boundary: connect over QUIC
//! and over TCP, gossip with the verdict gate, and a request with a chunked response.

use std::time::{Duration, Instant};

use verity_p2p::{NetworkConfig, RustNetwork, boundary::*};

const DIGEST: [u8; 4] = [0x50, 0x51, 0x4f, 0x52];

fn start(seed: u8) -> RustNetwork {
    RustNetwork::start(NetworkConfig::local([seed; 32], DIGEST)).expect("a network")
}

/// Poll until an event satisfies `want`, returning it. Other events are returned to nobody:
/// each test waits for the events in the order they must come.
fn wait(
    network: &mut dyn Network,
    what: &str,
    mut want: impl FnMut(&OwnedEvent) -> bool,
) -> OwnedEvent {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(event) = poll_owned(network, 100).expect("a running network")
            && want(&event)
        {
            return event;
        }
    }
    panic!("no {what} within 20 s");
}

fn action(kind: u32) -> NetAction {
    NetAction {
        kind,
        ..NetAction::default()
    }
}

/// The listen address of `network` whose text contains `transport`.
fn listen_address(network: &mut dyn Network, transport: &str) -> Vec<u8> {
    wait(network, "listen address", |event| {
        event.event.kind == NET_EVENT_LISTENING
            && String::from_utf8_lossy(&event.payload).contains(transport)
    })
    .payload
}

fn connect(transport: &str) -> (RustNetwork, RustNetwork, u64, u64) {
    let (mut a, mut b) = (start(1), start(2));
    let address = listen_address(&mut a, transport);
    assert_eq!(b.submit(&action(NET_ACTION_DIAL), &address), NET_OK);
    let at_b = wait(&mut b, "connection at the dialer", |e| {
        e.event.kind == NET_EVENT_PEER_CONNECTED
    });
    let at_a = wait(&mut a, "connection at the listener", |e| {
        e.event.kind == NET_EVENT_PEER_CONNECTED
    });
    assert_eq!((at_b.event.a, at_a.event.a), (0, 1), "who dialed");
    (a, b, at_a.event.peer, at_b.event.peer)
}

#[test]
fn gossip_reaches_the_peer_and_waits_for_the_verdict() {
    let (mut a, mut b, _, _) = connect("quic-v1");
    // The mesh forms a heartbeat or two after the subscriptions cross: publish until one
    // arrives. Each payload is different, so none is a duplicate of the last.
    let mut received = None;
    for attempt in 0u8..100 {
        let mut publish = action(NET_ACTION_PUBLISH);
        publish.a = NET_TOPIC_BEACON_BLOCK;
        assert_eq!(b.submit(&publish, &[attempt; 64]), NET_OK);
        if let Some(event) = poll_owned(&mut a, 200).expect("running")
            && event.event.kind == NET_EVENT_GOSSIP
        {
            received = Some((attempt, event));
            break;
        }
    }
    let (attempt, event) = received.expect("a gossip message");
    assert_eq!(event.event.a, NET_TOPIC_BEACON_BLOCK);
    assert_eq!(event.payload, vec![attempt; 64]);
    let mut verdict = action(NET_ACTION_GOSSIP_VERDICT);
    verdict.id = event.event.id;
    verdict.a = NET_VERDICT_ACCEPT;
    assert_eq!(a.submit(&verdict, &[]), NET_OK);

    // An attestation goes to its subnet's topic and carries the subnet.
    let mut publish = action(NET_ACTION_PUBLISH);
    publish.a = NET_TOPIC_BEACON_ATTESTATION;
    assert_eq!(b.submit(&publish, b"single attestation"), NET_OK);
    let event = wait(&mut a, "attestation gossip", |e| {
        e.event.kind == NET_EVENT_GOSSIP && e.event.a == NET_TOPIC_BEACON_ATTESTATION
    });
    assert_eq!(
        (event.event.b, event.payload.as_slice()),
        (0, &b"single attestation"[..])
    );
}

#[test]
fn a_request_is_answered_with_the_chunks_the_node_submits() {
    let (mut a, mut b, _, a_at_b) = connect("/tcp/");
    let mut request = action(NET_ACTION_REQUEST);
    request.peer = a_at_b;
    request.id = 77;
    request.a = NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE;
    let body = [1u8; 24];
    assert_eq!(b.submit(&request, &body), NET_OK);

    let inbound = wait(&mut a, "request", |e| e.event.kind == NET_EVENT_REQUEST);
    assert_eq!(inbound.event.a, NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE);
    assert_eq!(inbound.payload, body);
    for block in [&b"block one"[..], &b"block two"[..]] {
        let mut chunk = action(NET_ACTION_RESPONSE_CHUNK);
        chunk.id = inbound.event.id;
        chunk.digest = DIGEST;
        assert_eq!(a.submit(&chunk, block), NET_OK);
    }
    let mut end = action(NET_ACTION_RESPONSE_END);
    end.id = inbound.event.id;
    end.a = NET_RESPONSE_RESOURCE_UNAVAILABLE;
    assert_eq!(a.submit(&end, b"the rest is pruned"), NET_OK);

    let mut chunks = Vec::new();
    let end = wait(&mut b, "response end", |e| {
        if e.event.kind == NET_EVENT_RESPONSE_CHUNK {
            assert_eq!((e.event.id, e.event.digest), (77, DIGEST));
            chunks.push(e.payload.clone());
        }
        e.event.kind == NET_EVENT_RESPONSE_END
    });
    assert_eq!(chunks, [b"block one".to_vec(), b"block two".to_vec()]);
    assert_eq!(
        (end.event.id, end.event.a),
        (77, NET_RESPONSE_RESOURCE_UNAVAILABLE)
    );
    assert_eq!(end.payload, b"the rest is pruned");
}

#[test]
fn a_request_nobody_answers_fails_and_a_goodbye_disconnects() {
    let (mut a, mut b, b_at_a, a_at_b) = connect("quic-v1");
    let mut request = action(NET_ACTION_REQUEST);
    request.peer = a_at_b;
    request.id = 5;
    request.a = NET_PROTOCOL_STATUS;
    assert_eq!(b.submit(&request, &[0u8; 92]), NET_OK);
    // A never answers: the request ends as failed once RESP_TIMEOUT passes.
    let end = wait(&mut b, "failed response", |e| {
        e.event.kind == NET_EVENT_RESPONSE_END
    });
    assert_eq!((end.event.id, end.event.a), (5, NET_RESPONSE_FAILED));

    let mut goodbye = action(NET_ACTION_DISCONNECT);
    goodbye.peer = b_at_a;
    goodbye.b = 3;
    assert_eq!(a.submit(&goodbye, &[]), NET_OK);
    let said = wait(&mut b, "goodbye", |e| e.event.kind == NET_EVENT_GOODBYE);
    assert_eq!(said.event.b, 3);
    wait(&mut b, "disconnect", |e| {
        e.event.kind == NET_EVENT_PEER_DISCONNECTED
    });
}

#[test]
fn actions_over_the_limits_are_refused_at_the_boundary() {
    let mut a = start(9);
    let mut publish = action(NET_ACTION_PUBLISH);
    publish.a = 99;
    assert_eq!(a.submit(&publish, &[]), NET_MALFORMED);
    publish.a = NET_TOPIC_BEACON_BLOCK;
    assert_eq!(
        a.submit(&publish, &vec![0u8; 10 * 1024 * 1024 + 1]),
        NET_MALFORMED
    );
    let mut request = action(NET_ACTION_REQUEST);
    request.a = NET_PROTOCOL_STATUS;
    assert_eq!(a.submit(&request, &[0u8; 93]), NET_MALFORMED);
    assert_eq!(a.submit(&action(0), &[]), NET_MALFORMED);
    // A buffer that is too small leaves the event queued and says how much it needs.
    let (mut event, mut len) = (NetEvent::default(), 0u64);
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        let code = a.poll(100, &mut event, &mut [], &mut len);
        if code != NET_EMPTY || Instant::now() > deadline {
            break code;
        }
    };
    assert_eq!(code, NET_BUFFER_TOO_SMALL);
    let mut buffer = vec![0u8; len as usize];
    assert_eq!(a.poll(0, &mut event, &mut buffer, &mut len), NET_OK);
    assert_eq!(event.kind, NET_EVENT_LISTENING);
}

#[test]
fn the_differential_compares_two_networks_on_what_an_observer_sees() {
    // The same implementation twice: the comparison itself is what is under test.
    let (mut left, mut left_observer, _, _) = connect("quic-v1");
    let (mut right, mut right_observer, _, _) = connect("quic-v1");
    let observe = |observer: &mut RustNetwork| {
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if let Some(event) = poll_owned(observer, 100).expect("running")
                && event.event.kind == NET_EVENT_GOSSIP
            {
                seen.push((event.event.kind, event.event.a, event.payload));
            }
        }
        seen
    };
    // Let both meshes form before the actions under comparison.
    std::thread::sleep(Duration::from_secs(3));
    let mut publish = action(NET_ACTION_PUBLISH);
    publish.a = NET_TOPIC_PROPOSER_SLASHING;
    let actions = vec![(publish, b"same on both".to_vec()), (action(0), Vec::new())];
    differential(
        &mut left,
        &mut right,
        &actions,
        &mut || observe(&mut left_observer),
        &mut || observe(&mut right_observer),
    )
    .expect("one implementation agrees with itself");

    // A difference is found and reported.
    let mut other = action(NET_ACTION_PUBLISH);
    other.a = NET_TOPIC_ATTESTER_SLASHING;
    let divergence = differential(
        &mut left,
        &mut right,
        &[(other, b"left only".to_vec())],
        &mut || {
            vec![(
                NET_EVENT_GOSSIP,
                NET_TOPIC_ATTESTER_SLASHING,
                b"left only".to_vec(),
            )]
        },
        &mut Vec::new,
    )
    .expect_err("the right observer saw nothing");
    assert_eq!(divergence.right, "nothing");
}
