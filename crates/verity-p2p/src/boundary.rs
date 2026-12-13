//! The boundary the node reaches the network through.
//!
//! Everything that crosses is bytes and fixed-width integers, in a shape a System V AMD64
//! assembly routine could stand behind: no async, no trait objects, no ownership. The network
//! hands the node *events* and the node hands it *actions*; each is one fixed-width record
//! and one caller-owned byte buffer. Variable-length values are SSZ, or text for an address.
//! No libp2p type crosses: a peer is a 64-bit handle the network assigns, a gossip message
//! is a 64-bit handle until the node returns its verdict.
//!
//! All I/O is on the far side. An implementation owns its sockets and timers; the node calls
//! [`Network::poll`] for the next event and [`Network::submit`] for each action, from one
//! thread.

/// The call succeeded.
pub const NET_OK: u32 = 0;
/// `poll`: no event arrived within the timeout.
pub const NET_EMPTY: u32 = 1;
/// `poll`: the buffer is too small; `payload_len` holds the length needed and the event
/// stays queued.
pub const NET_BUFFER_TOO_SMALL: u32 = 2;
/// `submit`: the action is not well formed, or is over a limit of the specification.
pub const NET_MALFORMED: u32 = 3;
/// `submit`: the network cannot take the action now.
pub const NET_BACKPRESSURE: u32 = 4;
/// `submit`: the peer, message or request named is not known (any more).
pub const NET_UNKNOWN: u32 = 5;
/// The network has stopped.
pub const NET_CLOSED: u32 = 6;

/// The network listens: the payload is the address, as multiaddr text, or the node's
/// `enr:` record when discovery runs.
pub const NET_EVENT_LISTENING: u32 = 1;
/// A peer connected: `peer`; `a` is 1 when the peer dialed. The payload is its address, as
/// multiaddr text ending in `/p2p/<peer id>`.
pub const NET_EVENT_PEER_CONNECTED: u32 = 2;
/// The last connection to `peer` closed.
pub const NET_EVENT_PEER_DISCONNECTED: u32 = 3;
/// A gossip message from `peer`: `a` is the topic, `b` the subnet, `digest` the fork digest
/// of the topic it arrived on, `id` the handle its verdict is returned with, and the payload
/// its uncompressed SSZ. Nothing is forwarded before the verdict.
pub const NET_EVENT_GOSSIP: u32 = 4;
/// A request from `peer`: `a` is the protocol, `id` the handle the response is submitted
/// with, and the payload the request's SSZ.
pub const NET_EVENT_REQUEST: u32 = 5;
/// A successful chunk of the response to the request the node submitted as `id`: `a` is the
/// protocol, `digest` the chunk's fork digest context, and the payload its SSZ.
pub const NET_EVENT_RESPONSE_CHUNK: u32 = 6;
/// The response to request `id` ended: `a` is a `NET_RESPONSE_*` code and the payload an
/// error message.
pub const NET_EVENT_RESPONSE_END: u32 = 7;
/// `peer` said goodbye; `b` is its reason.
pub const NET_EVENT_GOODBYE: u32 = 8;
/// The network finished an exchange it carries out itself with `peer`: `a` is
/// `NET_PROTOCOL_PING` or `NET_PROTOCOL_METADATA`, and `b` holds `NET_EXCHANGE_OUTBOUND` when
/// this node asked and `NET_EXCHANGE_OK` when it was answered. Nothing follows from it; it is
/// there to be counted.
pub const NET_EVENT_EXCHANGE: u32 = 9;

pub const NET_EXCHANGE_OUTBOUND: u64 = 1;
pub const NET_EXCHANGE_OK: u64 = 2;

/// Dial the address in the payload: multiaddr text, or an `enr:` record.
pub const NET_ACTION_DIAL: u32 = 1;
/// Publish the payload, uncompressed SSZ, on topic `a`, subnet `b`, under the fork digest
/// `digest`; a zero digest means the one the network last entered.
pub const NET_ACTION_PUBLISH: u32 = 2;
/// The verdict `a` (`NET_VERDICT_*`) on gossip message `id`.
pub const NET_ACTION_GOSSIP_VERDICT: u32 = 3;
/// Send `peer` a request of protocol `a`; the payload is its SSZ. `id` is the caller's own
/// handle, returned with the response's events.
pub const NET_ACTION_REQUEST: u32 = 4;
/// One successful chunk of the response to inbound request `id`: `digest` is its fork digest
/// context (for the protocols that carry one) and the payload its SSZ.
pub const NET_ACTION_RESPONSE_CHUNK: u32 = 5;
/// End the response to inbound request `id` with result `a` (`NET_RESPONSE_*`); for an
/// error the payload is its message.
pub const NET_ACTION_RESPONSE_END: u32 = 6;
/// Send `peer` a Goodbye with reason `b` and disconnect.
pub const NET_ACTION_DISCONNECT: u32 = 7;

/// Subscribe to the topics of fork `a` (`NET_FORK_*`) under `digest`; the payload lists the
/// attestation subnets, one byte each. "In advance of the fork, a node SHOULD subscribe to
/// the post-fork variants of the topics" (Altair networking, transitioning the gossip).
pub const NET_ACTION_SUBSCRIBE_FORK: u32 = 8;
/// Unsubscribe from every topic under `digest`.
pub const NET_ACTION_UNSUBSCRIBE_FORK: u32 = 9;
/// The node entered fork `a` (`NET_FORK_*`), whose digest is `digest`: publishes go out
/// under it, the ENR's `eth2` names it and discovery looks for it, and the MetaData and the
/// ENR carry `syncnets` only before PQ. The payload is the rest of the `ENRForkID` and the
/// `nfd`: `next_fork_version` (4 bytes), `next_fork_epoch` (8, little endian) and the next
/// fork's digest (4), zeros when none is scheduled.
pub const NET_ACTION_ENTER_FORK: u32 = 10;

/// The chain before `PQ_FORK_EPOCH`: Heze's topics.
pub const NET_FORK_HEZE: u32 = 0;
/// PQ's topics.
pub const NET_FORK_PQ: u32 = 1;

/// Accept: forward.
pub const NET_VERDICT_ACCEPT: u32 = 0;
/// Ignore: do not forward.
pub const NET_VERDICT_IGNORE: u32 = 1;
/// Reject: do not forward, and count it against the sender.
pub const NET_VERDICT_REJECT: u32 = 2;

/// The response ended well.
pub const NET_RESPONSE_SUCCESS: u32 = 0;
/// `InvalidRequest`.
pub const NET_RESPONSE_INVALID_REQUEST: u32 = 1;
/// `ServerError`.
pub const NET_RESPONSE_SERVER_ERROR: u32 = 2;
/// `ResourceUnavailable`.
pub const NET_RESPONSE_RESOURCE_UNAVAILABLE: u32 = 3;
/// The request never got a well-formed response: a timeout, a closed stream, a response
/// over a limit, or a peer that does not speak the protocol. Not a wire code.
pub const NET_RESPONSE_FAILED: u32 = 256;

/// Gossip topics. The data column topic has no number: with no validation for it, the
/// network does not subscribe to it.
pub const NET_TOPIC_BEACON_BLOCK: u32 = 0;
pub const NET_TOPIC_BEACON_ATTESTATION: u32 = 1;
pub const NET_TOPIC_ATTESTER_SLASHING: u32 = 2;
pub const NET_TOPIC_PROPOSER_SLASHING: u32 = 3;
pub const NET_TOPIC_EXECUTION_PAYLOAD: u32 = 4;
pub const NET_TOPIC_EXECUTION_PAYLOAD_BID: u32 = 5;
pub const NET_TOPIC_PAYLOAD_ATTESTATION_MESSAGE: u32 = 6;
pub const NET_TOPIC_PROPOSER_PREFERENCES: u32 = 7;
/// Heze only: PQ removes aggregation, sync committees, and these two operations' topics.
pub const NET_TOPIC_BEACON_AGGREGATE_AND_PROOF: u32 = 8;
pub const NET_TOPIC_VOLUNTARY_EXIT: u32 = 9;
pub const NET_TOPIC_BLS_TO_EXECUTION_CHANGE: u32 = 10;
pub const NET_TOPIC_SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF: u32 = 11;
/// `sync_committee_{subnet_id}`.
pub const NET_TOPIC_SYNC_COMMITTEE: u32 = 12;
/// One more than the last topic number.
pub const NET_TOPIC_COUNT: usize = 13;

/// Req/resp protocols the node sees. Ping and GetMetaData are answered inside the network,
/// which owns the MetaData.
pub const NET_PROTOCOL_STATUS: u32 = 1;
/// The three the network speaks itself. They name an exchange in `NET_EVENT_EXCHANGE`; the
/// node cannot request them.
pub const NET_PROTOCOL_GOODBYE: u32 = 2;
pub const NET_PROTOCOL_PING: u32 = 3;
pub const NET_PROTOCOL_METADATA: u32 = 4;
pub const NET_PROTOCOL_BEACON_BLOCKS_BY_RANGE: u32 = 5;
pub const NET_PROTOCOL_BEACON_BLOCKS_BY_ROOT: u32 = 6;
pub const NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE: u32 = 7;
pub const NET_PROTOCOL_EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT: u32 = 8;
pub const NET_PROTOCOL_BEACON_BLOCKS_BY_HEAD: u32 = 9;

/// An event's fixed-width part. Which fields an event uses is stated at its `NET_EVENT_*`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetEvent {
    pub kind: u32,
    pub a: u32,
    pub peer: u64,
    pub id: u64,
    pub b: u64,
    pub digest: [u8; 4],
    pub reserved: u32,
}

/// An action's fixed-width part. Which fields an action uses is stated at its
/// `NET_ACTION_*`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetAction {
    pub kind: u32,
    pub a: u32,
    pub peer: u64,
    pub id: u64,
    pub b: u64,
    pub digest: [u8; 4],
    pub reserved: u32,
}

/// The network, as the node sees it.
pub trait Network: Send {
    /// Take the next event, waiting at most `timeout_ms`. On [`NET_OK`] `event` holds its
    /// fixed-width part and `payload[..*payload_len]` its bytes.
    fn poll(
        &mut self,
        timeout_ms: u64,
        event: &mut NetEvent,
        payload: &mut [u8],
        payload_len: &mut u64,
    ) -> u32;

    /// Hand the network an action.
    fn submit(&mut self, action: &NetAction, payload: &[u8]) -> u32;
}

/// Which implementation stands behind [`Network`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkKind {
    /// [`RustNetwork`](crate::RustNetwork): rust-libp2p.
    #[default]
    Rust,
    /// p2p-asm. Not linked into this build.
    P2pAsm,
}

impl core::str::FromStr for NetworkKind {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        match name {
            "rust" => Ok(Self::Rust),
            "p2p-asm" => Ok(Self::P2pAsm),
            other => Err(format!(
                "unknown network implementation {other:?} (rust, p2p-asm)"
            )),
        }
    }
}

/// An event as a value, for the differential comparison and for tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedEvent {
    pub event: NetEvent,
    pub payload: Vec<u8>,
}

/// Take the next event of `network` as a value, growing the buffer as the network asks.
pub fn poll_owned(network: &mut dyn Network, timeout_ms: u64) -> Result<Option<OwnedEvent>, u32> {
    let mut event = NetEvent::default();
    let mut payload = vec![0u8; 4096];
    loop {
        let mut len = 0u64;
        match network.poll(timeout_ms, &mut event, &mut payload, &mut len) {
            NET_OK => {
                payload.truncate(len as usize);
                return Ok(Some(OwnedEvent { event, payload }));
            }
            NET_EMPTY => return Ok(None),
            NET_BUFFER_TOO_SMALL => payload.resize(len as usize, 0),
            code => return Err(code),
        }
    }
}

/// Where two networks first differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetDivergence {
    /// The index of the action after which they differ, or of the event.
    pub index: usize,
    pub left: String,
    pub right: String,
}

/// The differential test of the boundary: hand the same actions to two networks, then compare
/// the events each of them delivers to its own observer.
///
/// Two implementations cannot be compared on their own events: handles and arrival order are
/// theirs. What must agree is what a third party sees. So each network under test gets the
/// same `actions`, and `observe_left` / `observe_right` are the events an observer connected
/// to each one received, reduced by the caller to what is implementation independent (topic,
/// protocol and payload bytes). The return codes of the actions are compared as they go.
pub fn differential(
    left: &mut dyn Network,
    right: &mut dyn Network,
    actions: &[(NetAction, Vec<u8>)],
    observe_left: &mut dyn FnMut() -> Vec<(u32, u32, Vec<u8>)>,
    observe_right: &mut dyn FnMut() -> Vec<(u32, u32, Vec<u8>)>,
) -> Result<(), Box<NetDivergence>> {
    for (index, (action, payload)) in actions.iter().enumerate() {
        let codes = (left.submit(action, payload), right.submit(action, payload));
        if codes.0 != codes.1 {
            return Err(Box::new(NetDivergence {
                index,
                left: format!("submit returned {}", codes.0),
                right: format!("submit returned {}", codes.1),
            }));
        }
    }
    let (mut seen_left, mut seen_right) = (observe_left(), observe_right());
    seen_left.sort();
    seen_right.sort();
    for index in 0..seen_left.len().max(seen_right.len()) {
        if seen_left.get(index) != seen_right.get(index) {
            let show = |seen: Option<&(u32, u32, Vec<u8>)>| match seen {
                Some((kind, a, payload)) => {
                    format!("event {kind} a={a} of {} bytes", payload.len())
                }
                None => "nothing".to_string(),
            };
            return Err(Box::new(NetDivergence {
                index,
                left: show(seen_left.get(index)),
                right: show(seen_right.get(index)),
            }));
        }
    }
    Ok(())
}
