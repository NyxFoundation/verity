#!/usr/bin/env python3
"""Part 1: a local network of Verity nodes only, stages V1 to V7.

    python3 interop/verity/run.py

It builds the node, writes throwaway networks under `interop/work/verity`, runs them on
loopback ports 19000-19099, prints one line per stage and exits non-zero if a stage failed.
About six minutes after the build.
"""

import os
import signal
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import localnet as ln  # noqa: E402

WORK = os.path.join(ln.REPO, "interop", "work", "verity")
BASE = 19000
SLOT_MS = 2000
SLOTS_PER_EPOCH = 8
VALIDATORS = 16
# The whole run is stopped after this long, whatever it is doing.
DEADLINE = time.time() + 20 * 60


def port(index):
    return BASE + 10 * index


def check_deadline():
    if time.time() > DEADLINE:
        raise SystemExit("the run took too long; stopped")
    if ln.dir_bytes(WORK) > ln.MAX_WORK_BYTES:
        raise SystemExit("the work directory grew too large; stopped")


def discovery_only(report, transport):
    """V1: three nodes that know one ENR find each other, over one transport."""
    net = os.path.join(WORK, f"net-{transport}")
    ln.make_network(net, VALIDATORS, 3, 600, SLOT_MS)
    nodes = [ln.VerityNode(f"v1-{transport}-{i}", net, WORK, port(i), transport=transport,
                           in_memory=True) for i in range(3)]
    nodes[0].start()
    enr = ln.wait_until("the bootnode's ENR", nodes[0].enr, 30)
    if not enr:
        report.add(f"V1 {transport}", False, "the first node gave no ENR")
        return
    for node in nodes[1:]:
        node.command += ["--bootnode", enr]
        node.start()
    started = time.time()
    found = ln.wait_until(
        "every node connected to the other two",
        lambda: all(len(node.peers()) == 2 for node in nodes), 90)
    seconds = time.time() - started
    marker = "quic-v1" if transport == "quic" else "/tcp/"
    addresses = [peer["last_seen_p2p_address"] for node in nodes for peer in node.peers()]
    right_transport = all(marker in address for address in addresses)
    # Nodes 1 and 2 were told only of node 0: their connection is discv5's doing.
    ids = [node.identity()["peer_id"] for node in nodes]
    met = ids[2] in [peer["peer_id"] for peer in nodes[1].peers()]
    report.add(
        f"V1 {transport}", bool(found) and right_transport and met,
        f"3 nodes, bootnode ENR only: full mesh in {seconds:.0f} s, "
        f"{len(addresses)} connections all over {transport}: {right_transport}")
    # V5, the connection half: a node killed and started again on the same ports must reach
    # its bootnode at once. Over TCP it once could not for half a minute.
    last = nodes[2]
    last.stop(sig=signal.SIGKILL)
    time.sleep(3)
    last.start()
    started = time.time()
    again = ln.wait_until(
        f"{last.name} reached its bootnode again",
        lambda: ids[0] in [peer["peer_id"] for peer in last.peers()], 60, 0.1)
    seconds = time.time() - started
    report.add(f"V5 reconnect {transport}", bool(again) and seconds < 3,
               f"killed, restarted 3 s later on the same ports: at its bootnode after {seconds:.1f} s")
    for node in nodes:
        node.stop()


def same_finalized(nodes):
    """The finalized (epoch, root) the nodes agree on, when they do."""
    seen = [node.finality() for node in nodes]
    if any(one is None for one in seen):
        return None
    if len({(epoch, root) for epoch, root, _ in seen}) == 1:
        return seen[0][0], seen[0][1]
    return None


def wait_finalized(nodes, epoch, timeout):
    return ln.wait_until(
        f"epoch {epoch} finalized on {len(nodes)} nodes",
        lambda: (lambda agreed: agreed if agreed and agreed[0] >= epoch else None)(
            same_finalized(nodes)),
        timeout)


def restart(report, name, node, others, sig):
    """Stop `node`, start it on the same database, and time its return."""
    target = max(other.head()[0] for other in others)
    node.stop(sig=sig)
    time.sleep(3)
    node.start()
    started = time.time()
    peered = ln.wait_until(f"{node.name} has a peer", lambda: len(node.peers()) >= 1, 60, 0.2)
    peer_seconds = time.time() - started

    def caught_up():
        mine, theirs = node.head(), [other.head() for other in others]
        if mine is None or any(one is None for one in theirs):
            return None
        return mine[0] > target and mine[0] >= max(slot for slot, _ in theirs) - 1

    back = ln.wait_until(f"{node.name} is at the head again", caught_up, 90)
    head_seconds = time.time() - started
    signing = ln.wait_until(
        f"{node.name} attests again",
        lambda: node.metrics().get("verity_attestations_made_total", 0) > 0, 60)
    report.add(
        name, bool(peered and back and signing) and peer_seconds < 10,
        f"{node.name} stopped with {signal.Signals(sig).name}, restarted on its database: "
        f"a peer after {peer_seconds:.1f} s, at the head after {head_seconds:.1f} s, "
        f"attesting again: {bool(signing)}")


def measure(report, nodes, validating, samples, quiet):
    """V7: what the run's logs and metrics say."""
    published = {}
    for node in validating:
        for event in node.log_events("block published"):
            published[int(event["slot"])] = int(event["unix_ms"])
    propagation, validate, transition, xmss, per_verification = [], [], [], [], []
    for node in nodes:
        for event in node.log_events("block received"):
            slot = int(event["slot"])
            if slot in published:
                propagation.append(int(event["unix_ms"]) - published[slot])
            validate.append(int(event["validate_micros"]) / 1000)
            transition.append(int(event["transition_micros"]) / 1000)
            xmss.append(int(event["xmss_micros"]) / 1000)
            count = int(event["xmss_verifications"])
            if count:
                per_verification.append(int(event["xmss_micros"]) / count)

    def spread(values):
        if not values:
            return "no samples"
        values = sorted(values)
        p95 = values[min(len(values) - 1, int(len(values) * 0.95))]
        return f"median {statistics.median(values):.2f}, p95 {p95:.2f}, max {values[-1]:.2f}"

    print("\nV7 measurements")
    print(f"  block propagation, publish to arrival (ms), {len(propagation)} arrivals: "
          f"{spread(propagation)}")
    print(f"  block gossip rules (ms): {spread(validate)}")
    print(f"  block on_block and its attestations (ms): {spread(transition)}")
    print(f"  of both, XMSS verification (ms): {spread(xmss)}")
    print(f"  one XMSS verification (microseconds): {spread(per_verification)}")
    made = {name: values.get("verity_attestations_made_total", 0)
            for name, values in quiet.items()}
    for name, values in quiet.items():
        expected = sum(count for other, count in made.items() if other != name)
        accepted = ln.gossip(values, "beacon_attestation", "accept")
        refused = sum(ln.gossip(values, "beacon_attestation", verdict)
                      for verdict in ("ignore", "reject"))
        if expected:
            print(f"  attestations at {name} before the restarts: {accepted:.0f} accepted and "
                  f"{refused:.0f} refused of {expected:.0f} the other nodes made "
                  f"({100 * accepted / expected:.1f}% arrived and were accepted)")
    for name, series in samples.items():
        if len(series) < 2:
            continue
        (t0, rss0, db0), (t1, rss1, db1) = series[0], series[-1]
        slots = (t1 - t0) * 1000 / SLOT_MS
        print(f"  {name}: memory {rss0 / 1024:.0f} -> {rss1 / 1024:.0f} MiB, "
              f"database {db0 / 1024:.0f} -> {db1 / 1024:.0f} KiB over {slots:.0f} slots "
              f"({(db1 - db0) / 1024 / max(slots, 1):.1f} KiB a slot)")
    report.add("V7", bool(propagation and validate),
               f"{len(propagation)} block arrivals timed; values above")


def main():
    ln.build_verity()
    ln.fresh_dir(WORK)
    report = ln.Report()

    for transport in ("quic", "tcp"):
        discovery_only(report, transport)
        check_deadline()
    if os.environ.get("ONLY") == "v1":
        report.print("Part 1, V1 only")
        return 1 if report.failed() else 0

    # The network of V2 to V7: three nodes share the validators, a fourth has none.
    net = os.path.join(WORK, "net")
    ln.make_network(net, VALIDATORS, 3, 20, SLOT_MS)

    def node(index, validating=True):
        directory = os.path.join(net, f"node{index}")
        return ln.VerityNode(
            f"node{index}", net, WORK, port(index),
            keys=os.path.join(directory, "keys") if validating else None,
            node_key=os.path.join(directory, "node.key") if validating else None)

    validating = [node(index) for index in range(3)]
    follower = node(3, validating=False)
    late = node(4, validating=False)
    validating[0].start()
    enr = ln.wait_until("the bootnode's ENR", validating[0].enr, 30)
    if not enr:
        raise SystemExit("the first node gave no ENR")
    for other in validating[1:] + [follower, late]:
        other.command += ["--bootnode", enr]
    for other in validating[1:] + [follower]:
        other.start()
    running = validating + [follower]

    samples = {one.name: [] for one in running + [late]}

    def sample():
        for one in running:
            rss = one.rss_kib()
            if rss is not None:
                samples[one.name].append((time.time(), rss, ln.dir_bytes(one.datadir)))
        check_deadline()

    meshed = ln.wait_until(
        "the four nodes are all connected",
        lambda: all(len(one.peers()) == 3 for one in running), 90)
    report.add("V1 both", bool(meshed),
               "4 nodes, bootnode ENR only, QUIC and TCP enabled: full mesh")
    sample()

    # V3: finality, three times over.
    first = wait_finalized(validating, 2, 240)
    sample()
    report.add("V3 first", bool(first),
               f"three validating nodes finalized the same root: epoch {first and first[0]}")

    # V4: the follower without validators, then a node that starts late.
    followed = ln.wait_until(
        "the follower agrees", lambda: same_finalized(running), 30)
    report.add("V4 follower", bool(followed),
               f"a node without validators holds the same finalized root: {followed}")
    late_start = validating[0].head()[0]
    late.start()
    running.append(late)
    started = time.time()
    synced = ln.wait_until(
        "the late node is at the head",
        lambda: late.head() and validating[0].head()
        and late.head()[0] >= validating[0].head()[0] - 1 and late.head()[0] > 0, 120)
    by_range = ln.rpc(late.metrics(), "beacon_blocks_by_range", "out")
    report.add("V4 late", bool(synced) and by_range >= 1,
               f"started at slot {late_start}, at the head "
               f"{time.time() - started:.1f} s later with {by_range:.0f} range requests")
    sample()

    # V7, the arrival rate: counted before any node restarts and loses its counters.
    quiet = {one.name: one.metrics() for one in validating}

    # V5: one validating node at a time, killed and then stopped cleanly.
    restart(report, "V5 kill", validating[2], validating[:2], signal.SIGKILL)
    sample()
    restart(report, "V5 stop", validating[1], [validating[0], validating[2]], signal.SIGTERM)
    sample()

    # V6: invalid gossip into node 0, watched for at node 1.
    before = validating[0].metrics()
    identities = [one.identity() for one in validating[:2]]
    tcp = [next(a for a in identity["p2p_addresses"] if "/tcp/" in a) for identity in identities]
    done = ln.run(
        [ln.INJECT, "--fork-digest", identities[0]["fork_digest"], "--inject-to", tcp[0],
         "--observe-at", tcp[1], "--watch-seconds", "10"], timeout=180, quiet=True)
    with open(os.path.join(WORK, "inject.log"), "w") as file:
        file.write(done.stdout)
    after = validating[0].metrics()
    refused = {
        topic: sum(ln.gossip(after, topic, verdict) - ln.gossip(before, topic, verdict)
                   for verdict in ("ignore", "reject"))
        for topic in ("beacon_block", "beacon_attestation")}
    rejected = {
        topic: ln.gossip(after, topic, "reject") - ln.gossip(before, topic, "reject")
        for topic in ("beacon_block", "beacon_attestation")}
    cases = [line for line in done.stdout.splitlines() if line.startswith("case=")]
    forwarded = [line for line in cases if line.endswith("forwarded=true")]
    report.add(
        "V6", done.returncode == 0 and len(cases) >= 7 and not forwarded
        and refused["beacon_block"] >= 4 and refused["beacon_attestation"] >= 3,
        f"{len(cases)} invalid messages into node0, {len(forwarded)} reached the observer "
        f"behind node1; node0 refused {refused['beacon_block']:.0f} blocks "
        f"({rejected['beacon_block']:.0f} REJECT) and {refused['beacon_attestation']:.0f} "
        f"attestations ({rejected['beacon_attestation']:.0f} REJECT)")
    sample()

    # V3 again: finality went on through the restarts and the invalid input.
    now = same_finalized(validating)
    goal = (now[0] if now else (first[0] if first else 0)) + 2
    later = wait_finalized(running, goal, 240)
    report.add("V3 continued", bool(later),
               f"all five nodes finalized the same root at epoch {later and later[0]}, "
               f"after epoch {first and first[0]}")
    sample()

    # V2: every protocol was asked and answered, in both directions.
    totals = {}
    failures = 0
    failed_by = {}
    for one in running:
        for name, value in one.metrics().items():
            if name.startswith("verity_rpc_total"):
                totals[name[len("verity_rpc_total"):]] = totals.get(
                    name[len("verity_rpc_total"):], 0) + value
                if 'result="failed"' in name and value:
                    failures += value
                    labels = name[len("verity_rpc_total"):]
                    failed_by[labels] = failed_by.get(labels, 0) + value
    # A node that said goodbye stopped, and its counters with it: its log still says so.
    for direction, message in (("out", "goodbye sent"), ("in", "goodbye received")):
        totals['{direction="%s",protocol="goodbye",result="ok"}' % direction] = sum(
            len(one.log_events(message)) for one in running)
    wanted = ["status", "ping", "metadata", "goodbye", "beacon_blocks_by_range",
              "execution_payload_envelopes_by_range"]
    def answered(protocol, direction):
        return totals.get(
            '{direction="%s",protocol="%s",result="ok"}' % (direction, protocol), 0)

    missing = [
        f"{protocol} {direction}" for protocol in wanted for direction in ("in", "out")
        if answered(protocol, direction) < 1]
    summary = ", ".join(
        f"{protocol} {answered(protocol, 'in'):.0f}/{answered(protocol, 'out'):.0f}"
        for protocol in wanted)
    report.add("V2", not missing,
               f"answered in/out across the nodes: {summary}; failed exchanges {failures:.0f}"
               + (" (" + ", ".join(f"{labels} {count:.0f}"
                                   for labels, count in sorted(failed_by.items())) + ")"
                  if failed_by else "")
               + (f"; never seen: {missing}" if missing else ""))

    measure(report, running, validating, samples, quiet)
    warnings = sum(one.log_text().count(" WARN ") + one.log_text().count(" ERROR ")
                   for one in running)
    print(f"  warnings and errors in the nodes' logs: {warnings}")
    ln.stop_all()
    report.print("Part 1: Verity with Verity")
    print(f"\nlogs: {WORK}")
    return 1 if report.failed() else 0


if __name__ == "__main__":
    sys.exit(main())
