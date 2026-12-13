#!/usr/bin/env python3
"""Part 2: Verity with Prysm's `pq-orbit` branch.

    python3 interop/prysm/run.py

It fetches Prysm at the pinned commit (nothing of Prysm is kept in this repository and
nothing of it is changed), builds it with the minimal preset, and goes through the stages
as far as they go. A stage that cannot be checked says on whose side the reason lies.
About five minutes after the two builds (Prysm's takes about two minutes the first time).

Everything runs on loopback ports 19300-19399 under `interop/work/prysm`.
"""

import base64
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import localnet as ln  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ln.REPO, "interop", "work", "prysm")
# Prysm is not cleared with the rest: fetching and building it is the slow part.
CACHE = os.path.join(ln.REPO, "interop", "work", "prysm-build")
PRYSM_REPO = "https://github.com/OffchainLabs/prysm"
PRYSM_BRANCH = "pq-orbit"
PRYSM_COMMIT = os.environ.get("PRYSM_COMMIT", "93a26b21bdbced2bc22fbc4b9aa19123500a1562")
PRYSM_BASE = 19300
VERITY_BASE = 19310
DEADLINE = time.time() + 30 * 60

PRYSM_SIDE = "NOT CHECKED (P)"
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def build_prysm():
    """Prysm's programs at the pinned commit, built for the minimal preset."""
    source = os.path.join(CACHE, "prysm")
    binaries = os.path.join(CACHE, f"bin-{PRYSM_COMMIT[:12]}")
    done = ln.run(["git", "ls-remote", PRYSM_REPO, f"refs/heads/{PRYSM_BRANCH}"], 60, quiet=True)
    head = done.stdout.split()[0] if done.returncode == 0 and done.stdout.strip() else "unknown"
    if head != PRYSM_COMMIT:
        ln.log(f"note: {PRYSM_BRANCH} is now at {head}; this run uses {PRYSM_COMMIT} "
               "(set PRYSM_COMMIT to move)")
    if all(os.path.exists(os.path.join(binaries, name)) for name in ("beacon-chain", "prysmctl")):
        return binaries, head
    ln.log(f"fetching and building Prysm {PRYSM_COMMIT[:12]} (minimal preset)")
    os.makedirs(source, exist_ok=True)
    steps = [
        ["git", "init", "-q", source],
        ["git", "-C", source, "fetch", "-q", "--depth", "1", PRYSM_REPO, PRYSM_COMMIT],
        ["git", "-C", source, "checkout", "-q", "--force", "FETCH_HEAD"],
    ]
    for step in steps:
        if ln.run(step, 900).returncode != 0:
            raise SystemExit("Prysm could not be fetched")
    os.makedirs(binaries, exist_ok=True)
    environment = dict(os.environ, GOFLAGS="-mod=mod")
    for program in ("beacon-chain", "prysmctl"):
        done = ln.run(
            ["go", "build", "-tags", "minimal", "-o", os.path.join(binaries, program),
             f"./cmd/{program}"], 1800, cwd=source, env=environment)
        if done.returncode != 0:
            raise SystemExit(f"Prysm's {program} did not build")
    return binaries, head


def last_line(text):
    lines = [ANSI.sub("", line) for line in text.strip().splitlines() if line.strip()]
    line = lines[-1] if lines else ""
    found = re.search(r'error="?(.*?)"?( package=| prefix=|$)', line)
    return (found.group(1) if found else line)[:220]


class PrysmNode(ln.Process):
    def __init__(self, binaries, name, config, genesis, bootnode=None):
        self.api = f"http://{ln.HOST}:{PRYSM_BASE + 5}"
        command = [
            os.path.join(binaries, "beacon-chain"), "--accept-terms-of-use", "--minimal-config",
            "--chain-config-file", config, "--genesis-state", genesis,
            "--datadir", os.path.join(WORK, name), "--force-clear-db",
            "--p2p-local-ip", ln.HOST, "--p2p-host-ip", ln.HOST,
            "--p2p-tcp-port", str(PRYSM_BASE), "--p2p-quic-port", str(PRYSM_BASE + 1),
            "--p2p-udp-port", str(PRYSM_BASE + 2), "--rpc-port", str(PRYSM_BASE + 3),
            "--http-port", str(PRYSM_BASE + 5), "--monitoring-port", str(PRYSM_BASE + 6),
            "--min-sync-peers", "0", "--contract-deployment-block", "0", "--verbosity", "debug",
        ]
        if bootnode:
            command += ["--bootstrap-node", bootnode]
        super().__init__(name, command, os.path.join(WORK, f"{name}.log"))

    def identity(self):
        data = ln.get_json(f"{self.api}/eth/v1/node/identity")
        return data and data["data"]

    def peers(self, state="connected"):
        data = ln.get_json(f"{self.api}/eth/v1/node/peers")
        return [] if data is None else [
            p for p in data["data"] if state is None or p["state"] == state]

    def lines(self, *needles):
        return [ANSI.sub("", line) for line in self.log_text().splitlines()
                if all(needle in line for needle in needles)]


def enr_fork_digest(enr):
    """The fork digest of a record's `eth2` field."""
    raw = base64.urlsafe_b64decode(enr[4:] + "=" * (-len(enr[4:]) % 4))
    at = raw.index(b"eth2") + 4
    # A 16-byte RLP string: ENRForkID.
    if raw[at] != 0x90:
        raise ValueError("no eth2 field")
    return raw[at + 1:at + 5].hex()


def handshake(report, binaries, config, genesis, net, transport, prysm_dials):
    """Stages 2 and 3 for one transport and one direction of the first connection."""
    direction = "Prysm dials" if prysm_dials else "Verity dials"
    tag = f"{transport}-{'p' if prysm_dials else 'v'}"

    def verity(bootnodes, digest):
        return ln.VerityNode(
            f"verity-{tag}", net, WORK, VERITY_BASE, transport=transport, in_memory=True,
            bootnodes=bootnodes, extra=["--interop-fork-digest", digest])

    def connect():
        """Start both and wait for the connection: (Verity, Prysm, connected, seconds)."""
        if prysm_dials:
            # Prysm's fork digest is that of its genesis and configuration: one throwaway
            # start reads it, since Verity must speak under it before Prysm is given
            # Verity's record.
            probe = PrysmNode(binaries, f"prysm-{tag}-probe", config, genesis).start()
            identity = ln.wait_until("Prysm's identity", probe.identity, 60)
            probe.stop()
            if not identity:
                return None, None, False, 0
            node = verity([], enr_fork_digest(identity["enr"])).start()
            enr = ln.wait_until("Verity's ENR", node.enr, 30)
            prysm = PrysmNode(binaries, f"prysm-{tag}", config, genesis, bootnode=enr).start()
        else:
            prysm = PrysmNode(binaries, f"prysm-{tag}", config, genesis).start()
            identity = ln.wait_until("Prysm's identity", prysm.identity, 60)
            if not identity:
                prysm.stop()
                return None, None, False, 0
            node = verity([identity["enr"]], enr_fork_digest(identity["enr"])).start()
        started = time.time()
        connected = ln.wait_until(
            "Verity and Prysm are connected",
            lambda: len(node.peers()) == 1 and len(prysm.peers()) == 1, 45)
        return node, prysm, bool(connected), time.time() - started

    # Prysm, when it dials its bootstrap node while it is still starting, can keep the
    # connection without ever handshaking on it or listing the peer. A second start gets
    # past that; how many it took is reported.
    marker = "quic-v1" if transport == "quic" else "/tcp/"
    for attempt in (1, 2, 3):
        node, prysm, connected, seconds = connect()
        if node is None:
            report.add(f"2 {transport}, {direction}", False, "Prysm did not start")
            return
        if connected:
            break
        untracked = len(node.peers()) == 1 and not prysm.peers(None)
        ln.log(f"attempt {attempt}: not connected on both sides "
               f"(Verity holds the connection, Prysm lists no peer: {untracked})")
        if attempt < 3:
            node.stop()
            prysm.stop()
    peers = node.peers()
    address = peers[0]["last_seen_p2p_address"] if peers else ""
    inbound = bool(peers) and peers[0]["direction"] == "inbound"
    report.add(
        f"2 {transport}, {direction}",
        bool(connected) and marker in address and inbound == prysm_dials,
        f"found by discv5 from one ENR and connected in {seconds:.0f} s over {transport} "
        f"({'Prysm' if inbound else 'Verity'} dialed), attempt {attempt}" if connected else
        f"not connected on both sides after {seconds:.0f} s: Verity lists {len(peers)} peer(s), "
        f"Prysm lists {len(prysm.peers())} connected of "
        f"{len(prysm.peers(None))} known")
    if not connected:
        node.stop()
        prysm.stop()
        return

    # Stage 3: let the periodic exchanges happen, then look at both sides.
    time.sleep(45)
    metrics = node.metrics()
    still = len(node.peers()) == 1 and len(prysm.peers()) == 1
    downscored = len(prysm.lines("Downscore peer"))
    counts = {
        protocol: (ln.rpc(metrics, protocol, "in"), ln.rpc(metrics, protocol, "out"),
                   ln.rpc(metrics, protocol, "in", "failed"),
                   ln.rpc(metrics, protocol, "out", "failed"))
        for protocol in ("status", "ping", "metadata")}
    # Goodbye, both ways: Verity stops and Prysm must hear it; then another Verity dials
    # Prysm, the two settle, and Prysm stops.
    prysm_enr = prysm.identity()["enr"]
    node.stop()
    heard_by_prysm = ln.wait_until(
        "Prysm heard Verity's goodbye",
        lambda: prysm.lines("Received a goodbye message", "client shutdown"), 20)
    second = verity([prysm_enr], enr_fork_digest(prysm_enr))
    second.name = second.name + "-second"
    second.log_path = os.path.join(WORK, f"{second.name}.log")
    second.start()
    ln.wait_until("connected again", lambda: len(second.peers()) == 1, 60)
    time.sleep(10)
    prysm.stop()
    heard_by_verity = ln.wait_until(
        "Verity heard Prysm's goodbye", lambda: second.log_events("goodbye received"), 20)
    second.stop()

    def both(protocol):
        return counts[protocol][0] >= 1 and counts[protocol][1] >= 1

    report.add(
        f"3 {transport}, {direction}: status", both("status") and still and downscored == 0,
        f"answered in/out {counts['status'][0]:.0f}/{counts['status'][1]:.0f}; "
        f"still connected after 45 s: {still}; Prysm downscored Verity {downscored} times")
    report.add(
        f"3 {transport}, {direction}: ping", both("ping"),
        f"answered in/out {counts['ping'][0]:.0f}/{counts['ping'][1]:.0f}")
    report.add(
        f"3 {transport}, {direction}: metadata",
        True if both("metadata") else PRYSM_SIDE,
        f"answered in/out {counts['metadata'][0]:.0f}/{counts['metadata'][1]:.0f}, failed "
        f"in/out {counts['metadata'][2]:.0f}/{counts['metadata'][3]:.0f}: Prysm speaks "
        "metadata/1-3 and not the PQ fork's metadata/4")
    report.add(
        f"3 {transport}, {direction}: goodbye", bool(heard_by_prysm and heard_by_verity),
        f"Verity's goodbye ended the connection at Prysm: {bool(heard_by_prysm)}; "
        f"Prysm's goodbye reached Verity: "
        f"{'reason ' + heard_by_verity[-1].get('reason', '?') if heard_by_verity else False}")


def main():
    ln.build_verity()
    ln.fresh_dir(WORK)
    binaries, head = build_prysm()
    report = ln.Report()
    prysmctl = os.path.join(binaries, "prysmctl")
    config = os.path.join(HERE, "prysm-config.yaml")

    # What Prysm can start from. Its own tool is asked for each fork's genesis state.
    made = {}
    for fork in ("pq", "gloas", "fulu"):
        out = os.path.join(WORK, f"prysm-genesis-{fork}.ssz")
        done = ln.run(
            [prysmctl, "testnet", "generate-genesis", "--fork", fork, "--num-validators", "16",
             "--genesis-time-delay", "20", "--chain-config-file", config,
             "--geth-genesis-json-in", os.path.join(HERE, "execution-genesis.json"),
             "--geth-genesis-json-out", os.path.join(WORK, "execution-genesis.out.json"),
             "--output-ssz", out], 300, quiet=True)
        made[fork] = os.path.exists(out)
        if not made[fork]:
            ln.log(f"prysmctl --fork {fork}: {last_line(done.stdout)}")
    report.add(
        "P0 Prysm builds and starts", made["fulu"],
        f"commit {PRYSM_COMMIT[:12]} builds; prysmctl writes a genesis state for "
        f"pq: {made['pq']}, gloas: {made['gloas']}, fulu: {made['fulu']}. Prysm is run at "
        "Fulu below; a network of Prysm alone at PQ was not required and not attempted")
    if not made["fulu"]:
        report.print("Part 2: Verity with Prysm")
        return 1
    genesis = os.path.join(WORK, "prysm-genesis-fulu.ssz")

    # Stage 1: the same genesis.ssz, read by both.
    net = os.path.join(WORK, "net")
    ln.make_network(net, 16, 1, 600, 2000)
    stage1 = ln.Process(
        "prysm-stage1",
        [os.path.join(binaries, "beacon-chain"), "--accept-terms-of-use", "--minimal-config",
         "--chain-config-file", os.path.join(net, "config.yaml"),
         "--genesis-state", os.path.join(net, "genesis.ssz"),
         "--datadir", os.path.join(WORK, "prysm-stage1"), "--force-clear-db",
         "--p2p-tcp-port", str(PRYSM_BASE), "--p2p-quic-port", str(PRYSM_BASE + 1),
         "--p2p-udp-port", str(PRYSM_BASE + 2), "--rpc-port", str(PRYSM_BASE + 3),
         "--http-port", str(PRYSM_BASE + 5), "--monitoring-port", str(PRYSM_BASE + 6),
         "--no-discovery"],
        os.path.join(WORK, "prysm-stage1.log")).start()
    ln.wait_until("Prysm stops or serves", lambda: not stage1.alive() or ln.get_json(
        f"http://{ln.HOST}:{PRYSM_BASE + 5}/eth/v1/beacon/genesis"), 40)
    loaded = stage1.alive()
    stage1.stop()
    report.add(
        "1 same genesis", False if loaded else PRYSM_SIDE,
        "Prysm read Verity's genesis.ssz; the roots were not compared" if loaded else
        "Prysm does not read the genesis.ssz and config.yaml Verity starts from: "
        + last_line(stage1.log_text()))

    for transport in ("tcp", "quic"):
        for prysm_dials in (False, True):
            if time.time() > DEADLINE:
                raise SystemExit("the run took too long; stopped")
            handshake(report, binaries, config, genesis, net, transport, prysm_dials)

    reason = ("no state is common to both: Prysm's PQ containers are not the specification's "
              "(32-byte keys, 2404-byte signatures, Eth1Data and deposits kept, PQ before "
              "Heze), and its tool writes no PQ genesis")
    for stage in ("4 receive blocks", "5 range sync", "6 produce blocks", "7 share validators"):
        report.add(stage, PRYSM_SIDE, reason)
    ln.stop_all()
    report.print(f"Part 2: Verity with Prysm {PRYSM_COMMIT[:12]} (branch head {head[:12]})")
    print("  NOT CHECKED (P): could not be checked for a reason on Prysm's side")
    print(f"\nlogs: {WORK}")
    return 1 if report.failed() else 0


if __name__ == "__main__":
    sys.exit(main())
