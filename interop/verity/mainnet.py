#!/usr/bin/env python3
"""A network of Verity alone at the mainnet preset: 12-second slots, 32-slot epochs.

    python3 interop/verity/mainnet.py

It builds the node at the mainnet preset into `target/mainnet` (so the minimal build that
`run.py` uses is left alone), writes a throwaway network under `interop/work/mainnet`, runs
two validating nodes and a follower on loopback ports 19500-19529, and waits until all
three agree on a finalized checkpoint past epoch 1. Then it stops them. One epoch is 6.4
minutes; finality comes after about four, so a run takes about half an hour.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import localnet as ln  # noqa: E402

WORK = os.path.join(ln.REPO, "interop", "work", "mainnet")
TARGET = os.path.join(ln.REPO, "target", "mainnet")
BASE = 19500
SLOT_MS = 12_000
VALIDATORS = 64
FINALIZED = 2
# The whole run is stopped after this long, whatever it is doing.
DEADLINE = time.time() + 60 * 60


def build():
    ln.log("building verity (release, mainnet preset)")
    done = ln.run(
        ["cargo", "build", "--release", "--locked", "-p", "verity", "--bin", "verity",
         "--target-dir", TARGET],
        timeout=3600, cwd=ln.REPO,
    )
    if done.returncode != 0:
        raise SystemExit("verity did not build")
    ln.VERITY = os.path.join(TARGET, "release", "verity")


def main():
    build()
    ln.fresh_dir(WORK)
    report = ln.Report()
    net = os.path.join(WORK, "net")
    ln.make_network(net, VALIDATORS, 2, 30, SLOT_MS)

    def node(index, validating=True):
        directory = os.path.join(net, f"node{index}")
        return ln.VerityNode(
            f"node{index}", net, WORK, BASE + 10 * index,
            keys=os.path.join(directory, "keys") if validating else None,
            node_key=os.path.join(directory, "node.key") if validating else None)

    nodes = [node(0), node(1), node(2, validating=False)]
    nodes[0].start()
    enr = ln.wait_until("the bootnode's ENR", nodes[0].enr, 30)
    if not enr:
        raise SystemExit("the first node gave no ENR")
    for other in nodes[1:]:
        other.command += ["--bootnode", enr]
        other.start()

    started = time.time()
    agreed = None
    last = None
    while time.time() < DEADLINE:
        if ln.dir_bytes(WORK) > ln.MAX_WORK_BYTES:
            raise SystemExit("the work directory grew too large; stopped")
        if not all(one.alive() for one in nodes):
            break
        finality = [one.finality() for one in nodes]
        heads = [one.head() for one in nodes]
        line = (tuple(f and f[0] for f in finality), tuple(h and h[0] for h in heads))
        if line != last:
            ln.log(f"finalized {line[0]} heads {line[1]}")
            last = line
        if all(finality) and len({f[:2] for f in finality}) == 1 \
                and finality[0][0] >= FINALIZED:
            agreed = finality[0]
            break
        time.sleep(10)
    minutes = (time.time() - started) / 60
    if agreed:
        report.add("mainnet preset finality", True,
                   f"finalized epoch {agreed[0]} root {agreed[1][:18]} on all three nodes "
                   f"after {minutes:.1f} min")
    else:
        report.add("mainnet preset finality", False,
                   f"no agreed finalized epoch >= {FINALIZED} after {minutes:.1f} min; "
                   f"last {last}")
    for one in nodes:
        timed = one.metrics()
        blocks = timed.get("verity_blocks_imported_total")
        ln.log(f"{one.name}: rss {one.rss_kib()} KiB, blocks imported {blocks}")
    ln.stop_all()
    report.print("Mainnet preset")
    print(f"\nlogs: {WORK}")
    return 1 if report.failed() else 0


if __name__ == "__main__":
    sys.exit(main())
