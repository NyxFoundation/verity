#!/usr/bin/env python3
"""Exchange real TCP/QUIC req/resp and gossip with the pinned old service.

Extracts a read-only git archive into a temporary directory, copies only the
public-API subprocess fixture into it, and builds both services with --locked.
No old repository or worktree is modified. Run after fetching the base commit.
"""

import argparse
import io
import json
import os
from pathlib import Path
import platform
import selectors
import shutil
import subprocess
import tarfile
import tempfile

from snappy_speed import MAX_ADDED_NS, MIN_RATIO, SIZE_BOUNDARY, accepts

ROOT = Path(__file__).resolve().parents[1]
BASE = "16f84f7e10fd636fef4fbb554cb819afdc24a408"
FIXTURES = ["crates/verity-p2p/examples/snappy_peer.rs",
            "crates/verity-p2p/examples/snappy_lean_peer.rs",
            "crates/verity-p2p/examples/snappy_stall.rs",
            "crates/verity-p2p/examples/snappy_receive.rs",
            "scripts/fixtures/snappy_corpus.rs"]


def build(root, target, destination, benchmark):
    profile = ["--release"] if benchmark else []
    subprocess.run(["cargo", "build", "--locked", "-p", "verity-p2p",
                    "--example", "snappy_peer", "--example", "snappy_lean_peer",
                    "--example", "snappy_stall", "--example", "snappy_receive", *profile], cwd=root,
                   env={**os.environ, "CARGO_TARGET_DIR": str(target)}, check=True)
    examples = target / ("release" if benchmark else "debug") / "examples"
    shutil.copyfile(examples / "snappy_peer", destination)
    destination.chmod(0o755)
    bench = destination.with_name(destination.name + "-receive")
    shutil.copyfile(examples / "snappy_receive", bench)
    bench.chmod(0o755)
    lean = destination.with_name(destination.name + "-lean")
    shutil.copyfile(examples / "snappy_lean_peer", lean)
    lean.chmod(0o755)
    stall = destination.with_name(destination.name + "-stall")
    shutil.copyfile(examples / "snappy_stall", stall)
    stall.chmod(0o755)


def measure(old, new, corpus):
    cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    print(json.dumps({"public_receive_cpu": cpu, "platform": platform.platform(),
                      "large_min_ratio": MIN_RATIO, "small_max_added_ns": MAX_ADDED_NS,
                      "size_boundary": SIZE_BOUNDARY}), flush=True)
    failures = []
    for round_number, order in enumerate([[old, new], [new, old]]):
        results = {}
        for binary in order:
            output = subprocess.check_output([str(binary.with_name(binary.name + "-receive"))],
                env={**os.environ, "SNAPPY_CORPUS_DIR": str(corpus)}, text=True)
            results[binary.name] = [json.loads(line) for line in output.splitlines()]
            assert len(results[binary.name]) == 28, "public receive corpus is incomplete"
        for before, after in zip(results[old.name], results[new.name], strict=True):
            identity = {key: before[key] for key in ["class", "size", "gossip"]}
            assert identity == {key: after[key] for key in identity}
            added_ns = after["min_ns"] - before["min_ns"]
            accepted = accepts(before["size"], after["min_ns"], before["min_ns"])
            print(json.dumps({**identity, "round": round_number,
                "ratio": before["min_ns"] / after["min_ns"],
                "added_ns": added_ns, "accepted": accepted,
                "old": before, "new": after}), flush=True)
            if not accepted:
                failures.append({**identity, "round": round_number, "added_ns": added_ns,
                                 "ratio": before["min_ns"] / after["min_ns"]})
    assert not failures, (
        f"Public receive gate (>={SIZE_BOUNDARY} bytes: ratio >={MIN_RATIO}; "
        f"smaller: added <={MAX_ADDED_NS} ns): {failures}"
    )


def exchange(server_binary, client_binary, transport):
    with tempfile.TemporaryFile(mode="w+") as errors:
        server = subprocess.Popen([str(server_binary), "serve", transport],
                                  stdout=subprocess.PIPE, stderr=errors, text=True)
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(server.stdout, selectors.EVENT_READ)
                assert ready.select(60), "server did not listen"
            address = server.stdout.readline().strip()
            assert address.startswith("/ip4/127.0.0.1/"), address
            client = subprocess.run([str(client_binary), "check", transport, address],
                                    capture_output=True, text=True, timeout=90)
            assert client.returncode == 0, client.stdout + client.stderr
            assert "reqresp_and_gossip_passed" in client.stdout
            print(f"{transport}: {server_binary.name} -> {client_binary.name}: {client.stdout.strip()}")
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            errors.seek(0)
            error = errors.read()
            assert not error, error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "target")
    parser.add_argument("--benchmark", action="store_true", help="release builds and public receive-path timings")
    args = parser.parse_args()
    archive = subprocess.check_output(["git", "archive", BASE], cwd=ROOT)
    with tempfile.TemporaryDirectory(prefix="verity-snappy-interop-") as directory:
        directory = Path(directory)
        old = directory / "old-source"
        old.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as source:
            source.extractall(old, filter="data")
        for fixture in FIXTURES:
            (old / fixture).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / fixture, old / fixture)
        old_binary, new_binary = directory / "old", directory / "new"
        build(old, args.target.resolve(), old_binary, args.benchmark)
        build(ROOT, args.target.resolve(), new_binary, args.benchmark)
        for transport in ["tcp", "quic"]:
            for server, client in [(old_binary, new_binary), (new_binary, old_binary)]:
                exchange(server, client, transport)
                if transport == "quic":  # The public lean service configures QUIC only.
                    exchange(server.with_name(server.name + "-lean"),
                             client.with_name(client.name + "-lean"), transport)
        subprocess.run(["python3", str(ROOT / "scripts/check-snappy-memory.py"),
                        str(old_binary.with_name("old-stall")),
                        str(new_binary.with_name("new-stall"))], check=True)
        if args.benchmark:
            corpus = Path(os.environ.get("SNAPPY_CORPUS_DIR", directory / "corpus")).resolve()
            subprocess.run(["python3", str(ROOT / "scripts/check-snappy-corpus.py"),
                            str(corpus)], check=True)
            measure(old_binary, new_binary, corpus)


if __name__ == "__main__":
    main()
