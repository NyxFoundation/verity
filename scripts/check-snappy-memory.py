#!/usr/bin/env python3
"""Compare RSS with 40 loopback QUIC peers holding 100 incomplete streams each."""
import argparse
import json
from pathlib import Path
import selectors
import subprocess
import tempfile
import time


def line(process, seconds):
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        assert ready.select(seconds), "memory fixture did not become ready"
    result = process.stdout.readline().strip()
    assert result, "memory fixture exited early"
    return result


def rss(pid):
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    return int(next(row.split()[1] for row in status if row.startswith("VmRSS:")))


def stop(process):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def measure(binary):
    client = None
    with tempfile.TemporaryFile(mode="w+") as errors:
        server = subprocess.Popen([str(binary), "serve"], stdout=subprocess.PIPE,
                                  stderr=errors, text=True)
        try:
            address = line(server, 30)
            assert address.startswith("/ip4/127.0.0.1/"), address
            baseline = rss(server.pid)
            client = subprocess.Popen([str(binary), "stall", address],
                                      stdout=subprocess.PIPE, stderr=errors, text=True)
            assert line(client, 12) == "streams_written=4000"
            samples = []
            for _ in range(20):
                samples.append(rss(server.pid))
                time.sleep(0.1)
            client.wait(timeout=10)
            assert client.returncode == 0
            errors.seek(0)
            assert not errors.read(), "memory fixture wrote an error"
            return dict(binary=binary.name, connections=40, streams=4000,
                        prefix_bytes=13, declared_bytes=136192, baseline_kib=baseline,
                        peak_kib=max(samples), retained_kib=max(samples) - baseline,
                        samples_kib=samples)
        finally:
            stop(client)
            stop(server)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    args = parser.parse_args()
    before, after = measure(args.old.resolve()), measure(args.new.resolve())
    print(json.dumps({"old": before, "new": after}), flush=True)
    # Allow fixed runtime/allocator noise, never a declared-size allocation per stream.
    assert after["retained_kib"] <= before["retained_kib"] + 8192, "stalled-peer memory regression"


if __name__ == "__main__":
    main()
