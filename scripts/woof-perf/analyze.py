"""Summarize paired samples; never infer equivalence from an insignificant result."""
import csv
import json
import pathlib
import random
import re
import statistics
import sys


def interval(a, b, paired=False):
    rng = random.Random(20261231)
    ratios = []
    for _ in range(3000):
        if paired:
            ix = [rng.randrange(len(a)) for _ in a]
            ratios.append(statistics.median([b[i] / a[i] for i in ix]))
        else:
            old = statistics.median(rng.choices(a, k=len(a)))
            new = statistics.median(rng.choices(b, k=len(b)))
            ratios.append(new / old)
    ratios.sort()
    return [ratios[75], ratios[2924]]


def micro_summary(path):
    groups = {}
    for row in csv.reader((path / "micro.csv").open()):
        if row and row[0] == "MICRO":
            key = f"{row[1]}/{row[2]}"
            a, b = groups.setdefault(key, ([], []))
            a.append(float(row[5]))
            b.append(float(row[6]))
    result = {}
    assert len(groups) == 42, f"incomplete microbenchmark: {path}"
    for key, (a, b) in groups.items():
        assert len(a) == len(b) == 25, f"incomplete samples: {key}"
        result[key] = {
            "rust_ns": statistics.median(a),
            "asm_ns": statistics.median(b),
            "ratio": statistics.median([y / x for x, y in zip(a, b)]),
            "ci95": interval(a, b, True),
        }
    return result


def read_network(path):
    records = {}
    phase = None
    text = path.read_text()
    assert "2 passed; 0 failed" in text, f"incomplete network tests: {path}"
    for line in text.splitlines():
        match = re.search(r"PHASE,(\d+),(\d+)", line)
        if match:
            phase = [float(value) for value in match.groups()]
        row = line.split(",")
        if row[0] not in ["NETWORK", "COLD"]:
            continue
        assert phase is not None, f"missing phase: {path}"
        if int(row[2]) >= 2:
            key = f"{row[0]}/{row[1]}"
            elapsed = float(row[3])
            for suffix, value in [("", elapsed), ("/split", phase[0]),
                                  ("/join", phase[1]),
                                  ("/remainder", elapsed - sum(phase))]:
                assert value >= 0, f"invalid phase: {path}"
                records.setdefault(key + suffix, []).append(value)
        phase = None
    assert len(records) == 24, f"missing proof sizes: {path}"
    for key, values in records.items():
        assert len(values) == (12 if key.startswith("NETWORK") else 3)
    return records


def network_summary(path):
    groups = {}
    for variant in ["rust", "asm"]:
        files = sorted(path.glob(f"network-{variant}-*.txt"))
        assert len(files) == 100, f"missing process blocks: {path}/{variant}"
        for file in files:
            # One process median is one block; inner samples are not independent.
            for key, values in read_network(file).items():
                target = groups.setdefault(key, {}).setdefault(variant, [])
                target.append(statistics.median(values))
    result = {}
    for key, values in groups.items():
        a, b = values["rust"], values["asm"]
        result[key] = {
            "rust_ms": statistics.median(a) / 1e6,
            "asm_ms": statistics.median(b) / 1e6,
            "ratio": statistics.median(b) / statistics.median(a),
            "ci95": interval(a, b),
            "rust_blocks_ns": a,
            "asm_blocks_ns": b,
        }
    return result


def summarize(path):
    lines = (path / "cpu.txt").read_text().splitlines()
    cpu = next((line.split(":", 1)[1].strip() for line in lines
                if "Model name:" in line), "unknown")
    return {"cpu": cpu, "micro": micro_summary(path),
            "network": network_summary(path)}


if __name__ == "__main__":
    failed = False
    for directory in sys.argv[1:]:
        path = pathlib.Path(directory)
        result = summarize(path)
        (path / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
        print(directory, json.dumps(result))
        for size in [0, 65, 1 << 20]:
            upper = result["network"][f"NETWORK/{size}"]["ci95"][1]
            print(f"warm/{size}: upper95={upper:.6f}, limit=1.02")
            failed |= upper > 1.02
    sys.exit(1 if failed else 0)
