#!/usr/bin/env python3
"""Fetch two immutable Google Snappy workloads for receive-path timings only."""

import argparse
import hashlib
from pathlib import Path
import urllib.request

COMMIT = "946606459314e55d029c85f9a8c46f8809467f0f"
FILES = {
    "alice29.txt": "7467306ee0feed4971260f3c87421154a05be571d944e9cb021a5713700c38f0",
    "urls.10K": "0319ce7fe1f51b14eace3de879fe7da15418d1525d3176c2b26c5985943a3cad",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    for name, checksum in FILES.items():
        path = args.directory / name
        if path.exists():
            data = path.read_bytes()
        else:
            url = f"https://raw.githubusercontent.com/google/snappy/{COMMIT}/testdata/{name}"
            with urllib.request.urlopen(url, timeout=30) as response:
                data = response.read(1024 * 1024)
        assert hashlib.sha256(data).hexdigest() == checksum, f"corpus mismatch: {name}"
        if not path.exists():
            path.write_bytes(data)
        print(f"verified receive benchmark corpus: {name} at {COMMIT}")


if __name__ == "__main__":
    main()
