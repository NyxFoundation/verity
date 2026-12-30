#!/usr/bin/env python3
"""Verify the non-PQ p2p artifacts and their exact pinned producer bytes."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "crates/verity-p2p-sys/vendor"
PATHS = {
    "nyx_p2p_v1_decode_varint.s": "asm/x86-64/generated/nyx_p2p_v1_decode_varint.s",
    "nyx_p2p_v1_encode_varint.s": "asm/x86-64/generated/nyx_p2p_v1_encode_varint.s",
    "nyx_p2p.h": "include/nyx_p2p.h",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", action="store_true", help="also compare pinned GitHub bytes")
    args = parser.parse_args()
    manifest = json.loads((VENDOR / "UPSTREAM.json").read_text())
    assert manifest["repository"] == "https://github.com/NyxFoundation/p2p-asm"
    assert manifest["target"] == "x86_64-unknown-linux-gnu"
    commit = manifest["commit"]
    assert isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)
    assert set(manifest["artifacts"]) == set(PATHS)
    for name, path in PATHS.items():
        artifact = manifest["artifacts"][name]
        assert artifact["path"] == path
        assert re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"])
        contents = (VENDOR / name).read_bytes()
        assert hashlib.sha256(contents).hexdigest() == artifact["sha256"], name
        if args.upstream:
            url = f"https://raw.githubusercontent.com/NyxFoundation/p2p-asm/{commit}/{path}"
            with urllib.request.urlopen(url, timeout=30) as response:
                assert response.read(65537) == contents, f"upstream differs: {name}"
        print(f"verified {name} from {commit}")


if __name__ == "__main__":
    main()
