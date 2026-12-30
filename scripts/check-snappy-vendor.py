#!/usr/bin/env python3
"""Verify Snappy hashes, pinned producer bytes, and membership in producer master."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "crates/verity-snappy-sys/vendor"
PATHS = {
    "read-u24.s": "asm/x86-64/generated/read-u24.s",
    "write-u24.s": "asm/x86-64/generated/write-u24.s",
    "masked-crc32c.s": "asm/x86-64/generated/masked-crc32c.s",
    "block-length.s": "asm/x86-64/generated/block-length.s",
    "decompress-block.s": "asm/x86-64/generated/decompress-block.s",
    "nyx_snappy.h": "include/nyx_snappy.h",
    "LICENSE": "LICENSE",
}


def check_ancestor(commit: str) -> None:
    """Require the exact pinned commit, rather than equivalent rebased content."""
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid producer commit")
    url = f"https://api.github.com/repos/NyxFoundation/snappy-asm/compare/{commit}...master"
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        comparison = json.load(response)
    if (comparison.get("status") not in {"ahead", "identical"}
            or comparison.get("base_commit", {}).get("sha") != commit
            or comparison.get("merge_base_commit", {}).get("sha") != commit):
        raise ValueError("pinned producer commit is not an ancestor of snappy-asm master")
    print(f"verified {commit} is an ancestor of snappy-asm master")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--upstream", action="store_true", help="also compare pinned GitHub bytes")
    mode.add_argument("--ancestry", action="store_true",
                      help="only require the pinned commit to be an ancestor of master")
    args = parser.parse_args()
    manifest = json.loads((VENDOR / "UPSTREAM.json").read_text())
    assert manifest["repository"] == "https://github.com/NyxFoundation/snappy-asm"
    assert manifest["target"] == "x86_64-unknown-linux-gnu"
    commit = manifest["commit"]
    assert isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)
    if args.ancestry:
        check_ancestor(commit)
        return
    assert set(manifest["artifacts"]) == set(PATHS)
    assert {path.name for path in VENDOR.iterdir()} == set(PATHS) | {"UPSTREAM.json"}
    for name, path in PATHS.items():
        artifact = manifest["artifacts"][name]
        assert artifact["path"] == path
        assert re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"])
        contents = (VENDOR / name).read_bytes()
        assert hashlib.sha256(contents).hexdigest() == artifact["sha256"], name
        if args.upstream:
            url = f"https://raw.githubusercontent.com/NyxFoundation/snappy-asm/{commit}/{path}"
            with urllib.request.urlopen(url, timeout=30) as response:
                assert response.read(262145) == contents, f"upstream differs: {name}"
        print(f"verified {name} from {commit}")


if __name__ == "__main__":
    main()
