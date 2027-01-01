#!/usr/bin/env python3
"""Verify WOOF hashes, pinned producer bytes, and membership in producer master."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "crates/verity-consensus-sys/vendor"
PATHS = {
    "nyx_woof_v1_compute_proof_chunks.s":
        "asm/x86-64/generated/nyx_woof_v1_compute_proof_chunks.s",
    "nyx_woof_v1_decode_topic_subscription.s":
        "asm/x86-64/generated/nyx_woof_v1_decode_topic_subscription.s",
    "nyx_woof_v1_encode_topic_subscription.s":
        "asm/x86-64/generated/nyx_woof_v1_encode_topic_subscription.s",
    "nyx_woof_v1_decode_object_pieces.s":
        "asm/x86-64/generated/nyx_woof_v1_decode_object_pieces.s",
    "nyx_woof_v1_encode_object_pieces.s":
        "asm/x86-64/generated/nyx_woof_v1_encode_object_pieces.s",
    "SHA256SUMS": "asm/x86-64/generated/SHA256SUMS",
    "nyx_woof.h": "include/nyx_woof.h",
}


def check_ancestor(commit: str) -> None:
    """Require the exact pinned commit, rather than equivalent rebased content."""
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid producer commit")
    url = f"https://api.github.com/repos/NyxFoundation/p2p-asm/compare/{commit}...master"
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
        raise ValueError("pinned producer commit is not an ancestor of p2p-asm master")
    print(f"verified {commit} is an ancestor of p2p-asm master")


def check_assembly_manifest(vendor: Path) -> None:
    expected = {name for name in PATHS if name.endswith(".s")}
    actual = {path.name for path in vendor.glob("*.s")}
    recorded = {}
    for line in (vendor / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  asm/x86-64/generated/(nyx_woof_v1_[a-z_]+\.s)", line)
        if not match or match[2] in recorded:
            raise ValueError("invalid or duplicate assembly checksum entry")
        recorded[match[2]] = match[1]
    if actual != expected or set(recorded) != expected:
        raise ValueError("assembly files and checksum manifest differ")
    for name, digest in recorded.items():
        if hashlib.sha256((vendor / name).read_bytes()).hexdigest() != digest:
            raise ValueError("assembly checksum mismatch")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--upstream", action="store_true", help="also compare pinned GitHub bytes")
    mode.add_argument("--ancestry", action="store_true",
                      help="only require the pinned commit to be an ancestor of master")
    args = parser.parse_args()
    manifest = json.loads((VENDOR / "UPSTREAM.json").read_text())
    assert manifest["repository"] == "https://github.com/NyxFoundation/p2p-asm"
    assert manifest["target"] == "x86_64-unknown-linux-gnu"
    commit = manifest["commit"]
    assert isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)
    if args.ancestry:
        check_ancestor(commit)
        return
    check_assembly_manifest(VENDOR)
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
