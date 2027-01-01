#!/usr/bin/env python3
"""Provenance failures must not be mistaken for merged producer commits."""

import importlib.util
import io
import json
from pathlib import Path
import sys
import shutil
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "vendor", Path(__file__).with_name("check-woof-vendor.py"))
VENDOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VENDOR)
COMMIT = "a" * 40


class ProvenanceTests(unittest.TestCase):
    def test_should_reject_missing_duplicate_extra_and_changed_assembly_manifest_entries(self):
        source = VENDOR.VENDOR
        for mutation in ["missing", "duplicate", "extra", "checksum", "unlisted-file"]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                vendor = Path(temporary) / "vendor"
                shutil.copytree(source, vendor)
                manifest = vendor / "SHA256SUMS"
                lines = manifest.read_text().splitlines()
                if mutation == "missing":
                    lines.pop()
                elif mutation == "duplicate":
                    lines.append(lines[0])
                elif mutation == "extra":
                    lines.append("0" * 64 + "  asm/x86-64/generated/nyx_woof_v1_extra.s")
                elif mutation == "checksum":
                    lines[0] = "0" * 64 + lines[0][64:]
                else:
                    (vendor / "extra.s").write_text("unexpected assembly")
                manifest.write_text("\n".join(lines) + "\n")
                with self.assertRaises(ValueError):
                    VENDOR.check_assembly_manifest(vendor)

    def test_should_authenticate_the_api_request_when_ci_supplies_a_token(self):
        response = io.BytesIO(json.dumps({"status": "ahead",
            "merge_base_commit": {"sha": COMMIT}, "base_commit": {"sha": COMMIT}}).encode())
        with patch.dict(VENDOR.os.environ, {"GITHUB_TOKEN": "unit-test-value"}, clear=True), \
                patch.object(VENDOR.urllib.request, "urlopen", return_value=response) as fetch:
            VENDOR.check_ancestor(COMMIT)
            request = fetch.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer unit-test-value")

    def test_should_accept_only_exact_ancestors_when_comparing_with_master(self):
        for status, merge_base, base, accepted in [
            ("ahead", COMMIT, COMMIT, True),
            ("identical", COMMIT, COMMIT, True),
            ("behind", COMMIT, COMMIT, False),
            ("diverged", "b" * 40, COMMIT, False),
            ("ahead", "b" * 40, COMMIT, False),
            ("ahead", COMMIT, "b" * 40, False),
        ]:
            response = io.BytesIO(json.dumps({"status": status,
                "merge_base_commit": {"sha": merge_base},
                "base_commit": {"sha": base}}).encode())
            with self.subTest(status=status, merge_base=merge_base, base=base), \
                    patch.object(VENDOR.urllib.request, "urlopen", return_value=response):
                if accepted:
                    VENDOR.check_ancestor(COMMIT)
                else:
                    with self.assertRaises(ValueError):
                        VENDOR.check_ancestor(COMMIT)

    def test_should_compare_artifacts_without_requiring_a_merged_producer(self):
        def response(url, timeout):
            self.assertEqual(timeout, 30)
            self.assertTrue(url.startswith(
                "https://raw.githubusercontent.com/NyxFoundation/p2p-asm/"))
            return io.BytesIO((VENDOR.VENDOR / url.rsplit("/", 1)[1]).read_bytes())

        with patch.object(sys, "argv", ["check-woof-vendor.py", "--upstream"]), \
                patch.object(VENDOR, "check_ancestor") as ancestry, \
                patch.object(VENDOR.urllib.request, "urlopen", side_effect=response) as fetch:
            VENDOR.main()
            ancestry.assert_not_called()
            self.assertEqual(fetch.call_count, len(VENDOR.PATHS))

    def test_should_check_ancestry_separately_from_artifact_downloads(self):
        with patch.object(sys, "argv", ["check-woof-vendor.py", "--ancestry"]), \
                patch.object(VENDOR, "check_ancestor") as ancestry, \
                patch.object(VENDOR.urllib.request, "urlopen") as fetch:
            VENDOR.main()
            ancestry.assert_called_once()
            fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
