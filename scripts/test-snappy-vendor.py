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
    "vendor", Path(__file__).with_name("check-snappy-vendor.py"))
VENDOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VENDOR)
COMMIT = "a" * 40


class ProvenanceTests(unittest.TestCase):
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
                "https://raw.githubusercontent.com/NyxFoundation/snappy-asm/"))
            return io.BytesIO((VENDOR.VENDOR / url.rsplit("/", 1)[1]).read_bytes())

        with patch.object(sys, "argv", ["check-snappy-vendor.py", "--upstream"]), \
                patch.object(VENDOR, "check_ancestor") as ancestry, \
                patch.object(VENDOR.urllib.request, "urlopen", side_effect=response) as fetch:
            VENDOR.main()
            ancestry.assert_not_called()
            self.assertEqual(fetch.call_count, len(VENDOR.PATHS))

    def test_should_check_ancestry_separately_from_artifact_downloads(self):
        with patch.object(sys, "argv", ["check-snappy-vendor.py", "--ancestry"]), \
                patch.object(VENDOR, "check_ancestor") as ancestry, \
                patch.object(VENDOR.urllib.request, "urlopen") as fetch:
            VENDOR.main()
            ancestry.assert_called_once()
            fetch.assert_not_called()

    def test_should_reject_changed_bytes_even_when_the_manifest_is_rehashed(self):
        original = {name: (VENDOR.VENDOR / name).read_bytes() for name in VENDOR.PATHS}
        with tempfile.TemporaryDirectory(prefix="snappy-provenance-") as directory:
            vendor = Path(directory) / "vendor"
            shutil.copytree(VENDOR.VENDOR, vendor)
            source = vendor / "read-u24.s"
            source.write_bytes(source.read_bytes() + b"# changed artifact\n")
            with patch.object(VENDOR, "VENDOR", vendor), \
                    patch.object(sys, "argv", ["check-snappy-vendor.py"]):
                with self.assertRaises(AssertionError):
                    VENDOR.main()
            manifest = json.loads((vendor / "UPSTREAM.json").read_text())
            manifest["artifacts"][source.name]["sha256"] = VENDOR.hashlib.sha256(source.read_bytes()).hexdigest()
            (vendor / "UPSTREAM.json").write_text(json.dumps(manifest))
            def response(url, timeout):
                return io.BytesIO(original[url.rsplit("/", 1)[1]])
            with patch.object(VENDOR, "VENDOR", vendor), \
                    patch.object(sys, "argv", ["check-snappy-vendor.py", "--upstream"]), \
                    patch.object(VENDOR.urllib.request, "urlopen", side_effect=response):
                with self.assertRaises(AssertionError):
                    VENDOR.main()

    def test_should_reject_unlisted_artifacts_when_vendor_inventory_changes(self):
        with tempfile.TemporaryDirectory(prefix="snappy-provenance-") as directory:
            vendor = Path(directory) / "vendor"
            shutil.copytree(VENDOR.VENDOR, vendor)
            (vendor / "unexpected.s").write_text("ret\n")
            with patch.object(VENDOR, "VENDOR", vendor), \
                    patch.object(sys, "argv", ["check-snappy-vendor.py"]):
                with self.assertRaises(AssertionError):
                    VENDOR.main()


if __name__ == "__main__":
    unittest.main()
