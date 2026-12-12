from __future__ import annotations

import importlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))
KV = importlib.import_module("getzilla.known_vulns")

GIT = {"type": "GIT", "repo": "https://github.com/pyca/cryptography",
       "events": [{"introduced": "0"}, {"fixed": "0123456789abcdef0123456789abcdef01234567"}]}
ECOSYSTEM = {"type": "ECOSYSTEM", "events": [{"introduced": "38.0.0"}, {"fixed": "42.0.4"}]}


class GitRangeTests(unittest.TestCase):
    def test_commit_range_beside_an_ecosystem_range_does_not_decide_a_version(self):
        affected = {"ranges": [GIT, ECOSYSTEM], "versions": ["38.0.0", "42.0.3"]}
        self.assertFalse(KV._in_ranges("50.0.2", affected, ecosystem="PyPI"))
        self.assertTrue(KV._in_ranges("41.0.0", affected, ecosystem="PyPI"))

    def test_commit_range_with_enumerated_versions_uses_the_enumeration(self):
        affected = {"ranges": [GIT], "versions": ["1.0", "1.1"]}
        self.assertTrue(KV._in_ranges("1.1", affected, ecosystem="PyPI"))
        self.assertFalse(KV._in_ranges("2.0", affected, ecosystem="PyPI"))

    def test_commit_range_alone_still_has_unknown_coverage(self):
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges("1.0", {"ranges": [GIT]}, ecosystem="PyPI")

    def test_other_unsupported_comparators_still_fail_closed(self):
        affected = {"ranges": [GIT, {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges("1.0", affected, ecosystem="Maven")


    def test_pep440_leading_v_normalizes_to_the_release(self):
        self.assertEqual(KV._pypi_key("v1.6.1"), KV._pypi_key("1.6.1"))
        self.assertEqual(KV._pypi_key("V2.0rc1"), KV._pypi_key("2.0rc1"))
        with self.assertRaises(KV.VulnerabilityError):
            KV._pypi_key("vv1.0")


    def test_non_release_tag_in_enumeration_cannot_hide_a_range_verdict(self):
        affected = {"ranges": [GIT, {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.0"}]}],
                    "versions": ["0.1.0", "v0.1.1a", "2.1.0"]}
        self.assertFalse(KV._in_ranges("4.0.0", affected, ecosystem="PyPI"))
        self.assertTrue(KV._in_ranges("2.1.0", affected, ecosystem="PyPI"))

    def test_non_release_tag_without_a_version_range_stays_unknown(self):
        affected = {"ranges": [GIT], "versions": ["0.1.0", "v0.1.1a"]}
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges("4.0.0", affected, ecosystem="PyPI")


if __name__ == "__main__":
    unittest.main()
