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

    def test_commit_range_with_only_an_enumeration_stays_unknown(self):
        affected = {"ranges": [GIT], "versions": ["1.0", "1.1"]}
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges("1.1", affected, ecosystem="PyPI")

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
                    "versions": ["0.1.0", "release-0.1.1", "2.1.0"]}
        self.assertFalse(KV._in_ranges("4.0.0", affected, ecosystem="PyPI"))
        self.assertTrue(KV._in_ranges("2.1.0", affected, ecosystem="PyPI"))

    def test_valid_pypi_spellings_in_enumeration_match_outside_a_version_range(self):
        affected = {"ranges": [GIT, {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}],
                    "versions": ["v0.1.1a", "0.1.1.RC1", "0.1.1-beta.1", "0.1.1-1"]}
        for installed in ("0.1.1a0", "0.1.1rc1", "0.1.1b1", "0.1.1.post1"):
            with self.subTest(installed=installed):
                self.assertTrue(KV._in_ranges(installed, affected, ecosystem="PyPI"))
                self.assertTrue(KV._in_ranges(installed, {"versions": affected["versions"]}, ecosystem="PyPI"))
        self.assertFalse(KV._in_ranges("1.5", {"versions": affected["versions"]}, ecosystem="PyPI"))

    def test_installed_version_in_a_valid_non_canonical_spelling_is_compared(self):
        for installed, listed in (("1.0.dev", "1.0.dev0"), ("1.0a", "1.0a0"), ("1.0.Post1", "1.0.post1")):
            with self.subTest(installed=installed):
                self.assertTrue(KV._in_ranges(installed, {"versions": [listed]}, ecosystem="PyPI"))
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges("release-1.0", {"versions": ["1.0.dev0"]}, ecosystem="PyPI")

        cases = {"v0.1.1a": "0.1.1a0", "0.1.1.RC1": "0.1.1rc1", "0.1.1-beta.1": "0.1.1b1", "0.1.1-1": "0.1.1.post1",
                 "1.0.alpha1": "1.0a1", "1.0-pre": "1.0rc0", "1.0preview3": "1.0rc3", "1.0-post2": "1.0.post2",
                 "1.0.rev3": "1.0.post3", "1.0-r4": "1.0.post4", "1.0_dev1": "1.0.dev1", "v2.0": "2.0",
                 "v1!2.0": "1!2.0", "1.0+Ubuntu_1-2": "1.0+ubuntu.1.2", "1.0.dev": "1.0.dev0", "1.0dev": "1.0.dev0",
                 "1.0a": "1.0a0", "1.0.post": "1.0.post0", "1.0-dev": "1.0.dev0"}
        for spelling, canonical in cases.items():
            with self.subTest(spelling=spelling):
                self.assertEqual(KV._pypi_full_key(spelling), KV._pypi_key(canonical))
        self.assertNotEqual(KV._pypi_full_key("0.1.1-1"), KV._pypi_key("0.1.1"))
        for tag in ("release-0.1.1", "v0.1.1-foo", "vv1.0", "", "1.0+", "latest"):
            with self.subTest(tag=tag), self.assertRaises(KV.VulnerabilityError):
                KV._pypi_full_key(tag)

    def test_non_release_tag_without_a_version_range_stays_unknown(self):
        affected = {"ranges": [GIT], "versions": ["0.1.0", "release-0.1.1"]}
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges("4.0.0", affected, ecosystem="PyPI")


if __name__ == "__main__":
    unittest.main()
