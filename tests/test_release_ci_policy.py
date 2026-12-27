"""Optional release policy syntax and root-owned file custody; no activation."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "factory" / "src"))
from scripts import getzilla_factory_release_ci_policy as policy


def selection():
    return {
        "schema_version": 1,
        "repository": "Dimkox/Getzilla",
        "repository_id": 1404516308,
        "target_ref": "refs/heads/main",
        "event": "push",
        "workflows": [
            {
                "workflow_id": 376831932,
                "workflow_path": ".github/workflows/getzilla.yml",
                "workflow_blob_sha": "a" * 40,
                "producer_app_id": 15368,
                "required": [
                    {"job": "linux-core", "check": "linux"},
                    {"job": "windows-core", "check": "windows"},
                ],
            }
        ],
        "reviewer": {"profile": "github-codex-app-v1", "app_id": 1144995,
                     "app_slug": "chatgpt-codex-connector", "bot_id": 199175422,
                     "bot_login": "chatgpt-codex-connector[bot]"},
    }


def raw(value):
    return json.dumps(value).encode("utf-8")


class ReleaseCIPolicyTests(unittest.TestCase):
    def test_explicit_closed_policy_is_not_authority(self):
        value = policy._parse_policy(raw(selection()))
        self.assertEqual(value.required[0].workflow_id, 376831932)
        self.assertEqual(value.required[0].required, (("linux-core", "linux"), ("windows-core", "windows")))
        self.assertEqual(value.repository, "Dimkox/Getzilla")
        self.assertFalse(hasattr(value, "approved"))
        self.assertFalse(hasattr(value, "allowed"))
        self.assertEqual(value, policy._parse_policy(json.dumps(selection(), sort_keys=True).encode()))
        changed = selection()
        changed["workflows"][0]["workflow_blob_sha"] = "b" * 40
        self.assertNotEqual(value.digest, policy._parse_policy(raw(changed)).digest)

    def test_foreign_malformed_or_ambiguous_policy_refused(self):
        invalid = []
        for field, value in (("repository", "Other/Getzilla"), ("repository_id", True),
                             ("target_ref", "refs/heads/other"), ("event", "pull_request"),
                             ("schema_version", True), ("enabled", True)):
            item = selection()
            item[field] = value
            invalid.append(item)
        for field, value in (("workflow_blob_sha", "bad"), ("producer_app_id", True),
                             ("workflow_path", "../getzilla.yml"), ("required", []),
                             ("required", [{"job": "*", "check": "linux"}]),
                             ("required", [{"job": "linux-core", "check": "linux"},
                                           {"job": "other", "check": "linux"}])):
            item = selection()
            item["workflows"][0][field] = value
            invalid.append(item)
        item = selection()
        item["workflows"].append(deepcopy(item["workflows"][0]))
        invalid.append(item)
        item = selection()
        item["reviewer"]["app_id"] = 1
        invalid.append(item)
        for item in invalid:
            with self.subTest(item=item), self.assertRaises(policy.ReleaseCIPolicyError):
                policy._parse_policy(raw(item))
        with self.assertRaises(policy.ReleaseCIPolicyError):
            policy._parse_policy(raw(selection())[:-1] + b', "schema_version": 1}')
        with self.assertRaises(policy.ReleaseCIPolicyError):
            policy._parse_policy(b" " * 65537)

    def test_actual_unsafe_local_ancestry_never_loads_policy(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "policy.json"
            path.write_bytes(raw(selection()))
            path.chmod(0o644)
            with self.assertRaises(policy.ReleaseCIPolicyError):
                policy._read_root_policy(path)
            # The reader is POSIX-only. Unsupported systems already refused
            # the real path above; do not require symlink privileges there.
            if os.name == "posix":
                alias = root / "alias.json"
                alias.symlink_to(path)
                with self.assertRaises(policy.ReleaseCIPolicyError):
                    policy._read_root_policy(alias)

    def test_missing_fixed_policy_does_not_fall_back(self):
        with patch.object(policy, "_read_root_policy", side_effect=policy.ReleaseCIPolicyError("unavailable")) as read:
            with self.assertRaises(policy.ReleaseCIPolicyError):
                policy.load_release_ci_policy()
        read.assert_called_once_with(Path("/etc/getzilla-factory/release-ci-policy.json"))
