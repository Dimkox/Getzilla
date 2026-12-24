"""Read-only release source mapping using real immutable local Git merge objects."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from getzilla import github_metadata
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent
from scripts import getzilla_factory_release_readback as readback


class ReleaseSourceReadbackTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git("init", "--quiet", "-b", "main")
        self.git("config", "user.name", "local readback fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.root / "README.md").write_text("base")
        self.git("add", "README.md")
        self.git("commit", "--quiet", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-qb", "candidate")
        (self.root / "README.md").write_text("reviewed candidate")
        (self.root / "VERSION").write_text("9.0.200\n")
        (self.root / "RELEASE_STATE.json").write_text(json.dumps({
            "schema_version": "release-state-v1",
            "source": {"version": "9.0.200", "state": "source_candidate"}, "published": None,
        }))
        self.git("add", "README.md", "VERSION", "RELEASE_STATE.json")
        self.git("commit", "-qm", "reviewed")
        self.head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        self.git("merge", "--no-ff", "-qm", "merge reviewed candidate", "candidate")
        self.merge = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.intent = self.make_intent()
        self.repo = dict(id=1404516308, full_name="Dimkox/Getzilla")

    def make_intent(self):
        from getzilla.release_state import parse_release_state

        version = self.git("show", self.merge + ":VERSION")
        state = parse_release_state(json.loads(self.git("show", self.merge + ":RELEASE_STATE.json")))
        self.assertEqual((state.source_version, state.source_state), (version, "source_candidate"))
        # This is the actual isolated Git tree archive, not a purported
        # production release or acceptance artifact.
        artifact = self.root / ".git" / f"getzilla-v{version}.zip"
        self.git("archive", "--format=zip", f"--output={artifact}", self.merge)
        data = artifact.read_bytes()
        return ReleaseIntent(version, self.merge, self.tree, artifact.name,
                             hashlib.sha256(data).hexdigest(), len(data))

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True,
            text=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull,
                            "GIT_CONFIG_SYSTEM": os.devnull}).stdout.strip()

    def main(self, _url):
        return json.dumps(dict(ref="refs/heads/main", object=dict(
            type="commit", sha=self.git("rev-parse", "refs/heads/main")))).encode()

    def pull(self):
        return dict(number=17, state="closed", merged=True, merge_commit_sha=self.merge,
                    base=dict(ref="main", sha=self.base, repo=self.repo),
                    head=dict(sha=self.head, repo=self.repo))

    def worker(self, payload, _deadline):
        url, _, _ = github_metadata._decode_request(payload)
        prefix = "https://api.github.com/repos/Dimkox/Getzilla"
        self.assertTrue(url.startswith(prefix))
        path = url.removeprefix(prefix)
        if path == "/pulls/17":
            response = self.pull()
        elif path.startswith("/git/commits/"):
            sha = path.removeprefix("/git/commits/")
            tree = self.git("rev-parse", sha + "^{tree}")
            parents = self.git("show", "-s", "--format=%P", sha).split()
            response = dict(sha=sha, tree=dict(sha=tree),
                            parents=[dict(sha=parent) for parent in parents])
        else:
            self.fail(f"unexpected metadata operation: {path}")
        data = json.dumps(response).encode()
        return struct.pack("!II", 200, len(data)) + data

    def observe(self):
        with patch.object(readback, "read_main", side_effect=self.main) as current, patch.object(
                github_metadata, "_run_owned", side_effect=self.worker):
            result = readback.observe_current_main_merge(self.intent, 17)
        self.assertEqual(current.call_count, 2)
        return result

    def test_normal_merge_maps_distinct_commit_to_exact_reviewed_tree(self):
        self.assertNotEqual(self.merge, self.head)
        self.assertEqual(self.git("rev-parse", self.head + "^{tree}"), self.tree)
        result = self.observe()
        self.assertEqual((result.source_commit, result.source_tree), (self.merge, self.tree))
        self.assertEqual((result.review_head, result.review_tree, result.first_parent),
                         (self.head, self.tree, self.base))
        self.assertFalse(hasattr(result, "approved"))

    def test_real_merge_with_new_base_tree_refuses_review_transfer(self):
        self.git("reset", "--hard", self.base)
        (self.root / "base-only").write_text("new base change")
        self.git("add", "base-only")
        self.git("commit", "-qm", "new base")
        self.base = self.git("rev-parse", "HEAD")
        self.git("merge", "--no-ff", "-qm", "merge with new base", "candidate")
        self.merge = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.intent = self.make_intent()
        self.assertNotEqual(self.git("rev-parse", self.head + "^{tree}"), self.tree)
        with patch.object(readback, "read_main", side_effect=self.main), patch.object(
                github_metadata, "_run_owned", side_effect=self.worker):
            with self.assertRaisesRegex(ReleaseDispatchError, "merge_source_conflict"):
                readback.observe_current_main_merge(self.intent, 17)

    def test_advanced_main_and_changed_pr_refuse(self):
        with patch.object(readback, "read_main", side_effect=[self.main(None), json.dumps(
                dict(ref="refs/heads/main", object=dict(type="commit", sha=self.head))).encode()]), patch.object(
                github_metadata, "_run_owned", side_effect=self.worker):
            with self.assertRaisesRegex(ReleaseDispatchError, "merge_source_conflict"):
                readback.observe_current_main_merge(self.intent, 17)
        original = self.pull()
        with patch.object(readback, "read_main", side_effect=self.main), patch.object(
                github_metadata, "_run_owned", side_effect=self.worker), patch.object(
                self, "pull", side_effect=[original, {**original, "merged": False}]):
            with self.assertRaisesRegex(ReleaseDispatchError, "merge_source_conflict"):
                readback.observe_current_main_merge(self.intent, 17)
        with patch.object(readback, "read_main", side_effect=self.main), patch.object(
                github_metadata, "_run_owned", return_value=struct.pack("!II", 404, 0)):
            self.assertIsNone(readback.observe_current_main_merge(self.intent, 17))

    def test_foreign_pr_identity_and_mismatched_base_refuse(self):
        original = self.pull()
        for bad in (
            {**original, "head": {**original["head"], "repo": {"id": 1, "full_name": "Dimkox/Getzilla"}}},
            {**original, "base": {**original["base"], "sha": "a" * 40}},
            {**original, "merge_commit_sha": self.head},
        ):
            with self.subTest(bad=bad), patch.object(readback, "read_main", side_effect=self.main), patch.object(
                    github_metadata, "_run_owned", side_effect=self.worker), patch.object(
                    self, "pull", return_value=bad):
                with self.assertRaisesRegex(ReleaseDispatchError, "merge_source_conflict"):
                    readback.observe_current_main_merge(self.intent, 17)
