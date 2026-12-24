"""Closed GitHub CLI transport for the exact T09 draft stage."""
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.github_delivery_transport import GhDraftTransport
from factory.tests.test_github_delivery import subject


class Runner:
    def __init__(self, value):
        self.value = value
        self.calls = []
        self.posted = None
        self.base_sha = value.base_sha
        self.head_sha = value.head_sha
        self.proposals = []

    def run(self, **kw):
        self.calls.append(kw)
        argv = kw["argv"]
        if "POST" in argv:
            self.posted = json.loads(kw["stdin"])
            return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")
        if argv[-1].endswith("/git/ref/heads/" + self.value.base_ref):
            data = {"ref": "refs/heads/" + self.value.base_ref, "object": {"type": "commit", "sha": self.base_sha}}
        elif argv[-1].endswith("/git/ref/heads/" + self.value.head_ref):
            data = {"ref": "refs/heads/" + self.value.head_ref, "object": {"type": "commit", "sha": self.head_sha}}
        elif "/pulls" in " ".join(argv):
            data = self.proposals
        else:
            data = {"full_name": self.value.repository_id, "default_branch": self.value.base_ref}
        return SimpleNamespace(returncode=0, stdout=json.dumps(data).encode(), stderr=b"")


class GhTransportTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.gh = self.root / ("gh.exe" if os.name == "nt" else "gh")
        self.gh.write_bytes(b"test-pinned-gh")
        self.gh.chmod(0o700)
        self.value = subject()
        self.runner = Runner(self.value)
        self.transport = GhDraftTransport(repository_id=self.value.repository_id,
            base_ref=self.value.base_ref, gh_path=self.gh,
            gh_sha256=sha256(self.gh.read_bytes()).hexdigest(),
            auth_environment=lambda: {"HOME": str(self.root)}, runner=self.runner)

    def test_exact_draft_post_and_marker_only(self):
        observed = self.transport.observe(self.value)
        self.assertEqual(observed.head_sha, self.value.head_sha)
        self.transport.create_draft(self.value, self.value.operation_key)
        self.assertEqual(self.runner.posted["head"], self.value.head_ref)
        self.assertEqual(self.runner.posted["base"], self.value.base_ref)
        self.assertIs(self.runner.posted["draft"], True)
        self.assertIs(self.runner.posted["maintainer_can_modify"], False)
        self.assertIn(self.value.operation_key, self.runner.posted["body"])
        self.assertTrue(all(call["timeout_seconds"] == 30 for call in self.runner.calls))

    def test_changed_base_refuses_post_even_after_previous_observation(self):
        self.transport.observe(self.value)
        self.runner.base_sha = "c" * 40
        with self.assertRaisesRegex(DeliveryError, "delivery_precondition"):
            self.transport.create_draft(self.value, self.value.operation_key)
        self.assertIsNone(self.runner.posted)

    def test_pinned_executable_and_repository_refused(self):
        with self.assertRaises(DeliveryError):
            self.transport.observe(replace(self.value, repository_id="other/repo"))
        self.gh.write_bytes(b"different")
        with self.assertRaisesRegex(DeliveryError, "github_executable_binding"):
            self.transport.observe(self.value)
        self.assertFalse(self.runner.calls)

    def test_unrelated_operation_marker_remains_conflict(self):
        v = self.value
        self.runner.proposals = [{"number": 7, "state": "open", "draft": True, "maintainer_can_modify": False,
            "body": "<!-- getzilla-delivery:" + "f" * 64 + " -->",
            "head": {"ref": v.head_ref, "sha": v.head_sha, "repo": {"full_name": v.repository_id}},
            "base": {"ref": v.base_ref, "sha": v.base_sha, "repo": {"full_name": v.repository_id}}}]
        snapshot = self.transport.observe(v)
        self.assertEqual(snapshot.proposals[0].operation_key, "f" * 64)
        with self.assertRaisesRegex(DeliveryError, "delivery_precondition"):
            self.transport.create_draft(v, v.operation_key)
        self.assertIsNone(self.runner.posted)

    def test_only_exact_http_404_counts_as_missing_native_ref(self):
        real = self.runner.run
        target = "/git/ref/heads/" + self.value.head_ref

        def missing(**kw):
            if kw["argv"][-1].endswith(target):
                return SimpleNamespace(returncode=1,
                    stdout=b'{"message":"Not Found","status":"404"}',
                    stderr=b"gh: Not Found (HTTP 404)\n")
            return real(**kw)

        self.runner.run = missing
        self.assertIsNone(self.transport.observe(self.value).head_sha)

        def forbidden(**kw):
            if kw["argv"][-1].endswith(target):
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"gh: Forbidden (HTTP 403)\n")
            return real(**kw)

        self.runner.run = forbidden
        with self.assertRaisesRegex(DeliveryError, "github_command_failed"):
            self.transport.observe(self.value)
        self.assertIsNone(self.runner.posted)
