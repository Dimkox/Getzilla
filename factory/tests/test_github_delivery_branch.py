"""T09 exact non-force branch publication and unknown-result reconciliation."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from factory.tests.test_github_delivery import FakeTransport, MemoryJournal, subject
from getzilla_factory.github_delivery import BranchObservation, DeliveryError, GitHubBranchDelivery


class BranchTransport(FakeTransport):
    def __init__(self, value):
        super().__init__(value)
        self.snapshot = replace(self.snapshot, head_sha=None)
        self.pushed = 0

    def push_exact(self, value, operation_key):
        self.pushed += 1
        self.snapshot = replace(self.snapshot, head_sha=value.head_sha)
        raise TimeoutError("lost remote response")


class BranchDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.value = subject()
        self.journal = MemoryJournal()
        self.transport = BranchTransport(self.value)
        self.authority = Mock(return_value=True)
        self.delivery = GitHubBranchDelivery(self.journal, self.transport)

    def test_unknown_branch_push_reconciles_exact_ref_once(self):
        self.transport.observe = Mock(wraps=self.transport.observe)
        first = self.delivery.advance(self.value, authority=self.authority)
        self.assertEqual(first.state, "branch_observed")
        self.assertNotEqual(first.operation_key, self.value.operation_key)
        self.assertEqual(self.transport.observe.call_count, 3)
        self.assertEqual(self.journal.observed, {
            first.operation_key: BranchObservation(self.value.repository_id, self.value.base_ref,
                self.value.base_sha, self.value.head_ref, self.value.head_sha),
        })
        restarted = GitHubBranchDelivery(self.journal, self.transport)
        self.assertEqual(restarted.advance(self.value, authority=self.authority), first)
        self.assertEqual(self.transport.pushed, 1)
        self.assertEqual(len(self.journal.observed), 1)

    def test_existing_unrelated_ref_is_conflict(self):
        self.transport.snapshot = replace(self.transport.snapshot, head_sha="f" * 40)
        self.assertEqual(self.delivery.advance(self.value, authority=self.authority).state, "conflict")
        self.assertFalse(self.journal.prepared)
        self.assertEqual(self.transport.pushed, 0)

    def test_base_changes_during_reservation(self):
        original = self.journal.prepare

        def reserve(key, request):
            result = original(key, request)
            self.transport.snapshot = replace(self.transport.snapshot, base_sha="c" * 40)
            return result

        self.journal.prepare = reserve
        self.assertEqual(self.delivery.advance(self.value, authority=self.authority).state, "revalidate")
        self.assertEqual(self.transport.pushed, 0)

    def test_unknown_absent_branch_never_blind_repush(self):
        self.transport.observe = Mock(wraps=self.transport.observe)
        self.transport.push_exact = Mock(side_effect=TimeoutError("unknown"))
        self.assertEqual(self.delivery.advance(self.value, authority=self.authority).state, "unknown")
        self.assertEqual(self.transport.observe.call_count, 3)
        self.assertEqual(self.journal.prepared, {self.value.branch_operation_key: self.value.branch_request()})
        self.assertFalse(self.journal.observed)
        restarted = GitHubBranchDelivery(self.journal, self.transport)
        self.assertEqual(restarted.advance(self.value, authority=self.authority).state, "unknown")
        self.assertFalse(self.journal.observed)
        self.transport.push_exact.assert_called_once_with(self.value, self.value.branch_operation_key)

    def test_reconcile_read_only_and_refused_authority(self):
        self.assertEqual(self.delivery.reconcile(self.value, authority=self.authority).state, "unknown")
        self.assertFalse(self.journal.prepared)
        self.authority.return_value = False
        with self.assertRaises(DeliveryError):
            self.delivery.advance(self.value, authority=self.authority)
        self.assertEqual(self.transport.pushed, 0)


@unittest.skipUnless(sys.platform == "linux", "native pinned Git transport is Linux-hosted")
class BranchGitTransportTests(unittest.TestCase):
    def setUp(self):
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        from getzilla_factory.launcher import anchor_result
        from pilot.live_github import SubprocessCommandRunner

        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.gh = self.root / "gh"
        self.gh.write_bytes(b"fixture-gh")
        self.gh.chmod(0o700)
        self.git = Path(shutil.which("git")).resolve()
        self.git_run("init", "-q")
        self.git_run("config", "user.name", "test")
        self.git_run("config", "user.email", "test@example.invalid")
        for value in ("base", "head"):
            (self.repo / "payload.txt").write_text(value)
            self.git_run("add", "payload.txt")
            self.git_run("commit", "-qm", value)
            if value == "base":
                base = self.git_run("rev-parse", "HEAD")
        head = self.git_run("rev-parse", "HEAD")
        self.value = replace(subject(), base_sha=base, head_sha=head)
        anchor_result(self.repo, self.value.task_id, self.value.run_id, head)
        self.writes = []
        real = SubprocessCommandRunner()
        outer = self

        class Runner:
            def run(self, **kw):
                argv = kw["argv"]
                if argv[0] == str(outer.git):
                    if "push" in argv:
                        outer.writes.append(argv)
                        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
                    return real.run(**kw)
                v = outer.value
                endpoint = argv[-1]
                if endpoint.endswith("/git/ref/heads/" + v.base_ref):
                    data = {"ref": "refs/heads/" + v.base_ref, "object": {"type": "commit", "sha": v.base_sha}}
                elif endpoint.endswith("/git/ref/heads/" + v.head_ref):
                    return SimpleNamespace(returncode=1, stdout=b"", stderr=b"gh: Not Found (HTTP 404)\n")
                elif "/pulls" in " ".join(argv):
                    data = []
                else:
                    data = {"full_name": v.repository_id, "default_branch": v.base_ref}
                return SimpleNamespace(returncode=0, stdout=json.dumps(data).encode(), stderr=b"")

        self.transport = GhBranchTransport(repository_id=self.value.repository_id,
            base_ref=self.value.base_ref, gh_path=self.gh, gh_sha256=sha256(self.gh.read_bytes()).hexdigest(),
            auth_environment=lambda: {"HOME": str(self.root)}, runner=Runner(),
            repository_root=self.repo, git_path=self.git, git_sha256=sha256(self.git.read_bytes()).hexdigest())

    def git_run(self, *args):
        return subprocess.check_output([str(self.git), "-C", str(self.repo), *args], text=True).strip()

    def test_exact_native_git_ref_and_no_force_invocation(self):
        self.transport.push_exact(self.value, self.value.branch_operation_key)
        self.assertEqual(len(self.writes), 1)
        argv = self.writes[0]
        self.assertIn("--no-force", argv)
        self.assertNotIn("--force", argv)
        self.assertNotIn("--no-verify", argv)
        self.assertEqual(argv[-2], "https://github.com/Dimkox/Getzilla.git")
        self.assertEqual(argv[-1], self.value.head_sha + ":refs/heads/" + self.value.head_ref)

    def test_stale_native_ref_refuses_push(self):
        from getzilla_factory.launcher import result_ref
        self.git_run("update-ref", result_ref(self.value.task_id, self.value.run_id), self.value.base_sha)
        with self.assertRaisesRegex(DeliveryError, "delivery_native_result_ref_mismatch"):
            self.transport.push_exact(self.value, self.value.branch_operation_key)
        self.assertFalse(self.writes)

    def test_url_override_refuses_push(self):
        self.git_run("config", "url.https://other.invalid/.insteadOf", "https://github.com/")
        with self.assertRaises(DeliveryError):
            self.transport.push_exact(self.value, self.value.branch_operation_key)
        self.assertFalse(self.writes)
