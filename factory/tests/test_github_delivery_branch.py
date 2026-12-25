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


class LocalGitFixtureRunner:
    """Run actual disposable-repository Git commands in installed test payloads."""

    def run(self, *, argv, cwd, environment, stdin, timeout_seconds, max_output_bytes):
        completed = subprocess.run(
            argv, cwd=cwd, env={**environment, "GIT_ALLOW_PROTOCOL": "file"},
            input=stdin, capture_output=True, timeout=timeout_seconds, check=False,
        )
        if len(completed.stdout) + len(completed.stderr) > max_output_bytes:
            raise AssertionError("fixture output limit exceeded")
        return completed


@unittest.skipUnless(sys.platform == "linux", "native pinned Git transport is Linux-hosted")
class BranchGitTransportTests(unittest.TestCase):
    def setUp(self):
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        from getzilla_factory.launcher import anchor_result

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
        real = LocalGitFixtureRunner()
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

    def isolated_bare_destination(self, name):
        destination = self.root / name
        subprocess.run([str(self.git), "init", "--bare", "-q", str(destination)], check=True)
        return destination

    def execute_only_local_push(self, destination, *, alias):
        real = LocalGitFixtureRunner()
        original = self.transport.runner.run
        target = f"https://github.com/{self.value.repository_id}.git"

        def run(**kw):
            argv = kw["argv"]
            if argv[0] == str(self.git) and "push" in argv:
                self.assertEqual(argv[-2], target)
                self.writes.append(argv)
                if alias:
                    # Independent actual Git verification: never execute unless
                    # the configured URL resolves to the disposable bare repo.
                    self.assertEqual(self.git_run("remote", "get-url", "--push", target), str(destination))
                else:
                    # Test-only substitution of the remote endpoint, preserving
                    # every Git option and the exact proposed refspec.
                    kw["argv"] = (*argv[:-2], str(destination), argv[-1])
                # Constrain even nested submodule Git commands to local file transport.
                kw["environment"] = {**kw["environment"], "GIT_ALLOW_PROTOCOL": "file"}
                return real.run(**kw)
            return original(**kw)
        self.transport.runner.run = run

    def bare_ref(self, destination, ref):
        return subprocess.run([str(self.git), "-C", str(destination), "show-ref", "--verify", ref],
                              capture_output=True, check=False)

    def test_follow_tags_enabled_in_config_still_pushes_branch_only(self):
        destination = self.isolated_bare_destination("follow-tags")
        self.git_run("tag", "-a", "fixture-annotated-tag", "-m", "fixture")
        self.git_run("config", "push.followTags", "true")
        self.execute_only_local_push(destination, alias=False)
        self.transport.push_exact(self.value, self.value.branch_operation_key)
        self.assertEqual(self.bare_ref(destination, "refs/heads/" + self.value.head_ref).returncode, 0)
        self.assertNotEqual(self.bare_ref(destination, "refs/tags/fixture-annotated-tag").returncode, 0)
        self.assertIn("--no-follow-tags", self.writes[0])

    def test_recurse_submodules_on_demand_still_pushes_only_authorized_superproject(self):
        from getzilla_factory.launcher import result_ref
        import os

        destination = self.isolated_bare_destination("superproject-destination")
        suborigin = self.isolated_bare_destination("submodule-unauthorized")
        subsource = self.root / "sub-source"
        environment = {**os.environ, "GIT_ALLOW_PROTOCOL": "file"}
        subprocess.run([str(self.git), "clone", "-q", str(suborigin), str(subsource)],
                       env=environment, check=True, capture_output=True)

        def subgit(directory, *args):
            return subprocess.check_output((str(self.git), "-C", str(directory), *args),
                                           env=environment, stderr=subprocess.STDOUT, text=True).strip()

        subgit(subsource, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
               "commit", "--allow-empty", "-qm", "initial")
        branch = subgit(subsource, "symbolic-ref", "--short", "HEAD")
        initial = subgit(subsource, "rev-parse", "HEAD")
        subgit(subsource, "push", "-q", "origin", "HEAD")
        subgit(self.repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(suborigin), "sub")
        self.git_run("commit", "-qam", "include submodule")
        subgit(self.repo / "sub", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
               "commit", "--allow-empty", "-qm", "unpublished submodule commit")
        unpublished = subgit(self.repo / "sub", "rev-parse", "HEAD")
        self.assertNotEqual(initial, unpublished)
        self.git_run("add", "sub")
        self.git_run("commit", "-qm", "candidate includes unpublished submodule")
        self.value = replace(self.value, head_sha=self.git_run("rev-parse", "HEAD"))
        self.git_run("update-ref", result_ref(self.value.task_id, self.value.run_id), self.value.head_sha)
        self.git_run("config", "push.recurseSubmodules", "on-demand")
        self.execute_only_local_push(destination, alias=False)

        self.transport.push_exact(self.value, self.value.branch_operation_key)
        self.assertEqual(self.bare_ref(destination, "refs/heads/" + self.value.head_ref).returncode, 0)
        # Without the explicit override Git pushes the unpublished child commit
        # to its own origin as an implicit second, unauthorized repository write.
        self.assertEqual(subgit(suborigin, "rev-parse", "refs/heads/" + branch), initial)
        self.assertIn("--recurse-submodules=no", self.writes[0])

    def test_remote_alias_equal_to_authorized_url_cannot_push_to_wrong_bare_repo(self):
        destination = self.isolated_bare_destination("wrong-destination")
        target = f"https://github.com/{self.value.repository_id}.git"
        self.git_run("config", f"remote.{target}.url", str(destination))
        self.assertIn(target, self.git_run("remote").splitlines())
        self.execute_only_local_push(destination, alias=True)
        try:
            self.transport.push_exact(self.value, self.value.branch_operation_key)
        except DeliveryError:
            self.assertFalse(self.writes)
            self.assertNotEqual(self.bare_ref(destination, "refs/heads/" + self.value.head_ref).returncode, 0)
        else:
            self.assertEqual(self.bare_ref(destination, "refs/heads/" + self.value.head_ref).returncode, 0)
            self.fail("the authorized literal URL was interpreted as a remote alias")

    def test_url_override_refuses_push(self):
        self.git_run("config", "url.https://other.invalid/.insteadOf", "https://github.com/")
        with self.assertRaises(DeliveryError):
            self.transport.push_exact(self.value, self.value.branch_operation_key)
        self.assertFalse(self.writes)
