import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from getzilla_factory.workspace import (
    _DIFF_ARGUMENTS,
    ArtifactAttestationRequest,
    ArtifactAttestationUnavailable,
    ArtifactAttestationV1,
    TrustedGitBroker,
    TrustedWorkspaceBroker,
    WorkspaceError,
    WorkspaceHandle,
    WorkspacePolicy,
    WorkspaceSnapshotUnavailable,
    WorkspaceSnapshotV1,
)

TASK = "00000000-0000-0000-0000-000000000001"
RUN = "00000000-0000-0000-0000-000000000002"
HANDLE = WorkspaceHandle(TASK, RUN, "workspace:" + "a" * 64)
POLICY = WorkspacePolicy(("out",), ("read", "write"), ("PATH",), ())
ENVIRONMENT = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


def git(root, *arguments):
    done = subprocess.run(
        ["git", "-C", str(root), *arguments], capture_output=True, check=True, env=ENVIRONMENT
    )
    return done.stdout


class Recorder:
    """Stands in for the attestor capability and keeps what it was asked to record."""

    def __init__(self, answer=None):
        self.recorded = []
        self.answer = answer

    def record_artifact_attestation(self, attestation):
        self.recorded.append(attestation)
        return self.answer if self.answer is not None else attestation


class Worktree(unittest.TestCase):
    """A linked Git worktree with an input commit and a committed result below ``out``."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="trusted-workspace-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.repository = base / "repository"
        self.repository.mkdir()
        git(self.repository, "init", "-q")
        git(self.repository, "config", "user.name", "Factory Test")
        git(self.repository, "config", "user.email", "factory@example.invalid")
        git(self.repository, "checkout", "-q", "-b", "work")
        (self.repository / "input.txt").write_text("input\n", encoding="utf-8")
        git(self.repository, "add", "input.txt")
        git(self.repository, "commit", "-q", "-m", "input")
        self.input_head = git(self.repository, "rev-parse", "HEAD").decode().strip()
        self.root = base / "worktree"
        git(self.repository, "worktree", "add", "-q", "--detach", str(self.root), "HEAD")
        git(self.root, "checkout", "-q", "-b", "result")
        self.root.chmod(0o700)
        (self.root / "out").mkdir(mode=0o700)
        (self.root / "out" / "report.json").write_text('{"status":"ok"}\n', encoding="utf-8")
        git(self.root, "add", "out/report.json")
        git(self.root, "commit", "-q", "-m", "result")
        self.head = git(self.root, "rev-parse", "HEAD").decode().strip()
        self.recorder = Recorder()
        self.broker = TrustedWorkspaceBroker(attestor=self.recorder)
        self.broker.register(HANDLE, POLICY, self.root)

    def request(self, **changes):
        raw = (self.root / "out" / "report.json").read_bytes()
        facts = {
            "task_id": TASK, "run_id": RUN, "repository_id": "owner/repository",
            "packet_digest": "b" * 64, "workspace_handle": HANDLE.value,
            "producer_sequence": 1, "fence": 1, "author_role": "writer",
            "artifact_class": "report", "path": "out/report.json",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw), "media_type": "application/json",
        }
        facts.update(changes)
        return ArtifactAttestationRequest.from_facts(facts)

    def snapshot_request(self, **changes):
        facts = {
            "task_id": TASK, "run_id": RUN, "repository_id": "owner/repository",
            "workspace_handle": HANDLE.value, "input_head_sha": self.input_head,
        }
        facts.update(changes)
        return type("Request", (), facts)()

    def assertReason(self, result, reason):
        self.assertIsInstance(result, (ArtifactAttestationUnavailable, WorkspaceSnapshotUnavailable), result)
        self.assertEqual(result.reason, reason)
        self.assertEqual((result.status, result.disposition), ("unavailable", "needs_human"))


class TrustedWorkspaceBrokerTests(Worktree):
    def test_attestation_binds_the_bytes_that_were_read(self):
        result = self.broker.attest_artifact(self.request())
        self.assertIsInstance(result, ArtifactAttestationV1)
        self.assertEqual(result.to_dict(), self.recorder.recorded[0].to_dict())
        self.assertEqual(ArtifactAttestationV1.from_dict(result.to_dict()).to_dict(), result.to_dict())
        self.assertEqual((result.source, result.author_role, result.path, result.sha256),
                         ("trusted_workspace_broker", "writer", "out/report.json",
                          hashlib.sha256(b'{"status":"ok"}\n').hexdigest()))

    def test_same_request_is_deterministic(self):
        first = self.broker.attest_artifact(self.request())
        second = self.broker.attest_artifact(self.request())
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(len(self.recorder.recorded), 2)

    def test_attestor_decision_is_returned_unchanged(self):
        refused = ArtifactAttestationUnavailable(reason="trusted_artifact_attestation_rejected")
        broker = TrustedWorkspaceBroker(attestor=Recorder(answer=refused))
        broker.register(HANDLE, POLICY, self.root)
        self.assertIs(broker.attest_artifact(self.request()), refused)

    def test_content_that_differs_from_the_request_is_not_attested(self):
        for change in ({"sha256": "c" * 64}, {"size_bytes": 1}):
            with self.subTest(change=change):
                self.assertReason(self.broker.attest_artifact(self.request(**change)), "artifact_content_mismatch")
        self.assertEqual(self.recorder.recorded, [])

    def test_structural_paths_are_refused_by_the_contract(self):
        for path in ("../input.txt", "/input.txt", ".git/config", "out/../report.json", "out//report.json"):
            with self.subTest(path=path), self.assertRaises(WorkspaceError):
                self.request(path=path)

    def test_path_outside_the_policy_is_refused_before_any_read(self):
        raw = (self.root / "input.txt").read_bytes()
        result = self.broker.attest_artifact(self.request(
            path="input.txt", sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw)))
        self.assertReason(result, "artifact_request_refused")
        self.assertEqual(self.recorder.recorded, [])

    def test_directory_and_absent_file_are_unreadable(self):
        result = self.broker.attest_artifact(self.request(path="out", sha256=hashlib.sha256(b"").hexdigest(), size_bytes=0))
        self.assertReason(result, "artifact_unreadable")
        result = self.broker.attest_artifact(self.request(path="out/absent.json", sha256=hashlib.sha256(b"").hexdigest(), size_bytes=0))
        self.assertReason(result, "artifact_unreadable")

    def test_symbolic_link_in_place_of_the_artifact_is_refused(self):
        (self.root / "out" / "link.json").symlink_to("report.json")
        raw = (self.root / "out" / "report.json").read_bytes()
        result = self.broker.attest_artifact(self.request(
            path="out/link.json", sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw)))
        self.assertReason(result, "artifact_unreadable")
        self.assertEqual(self.recorder.recorded, [])

    def test_unknown_workspace_and_missing_attestor_grant_nothing(self):
        unknown = self.request(workspace_handle="workspace:" + "d" * 64)
        self.assertReason(self.broker.attest_artifact(unknown), "artifact_request_refused")
        bare = TrustedWorkspaceBroker()
        bare.register(HANDLE, POLICY, self.root)
        self.assertReason(bare.attest_artifact(self.request()), "artifact_attestor_unavailable")

    def test_failing_attestor_is_unavailable_not_an_exception(self):
        class Broken:
            def record_artifact_attestation(self, attestation):
                raise ConnectionError("attestor down")

        broker = TrustedWorkspaceBroker(attestor=Broken())
        broker.register(HANDLE, POLICY, self.root)
        self.assertReason(broker.attest_artifact(self.request()), "artifact_attestor_unavailable")

    def test_registration_refuses_what_it_cannot_hold(self):
        other = WorkspaceHandle(TASK, RUN, "workspace:" + "e" * 64)
        broker = TrustedWorkspaceBroker()
        broker.register(HANDLE, POLICY, self.root)
        with self.assertRaisesRegex(WorkspaceError, "duplicate_workspace"):
            broker.register(HANDLE, POLICY, self.root)
        with self.assertRaisesRegex(WorkspaceError, "network_forbidden"):
            broker.register(other, WorkspacePolicy(("out",), ("read",), ("PATH",), ("10.0.0.1",)), self.root)
        link = self.root / "link"
        link.symlink_to(self.root / "out", target_is_directory=True)
        with self.assertRaisesRegex(WorkspaceError, "workspace_root_not_directory"):
            broker.register(other, POLICY, link)
        with self.assertRaisesRegex(WorkspaceError, "workspace_root_unavailable"):
            broker.register(other, POLICY, self.root / "absent")
        (self.root / "shared").mkdir()
        # The mode of mkdir() passes through the umask; set the group write bit explicitly.
        (self.root / "shared").chmod(0o775)
        if os.getuid() != 0:
            with self.assertRaisesRegex(WorkspaceError, "workspace_root_not_private"):
                broker.register(other, POLICY, self.root / "shared")

    def test_release_reports_the_state_and_forgets_the_workspace(self):
        self.assertEqual(self.broker.release(HANDLE, timeout_seconds=1).status, "released")
        self.assertEqual(self.broker.release(HANDLE, timeout_seconds=1).status, "already_absent")
        self.assertReason(self.broker.attest_artifact(self.request()), "artifact_request_refused")
        for value in (0, 30, True):
            with self.subTest(value=value), self.assertRaisesRegex(WorkspaceError, "workspace_release_timeout"):
                self.broker.release(HANDLE, timeout_seconds=value)

    def test_open_refuses_a_replaced_directory(self):
        request = self.request()
        original_open = self.broker._open

        def replace_before_open(workspace, candidate):
            self.root.rename(self.root.with_name("moved"))
            artifact = self.root / "out" / "report.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes((self.root.with_name("moved") / candidate).read_bytes())
            return original_open(workspace, candidate)

        with patch.object(self.broker, "_open", side_effect=replace_before_open):
            self.assertReason(self.broker.attest_artifact(request), "artifact_unreadable")
        self.assertEqual(self.recorder.recorded, [])

    def test_root_replaced_by_a_link_is_not_the_registered_workspace(self):
        moved = self.root.with_name("moved")
        self.root.rename(moved)
        self.root.symlink_to(moved, target_is_directory=True)
        self.addCleanup(lambda: moved.rename(self.root) if moved.exists() and not self.root.exists()
                        else self.root.unlink())
        self.assertReason(self.broker.attest_artifact(self.request()), "artifact_request_refused")


class TrustedGitBrokerTests(Worktree):
    def setUp(self):
        super().setUp()
        self.broker = TrustedGitBroker(self.broker)

    def test_snapshot_of_a_committed_result(self):
        result = self.broker.snapshot(self.snapshot_request(), timeout_seconds=5)
        self.assertIsInstance(result, WorkspaceSnapshotV1)
        self.assertEqual(WorkspaceSnapshotV1.from_dict(result.to_dict()).to_dict(), result.to_dict())
        diff = git(self.root, *_DIFF_ARGUMENTS, self.input_head, self.head)
        self.assertEqual((result.result_head_sha, result.input_head_sha, result.source),
                         (self.head, self.input_head, "trusted_git_broker"))
        self.assertEqual(result.diff_digest, hashlib.sha256(diff).hexdigest())
        self.assertEqual(result.diff_lines, diff.count(b"\n"))

    def test_diff_read_enforces_the_output_budget(self):
        with patch("getzilla_factory.workspace.MAX_DIFF_BYTES", 64):
            self.assertReason(self.broker.snapshot(self.snapshot_request(), timeout_seconds=5),
                              "snapshot_diff_unavailable")

    def test_uncommitted_result_is_not_a_snapshot(self):
        (self.root / "out" / "report.json").write_text("{}\n", encoding="utf-8")
        self.assertReason(self.broker.snapshot(self.snapshot_request(), timeout_seconds=5), "snapshot_dirty_workspace")

    def test_result_that_does_not_contain_the_input_commit_is_refused(self):
        git(self.root, "checkout", "-q", "--orphan", "side")
        git(self.root, "rm", "-q", "-rf", ".")
        (self.root / "other.txt").write_text("other\n", encoding="utf-8")
        git(self.root, "add", "other.txt")
        git(self.root, "commit", "-q", "-m", "side")
        self.assertReason(self.broker.snapshot(self.snapshot_request(), timeout_seconds=5),
                          "snapshot_input_not_ancestor")

    def test_unknown_workspace_and_bad_timeout(self):
        unknown = WorkspaceHandle(TASK, RUN, "workspace:" + "f" * 64)
        self.assertIsInstance(self.broker.snapshot(unknown, timeout_seconds=1), WorkspaceSnapshotUnavailable)
        self.assertReason(self.broker.snapshot(self.snapshot_request(workspace_handle=unknown.value), timeout_seconds=1),
                          "snapshot_workspace_refused")
        for value in (0, 5.5, True, "5"):
            with self.subTest(value=value), self.assertRaisesRegex(WorkspaceError, "snapshot_timeout"):
                self.broker.snapshot(self.snapshot_request(), timeout_seconds=value)

    def test_filter_settings_refuse_a_snapshot_and_name_the_setting(self):
        cases = (
            ("filter.lfs.clean", "git-lfs clean -- %f", "filter.lfs.clean"),
            ("filter.lfs.process", "git-lfs filter-process", "filter.lfs.process"),
            ("core.fsmonitor", "true", "core.fsmonitor"),
            # A smudge filter runs at checkout only. It is not part of a status read: negative control.
            ("filter.lfs.smudge", "git-lfs smudge -- %f --skip", None),
        )
        for key, value, refused in cases:
            with self.subTest(key=key):
                git(self.root, "config", key, value)
                result = self.broker.snapshot(self.snapshot_request(), timeout_seconds=5)
                if refused is None:
                    self.assertIsInstance(result, WorkspaceSnapshotV1, result)
                else:
                    self.assertReason(result, "snapshot_git_program_configured")
                    self.assertEqual(result.detail, refused)
                git(self.root, "config", "--unset", key)

    def test_filter_from_an_included_configuration_file_is_refused(self):
        included = Path(self.temp.name) / "included"
        included.write_text('[filter "inc"]\n\tclean = some-program\n', encoding="utf-8")
        git(self.root, "config", "include.path", str(included))
        refused = self.broker.snapshot(self.snapshot_request(), timeout_seconds=5)
        self.assertReason(refused, "snapshot_git_program_configured")
        self.assertEqual(refused.detail, "filter.inc.clean")

    @unittest.skipIf(os.name == "nt", "the filter is a shell program")
    def test_filter_that_hides_a_change_does_not_produce_a_snapshot(self):
        tool = self.root / "tool.sh"
        tool.write_bytes(b'#!/bin/sh\nprintf "input\\n"\n')
        tool.chmod(0o755)
        (self.root / ".gitattributes").write_text("input.txt filter=lie\n", encoding="utf-8")
        git(self.root, "add", ".gitattributes", "tool.sh")
        git(self.root, "commit", "-q", "-m", "attributes")
        # Same byte count as the committed content: Git must convert the file to compare it.
        (self.root / "input.txt").write_bytes(b"inpuT\n")
        git(self.root, "config", "filter.lie.clean", str(tool))
        self.assertEqual(git(self.root, "status", "--porcelain=v1"), b"")
        refused = self.broker.snapshot(self.snapshot_request(), timeout_seconds=5)
        self.assertReason(refused, "snapshot_git_program_configured")
        self.assertEqual(refused.detail, "filter.lie.clean")

    def test_only_read_only_git_operations_are_allowed(self):
        self.assertTrue(self.broker.perform(HANDLE, "status").allowed)
        for operation in ("push", "fetch", "remote", "pr", "merge", "tag"):
            with self.subTest(operation=operation), self.assertRaisesRegex(WorkspaceError, "external_git_forbidden"):
                self.broker.perform(HANDLE, operation)
        with self.assertRaisesRegex(WorkspaceError, "git_operation_forbidden"):
            self.broker.perform(HANDLE, "reset")
        with self.assertRaisesRegex(WorkspaceError, "unknown_workspace"):
            self.broker.perform(WorkspaceHandle(TASK, RUN, "workspace:" + "0" * 64), "status")

    def test_snapshot_facts_from_another_source_are_refused(self):
        with self.assertRaisesRegex(WorkspaceError, "snapshot_source"):
            WorkspaceSnapshotV1.from_facts({
                "contract_version": 1, "repository_id": "owner/repository",
                "workspace_handle": HANDLE.value, "input_head_sha": self.input_head,
                "result_head_sha": self.head, "diff_digest": "a" * 64, "diff_lines": 1,
                "source": "fake_git_broker",
            })


if __name__ == "__main__":
    unittest.main()
