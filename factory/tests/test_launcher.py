from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from unittest.mock import Mock, call, patch
from uuid import uuid4

import httpx

from getzilla_factory.contracts import canonical_digest
from getzilla_factory.execution_contracts import ExecutionSelectionV1, TaskPacketV1
from getzilla_factory import launcher
from getzilla_factory.launcher import (
    LauncherError,
    LOCAL_WRITER_ADAPTER_ID,
    LOCAL_WRITER_PROVIDER_ID,
    LocalWriterDispatch,
    WorkspaceJanitor,
    anchor_result,
    compose_trusted_runtime,
    load_worker_profile,
    private_runtime_root,
    private_workspace,
    result_ref,
    validate_writer_boundary,
)
from getzilla_factory.local_writer import LocalWriter, LocalWriterResult
from getzilla_factory.model_proxy import ModelProxy, proxy_lock_path, usage_journal_path
from getzilla_factory.models import Actor, ExecutionGrant, ExecutionStage
from getzilla_factory.pricing import PriceTableV1, price_table_digest
from getzilla_factory.store import StoreError
from getzilla_factory.worker import WORKER_SCOPES
from getzilla_factory.workspace import WorkspaceError, WorkspaceHandle, WorkspaceReleaseOutcome

from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import GRANT, selection
from factory.tests.test_model_proxy import split_response, unix_request

PROMPT = "Add one file below factory/src.\n"
TASK, RUN = str(uuid4()), str(uuid4())
PACKET = TaskPacketV1.from_dict({**valid_packet(), "task_id": TASK, "run_id": RUN})
LEASE = replace(GRANT, task_id=TASK, run_id=RUN, packet_digest=PACKET.packet_digest)
# The lease carries another packet digest than the execution packet: the envelope must name the first.
LEASE = replace(LEASE, packet_digest="e" * 64)
EXECUTION = ExecutionGrant(LEASE, PACKET.packet_digest, "b" * 64, "workspace", "provider", ExecutionStage.PREPARED)
ATTEMPT = str(uuid4())
ACTOR = Actor("writer-01", "worker", frozenset(WORKER_SCOPES | {"task:budget"}), frozenset({"owner/repository"}))
IDENTITY = ("-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false")
HANDLE = WorkspaceHandle(TASK, RUN, PACKET.workspace_handle)
REF = f"refs/getzilla-factory/results/{TASK}/{RUN}"


def git(repository, *arguments):
    done = subprocess.run(["git", "-C", str(repository), *arguments], capture_output=True)
    return done.stdout.decode().strip() if done.returncode == 0 else ""


def git_strict(repository, *arguments):
    return subprocess.run(["git", "-C", str(repository), *arguments], check=True, capture_output=True).stdout.decode().strip()


def init_repository(path: Path) -> str:
    (path / "factory" / "src").mkdir(parents=True)
    (path / "factory" / "src" / "main.py").write_text("print('base')\n")
    git_strict(path, "init", "-q")
    git_strict(path, *IDENTITY[:2], "add", "-A")
    git_strict(path, *IDENTITY, "commit", "-q", "-m", "base")
    return git_strict(path, "rev-parse", "HEAD")


def orphan_commit(path: Path) -> str:
    """A commit that no branch holds, like the commit of a detached worktree."""
    (path / "factory" / "src" / "main.py").write_text("print('result')\n")
    git_strict(path, *IDENTITY[:2], "add", "-A")
    git_strict(path, *IDENTITY, "commit", "-q", "-m", "result")
    orphan = git_strict(path, "rev-parse", "HEAD")
    git_strict(path, "reset", "-q", "--hard", "HEAD~1")
    return orphan


def profile_data(root: Path, **changes):
    prompt = root / "prompt.txt"
    prompt.write_text(PROMPT, encoding="utf-8")
    prompt.chmod(0o600)
    selected = selection()
    selected["prompt_template_digest"] = hashlib.sha256(PROMPT.encode()).hexdigest()
    selected["provider"].update(provider_id=LOCAL_WRITER_PROVIDER_ID, adapter_id=LOCAL_WRITER_ADAPTER_ID)
    data = {
        "schema_version": 1,
        "selection": selected,
        "allowed_roles": ["writer"],
        "execution_eligible": True,
        "repository_root": str(root / "repo"),
        "runtime_root": str(root / "runs"),
        "writer": [sys.executable, "-c", "pass"],
        "checks": [[sys.executable, "-c", "pass"]],
        "prompt_file": str(prompt),
        "policy_version": "factory-worker-test/v1",
        "model": None,
    }
    data.update(changes)
    return data


def write_profile(root: Path, data) -> Path:
    path = root / "profile.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)
    return path


class TemporaryRoot(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)


class ProfileTests(TemporaryRoot):
    def test_loads_the_profile_and_resolves_the_bound_roles(self):
        profile = load_worker_profile(write_profile(self.root, profile_data(self.root)))
        self.assertIsInstance(profile.selection, ExecutionSelectionV1)
        self.assertEqual((profile.prompt, profile.writer, profile.checks, profile.policy_version),
                         (PROMPT, (sys.executable, "-c", "pass"), ((sys.executable, "-c", "pass"),),
                          "factory-worker-test/v1"))
        self.assertEqual(profile.registry.resolve(profile.selection, role="writer").to_dict(),
                         profile.selection.to_dict())
        with self.assertRaises(ValueError):
            profile.registry.resolve(profile.selection, role="reader")
        reader = profile_data(self.root, allowed_roles=["reader"], writer=None, checks=[])
        self.assertEqual(load_worker_profile(write_profile(self.root, reader)).writer, ())

    def test_loads_a_legacy_v1_local_writer_profile_without_rewriting_it(self):
        data = profile_data(self.root)
        path = write_profile(self.root, data)
        expected = load_worker_profile(path)
        del data["model"]
        path = write_profile(self.root, data)
        original = path.read_bytes()

        profile = load_worker_profile(path)

        self.assertIsNone(profile.model)
        self.assertEqual(profile.selection.to_dict(), expected.selection.to_dict())
        self.assertEqual(profile.writer, expected.writer)
        self.assertEqual(profile.checks, expected.checks)
        self.assertEqual(path.read_bytes(), original)

    def test_legacy_v1_profile_still_requires_exact_keys_and_the_local_writer_identity(self):
        data = profile_data(self.root)
        del data["model"]
        base = data["selection"]
        nonlocal_provider = {**base, "provider": {**base["provider"], "provider_id": "codex"}}
        wrong_adapter = {**base, "provider": {**base["provider"], "adapter_id": "adaptive-factory.codex"}}
        for candidate, code in (
            ({**data, "extra": 1}, "worker_profile_invalid"),
            ({key: value for key, value in data.items() if key != "writer"}, "worker_profile_invalid"),
            ({**data, "selection": nonlocal_provider}, "model_profile_required"),
            ({**data, "selection": wrong_adapter}, "provider_not_local_writer"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(LauncherError, f"^{code}$"):
                load_worker_profile(write_profile(self.root, candidate))

    def test_refuses_a_profile_that_is_not_under_custody_or_contradicts_itself(self):
        def refuse(change, code, *, mode=0o600):
            path = write_profile(self.root, profile_data(self.root, **change))
            path.chmod(mode)
            with self.subTest(change=change, mode=oct(mode)), self.assertRaisesRegex(LauncherError, f"^{code}$"):
                load_worker_profile(path)

        refuse({}, "worker_profile_unavailable", mode=0o644)
        refuse({"schema_version": 2}, "worker_profile_invalid")
        refuse({"extra": 1}, "worker_profile_invalid")
        refuse({"execution_eligible": False}, "provider_ineligible")
        refuse({"prompt_file": str(self.root / "other.txt")}, "worker_prompt_unavailable")
        refuse({"allowed_roles": []}, "worker_roles_invalid")
        refuse({"allowed_roles": ["writer", "writer"]}, "worker_roles_invalid")
        refuse({"allowed_roles": ["writer", "admin"]}, "worker_roles_invalid")
        refuse({"checks": []}, "worker_checks_required")
        refuse({"writer": []}, "writer_command_invalid")
        refuse({"writer": "python"}, "writer_command_invalid")
        refuse({"checks": [[]]}, "worker_checks_invalid")
        refuse({"repository_root": "repo"}, "worker_repository_root_invalid")
        refuse({"runtime_root": "/var/run/../tmp"}, "worker_runtime_root_invalid")
        refuse({"policy_version": ""}, "worker_policy_version_invalid")
        refuse({"policy_version": "a" * 129}, "worker_policy_version_invalid")
        refuse({"policy_version": "line\nbreak"}, "worker_policy_version_invalid")
        refuse({"selection": {"provider": {}}}, "worker_selection_invalid")
        # The no-model writer keeps its exact adapter. A provider with a model is composable since
        # T06-3: without its model section the profile is a refusal, not a provider rejection.
        base = profile_data(self.root)["selection"]
        model = {**base, "provider": {**base["provider"], "provider_id": "codex"}}
        refuse({"selection": model}, "model_profile_required")
        model = {**base, "provider": {**base["provider"], "adapter_id": "adaptive-factory.codex"}}
        refuse({"selection": model}, "provider_not_local_writer")
        other = self.root / "another-prompt.txt"
        other.write_text("another text", encoding="utf-8")
        other.chmod(0o600)
        refuse({"prompt_file": str(other)}, "worker_prompt_digest_mismatch")
        reader = {"allowed_roles": ["reader"], "writer": None, "checks": []}
        refuse({**reader, "writer": [sys.executable, "-c", "pass"]}, "reader_commands_forbidden")
        refuse({**reader, "checks": [[sys.executable, "-c", "pass"]]}, "reader_commands_forbidden")

    def test_runtime_root_must_be_private(self):
        created = private_runtime_root(self.root / "a" / "runs")
        self.assertEqual(stat.S_IMODE(created.lstat().st_mode), 0o700)
        self.root.joinpath("open").mkdir()
        self.root.joinpath("open").chmod(0o777)
        with self.assertRaisesRegex(LauncherError, "^worker_runtime_root_not_private$"):
            private_runtime_root(self.root / "open")


class WriterBoundaryTests(TemporaryRoot):
    """The writer reaches the repository and the runtime root. Nothing private lies below them."""

    def setUp(self):
        super().setUp()
        (self.root / "repo").mkdir()
        (self.root / "runs").mkdir(mode=0o700)
        (self.root / "control").mkdir(mode=0o700)
        (self.root / "secrets").mkdir(mode=0o700)
        self.token = self.root / "secrets" / "worker.token"
        self.token.write_text("worker-token-value-0123456789", encoding="utf-8")
        self.token.chmod(0o600)
        self.actors = self.root / "secrets" / "actors.json"
        self.actors.write_text("{}", encoding="utf-8")
        self.actors.chmod(0o600)

    def validate(self, socket_path, *, files=None):
        validate_writer_boundary(
            repository_root=self.root / "repo", runtime_root=self.root / "runs", socket_path=Path(socket_path),
            private_files=(self.token, self.actors) if files is None else files,
        )

    def test_accepts_a_file_socket_and_private_files_outside_the_reach_of_the_writer(self):
        self.validate(self.root / "control" / "control.sock")
        self.validate("/run/getzilla-factory/control.sock")

    def test_refuses_a_private_file_inside_the_reach_of_the_writer(self):
        for files in ((self.root / "runs" / "worker.token",), (self.root / "repo" / "actors.json",),
                      (self.root / "runs",), (self.root / "repo",)):
            with self.subTest(files=files), self.assertRaisesRegex(
                    LauncherError, "^worker_secret_inside_writer_reach$"):
                self.validate(self.root / "control" / "control.sock", files=files)

    def test_refuses_a_socket_inside_the_reach_of_the_writer_or_without_a_directory(self):
        for socket_path in (self.root / "runs" / "control.sock", self.root / "repo" / ".git" / "control.sock",
                            self.root / "runs"):
            with self.subTest(socket_path=socket_path), self.assertRaisesRegex(
                    LauncherError, "^worker_secret_inside_writer_reach$"):
                self.validate(socket_path)
        for socket_path in ("control.sock", "@control.sock", "\0control.sock", self.root / "control" / "..",
                            self.root / ".." / "control.sock"):
            with self.subTest(socket_path=socket_path), self.assertRaisesRegex(
                    LauncherError, "^worker_socket_must_be_filesystem$"):
                self.validate(socket_path)


class JanitorTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.head = init_repository(self.root / "repo")
        self.orphan = orphan_commit(self.root / "repo")
        self.runtime = compose_trusted_runtime()
        self.janitor = WorkspaceJanitor(self.root / "runs", self.runtime.workspace, repository=self.root / "repo")
        self.run = self.janitor.run_directory(HANDLE)

    def report(self, status="checks_passed", head=None):
        self.run.mkdir(mode=0o700, parents=True)
        (self.run / "workspace").mkdir(mode=0o700)
        (self.run / "result.json").write_text(json.dumps({
            "status": status, "input_head_sha": self.head, "result_head_sha": self.orphan if head is None else head,
        }))

    def test_anchors_the_result_commit_before_the_directory_is_removed(self):
        self.report()
        self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0), WorkspaceReleaseOutcome("released"))
        self.assertFalse(self.run.exists())
        self.assertEqual(git(self.root / "repo", "rev-parse", "--verify", REF), self.orphan)
        # The ref is not a branch: no client lists it, no push sends it, no merge targets it.
        heads = git(self.root / "repo", "for-each-ref", "--format=%(objectname) %(refname)", "refs/heads")
        self.assertEqual((len(heads.splitlines()), REF in heads), (1, False))
        self.assertEqual(git(self.root / "repo", "for-each-ref", "--format=%(objectname) %(refname)",
                             "refs/getzilla-factory"), f"{self.orphan} {REF}")
        git_strict(self.root / "repo", "gc", "-q", "--prune=now")
        self.assertEqual(git(self.root / "repo", "cat-file", "-t", self.orphan), "commit")

    def test_keeps_a_directory_whose_result_commit_has_no_ref_and_can_get_none(self):
        self.report(head="9" * 40)
        with self.assertRaisesRegex(WorkspaceError, "^workspace_result_unanchored$"):
            self.janitor.release(HANDLE, timeout_seconds=5.0)
        self.assertTrue(self.run.exists())
        shutil.rmtree(self.run)
        self.report()
        with self.assertRaisesRegex(WorkspaceError, "^workspace_result_unanchored$"):
            WorkspaceJanitor(self.root / "runs", self.runtime.workspace).release(HANDLE, timeout_seconds=5.0)
        self.assertTrue(self.run.exists())
        self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")
        # With a repository, the same directory is anchored and then removed.
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0), WorkspaceReleaseOutcome("released"))
        self.assertEqual(git(self.root / "repo", "rev-parse", "--verify", REF), self.orphan)

    def test_removes_a_run_without_a_passed_result_and_leaves_no_ref(self):
        for status in ("checks_failed", "writer_failed", "scope_violation"):
            with self.subTest(status=status):
                self.report(status=status)
                self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0),
                                 WorkspaceReleaseOutcome("released"))
                self.assertFalse(self.run.exists())
                self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")

    def test_removes_a_directory_without_a_report_and_forgets_a_workspace_of_a_former_process(self):
        self.run.mkdir(mode=0o700, parents=True)
        (self.run / "workspace").mkdir(mode=0o700)
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0), WorkspaceReleaseOutcome("released"))
        self.assertFalse(self.run.exists())
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0),
                         WorkspaceReleaseOutcome("already_absent"))

    def test_removes_a_registered_git_worktree_through_git_and_refuses_a_replaced_directory(self):
        self.run.mkdir(parents=True, mode=0o700)
        git_strict(self.root / "repo", "worktree", "add", "-q", "--detach", str(self.run / "workspace"), self.head)
        (self.run / "result.json").write_text(json.dumps({"status": "checks_failed"}))
        # Git creates the worktree with the mode of the umask; the launcher makes it private.
        self.assertEqual(private_workspace(self.run / "workspace"), self.run / "workspace")
        self.runtime.workspace.register(
            HANDLE, Mock(allowed_paths=("factory",), allowed_operations=(), environment_names=(),
                         network_destinations=()),
            self.run / "workspace")
        calls = []
        original = launcher._git

        def recording(repository, *arguments, **keywords):
            calls.append((arguments, keywords))
            return original(repository, *arguments, **keywords)

        with patch("getzilla_factory.launcher._git", recording):
            self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0), WorkspaceReleaseOutcome("released"))
        self.assertFalse(self.run.exists())
        self.assertEqual(git(self.root / "repo", "worktree", "list", "--porcelain").count("worktree "), 1)
        # The one Git call of the release goes through the guarded call: no hook, no fsmonitor, a clean
        # environment, and the time that the release has left.
        self.assertEqual(calls, [(("worktree", "remove", "--force", str(self.run / "workspace")),
                                  {"timeout": mock.ANY})])
        self.assertLessEqual(calls[0][1]["timeout"], 5.0)
        self.assertEqual(self.runtime.workspace.release(HANDLE, timeout_seconds=5.0),
                         WorkspaceReleaseOutcome("already_absent"))
        other = WorkspaceHandle(TASK, str(uuid4()), "other")
        self.janitor.run_directory(other).mkdir(parents=True)
        self.run.symlink_to(self.root)
        with self.assertRaisesRegex(WorkspaceError, "^workspace_root_changed$"):
            self.janitor.release(HANDLE, timeout_seconds=5.0)
        self.assertTrue((self.root / "repo").exists())
        self.assertTrue(self.janitor.run_directory(other).exists())

    def test_timeout_and_result_identity_are_bounded(self):
        for timeout in (0, 30, True, "5"):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(WorkspaceError, "^workspace_release_timeout$"):
                self.janitor.release(HANDLE, timeout_seconds=timeout)
        for name in ("../escape", "a b", "", "/etc"):
            with self.subTest(name=name), self.assertRaisesRegex(WorkspaceError, "^workspace_result_identity_invalid$"):
                result_ref(name, RUN)
        for head in ("9" * 39, "g" + "9" * 39, 9, None):
            with self.subTest(head=head), self.assertRaisesRegex(WorkspaceError, "^workspace_result_invalid$"):
                anchor_result(self.root / "repo", TASK, RUN, head)
        with self.assertRaisesRegex(WorkspaceError, "^workspace_result_unanchored$"):
            anchor_result(self.root / "repo", TASK, RUN, "e" * 40)

    def test_refuses_a_result_report_that_cannot_be_read(self):
        self.run.mkdir(mode=0o700, parents=True)
        (self.run / "result.json").write_text("{not json")
        with self.assertRaisesRegex(WorkspaceError, "^workspace_result_unreadable$"):
            self.janitor.release(HANDLE, timeout_seconds=5.0)
        self.assertTrue(self.run.exists())

    def test_a_stopped_run_is_quarantined_with_its_worktree_and_a_reason_record(self):
        self.run.mkdir(mode=0o700, parents=True)
        (self.run / "workspace").mkdir(mode=0o700)
        (self.run / "result.json").write_text(json.dumps(
            {"status": "stopped", "stop_reason": "lease_lost"}))
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0),
                         WorkspaceReleaseOutcome("quarantined"))
        destination = self.root / "runs" / "quarantine" / self.run.name
        info = destination.lstat()
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertFalse(self.run.exists())
        # The worktree of the stopped run is kept verbatim: nothing prunes or rewrites it here.
        self.assertTrue((destination / "workspace").is_dir())
        self.assertTrue((destination / "result.json").is_file())
        record = json.loads((destination / "quarantine.json").read_text())
        self.assertEqual((record["reason"], record["task_id"], record["run_id"]),
                         ("lease_lost", TASK, RUN))
        # A repeated release finds nothing: the quarantined run is never touched twice.
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0),
                         WorkspaceReleaseOutcome("already_absent"))

    def test_an_ordinary_failed_run_is_removed_and_no_quarantine_is_created(self):
        self.report(status="writer_failed")
        self.assertEqual(self.janitor.release(HANDLE, timeout_seconds=5.0),
                         WorkspaceReleaseOutcome("released"))
        self.assertFalse(self.run.exists())
        self.assertFalse((self.root / "runs" / "quarantine").exists())

    def test_a_quarantine_conflict_keeps_the_run_directory(self):
        self.run.mkdir(mode=0o700, parents=True)
        (self.run / "result.json").write_text(json.dumps(
            {"status": "stopped", "stop_reason": "cancelled"}))
        quarantine = self.root / "runs" / "quarantine"
        quarantine.mkdir(mode=0o700)
        destination = quarantine / self.run.name
        destination.mkdir(mode=0o700)
        (destination / "kept").write_text("earlier quarantine")
        with self.assertRaisesRegex(WorkspaceError, "^workspace_quarantine_conflict$"):
            self.janitor.release(HANDLE, timeout_seconds=5.0)
        self.assertTrue(self.run.exists())
        self.assertTrue((destination / "kept").is_file())


class FakeWriter:
    """Writes the files of a finished run where ``LocalWriter`` puts them, without a child process."""

    status = "checks_passed"
    commit = None
    failure_detail = None

    def __init__(self, repository, runtime, command, checks, confine=None):
        # The launcher passes the confinement of the real writer; this fake starts no process.
        self.confine = confine
        self.runtime = Path(runtime)

    def run(self, packet, prompt, stop=None, parent_results=()):
        # The fake starts no process, so an outside stop request cannot reach it.
        source = packet.authority.exact_head_sha
        head = self.commit if self.status == "checks_passed" and self.commit else source
        run = self.runtime / hashlib.sha256((packet.task_id + "\0" + packet.run_id).encode()).hexdigest()
        run.mkdir(mode=0o700, parents=True, exist_ok=True)
        (run / "workspace").mkdir(mode=0o700)
        (run / "change.patch").write_bytes(b"diff --git a/x b/x\n")
        (run / "result.json").write_text(json.dumps({
            "status": self.status, "input_head_sha": source, "result_head_sha": head,
        }))
        info = run.lstat()
        arguments = (self.status, packet.packet_digest, source, head, run / "change.patch",
                     run / "result.json", run / "workspace", (info.st_dev, info.st_ino))
        if self.failure_detail is not None:
            return LocalWriterResult(*arguments, failure_detail=self.failure_detail)
        return LocalWriterResult(*arguments)


class WorkerActorTests(TemporaryRoot):
    """The worker is found by its token, as the server finds any actor."""

    def actor(self):
        from getzilla_factory.launcher import _worker_actor
        from getzilla_factory.settings import FactorySettings

        token = uuid4().hex + uuid4().hex
        for name, value in (("one", token), ("two", uuid4().hex + uuid4().hex)):
            path = self.root / (name + ".token")
            path.write_text(value + "\n", encoding="utf-8")
            path.chmod(0o600)
        actors = self.root / "actors.json"
        actors.write_text(json.dumps({"actors": [
            {"actor_id": "claw-worker", "kind": "worker", "scopes": ["task:claim"],
             "repositories": ["owner/repository"], "token_file": str(self.root / "one.token")},
            {"actor_id": "claw-other", "kind": "worker", "scopes": ["task:claim"],
             "repositories": ["owner/repository"], "token_file": str(self.root / "two.token")},
        ]}), encoding="utf-8")
        actors.chmod(0o600)
        settings = FactorySettings(database_url="postgresql://unused", socket_path=self.root / "control.sock",
                                   actors_file=actors, worker_id="claw-worker")
        with patch.dict(os.environ, {"FACTORY_WORKER_TOKEN_FILE": str(self.root / "one.token")}):
            return _worker_actor(settings)

    def test_the_token_of_the_worker_names_the_worker(self):
        _, worker, token_file, token = self.actor()
        self.assertEqual(worker.actor_id, "claw-worker")
        self.assertEqual(token_file, self.root / "one.token")
        self.assertEqual(len(token), 64)

    def test_the_token_of_another_actor_is_refused(self):
        from getzilla_factory.launcher import _worker_actor
        from getzilla_factory.settings import FactorySettings

        self.actor()
        settings = FactorySettings(database_url="postgresql://unused", socket_path=self.root / "control.sock",
                                   actors_file=self.root / "actors.json", worker_id="claw-worker")
        with patch.dict(os.environ, {"FACTORY_WORKER_TOKEN_FILE": str(self.root / "two.token")}):
            with self.assertRaisesRegex(LauncherError, "worker_token_mismatch"):
                _worker_actor(settings)


class RenewalIntervalTests(TemporaryRoot):
    """The interval follows the lease that the store returns, not the configured claim time."""

    def test_the_interval_is_one_third_of_the_returned_lease(self):
        from datetime import datetime, timedelta, timezone
        from getzilla_factory.launcher import renewal_seconds

        now = datetime.now(timezone.utc)
        self.assertAlmostEqual(renewal_seconds(replace(LEASE, expires_at=now + timedelta(seconds=30)), 100.0),
                               10.0, places=4)
        self.assertEqual(renewal_seconds(replace(LEASE, expires_at=now + timedelta(seconds=2)), 100.0), 1.0)

    def test_an_expired_or_missing_lease_keeps_the_configured_interval(self):
        from datetime import datetime, timedelta, timezone
        from getzilla_factory.launcher import renewal_seconds

        now = datetime.now(timezone.utc)
        self.assertEqual(renewal_seconds(replace(LEASE, expires_at=now - timedelta(seconds=1)), 100.0), 100.0)
        self.assertEqual(renewal_seconds(None, 100.0), 100.0)


class PulseStopTests(unittest.TestCase):
    """A failed renewal stops the writer through the stop request and ends the dispatch with its error."""

    def test_a_failed_renewal_requests_the_lease_lost_stop_and_reraises_its_error(self):
        import threading
        from getzilla_factory.launcher import RENEWAL_STOP_SECONDS, _Pulse
        from getzilla_factory.local_writer import WriterStop

        stop = WriterStop()
        pulse = _Pulse(Mock(side_effect=ConnectionError("lease lost")), 0.01, stop=stop)
        entered = threading.Event()

        def wait_for_the_stop():
            deadline = time.monotonic() + 30
            while not stop.triggered and time.monotonic() < deadline:
                time.sleep(0.01)
            entered.set()

        watcher = threading.Thread(target=wait_for_the_stop)
        watcher.start()
        with self.assertRaises(ConnectionError):
            # The error of the renewal is raised when the context ends, after the writer stopped.
            with pulse:
                entered.wait(30)
        watcher.join(RENEWAL_STOP_SECONDS)
        self.assertEqual(stop.reason, "lease_lost")
        self.assertIsNone(pulse.lease)


class IdleNoticeTests(unittest.TestCase):
    """A worker that waits writes the reason to the journal."""

    def process(self, reason, cycles=2):
        from contextlib import redirect_stderr
        from datetime import datetime, timezone
        from io import StringIO
        from threading import Event
        from getzilla_factory.worker import WorkerProcess, WorkerStep

        now = datetime.now(timezone.utc)
        event = Event()
        calls = []
        process = WorkerProcess(worker=Mock(), recovery=Mock(), dispatch=Mock())
        process.worker.clock.return_value = now

        def cycle(stop_event):
            calls.append(1)
            if len(calls) == cycles:
                stop_event.set()
            return (WorkerStep(transition="idle", reason=reason, next_due_at=now),)  # no real wait between the cycles of the test
        process.cycle = cycle
        output = StringIO()
        with redirect_stderr(output):
            process.run(event)
        return output.getvalue()

    def test_a_rejected_graph_boundary_is_written_at_once(self):
        text = self.process("native-runtime-unavailable")
        self.assertIn("factory worker: no work: native-runtime-unavailable", text)
        self.assertEqual(text.count("no work"), 1)

    def test_an_ordinary_empty_queue_is_written_too(self):
        self.assertIn("factory worker: no work: no-ready-task", self.process(None))


class DispatchFixture(TemporaryRoot):
    def setUp(self):
        super().setUp()
        init_repository(self.root / "repo")
        self.orphan = orphan_commit(self.root / "repo")
        self.profile = load_worker_profile(write_profile(self.root, profile_data(self.root)))
        self.runtime = compose_trusted_runtime()
        self.janitor = WorkspaceJanitor(self.profile.runtime_root, self.runtime.workspace,
                                        repository=self.profile.repository_root)
        self.service = Mock()
        self.service.execution_attempt = Mock(return_value=ATTEMPT)
        # A task without a bound node holds no parent results; the real derivation is a store read.
        self.service.execution_parent_results = lambda *arguments, **keywords: ()
        self.admit = Mock()
        self.renew = Mock(return_value=LEASE)
        writer = patch("getzilla_factory.launcher.LocalWriter", FakeWriter)
        writer.start()
        self.addCleanup(writer.stop)

    def dispatch(self, **changes):
        options = dict(service=self.service, actor=ACTOR, profile=self.profile, runtime=self.runtime,
                       admit=self.admit, pulse_seconds=60, janitor=self.janitor)
        options.update(changes)
        return LocalWriterDispatch(**options)

class WriterStopTests(TemporaryRoot):
    """A run that an outside stop ended keeps its worktree: the janitor moves it to quarantine."""

    def setUp(self):
        super().setUp()
        self.head = init_repository(self.root / "repo")
        writer_script = (
            "import os, time\nfrom pathlib import Path\n"
            f"Path({str(self.root / 'leader.pid')!r}).write_text(str(os.getpid()))\n"
            "time.sleep(5)\n"
        )
        profile = profile_data(self.root, writer=[sys.executable, "-c", writer_script],
                               checks=[[sys.executable, "-c", "pass"]])
        self.profile = load_worker_profile(write_profile(self.root, profile))
        self.runtime = compose_trusted_runtime()
        self.janitor = WorkspaceJanitor(self.profile.runtime_root, self.runtime.workspace,
                                        repository=self.profile.repository_root)
        self.service = Mock()
        self.service.execution_parent_results = lambda *arguments, **keywords: ()
        self.admit = Mock()
        authority = {**valid_packet()["authority"], "exact_head_sha": self.head}
        self.packet = TaskPacketV1.from_dict({**valid_packet(), "task_id": TASK, "run_id": RUN,
                                              "authority": authority})
        self.addCleanup(self._kill_leftovers)

    def _kill_leftovers(self):
        import signal
        pid_file = self.root / "leader.pid"
        if not pid_file.is_file():
            return
        try:
            os.killpg(int(pid_file.read_text()), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, ValueError):
            pass

    def dispatch(self, **changes):
        options = dict(service=self.service, actor=ACTOR, profile=self.profile, runtime=self.runtime,
                       admit=self.admit, pulse_seconds=60, janitor=self.janitor)
        options.update(changes)
        return LocalWriterDispatch(**options)

    def assert_quarantined(self, reason):
        destination = self.profile.runtime_root / "quarantine" / self.janitor.run_directory(HANDLE).name
        info = destination.lstat()
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertFalse(self.janitor.run_directory(HANDLE).exists())
        report = json.loads((destination / "result.json").read_text())
        self.assertEqual(report["status"], "stopped")
        self.assertEqual(report["stop_reason"], reason)
        record = json.loads((destination / "quarantine.json").read_text())
        self.assertEqual((record["reason"], record["task_id"], record["run_id"]), (reason, TASK, RUN))
        # The worktree of the stopped run is inside the quarantine, not pruned from the repository.
        self.assertTrue((destination / "workspace").is_dir())
        self.admit.assert_not_called()
        self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")

    def test_a_lost_lease_stops_the_writer_and_quarantines_the_worktree(self):
        renew = Mock(side_effect=[LEASE, ConnectionError("lease lost")])
        # The first pulse renewal fires after the writer process is up: the stop reaches a live group.
        dispatch = self.dispatch(pulse_seconds=2.0)
        dispatch(EXECUTION, self.packet, renew)
        self.assertTrue(dispatch.last_error.startswith("ConnectionError"), dispatch.last_error)
        self.assert_quarantined("lease_lost")
        # The stopped writer leader is reaped: it did not survive the failed renewal.
        leader = int((self.root / "leader.pid").read_text())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and Path(f"/proc/{leader}").exists():
            time.sleep(0.02)
        self.assertFalse(Path(f"/proc/{leader}").exists())

    def test_a_worker_stop_event_cancels_the_run_and_quarantines_the_worktree(self):
        import threading
        stop_event = threading.Event()
        # The worker is asked to stop while the writer process is up, not before its launch.
        timer = threading.Timer(1.0, stop_event.set)
        timer.start()
        dispatch = self.dispatch()
        dispatch(EXECUTION, self.packet, Mock(return_value=LEASE), stop_event)
        self.assertEqual(dispatch.last_error, "LauncherError: writer_stopped_cancelled")
        self.assert_quarantined("cancelled")
        timer.join()


REPORT = (
    "import json, os\n"
    "fds = {}\n"
    "for name in sorted(os.listdir('/proc/self/fd')):\n"
    "    try:\n"
    "        fds[name] = os.readlink('/proc/self/fd/' + name)\n"
    "    except OSError:\n"
    "        pass\n"
    "json.dump({'environment': dict(os.environ), 'cwd': os.getcwd(), 'fds': fds,\n"
    "           'cmdline': open('/proc/self/cmdline', 'rb').read().decode().replace('\\0', ' ')},\n"
    "          open('factory/src/report.json', 'w'))\n"
)
TOKEN_VALUE = "worker-token-value-0123456789"


class WriterIsolationTests(TemporaryRoot):
    """The writer process gets a clean environment, three descriptors and no path to the control socket."""

    def setUp(self):
        super().setUp()
        self.head = init_repository(self.root / "repo")
        (self.root / "control").mkdir(mode=0o700)
        self.socket_path = self.root / "control" / "control.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.socket_path))
        self.addCleanup(listener.close)
        self.token = self.root / "secrets" / "worker.token"
        self.token.parent.mkdir(mode=0o700)
        self.token.write_text(TOKEN_VALUE + "\n", encoding="utf-8")
        self.token.chmod(0o600)

    def test_the_writer_process_holds_no_token_no_socket_path_and_no_inherited_descriptor(self):
        packet = TaskPacketV1.from_dict({**valid_packet(), "task_id": TASK, "run_id": RUN, "authority": {
            **valid_packet()["authority"], "exact_head_sha": self.head}})
        private = {"FACTORY_WORKER_TOKEN_FILE": str(self.token), "FACTORY_SOCKET_PATH": str(self.socket_path),
                   "FACTORY_WORKER_TOKEN": TOKEN_VALUE, "FACTORY_DATABASE_URL": "postgresql://secret@db/factory",
                   "LC_ALL": "C.UTF-8", "TZ": "UTC"}
        with patch.dict(os.environ, private):
            result = LocalWriter(self.root / "repo", self.root / "runs", (sys.executable, "-c", REPORT),
                                 ((sys.executable, "-c", "pass"),)).run(packet, PROMPT)
        self.assertEqual(result.status, "checks_passed")
        report = json.loads((result.workspace / "factory" / "src" / "report.json").read_text(encoding="utf-8"))
        environment = report["environment"]
        # The worker process held every private entry; the writer holds none of them.
        self.assertLessEqual({"PATH", "HOME", "PYTHONDONTWRITEBYTECODE", "GIT_TERMINAL_PROMPT"}, set(environment))
        self.assertLessEqual(set(environment), {"PATH", "LANG", "LC_ALL", "TZ", "HOME", "PYTHONDONTWRITEBYTECODE",
                                                "GIT_TERMINAL_PROMPT"})
        self.assertFalse(any(name.startswith("FACTORY") or "TOKEN" in name.upper() for name in environment))
        self.assertNotIn(TOKEN_VALUE, environment.values())
        self.assertEqual(set(report["fds"]), {"0", "1", "2"})
        self.assertFalse(any(target.startswith("socket:") for target in report["fds"].values()))
        text = json.dumps(report)
        for private_path in (self.socket_path, self.socket_path.parent, self.token, self.token.parent):
            self.assertNotIn(str(private_path), text)
        self.assertEqual(Path(environment["HOME"]), result.workspace.parent / "home")
        # The directories that the writer is given hold neither the socket nor the token.
        for given in (Path(report["cwd"]), Path(environment["HOME"])):
            for private_path in (self.socket_path, self.token):
                self.assertNotIn(given, private_path.parents)
                self.assertNotIn(private_path, given.parents)


class UnitTemplateTests(unittest.TestCase):
    """The server listens on the control socket, the worker only connects to it."""

    def test_only_the_server_unit_owns_the_socket_directory(self):
        runtime = Path(launcher.__file__).resolve().parents[2] / "runtime"
        server = (runtime / "getzilla-factory.service.in").read_text(encoding="utf-8")
        worker = (runtime / "getzilla-factory-worker.service.in").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectory=getzilla-factory\n", server)
        self.assertNotIn("RuntimeDirectory=", worker)
        self.assertIn("getzilla_factory.server", server)
        self.assertIn("run-worker", worker)
        # Without the package of the release tree the worker can not read the graph and stays idle.
        self.assertIn("Environment=PYTHONPATH=/opt/getzilla-factory/current/repository/.getzilla\n", worker)
        self.assertIn("After=network.target getzilla-factory.service\n", worker)
        self.assertIn("Wants=getzilla-factory.service\n", worker)
        for unit in (server, worker):
            self.assertIn("ProtectHome=true", unit)
            self.assertIn("IPAddressDeny=any", unit)
            self.assertNotIn("/home/", unit.replace("outside /home", ""))

    def test_the_model_proxy_unit_owns_its_socket_directory(self):
        runtime = Path(launcher.__file__).resolve().parents[2] / "runtime"
        proxy = (runtime / "getzilla-factory-model-proxy.service.in").read_text(encoding="utf-8")
        worker = (runtime / "getzilla-factory-worker.service.in").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectory=getzilla-factory-model-proxy\n", proxy)
        self.assertIn("RuntimeDirectoryPreserve=yes\n", proxy)
        self.assertIn("RuntimeDirectoryMode=0700", proxy)
        self.assertIn("getzilla_factory.model_proxy", proxy)
        self.assertIn("ProtectHome=true", proxy)
        # The proxy refuses to start without an allow list: the template carries a sample rule,
        # the operator replaces it with the endpoints of the profile.
        self.assertIn("--allow 'POST /chat/completions'", proxy)
        # The isolated worker runs bwrap, and bwrap needs NETLINK_ROUTE to set up its sandbox:
        # without AF_NETLINK the worker unit cannot start any confined writer.
        self.assertIn("AF_NETLINK", worker)
        self.assertNotIn("RuntimeDirectory=", worker)


class FakeConfine:
    """A test boundary without a prefix, like the NoConfine of the T06 contract."""

    identity = "fake-confine/v1"

    def command(self, spec):
        return ()


def model_worker_profile_data(root, **changes):
    """The profile of a model provider: the fixture provider is not the local writer."""
    data = profile_data(root)
    data["selection"]["provider"] = selection()["provider"]
    data["writer"] = None
    data["model"] = {
        "client_id": "probe-cli",
        "client_version": "1.2.3",
        "model_id": "probe-model",
        "client_command": ["/usr/bin/probe-cli", "--socket", "{model_proxy_socket}"],
        "proxy_socket": str(root / "model-proxy" / "model.sock"),
        "sandbox_ro_paths": [],
        "price_table": {
            "schema_version": 1,
            "input_usd_micros_per_million": 4_000_000,
            "output_usd_micros_per_million": 16_000_000,
            "reasoning_usd_micros_per_million": 8_000_000,
            "cached_input_usd_micros_per_million": 400_000,
            "cache_write_usd_micros_per_million": 1_000_000,
        },
    }
    data.update(changes)
    return data


class ModelProfileTests(TemporaryRoot):
    def test_the_profile_of_a_model_provider_is_loaded_with_its_identity(self):
        profile = load_worker_profile(write_profile(self.root, model_worker_profile_data(self.root)))
        self.assertEqual((profile.model.client_id, profile.model.client_version, profile.model.model_id),
                         ("probe-cli", "1.2.3", "probe-model"))
        self.assertEqual(profile.model.proxy_socket, self.root / "model-proxy" / "model.sock")
        self.assertEqual(profile.writer, ())

    def test_a_model_provider_requires_its_model_section(self):
        with self.assertRaisesRegex(LauncherError, "^model_profile_required$"):
            load_worker_profile(write_profile(self.root, model_worker_profile_data(self.root, model=None)))

    def test_a_model_section_contradicts_the_no_model_writer(self):
        data = profile_data(self.root)
        data["model"] = model_worker_profile_data(self.root)["model"]
        with self.assertRaisesRegex(LauncherError, "^model_profile_unexpected$"):
            load_worker_profile(write_profile(self.root, data))

    def test_a_model_provider_names_no_writer_command(self):
        data = model_worker_profile_data(self.root, writer=[sys.executable, "-c", "pass"])
        with self.assertRaisesRegex(LauncherError, "^writer_command_forbidden$"):
            load_worker_profile(write_profile(self.root, data))

    def test_a_broken_model_section_is_refused(self):
        for change in ({"unknown": 1}, {"client_id": ""}, {"client_command": "not-a-list"},
                       {"proxy_socket": "relative/model.sock"}):
            data = model_worker_profile_data(self.root)
            data["model"].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(
                    LauncherError, "^worker_model_profile_invalid$"):
                load_worker_profile(write_profile(self.root, data))


class WriterPortTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        # The local writer resolves its repository: the composition proves that it exists.
        (self.root / "repo").mkdir()

    def test_the_default_port_is_the_local_writer_without_a_model(self):
        profile = load_worker_profile(write_profile(self.root, profile_data(self.root)))
        self.assertIsInstance(launcher.default_writer_port(profile, None), LocalWriter)

    def test_the_default_port_refuses_a_model_provider_without_a_boundary(self):
        profile = load_worker_profile(write_profile(self.root, model_worker_profile_data(self.root)))
        with self.assertRaisesRegex(LauncherError, "^model_writer_requires_boundary$"):
            launcher.default_writer_port(profile, None)

    def test_a_second_worker_on_the_same_proxy_refuses_at_composition(self):
        # The lock of the proxy is held for the lifetime of the worker: two workers on one proxy
        # would mix the usage facts of their runs in one window.
        profile = load_worker_profile(write_profile(self.root, model_worker_profile_data(self.root)))
        directory = self.root / "model-proxy"
        directory.mkdir(mode=0o700)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(profile.model.proxy_socket))
        listener.close()
        # A started proxy also creates its lock file (0600) beside the socket.
        lock = profile.model.proxy_socket.parent / (profile.model.proxy_socket.name + ".lock")
        lock.write_bytes(b"")
        lock.chmod(0o600)
        held = launcher.default_writer_port(profile, FakeConfine())
        self.assertIsNotNone(held)
        with self.assertRaisesRegex(LauncherError, "^model_proxy_in_use$"):
            launcher.default_writer_port(profile, FakeConfine())


class DispatchPortTests(DispatchFixture, unittest.TestCase):
    """The dispatch calls the port, and a model provider never reaches a zero usage record."""
    def test_a_passed_run_is_admitted_completed_finalized_and_released(self):
        dispatch = self.dispatch()
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        ((lease, envelope), _), = self.admit.call_args_list
        # The store binds the envelope to the lease: its packet digest and its open attempt.
        self.assertEqual((lease, envelope.packet_digest, envelope.attempt_id),
                         (LEASE, LEASE.packet_digest, ATTEMPT))
        self.assertEqual(json.loads(envelope.sanitized_payload)["packet_digest"], PACKET.packet_digest)
        self.service.execution_attempt.assert_called_once_with(EXECUTION, actor=ACTOR)
        self.assertEqual((lease, envelope.outcome, envelope.reason_code, envelope.policy_version,
                          envelope.repository_id, envelope.task_id, envelope.run_id, envelope.fence,
                          envelope.packet_digest),
                         (LEASE, "allow", "checks_passed", "factory-worker-test/v1", "owner/repository",
                          TASK, RUN, LEASE.fence, LEASE.packet_digest))
        self.assertEqual(len(envelope.attempt_id), 36)
        running, attempt, usage, fact, collecting, proposal, finalization = self.service.method_calls
        correlation = proposal[2]["correlation_id"]
        self.assertEqual([item[0] for item in self.service.method_calls], [
            "advance_execution", "execution_attempt", "commit_execution_proposal", "observe_usage",
            "advance_execution", "commit_execution_proposal", "finalize_execution"])
        for position, stage in ((running, ExecutionStage.RUNNING), (collecting, ExecutionStage.COLLECTING)):
            self.assertEqual((position[1][0], position[2]["stage"], position[2]["actor"],
                             position[2]["correlation_id"]),
                             (LEASE, stage, ACTOR, correlation))
            self.assertEqual(position[2]["packet_digest"], PACKET.packet_digest)
        self.assertEqual(attempt, call.execution_attempt(EXECUTION, actor=ACTOR))
        # The local writer calls no model: zero rates, zero cost, zero tokens; the output is the patch.
        self.assertEqual(usage, call.commit_execution_proposal(
            LEASE, packet_digest=PACKET.packet_digest, sequence=1, event_type="usage.reported",
            payload={"provider_call_id": "local-writer:" + envelope.attempt_id,
                     "price_table_digest": price_table_digest(PriceTableV1(1, 0, 0, 0, 0, 0)),
                     "input_tokens": 0, "output_tokens": 0, "reasoning_tokens": 0, "cost_usd_micros": 0,
                     "output_bytes": 19},
            actor=ACTOR, idempotency_key=canonical_digest({"command": correlation, "phase": "usage"}),
            correlation_id=correlation))
        self.assertEqual(fact, call.observe_usage(
            LEASE, provider_call_id="local-writer:" + envelope.attempt_id,
            price_table_digest=price_table_digest(PriceTableV1(1, 0, 0, 0, 0, 0)),
            cost_usd_micros=0, token_units=0, output_bytes=19, actor=ACTOR,
            idempotency_key=canonical_digest({"command": correlation, "phase": "usage_fact"}),
            correlation_id=correlation))
        self.assertEqual(proposal[0], "commit_execution_proposal")
        self.assertEqual(proposal[2], dict(
            packet_digest=PACKET.packet_digest, sequence=2, event_type="run.completed",
            payload={"summary": "local writer checks passed"}, actor=ACTOR,
            idempotency_key=canonical_digest({"command": correlation, "phase": "proposal"}),
            correlation_id=correlation))
        self.assertEqual(finalization[0], "finalize_execution")
        self.assertEqual(finalization[2], dict(
            packet_digest=PACKET.packet_digest, actor=ACTOR,
            idempotency_key=canonical_digest({"command": correlation, "phase": "finalize"}),
            correlation_id=correlation))
        self.assertEqual(self.renew.call_count, 4)
        self.assertEqual((dispatch.outcome.status, dispatch.outcome.result_head_sha, dispatch.outcome.anchored_ref),
                         ("completed", PACKET.authority.exact_head_sha, None))
        self.assertFalse(self.janitor.run_directory(HANDLE).exists())

    def test_the_result_commit_is_anchored_by_a_ref_before_the_result_is_offered(self):
        with patch.object(FakeWriter, "commit", self.orphan):
            dispatch = self.dispatch()

            def admit(lease, envelope):
                # The admission is the first step that can fail after the run: the ref exists before it.
                self.assertEqual(git(self.root / "repo", "rev-parse", "--verify", REF), self.orphan)

            dispatch.admit = admit
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        self.assertEqual((dispatch.outcome.anchored_ref, dispatch.outcome.result_head_sha), (REF, self.orphan))
        self.assertFalse(self.janitor.run_directory(HANDLE).exists())
        # The directory is gone and Git has pruned: the result commit still exists.
        git_strict(self.root / "repo", "gc", "-q", "--prune=now")
        self.assertEqual(git(self.root / "repo", "cat-file", "-t", self.orphan), "commit")

    def test_a_run_with_a_commit_that_cannot_be_anchored_keeps_its_directory(self):
        with patch.object(FakeWriter, "commit", "f" * 40):
            dispatch = self.dispatch()
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "WorkspaceError: workspace_result_unanchored")
        self.assertEqual(self.admit.call_args_list, [])
        self.assertTrue(self.janitor.run_directory(HANDLE).exists())

    def test_a_failed_check_is_reported_rejected_and_ends_the_run_as_failed(self):
        with patch.object(FakeWriter, "status", "checks_failed"), patch.object(FakeWriter, "commit", self.orphan):
            dispatch = self.dispatch()
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        envelope = self.admit.call_args[0][1]
        self.assertEqual((envelope.outcome, envelope.reason_code, envelope.completeness),
                         ("rejected", "checks_failed", "missing"))
        self.assertEqual(self.service.method_calls[5][2]["event_type"], "run.failed")
        self.assertEqual(self.service.method_calls[5][2]["payload"],
                         {"failure_class": "validation", "diagnostic": "local writer result checks_failed"})
        self.assertEqual((dispatch.outcome.status, dispatch.outcome.anchored_ref), ("rejected", None))
        self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")
        self.assertFalse(self.janitor.run_directory(HANDLE).exists())

    def test_a_failed_check_writes_the_exact_error_to_the_journal_and_to_the_run_report(self):
        detail = "check 0 (check.py) returned 3; output:\ncheck failed: answer != 42"
        from contextlib import redirect_stderr
        from io import StringIO

        with patch.object(FakeWriter, "status", "checks_failed"), \
                patch.object(FakeWriter, "failure_detail", detail):
            dispatch = self.dispatch()
            journal = StringIO()
            with redirect_stderr(journal):
                dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        envelope = self.admit.call_args[0][1]
        self.assertEqual((envelope.outcome, envelope.reason_code), ("rejected", "checks_failed"))
        # The exact command, the return code and the output of the check reach the journal and the
        # diagnostic of the run report, bounded once by the writer.
        self.assertIn(f"failed checks: {detail}", journal.getvalue())
        payload = self.service.method_calls[5][2]["payload"]
        self.assertEqual(payload["failure_class"], "validation")
        self.assertEqual(payload["diagnostic"], f"local writer result checks_failed: {detail}")
        self.assertLessEqual(len(payload["diagnostic"]), 2100)
        self.assertEqual((dispatch.outcome.status, dispatch.outcome.anchored_ref), ("rejected", None))

    def test_the_dispatch_verifies_the_exact_parent_result_of_the_accepted_run(self):
        parent_task, parent_run, other_run = str(uuid4()), str(uuid4()), str(uuid4())
        parents = (dict(task_id=parent_task, run_id=parent_run, fence=3, result_digest="a" * 64),)
        self.service.execution_parent_results = Mock(return_value=parents)
        repo = self.profile.repository_root
        base = git_strict(repo, "rev-parse", "HEAD")
        # The repository holds an older result of the same parent task and a preflight ref: neither
        # is the accepted run. Only the exact ref of the accepted run satisfies the dispatch.
        git_strict(repo, "update-ref", f"refs/getzilla-factory/results/{parent_task}/{other_run}", base)
        git_strict(repo, "update-ref", "refs/getzilla-factory/results/preflight-1/now", base)
        git_strict(repo, "update-ref", f"refs/getzilla-factory/results/{parent_task}/{parent_run}", self.orphan)
        seen = {}
        written = FakeWriter.run

        def recording(inner, packet, prompt, stop=None, parent_results=()):
            seen["parents"] = parent_results
            return written(inner, packet, prompt, stop, parent_results)

        with patch.object(FakeWriter, "run", recording):
            dispatch = self.dispatch()
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        # The writer holds the exact parent results of the accepted runs, nothing else.
        self.assertEqual(seen["parents"], parents)
        self.assertEqual([item[0] for item in self.service.method_calls][:2],
                         ["execution_parent_results", "advance_execution"])

    def test_a_missing_parent_result_terminates_the_run_as_an_infrastructure_failure(self):
        from getzilla_factory.models import FailureClass

        parent_task, parent_run = str(uuid4()), str(uuid4())
        parents = (dict(task_id=parent_task, run_id=parent_run, fence=1, result_digest="b" * 64),)
        self.service.execution_parent_results = Mock(return_value=parents)
        repo = self.profile.repository_root
        base = git_strict(repo, "rev-parse", "HEAD")
        # The parent task has results, but from other runs only: an older run and a preflight ref.
        git_strict(repo, "update-ref", f"refs/getzilla-factory/results/{parent_task}/other", base)
        git_strict(repo, "update-ref", f"refs/getzilla-factory/results/preflight-1/{parent_run}", base)

        def refuses_to_start(inner, packet, prompt, stop=None, parent_results=()):
            raise AssertionError("the writer must not start on an unverified parent")

        with patch.object(FakeWriter, "run", refuses_to_start):
            dispatch = self.dispatch()
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: parent_result_unavailable")
        # Variant B: the claimed run terminates at once as an infrastructure failure whose
        # diagnostic names the task and the run of the missing parent, and no stage advances.
        arguments, keywords = self.service.release.call_args
        self.assertEqual((arguments[0], keywords["outcome"]), (LEASE, FailureClass.PROVIDER_TRANSPORT_UNAVAILABLE))
        self.assertIn(f"task {parent_task} run {parent_run}", keywords["diagnostic"])
        self.assertLessEqual(len(keywords["diagnostic"]), 500)
        self.assertEqual([item[0] for item in self.service.method_calls],
                         ["execution_parent_results", "release"])
        self.assertEqual(self.admit.call_args_list, [])
        self.assertEqual(git(repo, "rev-parse", "-q", "--verify",
                             f"refs/getzilla-factory/results/{TASK}/{RUN}"), "")

    def test_a_store_refusal_of_the_parent_results_terminates_the_run(self):
        from getzilla_factory.models import FailureClass

        self.service.execution_parent_results = Mock(
            side_effect=StoreError("workflow_parent_results_unavailable"))
        dispatch = self.dispatch()
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: workflow_parent_results_unavailable")
        arguments, keywords = self.service.release.call_args
        self.assertEqual(keywords["outcome"], FailureClass.DATABASE_UNAVAILABLE)
        self.assertIn("workflow_parent_results_unavailable", keywords["diagnostic"])
        self.assertEqual([item[0] for item in self.service.method_calls],
                         ["execution_parent_results", "release"])
        self.assertEqual(self.admit.call_args_list, [])

    def test_a_refused_admission_leaves_the_run_for_recovery_and_removes_the_workspace(self):
        self.admit.side_effect = ValueError("result admission refused: 403")
        dispatch = self.dispatch()
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "ValueError: result admission refused: 403")
        self.assertEqual([item[0] for item in self.service.method_calls],
                         ["advance_execution", "execution_attempt"])
        self.assertEqual(self.service.method_calls[1], call.execution_attempt(EXECUTION, actor=ACTOR))
        self.assertFalse(self.janitor.run_directory(HANDLE).exists())
        self.assertEqual(self.runtime.workspace.release(HANDLE, timeout_seconds=5.0),
                         WorkspaceReleaseOutcome("already_absent"))

    def test_a_failed_finalization_still_removes_the_workspace(self):
        self.service.finalize_execution.side_effect = RuntimeError("database unavailable")
        dispatch = self.dispatch()
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "RuntimeError: database unavailable")
        self.assertFalse(self.janitor.run_directory(HANDLE).exists())
        self.assertFalse(hasattr(dispatch, "outcome"))

    def test_a_worker_without_the_budget_scope_is_refused_before_a_cycle(self):
        narrow = replace(ACTOR, scopes=frozenset(ACTOR.scopes - {"task:budget"}))
        with self.assertRaisesRegex(LauncherError, "^worker_budget_scope_required$"):
            self.dispatch(actor=narrow)

    def test_a_renewal_that_does_not_stop_ends_the_dispatch_before_the_result_is_offered(self):
        import threading

        entered, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)

        def renew():
            # The main thread renews directly; only the renewal of the pulse thread blocks.
            if threading.current_thread() is threading.main_thread():
                return LEASE
            entered.set()
            gate.wait(30)
            return LEASE

        written = FakeWriter.run

        def slow(inner, packet, prompt, stop=None, parent_results=()):
            time.sleep(0.3)
            return written(inner, packet, prompt, stop, parent_results)

        with patch.object(FakeWriter, "commit", self.orphan), patch.object(FakeWriter, "run", slow):
            dispatch = self.dispatch(pulse_seconds=0.05)
            with patch.object(launcher, "RENEWAL_STOP_SECONDS", 0.2):
                dispatch(EXECUTION, PACKET, renew)
        self.assertTrue(entered.wait(5))
        # A renewal never runs next to the steps of the main thread: the dispatch ends first.
        self.assertEqual(dispatch.last_error, "TimeoutError: lease renewal did not stop")
        self.assertEqual(self.admit.call_args_list, [])
        self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")

    def test_the_lease_is_renewed_while_the_writer_runs(self):
        renew = Mock(return_value=LEASE)
        written = FakeWriter.run

        def slow(inner, packet, prompt, stop=None, parent_results=()):
            time.sleep(0.4)
            return written(inner, packet, prompt, stop, parent_results)

        dispatch = self.dispatch(pulse_seconds=0.05)
        with patch.object(FakeWriter, "run", slow):
            dispatch(EXECUTION, PACKET, renew)
        self.assertIsNone(dispatch.last_error)
        self.assertGreaterEqual(renew.call_count, 3)


    """The dispatch calls the port, and a model provider never reaches a zero usage record."""

    def test_the_dispatch_runs_the_writer_behind_the_port(self):
        fake = FakeWriter(self.profile.repository_root, self.profile.runtime_root, (), ())
        fake.run = Mock(side_effect=fake.run)
        factory = Mock(return_value=fake)
        with patch("getzilla_factory.launcher.LocalWriter",
                   side_effect=AssertionError("the dispatch must call the port")):
            dispatch = self.dispatch(writer_port=factory)
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        factory.assert_called_once_with(self.profile, None)
        fake.run.assert_called_once()
        ((lease, envelope), _) = self.admit.call_args
        self.assertEqual(envelope.outcome, "allow")


class ModelUsageTests(TemporaryRoot):
    """The dispatch prices a model run from the usage journal of the proxy, never with zeros."""

    def setUp(self):
        super().setUp()
        init_repository(self.root / "repo")
        self.profile = load_worker_profile(write_profile(self.root, model_worker_profile_data(self.root)))
        directory = self.root / "model-proxy"
        directory.mkdir(mode=0o700)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(self.profile.model.proxy_socket))
        listener.close()
        # A started proxy also creates its lock file (0600) beside the socket.
        lock = self.profile.model.proxy_socket.parent / (self.profile.model.proxy_socket.name + ".lock")
        lock.write_bytes(b"")
        lock.chmod(0o600)
        self.runtime = compose_trusted_runtime()
        self.janitor = WorkspaceJanitor(self.profile.runtime_root, self.runtime.workspace,
                                        repository=self.profile.repository_root)
        self.service = Mock()
        self.service.execution_attempt = Mock(return_value=ATTEMPT)
        self.service.execution_parent_results = lambda *arguments, **keywords: ()
        self.admit = Mock()
        self.renew = Mock(return_value=LEASE)
        self.journal = usage_journal_path(self.profile.model.proxy_socket)
        self.journal.write_text('{"kind":"proxy_start"}\n', encoding="utf-8")

    def dispatch(self, *, journal_records=(), during_run=None, verify_live_proxy=False, **changes):
        # The proxy of the real run appends its usage facts while the writer of this run is its
        # only caller: the stub of the port records them at the same moment.
        journal = self.journal
        fake = FakeWriter(self.profile.repository_root, self.profile.runtime_root, (), ())

        def run(packet, prompt, stop=None, parent_results=()):
            if during_run is not None:
                during_run()
            if journal_records:
                journal.parent.mkdir(mode=0o700, exist_ok=True)
                with journal.open("a", encoding="utf-8") as stream:
                    for record in journal_records:
                        stream.write(json.dumps(record, sort_keys=True) + "\n")
            return FakeWriter.run(fake, packet, prompt, stop, parent_results=parent_results)

        fake.run = run
        port = Mock(return_value=fake)
        writer = patch("getzilla_factory.launcher.LocalWriter", FakeWriter)
        writer.start()
        self.addCleanup(writer.stop)
        if not verify_live_proxy:
            live_check = patch.object(launcher, "require_healthy_usage_journal")
            live_check.start()
            self.addCleanup(live_check.stop)
        options = dict(service=self.service, actor=ACTOR, profile=self.profile, runtime=self.runtime,
                       admit=self.admit, pulse_seconds=60, janitor=self.janitor, confine=FakeConfine(),
                       writer_port=port)
        options.update(changes)
        return LocalWriterDispatch(**options)

    @staticmethod
    def record(**usage):
        fact = {"input_tokens": 0, "output_tokens": 0, "reasoning_tokens": 0,
                "cached_input_tokens": 0, "cache_write_tokens": 0}
        fact.update(usage)
        return {"received_at": "2026-12-07T00:00:00+00:00", "method": "POST", "status": 200,
                "path": "/v1/chat/completions", "usage": fact, "complete": True}

    def usage_commits(self):
        return [item for item in self.service.method_calls
                if item[0] == "commit_execution_proposal" and item[2]["event_type"] == "usage.reported"]

    def test_the_usage_proposal_comes_from_the_journal_of_the_proxy(self):
        from getzilla_factory.pricing import UsageTokens, calculate_cost_usd_micros
        from getzilla_factory.protocol import PROTOCOL_VERSION_V2

        dispatch = self.dispatch(journal_records=[self.record(
            input_tokens=11, output_tokens=7, reasoning_tokens=3, cached_input_tokens=5)])
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        commits = self.usage_commits()
        self.assertEqual(len(commits), 1)
        payload = commits[0][2]["payload"]
        table = self.profile.model.price_table
        # The tokens are the fact of the proxy; the price table is the one of the operator profile;
        # the cost itself is derived by the store from the same table.
        self.assertEqual(payload["provider_call_id"], f"model:{ATTEMPT}")
        self.assertEqual(payload["price_table_digest"], price_table_digest(table))
        self.assertEqual(payload["price_table"], table.to_dict())
        self.assertEqual((payload["input_tokens"], payload["output_tokens"], payload["reasoning_tokens"],
                          payload["cached_input_tokens"], payload["cache_write_tokens"]), (11, 7, 3, 5, 0))
        self.assertNotIn("cost_usd_micros", payload)
        self.assertEqual(commits[0][2]["protocol_version"], PROTOCOL_VERSION_V2)
        usage_tokens = UsageTokens(11, 7, 3, 5, 0)
        expected = calculate_cost_usd_micros(usage_tokens, PriceTableV1.from_dict(table.to_dict()),
                                             price_table_digest(table))
        self.assertEqual(expected, (11 * 4_000_000 + 7 * 16_000_000 + 3 * 8_000_000
                                    + 5 * 400_000) // 1_000_000)
        self.assertGreater(expected, 0)
        # The proposal and the fact commit in one store transaction: no separate observation call.
        self.assertNotIn("observe_usage", [item[0] for item in self.service.method_calls])
        # A repeated run of the same attempt derives the same command key: the store replays it.
        dispatch(EXECUTION, PACKET, self.renew)
        commits = self.usage_commits()
        self.assertEqual(len(commits), 2)
        self.assertEqual(commits[1][2]["idempotency_key"], commits[0][2]["idempotency_key"])
        self.assertEqual(commits[1][2]["payload"]["provider_call_id"], f"model:{ATTEMPT}")

    def test_a_run_whose_model_answers_without_usage_is_refused(self):
        dispatch = self.dispatch()
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        self.assertEqual(self.admit.call_args_list, [])
        self.assertEqual(self.usage_commits(), [])
        self.assertNotIn("observe_usage", [item[0] for item in self.service.method_calls])

    def test_a_window_with_an_incomplete_record_refuses_the_run(self):
        complete = self.record(input_tokens=11, output_tokens=7)
        incomplete = self.record(output_tokens=5)
        incomplete["complete"] = False
        dispatch = self.dispatch(journal_records=[complete, incomplete])
        dispatch(EXECUTION, PACKET, self.renew)
        # An answer whose usage named no input tokens is an unknown spend: the window refuses as a
        # whole instead of recording a fabricated zero beside the known tokens.
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        self.assertEqual(self.usage_commits(), [])
        self.assertEqual(self.admit.call_args_list, [])

    def test_a_complete_answer_and_an_answer_without_usage_refuse_the_run(self):
        complete = self.record(input_tokens=11, output_tokens=7)
        unknown = {**complete, "usage": None, "complete": False}
        dispatch = self.dispatch(journal_records=[complete, unknown])
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        self.admit.assert_not_called()
        self.assertFalse(any(call[0] == "commit_execution_proposal" for call in self.service.method_calls))

    def test_a_socket_alias_shares_the_writers_trusted_journal(self):
        socket_path = self.profile.model.proxy_socket
        alias = socket_path.with_name("alias.sock")
        alias.symlink_to(socket_path.name)
        self.profile = replace(self.profile, model=replace(self.profile.model, proxy_socket=alias))
        dispatch = self.dispatch(journal_records=[self.record(input_tokens=11, output_tokens=7)])
        writer = launcher.default_writer_port(self.profile, dispatch.confine, proxy_lock=dispatch.proxy_lock)
        self.assertEqual(writer.proxy_socket, socket_path)
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        self.admit.assert_called_once()
        self.assertEqual(len(self.usage_commits()), 1)
        self.assertFalse(usage_journal_path(alias).exists())

    def start_model_proxy(self, upstream, **changes):
        socket_path = self.profile.model.proxy_socket
        socket_path.unlink()
        key_file = self.root / "proxy-fixture.key"
        key_file.write_text("model-proxy-fixture\n", encoding="utf-8")
        key_file.chmod(0o600)
        client = httpx.Client(base_url="http://upstream.invalid", transport=httpx.MockTransport(upstream))
        self.addCleanup(client.close)
        proxy = ModelProxy(socket_path=socket_path, key_file=key_file, upstream_url="http://upstream.invalid",
                           allowed=("POST /v1/chat/completions",), client=client, **changes)
        stop = threading.Event()
        thread = threading.Thread(target=proxy.serve, args=(stop,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        deadline = time.monotonic() + 5
        while not socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(socket_path.exists(), "proxy did not start")
        return socket_path

    def test_a_lost_append_after_valid_usage_never_reaches_a_proposal(self):
        calls = []

        def upstream(request):
            calls.append(request.url.path)
            return httpx.Response(200, json={"usage": {"prompt_tokens": 11, "completion_tokens": 7}})

        socket_path = self.start_model_proxy(upstream)

        real_open = os.open

        def fail_append(path, flags, *args, **kwargs):
            if path == self.journal and flags & os.O_APPEND:
                raise OSError("fixture journal write failed")
            return real_open(path, flags, *args, **kwargs)

        replies = []

        def request():
            raw = unix_request(socket_path, "/v1/chat/completions", authority="upstream.invalid")
            status, _, payload = split_response(raw)
            replies.append((status, json.loads(payload).get("error", {}).get("code")))

        def writer_ignores_failed_requests():
            request()
            with patch.object(os, "open", side_effect=fail_append):
                request()
            request()

        dispatch = self.dispatch(during_run=writer_ignores_failed_requests, verify_live_proxy=True)
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_proxy_usage_journal_failed")
        self.admit.assert_not_called()
        self.assert_usage_failure_released("model_proxy_usage_journal_failed")
        self.assertFalse(any(call[0] == "commit_execution_proposal" for call in self.service.method_calls))
        self.assertEqual(replies, [(200, None), (502, "model_proxy_usage_unrecorded"),
                                   (503, "model_proxy_usage_journal_failed")])
        self.assertEqual(calls, ["/v1/chat/completions"] * 2)

    def assert_ambiguous_upstream_refuses_the_run(self, failed_response, error_code):
        responses = iter((httpx.Response(200, json={"usage": {"prompt_tokens": 11, "completion_tokens": 7}}),
                          failed_response))
        socket_path = self.start_model_proxy(lambda request: next(responses), max_response_bytes=256)
        replies = []

        def writer_ignores_failed_response():
            for _ in range(2):
                raw = unix_request(socket_path, "/v1/chat/completions", authority="upstream.invalid")
                status, _, payload = split_response(raw)
                replies.append((status, json.loads(payload).get("error", {}).get("code")))

        dispatch = self.dispatch(during_run=writer_ignores_failed_response, verify_live_proxy=True)
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(replies, [(200, None), (502, error_code)])
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        self.admit.assert_not_called()
        self.assertFalse(any(call[0] == "commit_execution_proposal" for call in self.service.method_calls))

    def test_an_interrupted_upstream_answer_after_valid_usage_refuses_the_run(self):
        class InterruptedBody(httpx.SyncByteStream):
            def __iter__(self):
                yield b'{"usage":'
                raise httpx.ReadError("fixture interrupted after response start")

        self.assert_ambiguous_upstream_refuses_the_run(
            httpx.Response(200, stream=InterruptedBody()), "model_proxy_upstream_unavailable",
        )

    def test_an_oversized_upstream_answer_after_valid_usage_refuses_the_run(self):
        self.assert_ambiguous_upstream_refuses_the_run(
            httpx.Response(200, content=b"x" * 1024), "model_proxy_response_too_large",
        )

    def test_a_proxy_restart_marker_in_the_run_window_refuses_the_run(self):
        complete = self.record(input_tokens=11, output_tokens=7)
        dispatch = self.dispatch(journal_records=[complete, {"kind": "proxy_start"}])
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        self.admit.assert_not_called()
        self.assertFalse(any(call[0] == "commit_execution_proposal" for call in self.service.method_calls))

    def test_an_unreadable_initial_journal_refuses_before_building_the_writer(self):
        self.journal.unlink()
        dispatch = self.dispatch()
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_usage_journal_unreadable")
        dispatch.writer_port.assert_not_called()
        self.admit.assert_not_called()

    def test_an_unreadable_final_journal_refuses_even_with_valid_usage(self):
        complete = self.record(input_tokens=11, output_tokens=7)

        def corrupt_window():
            with self.journal.open("ab") as stream:
                stream.write(b'{"kind":\n')

        dispatch = self.dispatch(journal_records=[complete], during_run=corrupt_window)
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_usage_journal_unreadable")
        self.admit.assert_not_called()
        self.assert_usage_failure_released("model_usage_journal_unreadable")
        self.assertFalse(any(call[0] == "commit_execution_proposal" for call in self.service.method_calls))

    def test_a_replaced_journal_is_refused_even_when_its_records_are_valid(self):
        def replace_journal():
            old = self.journal.with_suffix(".old")
            self.journal.rename(old)
            self.journal.write_bytes(old.read_bytes())

        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch(journal_records=[self.record(input_tokens=11, output_tokens=7)],
                                 during_run=replace_journal)
        with patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)

        self.assertEqual(dispatch.last_error, "LauncherError: model_usage_journal_replaced")
        self.assert_usage_refusal_quarantined(writer_head)
        self.assert_usage_failure_released("model_usage_journal_replaced")
        self.admit.assert_not_called()

    def test_a_missing_final_journal_quarantines_the_result(self):
        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch(during_run=self.journal.unlink)
        with patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)

        self.assertEqual(dispatch.last_error, "LauncherError: model_usage_journal_unreadable")
        self.assert_usage_refusal_quarantined(writer_head)
        self.assert_usage_failure_released("model_usage_journal_unreadable")
        self.admit.assert_not_called()

    def test_a_replaced_lock_is_refused_before_admitting_the_result(self):
        def replace_lock():
            lock = proxy_lock_path(self.profile.model.proxy_socket)
            lock.rename(lock.with_suffix(".old"))
            lock.touch(mode=0o600)

        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch(journal_records=[self.record(input_tokens=11, output_tokens=7)],
                                 during_run=replace_lock)
        with patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)

        self.assertEqual(dispatch.last_error, "LauncherError: model_proxy_lock_replaced")
        self.assert_usage_refusal_quarantined(writer_head)
        self.assert_usage_failure_released("model_proxy_lock_replaced")
        self.admit.assert_not_called()

    def assert_usage_failure_released(self, diagnostic):
        from getzilla_factory.models import FailureClass

        self.service.release.assert_called_once()
        arguments, keywords = self.service.release.call_args
        self.assertEqual((arguments[0], keywords["outcome"], keywords["diagnostic"]),
                         (LEASE, FailureClass.PROTOCOL, diagnostic))

    def test_an_incomplete_usage_record_terminates_the_run_with_a_protocol_failure(self):
        from getzilla_factory.models import FailureClass

        complete = self.record(input_tokens=11, output_tokens=7)
        incomplete = self.record(output_tokens=5)
        incomplete["complete"] = False
        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch(journal_records=[complete, incomplete])
        with patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        # Refuse the unknown spend without allowing an automatic new attempt.
        self.assertEqual(self.service.release.call_count, 1)
        arguments, keywords = self.service.release.call_args
        self.assertEqual((arguments[0], keywords["outcome"]),
                         (LEASE, FailureClass.PROTOCOL))
        self.assertEqual(keywords["diagnostic"],
                         "model_writer_usage_unavailable: no completed model call")
        self.assertEqual([item[0] for item in self.service.method_calls],
                         ["advance_execution", "release"])
        # The result of the run is not offered: nothing is admitted, and the result ref of this
        # run does not exist yet.
        self.assertEqual(self.admit.call_args_list, [])
        self.assert_usage_refusal_quarantined(writer_head)

    def test_a_run_without_usage_records_terminates_the_run_with_a_protocol_failure(self):
        from getzilla_factory.models import FailureClass

        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch()
        with patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "LauncherError: model_writer_usage_unavailable")
        # Refuse the unknown spend without allowing an automatic new attempt.
        self.assertEqual(self.service.release.call_count, 1)
        arguments, keywords = self.service.release.call_args
        self.assertEqual((arguments[0], keywords["outcome"]),
                         (LEASE, FailureClass.PROTOCOL))
        self.assertEqual(keywords["diagnostic"],
                         "model_writer_usage_unavailable: no completed model call")
        self.assertEqual([item[0] for item in self.service.method_calls],
                         ["advance_execution", "release"])
        # The result of the run is not offered: nothing is admitted, and the result ref of this
        # run does not exist yet.
        self.assertEqual(self.admit.call_args_list, [])
        self.assert_usage_refusal_quarantined(writer_head)

    def assert_usage_refusal_quarantined(self, writer_head):
        self.assertNotEqual(writer_head, PACKET.authority.exact_head_sha)
        self.assertEqual(git(self.root / "repo", "rev-parse", "-q", "--verify", REF), "")
        run = self.janitor.run_directory(HANDLE)
        self.assertFalse(run.exists())
        destination = run.parent / "quarantine" / run.name
        self.assertTrue((destination / "workspace").is_dir())
        report = json.loads((destination / "result.json").read_text())
        self.assertEqual(report["result_head_sha"], writer_head)
        quarantine = json.loads((destination / "quarantine.json").read_text())
        self.assertEqual((quarantine["reason"], quarantine["task_id"], quarantine["run_id"]),
                         ("model_writer_usage_unavailable", TASK, RUN))

    def test_usage_refusal_quarantine_survives_a_db_release_error(self):
        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch()
        self.service.release.side_effect = StoreError("fixture refusal database unavailable")
        with patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "StoreError: fixture refusal database unavailable")
        self.assert_usage_refusal_quarantined(writer_head)
        recovery = WorkspaceJanitor(self.profile.runtime_root, self.runtime.workspace,
                                    repository=self.profile.repository_root)
        self.assertEqual(recovery.release(HANDLE, 5), WorkspaceReleaseOutcome("already_absent"))
        self.assert_usage_refusal_quarantined(writer_head)
        self.admit.assert_not_called()

    def test_usage_refusal_marker_fences_recovery_after_quarantine_rename_fails(self):
        writer_head = orphan_commit(self.root / "repo")
        dispatch = self.dispatch()
        run = self.janitor.run_directory(HANDLE)
        real_rename = os.rename

        def fail_quarantine(source, destination, *args, **kwargs):
            if source == run:
                raise OSError("fixture quarantine rename failed")
            return real_rename(source, destination, *args, **kwargs)

        with patch.object(os, "rename", side_effect=fail_quarantine), patch.object(FakeWriter, "commit", writer_head):
            dispatch(EXECUTION, PACKET, self.renew)
        self.assertEqual(dispatch.last_error, "WorkspaceError: workspace_quarantine_failed")
        marker = run / "usage_refused.json"
        self.assertTrue(marker.is_file())
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
        self.assertEqual(json.loads(marker.read_text()),
                         {"reason": "model_writer_usage_unavailable", "task_id": TASK, "run_id": RUN})
        self.service.release.assert_not_called()
        self.admit.assert_not_called()
        recovery = WorkspaceJanitor(self.profile.runtime_root, self.runtime.workspace,
                                    repository=self.profile.repository_root)
        self.assertEqual(recovery.release(HANDLE, 5), WorkspaceReleaseOutcome("quarantined"))
        self.assert_usage_refusal_quarantined(writer_head)

    def test_partial_usage_refusal_marker_still_fences_recovery(self):
        run = self.janitor.run_directory(HANDLE)
        run.mkdir(mode=0o700, parents=True)
        marker = run / "usage_refused.json"
        marker.touch(mode=0o600)
        marker.write_text('{"reason":', encoding="utf-8")
        with patch.object(self.janitor, "_anchor") as anchor:
            self.assertEqual(self.janitor.release(HANDLE, 5), WorkspaceReleaseOutcome("quarantined"))
        anchor.assert_not_called()
        destination = run.parent / "quarantine" / run.name
        self.assertEqual((destination / marker.name).read_text(), '{"reason":')
        quarantine = json.loads((destination / "quarantine.json").read_text())
        self.assertEqual(quarantine["reason"], "workspace_usage_refusal_marker_unreadable")

    def test_the_journal_of_the_proxy_holds_no_key_of_the_writer(self):
        dispatch = self.dispatch(journal_records=[self.record(input_tokens=2, output_tokens=1)])
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertIsNone(dispatch.last_error)
        # The journal carries only the fact: no header of the writer, no key, no token assignment.
        text = self.journal.read_text(encoding="utf-8")
        for secret in ("Bearer", "TOKEN=", "api_key", "Authorization"):
            self.assertNotIn(secret, text)


class WorkerEnvironmentTests(TemporaryRoot):
    """A model provider refuses at the composition of the worker: no unit, no store, no claim."""

    def setUp(self):
        super().setUp()
        (self.root / "repo").mkdir()
        (self.root / "runs").mkdir(mode=0o700)
        (self.root / "control").mkdir(mode=0o700)
        (self.root / "graph").mkdir()
        secrets = self.root / "secrets"
        secrets.mkdir(mode=0o700)
        self.token = secrets / "worker.token"
        self.token.write_text(TOKEN_VALUE + "\n", encoding="utf-8")
        self.token.chmod(0o600)
        recovery = secrets / "reconcile.token"
        recovery.write_text("reconcile-token-value-0123456789\n", encoding="utf-8")
        recovery.chmod(0o600)
        self.actors = secrets / "actors.json"
        self.actors.write_text(json.dumps({"actors": [
            {"actor_id": "writer-01", "kind": "worker",
             "scopes": ["task:claim", "task:execute", "task:heartbeat", "task:release", "task:budget"],
             "repositories": ["owner/repository"], "token_file": str(self.token)},
            {"actor_id": "reconcile-01", "kind": "operator", "scopes": ["factory:reconcile"],
             "repositories": ["*"], "token_file": str(recovery)},
        ]}), encoding="utf-8")
        self.actors.chmod(0o600)

    def test_a_model_profile_refuses_the_unit_before_the_store_and_the_first_claim(self):
        from unittest.mock import patch

        from getzilla_factory.launcher import worker_from_environment

        # The proxy of the profile is bound but does not serve: its lock file is missing, so the
        # composition of the model writer refuses the unit before the store and before any claim.
        # (Main refused here with model_writer_usage_unavailable; the composition of the model
        # writer on this branch replaces that refusal, and the usage check runs per run instead.)
        proxy_directory = self.root / "model-proxy"
        proxy_directory.mkdir(mode=0o700)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(proxy_directory / "model.sock"))
        listener.close()

        environment = {
            "FACTORY_DATABASE_URL": "postgresql://factory_runtime@localhost/factory",
            "FACTORY_ACTORS_FILE": str(self.actors),
            "FACTORY_WORKER_ID": "writer-01",
            "FACTORY_WORKER_REPOSITORY": "owner/repository",
            "FACTORY_WORKER_RECOVERY_ACTOR": "reconcile-01",
            "FACTORY_WORKER_PROFILE_FILE": str(write_profile(self.root, model_worker_profile_data(self.root))),
            "FACTORY_WORKER_TOKEN_FILE": str(self.token),
            "FACTORY_WORKER_WORKFLOW_ROOT": str(self.root / "graph"),
            "FACTORY_SOCKET_PATH": str(self.root / "control" / "control.sock"),
        }
        confine = Mock()
        confine.identity = "fake-confine/v1"
        with patch.dict(os.environ, environment), \
                patch("getzilla_factory.launcher.configured_writer_confine", return_value=confine), \
                patch("getzilla_factory.store.PostgresFactoryStore",
                      side_effect=AssertionError("the store must not be composed")):
            with self.assertRaisesRegex(LauncherError, "^model_proxy_lock_unavailable$"):
                worker_from_environment()


    @contextmanager
    def composed_model_worker(self):
        model_profile = load_worker_profile(write_profile(self.root, model_worker_profile_data(self.root)))
        socket_path = model_profile.model.proxy_socket
        socket_path.parent.mkdir(mode=0o700)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(socket_path))
        lock_path = socket_path.with_name(socket_path.name + ".lock")
        lock_path.touch(mode=0o600)
        environment = {
            "FACTORY_DATABASE_URL": "postgresql://factory_runtime@localhost/factory",
            "FACTORY_ARTIFACT_ATTESTOR_DATABASE_URL": "postgresql://factory_attestor@localhost/factory_attestor",
            "FACTORY_ACTORS_FILE": str(self.actors),
            "FACTORY_WORKER_ID": "writer-01",
            "FACTORY_WORKER_REPOSITORY": "owner/repository",
            "FACTORY_WORKER_RECOVERY_ACTOR": "reconcile-01",
            "FACTORY_WORKER_PROFILE_FILE": str(write_profile(self.root, model_worker_profile_data(self.root))),
            "FACTORY_WORKER_TOKEN_FILE": str(self.token),
            "FACTORY_WORKER_WORKFLOW_ROOT": str(self.root / "graph"),
            "FACTORY_SOCKET_PATH": str(self.root / "control" / "control.sock"),
            "FACTORY_EXECUTION_ENABLED": "true",
        }
        attestor = Mock()
        attestor.readiness.return_value = {
            "database_role": "factory_artifact_attestor", "session_user": "attestor-session",
        }
        with patch.dict(os.environ, environment), \
                patch.object(launcher, "configured_writer_confine", return_value=FakeConfine()), \
                patch.object(launcher, "compose_worker_from_environment", side_effect=lambda *a, **kw: kw["dispatch"]), \
                patch("getzilla_factory.store.PostgresFactoryStore"), \
                patch("getzilla_factory.store.PostgresArtifactAttestationStore", return_value=attestor), \
                patch("getzilla_factory.server._runtime_readiness", return_value={"session_user": "runtime-session"}):
            yield launcher.worker_from_environment(), socket_path, lock_path

    def test_the_composed_model_worker_keeps_the_lock_before_reading_the_journal(self):
        import fcntl

        with self.composed_model_worker() as (dispatch, socket_path, lock_path):
            with self.assertRaisesRegex(LauncherError, "^model_proxy_in_use$"):
                launcher.worker_from_environment()
        dispatch.service = Mock()
        dispatch.service.execution_parent_results.return_value = ()
        observed = []

        def read_locked(path, offset=0):
            # A different open-file description must fail while the worker holds its lock.
            with lock_path.open("rb") as contender, self.assertRaises(BlockingIOError):
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            observed.append((path, offset))
            return (), offset, (0, 0)

        with patch.object(launcher, "snapshot_usage_journal", side_effect=read_locked):
            # Build a fresh writer twice. Neither construction may contend for the worker's lock.
            first = dispatch.writer_port(dispatch.profile, dispatch.confine)
            second = dispatch.writer_port(dispatch.profile, dispatch.confine)
            self.assertIsNot(first, second)
            sentinel = RuntimeError("journal probe stops before running the writer")
            dispatch.service.advance_execution.side_effect = sentinel
            with self.assertRaisesRegex(RuntimeError, str(sentinel)):
                dispatch._dispatch(EXECUTION, PACKET, Mock(return_value=LEASE))
        self.assertEqual(observed, [(socket_path, 0)])

    def test_the_worker_refuses_a_mismatched_proxy_lock_before_the_writer(self):
        with self.composed_model_worker() as (dispatch, _, lock_path):
            dispatch.service = Mock()
            dispatch.service.execution_parent_results.return_value = ()
            real_stat = os.stat

            def stat_with_new_inode(path, *args, **kwargs):
                result = real_stat(path, *args, **kwargs)
                if path == lock_path:
                    result = os.stat_result((result.st_mode, result.st_ino + 1, *result[2:]))
                return result

            with patch.object(os, "stat", side_effect=stat_with_new_inode), \
                    patch.object(launcher, "snapshot_usage_journal", return_value=((), 0, (0, 0))) as read_usage, \
                    patch.object(dispatch, "writer_port") as writer_port:
                dispatch(EXECUTION, PACKET, Mock(return_value=LEASE))
            read_usage.assert_not_called()
            writer_port.assert_not_called()
            self.assertEqual(dispatch.last_error, "LauncherError: model_proxy_lock_replaced")

    def test_the_composed_unit_runs_one_node_to_the_end_through_the_writer_factory(self):
        """The worker from the environment holds the port factory of the dispatch: one run builds
        its own writer at claim time and reaches admissions and every completing call."""
        from getzilla_factory.launcher import worker_from_environment

        environment = {
            "FACTORY_DATABASE_URL": "postgresql://factory_runtime@localhost/factory",
            "FACTORY_ARTIFACT_ATTESTOR_DATABASE_URL": "postgresql://factory_attestor@localhost/factory_attestor",
            "FACTORY_ACTORS_FILE": str(self.actors),
            "FACTORY_WORKER_ID": "writer-01",
            "FACTORY_WORKER_REPOSITORY": "owner/repository",
            "FACTORY_WORKER_RECOVERY_ACTOR": "reconcile-01",
            "FACTORY_WORKER_PROFILE_FILE": str(write_profile(self.root, profile_data(self.root))),
            "FACTORY_WORKER_TOKEN_FILE": str(self.token),
            "FACTORY_WORKER_WORKFLOW_ROOT": str(self.root / "graph"),
            "FACTORY_SOCKET_PATH": str(self.root / "control" / "control.sock"),
            "FACTORY_EXECUTION_ENABLED": "true",
        }
        made = []

        class RecordingWriter(FakeWriter):
            def __init__(self, *arguments, **keywords):
                super().__init__(*arguments, **keywords)
                made.append(self)

        assembled = []

        class SpyDispatch(launcher.LocalWriterDispatch):
            def __init__(self, *arguments, **keywords):
                super().__init__(*arguments, **keywords)
                assembled.append(self)

        attestor = Mock()
        attestor.readiness.return_value = {
            "database_role": "factory_artifact_attestor", "session_user": "attestor-session",
        }
        # The port factory resolves the writer class when the run claims: the fake stays in place
        # for the whole test, so the run builds its own writer instead of a real one.
        writer = patch("getzilla_factory.launcher.LocalWriter", RecordingWriter)
        writer.start()
        self.addCleanup(writer.stop)
        with patch.dict(os.environ, environment), \
                patch("getzilla_factory.launcher.LocalWriterDispatch", SpyDispatch), \
                patch("getzilla_factory.launcher.ResultPoster", Mock()), \
                patch("getzilla_factory.store.PostgresFactoryStore", Mock()), \
                patch("getzilla_factory.store.PostgresArtifactAttestationStore", return_value=attestor), \
                patch("getzilla_factory.server._runtime_readiness",
                      return_value={"session_user": "runtime-session"}):
            worker_from_environment()
        # The composition holds exactly one writer instance of the early refusal check; the run of
        # the packet below builds its own writer through the port factory instead of calling it.
        self.assertEqual(len(made), 1)
        dispatch = assembled[-1]
        # The store-backed service of the unit is a stand-in, as in the dispatch tests above: the
        # packet runs through the assembled dispatch itself, with its runtime, janitor and port.
        dispatch.service = Mock()
        dispatch.service.execution_parent_results = lambda *arguments, **keywords: ()
        dispatch.service.execution_attempt = Mock(return_value=ATTEMPT)
        renew = Mock(return_value=LEASE)
        dispatch(EXECUTION, PACKET, renew)
        self.assertIsNone(dispatch.last_error)
        self.assertEqual(len(made), 2)
        self.assertIsNot(made[0], made[1])
        # The run reached admissions and the completing calls of the store, in the order of the
        # dispatch: running, attempt, usage, usage fact, collecting, proposal, finalization.
        dispatch.admit.assert_called_once()
        ((lease, envelope), _) = dispatch.admit.call_args
        self.assertEqual((lease, envelope.outcome, envelope.attempt_id), (LEASE, "allow", ATTEMPT))
        running, attempt, usage, fact, collecting, proposal, finalization = dispatch.service.method_calls
        self.assertEqual([item[0] for item in dispatch.service.method_calls], [
            "advance_execution", "execution_attempt", "commit_execution_proposal", "observe_usage",
            "advance_execution", "commit_execution_proposal", "finalize_execution"])
        self.assertEqual((running[2]["stage"], collecting[2]["stage"]),
                         (ExecutionStage.RUNNING, ExecutionStage.COLLECTING))
        self.assertEqual((usage[2]["event_type"], proposal[2]["event_type"]),
                         ("usage.reported", "run.completed"))
        self.assertEqual(dispatch.outcome.status, "completed")


@unittest.skipUnless(sys.platform == "linux", "the release toolkit uses Linux systemd")
class WorkerUnitInstallTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        runtime = Path(__file__).resolve().parents[1] / "runtime"
        self.sha = "a" * 40
        templates = self.root / "releases" / self.sha / "repository/factory/runtime"
        templates.mkdir(parents=True)
        for unit in ("getzilla-factory", "getzilla-factory-worker"):
            shutil.copy(runtime / f"{unit}.service.in", templates)
        self.units = self.root / "units"
        self.units.mkdir()
        self.boundary = self.units / "getzilla-factory-worker.service.d/99-model-boundary.conf"
        self.script = self.root / "deploy.sh"
        # Redirect the fixed deployment paths in this private copy only.
        script = (runtime / "gf_deploy.sh").read_text(encoding="utf-8")
        script = script.replace("/opt/getzilla-factory", "$PWD")
        self.script.write_text(script.replace("/etc/systemd/system", "$PWD/units"), encoding="utf-8")
        systemctl = self.root / "systemctl"
        systemctl.write_text(
            '#!/bin/sh\nif [ "$1" = daemon-reload ]; then\n'
            '  cat units/getzilla-factory-worker.service.d/99-model-boundary.conf > reloaded\nfi\n',
            encoding="utf-8",
        )
        systemctl.chmod(0o700)

    def install_units(self):
        return subprocess.run(
            ["bash", str(self.script), "units", self.sha], cwd=self.root, capture_output=True,
            env={"PATH": f"{self.root}:/usr/bin:/bin"}, timeout=15,
        )

    def check_installed(self):
        expected = b"[Service]\nEnvironment=FACTORY_WORKER_ISOLATION=bubblewrap\n"
        result = self.install_units()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "reloaded").read_bytes(), expected)
        self.assertEqual(self.boundary.read_bytes(), expected)
        self.assertEqual(stat.S_IMODE(self.boundary.stat().st_mode), 0o644)
        before = self.boundary.stat().st_ino
        self.assertEqual(self.install_units().returncode, 0)
        self.assertEqual(self.boundary.stat().st_ino, before)

    def test_installs_missing_worker_boundary(self):
        self.check_installed()

    def test_repairs_empty_worker_boundary_and_preserves_siblings(self):
        self.boundary.parent.mkdir(mode=0o755)
        self.boundary.touch()
        other = self.boundary.with_name("90-local.conf")
        other.write_bytes(b"[Service]\n")
        self.check_installed()
        self.assertEqual(other.read_bytes(), b"[Service]\n")

    def test_conflicting_worker_boundary_stops_before_reload(self):
        self.boundary.parent.mkdir(mode=0o755)
        self.boundary.write_bytes(b"[Service]\nRestart=no\n")
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertEqual(self.boundary.read_bytes(), b"[Service]\nRestart=no\n")
        self.assertFalse((self.root / "reloaded").exists())

    def test_refuses_linked_worker_boundary(self):
        self.boundary.parent.mkdir(mode=0o755)
        target = self.root / "outside"
        target.touch()
        self.boundary.symlink_to(target)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertTrue(self.boundary.is_symlink())
        self.boundary.unlink()
        self.boundary.hardlink_to(target)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertTrue(self.boundary.samefile(target))
        self.assertEqual(target.read_bytes(), b"")
        self.assertFalse((self.root / "reloaded").exists())

    def test_refuses_unsafe_drop_in_directory(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o755)
        self.boundary.parent.symlink_to(outside, target_is_directory=True)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertEqual(list(outside.iterdir()), [])
        self.boundary.parent.unlink()
        self.boundary.parent.mkdir()
        self.boundary.parent.chmod(0o770)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertFalse(self.boundary.exists())
        self.assertFalse((self.root / "reloaded").exists())


class DeployToolkitTests(unittest.TestCase):
    """The release toolkit of the runtime restarts the worker beside the server."""

    def test_the_toolkit_restarts_the_worker_and_never_touches_the_t03_units(self):
        import subprocess as subprocess_module

        toolkit = Path(launcher.__file__).resolve().parents[2] / "runtime" / "gf_deploy.sh"
        script = toolkit.read_text(encoding="utf-8")
        # The toolkit is a plain bash script of the release tree: the interpreter accepts it.
        done = subprocess_module.run(["bash", "-n", str(toolkit)], capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        stage = script.split("start|stop|status|restart)", 1)[1]
        # A release must not leave the worker on the previous code: the restart of the worker is
        # not gated on the stage, so `restart` covers the worker beside the server.
        self.assertIn('systemctl "$1" getzilla-factory.service', stage)
        self.assertIn('systemctl "$1" getzilla-factory-worker.service', stage)
        self.assertNotIn('if [ "$1" != restart ]', script)
        # The units of the T03 graph belong to the operator: no command of the toolkit stops,
        # starts or installs one. Only comments and the name of the T03 database mention it.
        for line in script.splitlines():
            if "getzilla-factory-t03" in line:
                self.assertTrue(line.lstrip().startswith("#"), line)
        # The host identity stays outside the file: no home path of the previous custody remains.
        self.assertNotIn("/home/pall", script)


if __name__ == "__main__":
    unittest.main()
