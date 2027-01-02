"""Trusted launcher: the regular worker and the trusted brokers, composed from the environment.

The launcher composes parts that the operator holds under custody: the worker profile (selection, roles,
writer and check commands, prompt), the actor file and the worker token. It refuses before a cycle runs
when a part is missing, is not private, or contradicts another part. It grants nothing: each claim,
packet, proposal, admission and finalization keeps its own check in the service and in the store.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from math import isfinite
from uuid import uuid4

import httpx

from .adapters import AdapterConformance, AdapterRegistry, TrustedExecutionProfile
from .contracts import canonical_digest
from .execution_contracts import (ExecutionContractError, ExecutionSelectionV1, NATIVE_WRITER_TEMPLATE_DIGEST,
                                  TaskPacketV1, native_model_window_is_exact, native_writer_scope, native_unittest_command)
from .local_writer import IntegratedParentStart, LocalWriter, WriterStop, local_result_envelope
from .model_attempts import AttemptStoreError, ModelAttemptStore
from .model_writer import ModelProxyLock, ModelWriterError, ModelWriterProfile, local_model_writer
from . import native_client, packet_client, packet_scope
from .model_proxy import ModelProxyError, raw_spool_path, require_healthy_usage_journal, snapshot_usage_journal
from .models import Actor, ExecutionGrant, ExecutionStage, FailureClass, LeaseGrant
from .pricing import PriceTableV1, price_table_digest
from .protocol import PROTOCOL_VERSION_V2
from .settings import FactorySettings, SettingsError, read_private_file, read_token_file
from .store import StoreError
from .workspace import (
    TrustedGitBroker,
    TrustedWorkspaceBroker,
    WorkspaceError,
    WorkspaceHandle,
    WorkspacePolicy,
    WorkspaceReleaseOutcome,
)
from .worker import WorkerProcess, compose_worker_from_environment
from .workflow import WorkflowRejected, parent_results as native_parent_results
from .writer_confine import BubblewrapConfine, WriterConfine
from .writer_port import WriterPort

LEGACY_V1_PROFILE_KEYS = frozenset({
    "schema_version", "selection", "allowed_roles", "execution_eligible", "repository_root",
    "runtime_root", "writer", "checks", "prompt_file", "policy_version",
})
PROFILE_KEYS = LEGACY_V1_PROFILE_KEYS | {"model"}
MAX_PROFILE_BYTES = 65_536
MAX_PROMPT_BYTES = 262_144
ROLES = frozenset({"reader", "writer"})
RELEASE_TIMEOUT_SECONDS = 5.0
RENEWAL_STOP_SECONDS = 5.0
# The only provider whose usage is zero by construction: a local writer that calls no model.
LOCAL_WRITER_PROVIDER_ID = "local-writer"
LOCAL_WRITER_ADAPTER_ID = "getzilla-factory.local-writer"
RESULT_REF_PREFIX = "refs/getzilla-factory/results/"
# Outside refs/heads: the ref is not pushed, not merged and not listed as a branch by a client.
RESULT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
HEX40 = re.compile(r"[0-9a-f]{40}")
# The local writer calls no model. Its closed price table has zero rates, so its usage fact is exact.
LOCAL_WRITER_PRICE_DIGEST = price_table_digest(PriceTableV1(1, 0, 0, 0, 0, 0))
# The sha256 of the native DAG writer template that the native :free profile is qualified for.
NATIVE_PROFILE_TEMPLATE_DIGEST = "6eb0abfed045a371b34feda5aed0684de2bde34c4a41353aaf42f4e4afde146b"


class LauncherError(RuntimeError):
    """The launcher refuses to compose; the message is a stable code."""


def renewal_seconds(lease: LeaseGrant | None, default: float) -> float:
    """One third of the time that the last lease still has.

    The store sets the length of a lease when it renews it; the configured worker lease is only the time of
    the first claim. A longer interval than the lease loses the run while the writer still works.
    """
    if lease is None:
        return default
    remaining = (lease.expires_at - datetime.now(timezone.utc)).total_seconds()
    if not isfinite(remaining) or remaining <= 0:
        return default
    return max(1.0, remaining / 3)


def _absolute(value: object, code: str) -> Path:
    if not isinstance(value, str) or not value or not Path(value).is_absolute() or ".." in Path(value).parts:
        raise LauncherError(code)
    return Path(value)


def _argv(value: object, code: str) -> tuple[str, ...]:
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or not item or "\0" in item for item in value)):
        raise LauncherError(code)
    return tuple(value)


@dataclass(frozen=True)
class WorkerProfile:
    """The trusted facts of the regular worker. The environment never selects them."""

    selection: ExecutionSelectionV1
    registry: AdapterRegistry
    repository_root: Path
    runtime_root: Path
    writer: tuple[str, ...]
    checks: tuple[tuple[str, ...], ...]
    prompt: str
    policy_version: str
    model: ModelWriterProfile | None = None


def load_worker_profile(path: Path) -> WorkerProfile:
    """Read the worker profile under operator custody, or refuse with a stable code."""
    try:
        raw = read_private_file(Path(path), MAX_PROFILE_BYTES)
    except SettingsError as exc:
        raise LauncherError("worker_profile_unavailable") from exc
    try:
        data = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LauncherError("worker_profile_invalid") from exc
    if (not isinstance(data, dict) or set(data) not in (PROFILE_KEYS, LEGACY_V1_PROFILE_KEYS)
            or data["schema_version"] != 1):
        raise LauncherError("worker_profile_invalid")
    if data["execution_eligible"] is not True:
        raise LauncherError("provider_ineligible")
    roles = data["allowed_roles"]
    if (not isinstance(roles, list) or not roles or any(role not in ROLES for role in roles)
            or len(set(roles)) != len(roles)):
        raise LauncherError("worker_roles_invalid")
    roles = tuple(sorted(roles))
    try:
        selection = ExecutionSelectionV1.from_dict(data["selection"])
    except (ValueError, TypeError, KeyError) as exc:
        raise LauncherError("worker_selection_invalid") from exc
    provider = selection.provider
    # The no-model writer keeps its exact adapter. A provider with a model is composable since T06-3,
    # and it must declare its client, its model and the socket of the model proxy in the profile.
    local_writer_provider = provider.provider_id == LOCAL_WRITER_PROVIDER_ID
    if local_writer_provider and provider.adapter_id != LOCAL_WRITER_ADAPTER_ID:
        raise LauncherError("provider_not_local_writer")
    model_data = data.get("model")
    model: ModelWriterProfile | None = None
    if local_writer_provider:
        if model_data is not None:
            # The no-model writer names no client: a model section would promise a call it cannot make.
            raise LauncherError("model_profile_unexpected")
    else:
        if model_data is None:
            raise LauncherError("model_profile_required")
        try:
            model = ModelWriterProfile.from_dict(model_data)
        except (ValueError, TypeError, KeyError) as exc:
            raise LauncherError("worker_model_profile_invalid") from exc
    if provider.adapter_id == packet_client.CLIENT or (model and model.client_id == packet_client.CLIENT):
        digest = hashlib.sha256(Path(packet_client.__file__).read_bytes()).hexdigest()
        if (model is None or model.client_id != packet_client.CLIENT or provider.adapter_id != packet_client.CLIENT
                or model.model_id != packet_client.MODEL or provider.model_id != packet_client.MODEL
                or provider.adapter_digest != digest or provider.native_digest != digest
                or selection.prompt_template_digest != packet_scope.TEMPLATE_DIGEST or data["checks"] != []
                or selection.capability_policy.allowed_paths or roles != ("writer",)):
            raise LauncherError("worker_packet_template_invalid")
    # The conformance states exactly the profile that the operator holds; nothing is observed at run time.
    conformance = AdapterConformance(
        provider_id=provider.provider_id,
        native_version=provider.native_version,
        distribution_digest_hint=provider.native_digest,
        capabilities=provider.capabilities,
        missing_capabilities=("rootless_host_isolation",),
        fixture_conformant=True,
        execution_eligible=True,
        adapter_id=provider.adapter_id,
        adapter_version=provider.adapter_version,
        adapter_digest=provider.adapter_digest,
        native_digest=provider.native_digest,
    )
    try:
        registry = AdapterRegistry((TrustedExecutionProfile(selection, conformance, roles),))
    except ValueError as exc:
        raise LauncherError("worker_selection_invalid") from exc
    checks_raw = data["checks"]
    if not isinstance(checks_raw, list):
        raise LauncherError("worker_checks_invalid")
    checks = tuple(_argv(check, "worker_checks_invalid") for check in checks_raw)
    if "writer" in roles:
        if not checks and provider.adapter_id != packet_client.CLIENT:
            raise LauncherError("worker_checks_required")
        if model is not None:
            # The client command of the model replaces the writer command: a profile that holds both
            # contradicts itself.
            if data["writer"] is not None:
                raise LauncherError("writer_command_forbidden")
            writer = ()
        else:
            writer = _argv(data["writer"], "writer_command_invalid")
    else:
        # A reader holds no command that can change the worktree.
        if data["writer"] is not None or checks:
            raise LauncherError("reader_commands_forbidden")
        writer = ()
    prompt_file = _absolute(data["prompt_file"], "worker_prompt_file_invalid")
    try:
        prompt = read_private_file(prompt_file, MAX_PROMPT_BYTES).decode("utf-8")
    except (SettingsError, UnicodeDecodeError) as exc:
        raise LauncherError("worker_prompt_unavailable") from exc
    if not prompt.strip():
        raise LauncherError("worker_prompt_unavailable")
    # The selection binds the prompt: a text that is not the bound template never reaches a writer.
    if hashlib.sha256(prompt.encode("utf-8")).hexdigest() != selection.prompt_template_digest:
        raise LauncherError("worker_prompt_digest_mismatch")
    policy_version = data["policy_version"]
    if (not isinstance(policy_version, str) or not policy_version.strip() or len(policy_version) > 128
            or any(ord(character) < 32 or ord(character) == 127 for character in policy_version)):
        raise LauncherError("worker_policy_version_invalid")
    return WorkerProfile(
        selection, registry, _absolute(data["repository_root"], "worker_repository_root_invalid"),
        _absolute(data["runtime_root"], "worker_runtime_root_invalid"), writer, checks, prompt, policy_version,
        model=model,
    )


@dataclass(frozen=True)
class TrustedRuntime:
    """The brokers of one process. A workspace is known only to the process that registered it."""

    workspace: TrustedWorkspaceBroker
    git: TrustedGitBroker


def compose_trusted_runtime(*, attestor=None) -> TrustedRuntime:
    workspace = TrustedWorkspaceBroker(attestor=attestor)
    return TrustedRuntime(workspace, TrustedGitBroker(workspace))


def private_runtime_root(root: Path) -> Path:
    """Create the runtime root as a private directory, or refuse one that another user can reach."""
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = root.lstat()
    except OSError as exc:
        raise LauncherError("worker_runtime_root_unavailable") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise LauncherError("worker_runtime_root_not_private")
    return root


def validate_writer_boundary(
    *, repository_root: Path, runtime_root: Path, socket_path: Path, private_files: tuple[Path, ...]
) -> None:
    """The writer reaches the repository and the runtime root. The control socket and the private files of
    the worker stay outside both, so the writer has no path to them.

    The socket must be a file socket in its own directory. An abstract socket has no directory: every
    process of the network namespace reaches it by name.
    """
    name = socket_path.name
    if (not socket_path.is_absolute() or name in {"", ".", ".."} or name.startswith(("\0", "@"))
            or ".." in socket_path.parts):
        raise LauncherError("worker_socket_must_be_filesystem")
    trees = (Path(repository_root).resolve(), Path(runtime_root).resolve())
    for candidate in (socket_path, *private_files):
        given = Path(candidate).resolve()
        if any(given == tree or tree in given.parents for tree in trees):
            raise LauncherError("worker_secret_inside_writer_reach")


def private_workspace(path: Path) -> Path:
    """Make the worktree of a run private. Git creates it with the mode of the umask; the broker of the
    service refuses a root that another user can write."""
    try:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise WorkspaceError("workspace_root_changed")
        os.chmod(path, 0o700, follow_symlinks=False)
    except OSError as exc:
        raise WorkspaceError("workspace_root_unavailable") from exc
    return path


def _git(repository: Path, *arguments: str, timeout: float = 30) -> bytes:
    """Run Git without the configuration of any working copy: no hook, no fsmonitor, a clean environment."""
    environment = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    environment.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *arguments],
        cwd=repository, env=environment, stdin=subprocess.DEVNULL, check=True, capture_output=True,
        timeout=timeout,
    ).stdout


def result_ref(task_id: str, run_id: str) -> str:
    """The ref that holds the result commit of one run."""
    if not RESULT_ID.fullmatch(task_id) or not RESULT_ID.fullmatch(run_id):
        raise WorkspaceError("workspace_result_identity_invalid")
    return f"{RESULT_REF_PREFIX}{task_id}/{run_id}"


def anchor_result(repository: Path, task_id: str, run_id: str, result_head_sha: str) -> str:
    """Give the result commit of a run its ref.

    ``LocalWriter`` commits in a detached worktree. That commit has no branch, so Git prunes it together
    with the worktree unless a ref holds it. The ref is created before the result is offered to Factory.
    """
    ref = result_ref(task_id, run_id)
    if not isinstance(result_head_sha, str) or not HEX40.fullmatch(result_head_sha):
        raise WorkspaceError("workspace_result_invalid")
    try:
        _git(repository, "update-ref", ref, result_head_sha)
        anchored = _git(repository, "rev-parse", "--verify", ref).decode("ascii", "strict").strip()
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
        raise WorkspaceError("workspace_result_unanchored") from exc
    if anchored != result_head_sha:
        raise WorkspaceError("workspace_result_unanchored")
    return ref


class WorkspaceJanitor:
    """Release a workspace: keep the result commit, remove its run directory, forget the handle.

    A run directory is ``<runtime root>/<sha256(task NUL run)>``, the name that ``LocalWriter`` gives it.
    The janitor needs no registered workspace, so it also removes what a former process left behind.

    A run directory is removed only when its passed result commit has its ref, or when the run holds no
    passed result. A commit that cannot be anchored keeps its directory: the result is never dropped.
    A run that an outside stop ended (``lease_lost``, ``cancelled``) is never removed: it moves to
    ``<runtime root>/quarantine/<run identity>`` and stays there until an operator decides.
    A run refused for unavailable model usage moves there without publishing a result ref.
    """

    def __init__(self, runtime_root: Path, broker: TrustedWorkspaceBroker, *, repository: Path | None = None):
        self.runtime_root = Path(runtime_root)
        self.broker = broker
        self.repository = repository

    def run_directory(self, handle: WorkspaceHandle) -> Path:
        identity = hashlib.sha256((handle.task_id + "\0" + handle.run_id).encode()).hexdigest()
        return self.runtime_root / identity

    def release(self, handle: WorkspaceHandle, timeout_seconds: float) -> WorkspaceReleaseOutcome:
        if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
                or not 0 < timeout_seconds < 30):
            raise WorkspaceError("workspace_release_timeout")
        deadline = time.monotonic() + timeout_seconds
        removed = self._remove(self.run_directory(handle), handle, deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("workspace release margin exhausted")
        forgotten = self.broker.release(handle, timeout_seconds=remaining)
        if removed == "quarantined":
            status = "quarantined"
        elif removed == "removed" or forgotten.status == "released":
            status = "released"
        else:
            status = "already_absent"
        return WorkspaceReleaseOutcome(status)

    @staticmethod
    def _usage_refusal_record(handle: WorkspaceHandle) -> dict:
        return {"reason": "model_writer_usage_unavailable", "task_id": handle.task_id, "run_id": handle.run_id}

    def quarantine_usage_refusal(self, handle: WorkspaceHandle, timeout_seconds: float) -> WorkspaceReleaseOutcome:
        run = self.run_directory(handle)
        if not self._run_exists(run):
            raise WorkspaceError("workspace_usage_refusal_marker_failed")
        try:
            directory = os.open(run, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                descriptor = os.open("usage_refused.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
                                     dir_fd=directory)
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    json.dump(self._usage_refusal_record(handle), stream, sort_keys=True)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as exc:
            raise WorkspaceError("workspace_usage_refusal_marker_failed") from exc
        return self.release(handle, timeout_seconds)

    def _usage_refusal_reason(self, run: Path, handle: WorkspaceHandle) -> str | None:
        marker = run / "usage_refused.json"
        fallback = "workspace_usage_refusal_marker_unreadable"
        try:
            info = marker.lstat()
        except FileNotFoundError:
            return None
        except OSError:
            return fallback
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            return fallback

        def open_marker(path, flags):
            return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

        try:
            with open(marker, "rb", opener=open_marker) as stream:
                current = os.fstat(stream.fileno())
                if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino) or not 0 < current.st_size <= 4096:
                    return fallback
                record = json.loads(stream.read(4096))
        except (OSError, ValueError, RecursionError):
            return fallback
        return record["reason"] if record == self._usage_refusal_record(handle) else fallback

    @staticmethod
    def _report(run: Path) -> dict | None:
        """The result report of a run, or None when the run holds no readable report."""
        try:
            report = json.loads((run / "result.json").read_bytes())
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            raise WorkspaceError("workspace_result_unreadable") from exc
        return report if isinstance(report, dict) else None

    def _quarantine(self, run: Path, handle: WorkspaceHandle, reason: str | None) -> None:
        """Move the run and record why the worktree is kept for the operator."""
        target = self.runtime_root / "quarantine"
        destination = target / run.name
        if destination.exists():
            # The identity is already quarantined: the run stays in place and nothing is overwritten.
            raise WorkspaceError("workspace_quarantine_conflict")
        try:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.rename(run, destination)
        except OSError as exc:
            raise WorkspaceError("workspace_quarantine_failed") from exc
        os.chmod(destination, 0o700)
        record = {"reason": reason, "task_id": handle.task_id, "run_id": handle.run_id,
                  "quarantined_at": datetime.now(timezone.utc).isoformat()}
        try:
            descriptor = os.open(destination / "quarantine.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(record, stream, sort_keys=True)
        except OSError as exc:
            raise WorkspaceError("workspace_quarantine_failed") from exc

    def _anchor(self, report, handle: WorkspaceHandle, deadline: float) -> None:
        if not isinstance(report, dict) or report.get("status") != "checks_passed":
            return
        head = report.get("result_head_sha")
        if head == report.get("input_head_sha"):
            return
        ref = result_ref(handle.task_id, handle.run_id)
        if self.repository is None:
            raise WorkspaceError("workspace_result_unanchored")
        try:
            anchored = _git(self.repository, "rev-parse", "--verify", "-q", ref).decode("ascii", "strict").strip()
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            anchored = None
        if anchored != head:
            if time.monotonic() >= deadline:
                raise TimeoutError("workspace release margin exhausted")
            anchor_result(self.repository, handle.task_id, handle.run_id, head)

    @staticmethod
    def _run_exists(run: Path) -> bool:
        try:
            info = run.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise WorkspaceError("workspace_root_unavailable") from exc
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise WorkspaceError("workspace_root_changed")
        return True

    def _remove(self, run: Path, handle: WorkspaceHandle, deadline: float) -> str:
        if not self._run_exists(run):
            return "absent"
        quarantine_reason = self._usage_refusal_reason(run, handle)
        if quarantine_reason is not None:
            self._quarantine(run, handle, quarantine_reason)
            return "quarantined"
        report = self._report(run)
        if isinstance(report, dict) and report.get("status") == "stopped":
            self._quarantine(run, handle, report.get("stop_reason"))
            return "quarantined"
        self._anchor(report, handle, deadline)
        # A Git worktree is removed through Git first, so that the repository keeps no stale record.
        workspace = run / "workspace"
        if self.repository is not None and workspace.exists():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("workspace release margin exhausted")
            try:
                _git(self.repository, "worktree", "remove", "--force", str(workspace), timeout=remaining)
            except (OSError, subprocess.SubprocessError, WorkspaceError):
                # The directory is removed below either way; Git forgets the worktree at the next prune.
                pass
        try:
            shutil.rmtree(run)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise WorkspaceError("workspace_cleanup_failed") from exc
        return "removed"


class _Pulse:
    """Renew the lease while the writer runs.

    A renewal that fails stops the pulse, requests the ``lease_lost`` stop of the writer and
    carries its error to the main thread: the store fences a run whose lease is gone.
    """

    def __init__(self, renew: Callable[[], LeaseGrant], seconds: float, stop: WriterStop | None = None):
        self.renew = renew
        self.seconds = seconds
        self.stop = stop
        self.lease: LeaseGrant | None = None
        self.error: Exception | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.wait(self.seconds):
            try:
                self.lease = self.renew()
            except Exception as exc:
                # The lease may already be lost: the writer must not outlive it.
                self.error = exc
                if self.stop is not None:
                    self.stop.request("lease_lost")
                return
            self.seconds = renewal_seconds(self.lease, self.seconds)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exception):
        self._stop.set()
        # A renewal never runs next to the steps of the main thread: both use the lease of the run.
        self._thread.join(RENEWAL_STOP_SECONDS)
        if self._thread.is_alive():
            raise TimeoutError("lease renewal did not stop")
        if self.error is not None:
            # The writer was stopped on the failed renewal: the dispatch ends with that error.
            raise self.error
        return False


@dataclass(frozen=True)
class DispatchOutcome:
    status: str
    envelope_digest: str | None
    result_head_sha: str
    anchored_ref: str | None


def default_writer_port(profile: WorkerProfile, confine: WriterConfine | None, *,
                        proxy_lock: ModelProxyLock | None = None) -> WriterPort:
    """The writer of one composed profile: the no-model local writer, or the model writer behind its
    replaceable adapter. The dispatch calls the port and knows no implementation.

    The composition refuses a provider with a model that has no boundary: the boundary of the writer
    is the acceptance condition of T06, and the isolation of the worker stays off by default.
    """
    native = profile.selection.prompt_template_digest == NATIVE_WRITER_TEMPLATE_DIGEST
    if native and (type(confine) is not BubblewrapConfine or profile.model is None
                   or profile.selection.provider.provider_id == LOCAL_WRITER_PROVIDER_ID
                   or profile.model.model_id != profile.selection.provider.model_id
                   or not native_client.valid_native_model(profile.model.model_id)
                   or (profile.model.model_id == native_client.LOCAL_MODEL
                       and str(profile.model.proxy_socket) != native_client.LOCAL_PROXY)
                   or profile.model.price_table != PriceTableV1(1, 0, 0, 0, 0, 0)):
        raise LauncherError("native_writer_free_confined_profile_required")
    if profile.selection.provider.provider_id != LOCAL_WRITER_PROVIDER_ID:
        if confine is None:
            raise LauncherError("model_writer_requires_boundary")
        if profile.model is None:
            raise LauncherError("worker_model_profile_invalid")
        try:
            return local_model_writer(
                repository=profile.repository_root, runtime=profile.runtime_root, checks=profile.checks,
                model=profile.model, confine=confine, proxy_lock=proxy_lock, closed_files_only=native,
            )
        except ModelWriterError as exc:
            raise LauncherError(str(exc)) from exc
    try:
        return LocalWriter(
            profile.repository_root, profile.runtime_root, profile.writer, profile.checks, confine=confine,
        )
    except (OSError, ValueError) as exc:
        raise LauncherError("writer_unavailable") from exc


class LocalWriterDispatch:
    """Run one granted packet with the local writer and hand its result to Factory."""

    def __init__(
        self,
        service,
        *,
        actor: Actor,
        profile: WorkerProfile,
        runtime: TrustedRuntime,
        admit: Callable[[LeaseGrant, object], None],
        pulse_seconds: float,
        janitor: WorkspaceJanitor,
        confine: WriterConfine | None = None,
        writer_port: Callable[[WorkerProfile, WriterConfine | None], WriterPort] | None = None,
        proxy_lock: ModelProxyLock | None = None,
    ):
        self.service = service
        self.actor = actor
        self.profile = profile
        self.runtime = runtime
        self.admit = admit
        self.pulse_seconds = pulse_seconds
        self.janitor = janitor
        self.confine = confine
        if profile.model is not None and proxy_lock is None:
            try:
                proxy_lock = ModelProxyLock(profile.model.proxy_socket)
            except ModelWriterError as exc:
                raise LauncherError(str(exc)) from exc
        self.proxy_lock = proxy_lock
        self.writer_port = (writer_port if writer_port is not None
                            else partial(default_writer_port, proxy_lock=proxy_lock))
        if "task:budget" not in actor.scopes:
            # The usage fact of a run is recorded under this scope; the store completes no run without it.
            raise LauncherError("worker_budget_scope_required")
        self.last_error: str | None = None

    def __call__(self, grant: ExecutionGrant, packet: TaskPacketV1, renew: Callable[[], LeaseGrant],
                 stop_event: threading.Event | None = None) -> None:
        self.last_error = None
        self._sweep_attempts()
        try:
            self._dispatch(grant, packet, renew, stop_event)
        except Exception as exc:
            # The run stays claimed: when the lease ends, recovery terminalizes it and removes the workspace.
            self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            print(f"factory worker: dispatch failed: {self.last_error}", file=sys.stderr)

    # --- the raw answers of the model (GZDEV-426) ---------------------------------------------------
    def _task_status(self, task_id: str) -> str:
        try:
            return str(self.service.get_task(task_id, actor=self.actor).status)
        except Exception as exc:
            raise AttemptStoreError("task_status_unavailable") from exc

    def _sweep_attempts(self) -> None:
        """Apply the retention of the raw answers before the next run: expired payloads and the
        payloads of every task in its terminal success go; a failure of the sweep keeps them."""
        try:
            ModelAttemptStore(self.profile.runtime_root).sweep(status_of=self._task_status)
        except AttemptStoreError as exc:
            print(f"factory worker: raw answers not swept: {exc}", file=sys.stderr)

    def _archive_attempts(self, records, packet, *, spool) -> None:
        """Keep the raw answers of this run in the protected store before its result is offered.

        A record whose spooled file is gone, or a store that refuses the files, ends the run with
        that reason: the result is not offered without the evidence of the answers it came from.
        """
        try:
            ModelAttemptStore(self.profile.runtime_root).archive(
                spool, records, task_id=packet.task_id, run_id=packet.run_id,
                repository_id=packet.repository_id)
        except AttemptStoreError as exc:
            raise LauncherError(f"model_attempts_{exc}") from exc

    def _forget_attempts(self, task_id: str) -> None:
        """The result of the task was accepted: its raw answers are not kept any longer.

        The accepted result is the terminal success of the packet, so the removal does not wait
        for the status the service writes afterwards; a worker that stops between the two leaves
        the files to the sweep of the next dispatch, which reads the status again.
        """
        try:
            ModelAttemptStore(self.profile.runtime_root).forget(task_id)
        except AttemptStoreError as exc:
            print(f"factory worker: raw answers not removed: {exc}", file=sys.stderr)

    @staticmethod
    def _follow(stop_event: threading.Event, stop: WriterStop, finished: threading.Event) -> None:
        # The worker asked to stop: the writer of a run must not outlive the worker that owns it.
        while not finished.is_set():
            if stop_event.wait(0.25):
                stop.request("cancelled")
                return

    def _require_parent_results(self, grant: LeaseGrant, parents) -> None:
        """A node runs only when the exact result ref of every accepted parent result exists.

        The parent results come from the acceptance proof of the locked graph boundary: the task and
        the run that were accepted. The ref of that run alone is verified in the repository; an older
        or a newer result of the same parent task and the ref of a preflight never satisfy the run.
        A missing ref terminates the claimed run at once as an infrastructure failure whose
        diagnostic names the task and the run of the missing parent (variant B of the review): the
        writer never starts on an unverified parent, the lease is not burned waiting for recovery,
        and the reason reaches the run report, not only the journal. The refusal happens before any
        stage advances.
        """
        missing = []
        for parent in parents:
            ref = result_ref(parent["task_id"], parent["run_id"])
            try:
                _git(self.profile.repository_root, "rev-parse", "--verify", "-q", ref)
            except (OSError, subprocess.SubprocessError):
                missing.append(parent)
        if not missing:
            return
        diagnostic = "parent_result_unavailable: " + "; ".join(
            f"task {parent['task_id']} run {parent['run_id']}" for parent in missing)
        self._release_run_failed(grant.lease, FailureClass.PROVIDER_TRANSPORT_UNAVAILABLE, diagnostic[:500])
        raise LauncherError("parent_result_unavailable")

    def _verified_parent_starts(self, parents) -> tuple[str, ...]:
        """The exact result commit of the one accepted parent, from the stored result of that run.

        The acceptance proof names the parent task, the run, its fence and the digest of its stored
        workspace result. The stored result of that run names the commit that was finalized. The
        result ref of the parent run must still name that commit: anchor_result replaces a ref
        without an old-value condition, so the ref alone is not the accepted commit. Several parents
        have no single start commit.
        """
        if len(parents) != 1:
            raise LauncherError("parent_result_ambiguous")
        parent = parents[0]
        rows = [row for row in self.service.store.task_results(parent["task_id"])
                if row["run_id"] == parent["run_id"]]
        if len(rows) != 1:
            raise LauncherError("parent_result_unverified")
        (row,) = rows
        head = row["exact_head_sha"]
        if (row["fence"] != parent["fence"] or row["workspace_result_digest"] != parent["result_digest"]
                or row["terminal_stage"] != "completed" or not isinstance(head, str)
                or not HEX40.fullmatch(head)):
            raise LauncherError("parent_result_unverified")
        ref = result_ref(parent["task_id"], parent["run_id"])
        try:
            anchored = _git(self.profile.repository_root, "rev-parse", "--verify", "-q",
                            ref + "^{commit}").decode("ascii", "strict").strip()
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
            raise LauncherError("parent_result_unavailable") from exc
        if anchored != head:
            raise LauncherError("parent_result_ref_mismatch")
        return (head,)

    def _native_parent_dispatch(self, packet, context, parents):
        """Keep the original A proof while starting B' at its separately verified integration."""
        marker = context.get('observed_integration')
        if marker is None and not parents:
            return (), None
        starts = self._verified_parent_starts(parents)
        if marker is None:
            _git(self.profile.repository_root, "merge-base", "--is-ancestor",
                 packet.authority.exact_head_sha, starts[0])
            return starts, None
        try:
            if set(marker) != {'merged_node', 'operation_key', 'current_head_sha', 'old_base_sha',
                               'parent_head_sha', 'merge_tree'}:
                raise ValueError()
            a = marker['merged_node']
            bindings = context['factory_bindings']
            nodes = [key for key, task in bindings.items() if task == packet.task_id]
            if len(nodes) != 1 or len(bindings) != 2 or nodes[0] == a:
                raise ValueError()
            b = nodes[0]
            accepted = context['dependency_evidence'][a]
            if (native_parent_results(context, b) != parents
                    or bindings[a] != parents[0]['task_id']
                    or accepted['factory_task_id'] != bindings[a]
                    or accepted['graph_digest'] != context['graph_digest']
                    or accepted['authority_digest'] == context['authority_digest']
                    or accepted['historical_integration'] != marker['operation_key']
                    or context['intent_digests'][b] != packet.legacy_intent_digest
                    or context['base_sha'][a] != marker['old_base_sha']
                    or context['base_sha'][b] != marker['current_head_sha']
                    or context['head_sha'] != marker['current_head_sha']):
                raise ValueError()
            proof = IntegratedParentStart(marker['operation_key'], canonical_digest(parents[0]),
                marker['old_base_sha'], marker['parent_head_sha'], marker['current_head_sha'],
                marker['merge_tree'])
            proof.verify(packet, parents, starts, lambda *args: _git(self.profile.repository_root, *args))
        except (ValueError, KeyError, TypeError, AttributeError, WorkflowRejected) as exc:
            raise LauncherError("integrated_parent_proof_mismatch") from exc
        return starts, proof

    def _release_run_failed(self, lease: LeaseGrant, failure: FailureClass, diagnostic: str) -> None:
        """Terminate the claimed run as an infrastructure failure with its exact reason."""
        self.service.release(
            lease, outcome=failure, actor=self.actor, now=datetime.now(timezone.utc), diagnostic=diagnostic,
        )

    def _quarantine_unknown_usage(self, handle: WorkspaceHandle, lease: LeaseGrant, diagnostic: str) -> None:
        # A repeat could spend more without accounting for this run. Preserve the refusal marker
        # before releasing the lease so recovery cannot anchor the unadmitted result.
        self.janitor.quarantine_usage_refusal(handle, timeout_seconds=RELEASE_TIMEOUT_SECONDS)
        self._release_run_failed(lease, FailureClass.PROTOCOL, diagnostic)

    def _dispatch(self, grant: ExecutionGrant, packet: TaskPacketV1, renew: Callable[[], LeaseGrant],
                  stop_event: threading.Event | None = None):
        lease = grant.lease
        command = str(uuid4())
        handle = WorkspaceHandle(packet.task_id, packet.run_id, packet.workspace_handle)
        try:
            parents = self.service.execution_parent_results(grant, actor=self.actor) or ()
        except StoreError as exc:
            # The derivation refused: the graph does not hold the node ready under its proof. The
            # store owns the refusal, so the failure class is the store's, and the run terminates
            # at once instead of waiting for recovery on a lease that nothing uses.
            diagnostic = str(exc)[:500]
            self._release_run_failed(grant.lease, FailureClass.DATABASE_UNAVAILABLE, diagnostic)
            raise LauncherError(diagnostic) from exc
        self._require_parent_results(grant, parents)
        native_prompt = None
        writer_profile = self.profile
        if self.profile.selection.prompt_template_digest == NATIVE_WRITER_TEMPLATE_DIGEST:
            try:
                context = self.service.workflow_context(lease, actor=self.actor)
                keys = [key for key, task in context['factory_bindings'].items() if task == packet.task_id]
                if len(keys) != 1:
                    raise WorkflowRejected('native-writer-scope-mismatch')
                scope = native_writer_scope(context, packet.task_id, keys[0], packet.authority.exact_base_sha,
                    packet.authority.exact_head_sha, packet.acceptance_ids, self.profile.selection.capability_policy.allowed_paths)
                if (scope.files != packet.capability_policy.allowed_paths
                        or scope.digest != packet.authority.prompt_template_digest
                        or any(cmd not in self.profile.checks or not native_unittest_command(cmd)
                               for cmd in (scope.red, scope.green))):
                    raise WorkflowRejected('native-writer-scope-mismatch')
                native_prompt = scope.prompt
                # Verify RED against the exact input and both RED/GREEN against the candidate.
                checks = (scope.red, scope.green) if scope.red == scope.green else (scope.red, scope.red, scope.green)
                writer_profile = replace(self.profile, checks=checks)
            except (ExecutionContractError, WorkflowRejected, StoreError, KeyError, TypeError, AttributeError) as exc:
                self._release_run_failed(lease, FailureClass.VALIDATION, 'native-writer-scope-mismatch')
                raise LauncherError('native-writer-scope-mismatch') from exc
        model = self.profile.model
        if model is not None:
            if self.proxy_lock is None:
                raise LauncherError("model_proxy_lock_unavailable")
            proxy_socket = self.proxy_lock.socket_path
            try:
                self.proxy_lock.verify_current()
                # The initial offset separates old journal records from this writer's usage.
                _, usage_offset, usage_identity = snapshot_usage_journal(proxy_socket)
            except (ModelWriterError, ModelProxyError) as exc:
                raise LauncherError(str(exc)) from exc
        # The stages of the run follow the plan: the store completes a run only from the collecting stage.
        self.service.advance_execution(
            lease, packet_digest=packet.packet_digest, stage=ExecutionStage.RUNNING, actor=self.actor,
            idempotency_key=canonical_digest({"command": command, "phase": "running"}),
            correlation_id=command,
        )
        lease = renew()
        stop = WriterStop()
        finished = threading.Event()
        watcher = None
        if stop_event is not None:
            watcher = threading.Thread(target=self._follow, args=(stop_event, stop, finished), daemon=True)
            watcher.start()
        try:
            with _Pulse(renew, renewal_seconds(lease, self.pulse_seconds), stop=stop) as pulse:
                writer = self.writer_port(writer_profile, self.confine)
                prompt = native_prompt if native_prompt is not None else self.profile.prompt
                if packet.provider.adapter_id == packet_client.CLIENT:
                    prompt = packet_scope.prompt(packet_scope.verify_packet(packet))
                parent_starts: tuple[str, ...] = ()
                integrated_parent = None
                if native_prompt is not None:
                    try:
                        parent_starts, integrated_parent = self._native_parent_dispatch(packet, context, parents)
                    except (LauncherError, StoreError, OSError, subprocess.SubprocessError) as exc:
                        diagnostic = exc.args[0] if isinstance(exc, LauncherError) else "parent_result_unverified"
                        self._release_run_failed(lease, FailureClass.VALIDATION, str(diagnostic)[:500])
                        raise LauncherError(str(diagnostic)) from exc
                if integrated_parent is not None:
                    result = writer.run(packet, prompt, stop=stop, parent_results=parents,
                                        parent_starts=parent_starts, integrated_parent=integrated_parent)
                elif parent_starts:
                    result = writer.run(packet, prompt, stop=stop, parent_results=parents,
                                        parent_starts=parent_starts)
                else:
                    result = writer.run(packet, prompt, stop=stop, parent_results=parents)
        except Exception:
            if stop.triggered:
                # A stopped writer keeps its worktree: the janitor moves the run to quarantine, and
                # only a decision of an operator removes it.
                self.janitor.release(handle, timeout_seconds=RELEASE_TIMEOUT_SECONDS)
            raise
        finally:
            finished.set()
            if watcher is not None:
                watcher.join(1.0)
        if stop.triggered:
            # The run ended because of an outside stop: the result is never offered to Factory.
            self.janitor.release(handle, timeout_seconds=RELEASE_TIMEOUT_SECONDS)
            raise LauncherError("writer_stopped_" + (stop.reason or "cancelled"))
        if result.status == "checks_failed" and result.failure_detail:
            # The exact error of the failed check reaches the journal here and the report of the run
            # below: the log of the phase does not survive the release of the run directory.
            print(f"factory worker: run {packet.run_id} failed checks: {result.failure_detail}",
                  file=sys.stderr)
        model_usage = None
        model_note = ""
        if model is not None:
            # The usage of a model run is the fact of the proxy: the buckets that the upstream
            # answers carried while the writer of this run was the only caller of the proxy.
            try:
                self.proxy_lock.verify_current()
                require_healthy_usage_journal(proxy_socket)
                records, _, _ = snapshot_usage_journal(proxy_socket, usage_offset, expected_identity=usage_identity)
                self.proxy_lock.verify_current()
            except (ModelProxyError, ModelWriterError) as exc:
                self._quarantine_unknown_usage(handle, pulse.lease or lease, str(exc))
                raise LauncherError(str(exc)) from exc
            # The raw answers of every model writer of this run (the packet client and the native
            # client) leave the spool of the proxy for the protected store before anything judges
            # them: an answer whose usage is unknown is refused below, but its evidence is kept
            # under the retention of the store. The store failure ends the run here.
            self._archive_attempts(records, packet, spool=raw_spool_path(proxy_socket))
            if native_prompt is not None and not native_model_window_is_exact(records, model.model_id):
                diagnostic = 'native-writer-usage-unqualified'
                if result.status == 'writer_failed' and result.failure_detail in packet_client.RESPONSE_DIAGNOSTIC_CODES:
                    diagnostic += ':' + result.failure_detail
                self._quarantine_unknown_usage(handle, pulse.lease or lease, diagnostic)
                raise LauncherError(diagnostic)
            model_usage = [0, 0, 0, 0, 0]
            for record in records:
                fact = record.get("usage") or {}
                if record.get("complete") is not True:
                    # An answer whose usage named no input or output tokens is an unknown spend:
                    # the window refuses as a whole instead of a fabricated zero beside the known.
                    self._quarantine_unknown_usage(handle, pulse.lease or lease,
                                                   "model_writer_usage_unavailable: no completed model call")
                    raise LauncherError("model_writer_usage_unavailable")
                for index, name in enumerate(("input_tokens", "output_tokens", "reasoning_tokens",
                                              "cached_input_tokens", "cache_write_tokens")):
                    value = fact.get(name)
                    model_usage[index] += value if type(value) is int and value >= 0 else 0
            if not any(model_usage):
                # The model answered, but no usage fact arrived from the proxy: the result of the
                # run is not offered, and a provider that called a model never records zero tokens.
                self._quarantine_unknown_usage(handle, pulse.lease or lease,
                                               "model_writer_usage_unavailable: no completed model call")
                raise LauncherError("model_writer_usage_unavailable")
            # The packet client sends one request, or exactly one retry (an answer that is not JSON,
            # or an edit that does not apply to the files).
            # The locked journal is ordered; the final complete answer supplies the outcome model.
            if model.client_id == packet_client.CLIENT and len(records) in (1, 2):
                actual = records[-1].get("model")
                if (packet_client.valid_response_model(actual) and (len(records) == 1 or all(
                        record.get("status") == 200 and packet_client.valid_response_model(record.get("model"))
                        for record in records))):
                    model_note = f" (model={actual})"
                if len(records) == 2:
                    # No response text or new report fields: count retry and result in the worker journal.
                    print(f"factory worker: run {packet.run_id} packet retry requests=2 result={result.status}",
                          file=sys.stderr)
        # The result commit gets its ref before anything else can fail or end this process.
        anchored = None
        if result.status == "checks_passed" and result.result_head_sha != result.input_head_sha:
            anchored = anchor_result(
                self.profile.repository_root, packet.task_id, packet.run_id, result.result_head_sha,
            )
        lease = pulse.lease or lease
        policy = WorkspacePolicy(
            packet.capability_policy.allowed_paths, ("read", "write"), packet.capability_policy.environment_names, (),
        )
        self.runtime.workspace.register(handle, policy, private_workspace(result.workspace))
        try:
            # The store binds a result to the lease of the run: its packet digest and its open attempt.
            attempt = self.service.execution_attempt(grant, actor=self.actor)
            envelope = local_result_envelope(
                result,
                repository_id=packet.repository_id,
                task_id=packet.task_id,
                run_id=packet.run_id,
                fence=lease.fence,
                packet_digest=packet.packet_digest,
                run_packet_digest=lease.packet_digest,
                attempt_id=attempt,
                policy_version=self.profile.policy_version,
            )
            self.admit(lease, envelope)
            lease = renew()
            output_bytes = result.patch.stat().st_size
            if model is None:
                # The local writer calls no model: zero rates, zero cost, zero tokens. The store completes a
                # run only when the usage of the run is on record.
                self.service.commit_execution_proposal(
                    lease,
                    packet_digest=packet.packet_digest,
                    sequence=1,
                    event_type="usage.reported",
                    payload={
                        "provider_call_id": f"local-writer:{attempt}", "price_table_digest": LOCAL_WRITER_PRICE_DIGEST,
                        "input_tokens": 0, "output_tokens": 0, "reasoning_tokens": 0, "cost_usd_micros": 0,
                        "output_bytes": output_bytes,
                    },
                    actor=self.actor,
                    idempotency_key=canonical_digest({"command": command, "phase": "usage"}),
                    correlation_id=command,
                )
                # The store holds two records of one usage: the proposal and the fact. They must agree.
                self.service.observe_usage(
                    lease,
                    provider_call_id=f"local-writer:{attempt}",
                    price_table_digest=LOCAL_WRITER_PRICE_DIGEST,
                    cost_usd_micros=0,
                    token_units=0,
                    output_bytes=output_bytes,
                    actor=self.actor,
                    idempotency_key=canonical_digest({"command": command, "phase": "usage_fact"}),
                    correlation_id=command,
                )
            else:
                # The proposal and its observation commit in one store transaction (the v2 protocol):
                # the cost is derived by the store from the price table of the operator profile.
                provider_call_id = f"model:{attempt}"
                self.service.commit_execution_proposal(
                    lease,
                    packet_digest=packet.packet_digest,
                    sequence=1,
                    event_type="usage.reported",
                    payload={
                        "provider_call_id": provider_call_id,
                        "price_table": model.price_table.to_dict(),
                        "price_table_digest": price_table_digest(model.price_table),
                        "input_tokens": model_usage[0], "output_tokens": model_usage[1],
                        "reasoning_tokens": model_usage[2], "cached_input_tokens": model_usage[3],
                        "cache_write_tokens": model_usage[4],
                        "output_bytes": output_bytes,
                    },
                    actor=self.actor,
                    idempotency_key=canonical_digest({"provider_call_id": provider_call_id, "phase": "usage"}),
                    correlation_id=command,
                    protocol_version=PROTOCOL_VERSION_V2,
                )
            lease = renew()
            self.service.advance_execution(
                lease, packet_digest=packet.packet_digest, stage=ExecutionStage.COLLECTING, actor=self.actor,
                idempotency_key=canonical_digest({"command": command, "phase": "collecting"}),
                correlation_id=command,
            )
            lease = renew()
            passed = envelope.outcome == "allow"
            diagnostic = f"local writer result {envelope.reason_code}"
            if result.failure_detail:
                diagnostic += f": {result.failure_detail}"
            self.service.commit_execution_proposal(
                lease,
                packet_digest=packet.packet_digest,
                sequence=2,
                event_type="run.completed" if passed else "run.failed",
                payload=({"summary": "local writer checks passed" + model_note} if passed else
                         {"failure_class": "validation", "diagnostic": diagnostic + model_note}),
                actor=self.actor,
                idempotency_key=canonical_digest({"command": command, "phase": "proposal"}),
                correlation_id=command,
            )
            self.service.finalize_execution(
                lease,
                packet_digest=packet.packet_digest,
                actor=self.actor,
                idempotency_key=canonical_digest({"command": command, "phase": "finalize"}),
                correlation_id=command,
            )
            self.outcome = DispatchOutcome(
                "completed" if passed else "rejected", envelope.record_digest, result.result_head_sha, anchored,
            )
            if passed:
                self._forget_attempts(packet.task_id)
        finally:
            self.janitor.release(handle, timeout_seconds=RELEASE_TIMEOUT_SECONDS)


class ResultPoster:
    """Admit one envelope through the public contract of the service: ``POST /v1/result-admissions``.

    The token is the credential of the worker process alone. It goes into one header of one client; the
    writer process never receives it (see ``validate_writer_boundary``).
    """

    def __init__(self, client: httpx.Client, token: str):
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}

    def __call__(self, lease: LeaseGrant, envelope) -> None:
        command = canonical_digest({"command": envelope.attempt_id, "phase": "result_admission"})
        response = self.client.post(
            "/v1/result-admissions",
            headers={**self.headers, "Idempotency-Key": command, "X-Correlation-ID": command[:36]},
            json={"grant": {
                "task_id": lease.task_id, "run_id": lease.run_id, "owner": lease.owner,
                "role": lease.role.value, "fence": lease.fence, "expires_at": lease.expires_at.isoformat(),
                "packet_digest": lease.packet_digest,
            }, "envelope": envelope.to_dict()},
        )
        if response.status_code >= 500:
            raise ConnectionError("result admission unavailable")
        if not response.is_success:
            raise ValueError(f"result admission refused: {response.status_code} {response.text[:200]}")


def _worker_actor(settings: FactorySettings) -> tuple[dict[str, Actor], Actor, Path, str]:
    from .server import load_actors

    token_file = os.environ.get("FACTORY_WORKER_TOKEN_FILE", "")
    if not token_file or not Path(token_file).is_absolute():
        raise LauncherError("worker_token_required")
    try:
        token = read_token_file(Path(token_file))
        actors = load_actors(settings.actors_file)
    except (SettingsError, RuntimeError) as exc:
        raise LauncherError("worker_token_unavailable") from exc
    if not isinstance(actors, dict):
        raise LauncherError("worker_actor_file_required")
    # The actor table of the server is keyed by the token value; the server hashes it when it compares.
    worker = actors.get(token)
    if worker is None or worker.actor_id != settings.worker_id:
        raise LauncherError("worker_token_mismatch")
    return {actor.actor_id: actor for actor in actors.values()}, worker, Path(token_file), token


def configured_writer_confine(value: str) -> WriterConfine | None:
    if not value:
        return None
    if value != 'bubblewrap':
        raise LauncherError('worker_isolation_invalid')
    try:
        return BubblewrapConfine()
    except ValueError as exc:
        raise LauncherError('worker_isolation_unavailable') from exc


def _native_profile(profile: WorkerProfile) -> bool:
    return profile.selection.prompt_template_digest == NATIVE_PROFILE_TEMPLATE_DIGEST


def _packet_boundary(settings, profile):
    from .store import PostgresFactoryStore

    base_ref = packet_scope.configured_base_ref()
    issue_number = packet_scope.configured_issue(base_ref)
    if profile.selection.provider.adapter_id != packet_client.CLIENT:
        if os.environ.get("FACTORY_PACKET_BASE") or base_ref != "main":
            raise ValueError("packet_profile_required")
        return None
    if (settings.worker_id != "claw-worker" or settings.worker_repository != "Dimkox/Getzilla"
            or os.environ.get("FACTORY_WORKFLOW_ROOT_TASK")):
        raise ValueError("packet_worker_configuration")
    return packet_scope.lab_boundary(os.environ.get("FACTORY_PACKET_BASE"), PostgresFactoryStore._verify_m0_authority,
                                     settings.actors_file, base_ref=base_ref, issue_number=issue_number)


def _worker_store(settings, profile, workflow_root):
    from .store import PostgresFactoryStore

    boundary = _packet_boundary(settings, profile)
    if boundary is None:
        store = PostgresFactoryStore(
            settings.database_url, workflow_root=Path(workflow_root),
            workflow_repository=settings.worker_repository,
            workflow_product_root=os.environ.get("FACTORY_WORKFLOW_ROOT_TASK") or None,
        )
        if _native_profile(profile):
            # The native profile is for the lab only: no other database can supply its claims.
            store.require_claw_lab_database()
        return store
    if os.environ.get("FACTORY_WORKER_ISOLATION") != "bubblewrap":
        raise ValueError("packet_worker_configuration")
    store = PostgresFactoryStore(settings.database_url, workflow_boundary=boundary)
    store.require_claw_lab_database()
    return store


def worker_from_environment() -> WorkerProcess:
    """Compose the regular worker from the environment, or refuse before a cycle runs.

    ``FactorySettings`` names the database, the actors, the worker and its recovery actor. The worker
    profile, the worker token and the workflow root come from ``FACTORY_WORKER_PROFILE_FILE``,
    ``FACTORY_WORKER_TOKEN_FILE`` and ``FACTORY_WORKER_WORKFLOW_ROOT``. The composition refuses a fake
    broker, an unknown actor, and a control socket or a private file inside the reach of the writer.
    """
    from .server import _runtime_readiness
    from .service import FactoryService
    from .store import PostgresArtifactAttestationStore

    settings = FactorySettings.from_environment()
    if not settings.worker_id:
        raise LauncherError("worker_not_configured")
    confine = configured_writer_confine(os.environ.get('FACTORY_WORKER_ISOLATION', ''))
    profile_path = os.environ.get("FACTORY_WORKER_PROFILE_FILE", "")
    workflow_root = os.environ.get("FACTORY_WORKER_WORKFLOW_ROOT", "")
    if not profile_path or not Path(profile_path).is_absolute():
        raise LauncherError("worker_profile_required")
    if not workflow_root or not Path(workflow_root).is_absolute():
        raise LauncherError("worker_workflow_root_required")
    profile = load_worker_profile(Path(profile_path))
    if _native_profile(profile) and (type(confine) is not BubblewrapConfine
                                     or not os.environ.get("FACTORY_WORKFLOW_ROOT_TASK")):
        # The native writer runs one published product root behind the boundary, or it does not start.
        raise LauncherError("native_worker_configuration")
    if _native_profile(profile) and os.environ.get("FACTORY_WORKFLOW_REPOSITORY") != settings.worker_repository:
        raise LauncherError("native_worker_repository_mismatch")
    actors, worker, token_file, token = _worker_actor(settings)
    if _native_profile(profile):
        # The native lab worker runs the staged client of this release that its own loaded profile names, or it
        # does not start. The check reads the snapshot above and never the profile file again.
        from .native_install import verify_loaded_binding

        try:
            verify_loaded_binding(profile)
        except ValueError as exc:
            raise LauncherError(str(exc)) from exc
    runtime_root = private_runtime_root(profile.runtime_root)
    validate_writer_boundary(
        repository_root=profile.repository_root, runtime_root=runtime_root, socket_path=settings.socket_path,
        private_files=(token_file, settings.actors_file, Path(profile_path)),
    )
    profile = WorkerProfile(
        profile.selection, profile.registry, profile.repository_root, runtime_root, profile.writer,
        profile.checks, profile.prompt, profile.policy_version, model=profile.model,
    )
    # The composition of the writer happens before the store and before any cycle: a provider with
    # a model refuses here, so the unit never comes up and never claims a task it would drop. The
    # dispatch holds the factory itself: every run builds its own writer when it claims.
    proxy_lock = None
    if profile.model is not None and confine is not None:
        try:
            proxy_lock = ModelProxyLock(profile.model.proxy_socket)
        except ModelWriterError as exc:
            raise LauncherError(str(exc)) from exc
    default_writer_port(profile, confine, proxy_lock=proxy_lock)
    try:
        store = _worker_store(settings, profile, workflow_root)
        runtime_session = _runtime_readiness(store).get("session_user")
    except Exception as exc:
        raise LauncherError("database_not_ready") from exc
    try:
        attestor = PostgresArtifactAttestationStore(settings.artifact_attestor_database_url)
        readiness = attestor.readiness()
    except Exception as exc:
        raise LauncherError("database_not_ready") from exc
    # The attestor is a separate login, as in the server: one role never records and decides.
    session = readiness.get("session_user")
    if (readiness.get("database_role") != "factory_artifact_attestor" or not isinstance(session, str) or not session
            or len(session) > 63 or session == runtime_session):
        raise LauncherError("database_not_ready")
    runtime = compose_trusted_runtime(attestor=attestor)
    service = FactoryService(
        store, execution_registry=profile.registry, artifact_broker=runtime.workspace,
        artifact_attestation_store=attestor, snapshot_broker=runtime.git,
    )
    janitor = WorkspaceJanitor(runtime_root, runtime.workspace, repository=profile.repository_root)
    client = httpx.Client(
        transport=httpx.HTTPTransport(uds=str(settings.socket_path)), base_url="http://factory.local", timeout=5.0,
    )
    dispatch = LocalWriterDispatch(
        service, actor=worker, profile=profile, runtime=runtime, admit=ResultPoster(client, token),
        pulse_seconds=max(1.0, settings.worker_lease_seconds / 3), janitor=janitor, confine=confine,
        proxy_lock=proxy_lock,
    )
    return compose_worker_from_environment(
        settings, service, actors=actors, dispatch=dispatch, workspace_releaser=janitor,
        selection=profile.selection,
    )


def trusted_dependencies_from_environment(*, server_settings=None):
    """The execution registry and the trusted brokers of the service, for a server that enables execution."""
    from .store import PostgresArtifactAttestationStore

    settings = server_settings or FactorySettings.from_environment()
    profile_path = os.environ.get("FACTORY_WORKER_PROFILE_FILE", "")
    if not profile_path or not Path(profile_path).is_absolute():
        raise LauncherError("worker_profile_required")
    profile = load_worker_profile(Path(profile_path))
    try:
        attestor = PostgresArtifactAttestationStore(settings.artifact_attestor_database_url)
    except Exception as exc:
        raise LauncherError("database_not_ready") from exc
    runtime = compose_trusted_runtime(attestor=attestor)
    dependencies = profile.registry, runtime.workspace, runtime.git
    if server_settings is None:
        return dependencies
    try:
        return *dependencies, _packet_boundary(settings, profile)
    except ValueError as exc:
        raise LauncherError("packet_worker_configuration") from exc


__all__ = [
    "DispatchOutcome", "LauncherError", "LocalWriterDispatch", "ResultPoster", "TrustedRuntime",
    "WorkerProfile", "WorkspaceJanitor", "anchor_result", "compose_trusted_runtime", "default_writer_port",
    "load_worker_profile",
    "private_runtime_root", "result_ref", "trusted_dependencies_from_environment", "validate_writer_boundary",
    "worker_from_environment",
]
