from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Callable, Literal, Mapping, Protocol

from .contracts import canonical_digest
from .protocol import MAX_DURABLE_PATH_BYTES, contains_structural_secret


_CREDENTIAL_NAME = re.compile(r"(?i)(?:key|token|secret|password|credential|trust_ci|openai|github|grok)")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_WORKSPACE = re.compile(r"^workspace:[0-9a-f]{64}$")
_MEDIA_TYPE = re.compile(r"^[a-z0-9.+-]+/[a-z0-9.+-]+$")


class WorkspaceError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class WorkspaceHandle:
    task_id: str
    run_id: str
    value: str


@dataclass(frozen=True)
class WorkspaceReleaseOutcome:
    # "quarantined": the run directory moved to quarantine, it is kept for an operator decision.
    status: Literal["released", "already_absent", "quarantined"]

    def __post_init__(self) -> None:
        if type(self.status) is not str or self.status not in {
            "released",
            "already_absent",
            "quarantined",
        }:
            raise WorkspaceError("workspace_release_outcome")


@dataclass(frozen=True)
class WorkspacePolicy:
    allowed_paths: tuple[str, ...]
    allowed_operations: tuple[str, ...]
    environment_names: tuple[str, ...]
    network_destinations: tuple[str, ...]


@dataclass(frozen=True)
class WorkspaceDecision:
    allowed: bool
    code: str


@dataclass(frozen=True)
class WorkspaceSnapshotV1:
    contract_version: int
    repository_id: str
    workspace_handle: str
    input_head_sha: str
    result_head_sha: str
    diff_digest: str
    diff_lines: int
    source: str
    workspace_snapshot_digest: str

    @classmethod
    def from_facts(cls, data: Mapping[str, object]) -> "WorkspaceSnapshotV1":
        fields = set(cls.__dataclass_fields__) - {"workspace_snapshot_digest"}
        if not isinstance(data, Mapping) or set(data) != fields:
            raise WorkspaceError("snapshot_fields")
        if data["contract_version"] != 1 or data["source"] != "trusted_git_broker":
            raise WorkspaceError("snapshot_source")
        repository = data["repository_id"]
        workspace = data["workspace_handle"]
        input_head = data["input_head_sha"]
        result_head = data["result_head_sha"]
        diff_digest = data["diff_digest"]
        diff_lines = data["diff_lines"]
        if not isinstance(repository, str) or not _IDENTIFIER.fullmatch(repository):
            raise WorkspaceError("snapshot_repository")
        if not isinstance(workspace, str) or not _WORKSPACE.fullmatch(workspace):
            raise WorkspaceError("snapshot_workspace")
        if not isinstance(input_head, str) or not _HEX40.fullmatch(input_head):
            raise WorkspaceError("snapshot_input_head")
        if not isinstance(result_head, str) or not _HEX40.fullmatch(result_head):
            raise WorkspaceError("snapshot_result_head")
        if not isinstance(diff_digest, str) or not _HEX64.fullmatch(diff_digest):
            raise WorkspaceError("snapshot_diff")
        if type(diff_lines) is not int or not 0 <= diff_lines <= 1_000_000:
            raise WorkspaceError("snapshot_diff_lines")
        values = {
            "contract_version": 1,
            "repository_id": repository,
            "workspace_handle": workspace,
            "input_head_sha": input_head,
            "result_head_sha": result_head,
            "diff_digest": diff_digest,
            "diff_lines": diff_lines,
            "source": "trusted_git_broker",
        }
        digest = canonical_digest({"contract": "adaptive-factory.workspace-snapshot/v1", **values})
        return cls(**values, workspace_snapshot_digest=digest)

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "WorkspaceSnapshotV1":
        fields = set(cls.__dataclass_fields__)
        if not isinstance(data, Mapping) or set(data) != fields:
            raise WorkspaceError("snapshot_fields")
        facts = {name: data[name] for name in fields - {"workspace_snapshot_digest"}}
        result = cls.from_facts(facts)
        supplied = data["workspace_snapshot_digest"]
        if supplied != result.workspace_snapshot_digest:
            raise WorkspaceError("snapshot_digest_mismatch")
        return result

    def to_dict(self) -> dict[str, object]:
        return {
            "contract_version": self.contract_version,
            "repository_id": self.repository_id,
            "workspace_handle": self.workspace_handle,
            "input_head_sha": self.input_head_sha,
            "result_head_sha": self.result_head_sha,
            "diff_digest": self.diff_digest,
            "diff_lines": self.diff_lines,
            "source": self.source,
            "workspace_snapshot_digest": self.workspace_snapshot_digest,
        }


@dataclass(frozen=True)
class WorkspaceSnapshotUnavailable:
    status: str = "unavailable"
    disposition: str = "needs_human"
    reason: str = "fake_runtime_no_git_evidence"


@dataclass(frozen=True)
class WorkspaceSnapshotRequest:
    task_id: str
    run_id: str
    repository_id: str
    workspace_handle: str
    input_head_sha: str


@dataclass(frozen=True)
class ArtifactAttestationRequest:
    task_id: str
    run_id: str
    repository_id: str
    packet_digest: str
    workspace_handle: str
    producer_sequence: int
    fence: int
    author_role: str
    artifact_class: str
    path: str
    sha256: str
    size_bytes: int
    media_type: str

    @classmethod
    def from_facts(cls, data: Mapping[str, object]) -> "ArtifactAttestationRequest":
        if not isinstance(data, Mapping) or set(data) != set(cls.__dataclass_fields__):
            raise WorkspaceError("artifact_attestation_fields")
        identifiers = (data["task_id"], data["run_id"], data["repository_id"])
        if any(not isinstance(value, str) or not _IDENTIFIER.fullmatch(value) for value in identifiers):
            raise WorkspaceError("artifact_attestation_identity")
        if not isinstance(data["packet_digest"], str) or not _HEX64.fullmatch(data["packet_digest"]):
            raise WorkspaceError("artifact_attestation_packet")
        if not isinstance(data["workspace_handle"], str) or not _WORKSPACE.fullmatch(data["workspace_handle"]):
            raise WorkspaceError("artifact_attestation_workspace")
        if type(data["producer_sequence"]) is not int or not 1 <= data["producer_sequence"] <= 100_000:
            raise WorkspaceError("artifact_attestation_sequence")
        if type(data["fence"]) is not int or not 1 <= data["fence"] < 2**63:
            raise WorkspaceError("artifact_attestation_fence")
        if data["author_role"] != "writer":
            raise WorkspaceError("artifact_attestation_role")
        if not isinstance(data["artifact_class"], str) or not _IDENTIFIER.fullmatch(data["artifact_class"]):
            raise WorkspaceError("artifact_attestation_class")
        path = data["path"]
        if not isinstance(path, str) or not path or "\x00" in path:
            raise WorkspaceError("artifact_attestation_path")
        try:
            path_bytes = path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise WorkspaceError("artifact_attestation_path") from exc
        if len(path_bytes) > MAX_DURABLE_PATH_BYTES or contains_structural_secret(path):
            raise WorkspaceError("artifact_attestation_path")
        candidate = PurePosixPath(path)
        if candidate.is_absolute() or ".." in candidate.parts or ".git" in candidate.parts or str(candidate) != path:
            raise WorkspaceError("artifact_attestation_path")
        if not isinstance(data["sha256"], str) or not _HEX64.fullmatch(data["sha256"]):
            raise WorkspaceError("artifact_attestation_digest")
        if type(data["size_bytes"]) is not int or not 0 <= data["size_bytes"] <= 1_000_000_000:
            raise WorkspaceError("artifact_attestation_size")
        if not isinstance(data["media_type"], str) or not _MEDIA_TYPE.fullmatch(data["media_type"]):
            raise WorkspaceError("artifact_attestation_media")
        return cls(**data)

    def to_dict(self) -> dict[str, object]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}

    @property
    def request_digest(self) -> str:
        return canonical_digest(
            {
                "contract": "adaptive-factory.artifact-attestation-request/v1",
                **self.to_dict(),
            }
        )


@dataclass(frozen=True)
class ArtifactAttestationV1:
    contract_version: int
    task_id: str
    run_id: str
    repository_id: str
    packet_digest: str
    workspace_handle: str
    producer_sequence: int
    fence: int
    author_role: str
    artifact_class: str
    path: str
    sha256: str
    size_bytes: int
    media_type: str
    source: str
    artifact_attestation_digest: str

    @classmethod
    def from_facts(cls, data: Mapping[str, object]) -> "ArtifactAttestationV1":
        fields = set(cls.__dataclass_fields__) - {"artifact_attestation_digest"}
        if not isinstance(data, Mapping) or set(data) != fields:
            raise WorkspaceError("artifact_attestation_fields")
        if type(data["contract_version"]) is not int or data["contract_version"] != 1 \
                or data["source"] != "trusted_workspace_broker":
            raise WorkspaceError("artifact_attestation_source")
        request = ArtifactAttestationRequest.from_facts(
            {name: data[name] for name in ArtifactAttestationRequest.__dataclass_fields__}
        )
        values = {
            "contract_version": 1,
            **request.to_dict(),
            "source": "trusted_workspace_broker",
        }
        digest = canonical_digest(
            {"contract": "adaptive-factory.artifact-attestation/v1", **values}
        )
        return cls(**values, artifact_attestation_digest=digest)

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "ArtifactAttestationV1":
        fields = set(cls.__dataclass_fields__)
        if not isinstance(data, Mapping) or set(data) != fields:
            raise WorkspaceError("artifact_attestation_fields")
        result = cls.from_facts(
            {name: data[name] for name in fields - {"artifact_attestation_digest"}}
        )
        if data["artifact_attestation_digest"] != result.artifact_attestation_digest:
            raise WorkspaceError("artifact_attestation_digest_mismatch")
        return result

    def to_dict(self) -> dict[str, object]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


class ArtifactAttestationBroker(Protocol):
    """Read-only artifact verification keyed by the canonical request digest.

    Repeated calls for the same ``request_digest`` must be deterministic and
    idempotent: they return the same attestation without external mutation or
    granting authority. Concurrent duplicate reads are allowed; durable
    attestation and proposal records remain the control plane's responsibility.
    """

    def attest_artifact(
        self, request: ArtifactAttestationRequest
    ) -> ArtifactAttestationV1 | ArtifactAttestationUnavailable:
        ...


@dataclass(frozen=True)
class ArtifactAttestationUnavailable:
    status: str = "unavailable"
    disposition: str = "needs_human"
    reason: str = "fake_runtime_no_artifact_evidence"


class FakeWorkspaceBroker:
    def __init__(self, *, symlinks: tuple[str, ...] = ()) -> None:
        self._policies: dict[WorkspaceHandle, WorkspacePolicy] = {}
        self._symlinks = tuple(PurePosixPath(value) for value in symlinks)

    def register(self, handle: WorkspaceHandle, policy: WorkspacePolicy) -> None:
        if handle in self._policies:
            raise WorkspaceError("duplicate_workspace")
        if policy.network_destinations:
            raise WorkspaceError("network_forbidden")
        self._policies[handle] = policy

    def release(
        self, handle: WorkspaceHandle, *, timeout_seconds: float
    ) -> WorkspaceReleaseOutcome:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0 < timeout_seconds < 30
        ):
            raise WorkspaceError("workspace_release_timeout")
        if self._policies.pop(handle, None) is None:
            return WorkspaceReleaseOutcome("already_absent")
        return WorkspaceReleaseOutcome("released")

    def _policy(self, handle: WorkspaceHandle) -> WorkspacePolicy:
        try:
            return self._policies[handle]
        except KeyError as exc:
            raise WorkspaceError("unknown_workspace") from exc

    def authorize(
        self,
        handle: WorkspaceHandle,
        *,
        operation: str,
        path: str | None = None,
        network_destination: str | None = None,
    ) -> WorkspaceDecision:
        policy = self._policy(handle)
        if operation == "network" or network_destination is not None:
            raise WorkspaceError("network_forbidden")
        if operation not in policy.allowed_operations:
            raise WorkspaceError("operation_forbidden")
        if path is None:
            raise WorkspaceError("path_required")
        candidate = PurePosixPath(path)
        if candidate.is_absolute() or ".." in candidate.parts or str(candidate) != path:
            raise WorkspaceError("path_escape")
        if ".git" in candidate.parts:
            raise WorkspaceError("git_boundary")
        if any(candidate == link or link in candidate.parents for link in self._symlinks):
            raise WorkspaceError("symlink_boundary")
        if not any(candidate == PurePosixPath(root) or PurePosixPath(root) in candidate.parents for root in policy.allowed_paths):
            raise WorkspaceError("path_forbidden")
        return WorkspaceDecision(True, "allowed")

    def sanitize_environment(self, handle: WorkspaceHandle, source: Mapping[str, str]) -> dict[str, str]:
        policy = self._policy(handle)
        result = {}
        for name in sorted(policy.environment_names):
            if name in source and not _CREDENTIAL_NAME.search(name):
                value = source[name]
                if not isinstance(value, str) or "\x00" in value:
                    raise WorkspaceError("invalid_environment")
                result[name] = value
        return result

    def attest_artifact(
        self, _request: ArtifactAttestationRequest
    ) -> ArtifactAttestationUnavailable:
        return ArtifactAttestationUnavailable()


class FakeGitBroker:
    _READ_ONLY = frozenset({"status", "diff", "show"})
    _EXTERNAL = frozenset({"push", "fetch", "remote", "pr", "merge", "tag"})

    def __init__(self, workspace: FakeWorkspaceBroker) -> None:
        self.workspace = workspace

    def perform(self, handle: WorkspaceHandle, operation: str) -> WorkspaceDecision:
        self.workspace._policy(handle)
        if operation in self._EXTERNAL:
            raise WorkspaceError("external_git_forbidden")
        if operation not in self._READ_ONLY:
            raise WorkspaceError("git_operation_forbidden")
        return WorkspaceDecision(True, "allowed")

    def snapshot(
        self,
        request: WorkspaceSnapshotRequest | WorkspaceHandle,
        *,
        timeout_seconds: float,
    ) -> WorkspaceSnapshotUnavailable:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0 < timeout_seconds <= 5
        ):
            raise WorkspaceError("snapshot_timeout")
        if isinstance(request, WorkspaceHandle):
            self.workspace._policy(request)
        return WorkspaceSnapshotUnavailable()


@dataclass(frozen=True)
class HostIsolationReport:
    status: str
    reasons: tuple[str, ...]
    sandbox_launcher: str | None
    id_mapper: str | None
    egress_boundary: str | None

    @classmethod
    def probe(
        cls,
        command_lookup: Callable[[str], str | None],
        userns_probe: Callable[[], tuple[bool, str]],
    ) -> "HostIsolationReport":
        sandbox = command_lookup("bwrap") or command_lookup("podman")
        id_mapper = command_lookup("newuidmap")
        egress = command_lookup("slirp4netns") or command_lookup("pasta")
        userns_ok, userns_detail = userns_probe()
        reasons = []
        if not sandbox:
            reasons.append("sandbox_launcher")
        if not id_mapper:
            reasons.append("id_mapper")
        if not egress:
            reasons.append("egress_boundary")
        if not userns_ok:
            reasons.append(f"userns:{userns_detail}")
        return cls("ready" if not reasons else "blocked", tuple(reasons), sandbox, id_mapper, egress)


# --- Trusted brokers -------------------------------------------------------------------------
# ``FakeWorkspaceBroker`` and ``FakeGitBroker`` above answer every request with "no evidence".
# The classes below read the real file system and a real Git repository. They grant nothing on
# their own: an attestation exists only after the artifact attestor capability has recorded it,
# and a snapshot only when the workspace is a clean Git worktree whose result contains the input.


MAX_DIFF_BYTES = 64 * 1024 * 1024
MAX_DIFF_LINES = 1_000_000
_GIT_ENVIRONMENT = {
    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_COUNT": "2",
    "GIT_CONFIG_KEY_0": "core.hooksPath",
    "GIT_CONFIG_VALUE_0": os.devnull,
    "GIT_CONFIG_KEY_1": "core.fsmonitor",
    "GIT_CONFIG_VALUE_1": "false",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
    "LC_ALL": "C",
    "TZ": "UTC",
}
_DIFF_ARGUMENTS = ("diff", "--no-ext-diff", "--no-textconv", "--full-index", "--binary")
_READ_ONLY_OPERATIONS = frozenset({"status", "diff", "show"})
MAX_PATH_BYTES = 65536
MAX_INDEX_BYTES = 512 * 1024 * 1024
MAX_INDEX_FILES = 8
_PRIVATE_GIT_DIRECTORY = "getzilla-broker-git-"


class ArtifactAttestationRecorder(Protocol):
    """Capability boundary that persists an attestation; ``PostgresArtifactAttestationStore``."""

    def record_artifact_attestation(
        self, attestation: ArtifactAttestationV1
    ) -> ArtifactAttestationV1 | ArtifactAttestationUnavailable: ...


@dataclass(frozen=True)
class _RegisteredWorkspace:
    root: Path
    policy: WorkspacePolicy
    device: int
    inode: int


class TrustedWorkspaceBroker:
    """Authorize paths of registered worktrees and attest the bytes of one artifact.

    The broker holds no authority. It reads a file below a registered worktree, compares the bytes
    with the request, and hands the result to the attestor capability. The durable record is the
    decision of that capability and of the control plane.
    """

    def __init__(self, *, attestor: ArtifactAttestationRecorder | None = None) -> None:
        self._attestor = attestor
        self._workspaces: dict[WorkspaceHandle, _RegisteredWorkspace] = {}

    def register(self, handle: WorkspaceHandle, policy: WorkspacePolicy, root: Path) -> None:
        if handle in self._workspaces:
            raise WorkspaceError("duplicate_workspace")
        if policy.network_destinations:
            raise WorkspaceError("network_forbidden")
        given = Path(root)
        try:
            info = given.lstat()
        except OSError as exc:
            raise WorkspaceError("workspace_root_unavailable") from exc
        # The root must be a real directory at the given path: no symbolic link in its place.
        if not stat.S_ISDIR(info.st_mode) or given.resolve(strict=True) != given.absolute():
            raise WorkspaceError("workspace_root_not_directory")
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise WorkspaceError("workspace_root_not_private")
        self._workspaces[handle] = _RegisteredWorkspace(
            given.absolute(), policy, info.st_dev, info.st_ino
        )

    def release(
        self, handle: WorkspaceHandle, *, timeout_seconds: float
    ) -> WorkspaceReleaseOutcome:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0 < timeout_seconds < 30
        ):
            raise WorkspaceError("workspace_release_timeout")
        if self._workspaces.pop(handle, None) is None:
            return WorkspaceReleaseOutcome("already_absent")
        return WorkspaceReleaseOutcome("released")

    def _workspace(self, handle: WorkspaceHandle) -> _RegisteredWorkspace:
        try:
            workspace = self._workspaces[handle]
        except KeyError as exc:
            raise WorkspaceError("unknown_workspace") from exc
        try:
            info = workspace.root.lstat()
        except OSError as exc:
            raise WorkspaceError("workspace_root_unavailable") from exc
        # A replaced root (for example a symbolic link to another tree) is not the registered one.
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (workspace.device, workspace.inode):
            raise WorkspaceError("workspace_root_changed")
        return workspace

    def _path(self, workspace: _RegisteredWorkspace, path: str) -> PurePosixPath:
        candidate = PurePosixPath(path)
        if candidate.is_absolute() or ".." in candidate.parts or str(candidate) != path:
            raise WorkspaceError("path_escape")
        if ".git" in candidate.parts:
            raise WorkspaceError("git_boundary")
        if not any(
            candidate == PurePosixPath(root) or PurePosixPath(root) in candidate.parents
            for root in workspace.policy.allowed_paths
        ):
            raise WorkspaceError("path_forbidden")
        return candidate

    def _open(self, workspace: _RegisteredWorkspace, candidate: PurePosixPath) -> int:
        """Open the file through its directories and refuse every symbolic link on the way."""
        directory = os.open(
            workspace.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
        try:
            info = os.fstat(directory)
            if (info.st_dev, info.st_ino) != (workspace.device, workspace.inode):
                raise WorkspaceError("workspace_root_changed")
            for part in candidate.parts[:-1]:
                child = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=directory,
                )
                os.close(directory)
                directory = child
            # O_NONBLOCK keeps a replaced file (a named pipe) from blocking the broker.
            return os.open(
                candidate.parts[-1],
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                dir_fd=directory,
            )
        finally:
            os.close(directory)

    def _matches(self, workspace: _RegisteredWorkspace, candidate: PurePosixPath,
                 request: ArtifactAttestationRequest) -> bool | None:
        """True when the bytes equal the request, False when they differ, None for no regular file."""
        descriptor = self._open(workspace, candidate)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return None
            if info.st_size != request.size_bytes:
                return False
            digest = hashlib.sha256()
            remaining = request.size_bytes
            while remaining:
                block = os.read(descriptor, min(1024 * 1024, remaining))
                if not block:
                    return False
                digest.update(block)
                remaining -= len(block)
            # A file that grew between fstat and the read is not the requested artifact.
            return not os.read(descriptor, 1) and digest.hexdigest() == request.sha256
        finally:
            os.close(descriptor)

    def attest_artifact(
        self, request: ArtifactAttestationRequest
    ) -> ArtifactAttestationV1 | ArtifactAttestationUnavailable:
        try:
            request = ArtifactAttestationRequest.from_facts(request.to_dict())
            workspace = self._workspace(
                WorkspaceHandle(request.task_id, request.run_id, request.workspace_handle)
            )
            # The path policy is checked before any byte of the workspace is read.
            candidate = self._path(workspace, request.path)
        except WorkspaceError:
            return ArtifactAttestationUnavailable(reason="artifact_request_refused")
        try:
            matched = self._matches(workspace, candidate, request)
        except (OSError, WorkspaceError):
            return ArtifactAttestationUnavailable(reason="artifact_unreadable")
        if matched is None:
            return ArtifactAttestationUnavailable(reason="artifact_unreadable")
        if not matched:
            return ArtifactAttestationUnavailable(reason="artifact_content_mismatch")
        if self._attestor is None:
            return ArtifactAttestationUnavailable(reason="artifact_attestor_unavailable")
        attestation = ArtifactAttestationV1.from_facts(
            {"contract_version": 1, **request.to_dict(), "source": "trusted_workspace_broker"}
        )
        try:
            return self._attestor.record_artifact_attestation(attestation)
        except Exception:
            return ArtifactAttestationUnavailable(reason="artifact_attestor_unavailable")


class TrustedGitBroker:
    """Read-only Git operations of registered worktrees and a snapshot of a committed result."""

    def __init__(self, workspace: TrustedWorkspaceBroker) -> None:
        self.workspace = workspace

    def perform(self, handle: WorkspaceHandle, operation: str) -> WorkspaceDecision:
        self.workspace._workspace(handle)
        if operation in {"push", "fetch", "remote", "pr", "merge", "tag"}:
            raise WorkspaceError("external_git_forbidden")
        if operation not in _READ_ONLY_OPERATIONS:
            raise WorkspaceError("git_operation_forbidden")
        return WorkspaceDecision(True, "allowed")

    def _git(
        self,
        root: Path,
        arguments: tuple[str, ...],
        deadline: float,
        budget: int = MAX_DIFF_BYTES,
        environment: dict[str, str] | None = None,
    ) -> bytes | None:
        if deadline <= time.monotonic():
            return None
        try:
            with subprocess.Popen(
                ["git", "--no-optional-locks", "-C", str(root), *arguments],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=_GIT_ENVIRONMENT if environment is None else environment,
            ) as process:
                try:
                    output = bytearray()
                    with selectors.DefaultSelector() as selector:
                        selector.register(process.stdout, selectors.EVENT_READ)
                        while True:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0 or not selector.select(remaining):
                                return None
                            chunk = os.read(process.stdout.fileno(), min(65536, budget + 1 - len(output)))
                            if not chunk:
                                break
                            output.extend(chunk)
                            if len(output) > budget:
                                return None
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or process.wait(timeout=remaining) != 0:
                        return None
                    return bytes(output)
                finally:
                    if process.poll() is None:
                        process.kill()
        except (OSError, subprocess.TimeoutExpired):
            return None

    @staticmethod
    def _copy_regular(origin: Path, target: Path, deadline: float, budget: int) -> int | None:
        """Copy one file of the worker into the private directory; the budget that is left, or None.

        The worker writes the directory. A link or a named pipe in place of a file must not lead the
        broker out of the directory and must not hold it: the file opens without a link follow and
        without a wait, must be a regular file, and is read in parts under the deadline and the budget.
        """
        descriptor = None
        try:
            descriptor = os.open(
                origin,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0),
            )
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_size > budget:
                return None
            with os.fdopen(descriptor, "rb") as stream, open(target, "wb") as output:
                descriptor = None
                total = 0
                while True:
                    if deadline <= time.monotonic():
                        return None
                    part = stream.read(min(65536, budget - total + 1))
                    if not part:
                        break
                    total += len(part)
                    if total > budget:
                        return None
                    output.write(part)
                after = os.fstat(stream.fileno())
        except OSError:
            return None
        finally:
            if descriptor is not None:
                os.close(descriptor)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns")
        if any(getattr(before, name) != getattr(after, name) for name in fields) or total != after.st_size:
            return None
        return budget - total

    def _private_git(self, root: Path, head: str, deadline: float) -> tuple[dict[str, str], str] | None:
        """A Git directory that the broker owns for the reads of a snapshot, or None.

        The worker owns the configuration of the worktree repository and can change it between two
        reads. A program in it (a clean filter, fsmonitor) runs in "git status" and decides what
        "clean" means. Git reads here only the configuration that this method writes. The result
        commit, a copy of the index and the objects come from the worktree; nothing there is changed.
        """
        located = self._git(
            root, ("rev-parse", "--git-path", "index", "--git-path", "objects"), deadline, budget=MAX_PATH_BYTES
        )
        if located is None or deadline <= time.monotonic():
            return None
        paths = located.decode("utf-8", "surrogateescape").splitlines()
        if len(paths) != 2 or not all(paths):
            return None
        index, objects = (Path(path) if Path(path).is_absolute() else root / path for path in paths)
        directory = Path(tempfile.mkdtemp(prefix=_PRIVATE_GIT_DIRECTORY))
        try:
            (directory / "refs").mkdir(mode=0o700)
            (directory / "objects" / "info").mkdir(mode=0o700, parents=True)
            (directory / "HEAD").write_text(head + "\n", encoding="ascii")
            (directory / "config").write_text("[core]\n\tbare = false\n\tfsmonitor = false\n", encoding="ascii")
            (directory / "objects" / "info" / "alternates").write_bytes(os.fsencode(objects) + b"\n")
            # A split index refers to its shared parts by name; a shallow clone needs its boundary.
            # One budget holds for all files together, and a file that is not there is not an error.
            shared = sorted(index.parent.glob("sharedindex.*"))
            copies = [(index, "index"), *((path, path.name) for path in shared)]
            shallow = index.parent / "shallow"
            if shallow.exists():
                copies.append((shallow, "shallow"))
            budget, ready = MAX_INDEX_BYTES, len(shared) <= MAX_INDEX_FILES
            for origin, name in copies:
                left = None if not ready else self._copy_regular(origin, directory / name, deadline, budget)
                if left is None:
                    ready = False
                else:
                    budget = left
            if not ready:
                shutil.rmtree(directory, ignore_errors=True)
                return None
        except (OSError, ValueError):
            shutil.rmtree(directory, ignore_errors=True)
            return None
        return dict(_GIT_ENVIRONMENT, GIT_DIR=directory, GIT_WORK_TREE=str(root)), directory

    def _snapshot_from(
        self,
        request: WorkspaceSnapshotRequest,
        workspace_root: Path,
        head: str,
        environment: dict[str, str],
        deadline: float,
    ) -> WorkspaceSnapshotV1 | WorkspaceSnapshotUnavailable:
        status = self._git(
            workspace_root, ("status", "--porcelain=v1", "--untracked=normal"), deadline, environment=environment
        )
        if status is None:
            return WorkspaceSnapshotUnavailable(reason="snapshot_git_unavailable")
        # A result that is not committed cannot be evidenced by a commit.
        if status.strip():
            return WorkspaceSnapshotUnavailable(reason="snapshot_dirty_workspace")
        contains = self._git(
            workspace_root,
            ("merge-base", "--is-ancestor", request.input_head_sha, head),
            deadline,
            environment=environment,
        )
        if contains is None:
            return WorkspaceSnapshotUnavailable(reason="snapshot_input_not_ancestor")
        diff = self._git(workspace_root, (*_DIFF_ARGUMENTS, request.input_head_sha, head), deadline, environment=environment)
        if diff is None or len(diff) > MAX_DIFF_BYTES:
            return WorkspaceSnapshotUnavailable(reason="snapshot_diff_unavailable")
        lines = diff.count(b"\n") + (1 if diff and not diff.endswith(b"\n") else 0)
        if lines > MAX_DIFF_LINES:
            return WorkspaceSnapshotUnavailable(reason="snapshot_diff_unavailable")
        try:
            return WorkspaceSnapshotV1.from_facts({
                "contract_version": 1,
                "repository_id": request.repository_id,
                "workspace_handle": request.workspace_handle,
                "input_head_sha": request.input_head_sha,
                "result_head_sha": head,
                "diff_digest": hashlib.sha256(diff).hexdigest(),
                "diff_lines": lines,
                "source": "trusted_git_broker",
            })
        except WorkspaceError:
            return WorkspaceSnapshotUnavailable(reason="snapshot_request_refused")

    def snapshot(
        self,
        request: WorkspaceSnapshotRequest | WorkspaceHandle,
        *,
        timeout_seconds: float,
    ) -> WorkspaceSnapshotV1 | WorkspaceSnapshotUnavailable:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0 < timeout_seconds <= 5
        ):
            raise WorkspaceError("snapshot_timeout")
        if isinstance(request, WorkspaceHandle):
            try:
                self.workspace._workspace(request)
            except WorkspaceError:
                return WorkspaceSnapshotUnavailable()
            return WorkspaceSnapshotUnavailable()
        try:
            workspace = self.workspace._workspace(
                WorkspaceHandle(request.task_id, request.run_id, request.workspace_handle)
            )
        except WorkspaceError:
            return WorkspaceSnapshotUnavailable(reason="snapshot_workspace_refused")
        deadline = time.monotonic() + timeout_seconds
        root = workspace.root
        result_head = self._git(root, ("rev-parse", "--verify", "HEAD^{commit}"), deadline)
        if result_head is None or deadline <= time.monotonic():
            return WorkspaceSnapshotUnavailable(reason="snapshot_git_unavailable")
        head = result_head.decode("ascii", "strict").strip()
        if not _HEX40.fullmatch(head):
            return WorkspaceSnapshotUnavailable(reason="snapshot_git_unavailable")
        private = self._private_git(root, head, deadline)
        if private is None:
            return WorkspaceSnapshotUnavailable(reason="snapshot_git_unavailable")
        environment, directory = private
        try:
            return self._snapshot_from(request, root, head, environment, deadline)
        finally:
            shutil.rmtree(directory, ignore_errors=True)
