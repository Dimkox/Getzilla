"""The writer with a model behind the writer port, and the adapter of the model client.

The headless client of the model runs inside the boundary of the writer; its only network is the
unix socket of the local model proxy, which the boundary mounts as one file. The proxy injects the
key of the API, so no key exists in the environment or in the arguments of the writer.

The adapter is replaceable (rule 2 of the T06 contract): a change of contour changes the adapter,
not the port, and no signature here holds a type of any model vendor.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import fcntl
import hashlib
import os
import platform
from pathlib import Path
from typing import Protocol

from . import model_proxy, native_client
from .local_writer import IntegratedParentStart, LocalWriter, LocalWriterResult, WriterStop
from .model_proxy import ModelProxyError, proxy_lock_path, trusted_proxy_socket
from .packet_client import CLIENT, MODEL, PROXY
from .pricing import PriceTableV1, PricingContractError
from .writer_confine import WriterConfine, WriterSpec

MODEL_PROXY_SOCKET_PLACEHOLDER = "{model_proxy_socket}"
FILES_PLACEHOLDER = "{files}"
# The custody prefixes of the client tooling: the tooling opens a whole directory tree to the
# model, so the profile of a provider can never name /etc (the key of the proxy), /run (the
# journal of the spend), /home, the workspace, or anything else outside these prefixes. The
# prefixes themselves stay closed. Under /opt, admit only paths inside the dedicated tooling
# directory. Factory releases and other installed applications stay outside the boundary.
_TOOLING_PREFIXES = (Path("/opt/getzilla-model-tools"), Path("/usr"))
_IDENTITY_LIMITS = {"client_id": 128, "client_version": 64, "model_id": 128}
_LEGACY_PROFILE_FIELDS = frozenset({"client_id", "client_version", "model_id", "client_command",
                                   "proxy_socket", "price_table"})
_PROFILE_FIELDS = _LEGACY_PROFILE_FIELDS | {"sandbox_ro_paths"}


class ModelWriterError(ValueError):
    """The composition of a model writer is refused; the message is a stable code."""


def _text(value, name: str) -> str:
    limit = _IDENTITY_LIMITS[name]
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise ValueError(f"the model identity field {name} must be short printable text")
    return value


def _tooling_path_forbidden(canonical: Path, socket_directory: Path) -> bool:
    """One canonical tooling path against the policy of the closed prefixes.

    A profile can mount only a descendant of a tooling prefix. The directory of the proxy socket,
    its ancestors and its descendants are refused because it holds the lock and the usage journal.
    """
    if canonical in _TOOLING_PREFIXES or not any(
            canonical.is_relative_to(prefix) for prefix in _TOOLING_PREFIXES):
        return True
    return (canonical == socket_directory or canonical.is_relative_to(socket_directory)
            or socket_directory.is_relative_to(canonical))


def _files_marker(command: tuple[str, ...]) -> int | None:
    """The position of the ``{files}`` argument of the command, or None when it names none.

    The files of the closed area are separate arguments at the tail of the command: the
    placeholder names their one position, so it must hold exactly one argument, and that
    argument must be the last one. Anything else refuses the command with a stable code.
    """
    positions = [index for index, argument in enumerate(command) if FILES_PLACEHOLDER in argument]
    if (len(positions) > 1
            or any(command[index] != FILES_PLACEHOLDER for index in positions)
            or (positions and positions[0] != len(command) - 1)):
        raise ModelWriterError("model_writer_files_marker_invalid")
    return positions[0] if positions else None


@dataclass(frozen=True)
class ModelClientIdentity:
    """The identifiers of one model client that the proof of a run keeps."""

    client_id: str
    client_version: str
    model_id: str

    def __post_init__(self):
        _text(self.client_id, "client_id")
        _text(self.client_version, "client_version")
        _text(self.model_id, "model_id")

    def to_dict(self) -> dict[str, str]:
        return {"client_id": self.client_id, "client_version": self.client_version, "model_id": self.model_id}


class ModelPort(Protocol):
    """The model behind a writer, behind a replaceable adapter.

    The adapter names its identity for the proof of a run, and it renders the writer command that
    drives the headless client against the socket of the model proxy.
    """

    identity: ModelClientIdentity

    def command(self, proxy_socket: Path) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class HeadlessModelClient:
    """The default adapter: a headless CLI with an OpenAI-compatible address behind the proxy.

    The command template names the proxy socket exactly once through
    ``{model_proxy_socket}``; the adapter substitutes the path of the real socket. The
    template may also name the files of the closed area once through ``{files}`` as its
    last argument; the writer of the run substitutes the allowed paths of the packet.
    """

    identity: ModelClientIdentity
    command_template: tuple[str, ...]

    def __post_init__(self):
        if sum(argument.count(MODEL_PROXY_SOCKET_PLACEHOLDER) for argument in self.command_template) != 1:
            raise ModelWriterError("model_writer_command_invalid")
        _files_marker(self.command_template)

    def command(self, proxy_socket: Path) -> tuple[str, ...]:
        endpoint = str(proxy_socket)
        return tuple(
            argument.replace(MODEL_PROXY_SOCKET_PLACEHOLDER, endpoint)
            if MODEL_PROXY_SOCKET_PLACEHOLDER in argument else argument
            for argument in self.command_template
        )


@dataclass(frozen=True)
class ModelWriterProfile:
    """The model part of the worker profile under operator custody (closed shape)."""

    client_id: str
    client_version: str
    model_id: str
    client_command: tuple[str, ...]
    proxy_socket: Path
    price_table: PriceTableV1
    # The tooling of the client (a virtual environment, a redirector) that the boundary mounts
    # read-only: the operator keeps it in custody, the client runs it, nothing can change it.
    sandbox_ro_paths: tuple[Path, ...] = ()

    @classmethod
    def from_dict(cls, data) -> "ModelWriterProfile":
        if not isinstance(data, dict) or set(data) not in (_PROFILE_FIELDS, _LEGACY_PROFILE_FIELDS):
            raise ValueError("the model writer profile holds exactly its closed fields")
        command = data["client_command"]
        if (not isinstance(command, list) or not command
                or any(not isinstance(item, str) or not item or "\0" in item for item in command)):
            raise ValueError("the model client command must be a list of arguments")
        command = tuple(command)
        if sum(argument.count(MODEL_PROXY_SOCKET_PLACEHOLDER) for argument in command) != 1:
            raise ValueError("the model client command must name the model proxy socket once")
        try:
            _files_marker(command)
        except ModelWriterError:
            raise ValueError(
                "the model client command must name the files placeholder as the one last argument"
            ) from None
        socket = data["proxy_socket"]
        if not isinstance(socket, str) or not socket or not Path(socket).is_absolute() or ".." in Path(socket).parts:
            raise ValueError("the model proxy socket must be an absolute normalized path")
        ro_paths = data.get("sandbox_ro_paths", [])
        if (not isinstance(ro_paths, list)
                or any(not isinstance(item, str) or not item or "\0" in item for item in ro_paths)):
            raise ValueError("the read-only tooling paths must be a list of absolute paths")
        mounts: list[Path] = []
        for item in ro_paths:
            path = Path(item)
            if not path.is_absolute() or ".." in path.parts:
                raise ValueError("each read-only tooling path must be an absolute normalized path")
            if path not in mounts:
                mounts.append(path)
        try:
            price_table = PriceTableV1.from_dict(data["price_table"])
        except PricingContractError as exc:
            raise ValueError(f"the price table of the model is invalid: {exc}") from exc
        return cls(
            _text(data["client_id"], "client_id"), _text(data["client_version"], "client_version"),
            _text(data["model_id"], "model_id"), command, Path(socket), price_table,
            tuple(sorted(mounts, key=str)),
        )

    def to_dict(self) -> dict:
        return {
            "client_id": self.client_id, "client_version": self.client_version, "model_id": self.model_id,
            "client_command": list(self.client_command), "proxy_socket": str(self.proxy_socket),
            "price_table": self.price_table.to_dict(),
            "sandbox_ro_paths": [str(path) for path in self.sandbox_ro_paths],
        }


class _ProxySocketConfine:
    """The boundary of a model writer: the base boundary plus the socket and the tooling mounts."""

    def __init__(self, base: WriterConfine, socket_path: Path, ro_paths: tuple[Path, ...] = (),
                 *, packet_only: bool = False, verify_socket=None):
        self.packet_only = packet_only
        self._verify_socket = verify_socket
        self._base = base
        self._socket_path = socket_path
        self._ro_paths = ro_paths
        # Two runs of one model differ when their proxy or their tooling differs: the identity of
        # the boundary carries both, and the digest of the run changes with them.
        marker = hashlib.sha256(str(socket_path).encode())
        for path in ro_paths:
            marker.update(b"\0" + str(path).encode())
        self.identity = f"{base.identity}:model-proxy:{marker.hexdigest()[:32]}"

    def command(self, spec: WriterSpec) -> tuple[str, ...]:
        if self.packet_only:
            if spec.checking:
                return self._base.command(replace(spec, read_only_check=True))
            if not spec.packet_files:
                raise ModelWriterError("model_writer_files_empty")
        if self._verify_socket is not None:
            self._verify_socket()
        return self._base.command(replace(spec, bind_paths=spec.bind_paths + (self._socket_path,),
                                          ro_paths=self._ro_paths))


class ModelProxyLock:
    """Hold the model proxy flock for one worker composition."""

    def __init__(self, proxy_socket: Path):
        try:
            socket_path = trusted_proxy_socket(proxy_socket)
        except ModelProxyError as exc:
            raise ModelWriterError(str(exc)) from exc
        # One worker per proxy: the lock file is created by the proxy at start, and the worker
        # opens it read-only (its unit runs under ProtectSystem=strict: /run is read-only) and
        # holds the flock for the whole lifetime of the process, so the usage facts of two runs
        # can never mix in one journal window. A second worker on the same socket refuses here,
        # before any task is claimed; a missing or unreadable lock file is a stable refusal.
        self.socket_path = socket_path
        self._local_identity = None
        try:
            if socket_path == model_proxy.LOCAL_MODEL_PROXY:
                self._local_identity = self._socket_identity(socket_path)
            descriptor = os.open(proxy_lock_path(socket_path), os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise ModelWriterError("model_proxy_lock_unavailable") from exc
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            raise ModelWriterError("model_proxy_in_use") from exc
        self._stream = os.fdopen(descriptor, "r")
        if self._local_identity is not None:
            try:
                self.verify_current()
            except ModelWriterError:
                self._stream.close()
                raise

    @staticmethod
    def _socket_identity(path):
        info = path.lstat()
        return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mode

    def verify_current(self) -> None:
        """Refuse to use a journal whose lock path no longer names our open file."""
        try:
            if self._local_identity is not None and (
                    trusted_proxy_socket(self.socket_path) != self.socket_path
                    or self._socket_identity(self.socket_path) != self._local_identity):
                raise ModelWriterError("model_proxy_socket_untrusted")
            held = os.fstat(self._stream.fileno())
            current = os.stat(proxy_lock_path(self.socket_path), follow_symlinks=False)
        except ModelProxyError as exc:
            raise ModelWriterError(str(exc)) from exc
        except OSError as exc:
            raise ModelWriterError("model_proxy_lock_replaced") from exc
        if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
            raise ModelWriterError("model_proxy_lock_replaced")


class LocalModelWriter:
    """The execution of WriterPort that runs a model client inside the boundary of the writer."""

    def __init__(self, *, repository: Path, runtime: Path, model: ModelPort, proxy_socket: Path,
                 checks: tuple[tuple[str, ...], ...], confine: WriterConfine,
                 proxy_lock: ModelProxyLock | None = None,
                 sandbox_ro_paths: tuple[Path, ...] = (), closed_files_only: bool = False):
        if confine is None:
            # The boundary of the writer is the acceptance condition of T06: a provider with a model
            # never runs without it, and isolation stays off by default.
            raise ModelWriterError("model_writer_requires_boundary")
        strict_local = model.identity.model_id == native_client.LOCAL_MODEL
        if strict_local and proxy_socket != model_proxy.LOCAL_MODEL_PROXY:
            raise ModelWriterError("model_proxy_socket_untrusted")
        requested_socket = proxy_socket if strict_local else proxy_socket.resolve()
        native_command = model.command(requested_socket) if closed_files_only else None
        if native_command is not None and _files_marker(native_command) is None:
            raise ModelWriterError("native_writer_files_marker_required")
        self._proxy_lock = proxy_lock if proxy_lock is not None else ModelProxyLock(proxy_socket)
        socket_path = self._proxy_lock.socket_path
        if socket_path != requested_socket:
            raise ModelWriterError("model_proxy_socket_untrusted")
        if strict_local:
            self._proxy_lock.verify_current()
        self._strict_local = strict_local
        # The policy of the tooling runs on the canonical path (symlinks resolved), so a link
        # into /etc is the same refusal as /etc itself, and it runs before the check of the
        # existence, so /etc/getzilla-factory is forbidden whether or not it exists on this
        # worker. It runs once more after the strict resolve, because the strictly resolved path
        # is the one the boundary mounts, and the two differ when the last part of the way is a
        # symlink. Outside the custody prefixes and their closed roots, and anywhere near the
        # directory of the proxy socket with its lock and its journal of spend, the composition
        # refuses with a stable code before any task is claimed; inside them, a path must still
        # exist.
        socket_directory = socket_path.parent
        mounts: list[Path] = []
        for item in sandbox_ro_paths:
            path = Path(item)
            if not path.is_absolute() or ".." in path.parts:
                raise ModelWriterError("model_writer_ro_path_unavailable")
            try:
                canonical = path.resolve()
            except OSError as exc:
                raise ModelWriterError("model_writer_ro_path_unavailable") from exc
            if _tooling_path_forbidden(canonical, socket_directory):
                raise ModelWriterError("model_writer_ro_path_forbidden")
            try:
                canonical = canonical.resolve(strict=True)
            except OSError as exc:
                raise ModelWriterError("model_writer_ro_path_unavailable") from exc
            if _tooling_path_forbidden(canonical, socket_directory):
                raise ModelWriterError("model_writer_ro_path_forbidden")
            if not canonical.is_dir() and not canonical.is_file():
                raise ModelWriterError("model_writer_ro_path_unavailable")
            if canonical not in mounts:
                mounts.append(canonical)
        ro_paths = tuple(sorted(mounts, key=str))
        command = native_command if native_command is not None else model.command(socket_path)
        # A custom adapter may carry the files placeholder too: the composition refuses a
        # misplaced one before any run can start.
        self._files_index = _files_marker(command)
        if closed_files_only and self._files_index is None:
            raise ModelWriterError("native_writer_files_marker_required")
        packet_only = model.identity.client_id == CLIENT
        if packet_only:
            text = Path(__file__).with_name("packet_client.py").read_bytes()
            digest = hashlib.sha256(text).hexdigest()
            tool = Path("/usr/local/libexec/getzilla-packet-" + digest + ".py")
            if (model.identity.model_id != MODEL or str(socket_path) != PROXY
                    or ro_paths != (tool,) or tool.read_bytes() != text or tool.stat().st_uid != 0
                    or tool.stat().st_mode & 0o022 or command != (
                        "/usr/bin/python3", "-IBS", str(tool), PROXY, FILES_PLACEHOLDER)):
                raise ModelWriterError("model_writer_packet_client_invalid")
        self._command = command
        self.model = model
        self.proxy_socket = socket_path
        self._writer = LocalWriter(
            repository, runtime, command, (("/usr/bin/false",),) if packet_only else checks,
            confine=_ProxySocketConfine(confine, socket_path, ro_paths, packet_only=packet_only or closed_files_only,
                                        verify_socket=self._proxy_lock.verify_current if strict_local else None),
            native_regression=closed_files_only,
            # The proof of the run keeps the client, the model, the tooling and the operating
            # system: the client command and the checks are hashed beside them, and the OS is
            # added here.
            identity_extra={"model_client": model.identity.to_dict(),
                            "runtime_os": f"{platform.system()}/{platform.release()}/{platform.machine()}",
                            **({"closed_files_only": True} if closed_files_only else {})},
        )

    @property
    def identity_extra(self) -> dict:
        """The extra identity of the run: the client, the model and the operating system."""
        return self._writer.identity_extra

    def run(self, packet, prompt: str, stop: WriterStop | None = None,
            parent_results: tuple[dict, ...] = (), parent_starts: tuple[str, ...] = (),
            integrated_parent: IntegratedParentStart | None = None) -> LocalWriterResult:
        # The files of the closed area are the allowed paths of the packet, read per run: an
        # empty list has no writable file, so the run is refused before any process starts.
        if self._strict_local:
            self._proxy_lock.verify_current()
        files = tuple(packet.capability_policy.allowed_paths)
        if not files:
            raise ModelWriterError("model_writer_files_empty")
        writer = self._writer
        if self._files_index is not None:
            checks = writer.checks
            if self.model.identity.client_id == CLIENT:
                from . import packet_scope
                checks = packet_scope.checks(packet_scope.verify_packet(packet, prompt).plan)
                red, green = checks
                if red != green:
                    # The complete GREEN suite may omit the named regression.
                    # Require its success on the candidate as well.
                    checks = red, red, green
            # One argument per path, without a shell; the files sit at the tail of the command.
            command = self._command[:self._files_index] + files + self._command[self._files_index + 1:]
            writer = LocalWriter(
                writer.repository, writer.runtime, command, checks,
                confine=writer.confine, identity_extra=writer.identity_extra,
                native_regression=writer.native_regression,
            )
        # The model writer starts on the same verified parents as the writer without a model.
        if integrated_parent is not None:
            return writer.run(packet, prompt, stop=stop, parent_results=parent_results,
                              parent_starts=parent_starts, integrated_parent=integrated_parent)
        if parent_starts:
            return writer.run(packet, prompt, stop=stop, parent_results=parent_results, parent_starts=parent_starts)
        return writer.run(packet, prompt, stop=stop, parent_results=parent_results)


def local_model_writer(*, repository: Path, runtime: Path, checks: tuple[tuple[str, ...], ...],
                       model: ModelWriterProfile, confine: WriterConfine,
                       proxy_lock: ModelProxyLock | None = None, closed_files_only: bool = False) -> LocalModelWriter:
    """Compose the model writer of one operator profile behind the default adapter."""
    if not isinstance(model, ModelWriterProfile):
        raise ModelWriterError("model_writer_profile_invalid")
    client = HeadlessModelClient(
        ModelClientIdentity(model.client_id, model.client_version, model.model_id), model.client_command,
    )
    return LocalModelWriter(
        repository=repository, runtime=runtime, model=client, proxy_socket=model.proxy_socket,
        checks=checks, confine=confine, proxy_lock=proxy_lock,
        sandbox_ro_paths=model.sandbox_ro_paths, closed_files_only=closed_files_only,
    )
