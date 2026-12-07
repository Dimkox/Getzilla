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

from .local_writer import LocalWriter, LocalWriterResult, WriterStop
from .model_proxy import ModelProxyError, proxy_lock_path, trusted_proxy_socket
from .pricing import PriceTableV1, PricingContractError
from .writer_confine import WriterConfine, WriterSpec

MODEL_PROXY_SOCKET_PLACEHOLDER = "{model_proxy_socket}"
# The custody prefixes of the client tooling: the tooling opens a whole directory tree to the
# model, so the profile of a provider can never name /etc (the key of the proxy), /run (the
# journal of the spend), /home, the workspace, or anything else outside these prefixes. The
# prefixes themselves stay closed: /opt holds the releases of the Factory, /usr holds the
# system, and only a path strictly inside either of them is the custody of the tooling.
_TOOLING_PREFIXES = (Path("/opt"), Path("/usr"))
_IDENTITY_LIMITS = {"client_id": 128, "client_version": 64, "model_id": 128}
_PROFILE_FIELDS = frozenset({"client_id", "client_version", "model_id", "client_command", "proxy_socket",
                             "price_table", "sandbox_ro_paths"})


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

    The prefixes stay closed themselves: a profile with /opt would open every release of the
    Factory to the model. The directory of the proxy socket is refused as the path, as a parent,
    and as a parent of the path: it keeps the lock and the journal of the spend.
    """
    if canonical in _TOOLING_PREFIXES or not any(
            canonical.is_relative_to(prefix) for prefix in _TOOLING_PREFIXES):
        return True
    return (canonical == socket_directory or canonical.is_relative_to(socket_directory)
            or socket_directory.is_relative_to(canonical))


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
    ``{model_proxy_socket}``; the adapter substitutes the path of the real socket.
    """

    identity: ModelClientIdentity
    command_template: tuple[str, ...]

    def __post_init__(self):
        if sum(argument.count(MODEL_PROXY_SOCKET_PLACEHOLDER) for argument in self.command_template) != 1:
            raise ModelWriterError("model_writer_command_invalid")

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
        if not isinstance(data, dict) or set(data) != _PROFILE_FIELDS:
            raise ValueError("the model writer profile holds exactly its closed fields")
        command = data["client_command"]
        if (not isinstance(command, list) or not command
                or any(not isinstance(item, str) or not item or "\0" in item for item in command)):
            raise ValueError("the model client command must be a list of arguments")
        command = tuple(command)
        if sum(argument.count(MODEL_PROXY_SOCKET_PLACEHOLDER) for argument in command) != 1:
            raise ValueError("the model client command must name the model proxy socket once")
        socket = data["proxy_socket"]
        if not isinstance(socket, str) or not socket or not Path(socket).is_absolute() or ".." in Path(socket).parts:
            raise ValueError("the model proxy socket must be an absolute normalized path")
        ro_paths = data["sandbox_ro_paths"]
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

    def __init__(self, base: WriterConfine, socket_path: Path, ro_paths: tuple[Path, ...] = ()):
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
        return self._base.command(replace(spec, bind_paths=spec.bind_paths + (self._socket_path,),
                                          ro_paths=self._ro_paths))


class LocalModelWriter:
    """The execution of WriterPort that runs a model client inside the boundary of the writer."""

    def __init__(self, *, repository: Path, runtime: Path, model: ModelPort, proxy_socket: Path,
                 checks: tuple[tuple[str, ...], ...], confine: WriterConfine,
                 sandbox_ro_paths: tuple[Path, ...] = ()):
        if confine is None:
            # The boundary of the writer is the acceptance condition of T06: a provider with a model
            # never runs without it, and isolation stays off by default.
            raise ModelWriterError("model_writer_requires_boundary")
        try:
            socket_path = trusted_proxy_socket(proxy_socket)
        except ModelProxyError as exc:
            raise ModelWriterError(str(exc)) from exc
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
        # One worker per proxy: the lock file is created by the proxy at start, and the worker
        # opens it read-only (its unit runs under ProtectSystem=strict: /run is read-only) and
        # holds the flock for the whole lifetime of the process, so the usage facts of two runs
        # can never mix in one journal window. A second worker on the same socket refuses here,
        # before any task is claimed; a missing or unreadable lock file is a stable refusal.
        lock_path = proxy_lock_path(socket_path)
        try:
            descriptor = os.open(lock_path, os.O_RDONLY)
        except OSError as exc:
            raise ModelWriterError("model_proxy_lock_unavailable") from exc
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            raise ModelWriterError("model_proxy_in_use") from exc
        self._proxy_lock = os.fdopen(descriptor, "r")
        command = model.command(socket_path)
        self.model = model
        self.proxy_socket = socket_path
        self._writer = LocalWriter(
            repository, runtime, command, checks,
            confine=_ProxySocketConfine(confine, socket_path, ro_paths),
            # The proof of the run keeps the client, the model, the tooling and the operating
            # system: the client command and the checks are hashed beside them, and the OS is
            # added here.
            identity_extra={"model_client": model.identity.to_dict(),
                            "runtime_os": f"{platform.system()}/{platform.release()}/{platform.machine()}"},
        )

    @property
    def identity_extra(self) -> dict:
        """The extra identity of the run: the client, the model and the operating system."""
        return self._writer.identity_extra

    def run(self, packet, prompt: str, stop: WriterStop | None = None) -> LocalWriterResult:
        return self._writer.run(packet, prompt, stop=stop)


def local_model_writer(*, repository: Path, runtime: Path, checks: tuple[tuple[str, ...], ...],
                       model: ModelWriterProfile, confine: WriterConfine) -> LocalModelWriter:
    """Compose the model writer of one operator profile behind the default adapter."""
    if not isinstance(model, ModelWriterProfile):
        raise ModelWriterError("model_writer_profile_invalid")
    client = HeadlessModelClient(
        ModelClientIdentity(model.client_id, model.client_version, model.model_id), model.client_command,
    )
    return LocalModelWriter(
        repository=repository, runtime=runtime, model=client, proxy_socket=model.proxy_socket,
        checks=checks, confine=confine, sandbox_ro_paths=model.sandbox_ro_paths,
    )
