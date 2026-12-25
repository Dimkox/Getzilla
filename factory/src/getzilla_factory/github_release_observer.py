"""Exact read-only release readback for an explicitly trusted GitHub operator host.

This is not a fallback from the anonymous profile, a grant, a reservation,
or a publication writer. The host supplies the existing pinned transport.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
from time import monotonic
from types import SimpleNamespace

from .contracts import HEX40, HEX64
from .github_delivery import DeliveryError
from .github_delivery_transport import GhDraftTransport
from .release_dispatch import ReleaseDispatchError, ReleaseIntent, ReleaseTagObservation


_REPO = "Dimkox/Getzilla"
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def _require(condition):
    if not condition:
        raise ReleaseDispatchError("release_readback_invalid")


@dataclass(frozen=True)
class ReleaseReadback:
    version: str
    source_commit: str
    source_tree: str
    artifact_name: str
    artifact_sha256: str
    artifact_size: int

    def __post_init__(self):
        _require(type(self.version) is str and len(self.version) <= 40 and _VERSION.fullmatch(self.version)
                 and all(type(v) is str and HEX40.fullmatch(v) for v in (self.source_commit, self.source_tree))
                 and type(self.artifact_name) is str and _NAME.fullmatch(self.artifact_name)
                 and type(self.artifact_sha256) is str and HEX64.fullmatch(self.artifact_sha256)
                 and type(self.artifact_size) is int and 0 < self.artifact_size < 2**63)

    @property
    def tag(self):
        return "v" + self.version

    @classmethod
    def from_intent(cls, intent):
        _require(type(intent) is ReleaseIntent)
        return cls(intent.version, intent.source_commit, intent.source_tree,
                   intent.artifact_name, intent.artifact_sha256, intent.artifact_size)


class _ReadOnlyReleaseRunner:
    """Concrete Linux host runner: exact GET endpoints, bounded pipes, no shell."""

    def __init__(self, path):
        self.path = str(Path(path))

    def run(self, *, argv, cwd, environment, stdin, timeout_seconds, max_output_bytes):
        prefix = (self.path, "api", "--hostname", "github.com", "--method", "GET")
        endpoint = re.compile(
            r"repos/Dimkox/Getzilla/(?:git/ref/tags/v[0-9]+\.[0-9]+\.[0-9]+"
            r"|git/(?:tags|commits)/[a-f0-9]{40}|releases/tags/v[0-9]+\.[0-9]+\.[0-9]+"
            r"|releases/assets/[1-9][0-9]{0,18})")
        if (os.name != "posix" or type(argv) is not tuple or len(argv) != 7
                or argv[:6] != prefix or type(argv[6]) is not str or len(argv[6]) > 160
                or not endpoint.fullmatch(argv[6]) or cwd != Path("/") or stdin != b""
                or type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30
                or type(max_output_bytes) is not int or not 0 < max_output_bytes <= 1_048_576):
            raise DeliveryError("release_readback_runner_binding")
        process = None
        complete = False
        deadline = monotonic() + timeout_seconds
        buffers = [bytearray(), bytearray()]
        total = 0
        try:
            process = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            with selectors.DefaultSelector() as selector:
                for index, pipe in enumerate((process.stdout, process.stderr)):
                    selector.register(pipe, selectors.EVENT_READ, index)
                while selector.get_map():
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise DeliveryError("release_readback_deadline")
                    events = selector.select(remaining)
                    if not events:
                        raise DeliveryError("release_readback_deadline")
                    for key, _ in events:
                        data = os.read(key.fd, min(65536, max_output_bytes - total + 1))
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        total += len(data)
                        if total > max_output_bytes:
                            raise DeliveryError("release_readback_output_limit")
                        buffers[key.data].extend(data)
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise DeliveryError("release_readback_deadline")
            code = process.wait(timeout=remaining)
            complete = True
            return SimpleNamespace(returncode=code, stdout=bytes(buffers[0]), stderr=bytes(buffers[1]))
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            raise DeliveryError("release_readback_runner_unavailable") from exc
        finally:
            if process is not None:
                if not complete:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        if process.poll() is None:
                            raise DeliveryError("release_readback_runner_unavailable")
                process.stdout.close()
                process.stderr.close()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired as exc:
                    raise DeliveryError("release_readback_runner_unavailable") from exc


class GhReleaseObserver:
    def __init__(self, transport):
        _require(isinstance(transport, GhDraftTransport) and transport.repository_id == _REPO
                 and transport.base_ref == "main")
        self.transport = transport

    @classmethod
    def for_operator(cls, *, gh_path, gh_sha256, auth_environment):
        """Compose only under the host's existing explicitly selected auth context."""
        transport = GhDraftTransport(repository_id=_REPO, base_ref="main",
            gh_path=gh_path, gh_sha256=gh_sha256, auth_environment=auth_environment,
            runner=_ReadOnlyReleaseRunner(gh_path))
        return cls(transport)

    def _get(self, suffix):
        try:
            value = self.transport._run("GET", "repos/" + _REPO + "/" + suffix)
        except DeliveryError as exc:
            raise ReleaseDispatchError("release_readback_unavailable") from exc
        _require(type(value) is dict)
        return value

    @staticmethod
    def _object(value):
        _require(type(value) is dict and value.get("type") in ("tag", "commit")
                 and type(value.get("sha")) is str and HEX40.fullmatch(value["sha"]))
        return value["type"], value["sha"]

    def _ref(self, request):
        value = self._get("git/ref/tags/" + request.tag)
        _require(value.get("ref") == "refs/tags/" + request.tag)
        return self._object(value.get("object"))

    def _tag(self, request):
        original = self._ref(request)
        kind, oid = original
        for _ in range(4):
            if kind == "commit":
                break
            tag = self._get("git/tags/" + oid)
            _require(tag.get("sha") == oid)
            kind, oid = self._object(tag.get("object"))
        _require(kind == "commit" and oid == request.source_commit)
        commit = self._get("git/commits/" + oid)
        _require(commit.get("sha") == oid and type(commit.get("tree")) is dict
                 and commit["tree"].get("sha") == request.source_tree)
        return original

    @staticmethod
    def _asset(value, request):
        _require(type(value) is dict and value.get("name") == request.artifact_name
                 and value.get("state") == "uploaded" and value.get("digest") == "sha256:" + request.artifact_sha256
                 and type(value.get("size")) is int and value["size"] == request.artifact_size
                 and type(value.get("id")) is int and 0 < value["id"] < 2**63)
        return value["id"]

    def _release(self, request):
        value = self._get("releases/tags/" + request.tag)
        _require(value.get("tag_name") == request.tag and value.get("draft") is False
                 and value.get("prerelease") is False and type(value.get("id")) is int
                 and 0 < value["id"] < 2**63 and type(value.get("assets")) is list
                 and all(type(asset) is dict for asset in value["assets"]))
        matches = [asset for asset in value["assets"] if asset.get("name") == request.artifact_name]
        _require(len(matches) == 1)
        return value["id"], self._asset(matches[0], request)

    def observe(self, request):
        _require(type(request) is ReleaseReadback)
        original = self._tag(request)
        release_id, asset_id = identity = self._release(request)
        _require(self._asset(self._get(f"releases/assets/{asset_id}"), request) == asset_id)
        _require(self._release(request) == identity and self._ref(request) == original)
        return dict(repository=_REPO, tag=request.tag, tag_object=original[1],
                    source_commit=request.source_commit, source_tree=request.source_tree,
                    artifact_name=request.artifact_name, artifact_sha256=request.artifact_sha256,
                    artifact_size=request.artifact_size, release_id=release_id, asset_id=asset_id,
                    url=f"https://github.com/{_REPO}/releases/tag/{request.tag}")

    def observe_tag(self, intent):
        request = ReleaseReadback.from_intent(intent)
        original = self._tag(request)
        _require(self._ref(request) == original)
        return ReleaseTagObservation(_REPO, request.tag, original[1], request.source_commit, request.source_tree)

    def observe_release(self, intent):
        return self.observe(ReleaseReadback.from_intent(intent))
