"""The local egress proxy of one model API.

The proxy owns the key of the model API and is the only network egress of a model writer: the writer
reaches the model through the unix socket of the proxy, the proxy forwards one request to one allowed
upstream host and injects the key. The writer sees neither the key nor any other network address.

The requests of the writer follow the allow list of the unit (``--allow 'METHOD /path'``): exact
match of the method and of the path after the base URL of the upstream, and a 403 before any
upstream byte for everything else, so no other endpoint of the account behind the key is reachable
from the writer. A proxy without a list refuses to start.

The unit may also name the exact ``Host`` of the client itself (``--client-host <host:port>``) for
a client that reaches the proxy through its own redirector: only the ``Host`` of the upstream and
that one value stay acceptable, and a repeated option refuses to start.

The proxy records the usage of upstream answers. The launcher assigns the recorded usage to each
run.
"""
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import threading
import time
from urllib.parse import urlsplit

import httpx

from .native_client import LOCAL_MODEL, LOCAL_PROXY, _strict_json, Refusal
from .settings import OPENROUTER_HOST, SettingsError, read_private_file, with_openrouter_attribution

LOCAL_MODEL_PROXY = Path(LOCAL_PROXY)
MAX_KEY_BYTES = 4096
MAX_REQUEST_HEAD_BYTES = 32 * 1024
DEFAULT_MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024
CONNECTION_SECONDS = 300.0
UPSTREAM_TIMEOUT = httpx.Timeout(connect=15.0, read=600.0, write=120.0, pool=600.0)
DRAIN_SECONDS = 1.0
LISTEN_BACKLOG = 4
ACCEPT_SECONDS = 0.5
JOURNAL_CHECK_SECONDS = 2.0
_PROXY_START_RECORD = {"kind": "proxy_start"}
_USAGE_RECORD_FIELDS = {"received_at", "method", "path", "status", "usage", "complete"}
_USAGE_RECORD_MODEL_FIELDS = _USAGE_RECORD_FIELDS | {"model"}
# The raw answer of every upstream answer is spooled before the record of its usage is written and
# before one byte of it reaches the writer (GZDEV-426, FR01): what a refused answer contained stays
# provable after the run. The spool is beside the journal, in the private directory of the proxy;
# the dispatcher of the worker moves each file into its protected store (model_attempts.py).
RAW_RECORD_FIELDS = {"name", "bytes", "sha256", "whole"}
_USAGE_RECORD_RAW_FIELDS = _USAGE_RECORD_MODEL_FIELDS | {"raw"}
RAW_MAX_BYTES = 4 * 1024 * 1024
# A spooled answer that no dispatcher collected (a worker that died before its archive) does not
# stay in the spool: the sweep (proxy start, then hourly) removes it after a day.
RAW_SPOOL_RETENTION_SECONDS = 24 * 60 * 60
# The sweep also runs between two connections of a proxy that never restarts.
RAW_SWEEP_INTERVAL_SECONDS = 60 * 60
_MODEL_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}")
_USAGE_TOKEN_FIELDS = {"input_tokens", "output_tokens", "reasoning_tokens", "cached_input_tokens", "cache_write_tokens"}
# One request of the writer becomes one request of the proxy: the proxy rewrites the identity of
# the caller, so its headers are never forwarded as they are.
_FORBIDDEN_REQUEST_HEADERS = frozenset({
    "authorization", "connection", "content-length", "host", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
})
_FORBIDDEN_RESPONSE_HEADERS = frozenset({"connection", "content-length", "keep-alive", "transfer-encoding"})
_REASONS = {500: "Internal Server Error", 400: "Bad Request", 403: "Forbidden", 408: "Request Timeout", 413: "Content Too Large",
            502: "Bad Gateway", 503: "Service Unavailable"}


class ModelProxyError(ValueError):
    """The proxy refuses to start or to serve; the message is a stable code."""


_ALLOWED_METHOD = re.compile(r"[A-Z]+")
# No percent escapes, no query, no fragment, no whitespace, no backslash: an entry of the allow
# list is readable back character for character, so a rule can never match an encoded shape.
_ALLOWED_PATH = re.compile(r"/[A-Za-z0-9._~/-]+")


def parse_allowed_requests(values) -> tuple[tuple[str, str], ...]:
    """Parse the ``--allow`` entries of the unit into repeatable ``(METHOD, path)`` rules.

    Every entry is ``METHOD /path``: exact match of the method and of the path after the base URL
    of the upstream. A path with a dot-dot segment, a doubled slash or a percent escape is a
    refusal at start, never a rule. An empty list is a refusal too: a proxy that holds the key of
    the API and forwards nothing has no purpose, and a missing rule must end the deployment with a
    stable code instead of answering 403 to everything from a listening socket.
    """
    if not isinstance(values, (list, tuple)) or not values:
        raise ModelProxyError("model_proxy_allow_empty")
    allowed: list[tuple[str, str]] = []
    for value in values:
        if not isinstance(value, str):
            raise ModelProxyError("model_proxy_allow_invalid")
        parts = value.split()
        if len(parts) != 2:
            raise ModelProxyError("model_proxy_allow_invalid")
        method, path = parts
        if (not _ALLOWED_METHOD.fullmatch(method) or not _ALLOWED_PATH.fullmatch(path)
                or ".." in path or "//" in path):
            raise ModelProxyError("model_proxy_allow_invalid")
        pair = (method, path)
        if pair not in allowed:
            allowed.append(pair)
    return tuple(sorted(allowed))


def is_loopback_host(host: str) -> bool:
    """Tell whether the host of the upstream is the loopback of the unit."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_client_host(value) -> str:
    """Validate the ``--client-host`` value of the unit: the exact ``Host`` of the client.

    The value is one ``host:port`` shape (a bracketed IPv6 address keeps its brackets). The value
    is matched character for character against the ``Host`` header of the request, so nothing is
    normalized or resolved here, and any other shape is a refusal at start, never a rule.
    """
    if not isinstance(value, str) or not value:
        raise ModelProxyError("model_proxy_client_host_invalid")
    host, separator, port_text = value.rpartition(":")
    if not separator or not (port_text.isascii() and port_text.isdigit()):
        raise ModelProxyError("model_proxy_client_host_invalid")
    opening, closing = host.startswith("["), host.endswith("]")
    if opening != closing:
        raise ModelProxyError("model_proxy_client_host_invalid")
    bare = host.strip("[]")
    # A colon address is an IPv6 literal only inside brackets; bare, the value has no shape of a
    # Host header, and a deployment with it is a mistake to end at start.
    if (not bare or (":" in bare and not opening)
            or any(character in bare for character in "/ \t@")):
        raise ModelProxyError("model_proxy_client_host_invalid")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ModelProxyError("model_proxy_client_host_invalid")
    return value


class _BadRequest(Exception):
    """A request that the proxy refuses without an upstream call."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def trusted_proxy_socket(path: Path) -> Path:
    """Accept only a file socket inside a private directory of this user.

    The private directory keeps every other user from connecting beside the writer, from replacing
    the socket, and from naming a path that a later bind of the boundary would mount instead. A
    socket in a shared directory such as ``/tmp`` is a refusal.
    """
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or path.name in {"", ".", ".."}:
        raise ModelProxyError("model_proxy_socket_untrusted")
    try:
        resolved = path.resolve(strict=True)
        # The dedicated local endpoint is an identity, not a path alias. A
        # resolved public socket is otherwise indistinguishable by uid/mode.
        if resolved != path and LOCAL_MODEL_PROXY in (path, resolved):
            raise ModelProxyError("model_proxy_socket_untrusted")
        entry = resolved.lstat()
        parent = resolved.parent.lstat()
    except OSError as exc:
        raise ModelProxyError("model_proxy_socket_untrusted") from exc
    if (os.name != "posix" or not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != os.geteuid()
            or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) & 0o077):
        raise ModelProxyError("model_proxy_socket_untrusted")
    return resolved


def proxy_lock_path(socket_path: Path) -> Path:
    """The lock file of the proxy: beside the socket, in the same private directory.

    The proxy creates it at start (0600); the worker opens it read-only and takes the flock, so
    the worker unit needs no write access to the directory of the proxy.
    """
    socket_path = Path(socket_path)
    return socket_path.parent / (socket_path.name + ".lock")


def usage_journal_path(socket_path: Path) -> Path:
    """The journal of the usage facts: beside the socket, in the same private directory.

    The directory of the socket is guarded by ``trusted_proxy_socket`` (one user, mode 0700), and
    the boundary of the writer mounts the socket file only - the journal is never reachable by the
    writer, and the dispatcher of the worker reads it as the same user.
    """
    socket_path = Path(socket_path)
    return socket_path.parent / (socket_path.name + ".usage.jsonl")


def raw_spool_path(socket_path: Path) -> Path:
    """The directory of the spooled raw answers.

    The units name it once (GETZILLA_MODEL_SPOOL_DIR: the cache directory that the proxy and the
    worker share, so the dispatcher can remove the spooled copy after its archive). Without the
    variable it is beside the journal, with the same custody.
    """
    configured = os.environ.get("GETZILLA_MODEL_SPOOL_DIR")
    if configured:
        path = Path(configured)
        if not path.is_absolute() or len(path.parts) < 3 or ".." in path.parts:
            raise ModelProxyError("model_proxy_raw_spool_invalid")
        return path
    socket_path = Path(socket_path)
    return socket_path.parent / (socket_path.name + ".raw")


def read_usage_records(socket_path: Path, offset: int = 0) -> tuple[tuple[dict, ...], int]:
    """Return records from the offset and the snapshot size in bytes."""
    records, size, _ = snapshot_usage_journal(socket_path, offset)
    return records, size


def snapshot_usage_journal(
    socket_path: Path, offset: int = 0, *, expected_identity: tuple[int, int] | None = None,
) -> tuple[tuple[dict, ...], int, tuple[int, int]]:
    """Read the usage records that the proxy appended since the byte offset.

    The proxy serves one request at a time and one worker, so the records after the offset belong
    to the run that called between the two reads. Bind the offset to the journal descriptor's
    identity so a replacement cannot supply records for a previously opened window.

    A record carries usage and, when available, the model identifier reported by the upstream.
    The request and response bodies stay private.
    """
    # A running proxy always writes its initial marker. Open once and validate the same file
    # descriptor used for the byte snapshot, even if the directory entry changes meanwhile.
    def open_journal(path, flags):
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    path = usage_journal_path(socket_path)
    try:
        with open(path, "rb", opener=open_journal) as stream:
            info = os.fstat(stream.fileno())
            identity = info.st_dev, info.st_ino
            if expected_identity is not None and identity != expected_identity:
                raise ModelProxyError("model_usage_journal_replaced")
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or not 0 <= offset <= info.st_size:
                raise ValueError("invalid journal file or offset")
            if offset:
                stream.seek(offset - 1)
                if stream.read(1) != b"\n":
                    raise ValueError("journal offset splits a record")
            records = []
            remaining = info.st_size - offset
            while remaining:
                line = stream.readline(remaining)
                if not line.endswith(b"\n"):
                    raise ValueError("partial journal record")
                records.append(_decode_usage_record(line))
                remaining -= len(line)
            current = path.lstat()
            if (current.st_dev, current.st_ino) != identity:
                raise ModelProxyError("model_usage_journal_replaced")
            return tuple(records), info.st_size, identity
    except ModelProxyError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise ModelProxyError("model_usage_journal_unreadable") from exc


def _decode_usage_record(line: bytes) -> dict:
    record = json.loads(line.decode("utf-8"))
    if record == _PROXY_START_RECORD:
        return record
    if (not isinstance(record, dict)
            or set(record) not in (_USAGE_RECORD_FIELDS, _USAGE_RECORD_MODEL_FIELDS,
                                  _USAGE_RECORD_FIELDS | {"raw"}, _USAGE_RECORD_RAW_FIELDS)
            or type(record["complete"]) is not bool or type(record["status"]) is not int
            or any(not isinstance(record[field], str) for field in ("received_at", "method", "path"))):
        raise ValueError("invalid usage record")
    if "model" in record and _model_identifier(record["model"]) is None:
        raise ValueError("invalid usage model")
    if "raw" in record:
        raw = record["raw"]
        if (not isinstance(raw, dict) or set(raw) != RAW_RECORD_FIELDS
                or type(raw["bytes"]) is not int or raw["bytes"] < 0 or type(raw["whole"]) is not bool
                or (raw["name"] is None) != (raw["sha256"] is None)
                or (raw["name"] is not None and (
                    not isinstance(raw["name"], str) or not re.fullmatch(r"[0-9]{19,30}\.raw", raw["name"])
                    or not isinstance(raw["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", raw["sha256"])))):
            raise ValueError("invalid raw answer record")
    usage = record["usage"]
    if usage is None and record["complete"] is False:
        return record
    if (not isinstance(usage, dict) or set(usage) != _USAGE_TOKEN_FIELDS
            or any(type(tokens) is not int or tokens < 0 for tokens in usage.values())):
        raise ValueError("invalid usage counts")
    return record


def _model_identifier(value: object) -> str | None:
    if isinstance(value, str) and _MODEL_IDENTIFIER.fullmatch(value):
        return value
    return None


def require_healthy_usage_journal(socket_path: Path) -> None:
    """Check the live append latch over the trusted local socket without forwarding a request."""
    # '/' cannot match the configured allow list. A healthy proxy gives its existing local 403.
    # A poisoned proxy answers 503 before checking the request, even if the journal still reads.
    try:
        transport = httpx.HTTPTransport(uds=str(socket_path))
        with httpx.Client(transport=transport, timeout=JOURNAL_CHECK_SECONDS) as client:
            response = client.options("http://localhost/")
            if response.status_code == 403 and response.json() in (
                {"error": {"code": "model_proxy_host_forbidden"}},
                {"error": {"code": "model_proxy_not_allowed"}},
            ):
                return
    except (httpx.HTTPError, ValueError, RecursionError):
        pass
    raise ModelProxyError("model_proxy_usage_journal_failed")


class ModelProxy:
    """Serve the single allowed upstream host behind one unix socket."""

    def __init__(self, *, socket_path: Path, key_file: Path, upstream_url: str, allowed,
                 client: httpx.Client | None = None,
                 max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
                 max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
                 client_host: str | None = None, attribution: str | None = None,
                 local_model: bool = False):
        requested_path = Path(socket_path)
        self.socket_path = requested_path.resolve(strict=False)
        if (requested_path != self.socket_path
                and LOCAL_MODEL_PROXY in (requested_path, self.socket_path)):
            raise ModelProxyError("model_proxy_local_socket_mismatch")
        if max_request_body_bytes < 1 or max_response_bytes < 1:
            raise ModelProxyError("model_proxy_limit_invalid")
        self._max_request_body_bytes = max_request_body_bytes
        self._max_response_bytes = max_response_bytes
        # The allow list is the repeatable rule of the unit: without it the proxy would forward any
        # method and any path of the account behind the key.
        self._allowed = frozenset(parse_allowed_requests(allowed))
        try:
            key = read_private_file(Path(key_file), MAX_KEY_BYTES).decode("utf-8").strip()
        except (SettingsError, UnicodeDecodeError) as exc:
            raise ModelProxyError("model_proxy_key_unavailable") from exc
        if not key:
            raise ModelProxyError("model_proxy_key_unavailable")
        self._authorization = "Bearer " + key
        parts = urlsplit(upstream_url)
        if (parts.scheme not in ("http", "https") or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.query or parts.fragment):
            raise ModelProxyError("model_proxy_upstream_invalid")
        # A local-profile socket must never be repurposed as a public egress.
        if bool(local_model) != (self.socket_path == LOCAL_MODEL_PROXY):
            raise ModelProxyError("model_proxy_local_socket_mismatch")
        if local_model and (parts.scheme != "http" or parts.hostname != "127.0.0.1"
                            or parts.path.rstrip("/") != "/v1" or attribution is not None
                            or self._allowed != {("POST", "/chat/completions")}):
            raise ModelProxyError("model_proxy_local_upstream_invalid")
        self._local_model = local_model
        self._upstream_url = upstream_url
        self._allowed_host = parts.hostname
        self._allowed_port = parts.port or (443 if parts.scheme == "https" else 80)
        self._usage_path = usage_journal_path(self.socket_path)
        self._raw_path = raw_spool_path(self.socket_path)
        self._usage_journal_failed = False
        self._last_sweep = time.monotonic()
        # The unit may name the one Host of the client itself (the loopback redirector of the
        # sandbox); the match against it is exact, and without it the behavior is unchanged.
        self._client_host = None if client_host is None else parse_client_host(client_host)
        # The unit names the provider behind the upstream when the upstream is a local proxy in
        # front of it (the free-model rotator in front of OpenRouter): the attribution of Getzilla is
        # bound to the provider, and the local proxy hands the headers on. The option is accepted for
        # a loopback upstream only: a remote host that is not OpenRouter must never receive the name
        # of the app, and OpenRouter itself needs no option.
        if attribution not in (None, "openrouter"):
            raise ModelProxyError("model_proxy_attribution_invalid")
        if attribution is not None and not is_loopback_host(parts.hostname):
            raise ModelProxyError("model_proxy_attribution_upstream_invalid")
        self._attribution_url = None if attribution is None else "https://" + OPENROUTER_HOST
        self._client = client

    def serve(self, stop: threading.Event | None = None) -> None:
        """Bind the unix socket and serve one request at a time until ``stop`` is set.

        One request at a time keeps the spend of the model observable: a second caller of the same
        proxy waits instead of calling beside the first.
        """
        if self.socket_path.resolve(strict=False) != self.socket_path or (
                self._local_model != (self.socket_path == LOCAL_MODEL_PROXY)):
            raise ModelProxyError("model_proxy_local_socket_mismatch")
        self._remove_stale_socket()
        self._sweep_raw_spool()
        with contextlib.suppress(OSError):
            self.socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # The lock file is created by the proxy, never by the worker: the worker unit runs under
        # ProtectSystem=strict and cannot write to this directory. Reopen an existing file without
        # truncating or replacing its inode, so a worker can keep its flock across proxy restarts.
        lock_descriptor = os.open(proxy_lock_path(self.socket_path), os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(lock_descriptor)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # The working path is published only by the rename below, when the socket listens. A bind on the
        # working path would create the file before listen, and a writer that connects in that window
        # is refused (owner's decision 2026-12-07, issue #799). The temporary name stays in the same
        # private directory, so the directory is trusted for the whole sequence.
        pending = self.socket_path.with_name(f".{self.socket_path.name}.{os.getpid()}.pending")
        with contextlib.suppress(OSError):
            pending.unlink()
        try:
            listener.bind(str(pending))
            os.chmod(pending, 0o600)
            listener.listen(LISTEN_BACKLOG)
            # The writer refuses an untrusted socket; the proxy proves its own socket before serving.
            trusted_proxy_socket(pending)
            if not self._append_usage_record(_PROXY_START_RECORD):
                raise ModelProxyError("model_proxy_usage_journal_failed")
            self._usage_journal_failed = False
            os.rename(pending, self.socket_path)
            listener.settimeout(ACCEPT_SECONDS)
            client = self._client
            owned = client is None
            if client is None:
                client = httpx.Client(base_url=self._upstream_url, timeout=UPSTREAM_TIMEOUT,
                                      follow_redirects=False, trust_env=not self._local_model)
            try:
                while stop is None or not stop.is_set():
                    try:
                        connection, _ = listener.accept()
                    except (TimeoutError, socket.timeout):
                        continue
                    except OSError as exc:
                        # Transient accept failures (fd pressure, aborted peers) must not kill the
                        # only egress of a running model writer: back off and keep serving. The
                        # failure is not silent: one line with the errno, no address of the peer.
                        print(f"model_proxy_accept_failed: errno={exc.errno}", file=sys.stderr)
                        if stop is not None and stop.is_set():
                            break
                        time.sleep(ACCEPT_SECONDS)
                        continue
                    with connection:
                        connection.settimeout(CONNECTION_SECONDS)
                        try:
                            self._serve_connection(connection, client)
                        except Exception as exc:
                            # A failure the request handling does not sort out itself is a defect
                            # of the proxy, not a fault of the writer: the cause goes to the
                            # journal of the unit as one line (the class only, no request content
                            # and no headers), and the proxy keeps serving the next connection.
                            print(f"model_proxy_internal_error: {type(exc).__name__}", file=sys.stderr)
                            with contextlib.suppress(OSError):
                                self._reject_unread_request(connection, 500, "model_proxy_internal_error")
            finally:
                if owned:
                    client.close()
        finally:
            listener.close()
            for path in (self.socket_path, pending):
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()

    def _remove_stale_socket(self) -> None:
        try:
            info = self.socket_path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(info.st_mode):
            raise ModelProxyError("model_proxy_socket_path_taken")
        with contextlib.suppress(OSError):
            self.socket_path.unlink()

    def _serve_connection(self, connection: socket.socket, client: httpx.Client) -> None:
        if time.monotonic() - self._last_sweep >= RAW_SWEEP_INTERVAL_SECONDS:
            # A proxy that runs for weeks sweeps the answers a stopped dispatcher left behind.
            self._last_sweep = time.monotonic()
            self._sweep_raw_spool()
        if self._usage_journal_failed:
            self._reject_unread_request(connection, 503, "model_proxy_usage_journal_failed")
            return
        try:
            method, target, headers, body = self._read_request(connection)
        except _BadRequest as exc:
            self._reply_error(connection, exc.status, exc.code)
            return
        if not self._target_allowed(target, headers):
            # The proxy is not a general forwarder: the request must address the one allowed host
            # in origin form. Everything else is refused before any upstream byte is sent.
            self._reply_error(connection, 403, "model_proxy_host_forbidden")
            return
        if (method, target) not in self._allowed:
            # Exact method and exact path of the unit arguments: the writer reaches the endpoints
            # of the allow list and nothing else of the account behind the key. A traversal or an
            # encoded shape never equals an entry, so it is a 403 before any upstream byte.
            self._reply_error(connection, 403, "model_proxy_not_allowed")
            return
        if self._local_model or (method == "POST" and target in ("/chat/completions", "/v1/chat/completions")):
            try:
                request = _strict_json(body, "model_proxy_request_invalid")
            except Refusal:
                request = None
            if not isinstance(request, dict):
                self._reply_error(connection, 400, "model_proxy_request_invalid")
                return
            named_local = request.get("model") == LOCAL_MODEL
            # Defense in depth: even a running public proxy must refuse the
            # pinned native-local request before any bytes reach its upstream.
            if ((self._local_model and (not named_local or request.get("stream") is not False))
                    or (not self._local_model and named_local)):
                self._reply_error(connection, 403, "model_proxy_local_model_forbidden")
                return
        try:
            status, reason, headers, payload = self._forward(client, method, target, headers, body)
        except _BadRequest as exc:
            self._record_usage_fact(method, target, exc.status, None, False)
            self._reply_error(connection, exc.status, exc.code)
            return
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
            # There was no connection carrying this request to the upstream.
            self._reply_error(connection, 502, "model_proxy_upstream_unavailable")
            return
        except (httpx.HTTPError, OSError):
            # Once the request may have reached the upstream, a failed exchange has unknown spend.
            self._record_usage_fact(method, target, 502, None, False)
            self._reply_error(connection, 502, "model_proxy_upstream_unavailable")
            return
        if not self._record_usage(payload, method, target, status):
            # The fact of the spend is recorded before the answer is delivered: a lost record is a
            # 502, never a delivered answer whose usage the dispatcher would fabricate as zero.
            self._reply_error(connection, 502, "model_proxy_usage_unrecorded")
            return
        self._reply(connection, status, reason, headers, payload)

    @staticmethod
    def _usage_fact(payload: bytes) -> tuple[dict | None, bool, str | None]:
        """Read usage and the reported model from one upstream answer.

        The fact carries the five token buckets, whether the mandatory input and output buckets
        were named, and the reported model identifier. The writer's request is never recorded.
        """
        try:
            answer = json.loads(payload)
        except (ValueError, RecursionError):
            return None, False, None
        if not isinstance(answer, dict):
            return None, False, None
        model = _model_identifier(answer.get("model"))
        usage = answer.get("usage")
        if not isinstance(usage, dict):
            return None, False, model
        prompt_details = usage.get("prompt_tokens_details")
        completion_details = usage.get("completion_tokens_details")
        prompt_details = prompt_details if isinstance(prompt_details, dict) else {}
        completion_details = completion_details if isinstance(completion_details, dict) else {}

        def count(value) -> int:
            return value if type(value) is int and value >= 0 else 0

        # The input and the output are the mandatory buckets: an answer that names neither names no
        # usable spend, and the record is marked incomplete. The dispatcher refuses such a window
        # instead of summing a fabricated zero. The optional buckets stay counted as zero.
        prompt = usage.get("prompt_tokens")
        completion = usage.get("completion_tokens")
        complete = type(prompt) is int and prompt >= 0 and type(completion) is int and completion >= 0
        fact = {
            "input_tokens": count(prompt),
            "output_tokens": count(completion),
            "reasoning_tokens": count(completion_details.get("reasoning_tokens")),
            "cached_input_tokens": count(prompt_details.get("cached_tokens")),
            "cache_write_tokens": count(prompt_details.get("cache_write_tokens")),
        }
        return fact, complete, model

    def _record_usage(self, payload: bytes, method: str, target: str, status: int) -> bool:
        """Append the usage fact of one answer to the journal of the proxy.

        Returns False when the record could not be written: the caller then refuses the answer, so
        a lost record is never replaced by a fabricated zero at the dispatch.
        """
        fact, complete, model = self._usage_fact(payload)
        if fact is None and not 200 <= status < 300 and payload is None:
            return True
        return self._record_usage_fact(method, target, status, fact, complete, model=model, payload=payload)

    def _record_usage_fact(self, method: str, target: str, status: int, fact: dict | None, complete: bool,
                           *, model: str | None = None, payload: bytes | None = None) -> bool:
        received = datetime.now(timezone.utc)
        record = {"received_at": received.isoformat(), "method": method,
                  "path": target, "status": status, "usage": fact, "complete": complete}
        if model is not None:
            record["model"] = model
        if payload is not None:
            # The raw answer is durable before the record names it, and the record is written
            # before the answer is delivered: an answer whose raw copy was not written is refused
            # like one whose usage was not recorded.
            raw = self._spool_raw(payload, received)
            if raw is None:
                # The spend of the answer is kept, the answer itself is refused, and the proxy stops
                # taking requests until a restart: a further call could repeat this one without its
                # evidence. The record without ``raw`` names no file.
                self._append_usage_record(record)
                self._usage_journal_failed = True
                return False
            record["raw"] = raw
        if self._append_usage_record(record):
            return True
        self._usage_journal_failed = True
        return False

    def _spool_raw(self, payload: bytes, received: datetime) -> dict | None:
        """Write one raw answer below the spool; None when the directory or the file refused it."""
        import hashlib

        kept = payload[:RAW_MAX_BYTES]
        name = f"{received.timestamp():.9f}".replace(".", "") + ".raw"
        target = self._raw_path / name
        try:
            self._raw_path.mkdir(mode=0o700, exist_ok=True)
            # The spool has the custody of the journal: a private directory of this account.
            metadata = self._raw_path.lstat()
            if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                    or stat.S_IMODE(metadata.st_mode) != 0o700):
                return None
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(kept)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError:
                # A partial file is no answer: it is removed before the failure is reported.
                with contextlib.suppress(OSError):
                    target.unlink()
                raise
            directory = os.open(self._raw_path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError:
            return None
        return {"name": name, "bytes": len(kept), "sha256": hashlib.sha256(kept).hexdigest(),
                "whole": len(kept) == len(payload)}

    def _sweep_raw_spool(self) -> None:
        """Remove spooled answers that no dispatcher collected; a failure here keeps them."""
        deadline = time.time() - RAW_SPOOL_RETENTION_SECONDS
        try:
            entries = list(self._raw_path.iterdir()) if self._raw_path.is_dir() else []
            for path in entries:
                if not path.is_symlink() and path.is_file() and path.stat().st_mtime < deadline:
                    path.unlink()
        except OSError:
            pass

    def _append_usage_record(self, record: dict) -> bool:
        try:
            descriptor = os.open(self._usage_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError:
            return False
        return True

    def _reject_unread_request(self, connection: socket.socket, status: int, code: str) -> None:
        self._reply_error(connection, status, code)
        # A close with unread bytes can reset the connection and discard the reply.
        deadline = time.monotonic() + DRAIN_SECONDS
        with contextlib.suppress(OSError):
            connection.shutdown(socket.SHUT_WR)
            while (remaining := deadline - time.monotonic()) > 0:
                connection.settimeout(remaining)
                if not connection.recv(65536):
                    break

    def _read_request(self, connection: socket.socket):
        buffer = bytearray()
        while b"\r\n\r\n" not in buffer:
            if len(buffer) > MAX_REQUEST_HEAD_BYTES:
                raise _BadRequest(400, "model_proxy_request_invalid")
            try:
                block = connection.recv(8192)
            except (TimeoutError, socket.timeout) as exc:
                raise _BadRequest(408, "model_proxy_request_invalid") from exc
            if not block:
                raise _BadRequest(400, "model_proxy_request_invalid")
            buffer += block
        head, _, rest = bytes(buffer).partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        request_line = lines[0].decode("latin-1").split()
        if len(request_line) != 3 or not request_line[2].startswith("HTTP/1."):
            raise _BadRequest(400, "model_proxy_request_invalid")
        method, target = request_line[0], request_line[1]
        if not method.isascii() or not method.isalpha() or not target.isascii():
            raise _BadRequest(400, "model_proxy_request_invalid")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, separator, value = line.partition(b":")
            if not separator:
                raise _BadRequest(400, "model_proxy_request_invalid")
            key = name.strip().decode("latin-1").lower()
            if not key:
                raise _BadRequest(400, "model_proxy_request_invalid")
            if key in headers and key in ("content-length", "host"):
                # A repeated Content-Length or Host is a smuggling shape: refuse the request.
                raise _BadRequest(400, "model_proxy_request_invalid")
            headers[key] = value.strip().decode("latin-1")
        if "transfer-encoding" in headers:
            raise _BadRequest(400, "model_proxy_request_invalid")
        try:
            length = int(headers.get("content-length", "0"))
        except ValueError as exc:
            raise _BadRequest(400, "model_proxy_request_invalid") from exc
        if length < 0:
            raise _BadRequest(400, "model_proxy_request_invalid")
        if length > self._max_request_body_bytes:
            raise _BadRequest(413, "model_proxy_request_invalid")
        body = rest
        while len(body) < length:
            try:
                block = connection.recv(8192)
            except (TimeoutError, socket.timeout) as exc:
                raise _BadRequest(408, "model_proxy_request_invalid") from exc
            if not block:
                raise _BadRequest(400, "model_proxy_request_invalid")
            body += block
        if len(body) > length:
            # One request per connection: pipelined bytes behind the body are a refusal.
            raise _BadRequest(400, "model_proxy_request_invalid")
        return method, target, headers, body

    def _target_allowed(self, target: str, headers: dict[str, str]) -> bool:
        parts = urlsplit(target)
        if parts.scheme or parts.netloc or not parts.path.startswith("/"):
            return False
        host = headers.get("host", "")
        # The Host of the client (the redirector of the sandbox) is accepted only when the unit
        # named it, only as this exact value, and it adds nothing to the allow list below.
        if self._client_host is not None and host == self._client_host:
            return True
        hostname, _, port_text = host.rpartition(":")
        if not hostname:
            hostname, port_text = host, ""
        try:
            port = int(port_text) if port_text else self._allowed_port
        except ValueError:
            return False
        return hostname.strip("[]").lower() == self._allowed_host.strip("[]").lower() and port == self._allowed_port

    def _forward(self, client: httpx.Client, method: str, target: str, headers: dict[str, str], body: bytes):
        forwarded = {name: value for name, value in headers.items() if name not in _FORBIDDEN_REQUEST_HEADERS}
        # The key of the model enters the request here and nowhere else: the writer holds none.
        forwarded["authorization"] = self._authorization
        # Getzilla is named on OpenRouter only (the host of the upstream, or the provider that the
        # unit names behind a local upstream), and the writer does not choose that name: a header
        # of the same name from the writer is dropped.
        forwarded = with_openrouter_attribution(forwarded, self._attribution_url or self._upstream_url)
        payload = bytearray()
        with client.stream(method, target, content=body or None, headers=forwarded) as response:
            for block in response.iter_bytes():
                payload += block
                if len(payload) > self._max_response_bytes:
                    raise _BadRequest(502, "model_proxy_response_too_large")
            return response.status_code, response.reason_phrase, response.headers.multi_items(), bytes(payload)

    def _reply(self, connection: socket.socket, status: int, reason: str, headers, payload: bytes) -> None:
        lines = [f"HTTP/1.1 {status} {reason or 'Answer'}".rstrip(), "connection: close"]
        for name, value in headers:
            if name.lower() not in _FORBIDDEN_RESPONSE_HEADERS:
                lines.append(f"{name}: {value}")
        lines.append(f"content-length: {len(payload)}")
        connection.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + payload)

    def _reply_error(self, connection: socket.socket, status: int, code: str) -> None:
        payload = json.dumps({"error": {"code": code}}, sort_keys=True).encode()
        lines = [f"HTTP/1.1 {status} {_REASONS.get(status, 'Refused')}",
                 "content-type: application/json", "connection: close",
                 f"content-length: {len(payload)}"]
        with contextlib.suppress(OSError):
            connection.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + payload)


def main(argv: list[str] | None = None) -> int:
    """Run the proxy as the process of its unit: one socket, one upstream host, one key."""
    parser = argparse.ArgumentParser(prog="python -m getzilla_factory.model_proxy")
    parser.add_argument("--socket-path", type=Path, required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--upstream-url", required=True)
    parser.add_argument("--allow", action="append", required=True, metavar="'METHOD /PATH'",
                        help="Repeatable exact request rule, for example 'POST /v1/chat/completions'.")
    parser.add_argument("--client-host", action="append", metavar="<host:port>",
                        help="The exact Host of the client, for example '127.0.0.1:8123', when the "
                             "client reaches the proxy through its own redirector. Give it at most "
                             "once; the Host of the upstream stays acceptable beside it.")
    parser.add_argument("--attribution", choices=["openrouter"],
                        help="Name the provider behind the upstream when the upstream is a local proxy "
                             "in front of it (a loopback address only), for example the free-model rotator "
                             "in front of OpenRouter: the attribution of Getzilla goes to that upstream.")
    parser.add_argument("--local-model", action="store_true",
                        help="Use the dedicated pinned local model socket and literal loopback upstream only.")
    arguments = parser.parse_args(argv)
    stop = threading.Event()

    def request_stop(*_arguments):
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        client_host = None
        if arguments.client_host is not None:
            # The option is a property of the unit, not a list: a second value is a mistake of the
            # deployment, and the unit must end with a stable code instead of a silent last-wins.
            if len(arguments.client_host) != 1:
                raise ModelProxyError("model_proxy_client_host_repeated")
            client_host = arguments.client_host[0]
        ModelProxy(socket_path=arguments.socket_path, key_file=arguments.key_file,
                   upstream_url=arguments.upstream_url, allowed=arguments.allow,
                   client_host=client_host, attribution=arguments.attribution,
                   local_model=arguments.local_model).serve(stop)
    except ModelProxyError as exc:
        print(f"model proxy: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
