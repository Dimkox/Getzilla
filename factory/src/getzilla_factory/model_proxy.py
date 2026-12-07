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

The proxy qualifies no client and no model, and it records nothing: the usage of a run stays with
the dispatch of the launcher.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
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

from .settings import SettingsError, read_private_file

MAX_KEY_BYTES = 4096
MAX_REQUEST_HEAD_BYTES = 32 * 1024
DEFAULT_MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024
CONNECTION_SECONDS = 300.0
UPSTREAM_TIMEOUT = httpx.Timeout(connect=15.0, read=600.0, write=120.0, pool=600.0)
DRAIN_SECONDS = 1.0
LISTEN_BACKLOG = 4
ACCEPT_SECONDS = 0.5
# One request of the writer becomes one request of the proxy: the proxy rewrites the identity of
# the caller, so its headers are never forwarded as they are.
_FORBIDDEN_REQUEST_HEADERS = frozenset({
    "authorization", "connection", "content-length", "host", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
})
_FORBIDDEN_RESPONSE_HEADERS = frozenset({"connection", "content-length", "keep-alive", "transfer-encoding"})
_REASONS = {500: "Internal Server Error", 400: "Bad Request", 403: "Forbidden", 408: "Request Timeout", 413: "Content Too Large",
            502: "Bad Gateway"}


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
        entry = resolved.lstat()
        parent = resolved.parent.lstat()
    except OSError as exc:
        raise ModelProxyError("model_proxy_socket_untrusted") from exc
    if (os.name != "posix" or not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != os.geteuid()
            or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) & 0o077):
        raise ModelProxyError("model_proxy_socket_untrusted")
    return resolved


class ModelProxy:
    """Serve the single allowed upstream host behind one unix socket."""

    def __init__(self, *, socket_path: Path, key_file: Path, upstream_url: str, allowed,
                 client: httpx.Client | None = None,
                 max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
                 max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
                 client_host: str | None = None):
        self.socket_path = Path(socket_path)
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
        self._upstream_url = upstream_url
        self._allowed_host = parts.hostname
        self._allowed_port = parts.port or (443 if parts.scheme == "https" else 80)
        # The unit may name the one Host of the client itself (the loopback redirector of the
        # sandbox); the match against it is exact, and without it the behavior is unchanged.
        self._client_host = None if client_host is None else parse_client_host(client_host)
        self._client = client

    def serve(self, stop: threading.Event | None = None) -> None:
        """Bind the unix socket and serve one request at a time until ``stop`` is set.

        One request at a time keeps the spend of the model observable: a second caller of the same
        proxy waits instead of calling beside the first.
        """
        self._remove_stale_socket()
        with contextlib.suppress(OSError):
            self.socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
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
            os.rename(pending, self.socket_path)
            listener.settimeout(ACCEPT_SECONDS)
            client = self._client
            owned = client is None
            if client is None:
                client = httpx.Client(base_url=self._upstream_url, timeout=UPSTREAM_TIMEOUT,
                                      follow_redirects=False)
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
                                self._reply_error(connection, 500, "model_proxy_internal_error")
                                # The request was not read. Unread bytes make the close a reset,
                                # and the writer would lose the reply: end the writing side and
                                # drain what the peer sent, for a bounded time.
                                with contextlib.suppress(OSError, TimeoutError):
                                    connection.settimeout(DRAIN_SECONDS)
                                    connection.shutdown(socket.SHUT_WR)
                                    while connection.recv(65536):
                                        pass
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
        try:
            status, reason, headers, payload = self._forward(client, method, target, headers, body)
        except _BadRequest as exc:
            self._reply_error(connection, exc.status, exc.code)
            return
        except (httpx.HTTPError, OSError):
            self._reply_error(connection, 502, "model_proxy_upstream_unavailable")
            return
        self._reply(connection, status, reason, headers, payload)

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
                   client_host=client_host).serve(stop)
    except ModelProxyError as exc:
        print(f"model proxy: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
