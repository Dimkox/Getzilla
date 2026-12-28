"""Bridge httpx requests to the anonymous reader without forwarding headers or bodies."""

import json
import subprocess
import time
from pathlib import Path

import httpx

from . import github_reader


_public_retry_at = None


def retry_at(metadata, now):
    if metadata["status"] == 429 or (metadata["status"] in (200, 403)
            and (metadata["remaining"] == 0 or metadata["status"] == 403
                 and metadata["retry_after"] is not None)):
        candidates = []
        if (metadata["remaining"] == 0 or metadata["status"] == 429) and metadata["reset"] is not None and metadata["reset"] > now:
            candidates.append(metadata["reset"])
        if metadata["retry_after"] is not None:
            candidates.append(now + max(1, metadata["retry_after"]))
        return max(candidates) if candidates else now + 60
    return None


def decode_wire(raw):
    header, separator, body = raw.partition(b"\n")
    if not separator or len(header) > 256:
        raise ValueError("invalid GitHub reader envelope")
    def pairs(items):
        data = dict(items)
        if len(data) != len(items):
            raise ValueError("duplicate GitHub reader metadata")
        return data

    data = json.loads(header, object_pairs_hook=pairs)
    if (type(data) is not dict or set(data) != {"status", "remaining", "reset", "retry_after"}
            or type(data["status"]) is not int or not 100 <= data["status"] <= 599):
        raise ValueError("invalid GitHub reader envelope")
    for field, maximum in (("remaining", 9_999_999_999), ("reset", 9_999_999_999), ("retry_after", 86400)):
        value = data[field]
        if value is not None and (type(value) is not int or not 0 <= value <= maximum):
            raise ValueError("invalid GitHub reader metadata")
    if data["status"] != 200 and body:
        raise ValueError("unexpected GitHub error body")
    return data, body


def read_public(path: str) -> bytes:
    global _public_retry_at
    now = int(time.time())
    if _public_retry_at is not None and now < _public_retry_at:
        raise GitHubRateLimited(_public_retry_at)
    _public_retry_at = None
    # Only the standard library, DNS, CA roots and the installed reader enter the sandbox.
    reader = str(Path(github_reader.__file__).resolve())
    argv = [
        "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--share-net", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        # Resolver failover can otherwise consume the entire reader deadline before TLS.
        "--setenv", "RES_OPTIONS", "timeout:1 attempts:2", "--chdir", "/",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf", "--dev", "/dev",
        "--ro-bind", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt",
        "--ro-bind", reader, "/reader.py", "--", "/usr/bin/python3", "-IB", "/reader.py", path,
    ]
    try:
        raw = subprocess.run(argv, env={}, cwd="/", close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=15).stdout
        metadata, body = decode_wire(raw)
        limit = 65536 if path in (github_reader._MAIN, github_reader._LINUX) else _MAX_PAGE_BYTES
        if len(body) > limit:
            raise ValueError("invalid GitHub reader response size")
    except subprocess.TimeoutExpired:
        raise GitHubReaderTimeout() from None
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        raise httpx.TransportError("public GitHub read unavailable") from None
    _public_retry_at = retry_at(metadata, int(time.time()))
    if metadata["status"] == 200:
        return body
    if _public_retry_at is not None:
        raise GitHubRateLimited(_public_retry_at)
    raise httpx.TransportError("public GitHub read unavailable")


class PublicGitHubTransport(httpx.BaseTransport):
    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if (request.method != "GET" or request.url.scheme != "https"
                or request.url.netloc != b"api.github.com" or "authorization" in request.headers):
            raise httpx.TransportError("unsupported GitHub request")
        return httpx.Response(200, content=read_public(request.url.raw_path.decode("ascii")))


_MAX_PAGE_BYTES = 16 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024


class GitHubPollError(RuntimeError):
    """The poll could not complete its bounded GitHub read."""


class GitHubReaderTimeout(GitHubPollError):
    """Only the outer reader deadline. Never expose the command or its output."""

    code = "github_reader_timeout"

    def __init__(self):
        super().__init__(self.code)


class GitHubRateLimited(GitHubPollError):
    """Deferred public scan; carry only a numeric retry epoch, never response text."""

    def __init__(self, retry_at: int):
        super().__init__("github_rate_limited")
        self.retry_at = retry_at


class IssueReader:
    def __init__(self, headers, transport):
        # A caller cannot enable the default network transport or substitute a live adapter.
        # Synthetic feeds use the in-memory transport. Lab admission excludes those feeds.
        if type(transport) not in (PublicGitHubTransport, httpx.MockTransport):
            raise ValueError("unsupported GitHub transport")
        self._transport = transport
        self._retry_at = None
        self._client = httpx.Client(
            headers=headers, trust_env=False, follow_redirects=False, timeout=10.0, transport=transport
        )

    @property
    def anonymous_public(self) -> bool:
        return type(self._transport) is PublicGitHubTransport and "authorization" not in self._client.headers

    def close(self):
        self._client.close()

    def get_json(self, url, params):
        now = int(time.time())
        if self._retry_at is not None and now < self._retry_at:
            raise GitHubRateLimited(self._retry_at)
        self._retry_at = None
        try:
            with self._client.stream("GET", url, params=params) as response:
                metadata = dict(status=response.status_code,
                                remaining=github_reader.numeric_header(response.headers.get("x-ratelimit-remaining")),
                                reset=github_reader.numeric_header(response.headers.get("x-ratelimit-reset")),
                                retry_after=github_reader.numeric_header(response.headers.get("retry-after"), 86400))
                self._retry_at = retry_at(metadata, int(time.time()))
                if response.status_code != 200 and self._retry_at is not None:
                    raise GitHubRateLimited(self._retry_at)
                if response.status_code != 200:
                    raise GitHubPollError(f"github_poll_status_{response.status_code}")
                if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
                    raise GitHubPollError("github_poll_unsupported_encoding")
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=_READ_CHUNK_BYTES):
                    if len(body) + len(chunk) > _MAX_PAGE_BYTES:
                        raise GitHubPollError("github_poll_page_too_large")
                    body.extend(chunk)
            items = json.loads(body)
        except httpx.HTTPError:
            raise GitHubPollError("github_poll_transport_failed") from None
        except (ValueError, RecursionError):
            raise GitHubPollError("github_poll_invalid_page") from None
        return items
