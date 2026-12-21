"""Bridge httpx requests to the anonymous reader without forwarding headers or bodies."""

import json
import subprocess
from pathlib import Path

import httpx

from . import github_reader


def read_public(path: str) -> bytes:
    # Only the standard library, DNS, CA roots and the installed reader enter the sandbox.
    reader = str(Path(github_reader.__file__).resolve())
    argv = [
        "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--share-net", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--chdir", "/",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf", "--dev", "/dev",
        "--ro-bind", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt",
        "--ro-bind", reader, "/reader.py", "--", "/usr/bin/python3", "-IB", "/reader.py", path,
    ]
    try:
        return subprocess.run(argv, env={}, cwd="/", close_fds=True, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        raise httpx.TransportError("public GitHub read unavailable") from None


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


class IssueReader:
    def __init__(self, headers, transport):
        # A caller cannot enable the default network transport or substitute a live adapter.
        # Synthetic feeds use the in-memory transport. Lab admission excludes those feeds.
        if type(transport) not in (PublicGitHubTransport, httpx.MockTransport):
            raise ValueError("unsupported GitHub transport")
        self._transport = transport
        self._client = httpx.Client(
            headers=headers, trust_env=False, follow_redirects=False, timeout=10.0, transport=transport
        )

    @property
    def anonymous_public(self) -> bool:
        return type(self._transport) is PublicGitHubTransport and "authorization" not in self._client.headers

    def close(self):
        self._client.close()

    def get_json(self, url, params):
        try:
            with self._client.stream("GET", url, params=params) as response:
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
