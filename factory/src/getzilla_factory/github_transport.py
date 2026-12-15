"""Bridge httpx requests to the anonymous reader without forwarding headers or bodies."""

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
