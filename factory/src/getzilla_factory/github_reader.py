"""Anonymous GET for one public GitHub resource. Run inside the intake sandbox."""

import json
import re
import sys
from contextlib import closing
from http.client import HTTPSConnection

_MAIN = "/repos/Dimkox/Getzilla/git/ref/heads/main"
_LINUX = "/repos/Dimkox/Getzilla/git/ref/heads/l5/linux-only-20261225"
_ISSUE = r"/repos/dimkox/getzilla/issues"
_PAGE = r"per_page=100&page=(?:[1-9]|10)"
_ALLOWED = re.compile(
    _ISSUE + r"(?:\?state=open&labels=factory&sort=created&direction=asc&" + _PAGE
    + r"|/[1-9][0-9]{0,18}(?:/events\?" + _PAGE + r")?)"
)


def numeric_header(value, maximum=9_999_999_999):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}", value):
        return None
    number = int(value)
    return number if number <= maximum else None


def read_response(path: str):
    if path not in (_MAIN, _LINUX) and not _ALLOWED.fullmatch(path):
        raise ValueError("unexpected GitHub resource")
    limit = 65536 if path in (_MAIN, _LINUX) else 16 * 1024 * 1024
    with closing(HTTPSConnection("api.github.com", timeout=10)) as client:
        client.request("GET", path, headers={"Accept": "application/vnd.github+json",
                                           "Accept-Encoding": "identity", "User-Agent": "Getzilla-Factory"})
        response = client.getresponse()
        metadata = {
            "status": response.status,
            "remaining": numeric_header(response.getheader("X-RateLimit-Remaining")),
            "reset": numeric_header(response.getheader("X-RateLimit-Reset")),
            "retry_after": numeric_header(response.getheader("Retry-After"), 86400),
        }
        if response.status != 200:
            return metadata, b""
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("GitHub read refused")
        data = response.read(limit + 1)
        if len(data) > limit or response.length:
            raise ValueError("invalid GitHub response size")
        return metadata, data


def fetch(path: str) -> bytes:
    metadata, data = read_response(path)
    if metadata["status"] != 200:
        raise ValueError("GitHub read refused")
    return data


def wire_response(path: str) -> bytes:
    metadata, data = read_response(path)
    return json.dumps(metadata, separators=(",", ":")).encode("ascii") + b"\n" + data


if __name__ == "__main__":
    sys.stdout.buffer.write(wire_response(sys.argv[1]))
