"""Anonymous GET for one public GitHub resource. Run inside the intake sandbox."""

import re
import sys
from contextlib import closing
from http.client import HTTPSConnection

_MAIN = "/repos/Dimkox/Getzilla/git/ref/heads/main"
_ISSUE = r"/repos/dimkox/getzilla/issues"
_PAGE = r"per_page=100&page=(?:[1-9]|10)"
_ALLOWED = re.compile(
    _ISSUE + r"(?:\?state=open&labels=factory&sort=created&direction=asc&" + _PAGE
    + r"|/[1-9][0-9]{0,18}(?:/events\?" + _PAGE + r")?)"
)


def fetch(path: str) -> bytes:
    if path != _MAIN and not _ALLOWED.fullmatch(path):
        raise ValueError("unexpected GitHub resource")
    limit = 65536 if path == _MAIN else 16 * 1024 * 1024
    with closing(HTTPSConnection("api.github.com", timeout=10)) as client:
        client.request("GET", path, headers={"Accept": "application/vnd.github+json",
                                           "Accept-Encoding": "identity", "User-Agent": "Getzilla-Factory"})
        response = client.getresponse()
        if response.status != 200 or response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("GitHub read refused")
        data = response.read(limit + 1)
        if len(data) > limit or response.length:
            raise ValueError("invalid GitHub response size")
        return data


if __name__ == "__main__":
    sys.stdout.buffer.write(fetch(sys.argv[1]))
