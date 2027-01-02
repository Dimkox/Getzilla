"""Status messages from a Factory process to its systemd unit (the sd_notify protocol).

One datagram per message to the socket that systemd names in ``NOTIFY_SOCKET``. Without that
variable (a test, a shell, a container without systemd) every call is a no-op: the process must
not depend on systemd to work, and a unit of Type=simple must not break when it is started by hand.
"""

from __future__ import annotations

import os
import re

# systemd accepts one line of printable ASCII; a longer or multi-line status would be refused.
_STATUS_LIMIT = 255
_SAFE_STATUS = re.compile(r"[\x20-\x7e]+")


def _send(message: str) -> bool:
    import socket

    address = os.environ.get("NOTIFY_SOCKET")
    if not address or not _SAFE_STATUS.fullmatch(message):
        return False
    # An abstract namespace socket of systemd is written as "@" plus the name and needs the leading NUL.
    endpoint = "\0" + address[1:] if address.startswith("@") else address
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.settimeout(2)
            notify.sendto(message.encode("ascii"), endpoint)
    except OSError:
        # A manager that is going away, or a socket that nobody reads: the service goes on.
        return False
    return True


def ready() -> bool:
    """Tell the manager that the process serves now (Type=notify leaves "activating" at this point)."""
    return _send("READY=1")


def status(text: str) -> bool:
    """Publish one non-secret line for ``systemctl status`` (the unit needs NotifyAccess)."""
    line = text.strip()
    if not line:
        return False
    if len(line) > _STATUS_LIMIT - len("STATUS="):
        line = line[:_STATUS_LIMIT - len("STATUS=") - 1] + "|"
    return _send("STATUS=" + line)
