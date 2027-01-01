"""Readiness condition of the Factory API for units that must not run before the API serves.

Usage: ``python -m getzilla_factory.readiness /run/getzilla-factory/control.sock``

The exit status is for an ``ExecCondition=`` of systemd: 0 lets the unit start, 1 skips it
(the condition did not hold; the unit is not failed). A socket file that exists but serves
nothing, an API that answers 503 and an API that does not answer at all are three distinct
typed reasons; none of them contains a secret, a credential or response text.
"""

from __future__ import annotations

from pathlib import Path
import sys

READY = "ready"
SOCKET_NOT_SERVING = "api_socket_not_serving"
NOT_ANSWERING = "api_not_answering"
NOT_READY = "api_not_ready"
UNEXPECTED_STATUS = "api_unexpected_status"

_PROBE_SECONDS = 3.0


def probe(socket_path: Path) -> tuple[int, str]:
    """Ask the API on its control socket whether it is ready; (exit status, typed reason)."""
    import httpx

    if not socket_path.is_absolute():
        return 2, "socket_path_must_be_absolute"
    try:
        # No proxy from the environment: the API is reached through its socket only.
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(socket_path)), timeout=_PROBE_SECONDS,
                          base_url="http://factory.local", trust_env=False) as client:
            response = client.get("/health/ready")
    except httpx.ConnectError:
        return 1, SOCKET_NOT_SERVING
    except httpx.TimeoutException:
        return 1, NOT_ANSWERING
    except httpx.HTTPError:
        return 1, NOT_ANSWERING
    if response.status_code == 200:
        return 0, READY
    if response.status_code == 503:
        return 1, NOT_READY
    return 1, f"{UNEXPECTED_STATUS}_{response.status_code}"


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 1:
        print("usage: python -m getzilla_factory.readiness <control socket>", file=sys.stderr)
        return 2
    status, reason = probe(Path(arguments[0]))
    print(f"factory api readiness: {reason}", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
