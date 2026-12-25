"""Closed local Git execution boundary for the trusted workspace broker.

The broker builds a private Git directory and calls this adapter only with
fixed read commands, plus read-tree into its own dedicated temporary index.
No external operations or worker-controlled command arguments are accepted.
"""
from pathlib import Path
import os
import re
import selectors
import subprocess
import time

_HEX40 = re.compile(r"[0-9a-f]{40}")
_DISCOVERY = {
    ("rev-parse", "--verify", "HEAD^{commit}"),
    ("rev-parse", "--git-path", "index", "--git-path", "objects"),
}
_CACHED = ("diff", "--cached", "--ita-visible-in-index", "--no-ext-diff", "--no-textconv", "--name-only", "-z")
_DIFF = ("diff", "--no-ext-diff", "--no-textconv", "--full-index", "--binary")


def _authorized(root, arguments, environment):
    if arguments in _DISCOVERY:
        return "GIT_DIR" not in environment and "GIT_INDEX_FILE" not in environment
    try:
        private = Path(environment["GIT_DIR"])
        if (not private.name.startswith("getzilla-broker-git-") or private.is_symlink()
                or not private.is_dir() or Path(environment["GIT_WORK_TREE"]) != root):
            return False
    except (KeyError, TypeError, ValueError, OSError):
        return False
    index = environment.get("GIT_INDEX_FILE")
    clean = index == str(private / "head-index")
    if len(arguments) == 2 and arguments[0] == "read-tree":
        return clean and _HEX40.fullmatch(arguments[1]) is not None
    if arguments == ("status", "--porcelain=v1", "--untracked=normal"):
        return clean
    if index is not None:
        return False
    if arguments[:-1] == _CACHED:
        return _HEX40.fullmatch(arguments[-1]) is not None
    if arguments[:-2] in (_DIFF, ("merge-base", "--is-ancestor")):
        return all(_HEX40.fullmatch(value) for value in arguments[-2:])
    return False


def run_workspace_git(root, arguments, deadline, budget, environment):
    if not _authorized(root, arguments, environment):
        return None
    if deadline <= time.monotonic():
        return None
    try:
        with subprocess.Popen(
            ["git", "--no-optional-locks", "-C", str(root), *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=environment,
        ) as process:
            try:
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            return None
                        chunk = os.read(process.stdout.fileno(), min(65536, budget + 1 - len(output)))
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > budget:
                            return None
                remaining = deadline - time.monotonic()
                if remaining <= 0 or process.wait(timeout=remaining) != 0:
                    return None
                return bytes(output)
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.TimeoutExpired):
        return None
