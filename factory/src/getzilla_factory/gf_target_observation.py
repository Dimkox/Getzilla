"""Read-only local Factory target proof; no deployment or privilege transition.

The trusted caller must provide the accepted target release from its existing
product scope. This module never authorizes or records a lifecycle transition.
"""
import dataclasses
import re
from pathlib import Path
import stat
import subprocess
import time

ROOT = Path("/opt/getzilla-factory")
SERVER = "getzilla-factory.service"
WORKER = "getzilla-factory-worker.service"


class DeployRefused(RuntimeError):
    """Fixed bounded failure codes; no subprocess or file contents."""


def command(argv, *, timeout):
    return subprocess.run(argv, env={"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C.UTF-8",
                                     "LC_ALL": "C.UTF-8"}, cwd="/", stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, timeout=timeout).stdout


def hex_string(value, length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % length, value) is not None


def root_regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o022 or path.resolve(strict=True) != path):
        raise DeployRefused("untrusted_input")
    return info


def root_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or path.resolve(strict=True) != path):
        raise DeployRefused("untrusted_input")
    return info


CONTROL_SOCKET = Path("/run/getzilla-factory/control.sock")
TARGET_MAX_AGE_NS = 30_000_000_000
TARGET_MAX_PROBE_NS = 15_000_000_000


def _ready_invocation(worker, server, sha):
    invocation = worker.get("InvocationID", "")
    if (worker.get("ActiveState") == server.get("ActiveState") == "active"
            and worker.get("SubState") == server.get("SubState") == "running"
            and worker.get("NRestarts") == server.get("NRestarts") == "0"
            and hex_string(invocation, 32)
            and worker.get("StatusText") == f"Factory packet v2 {sha} {invocation}"):
        return invocation
    raise DeployRefused("worker_unready")


def _target_properties(unit, *names):
    raw = command(["/usr/bin/systemctl", "show", unit, "-p", ",".join(names)], timeout=3)
    if len(raw) > 4096:
        raise DeployRefused("target_properties_invalid")
    pairs = [line.split("=", 1) for line in raw.decode("ascii").splitlines()]
    result = dict(pairs)
    if set(result) != set(names) or len(pairs) != len(names):
        raise DeployRefused("target_properties_invalid")
    return result


def _current_link_owner(path):
    info = path.lstat()
    if not stat.S_ISLNK(info.st_mode):
        raise DeployRefused("release_mismatch")
    return info.st_uid


def _verify_release(sha):
    if not hex_string(sha, 40):
        raise DeployRefused("release_mismatch")
    target = ROOT / "releases" / sha
    for directory in (ROOT, ROOT / "releases", target):
        root_directory(directory)
    if (_current_link_owner(ROOT / "current") != 0
            or (ROOT / "current").resolve(strict=True) != target):
        raise DeployRefused("release_mismatch")
    marker = target / "RELEASE_SHA"
    if root_regular(marker).st_size not in (40, 41):
        raise DeployRefused("release_mismatch")
    with marker.open("rb") as stream:
        if stream.read(42) not in (sha.encode("ascii"), sha.encode("ascii") + b"\n"):
            raise DeployRefused("release_mismatch")


def _target_identity(sha):
    _verify_release(sha)
    worker = _target_properties(WORKER, "ActiveState", "SubState", "NRestarts", "StatusText", "InvocationID")
    server = _target_properties(SERVER, "ActiveState", "SubState", "NRestarts", "InvocationID")
    invocation = _ready_invocation(worker, server, sha)
    if not hex_string(server.get("InvocationID"), 32):
        raise DeployRefused("server_unready")
    return invocation, server["InvocationID"]


def _target_health():
    # Same fixed readiness endpoint as deployment; no privilege transition,
    # credentials, response body, external network, or mutable operation.
    status = command(["/usr/bin/curl", "--disable", "--silent", "--show-error", "--max-time", "3",
                      "--unix-socket", str(CONTROL_SOCKET), "--output", "/dev/null",
                      "--write-out", "%{http_code}", "http://localhost/health/ready"], timeout=4)
    if status != b"200":
        raise DeployRefused("server_unready")


@dataclasses.dataclass(frozen=True)
class TargetObservation:
    release_sha: str
    worker_invocation: str
    server_invocation: str
    observed_monotonic_ns: int


def observe_factory_target(sha):
    """One bounded, read-only snapshot on the authorized local target."""
    started = time.monotonic_ns()
    try:
        before = _target_identity(sha)
        _target_health()
        after = _target_identity(sha)
        finished = time.monotonic_ns()
        if before != after or not 0 <= finished - started <= TARGET_MAX_PROBE_NS:
            raise DeployRefused("target_observation_changed")
        return TargetObservation(sha, *after, started)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise DeployRefused("target_observation_unavailable") from exc


def recheck_factory_target(observation):
    """Re-observe immediately on the same host; never accept caller pass flags."""
    if (not isinstance(observation, TargetObservation)
            or type(observation.observed_monotonic_ns) is not int
            or not 0 <= time.monotonic_ns() - observation.observed_monotonic_ns <= TARGET_MAX_AGE_NS):
        raise DeployRefused("target_observation_stale")
    current = observe_factory_target(observation.release_sha)
    if ((current.worker_invocation, current.server_invocation) !=
            (observation.worker_invocation, observation.server_invocation)
            or not 0 <= time.monotonic_ns() - observation.observed_monotonic_ns <= TARGET_MAX_AGE_NS):
        raise DeployRefused("target_observation_changed")
    return current



@dataclasses.dataclass(frozen=True)
class TargetFailureObservation:
    release_sha: str
    worker_invocation: str
    restart_count: int
    failure_epoch: int
    observed_monotonic_ns: int


def _failed_worker(sha):
    _verify_release(sha)
    worker = _target_properties(WORKER, "ActiveState", "SubState", "Result",
        "NRestarts", "StatusText", "InvocationID", "StateChangeTimestampMonotonic")
    _verify_release(sha)
    invocation = worker["InvocationID"]
    restart_count = worker["NRestarts"]
    failure_epoch = worker["StateChangeTimestampMonotonic"]
    # On a Restart=on-failure service, only a definitively exhausted
    # restart policy is positive failure evidence. Neither a readiness
    # timeout, a transient exit, nor a missing invocation proves failure.
    if (worker["ActiveState"] != "failed" or worker["SubState"] != "failed"
            or worker["Result"] != "start-limit-hit"
            or not hex_string(invocation, 32)
            or worker["StatusText"] != f"Factory packet v2 {sha} {invocation}"
            or re.fullmatch(r"[0-9]{1,10}", restart_count) is None
            or re.fullmatch(r"[0-9]{1,20}", failure_epoch) is None
            or int(failure_epoch) == 0):
        raise DeployRefused("target_failure_unconfirmed")
    return invocation, int(restart_count), int(failure_epoch)


def observe_factory_failure(sha):
    """Prove only a stable, terminal worker failure on the exact local release."""
    started = time.monotonic_ns()
    try:
        before = _failed_worker(sha)
        after = _failed_worker(sha)
        if before != after or not 0 <= time.monotonic_ns() - started <= TARGET_MAX_PROBE_NS:
            raise DeployRefused("target_failure_changed")
        return TargetFailureObservation(sha, *after, started)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise DeployRefused("target_failure_unavailable") from exc


def recheck_factory_failure(observation):
    """Re-observe terminal state; any recovery, identity drift or age refuses."""
    if (not isinstance(observation, TargetFailureObservation)
            or type(observation.observed_monotonic_ns) is not int
            or not 0 <= time.monotonic_ns() - observation.observed_monotonic_ns <= TARGET_MAX_AGE_NS):
        raise DeployRefused("target_failure_stale")
    current = observe_factory_failure(observation.release_sha)
    if (dataclasses.replace(current, observed_monotonic_ns=observation.observed_monotonic_ns)
            != observation
            or not 0 <= time.monotonic_ns() - observation.observed_monotonic_ns <= TARGET_MAX_AGE_NS):
        raise DeployRefused("target_failure_changed")
    return current
