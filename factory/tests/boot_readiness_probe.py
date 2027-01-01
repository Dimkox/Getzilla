#!/usr/bin/env python3
"""Cold-start readiness probe of the Factory server against one disposable PostgreSQL.

The probe starts the real ``getzilla_factory.server`` in one user unit that carries the start
contract of ``factory/runtime/getzilla-factory.service.in`` of the source under test, and measures
what systemd, the control socket and ``/health/ready`` really did. Nothing of the stand is used:
the database is one owned disposable container, the socket and the actor files live in one new
private directory, and the unit is removed at the end.

Scenarios:

* ``delayed-db``   the database container is killed and started again ``--delay`` seconds after the
                   unit; PostgreSQL runs a real crash recovery before it answers.
* ``schema-mismatch`` the server receives the owner login of an empty database: a permanent
                   integrity error (no schema, wrong role) that provisioning must correct.
* ``stale-socket`` an abandoned socket file of the same owner exists at the socket path.
* ``db-vanishes``  the database stops while the server serves and starts again.

With ``--require-handshake`` the invariants of GZDEV-428 are enforced (typed status during the wait,
a permanent error blocks instead of a restart loop, ready within 60 seconds after the database);
without it only the fail-closed invariants hold the exit code. The evidence is one JSON document.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / ".getzilla"), str(ROOT / "factory" / "src")]

import httpx  # noqa: E402

from getzilla import disposable_resources as resources  # noqa: E402
from getzilla.disposable_resources import internal_postgres_endpoint  # noqa: E402

from getzilla_factory.admin import provision_artifact_attestor_login, provision_runtime_login  # noqa: E402
from getzilla_factory.migrations import PostgresMigrator  # noqa: E402

UNIT_TEMPLATE = Path("factory/runtime/getzilla-factory.service.in")
_UNIT_PROPERTIES = (
    "Type", "NotifyAccess", "Restart", "RestartSec", "RestartPreventExitStatus",
    "TimeoutStartSec", "TimeoutStopSec", "UMask",
)
_READY_LIMIT_SECONDS = 60.0
_PERMANENT_WINDOW_SECONDS = 65.0


def _command(*arguments: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(list(arguments), capture_output=True, text=True, timeout=timeout)


def _unit_contract(source: Path) -> dict[str, str]:
    """Read the start contract of the server unit template under test."""
    contract: dict[str, str] = {}
    for line in (source / UNIT_TEMPLATE).read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([A-Za-z]+)=(.*)", line.strip())
        if match and match.group(1) in _UNIT_PROPERTIES:
            contract[match.group(1)] = match.group(2)
    if "Type" not in contract or "Restart" not in contract or "RestartSec" not in contract:
        raise ValueError("server unit template does not declare its start contract")
    return contract


def _database_ready(container_id: str) -> bool:
    probe = _command("docker", "exec", container_id, "pg_isready", "-U", "factory_boot",
                     "-d", "factory_boot", timeout=15)
    return probe.returncode == 0


def _wait_database(container_id: str, deadline: float) -> bool:
    while not _database_ready(container_id):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)
    return True


def _unit_state(unit: str) -> dict[str, str]:
    shown = _command("systemctl", "--user", "show", unit, "-p", "NRestarts", "-p", "ActiveState",
                     "-p", "SubState", "-p", "StatusText", "-p", "Result", "-p", "ExecMainStatus", timeout=15)
    state: dict[str, str] = {}
    for line in shown.stdout.splitlines():
        key, _, value = line.partition("=")
        if key:
            state[key] = value
    return state


def _socket_exists(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(path.lstat().st_mode)
    except OSError:
        return False


def _ready_code(path: Path) -> int:
    """HTTP status of /health/ready over the control socket; 0 when nothing answers."""
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), base_url="http://factory.local",
                          timeout=2.0) as client:
            return client.get("/health/ready").status_code
    except httpx.HTTPError:
        return 0


def _stale_socket(path: Path) -> None:
    abandoned = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abandoned.bind(str(path))
    abandoned.listen(1)
    abandoned.close()


def _write_private(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)


class Probe:
    def __init__(self, arguments: argparse.Namespace) -> None:
        self.arguments = arguments
        self.started = time.monotonic()
        self.run_directory = Path(arguments.directory) / "run"
        self.socket_path = self.run_directory / "control.sock"
        self.unit = "gz-bootprobe-" + uuid.uuid4().hex[:10]
        self.owner: resources.OwnedDocker | None = None
        self.owner_manifest: Path | None = None
        self.finished = False
        self.evidence: dict[str, object] = {
            "schema": "getzilla-boot-readiness-probe-v1",
            "scenario": arguments.scenario,
            "unit": self.unit,
            "unit_contract": _unit_contract(Path(arguments.source)),
            "server_python": arguments.python,
            "server_source": str(Path(arguments.source).resolve()),
            "probe_pid_namespace_note": "user systemd manager of the invoking account",
            "samples": [],
            "checks": {},
        }

    def _sample(self, **fields: object) -> dict[str, object]:
        state = _unit_state(self.unit)
        row = {"t": round(time.monotonic() - self.started, 3), "socket": _socket_exists(self.socket_path),
               "ready": _ready_code(self.socket_path), **state, **fields}
        samples = self.evidence["samples"]
        assert isinstance(samples, list)
        samples.append(row)
        return row

    def _database(self) -> tuple[dict, str]:
        pin = resources.image_pins(ROOT)["postgres"]
        resources.ensure_images(ROOT, ("postgres",))
        if self.owner_manifest is None:
            raise RuntimeError("probe directory was not created")
        self.owner = resources.OwnedDocker(self.owner_manifest, "gz-boot-" + uuid.uuid4().hex[:10])
        network = self.owner.network("db-network")
        password = uuid.uuid4().hex
        container = self.owner.container(
            "db", pin["reference"], volume=self.owner.volume("db-data"), network=network,
            environment={"POSTGRES_DB": "factory_boot", "POSTGRES_USER": "factory_boot",
                         "POSTGRES_PASSWORD": password})
        self.container = container
        if not _wait_database(container["id"], time.monotonic() + 60):
            raise RuntimeError("disposable PostgreSQL did not start")
        host, port = internal_postgres_endpoint(
            container_id=container["id"], container_name=container["name"], nonce=self.owner.nonce,
            namespace=self.owner.namespace, network_id=network["identity"]["Id"],
            image=pin["reference"], image_id=resources.runtime_image_id(ROOT, pin))
        return container, f"postgresql://factory_boot:{password}@{host}:{port}/factory_boot"

    def _runtime_url(self, owner_url: str) -> str:
        """Provision the schema and the two capability logins of one complete release."""
        suffix = uuid.uuid4().hex[:10]
        runtime_login = f"factory_boot_runtime_{suffix}"
        attestor_login = f"factory_boot_attestor_{suffix}"
        runtime_password, attestor_password = uuid.uuid4().hex, uuid.uuid4().hex
        PostgresMigrator(owner_url).apply()
        provision_runtime_login(owner_url, runtime_login, runtime_password)
        provision_artifact_attestor_login(owner_url, attestor_login, attestor_password,
                                          runtime_login=runtime_login)
        PostgresMigrator(owner_url).apply(expected_runtime_login=runtime_login,
                                          expected_artifact_attestor_login=attestor_login)
        parsed = urllib.parse.urlsplit(owner_url)
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        port = f":{parsed.port}" if parsed.port is not None else ""
        return urllib.parse.urlunsplit((parsed.scheme, f"{runtime_login}:{runtime_password}@{host}{port}",
                                        parsed.path, parsed.query, ""))

    def _start_unit(self, database_url: str) -> None:
        token_file = self.run_directory / "boot-operator.token"
        _write_private(token_file, ("boot-probe-operator-token-" + uuid.uuid4().hex[:16]).encode())
        actors_file = self.run_directory / "actors.json"
        _write_private(actors_file, json.dumps({"actors": [{
            "actor_id": "boot-operator", "kind": "operator", "scopes": ["factory:reconcile"],
            "repositories": ["*"], "token_file": str(token_file)}]}).encode())
        contract = self.evidence["unit_contract"]
        assert isinstance(contract, dict)
        # --no-block queues the start job and returns at once, as the boot does: the first start of a
        # server without a database fails by design, and systemd-run would otherwise report that job.
        # No --collect: like a system unit, a failed unit stays loaded with its status until reset.
        command = ["systemd-run", "--user", "--unit", self.unit, "--no-block",
                   "--working-directory", str(self.run_directory)]
        for key, value in contract.items():
            command += ["-p", f"{key}={value}"]
        environment = {
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
            "PYTHONPATH": os.pathsep.join((str(Path(self.arguments.source) / "factory" / "src"),
                                           str(Path(self.arguments.source) / ".getzilla"))),
            "FACTORY_DATABASE_URL": database_url,
            "FACTORY_SOCKET_PATH": str(self.socket_path),
            "FACTORY_ACTORS_FILE": str(actors_file),
        }
        for key, value in environment.items():
            command += ["--setenv", f"{key}={value}"]
        command += [self.arguments.python, "-m", "getzilla_factory.server"]
        launched = _command(*command, timeout=30)
        self.evidence["launch_exit"] = launched.returncode
        if launched.returncode != 0:
            raise RuntimeError("user unit was not started: " + launched.stderr.strip()[:300])

    def _journal(self, limit: int = 24) -> list[str]:
        read = _command("journalctl", "--user", "-u", self.unit, "--no-pager", "-o", "cat", "-n", str(limit),
                        timeout=20)
        return [line[:240] for line in read.stdout.splitlines()[-limit:] if line.strip()]

    def _serving(self, row: dict) -> bool:
        """The API answers and, under Type=notify, systemd has released the units ordered after it.
        uvicorn accepts connections while the startup of the application still runs: a 200 alone
        says nothing about READY=1."""
        contract = self.evidence["unit_contract"]
        assert isinstance(contract, dict)
        return row["ready"] == 200 and (contract.get("Type") != "notify" or row["ActiveState"] == "active")

    def _wait_ready(self, deadline: float, **fields: object) -> dict | None:
        while time.monotonic() < deadline:
            row = self._sample(**fields)
            if self._serving(row):
                return row
            time.sleep(0.25)
        return None

    def _check(self, name: str, value: object) -> None:
        checks = self.evidence["checks"]
        assert isinstance(checks, dict)
        checks[name] = value

    def _check_handshake(self, ready_row: dict | None) -> None:
        """Under Type=notify systemd reports "active" only after READY=1: a ready API in a unit that
        is still "activating" means the server never reported itself."""
        contract = self.evidence["unit_contract"]
        assert isinstance(contract, dict)
        if contract.get("Type") == "notify":
            self._check("unit_is_active_when_the_api_is_ready",
                        ready_row is not None and ready_row["ActiveState"] == "active"
                        and ready_row["SubState"] == "running")

    # --- scenarios -------------------------------------------------------------------------------
    def delayed_database(self) -> None:
        container, owner_url = self._database()
        runtime_url = self._runtime_url(owner_url)
        killed = _command("docker", "kill", container["id"], timeout=30)
        if killed.returncode != 0 or _database_ready(container["id"]):
            raise RuntimeError("disposable PostgreSQL was not killed")
        self.started = time.monotonic()
        self._start_unit(runtime_url)
        delay = float(self.arguments.delay)
        started_database = False
        database_ready_at = None
        deadline = self.started + delay + 180
        ready_row = None
        while time.monotonic() < deadline:
            elapsed = time.monotonic() - self.started
            if not started_database and elapsed >= delay:
                self.evidence["database_start_command_at"] = round(elapsed, 3)
                started = _command("docker", "start", container["id"], timeout=60)
                self.evidence["database_start_exit"] = started.returncode
                started_database = True
            row = self._sample(database_ready=_database_ready(container["id"]))
            if row["database_ready"] and database_ready_at is None:
                database_ready_at = row["t"]
            if self._serving(row):
                ready_row = row
                break
            time.sleep(0.5)
        samples = self.evidence["samples"]
        assert isinstance(samples, list)
        self.evidence["database_ready_at"] = database_ready_at
        self.evidence["api_ready_at"] = ready_row["t"] if ready_row else None
        self.evidence["restarts_before_database_ready"] = max(
            (int(row["NRestarts"]) for row in samples if not row["database_ready"]), default=0)
        self.evidence["status_text_before_database_ready"] = sorted({
            row["StatusText"] for row in samples if not row["database_ready"]})
        self._check("socket_served_nothing_before_database_ready",
                    not any(row["ready"] for row in samples if not row["database_ready"]))
        self._check("api_ready_after_database", ready_row is not None and database_ready_at is not None)
        self._check("no_socket_before_database_ready",
                    not any(row["socket"] for row in samples if not row["database_ready"]))
        latency = None
        if ready_row is not None and database_ready_at is not None:
            latency = round(ready_row["t"] - database_ready_at, 3)
        self.evidence["api_ready_after_database_seconds"] = latency
        if self.arguments.require_handshake:
            self._check("api_ready_within_60_seconds_after_database",
                        latency is not None and latency <= _READY_LIMIT_SECONDS)
            self._check("typed_status_during_wait",
                        any(text.strip() for text in self.evidence["status_text_before_database_ready"]))
            self._check_handshake(ready_row)
        self._finish()

    def schema_mismatch(self) -> None:
        container, owner_url = self._database()
        self.started = time.monotonic()
        # The owner login of the database without schema and without the capability roles: a
        # permanent integrity error that no restart can correct.
        self._start_unit(owner_url)
        window = self.started + _PERMANENT_WINDOW_SECONDS
        first_half = None
        while time.monotonic() < window:
            row = self._sample()
            if first_half is None and row["t"] >= _PERMANENT_WINDOW_SECONDS / 2:
                first_half = int(row["NRestarts"])
            time.sleep(1.0)
        samples = self.evidence["samples"]
        assert isinstance(samples, list)
        final = int(samples[-1]["NRestarts"])
        self.evidence["restarts_first_half"] = first_half
        self.evidence["restarts_final"] = final
        self.evidence["status_text_final"] = samples[-1]["StatusText"]
        self.evidence["exec_main_status_final"] = samples[-1].get("ExecMainStatus")
        self.evidence["final_state"] = f"{samples[-1]['ActiveState']}/{samples[-1]['SubState']}"
        self._check("never_ready", not any(row["ready"] == 200 or row["socket"] for row in samples))
        if self.arguments.require_handshake:
            self._check("permanent_error_blocks_without_restart_loop", final == first_half)
            self._check("permanent_error_has_typed_status", bool(samples[-1]["StatusText"].strip()))
            self._check("permanent_error_unit_not_activating",
                        samples[-1]["SubState"] not in {"auto-restart", "start"})
        self._finish()

    def stale_socket(self) -> None:
        _, owner_url = self._database()
        runtime_url = self._runtime_url(owner_url)
        _stale_socket(self.socket_path)
        self.started = time.monotonic()
        self._start_unit(runtime_url)
        ready_row = self._wait_ready(self.started + 60)
        self._check("server_replaces_owned_stale_socket_and_becomes_ready", ready_row is not None)
        if ready_row is not None:
            self.evidence["api_ready_seconds"] = ready_row["t"]
            self._check("api_ready_within_60_seconds", ready_row["t"] <= _READY_LIMIT_SECONDS)
        if self.arguments.require_handshake:
            self._check_handshake(ready_row)
        self._finish()

    def database_vanishes(self) -> None:
        container, owner_url = self._database()
        runtime_url = self._runtime_url(owner_url)
        self.started = time.monotonic()
        self._start_unit(runtime_url)
        ready_row = self._wait_ready(self.started + 60)
        self._check("api_ready_before_outage", ready_row is not None)
        if ready_row is None:
            self._finish()
            return
        restarts_before = int(ready_row["NRestarts"])
        if _command("docker", "stop", container["id"], "--time", "10", timeout=60).returncode != 0:
            raise RuntimeError("disposable PostgreSQL did not stop")
        outage_codes = []
        outage_deadline = time.monotonic() + float(self.arguments.outage)
        while time.monotonic() < outage_deadline:
            outage_codes.append(self._sample(phase="outage")["ready"])
            time.sleep(0.5)
        self.evidence["outage_ready_codes"] = sorted(set(outage_codes))
        started = _command("docker", "start", container["id"], timeout=60)
        self.evidence["database_start_exit"] = started.returncode
        recovered_row = self._wait_ready(time.monotonic() + 120, phase="recovered")
        samples = self.evidence["samples"]
        assert isinstance(samples, list)
        self.evidence["api_recovered_at"] = recovered_row["t"] if recovered_row else None
        self._check("nothing_ready_during_outage", 200 not in outage_codes)
        self._check("api_recovers_without_restart",
                    recovered_row is not None and int(recovered_row["NRestarts"]) == restarts_before)
        if recovered_row is not None:
            outage_end = max(row["t"] for row in samples if row.get("phase") == "outage")
            self.evidence["recovery_seconds_after_database_start"] = round(recovered_row["t"] - outage_end, 3)
            self._check("api_recovers_within_60_seconds", recovered_row["t"] - outage_end <= _READY_LIMIT_SECONDS)
        self._finish()

    def _finish(self) -> None:
        if self.finished:
            return
        self.finished = True
        self.evidence["journal_tail"] = self._journal()
        stopped = _command("systemctl", "--user", "stop", self.unit, timeout=120)
        _command("systemctl", "--user", "reset-failed", self.unit, timeout=30)
        self.evidence["unit_stop_exit"] = stopped.returncode
        if self.owner is not None:
            self.owner.cleanup()
            self.evidence["cleanup_status"] = self.owner.cleanup_status
            self.evidence["resources_removed"] = all(
                row["status"] == "removed" for row in self.owner.resources)
        shutil.rmtree(self.run_directory, ignore_errors=True)
        shutil.rmtree(self.arguments.directory, ignore_errors=True)

    def run(self) -> int:
        directory = Path(self.arguments.directory)
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
        self.run_directory.mkdir(mode=0o750)
        self.owner_manifest = directory / "factory-resources.json"
        if Path(self.arguments.output).is_relative_to(directory):
            raise SystemExit("the evidence document must be written outside the probe directory")
        outcome = "error"
        try:
            {
                "delayed-db": self.delayed_database,
                "schema-mismatch": self.schema_mismatch,
                "stale-socket": self.stale_socket,
                "db-vanishes": self.database_vanishes,
            }[self.arguments.scenario]()
            outcome = "done"
        except Exception as error:
            self.evidence["error"] = f"{type(error).__name__}: {str(error)[:300]}"
        finally:
            if outcome == "error" and not self.evidence.get("cleanup_status"):
                try:
                    self._finish()
                except Exception as error:
                    self.evidence["cleanup_error"] = f"{type(error).__name__}: {str(error)[:300]}"
            checks = self.evidence["checks"]
            assert isinstance(checks, dict)
            passed = outcome == "done" and all(value is True for value in checks.values()) and (
                self.evidence.get("resources_removed", False) is True)
            self.evidence["outcome"] = outcome
            self.evidence["status"] = "pass" if passed else "fail"
            output = Path(self.arguments.output)
            output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            output.write_text(json.dumps(self.evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps({"scenario": self.arguments.scenario, "status": self.evidence["status"],
                              "checks": checks, "outcome": outcome}), flush=True)
        return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("scenario", choices=("delayed-db", "schema-mismatch", "stale-socket", "db-vanishes"))
    parser.add_argument("--source", required=True, help="checkout whose server and unit template are tested")
    parser.add_argument("--python", required=True, help="interpreter of the server process")
    parser.add_argument("--directory", required=True, help="new private directory for socket, actors and journal")
    parser.add_argument("--output", required=True, help="evidence JSON document")
    parser.add_argument("--delay", type=float, default=20.0, help="seconds until the killed database is started")
    parser.add_argument("--outage", type=float, default=15.0, help="seconds of the database outage")
    parser.add_argument("--require-handshake", action="store_true",
                        help="enforce the readiness contract of GZDEV-428, not only the fail-closed invariants")
    arguments = parser.parse_args()
    if Path(arguments.directory).exists():
        raise SystemExit("the probe directory must not exist")
    return Probe(arguments).run()


if __name__ == "__main__":
    raise SystemExit(main())
