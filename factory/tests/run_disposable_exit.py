#!/usr/bin/env python3
"""Run mandatory API/PostgreSQL/actual-restart evidence in one disposable container."""

from __future__ import annotations

import os
import signal
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla.disposable_resources import OwnedDocker, image_pins
from getzilla.live_acceptance import (owned_postgres_endpoint, read_document, valid_binding,
    acknowledge_cleanup, seal_component, _write, _producer_digest, FACTORY_PYTHON_RELATIVE)

POSTGRES = image_pins(ROOT)['postgres']


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".getzilla"))
from getzilla.disposable_resources import image_pins, ensure_images, runtime_image_id

POSTGRES = image_pins(ROOT)["postgres"]

_CONTAINER_ID = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_COMMAND_TIMEOUT_SECONDS = 300
_FULL_SUITE_TIMEOUT_SECONDS = 720


def _suite_timeout() -> int | None:
    """Full live suite budget: 720 s unless the operator sets GETZILLA_TEST_TIMEOUT.

    The override uses the Core test parser (whole seconds or "unlimited"); the
    owning live cell keeps its own bounded deadline either way.
    """
    from getzilla.python_test_runner import TIMEOUT_VARIABLE, core_test_timeout
    if os.environ.get(TIMEOUT_VARIABLE) is None:
        return _FULL_SUITE_TIMEOUT_SECONDS
    return core_test_timeout()


class _CleanupError(RuntimeError):
    def __init__(self, failures: list[tuple[str, BaseException]]) -> None:
        super().__init__("disposable verification cleanup failed")
        self.failures = tuple(failures)


def _error_detail(error: BaseException | None) -> str:
    """Describe control flow without exposing exception text, argv or output."""
    if error is None:
        return "error=none"
    kind = type(error).__name__
    if re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,79}", kind) is None:
        kind = "BaseException"
    detail = f"error={kind}"
    if isinstance(error, subprocess.CalledProcessError) and type(error.returncode) is int:
        code = error.returncode
        detail += f" signal={-code}" if code < 0 else f" exit={code}"
    elif isinstance(error, subprocess.TimeoutExpired):
        if type(error.timeout) in (int, float) and 0 <= error.timeout < float("inf"):
            detail += f" timeout_seconds={error.timeout}"
    elif isinstance(error, KeyboardInterrupt):
        detail += " signal=2"
    elif isinstance(error, SystemExit) and type(error.code) is int:
        detail += f" exit={error.code}"
    command = getattr(error, "cmd", None)
    if isinstance(command, (list, tuple)) and len(command) >= 2 and command[0] == "docker":
        operation = None
        if command[1] in {"run", "exec", "port", "inspect", "restart", "rm"}:
            operation = command[1]
        elif (len(command) >= 3 and command[1] in {"image", "container", "network", "volume"}
                and command[2] in {"inspect", "create", "ls", "rm"}):
            operation = command[1] + "." + command[2]
        if operation is not None:
            detail += " operation=docker." + operation
    return detail


def _binding_matches(
    container_id: str,
    name: str,
    nonce: str,
    *,
    require_running: bool,
) -> bool:
    if not _CONTAINER_ID.fullmatch(container_id):
        return False
    inspected = subprocess.run(
        [
            "docker",
            "inspect",
            "--format",
            '{{.Id}}\t{{.Name}}\t{{.Config.Image}}\t{{.State.Running}}\t'
            '{{index .Config.Labels "getzilla.ci.nonce"}}\t{{.Image}}',
            container_id,
        ],
        text=True,
        capture_output=True,
        timeout=10,
    )
    if inspected.returncode != 0:
        return False
    fields = inspected.stdout.strip().split("\t")
    if len(fields) != 6:
        return False
    identity_matches = fields[:3] == [
        container_id,
        f"/{name}",
        POSTGRES["reference"],
    ] and fields[3] in {"true", "false"} and fields[4] == nonce and fields[5] == runtime_image_id(ROOT, POSTGRES)
    return identity_matches and (not require_running or fields[3] == "true")


def _remove_bound_container(container_id: str, name: str, nonce: str) -> None:
    if not _binding_matches(
        container_id, name, nonce, require_running=False
    ):
        raise RuntimeError(
            f"refusing to delete unbound container; leaked id={container_id}"
        )
    subprocess.run(
        ["docker", "rm", "-f", container_id],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    remaining = subprocess.run(["docker", "container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"],
                               check=True, capture_output=True, text=True, timeout=10).stdout.splitlines()
    if container_id in remaining:
        raise RuntimeError("disposable container removal is unconfirmed")


def _run(
    command: list[str],
    *,
    environment: dict[str, str] | None = None,
    timeout: int | None = _DEFAULT_COMMAND_TIMEOUT_SECONDS,
) -> None:
    subprocess.run(command, check=True, env=environment, timeout=timeout)


def _published_loopback_port(value: str) -> int:
    lines = value.strip().splitlines()
    if len(lines) != 1:
        raise RuntimeError("disposable PostgreSQL port mapping is ambiguous")
    match = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", lines[0])
    if match is None:
        raise RuntimeError("disposable PostgreSQL port is not loopback-only")
    port = int(match.group(1))
    if not 1 <= port <= 65_535:
        raise RuntimeError("disposable PostgreSQL port is invalid")
    return port


def _final_postgres_ready(container_id: str) -> bool:
    final_postmaster = subprocess.run(
        [
            "docker", "exec", container_id, "sh", "-c",
            'test "$(sed -n "1p" "$PGDATA/postmaster.pid")" = 1',
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    if final_postmaster.returncode != 0:
        return False
    ready = subprocess.run(
        ["docker", "exec", container_id, "pg_isready", "-U", "factory_exit", "-d", "factory_exit"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    return ready.returncode == 0


def _new_owner() -> OwnedDocker:
    ensure_images(ROOT, ("postgres",))
    namespace = os.environ.get("GETZILLA_LIVE_NAMESPACE", "gz-factory-" + uuid.uuid4().hex[:12])
    artifacts = Path(os.environ.get("GETZILLA_LIVE_ARTIFACTS", str(ROOT / ".getzilla/runtime/live" / namespace)))
    return OwnedDocker(artifacts / "factory-resources.json", namespace)






def _internal_endpoint(owner, item, network):
    return owned_postgres_endpoint(owner.manifest, container_id=item['id'], container_name=item['name'],
        nonce=owner.nonce, namespace=owner.namespace, network_id=network['identity']['Id'], pin=POSTGRES)


def _postgres(owner, suffix, password, network):
    volume = owner.volume(suffix+'-data')
    item = owner.container(suffix, POSTGRES['reference'], volume=volume, network=network,
        environment={'POSTGRES_DB': 'factory_exit', 'POSTGRES_USER': 'factory_exit', 'POSTGRES_PASSWORD': password})
    if item['image_id'] != runtime_image_id(ROOT, POSTGRES):
        raise RuntimeError('Pinned PostgreSQL image identity mismatch')
    deadline = time.monotonic()+45
    while not _final_postgres_ready(item['id']):
        if time.monotonic() >= deadline:
            raise RuntimeError('Disposable final postmaster did not become ready')
        time.sleep(.25)
    host, port = _internal_endpoint(owner, item, network)
    return item, f'postgresql://factory_exit:{password}@{host}:{port}/factory_exit'


def _live_main() -> int:
    binding = read_document(Path(os.environ['GETZILLA_LIVE_BINDING']))
    if not valid_binding(binding) or binding['cell'] != 'factory':
        raise ValueError('Factory live invocation is not bound')
    output = Path(os.environ['GETZILLA_LIVE_ARTIFACTS'])
    venv_path=Path(os.environ['UV_PROJECT_ENVIRONMENT']).absolute()
    if venv_path.parent != output.absolute() or not venv_path.name.startswith('factory-live-venv-') or venv_path.is_symlink():
        raise ValueError('Live Factory environment must be controller-owned')
    from getzilla import fsx
    with fsx.ReadOnlyBoundRoot(venv_path) as bound:
        info=fsx.fstat_dir(bound.handle)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise ValueError('Live Factory environment must be private')
    owner = OwnedDocker(output/'factory-resources.json', binding['namespace'])
    primary = None
    cleanup_errors = []
    phase = 'allocate'
    try:
        network = owner.network('db-network')
        password = uuid.uuid4().hex
        primary_db, database_url = _postgres(owner, 'db', password, network)
        fresh_db, fresh_url = _postgres(owner, 'fresh-db', password, network)
        environment = dict(os.environ, FACTORY_TEST_DATABASE_URL=database_url,
            FACTORY_FRESH_CLUSTER_DATABASE_URL=fresh_url,
            FACTORY_TEST_POSTGRES_CONTAINER=primary_db['name'],
            FACTORY_TEST_POSTGRES_CONTAINER_ID=primary_db['id'], FACTORY_TEST_POSTGRES_NONCE=owner.nonce,
            FACTORY_TEST_POSTGRES_NAMESPACE=owner.namespace,
            FACTORY_TEST_POSTGRES_NETWORK_ID=network['identity']['Id'],
            FACTORY_TEST_POSTGRES_JOURNAL=str(owner.manifest),
            FACTORY_FRESH_POSTGRES_CONTAINER=fresh_db['name'], FACTORY_FRESH_POSTGRES_CONTAINER_ID=fresh_db['id'],
            PYTHONPATH=os.pathsep.join((str(ROOT), str(ROOT/'factory/src'), str(ROOT/'.getzilla'))))
        phase = 'venv-use'
        environment['UV_PROJECT_ENVIRONMENT'] = str(venv_path)
        uv = ['uv', 'run', '--python', sys.executable, '--project', str(ROOT/'factory'),
              str(venv_path/FACTORY_PYTHON_RELATIVE)]
        phase = 'preflight'
        _run([*uv, str(ROOT/'factory/tests/postgres_restart_probe.py'), '--preflight-only'], environment=environment)
        _run([*uv, str(ROOT/'factory/tests/postgres_restart_probe.py'), '--preflight-only',
              '--database-url-env', 'FACTORY_FRESH_CLUSTER_DATABASE_URL',
              '--container-name-env', 'FACTORY_FRESH_POSTGRES_CONTAINER',
              '--container-id-env', 'FACTORY_FRESH_POSTGRES_CONTAINER_ID'], environment=environment)
        phase = 'suite'
        _run([*uv, str(ROOT/'factory/tests/run_live_suite.py')], environment=environment, timeout=_suite_timeout())
        phase = 'restart'
        _internal_endpoint(owner, primary_db, network)
        _run([*uv, str(ROOT/'factory/tests/postgres_restart_probe.py')], environment=environment)
    except BaseException as error:
        primary = error
    finally:
        try:
            owner.cleanup()
            acknowledge_cleanup(owner)
        except BaseException as error:
            cleanup_errors.append(('resources', error))
    if primary is not None or cleanup_errors:
        failure = primary if primary is not None else _CleanupError(cleanup_errors)
        BaseException.add_note(failure, f'Factory live phase={phase} {_error_detail(primary)}')
        for kind, error in cleanup_errors:
            BaseException.add_note(failure, f'Factory live cleanup={kind} {_error_detail(error)}')
        raise failure
    for name in ('factory-suite.json', 'factory-restart.json'):
        seal_component(output, name, 'factory-resources.json', binding)
    return 0


def _default_binding(root, namespace, nonce):
    def git(*args):
        return subprocess.run(['git', *args], cwd=root, check=True, capture_output=True,
                              text=True, timeout=15).stdout.strip()
    head, tree = git('rev-parse', 'HEAD'), git('rev-parse', 'HEAD^{tree}')
    if git('status', '--porcelain') or os.environ.get('GETZILLA_EXPECTED_HEAD', head) != head:
        raise ValueError('Default Factory evidence requires unchanged expected committed source')
    binding = {'head': head, 'tree': tree, 'run_id': os.environ.get('GITHUB_RUN_ID', 'local'),
        'attempt': os.environ.get('GITHUB_RUN_ATTEMPT', '1'), 'cell': 'factory',
        'namespace': namespace, 'nonce': nonce, 'producer_sha256': _producer_digest(root, 'factory')}
    if not valid_binding(binding):
        raise ValueError('Default Factory invocation is not source-bound')
    return binding


def main() -> int:
    if os.environ.get('GETZILLA_LIVE_BINDING'):
        return _live_main()
    phase = "setup"
    primary_error: BaseException | None = None
    cleanup_errors: list[tuple[str, BaseException]] = []
    venv = None
    venv_status = "not_created"
    container_status = "not_created"
    container_id = "unknown"
    owner = None
    try:
        owner = _new_owner()
        nonce = owner.nonce
        binding = _default_binding(ROOT, owner.namespace, nonce)
        _write(owner.manifest.parent/'invocation.json', binding)
        password = f"local-{uuid.uuid4().hex}"
        environment = os.environ.copy()
        environment["GETZILLA_LIVE_ARTIFACTS"] = str(owner.manifest.parent)
        environment['GETZILLA_LIVE_BINDING'] = str(owner.manifest.parent/'invocation.json')
        environment['FACTORY_TEST_POSTGRES_JOURNAL'] = str(owner.manifest)
        for variable in ("FACTORY_TEST_DATABASE_URL", "FACTORY_FRESH_CLUSTER_DATABASE_URL",
                         "FACTORY_TEST_POSTGRES_CONTAINER", "FACTORY_TEST_POSTGRES_CONTAINER_ID", "FACTORY_TEST_POSTGRES_NONCE",
                         "FACTORY_TEST_POSTGRES_NETWORK_ID", "FACTORY_TEST_POSTGRES_NAMESPACE"):
            environment.pop(variable, None)
        environment["PYTHONPATH"] = os.pathsep.join((str(ROOT / "factory/src"), str(ROOT), str(ROOT / ".getzilla")))
        phase = "container-create"
        container_status = "unbound"
        network = owner.network("db-network")
        environment.update(FACTORY_TEST_POSTGRES_NETWORK_ID=network["identity"]["Id"],
                           FACTORY_TEST_POSTGRES_NAMESPACE=owner.namespace)
        item, database_url = _postgres(owner, "db", password, network)
        container_id, name = item["id"], item["name"]
        phase = "container-bind"
        if not _binding_matches(container_id, name, nonce, require_running=True):
            raise RuntimeError(f"disposable container binding failed; leaked id={container_id}")
        environment.update(FACTORY_TEST_DATABASE_URL=database_url,
                           FACTORY_TEST_POSTGRES_CONTAINER=name,
                           FACTORY_TEST_POSTGRES_CONTAINER_ID=container_id,
                           FACTORY_TEST_POSTGRES_NONCE=nonce)
        phase = "venv-create"
        venv = tempfile.TemporaryDirectory(prefix="adaptive-factory-exit-venv-", dir=owner.manifest.parent)
        environment["UV_PROJECT_ENVIRONMENT"] = venv.name
        uv = ["uv", "run", "--locked", "--python", sys.executable, "--project", "factory"]
        phase = "preflight"
        _run(
            [
                *uv,
                "python",
                "factory/tests/postgres_restart_probe.py",
                "--preflight-only",
            ],
            environment=environment,
        )
        phase = "fresh-cluster"
        fresh, fresh_url = _postgres(owner, "fresh", f"local-{uuid.uuid4().hex}", network)
        fresh_environment = dict(environment, FACTORY_TEST_DATABASE_URL=fresh_url,
                                 FACTORY_TEST_POSTGRES_CONTAINER=fresh["name"],
                                 FACTORY_TEST_POSTGRES_CONTAINER_ID=fresh["id"])
        _run([*uv, "python", "factory/tests/postgres_restart_probe.py", "--preflight-only"],
             environment=fresh_environment)
        environment["FACTORY_FRESH_CLUSTER_DATABASE_URL"] = fresh_url
        environment['FACTORY_FRESH_POSTGRES_CONTAINER'] = fresh['name']
        environment['FACTORY_FRESH_POSTGRES_CONTAINER_ID'] = fresh['id']
        phase = "suite-bind"
        for database, url in ((item, database_url), (fresh, fresh_url)):
            endpoint = urlsplit(url)
            if _internal_endpoint(owner, database, network) != (endpoint.hostname, endpoint.port):
                raise RuntimeError("Disposable PostgreSQL endpoint changed after preflight")
        phase = "suite"
        _run(
            [
                *uv,
                "python",
                "factory/tests/run_live_suite.py",
            ],
            environment=environment,
            timeout=_suite_timeout(),
        )
        phase = "container-revalidate"
        if not _binding_matches(
            container_id, name, nonce, require_running=True
        ):
            raise RuntimeError(
                f"disposable container binding changed after tests; leaked id={container_id}"
            )
        phase = "restart-endpoint"
        host, port = _internal_endpoint(owner, item, network)
        environment["FACTORY_TEST_DATABASE_URL"] = (
            f"postgresql://factory_exit:{password}@{host}:{port}/factory_exit"
        )
        phase = "restart"
        _run([*uv, "python", "factory/tests/postgres_restart_probe.py"], environment=environment)
    except BaseException as error:
        primary_error = error
    finally:
        if venv is not None:
            try:
                venv.cleanup()
                venv_status = "removed"
            except BaseException as error:
                venv_status = "failed"
                cleanup_errors.append(("venv", error))
        if owner is not None:
            try:
                owner.cleanup()
                container_status = "removed"
            except BaseException as error:
                container_status = "unconfirmed"
                cleanup_errors.append(("container", error))
        if primary_error is not None or cleanup_errors:
            # A cleanup timeout must not become a primary timeout at the CLI.
            failure = primary_error
            if failure is None:
                failure = next(
                    (error for _, error in cleanup_errors if not isinstance(error, Exception)),
                    _CleanupError(cleanup_errors),
                )
            primary_status = "passed" if primary_error is None else "failed"
            if isinstance(primary_error, subprocess.TimeoutExpired):
                primary_status = "timed_out"
            elif isinstance(primary_error, KeyboardInterrupt):
                primary_status = "cancelled"
            safe_id = container_id if _CONTAINER_ID.fullmatch(container_id) else "unknown"
            errors = dict(cleanup_errors)
            summaries = (
                f"RESULT: primary={primary_status} phase={phase} {_error_detail(primary_error)}",
                f"CLEANUP: venv={venv_status} phase=venv-cleanup {_error_detail(errors.get('venv'))}",
                f"CLEANUP: container={container_status} phase=container-cleanup "
                f"container_id={safe_id} {_error_detail(errors.get('container'))}",
            )
            for summary in summaries:
                BaseException.add_note(failure, summary)
            try:
                for summary in summaries:
                    print(summary, file=sys.stderr)
            finally:
                # Even a closed diagnostic stream must not replace the primary.
                raise failure
    print("PASS: disposable PostgreSQL + API + effective roles + actual restart/reconciliation")
    return 0


def _cli() -> int:
    previous = signal.getsignal(signal.SIGTERM)
    def cancelled(_number, _frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, cancelled)
    try:
        return main()
    except BaseException as error:
        if isinstance(error, KeyboardInterrupt):
            return 130
        if isinstance(error, subprocess.TimeoutExpired):
            return 124
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(_cli())
