"""Cold start of the Factory server: typed reasons, the READY handshake and the readiness condition.

GZDEV-428. A unit that is "active" must be a server that answers; a server that can not start must
say why in its unit status and must not loop on an error that no restart corrects; a consumer of
the API must not start on a socket file alone. The real processes and a real database are measured
by factory/tests/boot_readiness_probe.py; this module holds the contract of the code paths.
"""

import asyncio
from contextlib import asynccontextmanager, redirect_stderr
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import psycopg

from getzilla_factory import notify, readiness, server, store
from getzilla_factory.server import (
    BLOCKED_EXIT,
    CONFIGURATION_INVALID,
    DATABASE_STATE_INVALID,
    DATABASE_UNAVAILABLE,
    ServerError,
    build_app,
)
from getzilla_factory.settings import FactorySettings, SettingsError

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"


def _sql_error(exception_class, message, sqlstate=None):
    error = exception_class(message)
    error.sqlstate = sqlstate
    return error


def _wrapped_failure(root):
    """The server error for a database error below the wrapper of the store, as build_app raises it."""
    try:
        raise root
    except psycopg.Error as refused:
        try:
            raise store.StoreUnavailable("database unavailable") from refused
        except store.StoreError as unavailable:
            failure = server._database_failure(unavailable)
            failure.__cause__ = unavailable
            return failure


class _ManagerSocket:
    """One datagram socket that stands in for the socket of systemd."""

    def __init__(self):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.socket.settimeout(2)
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, "notify.sock")
        self.socket.bind(self.path)

    def receive(self):
        return self.socket.recv(4096)

    def close(self):
        self.socket.close()
        self.directory.cleanup()


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.manager = _ManagerSocket()
        self.addCleanup(self.manager.close)
        environment = patch.dict(os.environ, {"NOTIFY_SOCKET": self.manager.path})
        environment.start()
        self.addCleanup(environment.stop)

    def test_ready_and_status_reach_the_manager_socket(self):
        self.assertTrue(notify.ready())
        self.assertTrue(notify.status("blocked: database_state_invalid"))
        self.assertEqual(self.manager.receive(), b"READY=1")
        self.assertEqual(self.manager.receive(), b"STATUS=blocked: database_state_invalid")

    def test_without_a_manager_socket_nothing_is_sent_and_nothing_raises(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(notify.ready())
            self.assertFalse(notify.status("ready"))

    def test_the_abstract_namespace_of_systemd_is_understood(self):
        name = "gz-notify-test-" + uuid4().hex
        abstract = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(abstract.close)
        abstract.settimeout(2)
        abstract.bind("\0" + name)
        with patch.dict(os.environ, {"NOTIFY_SOCKET": "@" + name}):
            self.assertTrue(notify.ready())
        self.assertEqual(abstract.recv(4096), b"READY=1")

    def test_a_status_is_one_printable_line_inside_the_limit_of_systemd(self):
        self.assertTrue(notify.status("x" * 400))
        sent = self.manager.receive()
        self.assertLessEqual(len(sent), 255)
        self.assertTrue(sent.startswith(b"STATUS="))
        self.assertNotIn(b"\n", sent)
        # A text that systemd would refuse is not sent at all.
        self.assertFalse(notify.status("two\nlines"))
        self.assertFalse(notify.status("\n"))

    def test_a_manager_that_is_gone_does_not_break_the_service(self):
        with patch.dict(os.environ, {"NOTIFY_SOCKET": os.path.join(self.manager.directory.name, "absent")}):
            self.assertFalse(notify.ready())
            self.assertFalse(notify.status("ready"))


class FailureReasonTests(unittest.TestCase):
    def test_only_a_database_that_says_later_is_transient(self):
        for cause in (
            _sql_error(psycopg.OperationalError, "connection refused"),
            _sql_error(psycopg.OperationalError, "starting up", "57P03"),
            _sql_error(psycopg.OperationalError, "connection failure", "08006"),
            _sql_error(psycopg.OperationalError, "too many connections", "53300"),
        ):
            with self.subTest(sqlstate=cause.sqlstate):
                error = server._database_failure(cause)
                self.assertIs(error.reason, DATABASE_UNAVAILABLE)
                self.assertEqual(str(error), "database capabilities are not ready")

    def test_a_canceled_statement_is_permanent(self):
        # The readiness statements are short reads; their timeout is a fault that no restart corrects
        # (security review of PR #1348).
        canceled = _sql_error(psycopg.OperationalError, "canceling statement due to statement timeout",
                              "57014")
        self.assertIs(server._database_failure(canceled).reason, DATABASE_STATE_INVALID)
        self.assertNotIn("57014", store.DATABASE_LATER_SQLSTATES)

    def test_both_the_cause_and_the_context_of_a_wrapper_are_followed(self):
        # A wrapper raised inside an except block of a non-database error keeps that error as its
        # context and the database error as its cause (security review of PR #1348).
        try:
            raise _sql_error(psycopg.OperationalError, "connection refused")
        except psycopg.Error as refused:
            try:
                raise ValueError("not a database error")
            except ValueError as foreign:
                try:
                    raise store.StoreUnavailable("database unavailable") from refused
                except store.StoreError as unavailable:
                    unavailable.__context__ = foreign
                    failure = server._database_failure(unavailable)
        self.assertIs(failure.reason, DATABASE_UNAVAILABLE)

    def test_a_refused_login_a_missing_schema_and_a_foreign_fault_are_permanent(self):
        for cause in (
            _sql_error(psycopg.OperationalError, "password authentication failed", "28P01"),
            _sql_error(psycopg.errors.UndefinedTable, "relation does not exist", "42P01"),
            _sql_error(psycopg.ProgrammingError, "protocol violation", "08P01"),
            _sql_error(psycopg.OperationalError, "configuration limit exceeded", "53400"),
            ValueError("database URL is required"),
        ):
            with self.subTest(cause=type(cause).__name__):
                self.assertIs(server._database_failure(cause).reason, DATABASE_STATE_INVALID)

    def test_a_server_error_without_a_reason_is_a_configuration_error(self):
        self.assertIs(ServerError("closed actor configuration required").reason, CONFIGURATION_INVALID)

    def test_the_decision_reads_the_database_error_below_the_wrapper_of_the_store(self):
        # The store answers every connection fault with StoreUnavailable; the wrapper says nothing
        # about transient or permanent, the psycopg error below it does.
        for cause, reason in (
            (_sql_error(psycopg.OperationalError, "connection refused"), DATABASE_UNAVAILABLE),
            (_sql_error(psycopg.OperationalError, "password authentication failed", "28P01"),
             DATABASE_STATE_INVALID),
        ):
            with self.subTest(sqlstate=cause.sqlstate):
                try:
                    raise cause
                except psycopg.Error as refused:
                    wrapped = store.StoreUnavailable("database unavailable")
                    wrapped.__cause__ = refused
                self.assertIs(server._database_failure(wrapped).reason, reason)
                self.assertIs(server._database_failure(cause).reason, reason)
        for wrapped in (store.StoreUnavailable("database unavailable"),
                        store.StoreUnavailable("reconciliation deadline exceeded"), RuntimeError("x")):
            with self.subTest(wrapped=type(wrapped).__name__):
                self.assertIs(server._database_failure(wrapped).reason, DATABASE_STATE_INVALID)

    def test_build_app_names_the_reason_and_loads_no_actor_before_the_database_is_ready(self):
        settings = FactorySettings(
            "postgresql://runtime", Path("/run/factory.sock"), Path("/run/actors.json"),
            "postgresql://attestor", True,
        )
        dependencies = dict(
            execution_registry=Mock(resolve=Mock()), artifact_broker=Mock(attest_artifact=Mock()),
            snapshot_broker=Mock(snapshot=Mock()),
        )
        for cause, reason in (
            (_sql_error(psycopg.OperationalError, "connection refused"), DATABASE_UNAVAILABLE),
            (_sql_error(psycopg.OperationalError, "password authentication failed", "28P01"),
             DATABASE_STATE_INVALID),
        ):
            with (
                patch("getzilla_factory.server.PostgresFactoryStore") as runtime_store,
                patch("getzilla_factory.server.load_actors") as load,
            ):
                with self.subTest(reason=reason):
                    runtime_store.return_value.readiness.side_effect = cause
                    with self.assertRaises(ServerError) as refused:
                        build_app(settings, **dependencies)
                    self.assertIs(refused.exception.reason, reason)
                    self.assertIs(refused.exception.__cause__, cause)
                    load.assert_not_called()
        with (
            patch("getzilla_factory.server.PostgresFactoryStore") as runtime_store,
            patch("getzilla_factory.server.load_actors") as load,
        ):
            runtime_store.return_value.readiness.return_value = {"status": "not_ready"}
            with self.assertRaises(ServerError) as refused:
                build_app(settings, **dependencies)
            self.assertIs(refused.exception.reason, DATABASE_STATE_INVALID)
            load.assert_not_called()


class RunTests(unittest.TestCase):
    def setUp(self):
        self.manager = _ManagerSocket()
        self.addCleanup(self.manager.close)
        environment = patch.dict(os.environ, {"NOTIFY_SOCKET": self.manager.path})
        environment.start()
        self.addCleanup(environment.stop)

    def _run(self, failure):
        journal = io.StringIO()
        with patch("getzilla_factory.server.main", side_effect=failure), redirect_stderr(journal):
            status = server.run()
        return status, journal.getvalue()

    def test_a_transient_refusal_leaves_status_1_and_waits(self):
        # The chain of a real boot: the server error, the wrapper of the store, the connection error.
        failure = _wrapped_failure(_sql_error(psycopg.OperationalError, "connection refused"))
        self.assertIs(failure.reason, DATABASE_UNAVAILABLE)
        status, journal = self._run(failure)
        self.assertEqual(status, 1)
        self.assertEqual(self.manager.receive(), b"STATUS=waiting: database_unavailable")
        self.assertIn("factory server: waiting reason=database_unavailable cause=OperationalError", journal)

    def test_a_permanent_refusal_blocks_with_its_reason_and_no_message_text(self):
        cause = _sql_error(psycopg.OperationalError, "password authentication failed for hunter2", "28P01")
        failure = ServerError("database capabilities are not ready", reason=DATABASE_STATE_INVALID)
        failure.__cause__ = cause
        status, journal = self._run(failure)
        self.assertEqual(status, BLOCKED_EXIT)
        self.assertEqual(self.manager.receive(), b"STATUS=blocked: database_state_invalid")
        self.assertIn("blocked reason=database_state_invalid cause=OperationalError sqlstate=28P01", journal)
        self.assertNotIn("hunter2", journal)

    def test_an_invalid_configuration_blocks(self):
        for failure in (SettingsError("database URL is required"), ServerError("at least one actor is required")):
            with self.subTest(failure=type(failure).__name__):
                status, journal = self._run(failure)
                self.assertEqual(status, BLOCKED_EXIT)
                self.assertEqual(self.manager.receive(), b"STATUS=blocked: configuration_invalid")

    def test_a_server_that_runs_reports_nothing_and_returns_its_status(self):
        with patch("getzilla_factory.server.main", return_value=0):
            self.assertEqual(server.run(), 0)
        # An error that is not a startup condition is not classified: it stays an error of the process.
        with patch("getzilla_factory.server.main", side_effect=RuntimeError("unexpected")), (
            self.assertRaises(RuntimeError)
        ):
            server.run()


class ReadyHandshakeTests(unittest.TestCase):
    def _app(self, started):
        @asynccontextmanager
        async def lifespan(application):
            notify.status("starting")
            started.append(True)
            yield {"started": True}

        return SimpleNamespace(router=SimpleNamespace(lifespan_context=lifespan))

    def test_ready_is_sent_once_after_the_startup_of_the_application(self):
        manager = _ManagerSocket()
        self.addCleanup(manager.close)
        environment = patch.dict(os.environ, {"NOTIFY_SOCKET": manager.path})
        environment.start()
        self.addCleanup(environment.stop)
        started = []
        app = self._app(started)
        server._ready_after_startup(app)
        self.assertNotIn(True, started)

        async def start_twice():
            async with app.router.lifespan_context(app) as state:
                self.assertEqual(state, {"started": True})
            async with app.router.lifespan_context(app) as state:
                self.assertEqual(state, {"started": True})

        asyncio.run(start_twice())
        self.assertEqual(started, [True, True])
        # The second start of this process runs the application startup again; READY is not sent again.
        self.assertEqual(manager.receive(), b"STATUS=starting")
        self.assertEqual(manager.receive(), b"READY=1")
        self.assertEqual(manager.receive(), b"STATUS=ready")
        self.assertEqual(manager.receive(), b"STATUS=starting")
        # The same process does not report itself a second time.
        manager.socket.settimeout(0.2)
        with self.assertRaises(TimeoutError):
            manager.receive()

    def test_without_a_manager_the_application_starts_as_before(self):
        started = []
        app = self._app(started)
        with patch.dict(os.environ, {}, clear=True):
            server._ready_after_startup(app)

        async def start():
            async with app.router.lifespan_context(app) as state:
                return state

        self.assertEqual(asyncio.run(start()), {"started": True})


class _OneAnswer:
    """A unix socket that serves exactly one canned HTTP answer."""

    def __init__(self, status_line, body):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "control.sock"
        self.listener.bind(str(self.path))
        self.listener.listen(1)
        self.request = None
        response = (f"{status_line}\r\nContent-Type: application/json\r\nContent-Length: "
                    f"{len(body)}\r\nConnection: close\r\n\r\n{body}").encode()
        self.thread = threading.Thread(target=self._serve, args=(response,), daemon=True)
        self.thread.start()

    def _serve(self, response):
        try:
            connection, _ = self.listener.accept()
        except OSError:
            return
        with connection:
            self.request = connection.recv(4096)
            connection.sendall(response)
        self.listener.close()

    def close(self):
        self.listener.close()
        self.directory.cleanup()


class ReadinessProbeTests(unittest.TestCase):
    def test_only_a_ready_answer_lets_the_unit_start(self):
        answer = _OneAnswer("HTTP/1.1 200 OK", json.dumps({"status": "ready"}))
        self.addCleanup(answer.close)
        self.assertEqual(readiness.probe(answer.path), (0, readiness.READY))
        answer.thread.join(timeout=2)
        self.assertTrue(answer.request.startswith(b"GET /health/ready HTTP/1.1"))

    def test_a_not_ready_api_and_an_unexpected_status_are_distinct_reasons(self):
        for status_line, reason in (
            ("HTTP/1.1 503 Service Unavailable", readiness.NOT_READY),
            ("HTTP/1.1 500 Internal Server Error", readiness.UNEXPECTED_STATUS + "_500"),
        ):
            with self.subTest(status_line=status_line):
                answer = _OneAnswer(status_line, "{}")
                self.addCleanup(answer.close)
                self.assertEqual(readiness.probe(answer.path), (1, reason))

    def test_an_abandoned_socket_file_does_not_start_the_unit(self):
        # A server that was killed left its bound socket file; nothing listens on it any more.
        abandoned = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "control.sock"
            abandoned.bind(str(path))
            abandoned.close()
            self.assertTrue(path.is_socket())
            self.assertEqual(readiness.probe(path), (1, readiness.SOCKET_NOT_SERVING))

    def test_a_relative_socket_path_is_an_error_of_the_invocation(self):
        self.assertEqual(readiness.probe(Path("relative.sock")), (2, "socket_path_must_be_absolute"))

    def test_main_prints_the_reason_and_returns_the_condition_status(self):
        journal = io.StringIO()
        self.assertEqual(readiness.main([]), 2)
        with patch("getzilla_factory.readiness.probe", return_value=(1, readiness.NOT_READY)), (
            redirect_stderr(journal)
        ):
            self.assertEqual(readiness.main(["/run/getzilla-factory/control.sock"]), 1)
        self.assertEqual(journal.getvalue(), "factory api readiness: api_not_ready\n")


class UnitContractTests(unittest.TestCase):
    def test_the_server_unit_waits_for_the_ready_message_and_keeps_a_permanent_refusal_blocked(self):
        template = (RUNTIME / "getzilla-factory.service.in").read_text(encoding="utf-8")
        for line in ("Type=notify", "NotifyAccess=main", f"RestartPreventExitStatus={BLOCKED_EXIT}",
                     "Restart=on-failure", "RestartSec=5"):
            self.assertIn(line + "\n", template)
        self.assertNotIn("Type=simple", template)

    def test_the_worker_and_the_reconcile_are_ordered_after_the_server(self):
        for name in ("getzilla-factory-worker.service.in", "getzilla-factory-reconcile.service.in"):
            with self.subTest(unit=name):
                after = [line for line in (RUNTIME / name).read_text(encoding="utf-8").splitlines()
                         if line.startswith("After=")]
                self.assertTrue(any("getzilla-factory.service" in line for line in after), after)


if __name__ == "__main__":
    unittest.main()
