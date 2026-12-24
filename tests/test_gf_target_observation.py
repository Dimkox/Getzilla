"""Read-only target observation; real temporary release and readiness socket."""

import dataclasses
import os
from pathlib import Path
import socketserver
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from factory.runtime import gf_deploy_next as deploy
from factory.runtime import gf_target_observation as facade
from getzilla_factory import gf_target_observation as module


SHA = "a" * 40
WORK = "b" * 32
SERVER = "c" * 32


@unittest.skipUnless(os.name == "posix", "POSIX target host")
class TargetObservationTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        target = root / "releases" / SHA
        target.mkdir(parents=True)
        self.marker = target / "RELEASE_SHA"
        self.marker.write_text(SHA + "\n", encoding="ascii", newline="\n")
        (root / "current").symlink_to(target)
        self.root = root
        self.health = root / "control.sock"
        self.properties = {
            module.WORKER: dict(ActiveState="active", SubState="running", NRestarts="0",
                InvocationID=WORK, StatusText=f"Factory packet v2 {SHA} {WORK}"),
            module.SERVER: dict(ActiveState="active", SubState="running", NRestarts="0", InvocationID=SERVER),
        }
        self.status = b"200"
        self.requests = []
        self.addCleanup(patch.stopall)
        patch.object(module, "ROOT", root).start()
        patch.object(module, "CONTROL_SOCKET", self.health).start()
        patch.object(module, "root_directory", lambda path: path.stat()).start()
        patch.object(module, "root_regular", lambda path: path.stat()).start()
        patch.object(module, "_target_properties", self.read_properties).start()
        patch.object(module, "_current_link_owner", lambda path: 0).start()
        patch.object(module, "command", self.read_health).start()

    def read_health(self, argv, *, timeout):
        self.assertEqual(argv, ["/usr/bin/curl", "--disable", "--silent", "--show-error",
            "--max-time", "3", "--unix-socket", str(self.health), "--output", "/dev/null",
            "--write-out", "%{http_code}", "http://localhost/health/ready"])
        self.assertEqual(timeout, 4)
        self.requests.append("ready")
        return self.status

    def read_properties(self, unit, *fields):
        return {key: self.properties[unit][key] for key in fields}

    def test_fixed_installed_observer_and_legacy_facade(self):
        self.assertEqual((module.SERVER, module.WORKER), (deploy.SERVER, deploy.WORKER))
        self.assertIs(facade.TargetObservation, module.TargetObservation)
        observed = facade.observe_factory_target(SHA)
        self.assertIsInstance(observed, module.TargetObservation)
        self.assertEqual(facade.recheck_factory_target(observed).release_sha, SHA)

    def test_identity_predicate_parity_with_existing_deploy_verify(self):
        # The deployment path is not modified: compare its actual verify
        # predicate with the read-only observer on the same host state.
        cases = (
            (None, None, None),
            (module.WORKER, "NRestarts", "1"),
            (module.WORKER, "InvocationID", "not-an-invocation"),
            (module.WORKER, "StatusText", "wrong-release"),
            (module.SERVER, "ActiveState", "inactive"),
            (module.SERVER, "SubState", "failed"),
            (module.SERVER, "NRestarts", "1"),
        )
        for unit, name, changed in cases:
            with self.subTest(unit=unit, name=name):
                original = self.properties[unit][name] if unit else None
                if unit:
                    self.properties[unit][name] = changed
                try:
                    with (
                        patch.object(deploy, "ROOT", self.root),
                        patch.object(deploy, "properties", self.read_properties),
                        patch.object(deploy.HostOps, "readiness"),
                        patch.object(deploy.time, "sleep"),
                    ):
                        if unit:
                            with self.assertRaises(deploy.DeployRefused):
                                deploy.HostOps().verify(SHA)
                            with self.assertRaises(module.DeployRefused):
                                module.observe_factory_target(SHA)
                        else:
                            deploy.HostOps().verify(SHA)
                            module.observe_factory_target(SHA)
                finally:
                    if unit:
                        self.properties[unit][name] = original

    def mark_terminal_worker_failure(self):
        self.properties[module.WORKER].update(
            ActiveState="failed", SubState="failed", Result="start-limit-hit",
            NRestarts="5", StateChangeTimestampMonotonic="123456")

    def test_exact_terminal_failure_and_recheck(self):
        self.mark_terminal_worker_failure()
        first = module.observe_factory_failure(SHA)
        self.assertEqual(first.release_sha, SHA)
        self.assertEqual(first.worker_invocation, WORK)
        self.assertEqual(first.restart_count, 5)
        self.assertEqual(module.recheck_factory_failure(first).failure_epoch, 123456)
        self.assertEqual(self.requests, [])

    def test_transient_unknown_and_wrong_release_are_not_failures(self):
        self.mark_terminal_worker_failure()
        cases = (("ActiveState", "activating"), ("SubState", "auto-restart"),
                 ("Result", "exit-code"), ("InvocationID", ""),
                 ("StatusText", "wrong-release"), ("StateChangeTimestampMonotonic", "0"),
                 ("NRestarts", "-1"))
        for key, changed in cases:
            with self.subTest(key=key):
                original = self.properties[module.WORKER][key]
                self.properties[module.WORKER][key] = changed
                with self.assertRaises(module.DeployRefused):
                    module.observe_factory_failure(SHA)
                self.properties[module.WORKER][key] = original
        with patch.object(module, "_target_properties", side_effect=OSError):
            with self.assertRaises(module.DeployRefused):
                module.observe_factory_failure(SHA)
        self.marker.write_text("f" * 40, encoding="ascii")
        with self.assertRaises(module.DeployRefused):
            module.observe_factory_failure(SHA)

    def test_failure_identity_changes_or_recovers_are_refused(self):
        self.mark_terminal_worker_failure()
        first = module.observe_factory_failure(SHA)
        self.properties[module.WORKER]["StateChangeTimestampMonotonic"] = "654321"
        with self.assertRaises(module.DeployRefused):
            module.recheck_factory_failure(first)
        stale = dataclasses.replace(first, observed_monotonic_ns=1)
        with self.assertRaises(module.DeployRefused):
            module.recheck_factory_failure(stale)
        self.properties[module.WORKER]["ActiveState"] = "active"
        with self.assertRaises(module.DeployRefused):
            module.observe_factory_failure(SHA)

    def test_release_drift_after_failed_state_is_refused(self):
        self.mark_terminal_worker_failure()
        original = self.read_properties

        def changed(unit, *fields):
            result = original(unit, *fields)
            self.marker.write_text("f" * 40, encoding="ascii")
            return result

        with patch.object(module, "_target_properties", changed):
            with self.assertRaises(module.DeployRefused):
                module.observe_factory_failure(SHA)

    def test_exact_ready_and_recheck(self):
        observed = module.observe_factory_target(SHA)
        self.assertEqual(observed.release_sha, SHA)
        self.assertEqual(observed.worker_invocation, WORK)
        self.assertEqual(observed.server_invocation, SERVER)
        module.recheck_factory_target(observed)
        self.assertEqual(self.requests, ["ready"] * 2)

    def test_refuses_wrong_release_and_unready(self):
        self.marker.write_text("f" * 40, encoding="ascii", newline="\n")
        with self.assertRaises(module.DeployRefused):
            module.observe_factory_target(SHA)
        self.marker.write_text(SHA, encoding="ascii", newline="\n")
        self.status = b"503"
        with self.assertRaises(module.DeployRefused):
            module.observe_factory_target(SHA)

    def test_invocation_drift_and_stale_observation_refused(self):
        first = module.observe_factory_target(SHA)
        self.properties[module.SERVER]["InvocationID"] = "d" * 32
        with self.assertRaises(module.DeployRefused):
            module.recheck_factory_target(first)
        stale = dataclasses.replace(first, observed_monotonic_ns=1)
        with self.assertRaises(module.DeployRefused):
            module.recheck_factory_target(stale)

    def test_changed_during_readiness_probe_is_refused(self):
        original = self.read_properties

        def changed(unit, *fields):
            value = original(unit, *fields)
            if self.requests and unit == module.SERVER:
                value["InvocationID"] = "e" * 32
            return value

        with patch.object(module, "_target_properties", changed):
            with self.assertRaises(module.DeployRefused):
                module.observe_factory_target(SHA)

@unittest.skipUnless(os.name == "posix", "POSIX target host")
class TargetHealthSocketTests(unittest.TestCase):
    def test_real_local_readiness_socket(self):
        with TemporaryDirectory() as directory:
            health = Path(directory) / "control.sock"
            requests = []

            class Handler(socketserver.StreamRequestHandler):
                def handle(self):
                    requests.append(self.rfile.readline().strip())
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

            try:
                server = socketserver.UnixStreamServer(str(health), Handler)
            except PermissionError:
                self.skipTest("local Unix socket blocked by executor")
            with server:
                thread = Thread(target=server.serve_forever)
                thread.start()
                try:
                    with patch.object(module, "CONTROL_SOCKET", health):
                        module._target_health()
                    self.assertEqual(requests, [b"GET /health/ready HTTP/1.1"])
                finally:
                    server.shutdown()
                    thread.join()
