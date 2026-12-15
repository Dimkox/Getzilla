"""Exercise the user service without a live user manager, PostgreSQL, repo or GitHub."""
from contextlib import contextmanager
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import getzilla_factory_intake as runner


@unittest.skipUnless(sys.platform == "linux", "the user timer uses Linux")
class IntakeTimerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.units = self.root / "units"
        self.state = self.root / "intake"
        self.ledger = self.state / "admission.sqlite"

    def test_disabled_install_is_repeatable_and_preserves_the_pin_on_removal(self):
        from factory.runtime import intake_units
        intake_units.install(self.units, self.state)
        inode = self.ledger.stat().st_ino
        self.assertEqual(self.ledger.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        service = self.units / "getzilla-factory-intake.service"
        timer = service.with_suffix(".timer")
        self.assertEqual(set(self.units.iterdir()), {service, timer})
        self.assertIn("OnUnitInactiveSec=1h", timer.read_text())
        for part in ("Type=oneshot", "UMask=0077", "ConditionUser=getzilla-factory",
                     "Environment=FACTORY_INTAKE_OWNER_UID=1000",
                     "ReadOnlyPaths=/opt/getzilla-factory", "-IB", "--scheduled"):
            self.assertIn(part, service.read_text())
        removed = {key for line in service.read_text().splitlines() if line.startswith("UnsetEnvironment=")
                   for key in line.split("=", 1)[1].split()}
        for role in ("ARTIFACT_ATTESTOR", "SEMANTIC_ADJUDICATOR", "SEMANTIC_COORDINATOR", "SEMANTIC_VALIDATOR"):
            self.assertIn(f"FACTORY_{role}_DATABASE_URL", removed)
        self.assertNotIn("FACTORY_DATABASE_URL", removed)
        intake_units.install(self.units, self.state)
        self.assertEqual(inode, self.ledger.stat().st_ino)
        timer.write_text("foreign")
        for operation in (intake_units.install, intake_units.remove):
            with self.assertRaises(ValueError):
                operation(self.units, self.state)
            self.assertEqual(timer.read_text(), "foreign")
            self.assertTrue(service.exists())
        timer.unlink()
        intake_units.install(self.units, self.state)
        intake_units.remove(self.units, self.state)
        self.assertFalse(list(self.units.iterdir()))
        self.assertEqual(inode, self.ledger.stat().st_ino)
        self.ledger.unlink()
        with self.assertRaises(FileNotFoundError):
            intake_units.install(self.units, self.state)
        self.assertFalse(self.ledger.exists())

    def test_reject_enablement_lost_state_and_invalid_ledger(self):
        from factory.runtime import intake_units
        wants = self.units / "timers.target.wants"
        self.units.mkdir(mode=0o700)
        wants.mkdir(mode=0o700)
        link = wants / "getzilla-factory-intake.timer"
        link.symlink_to(self.units / link.name)
        with self.assertRaises(ValueError):
            intake_units.install(self.units, self.state)
        self.assertFalse(self.state.exists())
        link.unlink()
        intake_units.install(self.units, self.state)
        self.state.rename(self.root / "backup")
        with self.assertRaises(ValueError):
            intake_units.install(self.units, self.state)
        self.assertFalse(self.state.exists())
        self.state.mkdir(mode=0o700)
        self.ledger.touch(mode=0o600)
        with self.assertRaises(ValueError), runner.scan_lock(self.ledger):
            self.fail("empty ledger")

    def test_missing_ledger_or_overlap_refuses_before_poll(self):
        from factory.runtime import intake_units
        intake_units.install(self.units, self.state)
        with patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger)), patch.object(runner, "main") as main:
            with runner.scan_lock(self.ledger):
                with self.assertRaises(BlockingIOError), runner.scan_lock(self.ledger):
                    self.fail("overlapping scan")
            self.ledger.unlink()
            self.assertEqual(runner.scheduled(), 2)
            main.assert_not_called()

    def test_cli_executes_only_scheduled_mode(self):
        with patch.object(runner, "scheduled", return_value=7) as schedule:
            self.assertEqual(runner.cli(["--scheduled"]), 7)
            schedule.assert_called_once_with(check=False)
            self.assertEqual(runner.cli(["--check"]), 7)
            schedule.assert_called_with(check=True)
            self.assertEqual(runner.cli(["--unknown"]), 2)
            self.assertEqual(schedule.call_count, 2)

    def test_checkout_owner_is_independent(self):
        checkout = Mock()
        with patch.dict(os.environ, FACTORY_INTAKE_OWNER_UID="1000"), patch.object(os, "geteuid", return_value=994):
            checkout.stat.return_value.st_uid = 1000
            self.assertEqual(runner.checkout_owner(checkout), 1000)
            for uid in (0, 994, 1001):
                checkout.stat.return_value.st_uid = uid
                with self.assertRaises(ValueError):
                    runner.checkout_owner(checkout)
                if uid in (0, 994):
                    with patch.dict(os.environ, FACTORY_INTAKE_OWNER_UID=str(uid)), self.assertRaises(ValueError):
                        runner.checkout_owner(checkout)

    def test_only_read_only_checkout_for_current_release_can_run(self):
        from factory.runtime import intake_units
        intake_units.install(self.units, self.state)
        base = "b" * 40
        release = self.root / "releases" / base
        release.mkdir(parents=True)
        stamp = release / "RELEASE_SHA"
        stamp.write_text(base)
        (self.root / "current").symlink_to(release)
        checkout = self.root / "intake" / base
        checkout.mkdir(parents=True)
        with (patch.object(runner, "RELEASE_ROOT", self.root),
              patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger), FACTORY_PACKET_BASE=base,
                         FACTORY_INTAKE_OWNER_UID=str(os.geteuid() + 1), clear=True),
              patch.object(runner, "checkout_owner", return_value=os.geteuid() + 1, create=True),
              patch("getzilla.governance.load_governance"), patch("getzilla.governance.governance_digests",
                  return_value={"governance_digest": "a" * 64}),
              patch.object(runner, "main", return_value=0) as main, patch.object(os, "statvfs") as vfs):
            vfs.return_value.f_flag = 0
            self.assertEqual(runner.scheduled(), 2)
            main.assert_not_called()
            vfs.return_value.f_flag = os.ST_RDONLY
            stamp.write_text("a" * 40)
            self.assertEqual(runner.scheduled(), 2)
            main.assert_not_called()
            stamp.write_text(base)
            with patch.object(runner, "schedule_guard") as guard, \
                    patch("getzilla_factory.github_intake_context._checkout") as verify:
                self.assertEqual(runner.scheduled(check=True), 0)
                verify.assert_called_once_with(checkout, base, int(os.environ["FACTORY_INTAKE_OWNER_UID"]), runner.read_git)
                guard.assert_called_once_with("a" * 64)
                main.assert_not_called()
            self.assertEqual(runner.scheduled(), 0)
            source = main.call_args.kwargs["source"]
            self.assertEqual(source.root, checkout)
            main.assert_called_once_with(scheduled=True, policy="a" * 64, source=source)
            with patch.dict(os.environ, FACTORY_SEMANTIC_VALIDATOR_DATABASE_URL="unused"):
                self.assertEqual(runner.scheduled(), 2)
            from contextlib import closing
            import sqlite3
            from getzilla_factory import packet_scope
            with closing(sqlite3.connect(self.ledger)) as db, db:
                db.execute("INSERT INTO issue_admission VALUES (?,?,?,?,?,?)",
                           ("dimkox/getzilla", 857, 38921588843, "2026-12-10T17:43:20Z", packet_scope.SOURCE, "{}"))
            with patch.object(runner, "schedule_guard"), patch("getzilla_factory.github_intake_context._checkout"):
                self.assertEqual(runner.scheduled(check=True), 2)
            self.assertEqual(main.call_count, 1)

    def test_packet_worker_reports_running_release_to_its_manager(self):
        from getzilla_factory import worker, packet_client, packet_scope
        import socket
        import uuid
        process = Mock()
        process.worker.selection.provider.adapter_id = packet_client.CLIENT
        process.worker.service.store.workflow_boundary = packet_scope.PacketBoundary(lambda _: None)
        address = "factory-test-" + uuid.uuid4().hex
        release = self.root / ("a" * 40)
        release.mkdir()
        stamp = release / "RELEASE_SHA"
        stamp.write_text("a" * 40)
        with (socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver,
              patch.object(worker, "_RELEASES", self.root, create=True),
              patch.object(worker, "_WORKER_PATH", release / "venv/lib/getzilla_factory/worker.py", create=True),
              patch.dict(os.environ, FACTORY_PACKET_BASE="a" * 40, INVOCATION_ID="b" * 32,
                         NOTIFY_SOCKET="@" + address)):
            receiver.settimeout(1)
            receiver.bind("\0" + address)
            with patch.dict(os.environ, FACTORY_PACKET_BASE="invalid"), self.assertRaises(worker.WorkerCompositionError):
                worker.run_worker_foreground(process)
            with patch.object(worker, "_WORKER_PATH", self.root / "other/venv/worker.py"), \
                    self.assertRaises(worker.WorkerCompositionError):
                worker.run_worker_foreground(process)
            stamp.write_text("d" * 40)
            with self.assertRaises(worker.WorkerCompositionError):
                worker.run_worker_foreground(process)
            stamp.write_text("a" * 40)
            process.run.assert_not_called()
            worker.run_worker_foreground(process)
            expected = "STATUS=Factory packet 857 " + "a" * 40 + " " + "b" * 32
            self.assertEqual(receiver.recv(512), expected.encode())

    def test_guard_rechecks_worker_and_registered_exception(self):
        self.enterContext(patch.dict(os.environ, FACTORY_PACKET_BASE="a" * 40))
        info = {"ActiveState": "active", "SubState": "running", "MainPID": "130",
                "StatusText": "Factory packet 857 " + "a" * 40 + " " + "a" * 32, "NeedDaemonReload": "no",
                "ExecMainStartTimestampMonotonic": "1000000", "InvocationID": "a" * 32,
                "DropInPaths": "/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf"}
        cursor = Mock()
        cursor.fetchall.return_value = [(True,)]
        @contextmanager
        def db(**kwargs):
            self.assertTrue(kwargs["consistent_read"])
            yield cursor

        with patch.object(runner, "worker_properties", return_value=info), \
                patch.object(runner, "lab_transaction", db), patch("time.monotonic", return_value=602):
            self.assertEqual(runner.schedule_guard("b" * 64), ("130", "a" * 32, 1000000))
            sql, params = cursor.execute.call_args.args
            self.assertIn("revoked_at IS NULL", sql)
            self.assertIn("expires_at>clock_timestamp()", sql)
            self.assertIn("factory_lab", sql)
            self.assertIn("b" * 64, params)
            import sqlite3
            from contextlib import closing
            with closing(sqlite3.connect(":memory:")) as db:
                db.execute("ATTACH ':memory:' AS factory")
                db.create_function("current_database", 0, lambda: "factory_lab")
                db.create_function("clock_timestamp", 0, lambda: 10)
                db.execute("""CREATE TABLE factory.m0_bootstrap_exceptions(
                             exception_id,issuer,scope,action,repository_id,revoked_at,expires_at,policy_digest)""")
                db.execute("""INSERT INTO factory.m0_bootstrap_exceptions VALUES(
                           'claw-lab-dev','Dimkox','Dimkox/Getzilla:claw-lab','task:intake','Dimkox/Getzilla',
                           NULL,20,?)""", (params[1],))
                query = sql.replace("%s", "?")
                self.assertEqual(db.execute(query, (20, params[1])).fetchall(), [(1,)])
                self.assertEqual(db.execute(query, (20, "c" * 64)).fetchall(), [])
                db.execute("UPDATE factory.m0_bootstrap_exceptions SET expires_at=21")
                self.assertEqual(db.execute(query, (20, params[1])).fetchall(), [])
            cursor.fetchall.return_value = []
            with self.assertRaises(ValueError):
                runner.schedule_guard("b" * 64)
            cursor.fetchall.return_value = [(True,)]
            for name, value in (("MainPID", "0"), ("SubState", "auto-restart"), ("DropInPaths", ""),
                                ("ActiveState", "failed"), ("ExecMainStartTimestampMonotonic", "2000000"),
                                ("StatusText", ""), ("NeedDaemonReload", "yes"), ("InvocationID", "b" * 32)):
                with patch.dict(info, {name: value}), self.assertRaises(ValueError):
                    runner.schedule_guard("b" * 64)
