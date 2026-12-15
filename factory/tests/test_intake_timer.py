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
                     "ReadOnlyPaths=/opt/getzilla-factory", "-IB", "--scheduled"):
            self.assertIn(part, service.read_text())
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
              patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger), FACTORY_PACKET_BASE=base),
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
            self.assertEqual(runner.scheduled(), 0)
            main.assert_called_once_with(scheduled=True, policy="a" * 64)

    def test_guard_rechecks_worker_and_registered_exception(self):
        info = {"ActiveState": "active", "SubState": "running", "MainPID": "130",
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
            runner.schedule_guard("b" * 40)
            sql, params = cursor.execute.call_args.args
            self.assertIn("revoked_at IS NULL", sql)
            self.assertIn("expires_at>clock_timestamp()", sql)
            self.assertIn("factory_lab", sql)
            self.assertIn("b" * 40, params)
            cursor.fetchall.return_value = []
            with self.assertRaises(ValueError):
                runner.schedule_guard("b" * 40)
            cursor.fetchall.return_value = [(True,)]
            for name, value in (("MainPID", "0"), ("SubState", "auto-restart"), ("DropInPaths", ""),
                                ("ActiveState", "failed"), ("ExecMainStartTimestampMonotonic", "2000000")):
                with patch.dict(info, {name: value}), self.assertRaises(ValueError):
                    runner.schedule_guard("b" * 40)
