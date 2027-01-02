"""The scheduled recovery uses the already authorized bounded reconcile API."""

from pathlib import Path
import unittest

RUNTIME = Path(__file__).resolve().parents[1] / "factory" / "runtime"


class FactoryReconcileUnitsTests(unittest.TestCase):
    def test_reconcile_service_uses_only_existing_local_recovery(self):
        path = RUNTIME / "getzilla-factory-reconcile.service.in"
        self.assertTrue(path.is_file(), "missing regular recovery service")
        service = path.read_text(encoding="utf-8").splitlines()
        for line in (
                "Type=oneshot", "User=getzilla-factory", "UMask=0077", "ProtectSystem=strict",
                "ProtectHome=true", "NoNewPrivileges=true", "PrivateTmp=true", "TimeoutStartSec=30s",
                "IPAddressDeny=any", "RestrictAddressFamilies=AF_UNIX",
                "After=getzilla-factory.service", "ConditionPathExists=/run/getzilla-factory/control.sock",
                "ExecCondition=/opt/getzilla-factory/current/venv/bin/python -IB "
                "-m getzilla_factory.readiness /run/getzilla-factory/control.sock"):
            self.assertIn(line, service)
        # A socket file that exists and serves nothing must not start the reconcile.
        self.assertFalse(any("test -S" in x for x in service))
        self.assertEqual([x for x in service if x.startswith("ExecStart=")], [
            "ExecStart=/opt/getzilla-factory/current/venv/bin/python -IB -m getzilla_factory.cli "
            "--socket /run/getzilla-factory/control.sock --token-file "
            "/etc/getzilla-factory/tokens/recovery.token reconcile --limit 100"])
        self.assertFalse(any(x.startswith(("EnvironmentFile=", "Environment=", "Requires=", "Wants=", "ExecStartPre="))
                             for x in service))

    def test_timer_is_bounded_and_non_overlapping(self):
        path = RUNTIME / "getzilla-factory-reconcile.timer.in"
        self.assertTrue(path.is_file(), "missing regular recovery timer")
        timer = path.read_text(encoding="utf-8").splitlines()
        for line in ("OnBootSec=2min", "OnUnitInactiveSec=5min", "Unit=getzilla-factory-reconcile.service",
                     "WantedBy=timers.target"):
            self.assertIn(line, timer)
        self.assertFalse(any(x.startswith("OnCalendar=") for x in timer))
