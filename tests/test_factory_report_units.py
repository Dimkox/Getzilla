"""Repository-only checks for the Factory report service and timer."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "factory" / "src"))
from getzilla_factory import task_report as report


class FactoryTaskReportUnitTests(unittest.TestCase):
    def test_report_state_directory_is_distinct_from_publication(self):
        root = ROOT / "factory" / "runtime"

        def state_directory(unit):
            config = (root / f"getzilla-factory-{unit}.service.in").read_text(encoding="utf-8")
            return next(line.partition("=")[2] for line in config.splitlines()
                        if line.startswith("StateDirectory="))

        report_dir = state_directory("report")
        self.assertNotIn(report_dir, {state_directory("publish-export"),
                                      state_directory("publish-select")})
        self.assertEqual(report_dir, "getzilla-factory-report")
        self.assertEqual(report.REPORT, Path("/var/lib") / report_dir / "report.json")

    def test_timer_and_service_keep_reads_local(self):
        root = ROOT / "factory" / "runtime"
        service = (root / "getzilla-factory-report.service.in").read_text(encoding="utf-8")
        timer = (root / "getzilla-factory-report.timer.in").read_text(encoding="utf-8")
        for value in ("Type=oneshot", "User=getzilla-factory", "IPAddressDeny=any",
                      "IPAddressAllow=localhost", "StateDirectoryMode=0755", "ProtectSystem=strict"):
            self.assertIn(value + "\n", service)
        self.assertIn("OnCalendar=*:0/5\n", timer)
        self.assertIn("Unit=getzilla-factory-report.service\n", timer)
