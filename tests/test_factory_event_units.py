"""Event units of the Factory cycle: paths start the intake, the export and the publisher, the timers
are the bounded fallback, and every consumer refuses while a continuation holds the cycle."""

from pathlib import Path
import tempfile
import time
import unittest
from contextlib import nullcontext
from unittest.mock import Mock, patch

from getzilla_factory import continuation
from scripts import getzilla_factory_intake as runner, getzilla_factory_publish as export, gz_publish as publish

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "factory" / "runtime"
# Stages in which a finished result may still leave the stand (continuation.PUBLICATION_OPEN_STAGES).
OPEN_FOR_PUBLICATION = ("qualify", "quiesce")
HELD_FOR_PUBLICATION = ("intake_off", "release", "rebind", "restart", "resume", "blocked")


def read(name):
    return (RUNTIME / (name + ".in")).read_text(encoding="utf-8")


class EventUnitTests(unittest.TestCase):
    def test_the_selector_path_starts_the_intake_and_the_hourly_timer_is_unchanged(self):
        unit = read("getzilla-factory-intake.path")
        for line in ("PathModified=/etc/systemd/system/getzilla-packet.conf\n", "Unit=getzilla-factory-intake.service\n",
                     "WantedBy=multi-user.target\n"):
            self.assertIn(line, unit)
        timer = read("getzilla-factory-intake.timer")
        for line in ("OnActiveSec=1h\n", "OnUnitInactiveSec=1h\n", "Unit=getzilla-factory-intake.service\n"):
            self.assertIn(line, timer)

    def test_the_result_reference_path_starts_the_export_with_a_sixty_second_fallback(self):
        unit = read("getzilla-factory-publish-export.path")
        for line in ("PathModified=/var/lib/getzilla-factory/repo/.git/refs/getzilla-factory/results\n",
                     "DirectoryMode=recursive\n", "Unit=getzilla-factory-publish-export.service\n"):
            self.assertIn(line, unit)
        timer = read("getzilla-factory-publish-export.timer")
        for line in ("OnActiveSec=60s\n", "OnUnitInactiveSec=60s\n", "AccuracySec=5s\n",
                     "Unit=getzilla-factory-publish-export.service\n"):
            self.assertIn(line, timer)

    def test_the_outbox_path_starts_the_publisher_with_a_sixty_second_fallback(self):
        unit = read("gz-publish.path")
        for line in ("PathModified=/var/lib/getzilla-factory-publish-linux-only/outbox\n", "Unit=gz-publish.service\n",
                     "WantedBy=timers.target\n"):
            self.assertIn(line, unit)
        timer = read("gz-publish.timer")
        for line in ("OnActiveSec=60s\n", "OnUnitInactiveSec=60s\n", "AccuracySec=5s\n", "Unit=gz-publish.service\n"):
            self.assertIn(line, timer)


class ContinuationHoldTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.document = Path(directory.name) / "continuation.json"
        patcher = patch.object(continuation, "STATE_PATH", self.document)
        patcher.start()
        self.addCleanup(patcher.stop)

    def hold(self, stage):
        continuation.write_state(self.document, dict(
            schema_version=1, stage=stage, target="e" * 40, previous="a" * 40, previous_issue=7, issue=None,
            attempt=1, since=0, reason="release_failed" if stage == "blocked" else None), now=int(time.time()))

    def test_the_selector_and_the_exporter_refuse_while_the_continuation_holds(self):
        self.hold("release")
        with patch.object(runner, "lab_transaction", side_effect=AssertionError("database read during a hold")):
            self.assertEqual(export.main(["select"]), 1)
            self.assertEqual(export.main(["export"]), 1)

    def test_the_publisher_refuses_before_any_remote_read(self):
        self.hold("restart")
        with patch.object(publish, "publish") as remote, patch.object(publish, "Operator") as operator:
            self.assertEqual(publish.main(), 1)
        remote.assert_not_called()
        operator.assert_not_called()

    def test_without_a_document_everything_runs_as_before(self):
        self.assertFalse(self.document.exists())
        with (patch.object(export.packet_scope, "read_admissions", return_value=()),
              patch.object(export, "READY", self.document.with_name("ready.json")),
              patch.object(runner, "lab_transaction", return_value=nullcontext(Mock()))):
            self.assertEqual(export.main(["select"]), 0)
        with patch.object(publish, "publish") as remote, patch.object(publish, "Operator"):
            self.assertEqual(publish.main(), 0)
        remote.assert_called_once()

    def test_publication_runs_while_the_base_is_qualified_or_the_stand_waits_for_its_work(self):
        # A result that is ready must still leave the stand during qualify and quiesce: the
        # coordinator itself starts one export and one publication there before it stops anything.
        for stage in OPEN_FOR_PUBLICATION:
            with self.subTest(stage=stage):
                self.hold(stage)
                with (patch.object(export.packet_scope, "read_admissions", return_value=()),
                      patch.object(export, "READY", self.document.with_name("ready.json")),
                      patch.object(runner, "lab_transaction", return_value=nullcontext(Mock()))):
                    self.assertEqual(export.main(["select"]), 0)
                with patch.object(publish, "publish") as remote, patch.object(publish, "Operator"):
                    self.assertEqual(publish.main(), 0)
                remote.assert_called_once()
                # The intake holds in every stage other than idle
                # (factory/tests/test_intake_stability.py runs the scheduled scan against this stage).
                self.assertEqual(continuation.hold(continuation.STATE_PATH), "continuation_" + stage)

    def test_publication_is_held_from_intake_off_on(self):
        for stage in HELD_FOR_PUBLICATION:
            with self.subTest(stage=stage):
                self.hold(stage)
                with patch.object(runner, "lab_transaction", side_effect=AssertionError("database read during a hold")):
                    self.assertEqual(export.main(["select"]), 1)
                with patch.object(publish, "publish") as remote, patch.object(publish, "Operator") as operator:
                    self.assertEqual(publish.main(), 1)
                remote.assert_not_called()
                operator.assert_not_called()


if __name__ == "__main__":
    unittest.main()
