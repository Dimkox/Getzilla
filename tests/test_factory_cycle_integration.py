"""The Factory cycle end to end on fakes: merge detected -> qualification -> quiescent drain -> release ->
rebind -> restart -> resume, with the real contract document, the real intake guard and the real
publication consumers reading that document.

Every command goes through FakeCommands (no systemctl, sudo, gh, network or stand); the state
document and the journal are the real ones in a temporary directory.
"""
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if sys.platform == "linux":
    # The cycle runs on Linux; the nightly Windows discovery imports every root test module
    # without the Factory dependencies.
    sys.path.insert(0, str(ROOT / "factory" / "src"))

    from getzilla_factory import packet_scope
    from scripts import getzilla_factory_intake as runner, getzilla_factory_publish as export, gz_publish as publish
    from scripts import gz_continue as coordinator

    NS = coordinator.NSENTER
    from tests.test_gz_continue import BODY, EXPORT_START, INTAKE_START, INVOCATION, ISSUE_LIST, NOW, PUBLISH_START, REF, REPO, TIP, PREVIOUS, STAND_INVENTORY, StepCase, labelled, pages
else:
    # The nightly Windows discovery imports the module: the cycle itself runs on Linux only.
    StepCase = unittest.TestCase

NEXT = 1400
OLD_UNPROJECTING = 831
POLICY = "b" * 64
SELECTOR = "/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf"


def rest_item(number, body):
    return {"number": number, "title": "Factory: packet " + str(number), "body": body, "state": "open",
            "user": {"login": "Dimkox", "id": 4_751_099}, "labels": [{"name": "factory"}],
            "updated_at": "2026-12-30T12:00:00Z"}


@unittest.skipUnless(sys.platform == "linux", "The Factory cycle runs on Linux")
class CycleTests(StepCase):
    # StepCase already replaces the connection factory of the contract by an in-memory store.

    def publishable(self):
        """export select and the publisher with their I/O faked: (export exit, publisher exit, publisher calls)."""
        with (patch.object(export.packet_scope, "read_admissions", return_value=()),
              patch.object(export, "READY", self.document.with_name("ready.json")),
              patch.object(runner, "lab_transaction", return_value=nullcontext(Mock()))):
            selected = export.main(["select"])
        with patch.object(publish, "publish") as remote, patch.object(publish, "Operator"):
            code = publish.main()
        return selected, code, remote.call_count

    @property
    def document(self):
        return self.root / "continuation.json"

    def assert_cycle(self, *, intake, publication):
        """The intake hold and the publication hold of the real document, and the consumers' answer."""
        self.assertEqual(self.memory.hold(self.now), intake)
        self.assertEqual(self.memory.hold(self.now, kind="publication"), publication)
        if publication is None:
            self.assertEqual(self.publishable(), (0, 0, 1))
        else:
            with patch.object(runner, "lab_transaction", side_effect=AssertionError("database read during a hold")):
                self.assertEqual(self.publishable(), (1, 1, 0))

    def open_issues(self):
        """The open labelled issues as the REST API returns them, and the issues that have a task."""
        # The label history of the candidates (an owner-applied factory label) is read by a GitHub
        # call of its own; the cycle test answers it as the intake would accept it.
        patcher = patch.object(coordinator, "_owner_labelled", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.commands.answer(ISSUE_LIST, stdout=json.dumps([
            rest_item(OLD_UNPROJECTING, BODY.split("## GREEN")[0]), rest_item(1331, BODY), rest_item(NEXT, BODY)]))
        self.commands.answer([*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                              "-d", "factory_lab", "-At", "-c", coordinator.SOURCE_QUERY],
                             stdout=f"dimkox/getzilla/refs/heads/{REF}/issues/1331\n")

    def test_1_merge_detected_to_the_next_intake_without_an_operator(self):
        # The stand runs PREVIOUS bound to #1331 (worked, so it has a task); the base moved to TIP;
        # #1400 is labelled and projects, #831 is labelled but does not project (real intake rule).
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.open_issues()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "ok", "base_moved"))
        self.assertEqual((self.state()["target"], self.state()["previous"], self.state()["previous_issue"]),
                         (TIP, PREVIOUS, 100))
        self.assert_cycle(intake="continuation_qualify", publication=None)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(status="in_progress")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "wait", "ci_running"))
        self.assertEqual(self.commands.count(EXPORT_START), 0)
        # The push run of the tip is green and its security evidence says pass for the tip (the
        # checker is the one the workflow's rule selected).
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.evidence()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "qualified"))
        self.assert_cycle(intake="continuation_quiesce", publication=None)
        # The real inventory of the stand (99 results wait for a human) is quiescent; one export and
        # one publication carry the last result out before anything is stopped.
        self.tasks(STAND_INVENTORY)
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("quiesce", "publish_once", "ok", "publish_once"))
        self.assertEqual((self.commands.count(EXPORT_START), self.commands.count(PUBLISH_START)), (1, 1))
        self.assertTrue(all("stop" not in call and "disable" not in call for call in self.commands.calls))
        self.assert_cycle(intake="continuation_quiesce", publication=None)
        self.tasks(STAND_INVENTORY)
        self.inactive_units()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("intake_off", "ok", "quiesced"))
        self.assert_cycle(intake="continuation_intake_off", publication="continuation_intake_off")
        script = f"/opt/getzilla-factory/releases/{PREVIOUS}/repository/factory/runtime/gf_deploy.sh"
        self.assertEqual(self.commands.count([*NS, "bash", script, "intake-off", PREVIOUS]), 0)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("release", "ok", "intake_off"))
        self.assertEqual(self.commands.count([*NS, "bash", script, "intake-off", PREVIOUS]), 1)
        self.assert_cycle(intake="continuation_release", publication="continuation_release")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("rebind", "ok", "released"))
        for stage in ("release", "clone", "units"):
            self.assertEqual([call[12:14] for call in self.deploy_calls(stage)], [[stage, TIP]])
        # release switched current to the tip; the next issue gets a fresh label, then the packet
        # worker and the intake units of the tip are bound to it.
        self.installed(TIP)
        self.open_issues()
        self.commands.answer(["gh", "issue", "view", str(NEXT), "-R", REPO],
                             stdout=json.dumps({"updatedAt": "2026-12-30T12:00:00Z"}))
        events = ["gh", "api", f"repos/{REPO}/issues/{NEXT}/events?per_page=100"]
        self.commands.answer(events, stdout=pages(labelled(1, "2026-12-30T11:00:00Z")), once=True)
        self.commands.answer(events, stdout=pages(labelled(2, "2026-12-30T12:00:00Z")))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("restart", "ok", "rebound"))
        self.assertEqual(self.sleeps, [3, 3])
        self.assertEqual([call[12:16] for call in self.deploy_calls("packet-worker")], [["packet-worker", TIP, REF, str(NEXT)]])
        self.assertEqual([call[12:14] for call in self.deploy_calls("intake")], [["intake", TIP]])
        self.assert_cycle(intake="continuation_restart", publication="continuation_restart")
        # The bind moved the selector to the new issue; the restart and resume stages must see it.
        self.selector_issue(NEXT)
        # The worker answers with the status text of the new selector: the verified facts.
        text = packet_scope.worker_status(TIP, INVOCATION, base_ref=REF, issue_number=NEXT)
        self.worker(text=text)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("resume", "ok", "restarted"))
        self.assertEqual([call[12] for call in self.deploy_calls("restart")], ["restart"])
        self.assert_cycle(intake="continuation_resume", publication="continuation_resume")
        seen = []
        self.commands.on(INTAKE_START, lambda argv: seen.append(self.memory.hold(self.now)))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "ok", "resumed"))
        self.assertEqual(seen, [])
        self.assert_cycle(intake=None, publication=None)
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        receipt = self.journal()[-2]
        self.assertEqual((receipt["action"], receipt["issue"], receipt["duration"]), ("resume", NEXT, self.now - NOW))
        # The bound issue has no task: the next step starts the intake from idle (the intake refuses
        # a held cycle) and verifies that the issue got one.
        self.commands.on(INTAKE_START, lambda argv: self.bound(1331, NEXT))
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("idle", "intake", "ok", "intake_started"))
        self.assertEqual(seen, [None])
        self.assertEqual(self.commands.count(INTAKE_START), 1)
        self.assertEqual(self.journal()[-1]["reason_code"], "intake_started")
        # The intake guard admits the worker the coordinator verified: young, but the same process
        # three observations five seconds apart without one automatic restart.
        guard_facts = {"ActiveState": "active", "SubState": "running", "MainPID": "130", "StatusText": text,
                       "NeedDaemonReload": "no", "ExecMainStartTimestampMonotonic": "1000000",
                       "InvocationID": INVOCATION, "DropInPaths": SELECTOR, "NRestarts": "0"}
        clock = [10.0]
        guard_sleeps = []

        def guard_sleep(seconds):
            guard_sleeps.append(seconds)
            clock[0] += seconds

        @contextmanager
        def authority(**options):
            cursor = Mock()
            cursor.fetchall.return_value = [(True,)]
            yield cursor

        with tempfile.TemporaryDirectory() as directory, patch.dict(
                os.environ, {"FACTORY_PACKET_BASE": TIP, "FACTORY_PACKET_BASE_REF": REF,
                             "FACTORY_LINUX_ONLY_ISSUE": str(NEXT), "STATE_DIRECTORY": directory}, clear=True), \
                patch.object(runner, "lab_transaction", authority), \
                patch.object(runner, "worker_properties", side_effect=lambda: guard_facts) as read, \
                patch("time.monotonic", side_effect=lambda: clock[0]):
            admitted = runner.schedule_guard(POLICY, sleep=guard_sleep)
            self.assertEqual(admitted, ("130", INVOCATION, 1000000))
            self.assertEqual((guard_sleeps, read.call_count), ([5, 5], 3))
            self.assertTrue((Path(directory) / "worker-stability.json").exists())

    def test_2_active_work_and_an_unpublished_result_hold_the_stand(self):
        self.active("quiesce", reason="qualified")
        self.tasks("implementing|1\nready_for_human|99\n")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "tasks_active"))
        self.assertTrue(all("start" not in call and "stop" not in call and "disable" not in call
                            for call in self.commands.calls))
        self.assert_cycle(intake="continuation_quiesce", publication=None)
        self.fresh()
        self.tasks(STAND_INVENTORY)
        result = self.step()
        self.assertEqual(result.reason, "publish_once")
        (self.paths.outbox / "1400").mkdir()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "publication_pending"))
        self.assertEqual(self.commands.count(PUBLISH_START), 1)
        self.assertTrue(all("stop" not in call and "disable" not in call for call in self.commands.calls))
        self.assert_cycle(intake="continuation_quiesce", publication=None)

    def test_3_nothing_moves_while_the_stand_is_between_intake_off_and_resume(self):
        for stage in ("intake_off", "release", "rebind", "restart", "resume"):
            with self.subTest(stage=stage):
                self.active(stage, issue=NEXT, reason="rebound")
                self.assert_cycle(intake="continuation_" + stage, publication="continuation_" + stage)




if __name__ == "__main__":
    unittest.main()
