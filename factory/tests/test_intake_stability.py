"""The intake guard: a worker younger than the fixed age is admitted after the same process passed
every check in three observations five seconds apart; every identity check stays."""

from contextlib import contextmanager, redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from getzilla_factory import continuation
from scripts import getzilla_factory_intake as runner

POLICY = "b" * 64
BASE = "a" * 40
BRANCH = "l5/linux-only-20261225"
STATUS = "Factory packet v2 " + BASE + " " + "c" * 32 + " " + BRANCH + " issue=7"


def facts(**changes):
    base = {"ActiveState": "active", "SubState": "running", "MainPID": "130", "StatusText": STATUS,
            "NeedDaemonReload": "no", "ExecMainStartTimestampMonotonic": "1000000", "InvocationID": "c" * 32,
            "DropInPaths": "/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf",
            "NRestarts": "0"}
    base.update(changes)
    return base


def authority(answer=(True,)):
    """A lab transaction that answers one row; the guard sees the cursor only."""
    @contextmanager
    def transaction(**options):
        cursor = Mock()
        cursor.fetchall.return_value = [answer]
        yield cursor
    return transaction


@unittest.skipUnless(sys.platform == "linux", "the worker status comes from the system manager")
class StabilityGuardTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.proof = Path(directory.name) / "worker-stability.json"
        environment = patch.dict(os.environ, {"FACTORY_PACKET_BASE": BASE, "FACTORY_PACKET_BASE_REF": BRANCH,
                                              "FACTORY_LINUX_ONLY_ISSUE": "7", "STATE_DIRECTORY": directory.name},
                                 clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        transaction = patch.object(runner, "lab_transaction", authority())
        transaction.start()
        self.addCleanup(transaction.stop)
        self.sleeps = []
        self.now = 602.0
        properties = patch.object(runner, "worker_properties", side_effect=lambda: facts())
        self.read = properties.start()
        self.addCleanup(properties.stop)

    def guard(self, *, wait=False, now=602.0):
        self.now = float(now)
        monotonic = patch("time.monotonic", side_effect=lambda: self.now)
        monotonic.start()
        self.addCleanup(monotonic.stop)

        def sleep(seconds):
            self.sleeps.append(seconds)
            self.now += seconds

        return runner.schedule_guard(POLICY, wait=wait, sleep=sleep)

    def test_an_old_worker_is_admitted_at_once_and_leaves_no_proof(self):
        self.read.side_effect = lambda: facts(NRestarts="3")
        self.assertEqual(self.guard(), ("130", "c" * 32, 1000000))
        self.assertEqual((self.sleeps, self.read.call_count, self.proof.exists()), ([], 1, False))

    def test_a_young_worker_needs_three_observations_of_one_process(self):
        self.read.side_effect = [facts(), facts(), facts()]
        self.assertEqual(self.guard(now=10), ("130", "c" * 32, 1000000))
        self.assertEqual(self.sleeps, [5, 5])
        proof = json.loads(self.proof.read_bytes())
        self.assertEqual((proof["process"], proof["monotonic"]), (["130", "c" * 32, "0"], 20))
        self.assertEqual(self.proof.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.proof.parent.glob(".worker*")), [])

    def test_a_changed_process_or_identity_between_the_observations_is_refused(self):
        for change in ({"MainPID": "131"}, {"InvocationID": "d" * 32}, {"NRestarts": "1"},
                       {"StatusText": STATUS.replace(BASE, "e" * 40)}, {"StatusText": STATUS.replace("issue=7", "issue=8")},
                       {"ActiveState": "activating"}, {"DropInPaths": ""}):
            with self.subTest(change=change):
                self.read.side_effect = [facts(), facts(**change), facts()]
                with self.assertRaisesRegex(ValueError, "stable packet worker required"):
                    self.guard(now=10)
                self.assertFalse(self.proof.exists())

    def test_a_young_worker_after_an_automatic_restart_is_refused_at_once(self):
        self.read.side_effect = lambda: facts(NRestarts="1")
        with self.assertRaisesRegex(ValueError, "stable packet worker required"):
            self.guard(now=10)
        self.assertEqual((self.sleeps, self.read.call_count), ([], 1))

    def test_every_identity_check_still_refuses_an_old_worker(self):
        for name, value in (("MainPID", "0"), ("SubState", "auto-restart"), ("DropInPaths", ""), ("ActiveState", "failed"),
                            ("StatusText", ""), ("NeedDaemonReload", "yes"), ("InvocationID", "c" * 31),
                            ("ExecMainStartTimestampMonotonic", "x")):
            with self.subTest(name=name):
                self.read.side_effect = lambda: facts(**{name: value})
                with self.assertRaisesRegex(ValueError, "stable packet worker required"):
                    self.guard()
        self.read.side_effect = lambda: facts()
        with patch.object(runner, "lab_transaction", authority((False,))):
            with self.assertRaisesRegex(ValueError, "current lab authority required"):
                self.guard()

    def test_a_proof_admits_the_same_process_at_once_and_expires(self):
        self.read.side_effect = lambda: facts()
        for age, sleeps in ((30, []), (121, [5, 5])):
            with self.subTest(age=age):
                self.proof.write_bytes(json.dumps({"process": ["130", "c" * 32, "0"], "monotonic": 100}).encode())
                self.sleeps.clear()
                self.assertEqual(self.guard(now=100 + age), ("130", "c" * 32, 1000000))
                self.assertEqual(self.sleeps, sleeps)
        for damaged in (json.dumps({"process": ["131", "c" * 32, "0"], "monotonic": 100}).encode(), b"{", b"[]",
                        b'{"process": ["130", "c" * 32, "0"]}',
                        b'{"process": ["130", "c" * 32, "0"], "monotonic": "x"}',
                        b'{"process": ["130", "c" * 32, "0"], "monotonic": 100, "extra": 1}'):
            with self.subTest(damaged=damaged):
                self.proof.write_bytes(damaged)
                self.sleeps.clear()
                self.guard(now=130)
                self.assertEqual(self.sleeps, [5, 5])

    def test_without_a_state_directory_the_proof_is_skipped(self):
        del os.environ["STATE_DIRECTORY"]
        self.read.side_effect = [facts(), facts(), facts()]
        self.assertEqual(self.guard(now=10), ("130", "c" * 32, 1000000))
        self.assertEqual(self.sleeps, [5, 5])

    def test_check_waits_for_the_identity_within_its_bound(self):
        self.read.side_effect = [facts(ActiveState="activating"), facts(StatusText=""), facts(), facts(), facts()]
        self.assertEqual(self.guard(wait=True, now=10), ("130", "c" * 32, 1000000))
        self.assertEqual(self.sleeps, [5, 5, 5, 5])
        self.sleeps.clear()
        self.read.reset_mock()
        self.read.side_effect = lambda: facts(ActiveState="activating")
        with self.assertRaisesRegex(ValueError, "stable packet worker required"):
            self.guard(wait=True, now=10)
        self.assertEqual((self.sleeps, self.read.call_count), ([5] * 24, 25))

    def test_the_scheduled_scan_refuses_while_a_continuation_holds(self):
        continuation.write_state(self.proof.with_name("continuation.json"), dict(
            schema_version=1, stage="quiesce", target="e" * 40, previous=BASE, previous_issue=7, issue=None,
            attempt=1, since=0, reason=None), now=int(self.now))
        output = io.StringIO()
        with (patch.object(continuation, "STATE_PATH", self.proof.with_name("continuation.json")),
              redirect_stdout(output), patch.object(runner, "schedule_guard") as guard):
            self.assertEqual(runner.scheduled(check=True), 2)
            self.assertEqual(runner.scheduled(), 2)
        guard.assert_not_called()
        self.read.assert_not_called()
        self.assertEqual([json.loads(line) for line in output.getvalue().splitlines()],
                         [{"error": "intake_schedule_unavailable", "stage": "continuation_hold"}] * 2)


if __name__ == "__main__":
    unittest.main()
