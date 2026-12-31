"""The continuation coordinator state machine with fake commands, clock and paths.

No test touches systemctl, sudo, gh, the network or the real stand: every command goes through
the injected FakeCommands, the clock and sleep are fakes and every path points into a temporary
directory. RED first on the base commit, then GREEN.
"""
import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "factory" / "src"))

from getzilla_factory import continuation
from scripts import gz_continue as coordinator

REPO = "Dimkox/Getzilla"
REF = "l5/linux-only-20261225"
SOURCE = "/home/pall/projects/getzilla"
NS = ("sudo", "-n", "nsenter", "-t", "1", "-n")
TIP = "a" * 40
PREVIOUS = "b" * 40
OTHER = "d" * 40
INVOCATION = "f" * 32
NOW = 1_767_100_000
DISTINCT_SQL = "SELECT DISTINCT source_id FROM factory.tasks WHERE source_type='github_issue_projection'"
GROUP_SQL = "SELECT state, count(*) FROM factory.tasks GROUP BY state"
PUBLISH_START = ["systemctl", "--user", "start", "gz-publish.service"]
INTAKE_START = [*NS, "systemctl", "start", "getzilla-factory-intake.service"]
TIP_TEXT = f"Factory packet v2 {TIP} {INVOCATION} {REF} issue=101"
PREVIOUS_TEXT = f"Factory packet v2 {PREVIOUS} {INVOCATION} {REF} issue=100"


class FakeCommands:
    """Records every argv and answers from scripted rules; the first matching rule wins."""

    def __init__(self):
        self.calls = []
        self.rules = []
        self.effects = []
        self.default = (0, "")

    def answer(self, prefix, code=0, stdout="", once=False):
        self.rules.append((tuple(prefix), code, stdout, once))

    def on(self, prefix, effect):
        self.effects.append((tuple(prefix), effect))

    def __call__(self, argv, cwd=None, stdout_file=None):
        argv = list(argv)
        self.calls.append(argv)
        for prefix, effect in self.effects:
            if argv[:len(prefix)] == list(prefix):
                effect(argv)
        for rule in self.rules:
            prefix, code, stdout, once = rule
            if argv[:len(prefix)] == list(prefix):
                if once:
                    self.rules.remove(rule)
                return code, stdout
        return self.default

    def count(self, prefix):
        return sum(1 for call in self.calls if call[:len(prefix)] == list(prefix))


class StepCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.paths = coordinator.Paths(
            state=self.root / "state" / "continuation.json",
            journal=self.root / "state" / "journal.jsonl",
            hold=self.root / "hold" / "HOLD",
            toolkit_root=self.root / "cache",
            bootstrap_source=self.root / "bootstrap" / "gf_bootstrap.py",
            selector=self.root / "selector.conf",
            outbox=self.root / "outbox",
            publish_state=self.root / "publish-state")
        self.paths.state.parent.mkdir(parents=True)
        self.paths.hold.parent.mkdir(parents=True)
        self.paths.bootstrap_source.parent.mkdir(parents=True)
        self.paths.bootstrap_source.write_text("# bootstrap\n")
        self.paths.outbox.mkdir()
        self.paths.publish_state.mkdir()
        self.fresh()

    def fresh(self):
        """New commands and clock for the next scenario; documents and paths stay."""
        self.commands = FakeCommands()
        self.now = NOW
        self.sleeps = []
        self.paths.selector.write_text(
            "FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2.json\n"
            "FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\n"
            f"FACTORY_PACKET_BASE={'c' * 40}\n"
            f"FACTORY_PACKET_BASE_REF={REF}\n"
            "FACTORY_LINUX_ONLY_ISSUE=100\n")

    def step(self):
        return coordinator.run_step(self.commands, self.paths, clock=lambda: self.now, sleep=self.sleep)

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def write_doc(self, document):
        continuation.write_state(self.paths.state, document, now=self.now)
        return document

    def active(self, stage, *, target=TIP, previous=PREVIOUS, previous_issue=100, issue=None,
               attempt=1, reason="base_moved", since=None):
        return self.write_doc({"schema_version": 1, "stage": stage, "target": target, "previous": previous,
                               "previous_issue": previous_issue, "issue": issue, "attempt": attempt,
                               "since": self.now if since is None else since, "reason": reason})

    def journal(self):
        if not self.paths.journal.exists():
            return []
        return continuation.read_journal(self.paths.journal)

    def remote_tip(self, tip=TIP):
        self.commands.answer(["git", "-C", SOURCE, "ls-remote"], stdout=f"{tip}\trefs/heads/{REF}\n")

    def installed(self, sha=PREVIOUS):
        self.commands.answer(["readlink", "/opt/getzilla-factory/current"],
                             stdout=f"/opt/getzilla-factory/releases/{sha}\n")

    def issues(self, numbers, bound=(100,)):
        self.commands.answer(["gh", "issue", "list", "-R", REPO],
                             stdout=json.dumps([{"number": n, "updatedAt": "2026-12-30T10:00:00Z"}
                                                for n in numbers]))
        self.commands.answer([*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                              "-d", "factory_lab", "-At", "-c", DISTINCT_SQL],
                             stdout="".join(f"Dimkox/Getzilla/issues/{n}\n" for n in bound))

    def push_run(self, *, status="completed", conclusion="success", attempt=1, tip=TIP, run_id=77):
        self.commands.answer(["gh", "run", "list", "-R", REPO, "--branch", REF],
                             stdout=json.dumps([{"databaseId": run_id, "headSha": tip, "status": status,
                                                 "conclusion": conclusion, "attempt": attempt}]))

    def evidence(self, head=TIP, selected=TIP, status="pass"):
        manifest = {"source": {"head": head}, "checker": {"selected_ref": selected}, "status": status}
        self.commands.on(["gh", "run", "download"], lambda argv:
                         (Path(argv[argv.index("-D") + 1]) / "manifest.json").write_text(json.dumps(manifest)))

    def in_flight(self, count):
        runs = [{"databaseId": 900 + number, "status": "queued"} for number in range(count)]
        self.commands.answer(["gh", "run", "list", "-R", REPO, "--limit", "30"], stdout=json.dumps(runs))

    def pin(self, value, once=False):
        self.commands.answer(["gh", "variable", "get", "GETZILLA_SECURITY_CHECKER_SHA"],
                             stdout=value + "\n", once=once)

    def job_id(self, job="999"):
        self.commands.answer(["gh", "run", "view", "77"], stdout=job + "\n")

    def tasks(self, lines):
        self.commands.answer([*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                              "-d", "factory_lab", "-At", "-c", GROUP_SQL], stdout=lines)

    def worker(self, *, state="active", text=None, restarts="0", once=False, ready_code=0,
               ready='{"status":"ready"}'):
        text = text if text is not None else TIP_TEXT
        self.commands.answer([*NS, "systemctl", "show"],
                             stdout=f"ActiveState={state}\nStatusText={text}\nNRestarts={restarts}\n", once=once)
        self.commands.answer([*NS, "curl"], code=ready_code, stdout=ready, once=once)

    def deploy_prefix(self, sha, stage, *extra):
        toolkit = self.paths.toolkit_root / f"toolkit-{sha}"
        return ("sudo", "-n", "nsenter", "-t", "1", "-n", "env", f"GF_SOURCE={SOURCE}",
                f"GF_CONSTRAINTS={self.paths.toolkit_root / ('constraints-' + sha + '.txt')}",
                f"GF_TOOL_DIR={toolkit / 'factory' / 'runtime'}",
                "bash", str(toolkit / "factory" / "runtime" / "gf_deploy.sh"), stage, *extra)

    def deploy_calls(self, stage):
        return [call for call in self.commands.calls
                if len(call) > 12 and call[10] == "bash" and call[11].endswith("gf_deploy.sh")
                and call[12] == stage]

    def inactive_units(self):
        self.commands.answer([*NS, "systemctl", "is-active"], code=3)
        self.commands.answer(["systemctl", "--user", "is-active"], code=3)

    def issue_101_events(self, first, second=None):
        self.commands.answer(["gh", "issue", "view", "101", "-R", REPO],
                             stdout=json.dumps({"updatedAt": "2026-12-30T12:00:00Z"}))
        events = ["gh", "api", f"repos/{REPO}/issues/101/events?per_page=100"]
        self.commands.answer(events, stdout=json.dumps([{"event": "labeled", "created_at": first}]), once=True)
        if second is not None:
            self.commands.answer(events, stdout=json.dumps([{"event": "labeled", "created_at": second}]))


class IdleTests(StepCase):
    def test_1_idle_up_to_date_does_nothing(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertFalse(self.paths.state.exists())
        self.assertFalse(self.paths.journal.exists())
        self.assertTrue(all("stop" not in call and "disable" not in call for call in self.commands.calls))

    def test_2_idle_newer_tip_enters_qualify_and_hold_stops_it(self):
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "ok", "base_moved"))
        document = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((document["stage"], document["target"], document["previous"]), ("qualify", TIP, PREVIOUS))
        self.assertEqual((document["previous_issue"], document["issue"], document["attempt"]), (100, None, 1))
        self.assertEqual(document["since"], NOW)
        self.assertEqual(len(self.journal()), 1)
        self.fresh()
        self.paths.state.unlink()
        self.paths.journal.unlink()
        self.paths.hold.touch()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "hold", "hold"))
        self.assertFalse(self.paths.state.exists())
        self.assertFalse(self.paths.journal.exists())

    def test_3_idle_open_labelled_issue_without_task_starts_rebind(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([101], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "rebind_needed"))
        document = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual(document["stage"], "quiesce")
        self.assertEqual((document["target"], document["previous"], document["issue"]), (TIP, TIP, 101))
        self.assertEqual(document["attempt"], 1)


class QualifyTests(StepCase):
    def test_4_ci_gates(self):
        self.active("qualify", attempt=1, reason="base_moved")
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(status="in_progress")
        self.evidence()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "wait", "ci_running"))
        self.assertEqual(continuation.read_state(self.paths.state, now=self.now)["attempt"], 1)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure")
        for attempt in (2, 3):
            result = self.step()
            self.assertEqual((result.result, result.reason), ("wait", "ci_failed"))
            state = continuation.read_state(self.paths.state, now=self.now)
            self.assertEqual(state["attempt"], attempt)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_failed"))
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["stage"], state["reason"], state["attempt"]), ("blocked", "ci_failed", 3))
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.evidence()
        self.active("qualify", attempt=1, reason="base_moved")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "qualified"))
        self.assertEqual(continuation.read_state(self.paths.state, now=self.now)["stage"], "quiesce")

    def test_5_checker_pin(self):
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.active("qualify", attempt=1, reason="base_moved")
        self.evidence(selected=OTHER)
        self.pin(OTHER, once=True)
        self.pin(TIP)
        self.in_flight(0)
        self.job_id()
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("qualify", "rerun_security", "wait"))
        self.assertEqual(result.reason, "security_rerunning")
        self.assertEqual(self.commands.count(["gh", "variable", "set", "GETZILLA_SECURITY_CHECKER_SHA"]), 1)
        self.assertEqual(self.commands.count(["gh", "variable", "get", "GETZILLA_SECURITY_CHECKER_SHA"]), 2)
        self.assertEqual(self.commands.count(["gh", "run", "view", "77"]), 1)
        self.assertEqual(self.commands.count(["gh", "api", "-X", "POST",
                                              f"repos/{REPO}/actions/jobs/999/rerun"]), 1)
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["stage"], state["reason"]), ("qualify", "security_rerunning"))
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.active("qualify", attempt=1, reason="base_moved")
        self.evidence(selected=OTHER)
        self.pin(OTHER)
        self.in_flight(2)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "wait", "pin_busy"))
        self.assertEqual(self.commands.count(["gh", "variable", "set", "GETZILLA_SECURITY_CHECKER_SHA"]), 0)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.active("qualify", attempt=1, reason="security_rerunning")
        self.evidence(selected=TIP, status="pass")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "qualified"))
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.active("qualify", attempt=1, reason="base_moved")
        self.evidence(selected=TIP, status="failure")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "security_failed"))

    def test_6_tip_moved_replaces_the_target(self):
        self.active("qualify", target=TIP, attempt=2, reason="ci_running")
        self.installed(PREVIOUS)
        self.remote_tip("e" * 40)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "ok", "tip_moved"))
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["target"], state["attempt"], state["reason"]), ("e" * 40, 1, "tip_moved"))
        self.assertEqual((state["previous"], state["previous_issue"]), (PREVIOUS, 100))


class QuiesceTests(StepCase):
    def test_7_active_task_waits_and_never_stops_units(self):
        self.active("quiesce", reason="qualified")
        self.tasks("queued|2\n")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "tasks_active"))
        self.assertTrue(all("stop" not in call and "disable" not in call for call in self.commands.calls))

    def test_8_pending_publication_publishes_once_then_waits(self):
        self.active("quiesce", reason="quiesced")
        self.tasks("needs_human|1\ndead|2\n")
        (self.paths.outbox / "1328").mkdir()
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("quiesce", "publish_once", "ok"))
        self.assertEqual(self.commands.count(PUBLISH_START), 1)
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["stage"], state["reason"]), ("quiesce", "publish_once"))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "publication_pending"))
        self.assertEqual(self.commands.count(PUBLISH_START), 1)

    def test_9_quiesce_clean_runs_the_documented_order(self):
        self.active("quiesce", reason="qualified")
        self.tasks("")
        self.inactive_units()
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("intake_off", "quiesce", "ok"))
        expected = [
            [*NS, "systemctl", "disable", "--now", "getzilla-factory-publish-export.timer"],
            ["systemctl", "--user", "disable", "--now", "gz-publish.timer"],
            [*NS, "systemctl", "disable", "--now", "getzilla-factory-publish-export.path"],
            [*NS, "systemctl", "disable", "--now", "getzilla-factory-intake.path"],
            ["systemctl", "--user", "disable", "--now", "gz-publish.path"],
            [*NS, "systemctl", "stop", "getzilla-factory-worker.service", "getzilla-factory.service",
             "getzilla-factory-intake.service", "getzilla-factory-intake-sync.service",
             "getzilla-factory-publish-select.service", "getzilla-factory-publish-export.service"],
            [*NS, "systemctl", "reset-failed", "getzilla-factory-intake.service"],
            ["systemctl", "--user", "reset-failed", "gz-publish.service"],
        ]
        start = self.commands.calls.index(expected[0])
        self.assertEqual(self.commands.calls[start:start + len(expected)], expected)
        self.assertEqual(continuation.read_state(self.paths.state, now=self.now)["stage"], "intake_off")


class TransitionTests(StepCase):
    def test_10_intake_off_failure_blocks_without_release(self):
        self.active("intake_off", reason="quiesced")
        script = f"/opt/getzilla-factory/releases/{PREVIOUS}/repository/factory/runtime/gf_deploy.sh"
        self.commands.answer(["sudo", "-n", "bash", script, "intake-off"], code=7)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "intake_off_failed"))
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["stage"], state["reason"]), ("blocked", "intake_off_failed"))
        self.assertEqual(self.deploy_calls("release"), [])
        self.assertEqual(self.deploy_calls("packet-worker"), [])

    def rollback_answers(self):
        self.installed(PREVIOUS)
        self.worker(text=PREVIOUS_TEXT)

    def test_11_release_failure_rolls_back_with_previous_release_and_issue(self):
        self.active("release", reason="quiesced")
        self.installed(PREVIOUS)
        self.commands.answer(self.deploy_prefix(TIP, "release", TIP), code=3)
        self.rollback_answers()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "release_failed"))
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["stage"], state["reason"]), ("blocked", "release_failed"))
        self.assertEqual(len(self.deploy_calls("release")), 1)
        self.assertEqual(self.deploy_calls("release")[0][12:14], ["release", TIP])
        worker = self.deploy_calls("packet-worker")[-1]
        self.assertEqual(worker[12:16], ["packet-worker", PREVIOUS, REF, "100"])
        self.assertEqual(self.deploy_calls("intake")[-1][12:14], ["intake", PREVIOUS])
        self.assertEqual(self.deploy_calls("restart")[-1][12], "restart")
        self.assertEqual(self.commands.count(INTAKE_START), 1)
        self.assertEqual(self.commands.count([*NS, "systemctl", "enable", "--now",
                                              "getzilla-factory-publish-export.timer"]), 1)

    def test_12_rebind(self):
        self.active("rebind", issue=None, reason="released")
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("restart", "rebind", "ok"))
        self.assertEqual(self.sleeps, [3, 3])
        self.assertEqual(self.commands.count(["gh", "issue", "edit", "101", "-R", REPO, "--remove-label",
                                              "factory"]), 1)
        self.assertEqual(self.commands.count(["gh", "issue", "edit", "101", "-R", REPO, "--add-label",
                                              "factory"]), 1)
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", TIP, REF, "101"])
        self.assertEqual(self.deploy_calls("intake")[-1][12:14], ["intake", TIP])
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["stage"], state["issue"]), ("restart", 101))
        self.fresh()
        self.active("rebind", issue=None, reason="released")
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T12:00:00Z")
        self.commands.answer(self.deploy_prefix(TIP, "packet-worker", TIP, REF, "101"), code=1)
        self.rollback_answers()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "rebind_failed"))
        self.assertEqual(len(self.deploy_calls("release")), 1)
        self.assertEqual(self.deploy_calls("release")[-1][12:14], ["release", PREVIOUS])
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", PREVIOUS, REF, "100"])
        self.assertEqual(self.deploy_calls("intake")[-1][12:14], ["intake", PREVIOUS])


class RestartResumeTests(StepCase):
    def test_13_restart_verification(self):
        cases = (("other_base", f"Factory packet v2 {'e' * 40} {INVOCATION} {REF} issue=101", "0", 0),
                 ("other_issue", f"Factory packet v2 {TIP} {INVOCATION} {REF} issue=999", "0", 0),
                 ("restarts", TIP_TEXT, "2", 0),
                 ("not_ready", TIP_TEXT, "0", 1))
        for name, text, restarts, ready_code in cases:
            with self.subTest(name=name):
                self.fresh()
                self.active("restart", issue=101, reason="rebound")
                self.installed(TIP)
                self.commands.answer([*NS, "systemctl", "show"],
                                     stdout=f"ActiveState=active\nStatusText={text}\nNRestarts={restarts}\n",
                                     once=True)
                self.commands.answer([*NS, "systemctl", "show"],
                                     stdout=f"ActiveState=active\nStatusText={PREVIOUS_TEXT}\nNRestarts=0\n")
                if ready_code:
                    self.commands.answer([*NS, "curl"], code=ready_code, once=True)
                self.commands.answer([*NS, "curl"], stdout='{"status":"ready"}')
                result = self.step()
                self.assertEqual((result.stage, result.result, result.reason),
                                 ("blocked", "blocked", "restart_failed"), name)
                self.assertEqual(len(self.sleeps), 12, name)
                worker = self.deploy_calls("packet-worker")[-1]
                self.assertEqual(worker[12:16], ["packet-worker", PREVIOUS, REF, "100"], name)
                state = continuation.read_state(self.paths.state, now=self.now)
                self.assertEqual((state["stage"], state["reason"]), ("blocked", "restart_failed"), name)
        self.fresh()
        self.active("restart", issue=101, reason="rebound")
        self.installed(TIP)
        self.worker()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("resume", "ok", "restarted"))
        self.assertEqual(self.sleeps, [])
        self.assertEqual(continuation.read_state(self.paths.state, now=self.now)["stage"], "resume")

    def test_14_resume_writes_idle_before_the_intake_starts(self):
        self.active("resume", issue=101, reason="restarted", since=NOW - 50)
        seen = []
        self.commands.on(INTAKE_START, lambda argv: seen.append(
            continuation.read_state(self.paths.state, now=self.now)["stage"]))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "ok", "resumed"))
        self.assertEqual(seen, ["idle"])
        self.assertEqual(continuation.read_state(self.paths.state, now=self.now)["stage"], "idle")
        receipt = self.journal()[-1]
        self.assertEqual((receipt["stage"], receipt["action"], receipt["result"]), ("idle", "resume", "ok"))
        self.assertEqual((receipt["duration"], receipt["issue"]), (50, 101))
        self.assertEqual(self.commands.count([*NS, "systemctl", "enable", "--now",
                                              "getzilla-factory-publish-export.timer"]), 1)
        self.assertEqual(self.commands.count(["systemctl", "--user", "enable", "--now", "gz-publish.timer"]), 1)
        self.assertEqual(self.commands.count(INTAKE_START), 1)


class RepeatabilityTests(StepCase):
    def test_15_repeated_steps_are_idempotent_with_one_journal_line_per_step(self):
        self.installed(TIP)
        document = self.active("release", reason="quiesced")
        before = len(self.commands.calls)
        records = len(self.journal())
        self.step()
        first = self.commands.calls[before:]
        self.assertEqual(len(self.journal()), records + 1)
        self.write_doc(document)
        before = len(self.commands.calls)
        records = len(self.journal())
        self.step()
        self.assertEqual(self.commands.calls[before:], first)
        self.assertEqual(len(self.journal()), records + 1)
        self.fresh()
        self.active("quiesce", reason="qualified")
        self.tasks("")
        self.inactive_units()
        document = continuation.read_state(self.paths.state, now=self.now)
        before = len(self.commands.calls)
        self.step()
        first = self.commands.calls[before:]
        self.write_doc(document)
        before = len(self.commands.calls)
        self.step()
        self.assertEqual(self.commands.calls[before:], first)
        self.fresh()
        self.active("restart", issue=101, reason="rebound")
        self.installed(TIP)
        self.worker()
        document = continuation.read_state(self.paths.state, now=self.now)
        before = len(self.commands.calls)
        self.step()
        first = self.commands.calls[before:]
        self.write_doc(document)
        before = len(self.commands.calls)
        self.step()
        self.assertEqual(self.commands.calls[before:], first)

    def test_16_kill_and_restart_resumes_the_stage_from_the_real_state(self):
        self.installed(TIP)
        self.active("release", target=TIP, previous=PREVIOUS, reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.result), ("rebind", "ok"))
        self.assertEqual(self.deploy_calls("release")[-1][12:14], ["release", TIP])
        self.fresh()
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.active("rebind", target=TIP, previous=PREVIOUS, issue=None, reason="released")
        self.issue_101_events("2026-12-30T12:00:00Z")
        result = self.step()
        self.assertEqual(result.stage, "restart")
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", TIP, REF, "101"])
        self.fresh()
        self.installed(TIP)
        self.active("restart", target=TIP, previous=PREVIOUS, issue=101, reason="rebound")
        self.worker()
        result = self.step()
        self.assertEqual(result.stage, "resume")
        self.assertEqual(self.deploy_calls("restart")[-1][12], "restart")


class AttemptBoundTests(StepCase):
    def test_17_attempt_bound_and_operator_release(self):
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        self.step()
        self.push_run(conclusion="failure")
        self.step()
        self.step()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_failed"))
        before = len(self.commands.calls)
        records = len(self.journal())
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual((state["attempt"], state["reason"]), (3, "attempts_exhausted"))
        self.assertEqual([call for call in self.commands.calls[before:] if "variable" in call], [])
        self.assertEqual(len(self.journal()), records + 1)
        self.fresh()
        # The CLI release writes with the real clock; this scenario runs after it.
        self.now = int(time.time()) + 5
        self.paths.hold.touch()
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        self.assertEqual(coordinator.main(["gz_continue.py", "release"], self.paths), 0)
        self.assertFalse(self.paths.hold.exists())
        state = continuation.read_state(self.paths.state, now=int(time.time()))
        self.assertEqual((state["stage"], state["attempt"]), ("idle", 0))
        result = self.step()
        self.assertEqual((result.stage, result.reason), ("qualify", "base_moved"))
        state = continuation.read_state(self.paths.state, now=self.now)
        self.assertEqual(state["attempt"], 1)


class StaticTests(StepCase):
    def test_18_unit_templates(self):
        service = (ROOT / "factory" / "runtime" / "gz-continue.service.in").read_text()
        for line in (
            "ExecStart=/opt/getzilla-factory/current/venv/bin/python -IB "
            "/opt/getzilla-factory/current/repository/scripts/gz_continue.py step",
            "TimeoutStartSec=40min",
            "UMask=0077",
            "NoNewPrivileges=true",
            "WorkingDirectory=/opt/getzilla-factory/current/repository",
        ):
            self.assertIn(line, service)
        timer = (ROOT / "factory" / "runtime" / "gz-continue.timer.in").read_text()
        for line in ("OnActiveSec=30s", "OnUnitInactiveSec=20s", "AccuracySec=5s", "Unit=gz-continue.service",
                     "[Install]", "WantedBy=timers.target"):
            self.assertIn(line, timer)

    def test_19_failed_commands_log_the_code_only(self):
        self.active("intake_off", reason="quiesced")
        script = f"/opt/getzilla-factory/releases/{PREVIOUS}/repository/factory/runtime/gf_deploy.sh"
        self.commands.answer(["sudo", "-n", "bash", script, "intake-off"], code=7,
                             stdout="fatal: ghp_SECRETMARKER rejected")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = coordinator.main(["gz_continue.py", "step"], self.paths)
        self.assertEqual(code, 1)
        printed = buffer.getvalue()
        self.assertIn('"result": "blocked"', printed)
        self.assertIn("intake_off_failed", printed)
        self.assertNotIn("SECRETMARKER", printed)
        self.assertNotIn(b"SECRETMARKER", self.paths.journal.read_bytes())
        record = self.journal()[-1]
        self.assertEqual((record["result"], record["reason"]), ("blocked", "intake_off_failed"))


if __name__ == "__main__":
    unittest.main()
