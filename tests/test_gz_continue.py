"""The continuation coordinator state machine with fake commands, clock and paths.

No test touches systemctl, sudo, gh, the network or the real stand: every command goes through
the injected FakeCommands, the clock and sleep are fakes and every path points into a temporary
directory. RED first on the base commit, then GREEN.
"""
import contextlib
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if sys.platform == "linux":
    # The coordinator runs on Linux (fcntl, systemd); the nightly Windows discovery imports every
    # root test module without the Factory dependencies.
    import fcntl
    import shutil

    sys.path.insert(0, str(ROOT / "factory" / "src"))

    from factory.tests.cycle_memory import MemoryStore
    from getzilla_factory import continuation
    from getzilla_factory.models import TaskStatus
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
EXPORT_START = [*NS, "systemctl", "start", "getzilla-factory-publish-export.service"]
INTAKE_START = [*NS, "systemctl", "start", "getzilla-factory-intake.service"]
ISSUE_LIST = ["gh", "api", f"repos/{REPO}/issues?labels=factory&state=open&per_page=100"]
RERUN = ["gh", "run", "rerun", "77", "-R", REPO, "--failed"]
RUN_VIEW = ["gh", "run", "view", "77", "-R", REPO, "--json", "status,attempt"]
TIP_TEXT = f"Factory packet v2 {TIP} {INVOCATION} {REF} issue=101"
PREVIOUS_TEXT = f"Factory packet v2 {PREVIOUS} {INVOCATION} {REF} issue=100"
# The task inventory of the dev stand on 2026-12-31: nothing active, 99 results wait for a human.
STAND_INVENTORY = "cancelled|6\ndead|28\nneeds_human|59\nready_for_human|99\nsuperseded|1\n"
OWNER = {"login": "Dimkox", "id": 4_751_099}
HISTORY_101 = ["gh", "api", f"repos/{REPO}/issues/101/events?per_page=100"]
STATE_101 = ["gh", "issue", "view", "101", "-R", REPO, "--json", "state"]
REMOVE_101 = ["gh", "issue", "edit", "101", "-R", REPO, "--remove-label", "factory"]
ADD_101 = ["gh", "issue", "edit", "101", "-R", REPO, "--add-label", "factory"]
REFRESH = "label-refresh.json"


def labelled(event_id, when, actor=OWNER):
    return {"id": event_id, "event": "labeled", "created_at": when, "label": {"name": "factory"}, "actor": actor}


def unlabelled(event_id, when, actor=OWNER):
    return {"id": event_id, "event": "unlabeled", "created_at": when, "label": {"name": "factory"}, "actor": actor}


def pages(*records):
    """The answer of gh api --paginate --slurp: one array that holds the pages of the records."""
    return json.dumps([list(records)])
BODY = """The module answers a bare TypeError for an unhashable identifier. On the base the new test fails with AssertionError.

## AC
AC-001 An unhashable identifier answers the contract refusal of identity; hashable string identifiers do not change.

## FILES
factory/src/getzilla_factory/fpf_snapshot.py
factory/tests/test_fpf_snapshot.py

## FORBID
Do not edit other files, .github/, architecture/, trust-ci/, .getzilla/, factory/runtime/, scripts/gz_*, scripts/getzilla_factory_*. At most 50 changed lines in the source module; the test class is added exactly as written.

## RED
Add the class FpfSelectionValueTests to factory/tests/test_fpf_snapshot.py before the main guard.
`PYTHONPATH=factory/src python3 -m unittest factory.tests.test_fpf_snapshot.FpfSelectionValueTests`

## GREEN
Normalize each identifier with tuple(sorted(set(...))) only after the type check of every element.
`PYTHONPATH=factory/src python3 -m unittest factory.tests.test_fpf_snapshot.FpfSelectionValueTests`
"""


class FakeCommands:
    """Records every argv and answers from scripted rules; the first matching rule wins. A guard
    answers from the calls made so far (the real guards of gf_deploy.sh depend on the stand)."""

    def __init__(self):
        self.calls = []
        self.rules = []
        self.effects = []
        self.guards = []
        self.default = (0, "")

    def answer(self, prefix, code=0, stdout="", once=False):
        self.rules.append((tuple(prefix), code, stdout, once))

    def on(self, prefix, effect):
        self.effects.append((tuple(prefix), effect))

    def guard(self, prefix, check):
        """``check(argv)`` answers a return code, or None to fall through to the rules."""
        self.guards.append((tuple(prefix), check))

    def __call__(self, argv, cwd=None, stdout_file=None):
        argv = list(argv)
        self.calls.append(argv)
        for prefix, effect in self.effects:
            if argv[:len(prefix)] == list(prefix):
                effect(argv)
        for prefix, check in self.guards:
            if argv[:len(prefix)] == list(prefix):
                code = check(argv)
                if code is not None:
                    return code, ""
        for rule in self.rules:
            prefix, code, stdout, once = rule
            if argv[:len(prefix)] == list(prefix):
                if once:
                    self.rules.remove(rule)
                return code, stdout
        return self.default

    def count(self, prefix):
        return sum(1 for call in self.calls if call[:len(prefix)] == list(prefix))


@unittest.skipUnless(sys.platform == "linux", "The coordinator runs on Linux")
class StepCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.paths = coordinator.Paths(
            hold=self.root / "hold" / "HOLD",
            toolkit_root=self.root / "cache",
            bootstrap_source=self.root / "bootstrap" / "gf_bootstrap.py",
            selector=self.root / "selector.conf",
            outbox=self.root / "outbox",
            publish_state=self.root / "publish-state")
        # The continuation store is the in-memory answer to the contract statements.
        self.memory = MemoryStore()
        # The real readers of the label history, before issues() replaces them for a scenario.
        self.real_owner_labelled = coordinator._owner_labelled
        patcher = unittest.mock.patch.object(continuation, "connection_factory", self.memory.connect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.paths.hold.parent.mkdir(parents=True)
        self.paths.bootstrap_source.parent.mkdir(parents=True)
        self.paths.bootstrap_source.write_text("# bootstrap\n")
        self.paths.outbox.mkdir()
        self.paths.publish_state.mkdir()
        self.fresh()

    def fresh(self):
        """New commands and clock for the next scenario; documents and paths stay. The stand runs
        PREVIOUS on issue 100 until a test says otherwise (the default of every document)."""
        self.commands = FakeCommands()
        self.now = NOW
        self.sleeps = []
        self.installed(PREVIOUS)
        self.remote_tip(PREVIOUS)
        self.paths.selector.write_text(
            "FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2.json\n"
            "FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\n"
            f"FACTORY_PACKET_BASE={'c' * 40}\n"
            f"FACTORY_PACKET_BASE_REF={REF}\n"
            "FACTORY_LINUX_ONLY_ISSUE=100\n")

    def step(self):
        return coordinator.run_step(self.commands, self.paths, clock=lambda: self.now, sleep=self.sleep,
                                    connect=self.memory.connect)

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def write_doc(self, document):
        return self.memory.seed(document)

    def active(self, stage, *, target=TIP, previous=PREVIOUS, previous_issue=100, issue=None,
               attempt=1, reason="base_moved", since=None):
        return self.write_doc({"schema_version": 1, "stage": stage, "target": target, "previous": previous,
                               "previous_issue": previous_issue, "issue": issue, "attempt": attempt,
                               "since": self.now if since is None else since, "reason": reason})

    def state(self):
        return self.memory.read(self.now)

    def journal(self):
        """The events of the cycle, oldest first."""
        return self.memory.journal()

    def clear(self):
        """No stored document and no event: the store before the first transition."""
        self.memory.reset()

    def remote_tip(self, tip=TIP):
        """The tip of the base branch as git ls-remote answers it; this answer replaces an earlier one."""
        prefix = ["git", "-C", SOURCE, "ls-remote"]
        self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(prefix)]
        self.commands.answer(prefix, stdout=f"{tip}\trefs/heads/{REF}\n")

    def installed(self, sha=PREVIOUS):
        # The newest answer wins: fresh() answers PREVIOUS by default.
        self.commands.rules = [rule for rule in self.commands.rules
                               if rule[0] != ("readlink", "/opt/getzilla-factory/current")]
        self.commands.answer(["readlink", "/opt/getzilla-factory/current"],
                             stdout=f"/opt/getzilla-factory/releases/{sha}\n")

    def selector_issue(self, number):
        """The selector file of the stand names ``number`` (the rebind or a rollback moved it)."""
        text = self.paths.selector.read_text()
        self.paths.selector.write_text(re.sub(r"FACTORY_LINUX_ONLY_ISSUE=\d+", f"FACTORY_LINUX_ONLY_ISSUE={number}", text))

    def qualified_tip(self, *, tip=TIP, conclusion="success", status="pass"):
        """The tip as a qualified candidate: base tip, completed push run, security evidence."""
        self.remote_tip(tip)
        self.push_run(tip=tip, conclusion=conclusion)
        self.evidence(head=tip, status=status)

    def issues(self, numbers, bound=(100,), not_projecting=()):
        """Open labelled issues as the REST API returns them; not_projecting ones fail the intake rule."""
        items = [{"number": number, "title": "Factory: packet", "state": "open",
                  "user": {"login": "Dimkox", "id": 4_751_099}, "labels": [{"name": "factory"}],
                  "updated_at": "2026-12-30T10:00:00Z"} for number in numbers]
        self.commands.answer(ISSUE_LIST, stdout=json.dumps(items))
        patcher = unittest.mock.patch.object(
            coordinator, "_admissible", side_effect=lambda item: item["number"] not in not_projecting)
        patcher.start()
        self.addCleanup(patcher.stop)
        # The label history of the issues (an owner-applied factory label) is read by a GitHub call
        # of its own; the tests answer it as the intake would accept it unless a test says otherwise.
        patcher = unittest.mock.patch.object(coordinator, "_owner_labelled", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.bound(*bound)

    def bound(self, *numbers, code=0):
        """The issues that have a task (the source ids of the tasks of the packet); this answer
        replaces an earlier one. code 1: the database does not answer."""
        prefix = [*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                  "-d", "factory_lab", "-At", "-c", DISTINCT_SQL]
        self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(prefix)]
        self.commands.answer(prefix, code=code, stdout="".join(f"Dimkox/Getzilla/issues/{n}\n" for n in numbers))

    def push_run(self, *, status="completed", conclusion="success", attempt=1, tip=TIP, run_id=77, once=False):
        self.commands.answer(["gh", "run", "list", "-R", REPO, "--branch", REF],
                             stdout=json.dumps([{"databaseId": run_id, "headSha": tip, "status": status,
                                                 "conclusion": conclusion, "attempt": attempt}]), once=once)

    def evidence(self, head=TIP, selected=TIP, status="pass"):
        manifest = {"source": {"head": head}, "checker": {"selected_ref": selected}, "status": status}
        self.commands.on(["gh", "run", "download"], lambda argv:
                         (Path(argv[argv.index("-D") + 1]) / "manifest.json").write_text(json.dumps(manifest)))

    def pin_reads(self):
        """Every read of the checker variable (the coordinator must make none)."""
        return [call for call in self.commands.calls if call[:3] == ["gh", "variable"]]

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

    def cutover_guard(self):
        """The guard of gf_deploy.sh packet-worker: a change of the issue (the selector names another
        one) needs the quiet cutover, no intake units since the last intake-off; the fake refuses with
        exit 1 like the stage. The selector issue is the one in the selector file of the test."""
        def deployed(call, stage):
            return len(call) > 12 and call[10] == "bash" and call[12:13] == [stage]

        def script(call, stage):
            # The intake-off of the forward flow runs the installed script without a toolkit.
            return len(call) > 8 and call[6] == "bash" and call[8:9] == [stage]

        def check(argv):
            issue = argv[15] if len(argv) > 15 else None
            prior = re.search(r"FACTORY_LINUX_ONLY_ISSUE=(\d+)", self.paths.selector.read_text()).group(1)
            if issue is None or issue == prior:
                return None
            installs = [n for n, call in enumerate(self.commands.calls[:-1]) if deployed(call, "intake")]
            removals = [n for n, call in enumerate(self.commands.calls[:-1])
                        if deployed(call, "intake-off") or script(call, "intake-off")]
            if installs and not (removals and max(removals) > max(installs)):
                return 1
            return None
        self.commands.guard(NS + ("env",), check)

    def inactive_units(self):
        self.commands.answer([*NS, "systemctl", "is-active"], code=3)
        self.commands.answer(["systemctl", "--user", "is-active"], code=3)

    def issue_101_events(self, first, second=None):
        """The label history of #101: the owner labelled it at ``first`` (older than the update time
        of the issue, so one cycle is needed) and again at ``second`` after the cycle."""
        self.commands.answer(["gh", "issue", "view", "101", "-R", REPO],
                             stdout=json.dumps({"updatedAt": "2026-12-30T12:00:00Z"}))
        self.commands.answer(HISTORY_101, stdout=pages(labelled(1, first)), once=True)
        if second is not None:
            self.commands.answer(HISTORY_101, stdout=pages(labelled(2, second)))

    def record(self):
        return json.loads((self.paths.hold.parent / REFRESH).read_text(encoding="utf-8"))


class IdleTests(StepCase):
    def test_1_idle_up_to_date_does_nothing(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertIsNone(self.state())
        self.assertEqual(self.journal(), [])
        self.assertTrue(all("stop" not in call and "disable" not in call and "enable" not in call
                            for call in self.commands.calls))
        # Every installed cycle unit is read once without privilege; a unit that is not installed
        # is not an error.
        for unit in ("getzilla-factory-publish-export.timer", "getzilla-factory-publish-export.path",
                     "getzilla-factory-intake.path"):
            self.assertEqual(self.commands.count(["systemctl", "is-enabled", unit]), 1)
        for unit in ("gz-publish.timer", "gz-publish.path"):
            self.assertEqual(self.commands.count(["systemctl", "--user", "is-enabled", unit]), 1)
        self.assertFalse(any("sudo" in call and "is-enabled" in call for call in self.commands.calls))

    def test_1b_idle_restores_disabled_cycle_units_after_a_killed_resume(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([], bound=(100,))
        self.commands.answer(["systemctl", "is-enabled", "getzilla-factory-publish-export.timer"], code=1)
        self.commands.answer(["systemctl", "--user", "is-enabled", "gz-publish.path"], code=1)
        self.commands.answer(["systemctl", "is-enabled", "getzilla-factory-intake.path"], code=4)
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason), ("idle", "repair", "ok", "units_restored"))
        # The bound issue has its task: the repair restores the units and starts no intake.
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.assertEqual(self.commands.count([*NS, "systemctl", "enable", "--now", "getzilla-factory-publish-export.timer"]), 1)
        self.assertEqual(self.commands.count(["systemctl", "--user", "enable", "--now", "gz-publish.path"]), 1)
        self.assertEqual(self.state()["stage"], "idle")
        self.assertEqual(self.journal()[-1]["reason_code"], "units_restored")
        self.assertTrue(all("stop" not in call and "disable" not in call for call in self.commands.calls))

    def test_1c_a_failed_repair_is_recorded_once_and_tried_again(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([], bound=(100,))
        self.commands.answer(["systemctl", "is-enabled", "getzilla-factory-publish-export.timer"], code=1)
        self.commands.answer(["systemctl", "is-enabled", "getzilla-factory-intake.path"], code=4)
        enable = ["systemctl", "--user", "enable", "--now", "gz-publish.path"]
        self.commands.answer(enable, code=1, once=True)
        first = self.step()
        self.assertEqual((first.stage, first.action, first.result, first.reason),
                         ("blocked", "repair", "blocked", "resume_failed"))
        stored = self.state()
        self.assertEqual((stored["stage"], stored["reason"], stored["target"], stored["previous"], stored["attempt"]),
                         ("blocked", "resume_failed", TIP, TIP, 1))
        events = self.journal()
        self.assertEqual([(event["stage"], event["status"], event["reason_code"]) for event in events],
                         [("blocked", "FAIL", "resume_failed")])
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        # The failure is not recorded again while it lasts; nothing else moves.
        self.commands.answer(enable, code=1, once=True)
        second = self.step()
        self.assertEqual((second.stage, second.result, second.reason), ("blocked", "blocked", "resume_failed"))
        self.assertEqual(self.journal(), events)
        self.assertTrue(all("stop" not in call and "disable" not in call for call in self.commands.calls))
        # The units can be enabled again: the repair ends the block without an intake start (the
        # bound issue has its task; the idle rules start the intake only for an issue without one).
        self.commands.answer(enable, code=0)
        third = self.step()
        self.assertEqual((third.stage, third.result, third.reason), ("idle", "ok", "units_restored"))
        self.assertEqual(self.state()["stage"], "idle")
        self.assertEqual([(event["status"], event["reason_code"]) for event in self.journal()[-1:]],
                         [("PASS", "units_restored")])
        self.assertEqual(self.commands.count(INTAKE_START), 0)

    def test_2_idle_newer_tip_enters_qualify_and_hold_stops_it(self):
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "ok", "base_moved"))
        document = self.state()
        self.assertEqual((document["stage"], document["target"], document["previous"]), ("qualify", TIP, PREVIOUS))
        self.assertEqual((document["previous_issue"], document["issue"], document["attempt"]), (100, None, 1))
        self.assertEqual(document["since"], NOW)
        self.assertEqual(len(self.journal()), 1)
        self.fresh()
        self.clear()
        self.paths.hold.touch()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "hold", "hold"))
        self.assertIsNone(self.state())
        self.assertEqual(self.journal(), [])

    def test_3_idle_open_labelled_issue_without_task_starts_rebind(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([101], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "rebind_needed"))
        document = self.state()
        self.assertEqual(document["stage"], "quiesce")
        self.assertEqual((document["target"], document["previous"], document["issue"]), (TIP, TIP, 101))
        self.assertEqual(document["attempt"], 1)

    def test_3b_next_issue_skips_issues_the_intake_would_not_admit(self):
        # The stand of 2026-12-31: #831 and #832 are open and labelled but do not project, #1331 does.
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([831, 832, 1331], bound=(1148, 1164, 1329), not_projecting=(831, 832))
        result = self.step()
        self.assertEqual(result.reason, "rebind_needed")
        self.assertEqual(self.state()["issue"], 1331)
        self.assertEqual(self.commands.count(ISSUE_LIST), 1)
        self.fresh()
        self.clear()
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([831, 832, 833], bound=(), not_projecting=(831, 832, 833))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertIsNone(self.state())

    def test_3c_an_unreadable_issue_list_does_not_bind_anything(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.commands.answer(ISSUE_LIST, code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertIsNone(self.state())


    def test_3d_an_issue_whose_label_another_actor_applied_is_not_chosen(self):
        # The intake requires a factory label the owner applied. The coordinator reads the label
        # history of each candidate in order and passes over one another actor labelled: cycling
        # such a label would turn it into an approval of the owner. GitHub not answering is a pass
        # too (nothing is bound on an unknown).
        owner = {"login": "Dimkox", "id": 4_751_099}
        other = {"login": "someone", "id": 7}

        def history(number):
            return ["gh", "api", f"repos/{REPO}/issues/{number}/events?per_page=100"]

        def labelled(event_id, when, actor):
            return {"id": event_id, "event": "labeled", "created_at": when, "label": {"name": "factory"},
                    "actor": actor}

        self.issues([101, 102], bound=(100,))
        with unittest.mock.patch.object(coordinator, "_owner_labelled", side_effect=self.real_owner_labelled):
            self.commands.answer(history(101), stdout=pages(labelled(1, "2026-12-30T11:00:00Z", other)))
            self.commands.answer(history(102), stdout=pages(labelled(2, "2026-12-30T11:00:00Z", owner)),
                                 once=True)
            self.assertEqual(coordinator._next_issue(self.commands), 102)
            # The newest labeling decides: one by another actor after the owner's is not an owner label.
            self.commands.answer(history(102), stdout=pages(labelled(2, "2026-12-30T11:00:00Z", owner),
                                                           labelled(3, "2026-12-30T12:00:00Z", other)),
                                 once=True)
            self.assertEqual(coordinator._next_issue(self.commands), None)
            self.assertIsNone(coordinator._owner_labelled(self.commands, 103))
            self.commands.answer(history(102), code=1)
            self.assertEqual(coordinator._next_issue(self.commands), None)

    def test_3e_the_label_history_is_read_to_its_last_page(self):
        # gh --paginate --slurp answers one array of pages. An issue with more than 100 events keeps
        # its newest label event on a later page: the first page alone would pass an issue whose
        # newest label another actor applied.
        history = ["gh", "api", f"repos/{REPO}/issues/101/events?per_page=100"]
        later = [{"event": "commented", "id": 50}, labelled(2, "2026-12-30T12:00:00Z", {"login": "someone", "id": 7})]
        by_other = json.dumps([[labelled(1, "2026-12-30T11:00:00Z")], later])
        by_owner = json.dumps([[labelled(1, "2026-12-30T11:00:00Z")],
                               [{"event": "commented", "id": 50}, labelled(2, "2026-12-30T12:00:00Z")]])
        with unittest.mock.patch.object(coordinator, "_owner_labelled", side_effect=self.real_owner_labelled):
            for answer, expected in ((by_other, False), (by_owner, True)):
                with self.subTest(expected=expected):
                    self.fresh()
                    self.commands.answer(history, stdout=answer)
                    self.assertIs(coordinator._owner_labelled(self.commands, 101), expected)
                    # The pages are one history, oldest first.
                    self.assertEqual(coordinator._label_events(self.commands, 101), json.loads(answer)[0] + json.loads(answer)[1])
        for answer in (json.dumps([labelled(1, "2026-12-30T11:00:00Z")]), "not json", "{}"):
            with self.subTest(answer=answer):
                self.fresh()
                self.commands.answer(history, stdout=answer)
                # Not of this shape: None, never a history to judge by.
                self.assertIsNone(coordinator._label_events(self.commands, 101))
        self.fresh()
        self.commands.answer(history, code=1)
        self.assertIsNone(coordinator._label_events(self.commands, 101))
        self.fresh()
        self.commands.answer(history, stdout=by_owner)
        # A broken deployment is a defect of the step, never a label of another actor: an import
        # error is not swallowed as a refusal of the intake rule.
        from getzilla_factory import github_intake
        with unittest.mock.patch.object(github_intake, "owner_label", side_effect=ImportError("broken")):
            with self.assertRaises(ImportError):
                coordinator._owner_labelled(self.commands, 101)


class QualifyTests(StepCase):
    def test_4_ci_gates(self):
        self.active("qualify", attempt=1, reason="base_moved")
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(status="in_progress")
        self.evidence()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "wait", "ci_running"))
        self.assertEqual(self.state()["attempt"], 1)
        self.assertEqual(self.commands.count(RERUN), 0)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=3)
        self.active("qualify", attempt=3, reason="ci_rerunning")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_failed"))
        state = self.state()
        self.assertEqual((state["stage"], state["reason"], state["attempt"]), ("blocked", "ci_failed", 3))
        self.assertEqual(self.commands.count(RERUN), 0)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.evidence()
        self.active("qualify", attempt=1, reason="base_moved")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "qualified"))
        self.assertEqual(self.state()["stage"], "quiesce")

    def test_4b_ci_failure_is_rerun_up_to_twice_then_blocks(self):
        # Two of three base runs of 2026-12-30 failed in attempt 1 on a registry fault: the
        # coordinator reruns the failed jobs itself (owner rule: at most two reruns) and waits.
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=1)
        self.active("qualify", attempt=1, reason="base_moved")
        self.commands.answer(RUN_VIEW, stdout='{"status":"completed","attempt":1}\n', once=True)
        self.commands.answer(RUN_VIEW, stdout='{"status":"in_progress","attempt":2}\n')
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason), ("qualify", "rerun_ci", "wait", "ci_rerunning"))
        self.assertEqual(self.commands.count(RERUN), 1)
        self.assertEqual(self.sleeps, [5])
        state = self.state()
        self.assertEqual((state["stage"], state["attempt"], state["reason"]), ("qualify", 2, "ci_rerunning"))
        self.assertEqual(self.commands.count(["gh", "variable", "set", "GETZILLA_SECURITY_CHECKER_SHA"]), 0)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(status="in_progress", attempt=2)
        self.active("qualify", attempt=2, reason="ci_rerunning")
        result = self.step()
        self.assertEqual((result.result, result.reason), ("wait", "ci_running"))
        self.assertEqual(self.commands.count(RERUN), 0)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=2)
        self.commands.answer(RUN_VIEW, stdout='{"status":"queued","attempt":3}\n')
        self.active("qualify", attempt=2, reason="ci_rerunning")
        result = self.step()
        self.assertEqual((result.action, result.reason), ("rerun_ci", "ci_rerunning"))
        self.assertEqual(self.commands.count(RERUN), 1)
        self.assertEqual(self.state()["attempt"], 3)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=3)
        self.active("qualify", attempt=3, reason="ci_rerunning")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_failed"))
        self.assertEqual(self.commands.count(RERUN), 0)
        self.fresh()
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))

    def test_4c_a_rerun_that_never_starts_is_refused_and_bounded(self):
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=1)
        self.active("qualify", attempt=1, reason="base_moved")
        self.commands.answer(RUN_VIEW, stdout='{"status":"completed","attempt":1}\n')
        result = self.step()
        # The command was taken but the run never started within the bound: no attempt is consumed
        # and the command is tried once more on the next step.
        self.assertEqual((result.action, result.result, result.reason), ("rerun_ci", "wait", "ci_rerun_retry"))
        bound = coordinator.RERUN_WAIT // coordinator.RERUN_POLL
        self.assertEqual(self.sleeps, [coordinator.RERUN_POLL] * bound)
        self.assertEqual(self.state()["attempt"], 1)
        self.assertEqual(self.commands.count(RERUN), 1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_rerun_failed"))
        self.assertEqual(self.sleeps, [coordinator.RERUN_POLL] * (2 * bound))
        self.assertEqual(self.commands.count(RERUN), 2)
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=1)
        # A rerun that started and then showed the old attempt again is a refusal of GitHub.
        self.active("qualify", attempt=2, reason="ci_rerunning")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_rerun_refused"))
        self.assertEqual(self.commands.count(RERUN), 0)
        # The refused tip is retried like every blocked one: the next idle step gives it attempt 3.
        self.fresh()
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        self.step()
        self.assertEqual((self.state()["stage"], self.state()["attempt"]), ("qualify", 3))
        self.fresh()
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=1)
        result = self.step()
        self.assertEqual(result.reason, "ci_rerun_refused")
        self.fresh()
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))

    def test_4d_a_rerun_command_that_fails_is_not_repeated_without_end(self):
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure", attempt=1)
        self.active("qualify", attempt=1, reason="base_moved")
        self.commands.answer(RERUN, code=1)
        result = self.step()
        self.assertEqual((result.action, result.result, result.reason), ("rerun_ci", "wait", "ci_rerun_retry"))
        self.assertEqual(self.sleeps, [])
        self.assertEqual(self.state()["attempt"], 1)
        self.assertEqual(self.journal()[-1]["status"], "RETRY")
        self.assertEqual(self.commands.count(RERUN), 1)
        # One retry, then the operator.
        self.assertEqual(self.state()["reason"], "ci_rerun_retry")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "ci_rerun_failed"))
        self.assertEqual(self.commands.count(RERUN), 2)

    def test_5_the_coordinator_never_reads_or_writes_the_checker_pin(self):
        # The evidence names the checker the workflow's rule selected (the operator variable or the
        # accepted base commit); it need not be the tip, and no rerun is asked for.
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.active("qualify", attempt=1, reason="base_moved")
        self.evidence(selected=OTHER)
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("quiesce", None, "ok", "qualified"))
        self.assertEqual(self.pin_reads(), [])
        self.assertEqual(self.commands.count(RERUN), 0)
        event = self.journal()[-1]
        self.assertEqual((event["status"], event["run_id"], event["evidence_ref"], event["exact_sha"]),
                         ("PASS", 77, "github.com/" + REPO + "/actions/runs/77/attempts/1", TIP))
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
        state = self.state()
        self.assertEqual((state["target"], state["attempt"], state["reason"]), ("e" * 40, 1, "tip_moved"))
        self.assertEqual((state["previous"], state["previous_issue"]), (PREVIOUS, 100))


class QuiesceTests(StepCase):
    def test_7_active_task_waits_and_never_stops_units(self):
        self.active("quiesce", reason="qualified")
        self.tasks("queued|2\n")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "tasks_active"))
        self.assertTrue(all("stop" not in call and "disable" not in call and "start" not in call
                            for call in self.commands.calls))
        for state in ("leased", "analyzing", "implementing", "verifying", "reviewing", "retry", "inbox",
                      "triaged", "waiting_design_approval", "a_state_nobody_knows"):
            with self.subTest(state=state):
                self.assertEqual(coordinator._active_task_count({state: 1}), 1)
        for state in ("ready_for_human", "needs_human", "dead", "cancelled", "superseded"):
            with self.subTest(state=state):
                self.assertEqual(coordinator._active_task_count({state: 3}), 0)

    def test_7b_the_inventory_of_the_stand_is_quiescent(self):
        # 99 tasks wait for a human: before the fix the stand could never pass quiesce.
        self.active("quiesce", reason="qualified")
        self.tasks(STAND_INVENTORY)
        self.inactive_units()
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("quiesce", "publish_once", "ok"))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("intake_off", "ok", "quiesced"))

    def test_7c_finished_work_leaves_the_stand_before_anything_is_stopped(self):
        self.active("quiesce", reason="qualified")
        self.tasks("")
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason), ("quiesce", "publish_once", "ok", "publish_once"))
        calls = self.commands.calls
        self.assertLess(calls.index(EXPORT_START), calls.index(PUBLISH_START))
        self.assertTrue(all("stop" not in call and "disable" not in call for call in calls))
        self.assertEqual(self.state()["reason"], "publish_once")
        # The export put a result into the outbox: the stand waits for the publisher, it does not stop.
        (self.paths.outbox / "1331").mkdir()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "publication_pending"))
        self.assertEqual(self.commands.count(EXPORT_START), 1)
        self.assertEqual(self.commands.count(PUBLISH_START), 1)
        # The publisher opened the pull request: clean, the documented order runs. The journal
        # entry is named after the outbox folder (the run id); number is the pull request.
        self.inactive_units()
        (self.paths.publish_state / "1331.json").write_text(json.dumps({"stage": "reviewed", "number": 1401}))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("intake_off", "ok", "quiesced"))
        start = self.commands.calls.index([*NS, "systemctl", "disable", "--now", "getzilla-factory-publish-export.timer"])
        self.assertLess(start, self.commands.calls.index([*NS, "systemctl", "stop", "getzilla-factory-worker.service",
                                                          "getzilla-factory.service", "getzilla-factory-intake.service",
                                                          "getzilla-factory-intake-sync.service",
                                                          "getzilla-factory-publish-select.service",
                                                          "getzilla-factory-publish-export.service"]))

    def test_7d_a_failed_publication_run_is_repeated(self):
        self.active("quiesce", reason="qualified")
        self.tasks("")
        self.commands.answer(PUBLISH_START, code=1, once=True)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "publish_failed"))
        self.assertEqual(self.state()["reason"], "publish_failed")
        self.assertEqual(self.commands.count(EXPORT_START), 1)
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason), ("quiesce", "publish_once", "ok", "publish_once"))
        self.assertEqual(self.commands.count(PUBLISH_START), 2)

    def test_8_pending_publication_publishes_once_then_waits(self):
        self.active("quiesce", reason="qualified")
        self.tasks("needs_human|1\ndead|2\n")
        (self.paths.outbox / "1328").mkdir()
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("quiesce", "publish_once", "ok"))
        self.assertEqual(self.commands.count(PUBLISH_START), 1)
        self.assertEqual(self.state()["reason"], "publish_once")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "publication_pending"))
        self.assertEqual(self.commands.count(PUBLISH_START), 1)

    def test_9_quiesce_clean_runs_the_documented_order(self):
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.inactive_units()
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("intake_off", "quiesce", "ok"))
        expected = [
            [*NS, "systemctl", "disable", "--now", "getzilla-factory-publish-export.timer"],
            ["systemctl", "--user", "disable", "--now", "gz-publish.timer"],
            ["systemctl", "--user", "disable", "--now", "gz-automerge.timer"],
            ["systemctl", "--user", "stop", "gz-automerge.service"],
            [*NS, "systemctl", "disable", "--now", "getzilla-factory-publish-export.path"],
            [*NS, "systemctl", "disable", "--now", "getzilla-factory-intake.path"],
            ["systemctl", "--user", "disable", "--now", "gz-publish.path"],
            [*NS, "systemctl", "stop", "getzilla-factory-worker.service", "getzilla-factory.service",
             "getzilla-factory-intake.service", "getzilla-factory-intake-sync.service",
             "getzilla-factory-publish-select.service", "getzilla-factory-publish-export.service"],
            # systemd 255 flushes the restart counter of a loaded unit only in reset-failed: a stale
            # NRestarts would refuse the restart verification and the early admission of the intake.
            [*NS, "systemctl", "reset-failed", "getzilla-factory-worker.service", "getzilla-factory.service"],
            [*NS, "systemctl", "reset-failed", "getzilla-factory-intake.service"],
            ["systemctl", "--user", "reset-failed", "gz-publish.service"],
        ]
        start = self.commands.calls.index(expected[0])
        self.assertEqual(self.commands.calls[start:start + len(expected)], expected)
        self.assertEqual(self.state()["stage"], "intake_off")
        self.assertEqual((self.commands.count(EXPORT_START), self.commands.count(PUBLISH_START)), (0, 0))

    def test_9b_a_unit_without_a_unit_file_is_tolerated_only_where_the_plan_says_so(self):
        # systemd 255 answers 1, not 5, for enable or disable of a unit that has no unit file.
        disable = ["systemctl", "--user", "disable", "--now", "gz-automerge.timer"]
        enabled = ["systemctl", "--user", "is-enabled", "gz-automerge.timer"]
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.inactive_units()
        self.commands.answer(disable, code=1)
        self.commands.answer(enabled, code=4)
        result = self.step()
        self.assertEqual((result.stage, result.result), ("intake_off", "ok"))
        self.assertEqual(self.commands.count(enabled), 1)
        self.fresh()
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.inactive_units()
        # The same exit code of an installed unit is a failure: nothing after it runs.
        before = len(self.commands.calls)
        self.commands.answer(disable, code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "quiesce_failed"))
        self.assertEqual(self.state()["stage"], "quiesce")
        self.assertEqual([call for call in self.commands.calls[before:] if "disable" in call or "stop" in call][-1],
                         disable)

    def test_9c_a_unit_that_is_not_installed_is_not_running(self):
        # The stand of 2026-12-31: the export path unit was not installed, is-active answered 4
        # (not found) and the quiesce verification refused it on every step. Not installed and
        # inactive both mean that nothing runs; any other answer still refuses.
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.inactive_units()
        self.commands.answer([*NS, "systemctl", "is-active", "getzilla-factory-publish-export.path"], code=4)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("intake_off", "ok", "quiesced"))
        self.fresh()
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        # The same unit still active (exit 0) is a failure: nothing is stopped after it.
        self.commands.answer([*NS, "systemctl", "is-active", "getzilla-factory-publish-export.path"], code=0)
        self.inactive_units()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "quiesce_failed"))
        self.assertEqual(self.state()["stage"], "quiesce")

    def test_9f_an_open_pull_request_of_the_previous_mission_is_a_wait(self):
        # Exit 3 of the publisher is WAIT_PREVIOUS_PR: the coordinator stays in the quiesce, asks the
        # publisher again on the next step without a second export, and leaves when the pull request
        # is merged. Any other answer of a failed publisher is publish_failed.
        status = ["systemctl", "--user", "show", "gz-publish.service", "-p", "ExecMainStatus", "--value"]
        stamp = ["systemctl", "--user", "show", "gz-publish.service", "-p", "ExecMainExitTimestampMonotonic",
                 "--value"]

        def ran(before="", after="999"):
            # The exit of the publisher during this start: the stamps of the step before are replaced.
            self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(stamp)]
            self.commands.answer(stamp, stdout=before, once=True)
            self.commands.answer(stamp, stdout=after)

        for code, answer, expected in ((1, "3\n", "previous_pr_open"), (1, "1\n", "publish_failed"),
                                       (1, "", "publish_failed"), (0, "", "publish_once")):
            with self.subTest(code=code, answer=answer):
                self.fresh()
                self.active("quiesce", reason="qualified")
                self.tasks("")
                self.inactive_units()
                (self.paths.outbox / "1331").mkdir(exist_ok=True)
                ran()
                self.commands.answer(PUBLISH_START, code=code)
                self.commands.answer(status, stdout=answer)
                result = self.step()
                self.assertEqual((result.stage, result.result, result.reason),
                                 ("quiesce", "ok" if code == 0 else "wait", expected))
                self.assertEqual(self.state()["reason"], expected)
        self.fresh()
        self.active("quiesce", reason="previous_pr_open")
        self.tasks("")
        self.inactive_units()
        (self.paths.outbox / "1331").mkdir(exist_ok=True)
        self.commands.answer(PUBLISH_START, code=1, once=True)
        self.commands.answer(status, stdout="3\n")
        for before, after in (("", "5"), ("5", "6")):
            self.commands.answer(stamp, stdout=before, once=True)
        ran("6", "9")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "previous_pr_open"))
        self.assertEqual(self.commands.count(EXPORT_START), 0)
        self.assertEqual(self.state()["reason"], "previous_pr_open")
        # A start that did not run the publisher (the exit did not move) is a failure, not the wait.
        ran("4", "4")
        self.commands.answer(PUBLISH_START, code=1, once=True)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "publish_failed"))
        self.active("quiesce", reason="previous_pr_open")
        # The wait does not depend on a folder in the outbox: only the answer 0 of the publisher ends it.
        shutil.rmtree(self.paths.outbox / "1331")
        ran("9", "12")
        self.commands.answer(PUBLISH_START, code=1, once=True)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "previous_pr_open"))
        self.assertEqual(self.commands.count(EXPORT_START), 0)
        self.commands.answer(PUBLISH_START, code=0)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "publish_once"))
        self.assertEqual(self.commands.count(EXPORT_START), 0)
        self.assertEqual(self.state()["reason"], "publish_once")

    def test_9e_the_user_publisher_is_treated_like_the_deployed_units(self):
        # The publisher unit of the user answers 4 when it is not installed and 1 when it failed:
        # the first is inactive, the second still refuses the quiesce.
        publisher = ["systemctl", "--user", "is-active", "gz-publish.service"]
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.inactive_units()
        self.commands.answer(publisher, code=4)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("intake_off", "ok", "quiesced"))
        self.fresh()
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.commands.answer(publisher, code=1)
        self.inactive_units()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "quiesce_failed"))

    def test_9d_a_quiesce_tried_again_does_not_publish_a_second_time(self):
        # The export and the publication run once before the stand is stopped; a quiesce that
        # failed (and is tried again by the next step) does not run them again on every try.
        self.active("quiesce", reason="qualified")
        self.tasks("")
        self.inactive_units()
        disable = ["systemctl", "--user", "disable", "--now", "gz-automerge.timer"]
        self.commands.answer(disable, code=1, once=True)
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("quiesce", "publish_once", "ok", "publish_once"))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "wait", "quiesce_failed"))
        self.assertEqual((self.state()["stage"], self.state()["reason"]), ("quiesce", "quiesce_failed"))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("intake_off", "ok", "quiesced"))
        self.assertEqual((self.commands.count(EXPORT_START), self.commands.count(PUBLISH_START)), (1, 1))


class TransitionTests(StepCase):
    def test_10_intake_off_failure_blocks_without_release(self):
        self.active("intake_off", reason="quiesced")
        script = f"/opt/getzilla-factory/releases/{PREVIOUS}/repository/factory/runtime/gf_deploy.sh"
        self.commands.answer([*NS, "bash", script, "intake-off", PREVIOUS], code=7)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "intake_off_failed"))
        state = self.state()
        self.assertEqual((state["stage"], state["reason"]), ("blocked", "intake_off_failed"))
        self.assertEqual(self.deploy_calls("release"), [])
        self.assertEqual(self.deploy_calls("packet-worker"), [])
        self.assertEqual(self.commands.count([*NS, "bash", script, "intake-off", PREVIOUS]), 1)

    def rollback_answers(self):
        self.installed(PREVIOUS)
        self.worker(text=PREVIOUS_TEXT)
        # The rollback quiets the stand again: every unit reads inactive.
        self.inactive_units()

    def test_11_release_failure_rolls_back_with_previous_release_and_issue(self):
        self.active("release", reason="quiesced")
        self.installed(PREVIOUS)
        self.qualified_tip()
        self.commands.answer(self.deploy_prefix(TIP, "release", TIP), code=3)
        self.rollback_answers()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "release_failed"))
        state = self.state()
        self.assertEqual((state["stage"], state["reason"]), ("blocked", "release_failed"))
        self.assertEqual(len(self.deploy_calls("release")), 1)
        self.assertEqual(self.deploy_calls("release")[0][12:14], ["release", TIP])
        worker = self.deploy_calls("packet-worker")[-1]
        self.assertEqual(worker[12:16], ["packet-worker", PREVIOUS, REF, "100"])
        self.assertEqual(self.deploy_calls("intake")[-1][12:14], ["intake", PREVIOUS])
        self.assertEqual(self.deploy_calls("restart")[-1][12], "restart")
        # The rollback restores the units of the stand; the intake is started by the idle rules
        # only while the restored issue has no task.
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.assertEqual(self.commands.count([*NS, "systemctl", "enable", "--now",
                                              "getzilla-factory-publish-export.timer"]), 1)

    def test_11b_the_release_applies_the_migrations_before_the_restart(self):
        # The server is ready only on a complete schema: the release applies the migrations of
        # the tip after its units and before the restart verifies the worker.
        self.active("release", reason="quiesced")
        self.installed(PREVIOUS)
        self.qualified_tip()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("rebind", "ok", "released"))
        stages = [call[12:] for call in self.commands.calls
                  if len(call) > 12 and call[10] == "bash" and call[11].endswith("gf_deploy.sh")]
        self.assertEqual(stages, [["release", TIP], ["clone", TIP], ["units", TIP], ["bootstrap", "factory_lab"]])
        self.assertEqual(self.state()["stage"], "rebind")
        # The event of the release names the run and its evidence: the qualification it read again.
        event = self.journal()[-1]
        self.assertEqual((event["status"], event["run_id"], event["evidence_ref"], event["exact_sha"]),
                         ("PASS", 77, "github.com/" + REPO + "/actions/runs/77/attempts/1", TIP))

    def test_11c_a_failed_bootstrap_blocks_the_release_like_a_failed_stage(self):
        self.active("release", reason="quiesced")
        self.installed(PREVIOUS)
        self.qualified_tip()
        self.commands.answer(self.deploy_prefix(TIP, "bootstrap", "factory_lab"), code=1)
        self.rollback_answers()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "release_failed"))
        self.assertEqual([(event["status"], event["reason_code"]) for event in self.journal()[-1:]],
                         [("FAIL", "release_failed")])
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:14], ["packet-worker", PREVIOUS])

    def test_11d_a_stored_release_that_is_not_qualified_deploys_nothing(self):
        # The store is written through the ordinary runtime login: a stored release stage is not a
        # proof. The release reads the qualification again and refuses the document before any
        # deployment command: a failed run, a moved base tip, a failing evidence, a missing evidence.
        self.installed(PREVIOUS)
        cases = (("failed_run", TIP, "failure", "pass", True), ("tip_moved", OTHER, "success", "pass", True),
                 ("evidence_failed", TIP, "success", "failure", True),
                 ("evidence_missing", TIP, "success", "pass", False))
        for name, base_tip, conclusion, status, evidence in cases:
            with self.subTest(name=name):
                self.fresh()
                self.clear()
                self.installed(PREVIOUS)
                self.active("release", reason="quiesced")
                self.remote_tip(base_tip)
                self.push_run(conclusion=conclusion)
                if evidence:
                    self.evidence(head=TIP, status=status)
                before = len(self.commands.calls)
                result = self.step()
                self.assertEqual((result.stage, result.result, result.reason),
                                 ("blocked", "blocked", "release_unqualified"), name)
                self.assertEqual(self.deploy_calls("release"), [], name)
                self.assertEqual(self.commands.count(["git", "-C", SOURCE, "archive"]), 0, name)
                self.assertFalse(any("nsenter" in call for call in self.commands.calls[before:]), name)
                state = self.state()
                self.assertEqual((state["stage"], state["reason"]), ("blocked", "release_unqualified"), name)
                self.assertEqual([(event["status"], event["reason_code"]) for event in self.journal()[-1:]],
                                 [("FAIL", "release_unqualified")], name)
                self.assertEqual(continuation.status_of("blocked", "release_unqualified"), "FAIL", name)

    def test_11e_a_stored_stage_that_does_not_match_the_stand_is_refused_before_any_command(self):
        # Another installed release than the document acts on, or another selector issue: refused.
        self.installed(OTHER)
        self.active("release", reason="quiesced")
        self.qualified_tip()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "stage_untrusted"))
        self.assertEqual(self.deploy_calls("release"), [])
        self.assertEqual(self.commands.count(["gh", "run", "download"]), 0)
        self.assertEqual(self.state()["reason"], "stage_untrusted")
        for stage, document in (("rebind", dict(issue=None, reason="released")),
                                ("restart", dict(issue=101, reason="rebound")),
                                ("resume", dict(issue=101, reason="restarted")),
                                ("intake_off", dict(issue=None, reason="quiesced"))):
            with self.subTest(stage=stage):
                self.fresh()
                self.clear()
                self.installed(OTHER)
                self.active(stage, **document)
                result = self.step()
                self.assertEqual((result.stage, result.result, result.reason),
                                 ("blocked", "blocked", "stage_untrusted"), stage)
                self.assertFalse(any("nsenter" in call for call in self.commands.calls), stage)
                self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0, stage)
        # After the release the selector names the new issue: a restart document with another
        # issue than the stand has is refused the same way.
        self.fresh()
        self.clear()
        self.installed(TIP)
        self.active("restart", issue=101, reason="rebound")
        result = self.step()
        self.assertEqual(result.reason, "stage_untrusted")
        self.assertEqual(self.deploy_calls("restart"), [])

    def test_11f_a_rollback_goes_only_to_a_commit_of_the_base_history(self):
        # The rollback target comes from the document: a commit outside the history of the base
        # branch is not deployed, and the stage blocks with rollback_failed.
        self.active("release", reason="quiesced")
        self.installed(PREVIOUS)
        self.qualified_tip()
        self.commands.answer(self.deploy_prefix(TIP, "release", TIP), code=3)
        self.rollback_answers()
        self.commands.answer(["git", "-C", SOURCE, "merge-base", "--is-ancestor", PREVIOUS, TIP], code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "rollback_failed"))
        self.assertEqual(len(self.deploy_calls("release")), 1)
        self.assertEqual(self.deploy_calls("packet-worker"), [])
        self.assertEqual(self.commands.count(INTAKE_START), 0)

    def test_11g_a_release_whose_step_was_interrupted_runs_its_stages_again(self):
        # gf_deploy.sh moves current in its release stage, before clone, units and bootstrap run. A
        # step that was stopped after that (or whose state write the database refused) leaves the
        # target installed and the document at release. The qualification is read again and every
        # deployment stage runs again (they are idempotent: nothing stays half deployed, nothing
        # is skipped), then the transition goes on to rebind, restart and resume.
        self.installed(TIP)
        self.qualified_tip()
        self.active("release", reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("rebind", "release", "ok", "released"))
        stages = [call[12:] for call in self.commands.calls
                  if len(call) > 12 and call[10] == "bash" and call[11].endswith("gf_deploy.sh")]
        self.assertEqual(stages, [["release", TIP], ["clone", TIP], ["units", TIP], ["bootstrap", "factory_lab"]])
        self.assertEqual(self.state()["stage"], "rebind")
        event = self.journal()[-1]
        self.assertEqual((event["stage"], event["status"], event["reason_code"], event["run_id"]),
                         ("rebind", "PASS", "released", 77))
        self.fresh()
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("restart", "ok", "rebound"))
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", TIP, REF, "101"])
        self.selector_issue(101)
        self.worker()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("resume", "ok", "restarted"))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "ok", "resumed"))
        # Resume enables the units and starts no intake: the intake refuses while a document is
        # active. The next step starts it from idle, because the bound issue has no task, and the
        # intake gives it one.
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.remote_tip(TIP)
        seen = []
        self.commands.on(INTAKE_START, lambda argv: (seen.append(self.state()["stage"]), self.bound(100, 101)))
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("idle", "intake", "ok", "intake_started"))
        self.assertEqual((seen, self.commands.count(INTAKE_START)), (["idle"], 1))
        event = self.journal()[-1]
        self.assertEqual((event["stage"], event["status"], event["reason_code"], event["evidence_ref"]),
                         ("idle", "PASS", "intake_started", f"github.com/{REPO}/issues/101"))
        # The same state without a readable qualification is refused and nothing is deployed.
        self.fresh()
        self.clear()
        self.installed(TIP)
        self.remote_tip(TIP)
        self.push_run(conclusion="failure")
        self.active("release", reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason),
                         ("blocked", "blocked", "release_unqualified"))
        self.assertEqual(self.deploy_calls("release"), [])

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
        state = self.state()
        self.assertEqual((state["stage"], state["issue"]), ("restart", 101))
        self.fresh()
        self.rollback_answers()
        self.installed(TIP)
        self.active("rebind", issue=None, reason="released")
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T12:00:00Z")
        self.commands.answer(self.deploy_prefix(TIP, "packet-worker", TIP, REF, "101"), code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "rebind_failed"))
        self.assertEqual(len(self.deploy_calls("release")), 1)
        self.assertEqual(self.deploy_calls("release")[-1][12:14], ["release", PREVIOUS])
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", PREVIOUS, REF, "100"])
        self.assertEqual(self.deploy_calls("intake")[-1][12:14], ["intake", PREVIOUS])

    def test_12b_transition_b_keeps_its_issue_only_while_the_intake_would_admit_it(self):
        # The issue of transition B comes from its document: at the rebind it must still be open,
        # labelled, admissible and without a task. One that got a task is refused (rollback to the
        # previous issue); an answer GitHub does not give is a wait, never a bind.
        self.installed(PREVIOUS)
        self.issues([101], bound=(100, 101))
        self.rollback_answers()
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "issue_changed"))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", PREVIOUS, REF, "100"])
        self.assertEqual(self.state()["reason"], "issue_changed")
        self.assertEqual(continuation.status_of("blocked", "issue_changed"), "FAIL")
        self.fresh()
        self.clear()
        self.installed(PREVIOUS)
        # The first matching rule wins: GitHub does not answer the issue list.
        self.commands.answer(ISSUE_LIST, code=1)
        self.issues([101], bound=(100,))
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("rebind", "wait", "issue_unavailable"))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        self.assertEqual(self.deploy_calls("packet-worker"), [])
        # An issue that left the open labelled list (closed, deleted, unlabelled) is refused too.
        self.fresh()
        self.clear()
        self.issues([102], bound=(100,))
        self.rollback_answers()
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "issue_changed"))
        self.assertEqual(self.commands.count(["gh", "issue", "edit", "101", "-R", REPO]), 0)
        # The issue the rule still admits: the label cycle and the bind run.
        self.fresh()
        self.clear()
        self.installed(PREVIOUS)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result), ("restart", "rebind", "ok"))
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", PREVIOUS, REF, "101"])

    def test_12c_a_rebind_whose_selector_already_moved_runs_again(self):
        # The bind ran and its state write was lost (a step that was stopped after the selector
        # changed, or a write the database refused): the selector names the new issue and the
        # document still says rebind. The selector names exactly the issue this rebind binds, so
        # the step is trusted; the bind runs again and the transition goes on to restart.
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        self.selector_issue(101)
        self.active("rebind", issue=None, reason="released")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("restart", "ok", "rebound"))
        self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", TIP, REF, "101"])
        self.assertEqual(self.state()["issue"], 101)
        # Transition B the same way, under its own admission check.
        self.fresh()
        self.clear()
        self.installed(PREVIOUS)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        self.selector_issue(101)
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="quiesced")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("restart", "ok", "rebound"))
        # A selector that names neither the previous issue nor the issue this rebind binds is refused.
        self.fresh()
        self.clear()
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.selector_issue(102)
        self.active("rebind", issue=None, reason="released")
        result = self.step()
        self.assertEqual(result.reason, "stage_untrusted")
        self.assertEqual(self.deploy_calls("packet-worker"), [])

    def test_12d_the_label_cycle_refuses_a_label_another_actor_applied(self):
        # The cycle re-applies the label with the credentials of the operator: it runs only for a
        # label the owner applied, and never turns the label of another actor into an approval.
        history = ["gh", "api", f"repos/{REPO}/issues/101/events?per_page=100"]
        self.commands.answer(history, stdout=pages(labelled(1, "2026-12-30T11:00:00Z", {"login": "someone", "id": 7})))
        with unittest.mock.patch.object(coordinator, "_owner_labelled", side_effect=self.real_owner_labelled):
            self.assertIs(coordinator._label_cycle(self.commands, 101, lambda: self.now, self.sleep, self.paths), False)
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        self.assertFalse((self.paths.hold.parent / REFRESH).exists())

    def test_12e_a_label_refresh_a_stopped_step_left_is_completed_by_the_next_step(self):
        # The cycle records the refresh (the issue and the owner label event it verified) before it
        # removes the label. GitHub refuses every addition here: the stage fails and rolls back, and
        # the record stays. The next step reads the history: the owner event, then one removal by
        # the same account. It adds the label again from the record, clears it, and only then decides.
        self.rollback_answers()
        self.installed(TIP)
        self.remote_tip(TIP)
        self.issues([101], bound=(100,))
        self.commands.answer(STATE_101, stdout='{"state":"OPEN"}')
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T11:00:00Z")
        self.commands.answer(ADD_101, code=1)
        self.active("rebind", issue=None, reason="released")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "rebind_failed"))
        self.assertEqual(self.commands.count(ADD_101), coordinator.LABEL_ADD_TRIES)
        self.assertEqual(self.record(), {"issue": 101, "event": 1})
        # A stand where the step stopped right after the removal: the history shows it.
        self.fresh()
        self.installed(TIP)
        self.remote_tip(TIP)
        self.issues([101], bound=(100,))
        self.commands.answer(STATE_101, stdout='{"state":"OPEN"}')
        self.commands.answer(HISTORY_101, stdout=pages(labelled(1, "2026-12-30T11:00:00Z"),
                                                       unlabelled(3, "2026-12-30T11:00:03Z")))
        result = self.step()
        self.assertEqual(self.commands.count(ADD_101), 1)
        self.assertFalse((self.paths.hold.parent / REFRESH).exists())
        # The approved issue is labelled again and the idle rules take it as transition B.
        self.assertEqual((result.stage, result.result, result.reason), ("quiesce", "ok", "rebind_needed"))
        self.assertEqual(self.state()["issue"], 101)

    def test_12f_the_refresh_record_decides_from_the_history_never_from_its_presence(self):
        # The record alone adds nothing: the history must still show the recorded owner event and
        # one removal by the same account. Another actor's label, a closed issue, a record that is
        # not of this contract: nothing is added. No answer from GitHub: the record stays.
        def stand(history=None, state='{"state":"OPEN"}'):
            self.commands = FakeCommands()
            if history is not None:
                self.commands.answer(HISTORY_101, stdout=history)
            self.commands.answer(STATE_101, stdout=state)
            self.paths.hold.parent.joinpath(REFRESH).write_text(
                json.dumps({"issue": 101, "event": 1}), encoding="utf-8")

        removed = pages(labelled(1, "2026-12-30T11:00:00Z"), unlabelled(3, "2026-12-30T11:00:03Z"))
        stand(removed)
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertEqual(self.commands.count(ADD_101), 1)
        self.assertFalse((self.paths.hold.parent / REFRESH).exists())
        # Nothing was removed (the removal command failed): the record is cleared and nothing added.
        stand(pages(labelled(1, "2026-12-30T11:00:00Z")))
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        # Another actor labelled the issue after the removal: that label is not replaced.
        stand(pages(labelled(1, "2026-12-30T11:00:00Z"), unlabelled(3, "2026-12-30T11:00:03Z"),
                    labelled(4, "2026-12-30T11:00:10Z", {"login": "someone", "id": 7})))
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        # The removal was by another account than the one that applied the owner label.
        stand(pages(labelled(1, "2026-12-30T11:00:00Z"),
                    unlabelled(3, "2026-12-30T11:00:03Z", {"login": "someone", "id": 7})))
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        # The owner closed the issue: the label is not added to it.
        stand(removed, state='{"state":"CLOSED"}')
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        # GitHub did not answer the history: the record stays for the next step.
        stand()
        self.commands.answer(HISTORY_101, code=1)
        self.assertFalse(coordinator._finish_refresh(self.commands, self.paths))
        self.assertTrue((self.paths.hold.parent / REFRESH).exists())
        self.commands = FakeCommands()
        self.commands.answer(HISTORY_101, stdout=removed)
        self.commands.answer(STATE_101, code=1)
        self.assertFalse(coordinator._finish_refresh(self.commands, self.paths))
        self.assertTrue((self.paths.hold.parent / REFRESH).exists())
        # A record that is not of this contract is removed, and the addition that GitHub refuses
        # leaves the record.
        self.paths.hold.parent.joinpath(REFRESH).write_text("{not json", encoding="utf-8")
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertFalse((self.paths.hold.parent / REFRESH).exists())
        stand(removed)
        self.commands.answer(ADD_101, code=1)
        self.assertFalse(coordinator._finish_refresh(self.commands, self.paths))
        self.assertTrue((self.paths.hold.parent / REFRESH).exists())
        # Nothing recorded: nothing is read.
        self.paths.hold.parent.joinpath(REFRESH).unlink()
        self.commands = FakeCommands()
        self.assertTrue(coordinator._finish_refresh(self.commands, self.paths))
        self.assertEqual(self.commands.calls, [])

    def test_12g_a_label_history_github_does_not_answer_is_a_wait_never_a_rollback(self):
        # The tri-state of the label read: None (no answer) is not a refusal. The rebind waits and
        # reads again; nothing is removed, bound or rolled back.
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.commands.answer(HISTORY_101, code=1)
        self.active("rebind", issue=None, reason="released")
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("rebind", "wait", "label_unavailable"))
        self.assertEqual((self.state()["stage"], self.state()["reason"]), ("rebind", "label_unavailable"))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        self.assertEqual(self.deploy_calls("packet-worker"), [])
        self.assertEqual(self.deploy_calls("release"), [])
        self.assertEqual(continuation.status_of("wait", "label_unavailable"), "RETRY")
        self.assertFalse((self.paths.hold.parent / REFRESH).exists())
        # The update time of the issue that GitHub does not answer is a wait the same way.
        self.fresh()
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.commands.answer(HISTORY_101, stdout=pages(labelled(1, "2026-12-30T11:00:00Z")))
        self.commands.answer(["gh", "issue", "view", "101", "-R", REPO], code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("rebind", "wait", "label_unavailable"))
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        self.assertEqual(self.deploy_calls("release"), [])

    def test_12h_transition_b_binds_no_issue_to_a_release_the_base_has_left(self):
        # The stand of 2026-12-31 19:39 UTC: transition B ran while a merge moved the base. The
        # rebind reads the tip of the base first: a moved tip sends the document back to idle
        # with one event, nothing is bound, and the idle rules qualify the new tip.
        self.installed(PREVIOUS)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="intake_off")
        self.remote_tip(TIP)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "ok", "tip_moved"))
        self.assertEqual(self.state()["stage"], "idle")
        self.assertEqual(self.deploy_calls("packet-worker"), [])
        self.assertEqual(self.commands.count(["gh", "issue", "edit"]), 0)
        self.assertEqual([(event["stage"], event["status"], event["reason_code"]) for event in self.journal()[-1:]],
                         [("idle", "PASS", "tip_moved")])
        # The idle rules then qualify the new tip; the issue stays open and labelled for later.
        self.push_run(tip=TIP)
        self.evidence(head=TIP)
        self.tasks(STAND_INVENTORY)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "ok", "base_moved"))
        # A tip GitHub or git does not answer is a wait, never a bind and never a move.
        self.fresh()
        self.clear()
        self.installed(PREVIOUS)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        self.active("rebind", target=PREVIOUS, previous=PREVIOUS, issue=101, reason="intake_off")
        prefix = ["git", "-C", SOURCE, "ls-remote"]
        self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(prefix)]
        self.commands.answer(prefix, code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("rebind", "wait", "base_unavailable"))
        self.assertEqual(self.deploy_calls("packet-worker"), [])

    def test_11h_the_rollback_restores_the_quiet_cutover_before_the_selector(self):
        # gf_deploy.sh refuses a change of the issue while the intake units exist (packet cutover
        # not quiescent). In transition B the rebind installed them; a restart verification that
        # fails then rolls back to the previous issue: the rollback quiets the stand and removes the
        # intake units first, or the real stage refuses and the stand blocks with rollback_failed.
        self.cutover_guard()
        old_text = f"Factory packet v2 {PREVIOUS} {INVOCATION} {REF} issue=100"
        self.remote_tip(PREVIOUS)
        self.installed(PREVIOUS)
        self.issues([101], bound=(100,))
        self.issue_101_events("2026-12-30T11:00:00Z", "2026-12-30T12:00:00Z")
        self.tasks(STAND_INVENTORY)
        self.inactive_units()
        self.worker(text=old_text)
        path = [("quiesce", "rebind_needed"), ("quiesce", "publish_once"), ("intake_off", "quiesced"),
                ("rebind", "intake_off"), ("restart", "rebound")]
        for stage, reason in path:
            result = self.step()
            self.assertEqual((result.stage, result.reason), (stage, reason), reason)
        self.selector_issue(101)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "restart_failed"))
        calls = self.commands.calls
        # The intake-off of the forward flow (the installed script) and the one of the rollback (toolkit).
        removals = [n for n, call in enumerate(calls) if call[12:13] == ["intake-off"] or call[8:9] == ["intake-off"]]
        restores = [n for n, call in enumerate(calls) if call[12:16] == ["packet-worker", PREVIOUS, REF, "100"]]
        self.assertEqual((len(removals), len(restores)), (2, 1))
        self.assertLess(removals[-1], restores[0])
        # The rollback quiets the stand again before it removes the intake units (three system
        # disables per quiesce: the export timer and the two path units).
        disables = [n for n, call in enumerate(calls) if call[6:9] == ["systemctl", "disable", "--now"]]
        self.assertEqual(len(disables), 6)
        self.assertLess(disables[-1], removals[-1])
        self.assertEqual(self.deploy_calls("restart")[-1][12:13], ["restart"])


class RestartResumeTests(StepCase):
    def test_13_restart_verification(self):
        cases = (("other_base", f"Factory packet v2 {'e' * 40} {INVOCATION} {REF} issue=101", "0", 0),
                 ("other_issue", f"Factory packet v2 {TIP} {INVOCATION} {REF} issue=999", "0", 0),
                 ("restarts", TIP_TEXT, "2", 0),
                 ("not_ready", TIP_TEXT, "0", 1))
        for name, text, restarts, ready_code in cases:
            with self.subTest(name=name):
                self.fresh()
                self.selector_issue(101)
                self.inactive_units()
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
                self.assertEqual(len(self.sleeps), coordinator.RESTART_BOUND // coordinator.RESTART_POLL, name)
                worker = self.deploy_calls("packet-worker")[-1]
                self.assertEqual(worker[12:16], ["packet-worker", PREVIOUS, REF, "100"], name)
                state = self.state()
                self.assertEqual((state["stage"], state["reason"]), ("blocked", "restart_failed"), name)
        self.fresh()
        self.selector_issue(101)
        self.active("restart", issue=101, reason="rebound")
        self.installed(TIP)
        self.worker()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("resume", "ok", "restarted"))
        self.assertEqual(self.sleeps, [])
        self.assertEqual(self.state()["stage"], "resume")

    def test_14_resume_writes_idle_before_the_intake_starts(self):
        self.selector_issue(101)
        self.active("resume", issue=101, reason="restarted", since=NOW - 50)
        self.installed(TIP)
        seen = []
        self.commands.on(INTAKE_START, lambda argv: seen.append(self.state()["stage"]))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "ok", "resumed"))
        self.assertEqual(seen, [])
        self.assertEqual(self.state()["stage"], "idle")
        receipt, idle = self.journal()[-2:]
        self.assertEqual((receipt["stage"], receipt["action"], receipt["status"]), ("resume", "resume", "PASS"))
        self.assertEqual((receipt["duration"], receipt["issue"]), (50, 101))
        self.assertEqual((idle["stage"], idle["action"], idle["status"], idle["reason_code"]),
                         ("idle", "resume", "PASS", "idle"))
        self.assertEqual(self.commands.count([*NS, "systemctl", "enable", "--now",
                                              "getzilla-factory-publish-export.timer"]), 1)
        self.assertEqual(self.commands.count(["systemctl", "--user", "enable", "--now", "gz-publish.timer"]), 1)
        # Resume enables the units and starts no intake: the intake refuses while a document is
        # active. The next step starts it from idle, because the bound issue has no task.
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.remote_tip(TIP)
        self.issues([101], bound=(100,))
        self.commands.on(INTAKE_START, lambda argv: self.bound(100, 101))
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("idle", "intake", "ok", "intake_started"))
        self.assertEqual(seen, ["idle"])
        self.assertEqual(self.commands.count(INTAKE_START), 1)

    def test_14b_a_failed_intake_start_is_tried_again_and_then_blocks(self):
        # The bound issue has no task after the intake was started: the start failed, or the oneshot
        # ended with 0 and no task (a scan deferred under a GitHub rate limit). Idle starts the
        # intake again from idle, bounded like a transition; then the stand blocks for an operator.
        self.remote_tip(TIP)
        self.installed(TIP)
        self.selector_issue(101)
        self.issues([101], bound=(100,))
        self.commands.answer(INTAKE_START, code=1)
        first = self.step()
        self.assertEqual((first.stage, first.action, first.result, first.reason),
                         ("blocked", "intake", "blocked", "intake_failed"))
        stored = self.state()
        self.assertEqual((stored["stage"], stored["reason"], stored["target"], stored["previous"], stored["issue"],
                          stored["attempt"]), ("blocked", "intake_failed", TIP, TIP, 101, 1))
        self.assertEqual([(event["status"], event["reason_code"]) for event in self.journal()[-1:]],
                         [("FAIL", "intake_failed")])
        self.assertEqual(continuation.status_of("blocked", "intake_failed"), "FAIL")
        # The second try starts from idle: the record of the failed try is cleared first. Exit 0 of
        # the service is not a success when the issue still has no task.
        self.commands.answer(INTAKE_START, code=0)
        second = self.step()
        self.assertEqual((second.stage, second.result, second.reason), ("blocked", "blocked", "intake_failed"))
        self.assertEqual(self.state()["attempt"], 2)
        self.assertEqual([(event["stage"], event["status"], event["reason_code"]) for event in self.journal()[-2:]],
                         [("idle", "PASS", "intake_retry"), ("blocked", "FAIL", "intake_failed")])
        # The intake takes the issue: one PASS that names the issue, and the stand is idle.
        self.commands.on(INTAKE_START, lambda argv: self.bound(100, 101))
        third = self.step()
        self.assertEqual((third.stage, third.action, third.result, third.reason),
                         ("idle", "intake", "ok", "intake_started"))
        self.assertEqual(self.state()["stage"], "idle")
        self.assertEqual([(event["status"], event["reason_code"], event["evidence_ref"])
                          for event in self.journal()[-2:]],
                         [("PASS", "intake_retry", None), ("PASS", "intake_started", f"github.com/{REPO}/issues/101")])
        # No task after three starts: the bound is spent and no fourth start is made.
        self.fresh()
        self.clear()
        self.remote_tip(TIP)
        self.installed(TIP)
        self.selector_issue(101)
        self.issues([101], bound=(100,))
        self.commands.answer(INTAKE_START, code=0)
        for attempt in (1, 2, 3):
            result = self.step()
            self.assertEqual((result.result, result.reason), ("blocked", "intake_failed"), attempt)
            self.assertEqual(self.state()["attempt"], attempt, attempt)
        fourth = self.step()
        self.assertEqual((fourth.stage, fourth.result, fourth.reason), ("blocked", "blocked", "attempts_exhausted"))
        self.assertEqual((self.state()["reason"], self.state()["attempt"]), ("attempts_exhausted", 3))
        self.assertEqual(self.commands.count(INTAKE_START), 3)
        self.assertEqual(self.step().reason, "attempts_exhausted")
        self.assertEqual(self.commands.count(INTAKE_START), 3)

    def test_14c_the_intake_is_started_only_for_a_bound_issue_without_a_task(self):
        # A bound issue that has its task starts nothing; a disabled cycle unit is repaired first;
        # a database that does not answer after a start counts nothing.
        self.remote_tip(TIP)
        self.installed(TIP)
        self.selector_issue(101)
        self.issues([], bound=(100, 101))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.fresh()
        self.clear()
        self.remote_tip(TIP)
        self.installed(TIP)
        self.selector_issue(101)
        self.issues([101], bound=(100,))
        self.commands.answer(["systemctl", "is-enabled", "getzilla-factory-intake.path"], code=1, once=True)
        self.commands.on(INTAKE_START, lambda argv: self.bound(100, 101))
        result = self.step()
        self.assertEqual((result.action, result.reason), ("repair", "units_restored"))
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        result = self.step()
        self.assertEqual((result.action, result.reason), ("intake", "intake_started"))
        self.assertEqual(self.commands.count(INTAKE_START), 1)
        # A database that does not answer after the start: the outcome is unknown, nothing is counted.
        self.fresh()
        self.clear()
        self.remote_tip(TIP)
        self.installed(TIP)
        self.selector_issue(101)
        self.issues([101], bound=(100,))
        self.commands.on(INTAKE_START, lambda argv: self.bound(code=1))
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("idle", "intake", "wait", "intake_unverified"))
        self.assertEqual(self.journal(), [])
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
        self.active("quiesce", reason="publish_once")
        self.tasks("")
        self.inactive_units()
        document = self.state()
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
        document = self.state()
        before = len(self.commands.calls)
        self.step()
        first = self.commands.calls[before:]
        self.write_doc(document)
        before = len(self.commands.calls)
        self.step()
        self.assertEqual(self.commands.calls[before:], first)

    def test_16_kill_and_restart_resumes_the_stage_from_the_real_state(self):
        self.qualified_tip()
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
        self.selector_issue(101)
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
        self.push_run(conclusion="failure", attempt=3)
        self.step()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))
        state = self.state()
        self.assertEqual((state["attempt"], state["reason"]), (3, "attempts_exhausted"))
        before = len(self.commands.calls)
        records = len(self.journal())
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))
        self.assertEqual([call for call in self.commands.calls[before:] if "variable" in call], [])
        # A step that decides again what is already stored records nothing (no event without a change).
        self.assertEqual(len(self.journal()), records)
        self.fresh()
        self.paths.hold.touch()
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        self.assertEqual(coordinator.main(["gz_continue.py", "release"], self.paths, self.memory.connect,
                                           lambda: self.now), 0)
        self.assertFalse(self.paths.hold.exists())
        state = self.state()
        self.assertEqual((state["stage"], state["attempt"]), ("idle", 0))
        result = self.step()
        self.assertEqual((result.stage, result.reason), ("qualify", "base_moved"))
        state = self.state()
        self.assertEqual(state["attempt"], 1)

    def test_17b_transition_b_is_bounded_per_release_and_issue(self):
        # Three failures of transition B for the same release and issue: the blocked document of
        # each try counts the attempt, the fourth is refused with attempts_exhausted until the
        # operator runs release (or another issue becomes the next one).
        old_text = f"Factory packet v2 {TIP} {INVOCATION} {REF} issue=100"
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([101], bound=(100,))
        self.worker(text=old_text)
        self.inactive_units()
        for attempt in (1, 2, 3):
            result = self.step()
            self.assertEqual((result.stage, result.reason), ("quiesce", "rebind_needed"), attempt)
            self.assertEqual(self.state()["attempt"], attempt)
            # The bind moved the selector; the restart verification fails and the stand rolls back to 100.
            self.selector_issue(101)
            self.active("restart", target=TIP, previous=TIP, issue=101, attempt=attempt, reason="rebound")
            result = self.step()
            self.assertEqual((result.stage, result.reason), ("blocked", "restart_failed"), attempt)
            self.assertEqual(self.deploy_calls("packet-worker")[-1][12:16], ["packet-worker", TIP, REF, "100"], attempt)
            self.selector_issue(100)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))
        state = self.state()
        self.assertEqual((state["attempt"], state["reason"], state["issue"]), (3, "attempts_exhausted", 101))
        records = len(self.journal())
        result = self.step()
        self.assertEqual(result.reason, "attempts_exhausted")
        self.assertEqual(len(self.journal()), records)
        # The operator releases: the bound restarts at 1.
        self.assertEqual(coordinator.main(["gz_continue.py", "release"], self.paths, self.memory.connect,
                                           lambda: self.now), 0)
        result = self.step()
        self.assertEqual((result.stage, result.reason, self.state()["attempt"]), ("quiesce", "rebind_needed", 1))


class StaticTests(StepCase):
    def test_18_unit_templates(self):
        service = (ROOT / "factory" / "runtime" / "gz-continue.service.in").read_text()
        for line in (
            "ExecStart=/opt/getzilla-factory/current/venv/bin/python -IB "
            "/opt/getzilla-factory/current/repository/scripts/gz_continue.py run",
            "Type=simple",
            "Restart=always",
            "UMask=0077",
            "EnvironmentFile=%h/.config/getzilla/factory-runtime.env",
            "WorkingDirectory=/opt/getzilla-factory/current/repository",
        ):
            self.assertIn(line, service)
        # Every privileged command of the coordinator is a sudo -n of the stand: with
        # NoNewPrivileges the service manager forbids exactly that (proved on the stand).
        self.assertNotRegex(service, r"(?m)^NoNewPrivileges=(yes|true|1)")
        self.assertTrue(all(call[0] != "sudo" or call[1] == "-n" for step in (self.quiesce_calls(),)
                            for call in step))
        # The timer is the recovery only: it starts the service again long after it stopped.
        timer = (ROOT / "factory" / "runtime" / "gz-continue.timer.in").read_text()
        for line in ("OnActiveSec=30s", "OnUnitInactiveSec=5min", "AccuracySec=15s", "Unit=gz-continue.service",
                     "[Install]", "WantedBy=timers.target"):
            self.assertIn(line, timer)
        # The publisher reads the hold from the store with the runtime role and keeps its isolation.
        publisher = (ROOT / "factory" / "runtime" / "gz-publish.service.in").read_text()
        self.assertIn("EnvironmentFile=%h/.config/getzilla/factory-runtime.env", publisher)
        self.assertIn("NoNewPrivileges=true", publisher)

    def quiesce_calls(self):
        return [argv for argv, _ in coordinator._quiesce_commands()]

    def test_19_failed_commands_log_the_code_only(self):
        self.active("intake_off", reason="quiesced")
        script = f"/opt/getzilla-factory/releases/{PREVIOUS}/repository/factory/runtime/gf_deploy.sh"
        self.commands.answer([*NS, "bash", script, "intake-off", PREVIOUS], code=7,
                             stdout="fatal: ghp_SECRETMARKER rejected")
        buffer = io.StringIO()
        # The CLI entry with the fake commands: the stand of the test, not the real one.
        with contextlib.redirect_stdout(buffer), unittest.mock.patch.object(coordinator, "command", self.commands):
            code = coordinator.main(["gz_continue.py", "step"], self.paths, self.memory.connect)
        self.assertEqual(code, 1)
        printed = buffer.getvalue()
        self.assertIn('"result": "blocked"', printed)
        self.assertIn("intake_off_failed", printed)
        self.assertNotIn("SECRETMARKER", printed)
        self.assertNotIn("SECRETMARKER", json.dumps(self.journal()))
        record = self.journal()[-1]
        self.assertEqual((record["status"], record["reason_code"]), ("BLOCKED", "intake_off_failed"))

    def test_20_terminal_states_are_the_finished_members_of_task_status(self):
        # A member of TaskStatus that is in neither set fails here until the coordinator decides.
        active = {"inbox", "triaged", "waiting_design_approval", "queued", "leased", "analyzing", "implementing",
                  "verifying", "reviewing", "retry"}
        self.assertEqual(coordinator.TERMINAL_TASK_STATES | frozenset(active), {status.value for status in TaskStatus})
        self.assertEqual(coordinator.TERMINAL_TASK_STATES & frozenset(active), set())
        # The packet admission closes an identity in the same four states (store.py, packet identity).
        self.assertTrue({"needs_human", "dead", "cancelled", "superseded"} <= coordinator.TERMINAL_TASK_STATES)
        # A result that waits for its human is finished work: it must not hold the stand in quiesce.
        self.assertIn(TaskStatus.READY_FOR_HUMAN.value, coordinator.TERMINAL_TASK_STATES)

    def test_21_next_issue_uses_the_projection_rule_of_the_intake(self):
        item = {"number": 9001, "title": "Factory: a minimal packet that projects", "body": BODY, "state": "open",
                "user": {"login": "Dimkox", "id": 4_751_099}, "labels": [{"name": "factory"}]}
        self.assertTrue(coordinator._admissible(item))
        self.assertFalse(coordinator._admissible(dict(item, body=BODY.split("## GREEN")[0])))
        self.assertFalse(coordinator._admissible(dict(item, body=BODY.replace(
            "factory/src/getzilla_factory/fpf_snapshot.py", "factory/runtime/gf_deploy.sh"))))
        self.assertFalse(coordinator._admissible(dict(item, state="closed")))
        self.assertFalse(coordinator._admissible(dict(item, user={"login": "someone", "id": 1})))
        self.assertFalse(coordinator._admissible(dict(item, pull_request={"url": "x"})))
        for damaged in ({"number": "x"}, [1], None, {"number": 1}):
            with self.subTest(damaged=damaged):
                self.assertFalse(coordinator._admissible(damaged))

    def test_22_hold_kinds_of_the_contract(self):
        self.assertIsNone(self.memory.hold(self.now, kind="publication"))
        self.assertEqual(self.memory.hold(self.now), None)
        # The publication is open while the base is qualified and while the stand waits for its work.
        for stage in ("qualify", "quiesce"):
            with self.subTest(stage=stage):
                self.active(stage, reason=None, since=0)
                self.assertEqual(self.memory.hold(self.now), "continuation_" + stage, stage)
                self.assertIsNone(self.memory.hold(self.now, kind="publication"))
        for stage in ("intake_off", "release", "rebind", "restart", "resume", "blocked"):
            self.active(stage, reason="release_failed" if stage == "blocked" else None, since=0)
            self.assertEqual(self.memory.hold(self.now, kind="publication"), "continuation_" + stage, stage)
            self.assertEqual(self.memory.hold(self.now), "continuation_" + stage, stage)

    def test_23_the_journal_command_reads_nothing_before_the_first_transition(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(coordinator.main(["gz_continue.py", "journal"], self.paths, self.memory.connect), 0)
            self.assertEqual(coordinator.main(["gz_continue.py", "status"], self.paths, self.memory.connect), 0)
        self.assertEqual(buffer.getvalue().splitlines(), ['{"stage": "idle", "seq": 0}'])
        self.assertEqual(self.journal(), [])
        self.assertIsNone(self.state())

    def test_24_the_real_command_discards_stderr_and_keeps_stdout_for_parsing_only(self):
        # A command may print a secret on either stream: stderr never reaches the coordinator, and
        # stdout is parsed for facts only (test 19 proves that it never reaches a journal line).
        code, out = coordinator.command(["sh", "-c", "echo err-secret 1>&2; echo out-secret"])
        self.assertEqual((code, out), (0, "out-secret\n"))
        self.assertEqual(coordinator.command(["sh", "-c", "exit 3"]), (3, ""))
        self.assertEqual(coordinator.command(["/nonexistent/binary"]), (127, ""))


class StoreEventTests(StepCase):
    def test_25_a_resume_that_fails_is_blocked_after_the_receipt(self):
        self.installed(TIP)
        self.selector_issue(101)
        self.active("resume", issue=101, reason="restarted", since=NOW - 50)
        self.commands.answer(["systemctl", "--user", "enable", "--now", "gz-publish.timer"], code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "resume_failed"))
        self.assertEqual(self.state()["stage"], "blocked")
        statuses = [(event["stage"], event["status"], event["reason_code"]) for event in self.journal()]
        self.assertEqual(statuses, [("resume", "PASS", "resumed"), ("idle", "PASS", "idle"),
                                    ("blocked", "FAIL", "resume_failed")])

    def test_26_the_events_name_the_task_the_run_and_the_evidence(self):
        self.active("qualify", reason="base_moved", since=NOW - 9)
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run()
        self.evidence(selected=TIP, status="pass")
        result = self.step()
        self.assertEqual((result.stage, result.reason), ("quiesce", "qualified"))
        event = self.journal()[-1]
        self.assertEqual((event["task_id"], event["run_id"], event["status"], event["exact_sha"]),
                         ("cycle-" + str(NOW - 9) + "-" + TIP[:8], 77, "PASS", TIP))
        self.assertEqual(event["evidence_ref"], "github.com/" + REPO + "/actions/runs/77/attempts/1")
        self.assertEqual((event["previous_sha"], event["attempt"], event["reason_code"]), (PREVIOUS, 1, "qualified"))
        # The restart carries the status text of the worker as its readiness evidence.
        self.clear()
        self.installed(TIP)
        self.selector_issue(101)
        self.active("restart", target=TIP, previous=PREVIOUS, issue=101, reason="rebound")
        self.worker()
        self.step()
        event = self.journal()[-1]
        self.assertEqual((event["stage"], event["status"], event["evidence_ref"]), ("resume", "PASS", TIP_TEXT))

    def test_27_the_latest_factory_label_event_decides_not_another_label(self):
        # A newer labeled event of another label must not count as the fresh factory label.
        self.commands.answer(HISTORY_101, stdout=pages(labelled(1, "2026-12-30T10:00:00Z"),
                                                       {"id": 2, "event": "labeled", "created_at": "2026-12-30T13:00:00Z",
                                                        "label": {"name": "bug"}}))
        self.commands.answer(["gh", "issue", "view", "101", "-R", REPO],
                             stdout=json.dumps({"updatedAt": "2026-12-30T11:00:00Z"}))
        self.assertIs(coordinator._label_cycle(self.commands, 101, lambda: self.now, self.sleep, self.paths), False)
        self.assertEqual(self.sleeps, [3, 3] * coordinator.LABEL_CYCLES)
        # Every removal was recorded before it ran and cleared after the addition.
        self.assertFalse((self.paths.hold.parent / REFRESH).exists())

    def test_28_the_update_time_is_read_again_after_a_label_cycle(self):
        self.commands.answer(HISTORY_101, stdout=pages(labelled(1, "2026-12-30T10:00:00Z")), once=True)
        self.commands.answer(HISTORY_101, stdout=pages(labelled(2, "2026-12-30T12:00:05Z")))
        # The cycle moves the update time of the issue: it is read again after the cycle.
        self.commands.answer(["gh", "issue", "view", "101", "-R", REPO],
                             stdout=json.dumps({"updatedAt": "2026-12-30T10:30:00Z"}), once=True)
        self.commands.answer(["gh", "issue", "view", "101", "-R", REPO],
                             stdout=json.dumps({"updatedAt": "2026-12-30T12:00:05Z"}))
        seen = []
        self.commands.on(REMOVE_101, lambda argv: seen.append(self.record()))
        self.assertIs(coordinator._label_cycle(self.commands, 101, lambda: self.now, self.sleep, self.paths), True)
        self.assertEqual(seen, [{"issue": 101, "event": 1}])
        self.assertEqual(self.sleeps, [3, 3])
        self.assertEqual(self.commands.count(["gh", "issue", "view", "101", "-R", REPO]), 2)

    def test_29_a_defect_of_the_coordinator_is_one_fixed_code_and_no_traceback(self):
        self.active("intake_off", reason="quiesced")
        raising = unittest.mock.Mock(side_effect=TypeError("SECRET call text"))
        buffer, errors = io.StringIO(), io.StringIO()
        # The CLI entry with the fake commands (the stand of the test, not the real one).
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(errors), \
                unittest.mock.patch.object(coordinator, "command", self.commands), \
                unittest.mock.patch.dict(coordinator._STEPS, {"intake_off": raising}):
            code = coordinator.main(["gz_continue.py", "step"], self.paths, self.memory.connect)
        self.assertEqual(code, 1)
        self.assertIn('"reason": "step_failed"', buffer.getvalue())
        self.assertIn("TypeError", errors.getvalue())
        self.assertNotIn("SECRET", errors.getvalue() + buffer.getvalue())

    def test_30_a_store_that_is_down_blocks_the_step_and_the_loop_goes_on(self):
        self.active("release", reason="quiesced")
        self.memory.refuse = True
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = coordinator.main(["gz_continue.py", "step"], self.paths, self.memory.connect)
        self.assertEqual((code, json.loads(buffer.getvalue())["reason"]), (1, "store_unavailable"))
        self.fresh()
        self.remote_tip(TIP)
        self.installed(PREVIOUS)
        self.issues([], bound=(100,))
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            coordinator.run(self.commands, self.paths, clock=lambda: self.now, sleep=self.sleep,
                            connect=self.memory.connect, limit=3)
        self.assertEqual(len(buffer.getvalue().splitlines()), 3)
        self.assertEqual(self.sleeps, [coordinator.POLL["transient"]] * 3)


class ServiceLoopTests(StepCase):
    def loop(self, limit):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            coordinator.run(self.commands, self.paths, clock=lambda: self.now, sleep=self.sleep,
                            connect=self.memory.connect, limit=limit)
        return [json.loads(line) for line in buffer.getvalue().splitlines()]

    def test_31_a_moved_machine_is_followed_by_the_next_step_at_once(self):
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.issues([], bound=(100,))
        self.push_run()
        self.evidence(selected=TIP, status="pass")
        self.tasks("")
        self.inactive_units()
        lines = self.loop(3)
        self.assertEqual([(line["stage"], line["reason"]) for line in lines],
                         [("qualify", "base_moved"), ("quiesce", "qualified"), ("quiesce", "publish_once")])
        self.assertEqual(self.sleeps, [])

    def test_32_a_wait_looks_at_its_event_only_until_it_happens(self):
        self.active("qualify", reason="base_moved")
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        status = ["gh", "run", "view", "77", "-R", REPO, "--json", "status"]
        self.push_run(status="in_progress", conclusion=None, once=True)
        self.commands.answer(status, stdout='{"status":"in_progress"}\n', once=True)
        self.commands.answer(status, stdout='{"status":"in_progress"}\n', once=True)
        self.commands.answer(status, stdout='{"status":"completed"}\n')
        self.push_run()
        self.evidence(selected=TIP, status="pass")
        lines = self.loop(2)
        self.assertEqual([(line["stage"], line["result"], line["reason"]) for line in lines],
                         [("qualify", "wait", "ci_running"), ("quiesce", "ok", "qualified")])
        self.assertEqual(self.sleeps, [coordinator.POLL["ci"]] * 2)
        self.assertEqual(self.commands.count(["gh", "run", "list"]), 2)
        # The status of the run is the only thing looked at between the two steps.
        self.assertEqual(self.commands.count(["git", "-C", SOURCE, "ls-remote"]), 2)

    def test_33_an_active_task_is_looked_at_in_the_inventory_until_none_is_active(self):
        self.active("quiesce", reason="publish_once")
        sql = [*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres", "-d", "factory_lab",
               "-At", "-c", GROUP_SQL]
        self.commands.answer(sql, stdout="implementing|1\n", once=True)
        self.commands.answer(sql, stdout="implementing|1\n", once=True)
        self.tasks("")
        self.inactive_units()
        lines = self.loop(3)
        self.assertEqual([(line["stage"], line["reason"]) for line in lines],
                         [("quiesce", "tasks_active"), ("quiesce", "publish_once"), ("intake_off", "quiesced")])
        self.assertEqual(self.sleeps, [coordinator.POLL["tasks"]])

    def test_34_nothing_to_do_waits_for_the_idle_facts_to_move(self):
        self.installed(TIP)
        self.remote_tip(TIP)
        self.issues([], bound=(100,))
        looks = []

        def move_base(argv):
            # The base moves while the loop looks at the idle facts: after one calm look.
            looks.append(argv)
            if len(looks) == 5:
                self.commands.rules = [rule for rule in self.commands.rules
                                       if rule[0] != ("git", "-C", SOURCE, "ls-remote")]
                self.remote_tip(OTHER)

        self.commands.on(["git", "-C", SOURCE, "ls-remote"], move_base)
        lines = self.loop(3)
        self.assertEqual([(line["stage"], line["result"], line["reason"]) for line in lines],
                         [("idle", "nothing", "up_to_date"), ("idle", "nothing", "up_to_date"),
                          ("qualify", "ok", "base_moved")])
        self.assertEqual(self.sleeps, [coordinator.POLL["idle"]])
        self.assertEqual(len(looks), 6)

    def test_41_the_loop_ends_after_the_restart_of_a_release_so_the_unit_starts_the_new_code(self):
        # The process of the service keeps the code it loaded; the unit (Restart=always) starts the
        # loop again, and that process reads the script of the installed release.
        restarted = coordinator.Result("resume", "restart", "ok", "restarted")
        with unittest.mock.patch.object(coordinator, "run_step", return_value=restarted) as step:
            lines = self.loop(5)
        self.assertEqual(lines, [{"stage": "resume", "action": "restart", "result": "ok", "reason": "restarted"}])
        self.assertEqual(step.call_count, 1)
        self.assertEqual(self.sleeps, [])

    def test_42_an_issue_that_changed_wakes_the_idle_wait(self):
        self.installed(TIP)
        self.remote_tip(TIP)
        self.issues([101], bound=(100,), not_projecting=(101,))
        reads = []

        def edit_issue(argv):
            # The owner changes the body of the issue inside the idle wait of the loop.
            reads.append(argv)
            if self.sleeps and "changed" not in reads:
                self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(ISSUE_LIST)]
                self.commands.answer(ISSUE_LIST, stdout=json.dumps([{
                    "number": 101, "title": "Factory: packet", "state": "open",
                    "user": {"login": "Dimkox", "id": 4_751_099}, "labels": [{"name": "factory"}],
                    "updated_at": "2026-12-30T10:00:05Z"}]))
                reads.append("changed")

        self.commands.on(ISSUE_LIST, edit_issue)
        lines = self.loop(2)
        self.assertEqual([(line["stage"], line["result"], line["reason"]) for line in lines],
                         [("idle", "nothing", "up_to_date"), ("idle", "nothing", "up_to_date")])
        self.assertEqual(self.sleeps, [coordinator.POLL["idle"]])
        self.assertIn("changed", reads)

    def test_35_the_automerge_timer_is_a_cycle_unit(self):
        self.assertIn(("user", "gz-automerge.timer"), coordinator.CYCLE_UNITS)
        self.assertIn(("systemctl", "--user", "enable", "--now", "gz-automerge.timer"),
                      [argv for argv, _ in coordinator._resume_commands()])
        self.assertIn(("systemctl", "--user", "disable", "--now", "gz-automerge.timer"),
                      [argv for argv, _ in coordinator._quiesce_commands()])

    def test_37_a_step_that_raises_is_named_by_its_type_and_the_loop_goes_on(self):
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([], bound=(100,))
        errors = io.StringIO()
        with unittest.mock.patch.object(coordinator, "_idle_facts", side_effect=ValueError("private text")):
            with contextlib.redirect_stderr(errors):
                lines = self.loop(2)
        self.assertEqual([(line["stage"], line["result"], line["reason"]) for line in lines],
                         [(None, "blocked", "step_failed")] * 2)
        self.assertEqual(errors.getvalue(), "step raised ValueError\n" * 2)
        self.assertEqual(self.sleeps, [coordinator.POLL["transient"]] * 2)

    def test_38_a_stale_sequence_is_refused_by_the_store_and_the_next_step_reads_again(self):
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.issues([], bound=(100,))
        self.memory.stale = True
        with self.assertRaises(continuation.StoreError) as raised:
            self.step()
        self.assertEqual(str(raised.exception), "cycle_seq_mismatch")
        self.assertIsNone(self.state())
        self.assertEqual(self.journal(), [])
        lines = self.loop(2)
        self.assertEqual([(line["stage"], line["result"], line["reason"]) for line in lines],
                         [(None, "blocked", "store_unavailable")] * 2)
        self.assertEqual(self.sleeps, [coordinator.POLL["transient"]] * 2)
        self.assertIsNone(self.state())
        # The writer that came first is stored now; the next step reads the store again and goes on.
        self.memory.stale = False
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("qualify", "ok", "base_moved"))
        self.assertEqual(self.state()["stage"], "qualify")

    def test_39_no_wait_inside_a_step_is_longer_than_the_bound(self):
        self.active("qualify", reason="base_moved")
        self.installed(PREVIOUS)
        self.remote_tip(TIP)
        self.push_run(status="in_progress", conclusion=None)
        status = ["gh", "run", "view", "77", "-R", REPO, "--json", "status"]
        self.commands.answer(status, stdout='{"status":"in_progress"}\n')
        self.loop(2)
        polls = coordinator.WAIT_MAX // coordinator.POLL["ci"]
        self.assertEqual(self.sleeps, [coordinator.POLL["ci"]] * (2 * polls))
        self.assertEqual(self.commands.count(status), 2 * polls)
        # The store and the facts are read again after every bound.
        self.assertEqual(self.commands.count(["git", "-C", SOURCE, "ls-remote"]), 2)

    def test_36_the_intervals_are_the_measured_minima(self):
        self.assertEqual(coordinator.POLL, {"idle": 15, "hold": 15, "ci": 20, "tasks": 10, "publication": 5,
                                            "evidence_missing": 15, "transient": 20, "blocked": 60, "previous_pr_open": 60})
        self.assertEqual(coordinator.RERUN_WAIT, 180)
        self.assertEqual(continuation.status_of("wait", "step_locked"), "RETRY")
        self.assertEqual(continuation.status_of("blocked", "step_lock_unavailable"), "BLOCKED")

    def test_40_a_second_runner_is_refused_by_the_step_lock(self):
        # The service and a step by hand: one lock spans the read, the action and the write of a
        # step. A runner that does not get it reads, runs and writes nothing.
        lock_path = self.paths.hold.parent / "step.lock"
        holder = open(lock_path, "a+b")
        self.addCleanup(holder.close)
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.remote_tip(TIP)
        self.installed(TIP)
        self.issues([], bound=(100,))
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         (None, None, "wait", "step_locked"))
        self.assertEqual(self.commands.calls, [])
        self.assertIsNone(self.state())
        self.assertEqual(self.journal(), [])
        fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
        # During a step the lock is held: a second open descriptor cannot take it; after the step it can.
        seen = []
        other = open(lock_path, "a+b")
        self.addCleanup(other.close)

        def probe(argv):
            try:
                fcntl.flock(other.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                seen.append("held")
            else:
                seen.append("free")
                fcntl.flock(other.fileno(), fcntl.LOCK_UN)

        self.commands.on(["git", "-C", SOURCE, "ls-remote"], probe)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertEqual(seen, ["held"])
        fcntl.flock(other.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(other.fileno(), fcntl.LOCK_UN)

    def test_40b_a_lock_file_that_cannot_be_opened_runs_nothing(self):
        shutil.rmtree(self.paths.hold.parent)
        self.paths.hold.parent.write_text("not a directory\n")
        self.remote_tip(TIP)
        self.installed(TIP)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason),
                         (None, "blocked", "step_lock_unavailable"))
        self.assertEqual(self.commands.calls, [])
        # Without fcntl there is no lock and therefore no step.
        self.paths.hold.parent.unlink()
        with unittest.mock.patch.object(coordinator, "fcntl", None):
            result = self.step()
        self.assertEqual((result.stage, result.result, result.reason),
                         (None, "blocked", "step_lock_unavailable"))
        self.assertEqual(self.commands.calls, [])


NON_UNIQUE = "local writer result writer_failed: non_unique_edit (model=nvidia/nemotron-3.5-super-vl:free)"
BASE = "dimkox/getzilla/refs/heads/l5/linux-only-20261225/issues/"
# The end of a stopped generation (epoch seconds); the issues of the fixture were updated before it.
ENDED = 1_798_760_000
ISSUE_UPDATED = 1_798_624_800


class ReissueTests(StepCase):
    """A stopped task is admitted again without an operator only for a typed recoverable refusal."""

    def newest(self, rows, code=0):
        """The newest generation of every issue task; rows are (issue, generation, state, repairs,
        limit, failure class, diagnostic[, accounting blocked, cost reserved, tokens reserved]).
        code 1: the database does not answer."""
        prefix = [*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                  "-d", "factory_lab", "-At", "-c", coordinator.NEWEST_TASK_QUERY]
        self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(prefix)]
        lines = []
        for row in rows:
            issue, generation, state, repairs, limit, failure, diagnostic = row[:7]
            blocked, cost, tokens = row[7:10] if len(row) >= 10 else ("false", 0, 0)
            ended = row[10] if len(row) == 11 else ENDED
            lines.append(f"{BASE}{issue}|{generation}|{state}|{repairs}|{limit}|{failure}|{diagnostic}"
                         f"|{blocked}|{cost}|{tokens}|{ended}\n")
        self.commands.answer(prefix, code=code, stdout="".join(lines))

    def ready(self, rows, deploy=True):
        self.fresh()
        self.clear()
        self.remote_tip(TIP)
        self.installed(TIP)
        self.selector_issue(101)
        self.issues([101], bound=(101,))
        self.newest(rows)
        patcher = unittest.mock.patch.object(coordinator, "_deploy", return_value=deploy)
        self.deploy = patcher.start()
        self.addCleanup(patcher.stop)
        # The label of the selected issue is fresh (its cycle answers True) unless a test says so.
        patcher = unittest.mock.patch.object(coordinator, "_label_cycle", return_value=True)
        self.label_cycle = patcher.start()
        self.addCleanup(patcher.stop)
        # The installed release became current before the stopped generation of the fixture, unless
        # a test says that another release became current after it ended.
        patcher = unittest.mock.patch.object(coordinator, "_release_installed_at", return_value=None)
        self.release_at = patcher.start()
        self.addCleanup(patcher.stop)

    def test_24m_a_release_that_became_current_after_the_generation_ended_is_new_input(self):
        # The live case of 2027-01-02: the refusal repeated past the bound, its cause was fixed in
        # a new release, and the issue itself did not change. The release is new input: the stage
        # retry-issue runs (it proves the newer release), then the intake.
        self.ready([(101, 5, "needs_human", 0, 3, "validation", NON_UNIQUE)])
        result = self.step()
        self.assertEqual((result.reason,), ("up_to_date",))
        self.deploy.assert_not_called()
        self.release_at.return_value = ENDED - 1
        result = self.step()
        self.assertEqual((result.reason,), ("up_to_date",))
        self.deploy.assert_not_called()
        self.release_at.return_value = ENDED + 60
        self.commands.on(INTAKE_START, lambda argv: self.newest([(101, 6, "queued", 0, 3, "", "")]))
        result = self.step()
        self.assertEqual((result.action, result.reason), ("intake", "intake_started"))
        self.assertEqual(self.deploy.call_args.args[3:], ("retry-issue", TIP))
        # The same rule decides the next issue of a rebind and whether the bound issue is kept
        # (the stopped generation is the newest again).
        self.newest([(101, 5, "needs_human", 0, 3, "validation", NON_UNIQUE)])
        self.release_at.return_value = ENDED + 60
        self.assertEqual(coordinator._next_issue(self.commands), 101)
        self.assertIs(coordinator._issue_kept(self.commands, 101), True)
        self.release_at.return_value = ENDED
        self.assertIsNone(coordinator._next_issue(self.commands))
        self.assertIs(coordinator._issue_kept(self.commands, 101), False)
        self.assertEqual(coordinator._reissuable({101: (5, "needs_human", 0, 3, "validation", NON_UNIQUE,
                                                           False, 0, 0, ENDED)}, {}, ENDED), {})

    def test_24l_an_issue_whose_label_is_not_fresh_is_cycled_before_the_stage_and_the_intake(self):
        # The intake refuses an issue that changed after its owner label: the cycle runs first.
        self.ready([(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE)])
        self.label_cycle.return_value = None
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("idle", "intake", "wait", "label_unavailable"))
        self.deploy.assert_not_called()
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.label_cycle.return_value = False
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "label_refused"))
        self.deploy.assert_not_called()
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.label_cycle.return_value = True
        self.label_cycle.reset_mock()
        self.commands.on(INTAKE_START, lambda argv: self.newest([(101, 3, "queued", 0, 3, "", "")]))
        result = self.step()
        self.assertEqual((result.action, result.reason), ("intake", "intake_started"))
        self.label_cycle.assert_called_once()

    def test_24a_a_typed_refusal_is_admitted_again_through_the_regular_retry_issue_stage(self):
        # Generation 2 of the selected issue stopped in non_unique_edit with its accounting settled:
        # the ledger row is released by the toolkit stage (it proves the refusal and the newer
        # release), then the intake runs and the new generation is the proof of the start.
        self.ready([(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE)])
        self.commands.on(INTAKE_START, lambda argv: self.newest(
            [(101, 3, "queued", 0, 3, "", "", "false", 500, 900)]))
        result = self.step()
        self.assertEqual((result.action, result.reason), ("intake", "intake_started"))
        self.deploy.assert_called_once()
        self.assertEqual(self.deploy.call_args.args[3:], ("retry-issue", TIP))
        self.assertEqual(self.commands.count(INTAKE_START), 1)
        self.assertEqual(coordinator._read_reissue(self.paths), None)

    def test_24b_a_refused_retry_issue_stage_blocks_without_an_intake_start(self):
        # The stage refuses (the release is not newer than the failed generation, or the task moved):
        # a blocked document with its reason, no intake, the calls of the stage bounded.
        self.ready([(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE)], deploy=False)
        result = self.step()
        self.assertEqual((result.stage, result.action, result.result, result.reason),
                         ("blocked", "intake", "blocked", "reissue_refused"))
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        # The refusal is bounded like a failed start: every further step asks the stage once more
        # until the attempts are exhausted, then the bound stays without another call.
        for attempt in range(2, continuation.MAX_ATTEMPTS + 1):
            result = self.step()
            self.assertEqual((result.reason, self.deploy.call_count), ("reissue_refused", attempt))
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))
        self.assertEqual(self.deploy.call_count, continuation.MAX_ATTEMPTS)
        self.assertEqual(self.commands.count(INTAKE_START), 0)
        self.assertEqual(coordinator._read_reissue(self.paths), None)

    def test_24c_any_other_stopped_task_stays_where_it_is(self):
        for rows in (
            [(101, 2, "needs_human", 0, 3, "security", "policy refused")],
            [(101, 2, "needs_human", 0, 3, "validation", "writer_failed: output_too_large")],
            [(101, 3, "needs_human", 0, 3, "validation", NON_UNIQUE)],
            [(101, 2, "needs_human", 3, 3, "validation", NON_UNIQUE)],
            [(101, 2, "ready_for_human", 0, 3, "", "")],
            # Accounting not settled: a blocked accounting or a reservation that stays is not a
            # typed refusal of the model output alone.
            [(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE, "true", 0, 0)],
            [(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE, "false", 1200, 0)],
            [(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE, "false", 0, 40)],
            [],
        ):
            with self.subTest(rows=rows):
                self.fresh()
                self.clear()
                self.ready(rows)
                result = self.step()
                self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
                self.deploy.assert_not_called()
                self.assertEqual(self.commands.count(INTAKE_START), 0)

    def test_24d_a_database_that_does_not_answer_admits_nothing(self):
        self.ready([], deploy=False)
        self.newest([], code=1)
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.assertEqual(self.commands.count(INTAKE_START), 0)

    def test_24e_a_start_without_a_new_generation_is_one_failed_attempt_and_no_second_release(self):
        # The stage released the ledger row and the intake created nothing (a scan deferred under
        # a rate limit): the next attempt starts the intake again without the stage, which would
        # refuse the released row; the attempts stay bounded.
        self.ready([(101, 2, "needs_human", 0, 3, "validation", NON_UNIQUE)])
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "intake_failed"))
        self.assertEqual(self.commands.count(INTAKE_START), 1)
        self.assertEqual(coordinator._read_reissue(self.paths), {"issue": 101, "release": TIP})
        for attempt in range(2, continuation.MAX_ATTEMPTS + 1):
            result = self.step()
            self.assertEqual((result.reason, self.commands.count(INTAKE_START)), ("intake_failed", attempt))
        self.deploy.assert_called_once()
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("blocked", "blocked", "attempts_exhausted"))
        self.assertEqual(self.commands.count(INTAKE_START), continuation.MAX_ATTEMPTS)
        self.deploy.assert_called_once()

    def test_24f_the_rule_reads_the_typed_refusal_only(self):
        clean = (False, 0, 0, ENDED)
        tasks = {101: (2, "needs_human", 0, 3, "validation", NON_UNIQUE, *clean),
                 102: (1, "needs_human", 0, 3, "validation", NON_UNIQUE, *clean),
                 103: (1, "needs_human", 0, 3, "validation", "answer_not_json", *clean),
                 104: (1, "needs_human", 0, 3, "infrastructure", NON_UNIQUE, *clean),
                 105: (2, "needs_human", 0, 3, "validation", NON_UNIQUE, True, 0, 0, ENDED),
                 106: (2, "needs_human", 0, 3, "validation", NON_UNIQUE, False, 1, 0, ENDED)}
        self.assertEqual(coordinator._reissuable(tasks), {101: 2, 102: 1})
        self.assertEqual(coordinator._reissuable(None), {})

    def test_24g_a_damaged_line_of_the_generations_is_no_answer(self):
        prefix = [*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                  "-d", "factory_lab", "-At", "-c", coordinator.NEWEST_TASK_QUERY]
        for stdout in (BASE + "101|2\n", "x|a|needs_human|0|3||\n", BASE + "101|two|needs_human|0|3|||false|0|0|1\n",
                       BASE + "101|2|needs_human|0|3|||maybe|0|0|1\n", BASE + "101|2|needs_human|0|3|||false|x|0|1\n",
                       BASE + "101|2|needs_human|0|3|||false|0|0|later\n",
                       BASE + "101|2|needs_human|0|3|||false|0|0|extra\n"):
            with self.subTest(stdout=stdout):
                self.commands.answer(prefix, stdout=stdout)
                self.assertIsNone(coordinator._newest_tasks(self.commands))
                self.commands.rules.clear()
        self.commands.answer(prefix, stdout=BASE + "101|2|needs_human|0|3|||false|0|0|" + str(ENDED) + "\n")
        self.assertEqual(coordinator._newest_tasks(self.commands), {101: (2, "needs_human", 0, 3, "", "", False, 0, 0, ENDED)})

    def test_24j_an_issue_the_owner_changed_after_its_generation_ended_is_admitted_again_past_the_bound(self):
        # Five generations ended in the typed refusal; the owner rewrote the issue afterwards: new
        # input, not a blind retry. The regular stage still proves the newer release by itself.
        stopped = [(101, 5, "needs_human", 0, 3, "validation", NON_UNIQUE, "false", 0, 0, ISSUE_UPDATED - 600)]
        self.ready(stopped)
        self.commands.on(INTAKE_START, lambda argv: self.newest(
            [(101, 6, "queued", 0, 3, "", "", "false", 500, 900, ISSUE_UPDATED + 60)]))
        result = self.step()
        self.assertEqual((result.action, result.reason), ("intake", "intake_started"))
        self.deploy.assert_called_once()
        self.assertEqual(self.deploy.call_args.args[3], "retry-issue")
        # The same refusal of an issue nobody changed stays where it is.
        self.fresh()
        self.clear()
        self.ready([(101, 5, "needs_human", 0, 3, "validation", NON_UNIQUE, "false", 0, 0, ENDED)])
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.deploy.assert_not_called()

    def test_24k_an_issue_github_does_not_answer_about_never_counts_as_changed(self):
        ended = ENDED + 10_000
        tasks = {101: (5, "needs_human", 0, 3, "validation", NON_UNIQUE, False, 0, 0, ended)}
        self.assertEqual(coordinator._reissuable(tasks), {})
        self.assertEqual(coordinator._reissuable(tasks, {}), {})
        self.assertEqual(coordinator._reissuable(tasks, {101: "later"}), {})
        self.assertEqual(coordinator._reissuable(tasks, {101: ended}), {})
        self.assertEqual(coordinator._reissuable(tasks, {101: ended + 1}), {101: 5})
        self.assertEqual(coordinator._issue_updates([
            {"number": 101, "updated_at": "2026-12-30T10:00:00Z"}, {"number": 102}, {"number": "103"},
            {"updated_at": "x"}, None, "x"]), {101: ISSUE_UPDATED})

    def test_24h_the_refusal_of_another_branch_of_the_repository_is_not_its_evidence(self):
        # The identity of a task carries its branch: a recoverable refusal of the main branch of
        # the same issue number does not make the Linux-only task reissuable.
        self.ready([], deploy=False)
        prefix = [*NS, "docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                  "-d", "factory_lab", "-At", "-c", coordinator.NEWEST_TASK_QUERY]
        self.commands.rules = [rule for rule in self.commands.rules if rule[0] != tuple(prefix)]
        self.commands.answer(prefix, stdout=(
            "dimkox/getzilla/refs/heads/main/issues/101|2|needs_human|0|3|validation|" + NON_UNIQUE + "|false|0|0|" + str(ENDED) + "\n"
            + BASE + "101|2|needs_human|0|3|security|refused|false|0|0|" + str(ENDED) + "\n"))
        self.assertEqual(coordinator._newest_tasks(self.commands),
                         {101: (2, "needs_human", 0, 3, "security", "refused", False, 0, 0, ENDED)})
        self.assertEqual(coordinator._reissuable(coordinator._newest_tasks(self.commands)), {})
        result = self.step()
        self.assertEqual((result.stage, result.result, result.reason), ("idle", "nothing", "up_to_date"))
        self.deploy.assert_not_called()

    def test_24i_the_record_of_the_release_binds_the_issue_and_the_release_only(self):
        self.assertIsNone(coordinator._read_reissue(self.paths))
        coordinator._write_reissue(self.paths, 101, TIP)
        self.assertEqual(coordinator._read_reissue(self.paths), {"issue": 101, "release": TIP})
        self.assertNotEqual(coordinator._read_reissue(self.paths), {"issue": 102, "release": TIP})
        self.assertNotEqual(coordinator._read_reissue(self.paths), {"issue": 101, "release": PREVIOUS})
        coordinator._clear_reissue(self.paths)
        self.assertIsNone(coordinator._read_reissue(self.paths))
        coordinator._clear_reissue(self.paths)
        coordinator._reissue_path(self.paths).write_text(json.dumps({"issue": "101", "release": TIP}), encoding="utf-8")
        self.assertIsNone(coordinator._read_reissue(self.paths))


if __name__ == "__main__":
    unittest.main()
