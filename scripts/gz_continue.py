#!/usr/bin/env python3
"""Factory continuation coordinator: the dev stand moves from a merged base commit to the next
Factory intake without an operator (GZDEV-425, GZDEV-426).

The user timer gz-continue.timer starts ``gz_continue.py step`` every 20 seconds. Each run
performs at most one stage transition of the state document (getzilla_factory.continuation):

  idle       watch for work. The hold file (~/.local/state/gz-continue/HOLD) stops everything
             here. A base tip different from the installed release starts transition A
             (qualify, quiesce, intake_off, release, rebind, restart, resume); an open
             ``factory`` issue without a task that the intake would admit and that differs from
             the selector issue starts transition B (quiesce ... resume) on the installed release.
             A blocked document for the same tip is retried with attempt + 1; past MAX_ATTEMPTS
             the tip is refused with ``attempts_exhausted`` until the operator runs ``release``.
             An installed cycle unit (timer or path) that is not enabled is enabled again, and one
             intake starts: a step that was killed after ``resume`` wrote idle must not leave the
             stand without its timers.
  qualify    the push run of the tip must be completed and successful. A completed run that did
             not succeed is rerun by the coordinator (``gh run rerun --failed``, at most
             MAX_ATTEMPTS - 1 times, one per attempt number); a rerun that never starts is refused
             with ``ci_rerun_refused``, a run that failed every attempt blocks with ``ci_failed``.
             The security evidence of the latest run attempt must say pass with source.head == tip
             and checker.selected_ref == tip. A stale checker pin is moved to the tip only when no
             other run is queued or running, then the security-expanded job is rerun and the next
             attempt is awaited.
  quiesce    never interrupts work: waits while any task sits in a non-terminal state. Then one
             export and one publication run (finished work leaves the stand before anything is
             stopped; the publication kind of the contract is open in this stage), and the stand
             waits while the Linux-only outbox has a folder that is not reviewed. Clean: disable
             the intake, export and publish timers and path units and stop the services; the
             restart counter of the worker is cleared (systemd 255 flushes NRestarts of a loaded
             unit only in reset-failed).
  intake_off gf_deploy.sh intake-off of the previous release. The point of no return.
  release    toolkit of the tip, then gf_deploy.sh release, clone, units of the tip.
  rebind     the issue for the new selector (the next open ``factory`` issue without a task that
             the intake would admit, else the previous one), the label cycle until the label event
             is fresh, then gf_deploy.sh packet-worker and intake with the toolkit of the
             installed release.
  restart    gf_deploy.sh restart, then within 60 s the worker must be active with the exact
             status text ``Factory packet v2 <target> <invocation> l5/linux-only-20261225
             issue=<issue>`` and NRestarts 0, and the readiness endpoint must answer ready.
  resume     writes idle first (the intake and the publisher refuse while the document is
             active), then enables the timers and path units and starts the intake once; the
             journal line carries the receipt with the duration since ``since``.
  blocked    a failed stage or an exhausted attempt bound. ``release`` clears it.

decide(document, facts, now) is pure: the stored document (or None) plus the facts observed by
run_step map to one Transition. run_step is the only I/O: it gathers facts through the injected
``commands`` callable (an argv list in, a (returncode, stdout) pair out; the one exception is
``git archive``, which is sent to a file so the tar stays binary), performs the action, writes
the document with write_state and appends exactly one journal line per step that writes one.
Reason codes are fixed lowercase words; a failed command is recorded with its return code only,
never with stderr or output text. The coordinator never interrupts an active task, never runs a
stage twice inside one step and never touches anything outside the documented commands.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "factory" / "src"))

from getzilla_factory import continuation
from getzilla_factory.models import TaskStatus

REPOSITORY = "Dimkox/Getzilla"
BASE_REF = "l5/linux-only-20261225"
SOURCE_CLONE = "/home/pall/projects/getzilla"
RELEASE_ROOT = "/opt/getzilla-factory"
UV = "/home/pall/.local/bin/uv"
TOOLKIT_ROOT = Path("/home/pall/.cache/gz-continue")
BOOTSTRAP_SOURCE = Path(SOURCE_CLONE) / ".getzilla/runtime/scratch/zcode-fix/gf_bootstrap.py"
SELECTOR_PATH = Path("/etc/systemd/system/getzilla-packet.conf")
OUTBOX_ROOT = Path("/var/lib/getzilla-factory-publish-linux-only/outbox")
PUBLISH_STATE = Path("/home/pall/.local/state/gz-publish-linux-only")
HOLD_PATH = Path("~/.local/state/gz-continue/HOLD").expanduser()
# Every TaskStatus that is not finished work. A task in one of these states holds the stand in
# quiesce; a member of TaskStatus that is in neither list is not possible (the test pins the
# partition), and a state the inventory reports outside the terminal set counts as active.
ACTIVE_TASK_STATES = frozenset({
    "inbox", "triaged", "waiting_design_approval", "queued", "leased", "analyzing", "implementing",
    "verifying", "reviewing", "retry",
})
# ready_for_human is a result that waits for its human: finished work. The other four are the
# states in which the packet admission closes the identity of a task
# (factory/src/getzilla_factory/store.py, "state NOT IN ('needs_human','dead','cancelled','superseded')").
TERMINAL_TASK_STATES = frozenset(status.value for status in TaskStatus) - ACTIVE_TASK_STATES
COMMAND_TIMEOUT = 900
RESTART_BOUND = 60
RESTART_POLL = 5
RERUN_POLL = 5
RERUN_WAIT = 60
LABEL_CYCLE_SLEEP = 3
LABEL_CYCLES = 6
JOURNAL_TAIL = 40
CHECKER_VARIABLE = "GETZILLA_SECURITY_CHECKER_SHA"
SECURITY_JOB = "security-expanded"
HEX40 = re.compile(r"[0-9a-f]{40}")
RUN_ENV = dict(os.environ, GH_PAGER="cat", GH_NO_UPDATE_NOTIFIER="1", GIT_TERMINAL_PROMPT="0")

NSENTER = ("sudo", "-n", "nsenter", "-t", "1", "-n")
SYSTEMCTL = NSENTER + ("systemctl",)
USERCTL = ("systemctl", "--user")
PSQL = NSENTER + ("docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                  "-d", "factory_lab", "-At", "-c")
STATUS_QUERY = "SELECT state, count(*) FROM factory.tasks GROUP BY state"
SOURCE_QUERY = "SELECT DISTINCT source_id FROM factory.tasks WHERE source_type='github_issue_projection'"
ISSUE_LIST = ["gh", "api", f"repos/{REPOSITORY}/issues?labels=factory&state=open&per_page=100"]
INTAKE_START = SYSTEMCTL + ("start", "getzilla-factory-intake.service")
EXPORT_START = SYSTEMCTL + ("start", "getzilla-factory-publish-export.service")
PUBLISH_START = USERCTL + ("start", "gz-publish.service")
# The timers and path units of the cycle that resume enables; is-enabled answers 4 when a unit is
# not installed, which is not a disabled unit.
CYCLE_UNITS = (
    ("system", "getzilla-factory-publish-export.timer"),
    ("system", "getzilla-factory-publish-export.path"),
    ("system", "getzilla-factory-intake.path"),
    ("user", "gz-publish.timer"),
    ("user", "gz-publish.path"),
)
deployed_units = (
    "getzilla-factory-publish-export.timer",
    "getzilla-factory-publish-export.path",
    "getzilla-factory-intake.path",
    "getzilla-factory-worker.service",
    "getzilla-factory.service",
    "getzilla-factory-intake.service",
    "getzilla-factory-intake-sync.service",
    "getzilla-factory-publish-select.service",
    "getzilla-factory-publish-export.service",
)


def command(argv, cwd=None, stdout_file=None):
    """The real Commands: one subprocess, stdout captured or written to a file, stderr discarded."""
    try:
        if stdout_file is not None:
            with open(stdout_file, "wb") as stream:
                done = subprocess.run(argv, cwd=cwd, env=RUN_ENV, stdin=subprocess.DEVNULL,
                                      stdout=stream, stderr=subprocess.DEVNULL, timeout=COMMAND_TIMEOUT)
            return done.returncode, ""
        done = subprocess.run(argv, cwd=cwd, env=RUN_ENV, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=COMMAND_TIMEOUT)
        return done.returncode, done.stdout
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 127, ""


@dataclass(frozen=True)
class Paths:
    state: Path
    journal: Path
    hold: Path
    toolkit_root: Path
    bootstrap_source: Path
    selector: Path
    outbox: Path
    publish_state: Path


@dataclass(frozen=True)
class Facts:
    """The observed facts of one stage, gathered by run_step before decide."""

    hold: bool = False
    base_tip: str | None = None
    installed_release: str | None = None
    selector_issue: int | None = None
    next_issue: int | None = None
    push_run: dict | None = None
    security: dict | None = None
    checker_pin: str | None = None
    runs_in_flight: int = 0
    tasks: dict | None = None
    pending_publications: int = 0
    worker_active: bool = False
    worker_text: str | None = None
    worker_restarts: int | None = None
    ready: bool = False
    action_ok: bool = True
    disabled_units: tuple = ()


@dataclass(frozen=True)
class Transition:
    """One pure decision: the stage to enter, the action to run, the document to write."""

    stage: str
    action: str | None
    document: dict | None
    reason: str
    result: str
    rollback: bool = False


@dataclass(frozen=True)
class Result:
    """What one step did: printed by the CLI as one JSON line."""

    stage: str | None
    action: str | None
    result: str
    reason: str


def _document(stage, *, target, previous, previous_issue, issue, attempt, since, reason):
    return {"schema_version": continuation.SCHEMA_VERSION, "stage": stage, "target": target,
            "previous": previous, "previous_issue": previous_issue, "issue": issue,
            "attempt": attempt, "since": since, "reason": reason}


def _idle_document(now):
    return _document("idle", target=None, previous=None, previous_issue=None, issue=None,
                     attempt=0, since=now, reason=None)


def _blocked_document(document, reason):
    return _document("blocked", target=document["target"], previous=document["previous"],
                     previous_issue=document["previous_issue"], issue=document["issue"],
                     attempt=document["attempt"], since=document["since"], reason=reason)


def _wait(document, reason):
    return Transition(document["stage"], None, dict(document, reason=reason), reason, "wait")


def _active_task_count(tasks):
    return sum(count for state, count in tasks.items() if state not in TERMINAL_TASK_STATES)


def decide(document, facts, now):
    """One pure stage rule application: the document (or None) and the facts in, one transition out.

    A stored ``blocked`` document is decided by the idle rules: it is the record of the previous
    attempt, and idle either retries the tip with attempt + 1 or refuses it.
    """
    stage = "idle" if document is None or document["stage"] == "blocked" else document["stage"]
    if stage == "idle":
        return _decide_idle(document, facts, now)
    if stage == "qualify":
        return _decide_qualify(document, facts, now)
    if stage == "quiesce":
        return _decide_quiesce(document, facts, now)
    if stage == "intake_off":
        return _decide_intake_off(document, facts, now)
    if stage == "release":
        return _decide_release(document, facts, now)
    if stage == "rebind":
        return _decide_rebind(document, facts, now)
    if stage == "restart":
        return _decide_restart(document, facts, now)
    return Transition("idle", "resume", _idle_document(now), "resumed", "ok")


def _decide_idle(document, facts, now):
    if facts.hold:
        return Transition("idle", None, None, "hold", "hold")
    if facts.base_tip is None:
        return Transition("idle", None, None, "base_unavailable", "nothing")
    if facts.installed_release is None:
        return Transition("idle", None, None, "release_unavailable", "nothing")
    if facts.installed_release != facts.base_tip:
        attempt = 1
        if document is not None and document["stage"] == "blocked" and document["target"] == facts.base_tip:
            attempt = document["attempt"] + 1
        if attempt > continuation.MAX_ATTEMPTS:
            blocked = _document("blocked", target=facts.base_tip, previous=document["previous"],
                                previous_issue=document["previous_issue"], issue=None,
                                attempt=continuation.MAX_ATTEMPTS, since=document["since"],
                                reason="attempts_exhausted")
            return Transition("blocked", None, blocked, "attempts_exhausted", "blocked")
        entered = _document("qualify", target=facts.base_tip, previous=facts.installed_release,
                            previous_issue=facts.selector_issue, issue=None, attempt=attempt, since=now,
                            reason="base_moved")
        return Transition("qualify", None, entered, "base_moved", "ok")
    if facts.next_issue is not None and facts.next_issue != facts.selector_issue:
        entered = _document("quiesce", target=facts.installed_release, previous=facts.installed_release,
                            previous_issue=facts.selector_issue, issue=facts.next_issue, attempt=1, since=now,
                            reason="rebind_needed")
        return Transition("quiesce", None, entered, "rebind_needed", "ok")
    if facts.disabled_units:
        # A step that was killed after resume wrote idle leaves the cycle units disabled.
        return Transition("idle", "repair", _idle_document(now), "units_restored", "ok")
    return Transition("idle", None, None, "up_to_date", "nothing")


def _failed_run(document, seen):
    """A completed push run that did not succeed: rerun it up to the attempt bound, then block.

    ``attempt`` of the document is 1 + the number of reruns asked for this tip; ``seen`` is the
    attempt GitHub reports. seen below the document means the rerun that was asked for never
    started.
    """
    if seen >= continuation.MAX_ATTEMPTS:
        return Transition("blocked", None, _blocked_document(dict(document, attempt=continuation.MAX_ATTEMPTS),
                                                             "ci_failed"), "ci_failed", "blocked")
    if seen < document["attempt"]:
        return Transition("blocked", None, _blocked_document(document, "ci_rerun_refused"),
                          "ci_rerun_refused", "blocked")
    rerun = _document("qualify", target=document["target"], previous=document["previous"],
                      previous_issue=document["previous_issue"], issue=None, attempt=seen + 1,
                      since=document["since"], reason="ci_rerunning")
    return Transition("qualify", "rerun_ci", rerun, "ci_rerunning", "wait")


def _decide_qualify(document, facts, now):
    tip = document["target"]
    if facts.base_tip is None:
        return _wait(document, "base_unavailable")
    if facts.base_tip != tip:
        if facts.installed_release is None:
            return _wait(document, "release_unavailable")
        moved = _document("qualify", target=facts.base_tip, previous=facts.installed_release,
                          previous_issue=facts.selector_issue, issue=None, attempt=1, since=now,
                          reason="tip_moved")
        return Transition("qualify", None, moved, "tip_moved", "ok")
    run = facts.push_run
    if run is None or run.get("status") != "completed":
        return _wait(document, "ci_running")
    if run.get("conclusion") != "success":
        return _failed_run(document, run["attempt"])
    evidence = facts.security
    rerunning = document["reason"] == "security_rerunning"
    if evidence is None:
        return _wait(document, "security_rerunning" if rerunning else "evidence_missing")
    if evidence.get("head") != tip:
        return _wait(document, "evidence_stale")
    if evidence.get("selected_ref") != tip:
        rerun_seen = rerunning or (run.get("attempt") or 1) > 1
        if rerun_seen or facts.checker_pin == tip:
            return _wait(document, "security_rerunning")
        if facts.runs_in_flight > 0:
            return _wait(document, "pin_busy")
        rerun = _document("qualify", target=tip, previous=document["previous"],
                          previous_issue=document["previous_issue"], issue=None, attempt=document["attempt"],
                          since=document["since"], reason="security_rerunning")
        return Transition("qualify", "rerun_security", rerun, "security_rerunning", "wait")
    if evidence.get("status") != "pass":
        return Transition("blocked", None, _blocked_document(document, "security_failed"),
                          "security_failed", "blocked")
    entered = _document("quiesce", target=tip, previous=document["previous"],
                        previous_issue=document["previous_issue"], issue=None, attempt=document["attempt"],
                        since=document["since"], reason="qualified")
    return Transition("quiesce", None, entered, "qualified", "ok")


def _decide_quiesce(document, facts, now):
    if facts.tasks is None or _active_task_count(facts.tasks) > 0:
        return _wait(document, "tasks_active")
    if document["reason"] not in ("publish_once", "publication_pending"):
        # Finished work leaves the stand before anything is stopped: one export, one publication.
        return Transition("quiesce", "publish_once", dict(document, reason="publish_once"), "publish_once", "wait")
    if facts.pending_publications > 0:
        return _wait(document, "publication_pending")
    entered = _document("intake_off", target=document["target"], previous=document["previous"],
                        previous_issue=document["previous_issue"], issue=document["issue"],
                        attempt=document["attempt"], since=document["since"], reason="quiesced")
    return Transition("intake_off", "quiesce", entered, "quiesced", "ok")


def _decide_intake_off(document, facts, now):
    if not facts.action_ok:
        return Transition("blocked", None, _blocked_document(document, "intake_off_failed"),
                          "intake_off_failed", "blocked")
    # Transition A moves to a new release; transition B rebinds the installed one.
    following = "release" if document["target"] != document["previous"] else "rebind"
    entered = _document(following, target=document["target"], previous=document["previous"],
                        previous_issue=document["previous_issue"], issue=document["issue"],
                        attempt=document["attempt"], since=document["since"], reason="intake_off")
    return Transition(following, None, entered, "intake_off", "ok")


def _decide_release(document, facts, now):
    if facts.action_ok:
        entered = _document("rebind", target=document["target"], previous=document["previous"],
                            previous_issue=document["previous_issue"], issue=document["issue"],
                            attempt=document["attempt"], since=document["since"], reason="released")
        return Transition("rebind", None, entered, "released", "ok")
    return Transition("blocked", None, _blocked_document(document, "release_failed"),
                      "release_failed", "blocked", rollback=True)


def _decide_rebind(document, facts, now):
    if document["target"] == document["previous"]:
        issue = document["issue"]
    else:
        issue = facts.next_issue if facts.next_issue is not None else document["previous_issue"]
    if issue is None:
        return Transition("blocked", None, _blocked_document(document, "no_issue"), "no_issue",
                          "blocked", rollback=True)
    entered = _document("restart", target=document["target"], previous=document["previous"],
                        previous_issue=document["previous_issue"], issue=issue, attempt=document["attempt"],
                        since=document["since"], reason="rebound")
    return Transition("restart", "rebind", entered, "rebound", "ok")


def _worker_ok(document, facts):
    expected = f"Factory packet v2 {document['target']} [0-9a-f]{{32}} {BASE_REF} issue={document['issue']}"
    return (facts.worker_active and facts.worker_restarts == 0 and facts.ready
            and facts.worker_text is not None and re.fullmatch(expected, facts.worker_text) is not None)


def _decide_restart(document, facts, now):
    if _worker_ok(document, facts):
        entered = _document("resume", target=document["target"], previous=document["previous"],
                            previous_issue=document["previous_issue"], issue=document["issue"],
                            attempt=document["attempt"], since=document["since"], reason="restarted")
        return Transition("resume", None, entered, "restarted", "ok")
    return Transition("blocked", None, _blocked_document(document, "restart_failed"),
                      "restart_failed", "blocked", rollback=True)


def _run(commands, argv, *, cwd=None, stdout_file=None):
    """One command through the injected Commands; a broken callable is a failed command."""
    try:
        return commands(list(argv), cwd=cwd, stdout_file=stdout_file)
    except Exception:
        return 127, ""


def _base_tip(commands):
    code, out = _run(commands, ["git", "-C", SOURCE_CLONE, "ls-remote", "origin", "refs/heads/" + BASE_REF])
    if code != 0:
        return None
    for line in out.splitlines():
        fields = line.split()
        if fields and HEX40.fullmatch(fields[0]):
            return fields[0]
    return None


def _installed_release(commands):
    code, out = _run(commands, ["readlink", RELEASE_ROOT + "/current"])
    if code != 0:
        return None
    name = out.strip().rsplit("/", 1)[-1]
    return name if HEX40.fullmatch(name) else None


def _selector(paths):
    """The packet selector: base, base_ref and issue of /etc/systemd/system/getzilla-packet.conf."""
    result = {"base": None, "base_ref": None, "issue": None}
    try:
        raw = paths.selector.read_bytes()
    except OSError:
        return result
    if len(raw) > 4096:
        return result
    for line in raw.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        if key == "FACTORY_PACKET_BASE" and HEX40.fullmatch(value):
            result["base"] = value
        elif key == "FACTORY_PACKET_BASE_REF":
            result["base_ref"] = value
        elif key == "FACTORY_LINUX_ONLY_ISSUE" and value.isdigit():
            result["issue"] = int(value)
    return result


def _push_run(commands, tip):
    code, out = _run(commands, ["gh", "run", "list", "-R", REPOSITORY, "--branch", BASE_REF, "--event", "push",
                                "--limit", "8", "--json", "databaseId,headSha,status,conclusion,attempt"])
    if code != 0:
        return None
    try:
        runs = json.loads(out)
    except ValueError:
        return None
    if not isinstance(runs, list):
        return None
    for item in runs:
        if isinstance(item, dict) and item.get("headSha") == tip and isinstance(item.get("databaseId"), int):
            attempt = item.get("attempt")
            return {"id": item["databaseId"], "status": item.get("status"), "conclusion": item.get("conclusion"),
                    "attempt": attempt if isinstance(attempt, int) and attempt > 0 else 1}
    return None


def _security_evidence(commands, run_id, attempt):
    """Download the expanded security evidence of one run attempt and read its manifest."""
    with tempfile.TemporaryDirectory(prefix="gz-continue-evidence-") as directory:
        name = f"getzilla-security-expanded-evidence-{run_id}-{attempt}"
        code, _ = _run(commands, ["gh", "run", "download", str(run_id), "-R", REPOSITORY, "-n", name,
                                  "-D", directory])
        if code != 0:
            return None
        try:
            manifest = json.loads((Path(directory) / "manifest.json").read_bytes())
        except (OSError, ValueError):
            return None
    if not isinstance(manifest, dict):
        return None
    source, checker = manifest.get("source"), manifest.get("checker")
    if not isinstance(source, dict) or not isinstance(checker, dict):
        return None
    head, selected, status = source.get("head"), checker.get("selected_ref"), manifest.get("status")
    if not all(isinstance(item, str) for item in (head, selected, status)):
        return None
    return {"head": head, "selected_ref": selected, "status": status}


def _checker_pin(commands):
    code, out = _run(commands, ["gh", "variable", "get", CHECKER_VARIABLE, "-R", REPOSITORY])
    if code != 0:
        return None
    return out.strip() or None


def _runs_in_flight(commands, except_run):
    code, out = _run(commands, ["gh", "run", "list", "-R", REPOSITORY, "--limit", "30", "--json",
                                "databaseId,status"])
    if code != 0:
        return 1
    try:
        runs = json.loads(out)
    except ValueError:
        return 1
    if not isinstance(runs, list):
        return 1
    return sum(1 for item in runs if isinstance(item, dict) and item.get("status") in ("queued", "in_progress")
               and item.get("databaseId") != except_run)


def _task_inventory(commands):
    code, out = _run(commands, [*PSQL, STATUS_QUERY])
    if code != 0:
        return None
    tasks = {}
    for line in out.splitlines():
        state, sep, count = line.partition("|")
        if sep and state and count.isdigit():
            tasks[state] = int(count)
    return tasks


def _pending_publications(paths):
    """Folders of the Linux-only outbox whose publish journal is missing or not a reviewed, unretired one."""
    try:
        entries = sorted(paths.outbox.iterdir())
    except FileNotFoundError:
        return 0
    except OSError:
        return 1
    pending = 0
    for item in entries:
        if not item.is_dir():
            continue
        try:
            raw = (paths.publish_state / (item.name + ".json")).read_bytes()
        except OSError:
            pending += 1
            continue
        try:
            record = json.loads(raw)
        except ValueError:
            pending += 1
            continue
        if not isinstance(record, dict) or record.get("retired") is True:
            continue
        if record.get("stage") != "reviewed":
            pending += 1
    return pending


def _admissible(item):
    """The rule of the intake for one open labelled issue (github_intake._poll in packet-only mode):
    it must project and its plan must pass the packet checks. False for anything damaged; never raises."""
    try:
        from getzilla_factory import github_intake, packet_scope
        projection = github_intake._project(REPOSITORY.lower(), item)
        if projection is None:
            return False
        packet_scope.checks(projection.plan)
        return True
    except (ValueError, TypeError, KeyError, AttributeError, ImportError):
        return False


def _bound_issues(commands):
    code, out = _run(commands, [*PSQL, SOURCE_QUERY])
    if code != 0:
        return None
    bound = set()
    for line in out.splitlines():
        match = re.search(r"/issues/([0-9]+)$", line.strip())
        if match:
            bound.add(int(match.group(1)))
    return bound


def _next_issue(commands):
    """The lowest open ``factory`` issue without a task that the intake would admit."""
    code, out = _run(commands, ISSUE_LIST)
    if code != 0:
        return None
    try:
        issues = json.loads(out)
    except ValueError:
        return None
    if not isinstance(issues, list):
        return None
    numbers = sorted(item["number"] for item in issues
                     if isinstance(item, dict) and type(item.get("number")) is int and _admissible(item))
    bound = _bound_issues(commands)
    if bound is None:
        return None
    for number in numbers:
        if number not in bound:
            return number
    return None


def _cycle_units_disabled(commands):
    """Installed cycle units that are not enabled; is-enabled answers 4 for a unit that is not installed.

    is-enabled reads unit files over the service manager: no privilege and no host namespace needed,
    so the idle step of every 20 seconds leaves no line in the sudo log.
    """
    disabled = []
    for manager, unit in CYCLE_UNITS:
        code, _ = _run(commands, [*(("systemctl",) if manager == "system" else USERCTL), "is-enabled", unit])
        if code not in (0, 4):
            disabled.append(unit)
    return tuple(disabled)


def _worker_facts(commands):
    code, out = _run(commands, [*SYSTEMCTL, "show", "getzilla-factory-worker.service",
                                "-p", "ActiveState", "-p", "StatusText", "-p", "NRestarts"])
    values = {}
    if code == 0:
        for line in out.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values[key.strip()] = value
    restarts = values.get("NRestarts", "")
    code, out = _run(commands, [*NSENTER, "curl", "-sS", "--max-time", "10", "--unix-socket",
                                "/run/getzilla-factory/control.sock", "http://localhost/health/ready"])
    return Facts(worker_active=values.get("ActiveState") == "active", worker_text=values.get("StatusText"),
                 worker_restarts=int(restarts) if restarts.isdigit() else None,
                 ready=code == 0 and '"status":"ready"' in out)


def _toolkit_paths(paths, sha):
    return paths.toolkit_root / ("toolkit-" + sha), paths.toolkit_root / ("constraints-" + sha + ".txt")


def _build_toolkit(commands, paths, sha):
    """Toolkit of one commit: runtime templates, uv.lock, pyproject, the host bootstrap, constraints."""
    toolkit, constraints = _toolkit_paths(paths, sha)
    try:
        if toolkit.exists():
            shutil.rmtree(toolkit)
        toolkit.mkdir(parents=True)
    except OSError:
        return False
    if _run(commands, ["git", "-C", SOURCE_CLONE, "fetch", "-q", "origin", BASE_REF])[0] != 0:
        return False
    if _run(commands, ["git", "-C", SOURCE_CLONE, "cat-file", "-e", sha + "^{commit}"])[0] != 0:
        return False
    archive = paths.toolkit_root / (".archive-" + sha + ".tar")
    staged = _run(commands, ["git", "-C", SOURCE_CLONE, "archive", sha, "factory/runtime", "factory/uv.lock",
                             "factory/pyproject.toml"], stdout_file=archive)[0] == 0
    try:
        if not staged or _run(commands, ["tar", "-x", "-f", str(archive), "-C", str(toolkit)])[0] != 0:
            return False
    finally:
        try:
            archive.unlink()
        except OSError:
            pass
    try:
        runtime = toolkit / "factory" / "runtime"
        runtime.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(paths.bootstrap_source, runtime / "gf_bootstrap.py")
    except OSError:
        return False
    if _run(commands, ["chmod", "-R", "a+rX", str(toolkit)])[0] != 0:
        return False
    code, _ = _run(commands, [UV, "export", "--frozen", "--no-hashes", "--no-dev", "--no-emit-project",
                              "--format", "requirements.txt", "-o", str(constraints)],
                   cwd=toolkit / "factory")
    return code == 0


def _deploy(commands, paths, sha, *stage_args):
    """One gf_deploy.sh stage through the toolkit of the release commit."""
    toolkit, constraints = _toolkit_paths(paths, sha)
    argv = [*NSENTER, "env", f"GF_SOURCE={SOURCE_CLONE}", f"GF_CONSTRAINTS={constraints}",
            f"GF_TOOL_DIR={toolkit / 'factory' / 'runtime'}", "bash",
            str(toolkit / "factory" / "runtime" / "gf_deploy.sh"), *stage_args]
    return _run(commands, argv)[0] == 0


def _quiesce_commands():
    return [
        (SYSTEMCTL + ("disable", "--now", "getzilla-factory-publish-export.timer"), ()),
        (USERCTL + ("disable", "--now", "gz-publish.timer"), ()),
        (SYSTEMCTL + ("disable", "--now", "getzilla-factory-publish-export.path"), (5,)),
        (SYSTEMCTL + ("disable", "--now", "getzilla-factory-intake.path"), (5,)),
        (USERCTL + ("disable", "--now", "gz-publish.path"), (5,)),
        (SYSTEMCTL + ("stop", "getzilla-factory-worker.service", "getzilla-factory.service",
                      "getzilla-factory-intake.service", "getzilla-factory-intake-sync.service",
                      "getzilla-factory-publish-select.service", "getzilla-factory-publish-export.service"), ()),
        # systemd 255 keeps NRestarts of a loaded unit across stop and start (it flushes the counter
        # in reset-failed): a stale count would refuse the restart verification and the early
        # admission of the intake for a worker that runs.
        (SYSTEMCTL + ("reset-failed", "getzilla-factory-worker.service", "getzilla-factory.service"), "any"),
        (SYSTEMCTL + ("reset-failed", "getzilla-factory-intake.service"), "any"),
        (USERCTL + ("reset-failed", "gz-publish.service"), "any"),
    ]


def _resume_commands():
    return [
        (SYSTEMCTL + ("enable", "--now", "getzilla-factory-publish-export.timer"), ()),
        (USERCTL + ("enable", "--now", "gz-publish.timer"), ()),
        (SYSTEMCTL + ("enable", "--now", "getzilla-factory-publish-export.path"), (5,)),
        (SYSTEMCTL + ("enable", "--now", "getzilla-factory-intake.path"), (5,)),
        (USERCTL + ("enable", "--now", "gz-publish.path"), (5,)),
    ]


def _perform_quiesce(commands):
    for argv, tolerated in _quiesce_commands():
        code, _ = _run(commands, argv)
        if tolerated != "any" and code != 0 and code not in tolerated:
            return False
    for unit in deployed_units:
        if _run(commands, [*SYSTEMCTL, "is-active", unit])[0] != 3:
            return False
    return _run(commands, [*USERCTL, "is-active", "gz-publish.service"])[0] == 3


def _perform_resume(commands):
    for argv, tolerated in _resume_commands():
        code, _ = _run(commands, argv)
        if code != 0 and code not in tolerated:
            return False
    _run(commands, INTAKE_START)
    return True


def _rerun_security(commands, run_id, tip):
    """Set the checker pin to the tip, read it back and rerun the security-expanded job."""
    if _run(commands, ["gh", "variable", "set", CHECKER_VARIABLE, "-R", REPOSITORY, "--body", tip])[0] != 0:
        return False
    code, out = _run(commands, ["gh", "variable", "get", CHECKER_VARIABLE, "-R", REPOSITORY])
    if code != 0 or out.strip() != tip:
        return False
    code, out = _run(commands, ["gh", "run", "view", str(run_id), "-R", REPOSITORY, "--json", "jobs", "-q",
                                f'.jobs[] | select(.name=="{SECURITY_JOB}") | .databaseId'])
    if code != 0:
        return False
    jobs = [line.strip() for line in out.splitlines() if line.strip().isdigit()]
    if not jobs:
        return False
    return _run(commands, ["gh", "api", "-X", "POST",
                           f"repos/{REPOSITORY}/actions/jobs/{jobs[-1]}/rerun"])[0] == 0


def _rerun_ci(commands, run_id, seen, sleep):
    """Rerun the failed jobs of the push run; False when GitHub did not take the command.

    After the command the run is polled for the bound so that a lagging GitHub does not look
    like a refusal; the next step judges a rerun that never started.
    """
    if _run(commands, ["gh", "run", "rerun", str(run_id), "-R", REPOSITORY, "--failed"])[0] != 0:
        return False
    for _ in range(RERUN_WAIT // RERUN_POLL):
        code, out = _run(commands, ["gh", "run", "view", str(run_id), "-R", REPOSITORY, "--json", "status,attempt"])
        try:
            view = json.loads(out) if code == 0 else None
        except ValueError:
            view = None
        if isinstance(view, dict) and (view.get("status") != "completed"
                                       or (isinstance(view.get("attempt"), int) and view["attempt"] > seen)):
            break
        sleep(RERUN_POLL)
    return True


def _release_action(sha, commands, paths):
    """Toolkit of the commit, then the release, clone and units stages of the exact sha."""
    if not _build_toolkit(commands, paths, sha):
        return False
    for stage in ("release", "clone", "units"):
        if not _deploy(commands, paths, sha, stage, sha):
            return False
    return True


def _timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def _latest_label_event(commands, issue):
    code, out = _run(commands, ["gh", "api", f"repos/{REPOSITORY}/issues/{issue}/events?per_page=100"])
    if code != 0:
        return None
    try:
        events = json.loads(out)
    except ValueError:
        return None
    if not isinstance(events, list):
        return None
    for item in reversed(events):
        if isinstance(item, dict) and item.get("event") == "labeled":
            return _timestamp(item.get("created_at"))
    return None


def _label_cycle(commands, issue, clock, sleep):
    """Cycle the factory label until its label event is not older than the issue, at most 6 cycles."""
    code, out = _run(commands, ["gh", "issue", "view", str(issue), "-R", REPOSITORY, "--json", "updatedAt"])
    updated = _timestamp(json.loads(out).get("updatedAt")) if code == 0 else None
    if updated is None:
        return False
    latest = _latest_label_event(commands, issue)
    for _ in range(LABEL_CYCLES):
        if latest is not None and latest >= updated:
            return True
        if _run(commands, ["gh", "issue", "edit", str(issue), "-R", REPOSITORY, "--remove-label",
                           "factory"])[0] != 0:
            return False
        sleep(LABEL_CYCLE_SLEEP)
        if _run(commands, ["gh", "issue", "edit", str(issue), "-R", REPOSITORY, "--add-label",
                           "factory"])[0] != 0:
            return False
        sleep(LABEL_CYCLE_SLEEP)
        latest = _latest_label_event(commands, issue)
    return latest is not None and latest >= updated


def _rebind_action(document, issue, commands, paths, clock, sleep):
    """Label cycle for a new issue, then packet-worker and intake with the toolkit of the installed release."""
    installed = _installed_release(commands)
    if installed is None or not _build_toolkit(commands, paths, installed):
        return False
    if issue != document["previous_issue"] and not _label_cycle(commands, issue, clock, sleep):
        return False
    return (_deploy(commands, paths, installed, "packet-worker", document["target"], BASE_REF, str(issue))
            and _deploy(commands, paths, installed, "intake", document["target"]))


def _await_worker(document, commands, clock, sleep):
    """Poll the worker within 60 s; the verified facts, or None when the bound expires."""
    deadline = int(clock()) + RESTART_BOUND
    while True:
        facts = _worker_facts(commands)
        if _worker_ok(document, facts):
            return facts
        if int(clock()) >= deadline:
            return None
        sleep(RESTART_POLL)


def _perform_rollback(document, commands, paths, clock, sleep):
    """Restore the previous release and issue; False when any restore step fails (fail-closed)."""
    previous, issue = document["previous"], document["previous_issue"]
    if previous is None:
        return False
    if _installed_release(commands) != previous and not _release_action(previous, commands, paths):
        return False
    if not _build_toolkit(commands, paths, previous):
        return False
    worker = ("packet-worker", previous, BASE_REF, str(issue)) if issue is not None else ("packet-worker", previous)
    stages = (worker, ("intake", previous), ("restart",))
    if not all(_deploy(commands, paths, previous, *stage) for stage in stages):
        return False
    if issue is not None and _await_worker({"target": previous, "issue": issue}, commands, clock, sleep) is None:
        return False
    return _perform_resume(commands)


def _finish(paths, document, result, now):
    """Write the document, append the one journal line of this step and return the result."""
    continuation.write_state(paths.state, document, now=now)
    continuation.append_journal(paths.journal, {"ts": now, "stage": document["stage"], "action": result.action,
                                                "result": result.result, "reason": result.reason,
                                                "target": document["target"], "attempt": document["attempt"]})
    return result


def _fail_stage(document, reason, commands, paths, clock, sleep, now, action):
    """A failed stage from release on: roll back to the previous release and issue, then block."""
    if not _perform_rollback(document, commands, paths, clock, sleep):
        reason = "rollback_failed"
    blocked = _blocked_document(document, reason)
    return _finish(paths, blocked, Result("blocked", action, "blocked", reason), now)


def _idle_facts(commands, paths):
    selector = _selector(paths)
    return Facts(hold=paths.hold.exists(), base_tip=_base_tip(commands),
                 installed_release=_installed_release(commands), selector_issue=selector["issue"],
                 next_issue=_next_issue(commands), disabled_units=_cycle_units_disabled(commands))


def _step_idle(document, commands, paths, now, clock, sleep):
    transition = decide(document, _idle_facts(commands, paths), now)
    if transition.document is None:
        return Result(transition.stage, None, transition.result, transition.reason)
    if transition.action == "repair":
        result = "ok" if _perform_resume(commands) else "wait"
        return _finish(paths, transition.document, Result("idle", "repair", result, transition.reason), now)
    return _finish(paths, transition.document,
                   Result(transition.stage, None, transition.result, transition.reason), now)


def _qualify_facts(document, commands, paths):
    tip = document["target"]
    run = _push_run(commands, tip)
    security, pin, in_flight = None, None, 0
    if run is not None and run["status"] == "completed" and run["conclusion"] == "success":
        security = _security_evidence(commands, run["id"], run["attempt"])
        if security is not None and security.get("selected_ref") != tip:
            pin = _checker_pin(commands)
            in_flight = _runs_in_flight(commands, run["id"])
    return Facts(base_tip=_base_tip(commands), installed_release=_installed_release(commands),
                 selector_issue=_selector(paths)["issue"], push_run=run,
                 security=security, checker_pin=pin, runs_in_flight=in_flight)


def _step_qualify(document, commands, paths, now, clock, sleep):
    facts = _qualify_facts(document, commands, paths)
    transition = decide(document, facts, now)
    if transition.action == "rerun_security":
        if facts.push_run is None or not _rerun_security(commands, facts.push_run["id"], document["target"]):
            return _finish(paths, _blocked_document(document, "security_rerun_failed"),
                           Result("blocked", "rerun_security", "blocked", "security_rerun_failed"), now)
        return _finish(paths, transition.document,
                       Result("qualify", "rerun_security", "wait", "security_rerunning"), now)
    if transition.action == "rerun_ci":
        run = facts.push_run
        taken = _rerun_ci(commands, run["id"], run["attempt"], sleep)
        written = transition.document if taken else dict(transition.document, reason="ci_rerun_failed")
        return _finish(paths, written, Result("qualify", "rerun_ci", "wait", written["reason"]), now)
    return _finish(paths, transition.document,
                   Result(transition.stage, None, transition.result, transition.reason), now)


def _step_quiesce(document, commands, paths, now, clock, sleep):
    facts = Facts(tasks=_task_inventory(commands), pending_publications=_pending_publications(paths))
    transition = decide(document, facts, now)
    if transition.action == "publish_once":
        # The export moves a finished result into the outbox, the publisher opens its pull request.
        published = _run(commands, EXPORT_START)[0] == 0 and _run(commands, PUBLISH_START)[0] == 0
        if published:
            return _finish(paths, transition.document,
                           Result("quiesce", "publish_once", "ok", "publish_once"), now)
        return _finish(paths, dict(document, reason="publish_failed"),
                       Result("quiesce", "publish_once", "wait", "publish_failed"), now)
    if transition.action == "quiesce":
        if not _perform_quiesce(commands):
            return _finish(paths, dict(document, reason="quiesce_failed"),
                           Result("quiesce", "quiesce", "wait", "quiesce_failed"), now)
        return _finish(paths, transition.document,
                       Result("intake_off", "quiesce", "ok", "quiesced"), now)
    return _finish(paths, transition.document,
                   Result("quiesce", None, transition.result, transition.reason), now)


def _step_intake_off(document, commands, paths, now, clock, sleep):
    # The installed script of the previous release: the intake stages need no toolkit values.
    script = f"{RELEASE_ROOT}/releases/{document['previous']}/repository/factory/runtime/gf_deploy.sh"
    ok = _run(commands, [*NSENTER, "bash", script, "intake-off", document["previous"]])[0] == 0
    transition = decide(document, Facts(action_ok=ok), now)
    if ok:
        return _finish(paths, transition.document,
                       Result(transition.stage, "intake_off", "ok", transition.reason), now)
    # Nothing to roll back: intake-off is the first change and the stand still runs the previous release.
    return _finish(paths, transition.document,
                   Result("blocked", "intake_off", "blocked", transition.reason), now)


def _step_release(document, commands, paths, now, clock, sleep):
    ok = _release_action(document["target"], commands, paths)
    transition = decide(document, Facts(action_ok=ok), now)
    if ok:
        return _finish(paths, transition.document,
                       Result("rebind", "release", "ok", "released"), now)
    return _fail_stage(document, "release_failed", commands, paths, clock, sleep, now, "release")


def _step_rebind(document, commands, paths, now, clock, sleep):
    transition = decide(document, Facts(next_issue=_next_issue(commands)), now)
    if transition.result == "blocked":
        return _fail_stage(document, transition.reason, commands, paths, clock, sleep, now, "rebind")
    if not _rebind_action(document, transition.document["issue"], commands, paths, clock, sleep):
        return _fail_stage(document, "rebind_failed", commands, paths, clock, sleep, now, "rebind")
    return _finish(paths, transition.document,
                   Result("restart", "rebind", "ok", "rebound"), now)


def _step_restart(document, commands, paths, now, clock, sleep):
    installed = _installed_release(commands)
    if installed is None or not _build_toolkit(commands, paths, installed) \
            or not _deploy(commands, paths, installed, "restart"):
        return _fail_stage(document, "restart_failed", commands, paths, clock, sleep, now, "restart")
    facts = _await_worker(document, commands, clock, sleep)
    if facts is None:
        return _fail_stage(document, "restart_failed", commands, paths, clock, sleep, now, "restart")
    transition = decide(document, facts, now)
    return _finish(paths, transition.document,
                   Result("resume", "restart", "ok", "restarted"), now)


def _step_resume(document, commands, paths, now, clock, sleep):
    transition = decide(document, Facts(), now)
    continuation.write_state(paths.state, transition.document, now=now)
    if not _perform_resume(commands):
        blocked = _blocked_document(document, "resume_failed")
        return _finish(paths, blocked, Transition("blocked", "resume", blocked, "resume_failed", "blocked"),
                       Result("blocked", "resume", "blocked", "resume_failed"), now)
    continuation.append_journal(paths.journal, {"ts": now, "stage": "idle", "action": "resume", "result": "ok",
                                                "reason": "resumed", "target": document["target"],
                                                "attempt": document["attempt"], "issue": document["issue"],
                                                "duration": now - document["since"]})
    return Result("idle", "resume", "ok", "resumed")


_STEPS = {"idle": _step_idle, "qualify": _step_qualify, "quiesce": _step_quiesce, "intake_off": _step_intake_off,
          "release": _step_release, "rebind": _step_rebind, "restart": _step_restart, "resume": _step_resume}


def _load(paths, now):
    """The stored document, None when absent, False when invalid (fail-closed, never overwritten)."""
    if not paths.state.exists():
        return None
    try:
        return continuation.read_state(paths.state, now=now)
    except continuation.ContractError:
        return False


def run_step(commands, paths, *, clock=time.time, sleep=time.sleep):
    """One transition: facts through the commands, the pure decision, the action, document and journal."""
    now = int(clock())
    document = _load(paths, now)
    if document is False:
        return Result(None, None, "blocked", "continuation_invalid")
    stage = document["stage"] if document else "idle"
    return _STEPS[stage if stage != "blocked" else "idle"](document, commands, paths, now, clock, sleep)


def _default_paths():
    return Paths(state=continuation.STATE_PATH, journal=continuation.JOURNAL_PATH, hold=HOLD_PATH,
                 toolkit_root=TOOLKIT_ROOT, bootstrap_source=BOOTSTRAP_SOURCE, selector=SELECTOR_PATH,
                 outbox=OUTBOX_ROOT, publish_state=PUBLISH_STATE)


def _status(paths):
    document = _load(paths, int(time.time()))
    if document is False:
        print("continuation document invalid", file=sys.stderr)
        return 1
    print(json.dumps(document if document is not None else {"stage": "idle"}))
    return 0


def _journal(paths):
    try:
        records = continuation.read_journal(paths.journal)
    except continuation.ContractError:
        print("continuation journal invalid", file=sys.stderr)
        return 1
    except OSError:
        return 0
    for record in records[-JOURNAL_TAIL:]:
        print(json.dumps(record))
    return 0


def _release_hold(paths):
    """The operator release: remove the hold file and clear a blocked document back to idle."""
    try:
        paths.hold.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        print("hold file not removable", file=sys.stderr)
        return 1
    now = int(time.time())
    document = _load(paths, now)
    if document is False:
        print("continuation document invalid", file=sys.stderr)
        return 1
    if document is not None and document["stage"] == "blocked":
        continuation.write_state(paths.state, _idle_document(now), now=now)
        continuation.append_journal(paths.journal, {"ts": now, "stage": "idle", "action": "release",
                                                    "result": "ok", "reason": "released_by_operator",
                                                    "target": None, "attempt": 0})
    return 0


def main(argv, paths=None):
    paths = paths if paths is not None else _default_paths()
    name = argv[1] if len(argv) > 1 else ""
    if name == "step":
        try:
            result = run_step(command, paths)
        except (OSError, continuation.ContractError):
            result = Result(None, None, "blocked", "step_failed")
        print(json.dumps({"stage": result.stage, "action": result.action, "result": result.result,
                          "reason": result.reason}))
        return 1 if result.result == "blocked" else 0
    if name == "status":
        return _status(paths)
    if name == "journal":
        return _journal(paths)
    if name == "hold":
        try:
            paths.hold.parent.mkdir(parents=True, exist_ok=True)
            paths.hold.touch(exist_ok=True)
        except OSError:
            print("hold file not writable", file=sys.stderr)
            return 1
        return 0
    if name == "release":
        return _release_hold(paths)
    print("usage: gz_continue.py step|status|journal|hold|release", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
