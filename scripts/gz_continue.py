#!/usr/bin/env python3
"""Factory continuation coordinator: the dev stand moves from a merged base commit to the next
Factory intake without an operator (GZDEV-425, GZDEV-426).

``gz_continue.py run`` is the service: one step, then a wait for exactly the event its result
waits for (a completed CI run, an empty task inventory, a moved base tip, a new labelled issue),
then the next step. ``step`` is one step by hand. The user timer gz-continue.timer is the
recovery only: it starts the service five minutes after it stopped. Every step performs at most
one stage transition of the state kept in PostgreSQL (getzilla_factory.continuation): the row
factory.cycle_state and one structured event per step in factory.cycle_events.

  idle       watch for work. The hold file (~/.local/state/gz-continue/HOLD) stops everything
             here. A base tip different from the installed release starts transition A
             (qualify, quiesce, intake_off, release, rebind, restart, resume); an open
             ``factory`` issue the owner labelled, without a task, that the intake would admit and
             that differs from the selector issue starts transition B (quiesce ... resume) on the
             installed release.
             A blocked document for the same tip is retried with attempt + 1; past MAX_ATTEMPTS
             the tip is refused with ``attempts_exhausted`` until the operator runs ``release``.
             Transition B is bounded the same way per release and issue.
             An installed cycle unit (timer or path) that is not enabled is enabled again, and one
             intake starts: a step that was killed after ``resume`` wrote idle must not leave the
             stand without its timers. A repair that fails is recorded once (``blocked`` with
             ``resume_failed``, one FAIL event) and is tried again by the idle rules.
  qualify    the push run of the tip must be completed and successful. A completed run that did
             not succeed is rerun by the coordinator (``gh run rerun --failed``, at most
             MAX_ATTEMPTS - 1 times, one per attempt number); a rerun that never starts is refused
             with ``ci_rerun_refused``, a run that failed every attempt blocks with ``ci_failed``.
             The security evidence of the latest run attempt must say pass with source.head == tip.
             The checker is the one the workflow's rule selected (the operator variable or the
             accepted base commit): the coordinator never writes the checker pin.
  quiesce    never interrupts work: waits while any task sits in a non-terminal state. Then one
             export and one publication run (finished work leaves the stand before anything is
             stopped; the publication kind of the contract is open in this stage), and the stand
             waits while the Linux-only outbox has a folder that is not reviewed. Clean: disable
             the intake, export and publish timers and path units and stop the services; the
             restart counter of the worker is cleared (systemd 255 flushes NRestarts of a loaded
             unit only in reset-failed).
  intake_off gf_deploy.sh intake-off of the previous release. The point of no return.
  release    the qualification is read again (base tip, successful push run, security evidence of
             the tip); a document that does not pass it is refused with ``release_unqualified``
             before any deployment command. A target that is already installed (a step that was
             interrupted after the release stage) gets the stages again: they are idempotent. Then
             toolkit of the tip, gf_deploy.sh release, clone, units and bootstrap factory_lab (the
             migrations of the database) of the tip.
  rebind     the issue for the new selector (the next open ``factory`` issue without a task that
             the intake would admit, else the previous one; transition B keeps its issue only
             while it is still that next issue), the label cycle until the label event is fresh,
             then gf_deploy.sh packet-worker and intake with the toolkit of the installed release.
  restart    gf_deploy.sh restart, then within 60 s the worker must be active with the exact
             status text ``Factory packet v2 <target> <invocation> l5/linux-only-20261225
             issue=<issue>`` and NRestarts 0, and the readiness endpoint must answer ready.
  resume     writes idle first (the intake and the publisher refuse while the document is
             active), then enables the timers and path units and starts the intake once; the
             journal line carries the receipt with the duration since ``since``.
  blocked    a failed stage or an exhausted attempt bound. ``release`` clears it.

The store is written through the ordinary Factory runtime login, so a document is not a proof:
every stage that changes the stand (intake_off, release, rebind, restart, resume) first observes
the installed release and the selector issue, and refuses a document that does not match them
(``stage_untrusted``, nothing is run); a rollback goes only to a commit that is an ancestor of
the target. A stored ``release`` whose target is already installed (a step that was stopped after
the release stage moved ``current``, or a state write the database refused) reads the
qualification again and runs the deployment stages again: they are idempotent (the release stage
of a complete release reuses its environment), so nothing stays half deployed.

decide(document, facts, now) is pure: the stored document (or None) plus the facts observed by
run_step map to one Transition. run_step is the only I/O: it gathers facts through the injected
``commands`` callable (an argv list in, a (returncode, stdout) pair out; the one exception is
``git archive``, which is sent to a file so the tar stays binary), performs the action and
records the step in the store through the injected ``connect`` (a psycopg connection factory; the
default reads FACTORY_DATABASE_URL). A step that changes nothing records nothing. Reason codes
are fixed lowercase words; a failed command is recorded with its return code only, never with
stderr or output text. The coordinator never interrupts an active task, never runs a stage twice
inside one step and never touches anything outside the documented commands. One step runs under
an exclusive lock (``step.lock`` beside the hold file): a second runner (the service and a step
by hand) gets ``step_locked`` and reads, runs and writes nothing.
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

try:
    import fcntl
except ImportError:  # the coordinator runs on Linux; the tests are skipped elsewhere
    fcntl = None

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
RERUN_WAIT = 180
LABEL_CYCLE_SLEEP = 3
LABEL_CYCLES = 6
# The tries of the one addition of a label cycle: a request GitHub refused is asked again.
LABEL_ADD_TRIES = 3
JOURNAL_TAIL = 40
HEX40 = re.compile(r"[0-9a-f]{40}")
# The lock file of one step and the record of a label refresh in progress, beside the hold file.
LOCK_NAME = "step.lock"
REFRESH_NAME = "label-refresh.json"
RUN_ENV = dict(os.environ, GH_PAGER="cat", GH_NO_UPDATE_NOTIFIER="1", GIT_TERMINAL_PROMPT="0")

NSENTER = ("sudo", "-n", "nsenter", "-t", "1", "-n")
SYSTEMCTL = NSENTER + ("systemctl",)
USERCTL = ("systemctl", "--user")
PSQL = NSENTER + ("docker", "exec", "getzilla-factory-postgres", "psql", "-U", "postgres",
                  "-d", "factory_lab", "-At", "-c")
STATUS_QUERY = "SELECT state, count(*) FROM factory.tasks GROUP BY state"
SOURCE_QUERY = "SELECT DISTINCT source_id FROM factory.tasks WHERE source_type='github_issue_projection'"
# The newest generation of every issue task with the terminal proposal of that generation (a
# generation that still runs or waits has none: the left join keeps its line, the proof of a
# started intake): source id, generation, state, repair count, repair limit, failure class and
# diagnostic, one line per issue.
NEWEST_TASK_QUERY = (
    "SELECT t.source_id || '|' || t.generation || '|' || t.state || '|' || t.repair_count || '|' || "
    "t.repair_limit || '|' || coalesce(p.body->>'failure_class', '') || '|' || "
    "coalesce(p.body->>'diagnostic', '') || '|' || t.accounting_blocked || '|' || "
    "t.cost_reserved_micros || '|' || t.tokens_reserved || '|' || "
    "coalesce(extract(epoch from t.updated_at)::bigint, 0) "
    "FROM factory.tasks t LEFT JOIN LATERAL (SELECT q.body FROM factory.execution_proposals q "
    "WHERE q.task_id = t.task_id AND q.proposal_kind = 'terminal' "
    "ORDER BY q.producer_sequence DESC LIMIT 1) p ON true "
    "WHERE t.source_type = 'github_issue_projection' AND t.generation = "
    "(SELECT max(s.generation) FROM factory.tasks s WHERE s.source_id = t.source_id)")
# The identity of a task carries its branch (packet_scope.source_id); the coordinator reads the
# tasks of the base branch it deploys only.
SOURCE_PREFIX = f"{REPOSITORY.lower()}/refs/heads/{BASE_REF}/issues/"
# A stopped generation is admitted again without an operator only for a typed refusal of the model
# output that the writer already retried once inside its packet, inside the repair budget of the
# task, and below the generation bound — or past the bound when the input changed after that
# generation ended: the owner changed the issue, or another release became current (a qualified
# code change that names the refusal; the stage proves the newer release and asks once per
# release). New input is not a blind retry. Any other needs_human stays where it is
# (GZDEV-426, FR03).
REISSUE_GENERATIONS = 3
RECOVERABLE_FAILURES = (("validation", " non_unique_edit ("),)
FIELD_SEPARATOR = "|"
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
    ("user", "gz-automerge.timer"),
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
                              text=True, encoding="utf-8", timeout=COMMAND_TIMEOUT)
        return done.returncode, done.stdout
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 127, ""


@dataclass(frozen=True)
class Paths:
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
    issue_kept: bool | None = None
    push_run: dict | None = None
    security: dict | None = None
    tasks: dict | None = None
    reissuable: dict | None = None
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
    run_id: int | None = None


class Store:
    """The continuation store of one step: its connection and the sequence this step read.

    finish() records the step as one event unless it changes nothing (a step that decides again
    what is already stored, or a nothing-step). A writer on a sequence that moved is refused by
    the database: a duplicate or a stale step writes nothing.
    """

    def __init__(self, connect=None, seq=0):
        self.connect = connect
        self.seq = seq

    def finish(self, stored, document, result, now, **event):
        if document is None or document == stored:
            return result
        self.seq = continuation.write(document, result, expected_seq=self.seq, now=now,
                                      connect=self.connect, **event)
        return result

    def record(self, document, result, now, **event):
        """One event of an action that changed the stand and left the document as it is."""
        self.seq = continuation.write(document, result, expected_seq=self.seq, now=now,
                                      connect=self.connect, **event)
        return result


def _run_ref(run):
    """The reference of a CI run attempt: the evidence of every qualify step."""
    if not run:
        return None
    return f"github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['attempt']}"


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
        # Transition B is bounded like transition A: a blocked document for the same release and
        # the same issue is the record of a failed try and counts its attempt.
        attempt = 1
        if (document is not None and document["stage"] == "blocked"
                and document["target"] == facts.installed_release and document["issue"] == facts.next_issue):
            attempt = document["attempt"] + 1
        if attempt > continuation.MAX_ATTEMPTS:
            blocked = _document("blocked", target=facts.installed_release, previous=document["previous"],
                                previous_issue=document["previous_issue"], issue=facts.next_issue,
                                attempt=continuation.MAX_ATTEMPTS, since=document["since"],
                                reason="attempts_exhausted")
            return Transition("blocked", None, blocked, "attempts_exhausted", "blocked")
        entered = _document("quiesce", target=facts.installed_release, previous=facts.installed_release,
                            previous_issue=facts.selector_issue, issue=facts.next_issue, attempt=attempt, since=now,
                            reason="rebind_needed")
        return Transition("quiesce", None, entered, "rebind_needed", "ok")
    if facts.disabled_units:
        # A step that was killed after resume wrote idle leaves the cycle units disabled.
        return Transition("idle", "repair", _idle_document(now), "units_restored", "ok")
    if facts.next_issue is not None and facts.next_issue == facts.selector_issue:
        # The bound issue has no task: the intake did not take it (its start failed or a step was
        # interrupted). Idle starts the intake again, bounded like a transition: a blocked document
        # for the same release and issue is the record of a failed start and counts its attempt.
        if _intake_attempt(document, facts) > continuation.MAX_ATTEMPTS:
            blocked = _document("blocked", target=facts.installed_release, previous=document["previous"],
                                previous_issue=document["previous_issue"], issue=facts.selector_issue,
                                attempt=continuation.MAX_ATTEMPTS, since=document["since"],
                                reason="attempts_exhausted")
            return Transition("blocked", None, blocked, "attempts_exhausted", "blocked")
        return Transition("idle", "intake", _idle_document(now), "intake_pending", "ok")
    return Transition("idle", None, None, "up_to_date", "nothing")


def _intake_attempt(document, facts):
    """The attempt of the next start of the intake for the bound issue: one more than a blocked
    document that records a failed start for the same release and issue."""
    if (document is not None and document["stage"] == "blocked"
            and document["target"] == facts.installed_release and document["issue"] == facts.selector_issue
            and document["reason"] in ("intake_failed", "attempts_exhausted", "reissue_refused", "label_refused")):
        return document["attempt"] + 1
    return 1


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
    if evidence is None:
        return _wait(document, "evidence_missing")
    if evidence.get("head") != tip:
        return _wait(document, "evidence_stale")
    # The checker named by the evidence is the one the workflow's rule selected (the operator
    # variable or the accepted base commit); the coordinator does not choose it and never writes it.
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
    if document["reason"] == "previous_pr_open":
        # The pull request of the previous mission is open: the publisher alone is asked again (the
        # journal makes it idempotent), the export is not run a second time. Only its answer 0 ends the wait.
        return Transition("quiesce", "publish_once", dict(document, reason="publish_once"), "publish_once", "wait")
    if document["reason"] not in ("publish_once", "publication_pending", "quiesce_failed"):
        # Finished work leaves the stand before anything is stopped: one export, one publication.
        # A quiesce that failed and is tried again does not publish a second time.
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
        if facts.base_tip is None:
            return _wait(document, "base_unavailable")
        if facts.base_tip != document["target"]:
            # The base moved while transition B ran: a new issue is not bound to the release that
            # the next transition leaves. The document goes back to idle and the idle rules
            # qualify the new tip first (transition A); the stand stays quiesced until then.
            return Transition("idle", None, _idle_document(now), "tip_moved", "ok")
        issue = document["issue"]
        # Transition B binds the issue of its document: only while the issue is still one the intake
        # would admit and that has no task (``issue_kept``; None when the answer is not available).
        if facts.issue_kept is None:
            return _wait(document, "issue_unavailable")
        if not facts.issue_kept:
            return Transition("blocked", None, _blocked_document(document, "issue_changed"), "issue_changed",
                              "blocked", rollback=True)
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


# The stages that change the stand. The installed release must be the previous release until the
# release is deployed and the target from the rebind on; the selector issue must be the previous
# issue until the rebind moves it and the document issue after it.
_TRUSTED = {"quiesce": ("previous", "previous_issue"), "intake_off": ("previous", "previous_issue"),
            "release": ("previous", "previous_issue"), "rebind": ("target", "previous_issue"),
            "restart": ("target", "issue"), "resume": ("target", "issue")}


def _decide_trusted(document, facts):
    """None when the stored document matches the stand; else the transition that refuses it.

    The store is written through the ordinary Factory runtime login, so a stored stage is not a
    proof that the rules chose it. A document that names another release than the installed one,
    or another selector issue than the stand has, is refused before any command runs; the idle
    rules then decide the stand again from what they observe.

    Two states are legitimate and are not mismatches, the record of a step that was stopped
    after it changed the stand and before it could write (or whose write the database refused):

    - a stored ``release`` whose target is already installed: the release stage of gf_deploy.sh
      moved ``current`` before ``clone``, ``units`` and ``bootstrap`` ran. ``_step_release`` reads
      the qualification again and runs the deployment stages again, which are idempotent, so
      nothing stays half deployed;
    - a stored ``rebind`` whose selector already names the issue this rebind binds (the issue of
      the document for transition B, the next issue for transition A): the bind ran. The rebind
      runs again under its own admission checks and goes on to ``restart`` and ``resume``.
    """
    fields = _TRUSTED.get(document["stage"])
    if fields is None:
        return None
    release, issue = fields
    if document["stage"] == "rebind":
        bound = document["issue"] if document["target"] == document["previous"] else facts.next_issue
        if bound is not None and document["target"] == facts.installed_release and facts.selector_issue == bound:
            return None
    if document[release] != facts.installed_release or document[issue] != facts.selector_issue:
        deployed = (document["stage"] == "release" and document["target"] == facts.installed_release
                    and document[issue] == facts.selector_issue)
        if not deployed:
            return Transition("blocked", None, _blocked_document(document, "stage_untrusted"),
                              "stage_untrusted", "blocked")
    return None


def _qualified(document, facts):
    """The qualification read again: the base tip is the target, its push run succeeded and the
    security evidence of that run attempt says pass for the target."""
    run, evidence = facts.push_run, facts.security
    return (facts.base_tip == document["target"] and run is not None and run.get("status") == "completed"
            and run.get("conclusion") == "success" and evidence is not None
            and evidence.get("head") == document["target"] and evidence.get("status") == "pass")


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
        with paths.selector.open("rb") as stream:
            raw = stream.read(4097)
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


def _label_events(commands, issue):
    """The event records of one issue as the intake reads them, every page (an issue with more
    than 100 events keeps its newest label event on a later page); None when GitHub did not answer.
    gh --paginate --slurp answers one array of pages."""
    code, out = _run(commands, ["gh", "api", f"repos/{REPOSITORY}/issues/{issue}/events?per_page=100",
                                "--paginate", "--slurp"])
    try:
        pages = json.loads(out) if code == 0 else None
    except ValueError:
        pages = None
    if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
        return None
    return [record for page in pages for record in page]


def _owner_label(commands, issue):
    """(state, event) of the ``factory`` label of the issue, read with the rule of the intake
    (github_intake.owner_label): state True and the latest label event when the intake accepts the
    label, a labeling by the owner; False and None when it does not; None and None when GitHub did
    not answer. A label another actor applied is never refreshed into an owner label: that would
    be an approval the owner did not give."""
    events = _label_events(commands, issue)
    if events is None:
        return None, None
    from getzilla_factory import github_intake
    try:
        return True, github_intake.owner_label(events)
    except RuntimeError:
        # The intake refuses this history (a label of another actor, a malformed record).
        return False, None


def _owner_labelled(commands, issue):
    """True, False or None (GitHub did not answer) for the ``factory`` label of the issue."""
    return _owner_label(commands, issue)[0]


def _newest_tasks(commands):
    """The newest generation of every issue task: ``{issue: (generation, state, repairs, limit,
    failure_class, diagnostic, accounting_blocked, cost_reserved, tokens_reserved)}``; None when
    the database did not answer or a line is damaged."""
    code, out = _run(commands, [*PSQL, NEWEST_TASK_QUERY])
    if code != 0:
        return None
    tasks = {}
    for line in out.splitlines():
        fields = line.split(FIELD_SEPARATOR)
        if len(fields) != 11:
            return None
        source = fields[0].strip()
        if not all(field.isdigit() for field in (fields[1], fields[3], fields[4], fields[8], fields[9],
                                                  fields[10])):
            return None
        if fields[7] not in ("true", "false"):
            return None
        # A task of another branch of the repository is another task: its refusal never authorizes
        # a retry here.
        if not source.startswith(SOURCE_PREFIX):
            continue
        number = source[len(SOURCE_PREFIX):]
        if not number.isdigit():
            return None
        tasks[int(number)] = (int(fields[1]), fields[2], int(fields[3]), int(fields[4]),
                              fields[5], fields[6], fields[7] == "true", int(fields[8]), int(fields[9]),
                              int(fields[10]))
    return tasks


def _typed_refusal(facts):
    """Whether the newest generation of an issue stopped in a typed recoverable refusal inside the
    repair budget, with its accounting settled."""
    (generation, state, repairs, limit, failure_class, diagnostic,
     accounting_blocked, cost_reserved, tokens_reserved, ended) = facts
    return (state == TaskStatus.NEEDS_HUMAN.value and repairs < limit
            and not accounting_blocked and cost_reserved == 0 and tokens_reserved == 0
            and any(failure_class == kind and marker in diagnostic for kind, marker in RECOVERABLE_FAILURES))


def _release_installed_at():
    """Epoch seconds at which the installed release became current (the modification time of the
    ``current`` link, moved by every release and rebind); None when it cannot be read. A stopped
    generation ended after its own release became current (the release waits for no active task),
    so a generation that ended before this time stopped on another release."""
    try:
        return int(os.lstat(RELEASE_ROOT + "/current").st_mtime)
    except (OSError, ValueError):
        return None


def _reissuable(tasks, updated=None, release_at=None):
    """The issue tasks that are admitted again through the retry-issue stage: a typed recoverable
    refusal below the generation bound, or past the bound when the input changed after that
    generation ended — the owner changed the issue (``updated``: ``{issue: epoch seconds of the
    issue update}``; an issue GitHub did not answer about never counts as changed), or another
    release became current after it ended (``release_at``: epoch seconds, None when unknown). The
    stage retry-issue keeps its own proof of the newer release and refuses the same release;
    the record of the stage asks once per release and issue. ``{issue: generation}``."""
    issues = {}
    for issue, facts in (tasks or {}).items():
        generation, ended = facts[0], facts[9]
        changed = (updated is not None and type(updated.get(issue)) is int and updated[issue] > ended)
        released = type(release_at) is int and release_at > ended
        if _typed_refusal(facts) and (generation < REISSUE_GENERATIONS or changed or released):
            issues[issue] = generation
    return issues


def _issue_updates(issues):
    """``{number: epoch seconds}`` of the update time of every listed issue; an issue without a
    readable time is absent (it never counts as changed)."""
    updates = {}
    for item in issues if isinstance(issues, list) else ():
        if not isinstance(item, dict) or type(item.get("number")) is not int:
            continue
        moment = _timestamp(item.get("updated_at"))
        if moment is not None:
            updates[item["number"]] = int(moment.timestamp())
    return updates


def _next_issue(commands, reissuable=None):
    """The lowest open ``factory`` issue without a task that the intake would admit, with a
    ``factory`` label the owner applied; after every such issue, the lowest one whose stopped task
    is a typed recoverable refusal (it is admitted again through the retry-issue stage)."""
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
    reissuable = (_reissuable(_newest_tasks(commands), _issue_updates(issues), _release_installed_at())
                  if reissuable is None else reissuable)
    for candidates in (lambda number: number not in bound, lambda number: number in reissuable):
        for number in numbers:
            # The label history is read for the candidates in order, one GitHub call each: an issue
            # whose label another actor applied is passed over, one GitHub did not answer about too.
            if candidates(number) and _owner_labelled(commands, number) is True:
                return number
    return None


def _issue_kept(commands, number):
    """Whether one issue is still one the intake would admit and that has no task (or whose task is
    a typed recoverable refusal): the issue of transition B at its rebind. False when it is no
    longer among the open labelled issues (closed, deleted or unlabelled), when the intake would
    not admit it any more or when it has a task that stays; None when GitHub or the database did
    not answer."""
    code, out = _run(commands, ISSUE_LIST)
    try:
        items = json.loads(out) if code == 0 else None
    except ValueError:
        items = None
    if not isinstance(items, list):
        return None
    item = next((entry for entry in items if isinstance(entry, dict) and entry.get("number") == number), None)
    if item is None or not _admissible(item):
        return False
    bound = _bound_issues(commands)
    if bound is None:
        return None
    tasks = _newest_tasks(commands) if number in bound else {}
    if tasks is None:
        return None
    # The rule is the one of the idle step: a newer release is new input here too.
    if number in bound and number not in _reissuable(tasks, _issue_updates(items), _release_installed_at()):
        return False
    return _owner_labelled(commands, number)


def _listed_issues(commands):
    """The open labelled issues as the REST list answers them; None when GitHub did not answer."""
    code, out = _run(commands, ISSUE_LIST)
    try:
        issues = json.loads(out) if code == 0 else None
    except ValueError:
        issues = None
    return issues if isinstance(issues, list) else None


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
        # The automerge merges a reviewed pull request into the base; while the stand moves to a
        # release nothing may move the base under it (a missing automerge unit is tolerated).
        (USERCTL + ("disable", "--now", "gz-automerge.timer"), (5,)),
        (USERCTL + ("stop", "gz-automerge.service"), (5,)),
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
        (USERCTL + ("enable", "--now", "gz-automerge.timer"), (5,)),
    ]


def _unit_missing(commands, argv):
    """True when the unit of one enable or disable command has no unit file (is-enabled answers 4)."""
    manager = SYSTEMCTL if argv[0] == "sudo" else USERCTL
    return _run(commands, [*manager, "is-enabled", argv[-1]])[0] == 4


def _run_units(commands, plan):
    """The unit commands of quiesce or resume; False on the first command that failed and is not
    tolerated. Where the plan tolerates a missing unit (5), exit 1 is tolerated only when the unit
    is really missing: systemd 255 answers 1 for enable or disable of a unit without a unit file."""
    for argv, tolerated in plan:
        code, _ = _run(commands, argv)
        if code == 0 or tolerated == "any" or code in tolerated:
            continue
        if 5 in tolerated and code == 1 and _unit_missing(commands, argv):
            continue
        return False
    return True


def _perform_quiesce(commands):
    if not _run_units(commands, _quiesce_commands()):
        return False
    # is-active answers 3 for an inactive unit and 4 for a unit that is not installed (the export
    # path unit is installed by the operator, not by the release): neither runs.
    for unit in deployed_units:
        if _run(commands, [*SYSTEMCTL, "is-active", unit])[0] not in (3, 4):
            return False
    return _run(commands, [*USERCTL, "is-active", "gz-publish.service"])[0] in (3, 4)


def _perform_resume(commands):
    """The cycle units of the stand enabled again. The intake is not started here: it refuses while
    a document is active, so the idle rules start it from idle (_step_intake) and verify the result."""
    return _run_units(commands, _resume_commands())


def _run_left(commands, run_id, sleep):
    """True when the run left the completed state within RERUN_WAIT after a rerun was asked for."""
    for _ in range(RERUN_WAIT // RERUN_POLL):
        code, out = _run(commands, ["gh", "run", "view", str(run_id), "-R", REPOSITORY, "--json", "status,attempt"])
        try:
            view = json.loads(out) if code == 0 else None
        except ValueError:
            view = None
        if isinstance(view, dict) and view.get("status") != "completed":
            return True
        sleep(RERUN_POLL)
    return False


def _rerun_ci(commands, run_id, seen, sleep):
    """Rerun the failed jobs of the push run; False when GitHub did not take or start the command.

    After the command the run is polled for the bound: a rerun that starts changes the status or
    the attempt number; one that does not is a command GitHub refused.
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
            return True
        sleep(RERUN_POLL)
    return False


def _release_action(sha, commands, paths):
    """Toolkit of the commit, then release, clone, units and the migrations of the database.

    The server answers ready only on a complete schema (its readiness compares the applied
    migrations with the packaged ones), so the bootstrap stage runs before the restart verifies
    the worker. Migrations are forward-only: after a release with a migration the previous
    release is not ready on the newer schema, so a rollback then ends as rollback_failed.
    """
    if not _build_toolkit(commands, paths, sha):
        return False
    for stage in ("release", "clone", "units"):
        if not _deploy(commands, paths, sha, stage, sha):
            return False
    return _deploy(commands, paths, sha, "bootstrap", "factory_lab")


def _timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def _latest_label_event(commands, issue):
    events = _label_events(commands, issue)
    if events is None:
        return None
    for item in reversed(events):
        # The intake reads the latest labeled event of the factory label by the owner; another
        # label added later says nothing about the freshness of this one.
        label = item.get("label") if isinstance(item, dict) else None
        if isinstance(label, dict) and label.get("name", "").lower() == "factory" and item.get("event") == "labeled":
            return _timestamp(item.get("created_at"))
    return None


def _issue_updated(commands, issue):
    code, out = _run(commands, ["gh", "issue", "view", str(issue), "-R", REPOSITORY, "--json", "updatedAt"])
    try:
        value = json.loads(out).get("updatedAt") if code == 0 else None
    except ValueError:
        value = None
    return _timestamp(value)


def _refresh_path(paths):
    return paths.hold.parent / REFRESH_NAME


def _write_refresh(paths, issue, event):
    """The record of one refresh, written before its removal: the issue and the id of the owner
    label event the cycle verified. A reader sees either the whole record or none."""
    path = _refresh_path(paths)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps({"issue": issue, "event": event}), encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def _clear_refresh(paths):
    try:
        _refresh_path(paths).unlink()
    except FileNotFoundError:
        pass


REISSUE_NAME = "reissue.json"


def _reissue_path(paths):
    return paths.hold.parent / REISSUE_NAME


def _write_reissue(paths, issue, release):
    """The record that the retry-issue stage released the ledger row of ``issue`` for ``release``:
    written after the stage answered 0 and before the intake starts. A reader sees either the whole
    record or none; a record of another release or issue never matches."""
    path = _reissue_path(paths)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps({"issue": issue, "release": release}), encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def _read_reissue(paths):
    try:
        record = json.loads(_reissue_path(paths).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (not isinstance(record, dict) or type(record.get("issue")) is not int
            or not isinstance(record.get("release"), str)):
        return None
    return {"issue": record["issue"], "release": record["release"]}


def _clear_reissue(paths):
    try:
        _reissue_path(paths).unlink()
    except FileNotFoundError:
        pass


def _issue_open(commands, issue):
    """True when the issue is open, False when it is not, None when GitHub did not answer."""
    code, out = _run(commands, ["gh", "issue", "view", str(issue), "-R", REPOSITORY, "--json", "state"])
    try:
        state = json.loads(out).get("state") if code == 0 else None
    except ValueError:
        state = None
    return None if not isinstance(state, str) else state == "OPEN"


def _refresh_approved(before, removal, event):
    """Whether ``removal`` is the removal of one refresh of the owner label event ``event``: the
    intake accepts the history before the removal as a labeling by the owner with that id, and the
    label was removed by the account that applied it."""
    from getzilla_factory import github_intake
    try:
        verified = github_intake.owner_label(before)
    except RuntimeError:
        return False
    applied = next((item for item in before if isinstance(item, dict) and item.get("id") == event), None)
    remover = removal.get("actor") if isinstance(removal, dict) else None
    applier = applied.get("actor") if isinstance(applied, dict) else None
    same = isinstance(remover, dict) and isinstance(applier, dict) and remover.get("id") == applier.get("id")
    return applied is not None and verified.id == event and verified.by_owner and same


def _finish_refresh(commands, paths):
    """Complete the label refresh a stopped step left unfinished; True when nothing is pending.

    A refresh is recorded before the label is removed. A step that stops between the removal and
    the addition leaves the issue without its label, which neither the coordinator nor the intake
    takes again: the approval of the owner would be lost. The label is added again only when the
    history of the issue still shows the recorded owner label event, then one removal by the same
    account, then nothing: the addition completes the approval the owner gave and creates none.
    Any other history (a label another actor applied, a newer labeling by the owner), a closed
    issue or a record that is not of this contract replaces the record. False when GitHub did not
    answer: the record stays and the next step completes the refresh.
    """
    try:
        record = json.loads(_refresh_path(paths).read_bytes())
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        _clear_refresh(paths)
        return True
    if (not isinstance(record, dict) or type(record.get("issue")) is not int
            or type(record.get("event")) is not int):
        _clear_refresh(paths)
        return True
    issue = record["issue"]
    records = _label_events(commands, issue)
    if records is None:
        return False
    # The records come oldest first; the last factory label event is the newest one.
    latest = None
    for item in records:
        if (isinstance(item, dict) and item.get("event") in ("labeled", "unlabeled")
                and isinstance(item.get("label"), dict)
                and str(item["label"].get("name", "")).lower() == "factory"):
            latest = item
    if latest is None or latest["event"] == "labeled":
        # Nothing was removed, or the owner labelled the issue again: nothing to complete.
        _clear_refresh(paths)
        return True
    if _refresh_approved(records[:records.index(latest)], latest, record["event"]):
        opened = _issue_open(commands, issue)
        if opened is None:
            return False
        if opened and _run(commands, ["gh", "issue", "edit", str(issue), "-R", REPOSITORY, "--add-label",
                                      "factory"])[0] != 0:
            return False
    _clear_refresh(paths)
    return True


def _label_cycle(commands, issue, clock, sleep, paths):
    """Cycle the factory label until its label event is not older than the issue, at most 6 cycles.

    True when the label is fresh. None when GitHub did not answer a read: the next step reads
    again and nothing is rolled back for an unknown. False when the label is not one the owner
    applied or a label command failed.

    Only an issue whose factory label the owner applied is cycled: the cycle re-applies the label
    with the credentials of the operator, and that must not turn the label of another actor into
    an approval of the owner. The update time is read again after every cycle: the cycle itself
    moves it, and the intake compares the label event with the update time it reads at its own run.
    Every removal is recorded before it runs: a step that stops before the addition leaves the
    issue without its label, and the next step adds it again from that record (_finish_refresh).
    """
    state, verified = _owner_label(commands, issue)
    if state is not True:
        return None if state is None else False
    latest = _timestamp(verified.created_at)
    for _ in range(LABEL_CYCLES):
        updated = _issue_updated(commands, issue)
        if updated is None:
            return None
        if latest is not None and latest >= updated:
            return True
        try:
            _write_refresh(paths, issue, verified.id)
        except OSError:
            return False
        if _run(commands, ["gh", "issue", "edit", str(issue), "-R", REPOSITORY, "--remove-label",
                           "factory"])[0] != 0:
            # The label may be removed or not: the record stays and the next step reads the history.
            return False
        sleep(LABEL_CYCLE_SLEEP)
        for _ in range(LABEL_ADD_TRIES):
            if _run(commands, ["gh", "issue", "edit", str(issue), "-R", REPOSITORY, "--add-label",
                               "factory"])[0] == 0:
                break
            sleep(LABEL_CYCLE_SLEEP)
        else:
            return False
        _clear_refresh(paths)
        sleep(LABEL_CYCLE_SLEEP)
        latest = _latest_label_event(commands, issue)
        if latest is None:
            return None
    updated = _issue_updated(commands, issue)
    if updated is None:
        return None
    return latest is not None and latest >= updated


def _rebind_action(document, issue, commands, paths, clock, sleep):
    """Label cycle for a new issue, then packet-worker and intake with the toolkit of the installed
    release. None when GitHub did not answer the label history: the step waits, nothing is rolled back."""
    installed = _installed_release(commands)
    if installed is None or not _build_toolkit(commands, paths, installed):
        return False
    if issue != document["previous_issue"]:
        fresh = _label_cycle(commands, issue, clock, sleep, paths)
        if fresh is None:
            return None
        if not fresh:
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
    """Restore the previous release and issue; False when any restore step fails (fail-closed).

    The target comes from the document, so it must be an ancestor of the target of the transition
    (a former tip of the base branch or a commit merged into it): a document that names any other
    commit is not rolled back.
    """
    previous, issue = document["previous"], document["previous_issue"]
    if previous is None:
        return False
    if _run(commands, ["git", "-C", SOURCE_CLONE, "merge-base", "--is-ancestor", previous,
                       document["target"]])[0] != 0:
        return False
    if _installed_release(commands) != previous and not _release_action(previous, commands, paths):
        return False
    if not _build_toolkit(commands, paths, previous):
        return False
    # gf_deploy.sh refuses a change of the issue while the intake units exist or a service of the
    # stand runs (packet cutover not quiescent): the rollback quiets the stand and removes the
    # intake units before it restores the selector, as the forward transition does.
    if not _perform_quiesce(commands) or not _deploy(commands, paths, previous, "intake-off", previous):
        return False
    worker = ("packet-worker", previous, BASE_REF, str(issue)) if issue is not None else ("packet-worker", previous)
    stages = (worker, ("intake", previous), ("restart",))
    if not all(_deploy(commands, paths, previous, *stage) for stage in stages):
        return False
    if issue is not None and _await_worker({"target": previous, "issue": issue}, commands, clock, sleep) is None:
        return False
    return _perform_resume(commands)


def _fail_stage(document, reason, commands, paths, clock, sleep, now, action, store, **event):
    """A failed stage from release on: roll back to the previous release and issue, then block."""
    if not _perform_rollback(document, commands, paths, clock, sleep):
        reason = "rollback_failed"
    blocked = _blocked_document(document, reason)
    return store.finish(document, blocked, Result("blocked", action, "blocked", reason), now, **event)


def _idle_facts(commands, paths):
    selector = _selector(paths)
    installed = _installed_release(commands)
    bound = _bound_issues(commands)
    # The generations are read only while the selected issue keeps a task: the stand is idle then,
    # and the question is whether that task is a typed recoverable refusal.
    reissuable = {}
    if bound and selector["issue"] in bound:
        reissuable = _reissuable(_newest_tasks(commands), _issue_updates(_listed_issues(commands)),
                                 _release_installed_at())
    return Facts(hold=paths.hold.exists(), base_tip=_base_tip(commands),
                 installed_release=installed, selector_issue=selector["issue"],
                 next_issue=_next_issue(commands, reissuable), reissuable=reissuable,
                 disabled_units=_cycle_units_disabled(commands))


def _step_idle(document, commands, paths, now, clock, sleep, store):
    facts = _idle_facts(commands, paths)
    transition = decide(document, facts, now)
    if transition.document is None:
        return Result(transition.stage, None, transition.result, transition.reason)
    if transition.action == "repair":
        if _perform_resume(commands):
            return store.finish(document, transition.document,
                                Result("idle", "repair", "ok", "units_restored"), now)
        # The failure of resume is visible in the store: one FAIL event and a blocked document. The
        # idle rules decide a blocked document, so the repair is tried again until the units are
        # enabled; the record of another refusal (a refused candidate) stays as it is.
        failed = Result("blocked", "repair", "blocked", "resume_failed")
        if document is not None and document["stage"] == "blocked":
            return failed
        blocked = _document("blocked", target=facts.installed_release, previous=facts.installed_release,
                            previous_issue=facts.selector_issue, issue=None, attempt=1, since=now,
                            reason="resume_failed")
        return store.finish(document, blocked, failed, now)
    if transition.action == "intake":
        return _step_intake(document, transition, facts, commands, now, store, paths, sleep)
    return store.finish(document, transition.document,
                        Result(transition.stage, None, transition.result, transition.reason), now)


def _qualify_facts(document, commands, paths):
    tip = document["target"]
    run = _push_run(commands, tip)
    security = None
    if run is not None and run["status"] == "completed" and run["conclusion"] == "success":
        security = _security_evidence(commands, run["id"], run["attempt"])
    return Facts(base_tip=_base_tip(commands), installed_release=_installed_release(commands),
                 selector_issue=_selector(paths)["issue"], push_run=run, security=security)


def _step_qualify(document, commands, paths, now, clock, sleep, store):
    facts = _qualify_facts(document, commands, paths)
    transition = decide(document, facts, now)
    run = facts.push_run
    event = {"run_id": run["id"] if run else None, "evidence_ref": _run_ref(run)}

    def result(stage, action, outcome, reason):
        return Result(stage, action, outcome, reason, run_id=event["run_id"])

    if transition.action == "rerun_ci":
        taken = _rerun_ci(commands, run["id"], run["attempt"], sleep)
        if taken:
            return store.finish(document, transition.document,
                                result("qualify", "rerun_ci", "wait", "ci_rerunning"), now, **event)
        # A command GitHub did not take consumes no attempt and is tried once more on the next step.
        if document["reason"] == "ci_rerun_retry":
            blocked = _blocked_document(document, "ci_rerun_failed")
            return store.finish(document, blocked, result("blocked", "rerun_ci", "blocked", "ci_rerun_failed"),
                                now, **event)
        return store.finish(document, dict(document, reason="ci_rerun_retry"),
                            result("qualify", "rerun_ci", "wait", "ci_rerun_retry"), now, **event)
    return store.finish(document, transition.document,
                        result(transition.stage, transition.action, transition.result, transition.reason), now, **event)


PUBLISH_STATUS = [*USERCTL, "show", "gz-publish.service", "-p", "ExecMainStatus", "--value"]
PUBLISH_STAMP = [*USERCTL, "show", "gz-publish.service", "-p", "ExecMainExitTimestampMonotonic", "--value"]


def _publish_result(commands):
    """'ok', 'open' (exit 3: the pull request of the previous mission is not merged) or 'failed'.

    Exit 3 counts only when this start ran the publisher: the time of its last exit moved. A start
    that did not run the unit leaves the status of the run before, which proves nothing.
    """
    before = _run(commands, PUBLISH_STAMP)[1]
    if _run(commands, PUBLISH_START)[0] == 0:
        return "ok"
    code, out = _run(commands, PUBLISH_STATUS)
    after = _run(commands, PUBLISH_STAMP)[1]
    return "open" if code == 0 and out.strip() == "3" and after.strip() not in ("", before.strip()) else "failed"


def _step_quiesce(document, commands, paths, now, clock, sleep, store):
    facts = Facts(tasks=_task_inventory(commands), pending_publications=_pending_publications(paths))
    transition = decide(document, facts, now)
    if transition.action == "publish_once":
        # The export moves a finished result into the outbox, the publisher opens its pull request.
        if document["reason"] != "previous_pr_open" and _run(commands, EXPORT_START)[0] != 0:
            published = "failed"
        else:
            published = _publish_result(commands)
        if published == "open":
            # WAIT_PREVIOUS_PR: one open pull request per stand; the next step asks the publisher again.
            return store.finish(document, dict(document, reason="previous_pr_open"),
                                Result("quiesce", "publish_once", "wait", "previous_pr_open"), now)
        if published == "ok":
            return store.finish(document, transition.document,
                                Result("quiesce", "publish_once", "ok", "publish_once"), now)
        return store.finish(document, dict(document, reason="publish_failed"),
                            Result("quiesce", "publish_once", "wait", "publish_failed"), now)
    if transition.action == "quiesce":
        if not _perform_quiesce(commands):
            return store.finish(document, dict(document, reason="quiesce_failed"),
                                Result("quiesce", "quiesce", "wait", "quiesce_failed"), now)
        return store.finish(document, transition.document,
                            Result("intake_off", "quiesce", "ok", "quiesced"), now)
    return store.finish(document, transition.document,
                        Result("quiesce", None, transition.result, transition.reason), now)


def _step_intake_off(document, commands, paths, now, clock, sleep, store):
    # The installed script of the previous release: the intake stages need no toolkit values.
    script = f"{RELEASE_ROOT}/releases/{document['previous']}/repository/factory/runtime/gf_deploy.sh"
    ok = _run(commands, [*NSENTER, "bash", script, "intake-off", document["previous"]])[0] == 0
    transition = decide(document, Facts(action_ok=ok), now)
    if ok:
        return store.finish(document, transition.document,
                            Result(transition.stage, "intake_off", "ok", transition.reason), now)
    # Nothing to roll back: intake-off is the first change and the stand still runs the previous release.
    return store.finish(document, transition.document,
                        Result("blocked", "intake_off", "blocked", transition.reason), now)


def _step_release(document, commands, paths, now, clock, sleep, store):
    facts = _qualify_facts(document, commands, paths)
    run = facts.push_run
    event = {"run_id": run["id"] if run else None, "evidence_ref": _run_ref(run)}
    if not _qualified(document, facts):
        # A stored release stage is not a proof of qualification: nothing is deployed.
        blocked = _blocked_document(document, "release_unqualified")
        return store.finish(document, blocked, Result("blocked", "release", "blocked", "release_unqualified",
                                                      run_id=event["run_id"]), now, **event)
    # A target that is already installed is the record of an interrupted step: gf_deploy.sh moves
    # current in its release stage, before clone, units and bootstrap run. The stages are run
    # again, never skipped: they are idempotent (release reuses the environment of a complete
    # release and completes an interrupted one; clone, units and bootstrap complete what is
    # missing), so nothing is left half deployed.
    ok = _release_action(document["target"], commands, paths)
    transition = decide(document, Facts(action_ok=ok), now)
    if ok:
        return store.finish(document, transition.document, Result("rebind", "release", "ok", "released"), now,
                            **event)
    return _fail_stage(document, "release_failed", commands, paths, clock, sleep, now, "release", store, **event)


def _step_rebind(document, commands, paths, now, clock, sleep, store):
    kept = None
    base_tip = None
    if document["target"] == document["previous"]:
        kept = _issue_kept(commands, document["issue"])
        base_tip = _base_tip(commands)
    transition = decide(document, Facts(next_issue=_next_issue(commands), issue_kept=kept, base_tip=base_tip), now)
    if transition.result == "wait":
        return store.finish(document, transition.document, Result("rebind", None, "wait", transition.reason), now)
    if transition.result == "blocked":
        return _fail_stage(document, transition.reason, commands, paths, clock, sleep, now, "rebind", store)
    if transition.stage == "idle":
        # The base moved during transition B: back to idle with one event, nothing is bound.
        return store.finish(document, transition.document,
                            Result("idle", None, transition.result, transition.reason), now)
    done = _rebind_action(document, transition.document["issue"], commands, paths, clock, sleep)
    if done is None:
        # GitHub did not answer the label history: an unknown is never a refusal that rolls back.
        waited = _wait(document, "label_unavailable")
        return store.finish(document, waited.document, Result("rebind", None, "wait", waited.reason), now)
    if not done:
        return _fail_stage(document, "rebind_failed", commands, paths, clock, sleep, now, "rebind", store)
    return store.finish(document, transition.document, Result("restart", "rebind", "ok", "rebound"), now)


def _step_restart(document, commands, paths, now, clock, sleep, store):
    installed = _installed_release(commands)
    if installed is None or not _build_toolkit(commands, paths, installed) \
            or not _deploy(commands, paths, installed, "restart"):
        return _fail_stage(document, "restart_failed", commands, paths, clock, sleep, now, "restart", store)
    facts = _await_worker(document, commands, clock, sleep)
    if facts is None:
        return _fail_stage(document, "restart_failed", commands, paths, clock, sleep, now, "restart", store)
    transition = decide(document, facts, now)
    # The status text of the worker is the readiness evidence of the restart.
    return store.finish(document, transition.document, Result("resume", "restart", "ok", "restarted"), now,
                        evidence_ref=facts.worker_text)


def _step_resume(document, commands, paths, now, clock, sleep, store):
    transition = decide(document, Facts(), now)
    # The receipt first (the bound issue and the duration of the whole transition), then idle:
    # the intake and the publisher refuse while the document is active. The intake is started by
    # the next step from idle, while the bound issue has no task (_step_intake).
    store.finish(document, dict(document, reason="resumed"),
                 Result("resume", "resume", "ok", "resumed"), now, duration=now - document["since"])
    store.finish(document, transition.document, Result("idle", "resume", "ok", "idle"), now)
    if not _perform_resume(commands):
        blocked = _blocked_document(document, "resume_failed")
        return store.finish(transition.document, blocked,
                            Result("blocked", "resume", "blocked", "resume_failed"), now)
    return Result("idle", "resume", "ok", "resumed")


def _step_intake(document, transition, facts, commands, now, store, paths, sleep):
    """Start the intake for the bound issue, which has no task, and verify the outcome.

    The intake refuses while a document is active: the record of a failed start (a blocked
    document) is cleared to idle first. The service is a oneshot and start returns when it ended:
    the issue has its task then, or the intake refused it or did not finish. Exit 0 alone is not a
    success (a scan deferred under a GitHub rate limit ends with 0 and no task). A start after
    which the issue has no task is one failed attempt of the bound (the idle rules count it).
    """
    idle = transition.document
    if document is not None and document["stage"] == "blocked":
        store.finish(document, idle, Result("idle", "intake", "ok", "intake_retry"), now)
    issue = facts.selector_issue
    stopped = facts.reissuable.get(issue) if facts.reissuable else None
    if stopped is not None:
        # The intake refuses an issue that changed after its owner label (issue updated after
        # owner label): the label is cycled first, as for a new issue. An unknown waits; a label
        # that is not the owner's, or a failed label command, blocks with its reason.
        fresh = _label_cycle(commands, issue, None, sleep, paths)
        if fresh is None:
            return Result("idle", "intake", "wait", "label_unavailable")
        if not fresh:
            refused = _document("blocked", target=facts.installed_release,
                                previous=document["previous"] if document is not None and document["stage"] == "blocked"
                                else facts.installed_release,
                                previous_issue=issue, issue=issue, attempt=_intake_attempt(document, facts),
                                since=document["since"] if document is not None and document["stage"] == "blocked" else now,
                                reason="label_refused")
            return store.finish(idle, refused, Result("blocked", "intake", "blocked", "label_refused"), now)
        # The issue keeps its stopped task: the regular retry-issue stage of the toolkit proves the
        # refusal and the newer release, backs the ledger up and releases the issue; it refuses
        # without an intake start, and that refusal blocks with its reason (no blind retry).
        # The ledger is released once per release and issue: the fact is recorded before the intake
        # starts, so a start that failed (intake_failed) or whose outcome is unknown
        # (intake_unverified) runs the intake again without the stage, which refuses a released row.
        released = _read_reissue(paths) == {"issue": issue, "release": facts.installed_release}
        if not released:
            if not _deploy(commands, paths, facts.installed_release, "retry-issue", facts.installed_release):
                # Bounded like a failed start: a blocked document for the same release and issue
                # counts the attempt, and the bound ends in attempts_exhausted.
                refused = _document("blocked", target=facts.installed_release,
                                    previous=document["previous"] if document is not None and document["stage"] == "blocked"
                                    else facts.installed_release,
                                    previous_issue=issue, issue=issue, attempt=_intake_attempt(document, facts),
                                    since=document["since"] if document is not None and document["stage"] == "blocked" else now,
                                    reason="reissue_refused")
                return store.finish(idle, refused, Result("blocked", "intake", "blocked", "reissue_refused"), now)
            _write_reissue(paths, issue, facts.installed_release)
    _run(commands, INTAKE_START)
    if stopped is None:
        bound = _bound_issues(commands)
        started = None if bound is None else issue in bound
    else:
        # The new generation is the proof: the issue had its task before the start.
        tasks = _newest_tasks(commands)
        started = None if tasks is None else issue in tasks and tasks[issue][0] > stopped
    if started is None:
        # The database did not answer: the outcome is unknown, so nothing is counted and the next
        # step reads it again.
        return Result("idle", "intake", "wait", "intake_unverified")
    if started:
        if stopped is not None:
            _clear_reissue(paths)
        return store.record(idle, Result("idle", "intake", "ok", "intake_started"), now,
                            evidence_ref=f"github.com/{REPOSITORY}/issues/{issue}")
    failed = _document("blocked", target=facts.installed_release,
                       previous=document["previous"] if document is not None and document["stage"] == "blocked"
                       else facts.installed_release,
                       previous_issue=facts.selector_issue, issue=issue, attempt=_intake_attempt(document, facts),
                       since=document["since"] if document is not None and document["stage"] == "blocked" else now,
                       reason="intake_failed")
    return store.finish(idle, failed, Result("blocked", "intake", "blocked", "intake_failed"), now)


_STEPS = {"idle": _step_idle, "qualify": _step_qualify, "quiesce": _step_quiesce, "intake_off": _step_intake_off,
          "release": _step_release, "rebind": _step_rebind, "restart": _step_restart, "resume": _step_resume}

# The waits of the qualify stage that a CI run ends.
_CI_WAITS = ("ci_running", "ci_rerunning")
# Seconds between two looks at the event a waiting step waits for: the smallest intervals that
# leave the stand and the GitHub API calm between two confirmations of one event.
POLL = {"idle": 15, "hold": 15, "ci": 20, "tasks": 10, "publication": 5, "evidence_missing": 15,
        "transient": 20, "blocked": 60, "previous_pr_open": 60}
# Calm looks at the idle facts (one every POLL["idle"]) before the idle step runs again by itself.
IDLE_LOOKS = 60
# The longest wait inside one step. After it the step ends without a record and the loop reads the
# store again, so a document the operator wrote in between (release, hold) is seen during a long wait.
WAIT_MAX = 1800


def _run_status(commands, run_id):
    code, out = _run(commands, ["gh", "run", "view", str(run_id), "-R", REPOSITORY, "--json", "status"])
    try:
        return json.loads(out).get("status") if code == 0 else None
    except ValueError:
        return None


def _idle_watch(commands, seen, sleep):
    """Wait for the base tip or the open labelled issues to move or to change; returns the seen facts.

    Nothing is decided here: the next step reads and judges the facts. This only saves the step
    while nothing moved; after IDLE_LOOKS calm looks the step runs again on its own.
    """
    for _ in range(IDLE_LOOKS):
        tip = _base_tip(commands)
        code, out = _run(commands, ISSUE_LIST)
        try:
            items = json.loads(out) if code == 0 else None
        except ValueError:
            items = None
        numbers = sorted((item["number"], str(item.get("updated_at", ""))) for item in items
                         if isinstance(item, dict) and type(item.get("number")) is int) if isinstance(items, list) else None
        facts = (tip, numbers)
        if facts != seen:
            return facts
        sleep(POLL["idle"])
    return seen


def _await_event(result, commands, paths, seen, *, sleep):
    """Sleep until the event this result waits for may have happened; the next step confirms it. No
    wait is longer than WAIT_MAX: then the step ends and the loop reads the store again.

    A step that moved the machine is followed by the next step at once. A step that waits is
    followed by a look at exactly its event: the CI run until GitHub says it is over, the task
    inventory until no task is active, the outbox until nothing is pending, the base tip and the
    labelled issues until they move. What has no event of its own is looked at again after a
    bounded interval (the recovery timer of the unit repeats the whole step on its own).
    """
    reason = result.reason
    if result.result == "ok":
        return seen
    if reason == "hold":
        sleep(POLL["hold"])
        return seen
    if result.stage == "qualify" and reason in _CI_WAITS and result.run_id:
        for _ in range(WAIT_MAX // POLL["ci"]):
            if _run_status(commands, result.run_id) in ("completed", None):
                break
            sleep(POLL["ci"])
        return seen
    if result.stage == "quiesce" and reason == "tasks_active":
        for _ in range(WAIT_MAX // POLL["tasks"]):
            if _active_task_count(_task_inventory(commands) or {}) == 0:
                break
            sleep(POLL["tasks"])
        return seen
    if result.stage == "quiesce" and reason == "publication_pending":
        for _ in range(WAIT_MAX // POLL["publication"]):
            if _pending_publications(paths) == 0:
                break
            sleep(POLL["publication"])
        return seen
    if reason in ("base_unavailable", "release_unavailable", "up_to_date"):
        return _idle_watch(commands, seen, sleep)
    if reason in ("store_unavailable", "step_failed"):
        sleep(POLL["transient"])
    else:
        sleep(POLL["blocked"] if result.result == "blocked" else POLL.get(reason, POLL["transient"]))
    return seen


def run(commands, paths, *, clock=time.time, sleep=time.sleep, connect=None, limit=None):
    """The service loop: one step, the wait for its event, the next step; one JSON line per step."""
    seen = None
    while limit is None or limit > 0:
        if limit is not None:
            limit -= 1
        try:
            result = run_step(commands, paths, clock=clock, sleep=sleep, connect=connect)
        except continuation.StoreError:
            result = Result(None, None, "blocked", "store_unavailable")
        except continuation.ContractError:
            result = Result(None, None, "blocked", "continuation_invalid")
        except Exception as error:
            # A defect of a step is named by its type only, never as a traceback or with its text.
            print("step raised " + type(error).__name__, file=sys.stderr, flush=True)
            result = Result(None, None, "blocked", "step_failed")
        print(json.dumps(_line(result)), flush=True)
        if result.result == "ok" and result.stage == "resume" and result.reason == "restarted":
            # The restart installed the code of a release; this process still decides with the code
            # it loaded when it started. The unit starts the loop again (Restart=always), and that
            # process reads the script of the installed release.
            return 0
        seen = _await_event(result, commands, paths, seen, sleep=sleep)
    return 0


def _line(result):
    line = {"stage": result.stage, "action": result.action, "result": result.result, "reason": result.reason}
    if result.run_id is not None:
        line["run_id"] = result.run_id
    return line


def _step_lock(paths):
    """An open descriptor that holds the exclusive lock of one step, None when another runner
    holds it; OSError when the lock cannot be taken (no fcntl, or a lock file that cannot be
    opened): nothing runs then."""
    if fcntl is None:
        raise OSError("step lock needs fcntl")
    paths.hold.parent.mkdir(parents=True, exist_ok=True)
    handle = open(paths.hold.parent / LOCK_NAME, "a+b")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        handle.close()
        if isinstance(error, BlockingIOError):
            return None
        raise
    return handle


def run_step(commands, paths, *, clock=time.time, sleep=time.sleep, connect=None):
    """One transition under the step lock: facts through the commands, the pure decision, the
    action and its event. The lock spans the read, the action and the write, so two runners (the
    service and a step by hand) never run one stage twice."""
    try:
        lock = _step_lock(paths)
    except OSError:
        return Result(None, None, "blocked", "step_lock_unavailable")
    if lock is None:
        return Result(None, None, "wait", "step_locked")
    try:
        # Under the lock: a label refresh a stopped step left is completed before anything is read
        # or decided, so no decision sees an issue without the label the owner applied.
        if not _finish_refresh(commands, paths):
            return Result(None, None, "wait", "label_refresh")
        return _step(commands, paths, clock, sleep, connect)
    finally:
        lock.close()


def _step(commands, paths, clock, sleep, connect):
    now = int(clock())
    try:
        seq, document = continuation.read(now=now, connect=connect)
    except continuation.ContractError:
        return Result(None, None, "blocked", "continuation_invalid")
    stage = document["stage"] if document else "idle"
    store = Store(connect, seq)
    if stage == "blocked":
        # A stored blocked document is decided by the idle rules: it is the record of the previous attempt.
        return _step_idle(document, commands, paths, now, clock, sleep, store)
    if stage in _TRUSTED:
        # The rebind moves the selector: its next issue is part of the facts the check compares with.
        facts = Facts(installed_release=_installed_release(commands), selector_issue=_selector(paths)["issue"],
                      next_issue=_next_issue(commands) if stage == "rebind" else None)
        refused = _decide_trusted(document, facts)
        if refused is not None:
            return store.finish(document, refused.document, Result("blocked", None, "blocked", refused.reason), now)
    return _STEPS[stage](document, commands, paths, now, clock, sleep, store)


def _default_paths():
    return Paths(hold=HOLD_PATH, toolkit_root=TOOLKIT_ROOT, bootstrap_source=BOOTSTRAP_SOURCE,
                 selector=SELECTOR_PATH, outbox=OUTBOX_ROOT, publish_state=PUBLISH_STATE)


def _status(connect=None):
    try:
        seq, document = continuation.read(connect=connect)
    except continuation.ContractError:
        print("continuation document invalid", file=sys.stderr)
        return 1
    except continuation.StoreError as error:
        print("continuation store unavailable: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(dict(document, seq=seq) if document is not None else {"stage": "idle", "seq": seq}))
    return 0


def _journal(connect=None):
    try:
        records = continuation.events(JOURNAL_TAIL, connect=connect)
    except continuation.StoreError as error:
        print("continuation store unavailable: " + str(error), file=sys.stderr)
        return 1
    for record in reversed(records):
        print(json.dumps(record))
    return 0


def _release_hold(paths, connect=None, clock=time.time):
    """The operator release: remove the hold file and clear a blocked document back to idle."""
    try:
        paths.hold.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        print("hold file not removable", file=sys.stderr)
        return 1
    try:
        seq, document = continuation.read(connect=connect)
        if document is not None and document["stage"] == "blocked":
            now = int(clock())
            continuation.write(_idle_document(now), Result("idle", "release", "ok", "released_by_operator"),
                               expected_seq=seq, now=now, connect=connect)
    except continuation.ContractError:
        print("continuation document invalid", file=sys.stderr)
        return 1
    except continuation.StoreError as error:
        print("continuation release refused: " + str(error), file=sys.stderr)
        return 1
    return 0


def _report(step):
    """Run one step by hand; nothing of a failure but its fixed code reaches the output."""
    try:
        result = step()
    except continuation.StoreError:
        result = Result(None, None, "blocked", "store_unavailable")
    except Exception as error:  # a defect must not leave a traceback (it can carry command text) in the journal
        print("step raised " + type(error).__name__, file=sys.stderr)
        result = Result(None, None, "blocked", "step_failed")
    print(json.dumps(_line(result)))
    return 1 if result.result == "blocked" else 0


def main(argv, paths=None, connect=None, clock=time.time):
    paths = paths if paths is not None else _default_paths()
    name = argv[1] if len(argv) > 1 else ""
    if name == "step":
        return _report(lambda: run_step(command, paths, connect=connect))
    if name == "run":
        return run(command, paths, connect=connect)
    if name == "status":
        return _status(connect)
    if name == "journal":
        return _journal(connect)
    if name == "hold":
        try:
            paths.hold.parent.mkdir(parents=True, exist_ok=True)
            paths.hold.touch(exist_ok=True)
        except OSError:
            print("hold file not writable", file=sys.stderr)
            return 1
        return 0
    if name == "release":
        return _release_hold(paths, connect, clock)
    print("usage: gz_continue.py run|step|status|journal|hold|release", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
