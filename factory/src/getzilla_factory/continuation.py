"""Continuation state contract of the Factory cycle (GZDEV-425, GZDEV-426), kept in PostgreSQL.

One row (``factory.cycle_state``) says whether a release transition holds the intake and the
publication. Every step appends one structured event (``factory.cycle_events``): task_id, run_id,
stage, status, exact SHA, time, evidence reference and reason code. Only the database function
``factory.cycle_record_v1`` writes, in one transaction, under the sequence number its writer read:
a second or a stale writer on the same sequence is refused (``cycle_seq_mismatch``).

The intake, the publish selector, the export and the publisher read the row and refuse while it
holds their kind: the intake from every stage other than idle, the publication from intake_off on
(a finished result still leaves the stand while its base is qualified or the stand waits for its
work). An absent row is idle; a row that cannot be read or is not of this contract holds
everything.

The status of an event: PASS the stage did its work and the machine moved on; RETRY the stage
runs again by itself and nothing is asked from an operator; FAIL the candidate was refused and
the stand is back on its previous release; BLOCKED the stand cannot continue without an operator.
Free text is never an event: the reason is one fixed code and the evidence is a reference.
"""

from __future__ import annotations

import os
import re
import time

import psycopg

STAGES = ("idle", "qualify", "quiesce", "intake_off", "release", "rebind", "restart", "resume", "blocked")
ACTIVE_STAGES = frozenset(STAGES) - {"idle"}
# Stages in which the publication is open: nothing of the stand is stopped or moved yet.
PUBLICATION_OPEN_STAGES = frozenset({"idle", "qualify", "quiesce"})
SCHEMA_VERSION = 1
MAX_ATTEMPTS = 3
MAX_REASON = 120
STATUSES = ("PASS", "FAIL", "BLOCKED", "RETRY")
# A blocked document with one of these reasons refused its candidate and left the stand on the
# previous release. Every other block is a state of the stand an operator must clear. A document
# that does not match the stand or the qualification (stage_untrusted, release_unqualified) and an
# issue that changed (issue_changed) are refusals too: nothing of the candidate was kept. An
# intake that did not take the bound issue (intake_failed) refuses that issue as a candidate.
FAIL_REASONS = frozenset({"attempts_exhausted", "ci_failed", "security_failed", "no_issue", "issue_changed",
                          "intake_failed", "release_unqualified", "release_failed", "rebind_failed",
                          "restart_failed", "resume_failed", "stage_untrusted"})
_KEYS = frozenset({"schema_version", "stage", "target", "previous", "previous_issue", "issue", "attempt", "since", "reason"})
_HEX40 = re.compile(r"[a-f0-9]{40}")
_REASON = re.compile(r"[a-z0-9_]+")
_TASK = re.compile(r"[a-z0-9-]{1,80}")
READ = ("SELECT seq, schema_version, stage, target, previous, previous_issue, issue, attempt, since, reason "
        "FROM factory.cycle_state WHERE id = 1")
RECORD = ("SELECT factory.cycle_record_v1(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)")
EVENTS = ("SELECT seq, ts, task_id, run_id, stage, status, exact_sha, previous_sha, issue, attempt, evidence_ref, "
          "reason_code, action, duration FROM factory.cycle_events ORDER BY seq DESC LIMIT %s")


class ContractError(ValueError):
    """The document or the event is not of this contract."""


class StoreError(RuntimeError):
    """The store is not configured, cannot be reached, or refused the write with a cycle_ code."""


# The runtime login of the Factory is created NOINHERIT: a member of factory_runtime that has the
# privileges of the role only after it takes it, as every store connection does.
_ROLE = ("SET search_path=pg_catalog", "SET ROLE factory_runtime", "SET search_path=pg_catalog,factory")


def _connect():
    url = os.environ.get("FACTORY_DATABASE_URL", "")
    if not url:
        raise StoreError("continuation store is not configured")
    try:
        connection = psycopg.connect(url, connect_timeout=5)
    except (psycopg.Error, OSError) as error:
        raise StoreError("continuation store unreachable") from error
    try:
        with connection.cursor() as cursor:
            for statement in _ROLE:
                cursor.execute(statement)
            session = cursor.execute("SELECT current_user,current_setting('search_path')").fetchone()
    except psycopg.Error as error:
        connection.close()
        raise StoreError("continuation role unavailable") from error
    if session != ("factory_runtime", "pg_catalog, factory"):
        connection.close()
        raise StoreError("continuation role unavailable")
    return connection


# Tests replace it with a factory of in-memory connections.
connection_factory = _connect


def check(document, *, now):
    """Validate one document and return a copy; now is the current UNIX time in seconds."""
    try:
        if type(document) is not dict or set(document) != _KEYS:
            raise ValueError
        if type(document["schema_version"]) is not int or document["schema_version"] != SCHEMA_VERSION:
            raise ValueError
        stage = document["stage"]
        if stage not in STAGES:
            raise ValueError
        for key in ("target", "previous"):
            value = document[key]
            if value is not None and (type(value) is not str or not _HEX40.fullmatch(value)):
                raise ValueError
        for key in ("previous_issue", "issue"):
            value = document[key]
            if value is not None and (type(value) is not int or not 1 <= value <= 2**63 - 1):
                raise ValueError
        attempt, since, reason = document["attempt"], document["since"], document["reason"]
        if type(since) is not int or not 0 <= since <= now:
            raise ValueError
        if reason is not None and (type(reason) is not str or not 1 <= len(reason) <= MAX_REASON
                                   or not _REASON.fullmatch(reason)):
            raise ValueError
        if stage == "idle":
            if (document["target"] is not None or document["previous"] is not None
                    or document["previous_issue"] is not None or document["issue"] is not None
                    or type(attempt) is not int or attempt != 0 or reason is not None):
                raise ValueError
        else:
            if (document["target"] is None or document["previous"] is None
                    or type(attempt) is not int or not 1 <= attempt <= MAX_ATTEMPTS):
                raise ValueError
            if stage == "blocked" and reason is None:
                raise ValueError
        return dict(document)
    except ContractError:
        raise
    except (ValueError, TypeError, RecursionError) as error:
        raise ContractError("continuation document invalid") from error


def _refused(error):
    """The fixed cycle_ code of a refusal of the record function, else None."""
    message = getattr(getattr(error, "diag", None), "message_primary", "") or ""
    return message if message.startswith("cycle_") and _REASON.fullmatch(message) else None


def read(*, now=None, connect=None):
    """(seq, document) of the stored state; (0, None) when nothing is stored, which is idle."""
    now = int(time.time()) if now is None else now
    try:
        with (connect or connection_factory)() as connection:
            row = connection.execute(READ).fetchone()
    except StoreError:
        raise
    except Exception as error:
        raise StoreError("continuation state unreadable") from error
    if row is None:
        return 0, None
    _, schema_version, stage, target, previous, previous_issue, issue, attempt, since, reason = row
    document = check(dict(schema_version=schema_version, stage=stage, target=target, previous=previous,
                          previous_issue=previous_issue, issue=issue, attempt=attempt, since=since,
                          reason=reason), now=now)
    return row[0], document


def hold(*, now=None, kind="intake", connect=None):
    """None when nothing holds the cycle, else a fixed code of the hold. Never raises.

    kind "intake" (the default) holds in every stage other than idle. kind "publication" holds
    only outside PUBLICATION_OPEN_STAGES. Any other kind holds like the intake.
    """
    try:
        _, document = read(now=now, connect=connect)
    except StoreError:
        return "continuation_unreadable"
    except ContractError:
        return "continuation_invalid"
    if document is None:
        return None
    stage = document["stage"]
    if stage == "idle" or (kind == "publication" and stage in PUBLICATION_OPEN_STAGES):
        return None
    return "continuation_" + stage


def status_of(result, reason):
    """PASS, RETRY, FAIL or BLOCKED of one step result with its reason code."""
    if result == "ok":
        return "PASS"
    if result in ("wait", "nothing", "hold"):
        return "RETRY"
    return "FAIL" if reason in FAIL_REASONS else "BLOCKED"


def task_id(document):
    """The id of the transition the event belongs to: its start time and the short target."""
    target = document["target"]
    return "cycle-" + str(document["since"]) + "-" + (target[:8] if target else "none")


def write(document, result, *, expected_seq, now, run_id=None, evidence_ref=None, duration=None, connect=None):
    """Record one step: the document under the sequence its writer read, and its event.

    result carries action, result and reason of the step. The event status is status_of(). A
    writer whose expected_seq is not the stored sequence is refused (a duplicate or a stale step).
    Returns the new sequence.
    """
    document = check(document, now=now)
    reason = result.reason
    if not isinstance(reason, str) or not 1 <= len(reason) <= MAX_REASON or not _REASON.fullmatch(reason):
        raise ContractError("continuation reason invalid")
    action = result.action
    if action is not None and (not isinstance(action, str) or not re.fullmatch(r"[a-z_]{1,40}", action)):
        raise ContractError("continuation action invalid")
    if run_id is not None and (type(run_id) is not int or run_id <= 0):
        raise ContractError("continuation run id invalid")
    if evidence_ref is not None and (not isinstance(evidence_ref, str) or len(evidence_ref.encode()) > 512
                                     or any(ord(char) < 32 for char in evidence_ref)):
        raise ContractError("continuation evidence reference invalid")
    if duration is not None and (type(duration) is not int or duration < 0):
        raise ContractError("continuation duration invalid")
    status = status_of(result.result, reason)
    try:
        with (connect or connection_factory)() as connection:
            row = connection.execute(RECORD, (expected_seq, document["stage"], document["target"],
                                              document["previous"], document["previous_issue"], document["issue"],
                                              document["attempt"], document["since"], document["reason"], status,
                                              run_id, evidence_ref, now, task_id(document), action,
                                              duration, reason)).fetchone()
    except StoreError:
        raise
    except Exception as error:
        code = _refused(error)
        raise StoreError(code or "continuation record refused") from error
    if not row or type(row[0]) is not int:
        raise StoreError("continuation record refused")
    return row[0]


def events(limit=40, *, connect=None):
    """The newest events first, one dict per event: the journal of the cycle."""
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ContractError("continuation event limit invalid")
    try:
        with (connect or connection_factory)() as connection:
            rows = connection.execute(EVENTS, (limit,)).fetchall()
    except StoreError:
        raise
    except Exception as error:
        raise StoreError("continuation events unreadable") from error
    names = ("seq", "ts", "task_id", "run_id", "stage", "status", "exact_sha", "previous_sha", "issue", "attempt",
             "evidence_ref", "reason_code", "action", "duration")
    return [dict(zip(names, row)) for row in rows]
