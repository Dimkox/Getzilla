#!/usr/bin/env python3
"""Publish a small operator report from the local Factory lab, without mutation."""

from datetime import timezone
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import tempfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from getzilla_factory.packet_client import REFUSAL_CODES, valid_response_model
from scripts.getzilla_factory_intake import lab_transaction

REPORT = Path("/var/lib/getzilla-factory-report/report.json")
LIMIT = 20
PROCESS_CODES = frozenset({"packet_process_timeout", "packet_process_failed"})
ATTEMPT_CODES = frozenset({"validation", "worker_lost", "orphaned_projection"})
TERMINAL_WITHOUT_RESULT = frozenset({"needs_human", "dead"})
WRITER_FAILURE = re.compile(r"local writer result ([a-z_]+)(?:: ([a-z_]+))?(?: \(model=([^()]+)\))?")
WRITER_SUCCESS = re.compile(r"local writer checks passed \(model=([^()]+)\)")

# Match the packet publisher's repository/operator scope. Only the latest writer run
# contributes evidence; never borrow a former attempt's model for an active retry.
QUERY = """
WITH recent AS (
    SELECT t.task_id, split_part(t.source_id,'/',4)::integer AS issue,
           t.generation, t.state, t.updated_at, t.accepted_at
    FROM factory.tasks t
    WHERE current_database()='factory_lab' AND current_setting('transaction_read_only')='on'
      AND t.repository_id='Dimkox/Getzilla' AND t.source_type='github_issue_projection'
      AND t.source_id ~ '^dimkox/getzilla/issues/[1-9][0-9]{0,8}$'
      AND t.intake_actor_kind='operator' AND t.intake_actor_id='claw-operator'
    ORDER BY t.accepted_at DESC, t.task_id DESC
    LIMIT %s
)
SELECT t.issue, t.generation, t.state, t.updated_at, a.failure_code,
       result.value#>>'{row,failure_reason}',
       CASE WHEN result.value#>>'{row,terminal_stage}'='completed' THEN
           factory.execution_proposal_by_key(
               t.task_id, r.run_id,
               (result.value#>>'{row,terminal_proposal_digest}')::char(64)
           )->'body'->>'summary'
       END
FROM recent t
LEFT JOIN LATERAL (
    SELECT run_id FROM factory.runs
    WHERE task_id=t.task_id AND role='writer'
    ORDER BY fence DESC LIMIT 1
) r ON true
LEFT JOIN LATERAL (
    SELECT failure_code FROM factory.attempts
    WHERE task_id=t.task_id AND run_id=r.run_id
    ORDER BY attempt_no DESC LIMIT 1
) a ON true
LEFT JOIN LATERAL (
    SELECT factory.execution_result_for_run(t.task_id, r.run_id) AS value
    WHERE r.run_id IS NOT NULL OFFSET 0
) result ON true
ORDER BY t.accepted_at DESC, t.task_id DESC
"""


# This is a whole-database observation, not an authorization or a lock.  A
# qualification producer must establish its own quiescence and custody.
DEPLOYMENT_IDLE_QUERY = """
SELECT current_database()='factory_lab'
    AND current_setting('transaction_read_only')='on'
    AND current_setting('transaction_isolation')='repeatable read'
    AND NOT row_security_active('factory.tasks'::regclass)
    AND NOT row_security_active('factory.runs'::regclass),
    (SELECT count(*) FROM factory.tasks WHERE state NOT IN
       ('ready_for_human','needs_human','dead','cancelled','superseded')),
    (SELECT count(*) FROM factory.runs WHERE released_at IS NULL OR state='leased'),
    (SELECT count(*) FROM factory.tasks WHERE state='needs_human')
"""


def read_deployment_idle():
    """Count all runnable/in-flight tasks and unreleased runs in a single read-only cut."""
    with lab_transaction(consistent_read=True, connect_timeout=3, statement_timeout="5s") as cursor:
        cursor.execute(DEPLOYMENT_IDLE_QUERY)
        rows = cursor.fetchall()
    if len(rows) != 1 or len(rows[0]) != 4 or rows[0][0] is not True:
        raise ValueError("deployment_idle_unavailable")
    active, runs, paused = rows[0][1:]
    if any(type(value) is not int or value < 0 for value in (active, runs, paused)):
        raise ValueError("deployment_idle_unavailable")
    return {"schema_version": 1, "active_tasks": active, "unreleased_runs": runs,
            "paused_tasks": paused}


def project(rows):
    report = []
    for issue, generation, state, time, attempt, diagnostic, summary in rows[:LIMIT]:
        failure = attempt if attempt in ATTEMPT_CODES else None
        model = None
        if diagnostic:
            matched = WRITER_FAILURE.fullmatch(diagnostic)
            if matched:
                status, detail, candidate = matched.groups()
                if status == "writer_failed" and detail in REFUSAL_CODES | PROCESS_CODES:
                    failure = detail
                elif status in {"writer_failed", "checks_failed"} and detail is None:
                    failure = status
                else:
                    candidate = None
                if valid_response_model(candidate):
                    model = candidate
            elif diagnostic.startswith("local writer result checks_failed:"):
                failure = "checks_failed"
        if summary:
            matched = WRITER_SUCCESS.fullmatch(summary)
            if matched and valid_response_model(matched[1]):
                model = matched[1]
        if failure is None and (diagnostic or attempt or state in TERMINAL_WITHOUT_RESULT):
            failure = "unclassified_failure"
        report.append({
            "issue": issue, "generation": generation, "state": state,
            "failure_detail": failure, "model": model,
            "time": time.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        })
    return report


def read_report():
    with lab_transaction(consistent_read=True, connect_timeout=3, statement_timeout="5s") as cursor:
        cursor.execute(QUERY, (LIMIT,))
        return project(cursor.fetchall())


def write_report(destination, rows):
    pending = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
            pending = Path(stream.name)
            stream.write((json.dumps(rows, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        pending.chmod(0o644)
        os.replace(pending, destination)
        pending = None
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def main(argv=()):
    try:
        if list(argv) == ["--deployment-idle"]:
            print(json.dumps(read_deployment_idle(), sort_keys=True, separators=(",", ":")))
        elif not argv:
            write_report(REPORT, read_report())
        else:
            raise ValueError("unknown report mode")
    except Exception:
        # Keep the last complete report. Driver and filesystem errors can contain private data.
        print("factory report unavailable", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
