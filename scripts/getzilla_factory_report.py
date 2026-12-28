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

from getzilla_factory import packet_scope
from getzilla_factory.contracts import canonical_digest
from getzilla_factory.packet_client import REFUSAL_CODES, valid_response_model
from scripts.getzilla_factory_intake import lab_transaction

REPORT = Path("/var/lib/getzilla-factory-report/report.json")
LIMIT = 20
PROCESS_CODES = frozenset({"packet_process_timeout", "packet_process_failed"})
ATTEMPT_CODES = frozenset({"validation", "worker_lost", "orphaned_projection", "model_writer_usage_unavailable"})
# A protocol release has no writer proposal. Match only the exact attempt evidence
# recorded by PostgresFactoryStore._release_locked for missing usage.
USAGE_FAILURE = canonical_digest({
    "failure": "protocol",
    "reason": "model_writer_usage_unavailable: no completed model call",
})
TERMINAL_WITHOUT_RESULT = frozenset({"needs_human", "dead"})
WRITER_FAILURE = re.compile(
    r"local writer result ([a-z_]+)(?:: ([a-z_]+|response_http_[2-5][0-9]{2}))?(?: \(model=([^()]+)\))?"
)
WRITER_SUCCESS = re.compile(r"local writer checks passed \(model=([^()]+)\)")

# Match the packet publisher's repository/operator scope. Only the latest writer run
# contributes evidence; never borrow a former attempt's model for an active retry.
QUERY = """
WITH recent AS (
    SELECT t.task_id, split_part(t.source_id,'/',-1)::bigint AS issue,
           t.generation, t.state, t.updated_at, t.accepted_at
    FROM factory.tasks t
    CROSS JOIN (SELECT %s::text AS linux_source) selector
    WHERE current_database()='factory_lab' AND current_setting('transaction_read_only')='on'
      AND t.repository_id='Dimkox/Getzilla' AND t.source_type='github_issue_projection'
      AND CASE WHEN selector.linux_source IS NULL
               THEN t.source_id ~ '^dimkox/getzilla/issues/[1-9][0-9]{0,8}$'
               ELSE t.source_id = selector.linux_source END
      AND t.intake_actor_kind='operator' AND t.intake_actor_id='claw-operator'
    ORDER BY t.accepted_at DESC, t.task_id DESC
    LIMIT %s
)
SELECT t.issue, t.generation, t.state, t.updated_at,
       CASE WHEN a.failure_code='protocol' AND a.failure_digest=%s
            THEN 'model_writer_usage_unavailable'
            WHEN a.failure_code='model_writer_usage_unavailable' THEN 'unclassified_failure'
            ELSE a.failure_code END,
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
    SELECT failure_code, failure_digest FROM factory.attempts
    WHERE task_id=t.task_id AND run_id=r.run_id
    ORDER BY attempt_no DESC LIMIT 1
) a ON true
LEFT JOIN LATERAL (
    SELECT factory.execution_result_for_run(t.task_id, r.run_id) AS value
    WHERE r.run_id IS NOT NULL OFFSET 0
) result ON true
ORDER BY t.accepted_at DESC, t.task_id DESC
"""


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


def read_report(*, base_ref="main", issue_number=None):
    packet_scope.checked_issue(base_ref, issue_number)
    source = None if issue_number is None else f"dimkox/getzilla/refs/heads/{base_ref}/issues/{issue_number}"
    with lab_transaction(consistent_read=True, connect_timeout=3, statement_timeout="5s") as cursor:
        cursor.execute(QUERY, (source, LIMIT, USAGE_FAILURE))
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


def main():
    try:
        ref = packet_scope.configured_base_ref()
        issue = packet_scope.configured_issue(ref)
        # The main deployment guard consumes REPORT. Never replace its view with a Linux task.
        rows = read_report()
        linux = [] if issue is None else read_report(base_ref=ref, issue_number=issue)
        write_report(REPORT, rows)
        write_report(REPORT.with_name("report-linux-only.json"), linux)
    except Exception:
        # Keep the last complete report. Driver and filesystem errors can contain private data.
        print("factory report unavailable", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
