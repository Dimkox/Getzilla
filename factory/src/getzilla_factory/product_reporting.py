"""Read-only ProductReportV1 projection over a caller's authorized source cut."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta

from .models import FactoryRunAttemptV1, RunStatus


def _utc(value):
    if not isinstance(value, datetime) or value.utcoffset() is None:
        return None
    try:
        return value.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def project_root_phase_timing(created_at, as_of, timeline) -> dict:
    """Summarize elapsed journal phases for one root, without a mission clock."""
    timing = dict(scope="root_lifecycle", phase_duration_micros=None,
                  completed_recovery_micros=None, recovery_open=None)
    previous, cutoff = _utc(created_at), _utc(as_of)
    if previous is None or cutoff is None or cutoff < previous:
        return timing

    phase = "received"
    durations = dict(received=0, observing=0, ready=0)
    recoveries = []
    recovery_started = None
    micros = timedelta(microseconds=1)
    for recorded_at, next_phase, health in timeline:
        instant = _utc(recorded_at)
        if instant is None or not previous <= instant <= cutoff:
            return timing
        durations[phase] += (instant - previous) // micros
        if health == "degraded" and recovery_started is None:
            recovery_started = instant
        elif health == "healthy" and next_phase == "ready" and recovery_started is not None:
            recoveries.append((instant - recovery_started) // micros)
            recovery_started = None
        previous, phase = instant, next_phase
    durations[phase] += (cutoff - previous) // micros
    return dict(scope="root_lifecycle", phase_duration_micros=durations,
                completed_recovery_micros=recoveries, recovery_open=recovery_started is not None)


def project_root_attempt_details(attempts: Sequence[FactoryRunAttemptV1]) -> list[dict]:
    """Report observed retries, without attributing product recovery to a run."""
    details = []
    for index, row in enumerate(attempts):
        state = row.run.state
        failure_class = row.attempt.failure_class
        retry_outcome = None
        if failure_class is not None or state in (RunStatus.FAILED, RunStatus.EXPIRED):
            later = [item.run.state for item in attempts[index + 1:]]
            if not later:
                retry_outcome = "no_later_attempt_observed"
            elif RunStatus.COMPLETED in later:
                retry_outcome = "later_attempt_completed"
            elif RunStatus.LEASED in later:
                retry_outcome = "later_attempt_open"
            else:
                retry_outcome = "later_attempt_not_completed"
        details.append({
            "number": row.attempt.attempt_no,
            "state": state.value,
            "failure_class": failure_class.value if failure_class is not None else None,
            "retry_outcome": retry_outcome,
        })
    return details


def valid_mission_histories(
    histories: Sequence[Sequence[FactoryRunAttemptV1]],
) -> list[Sequence[FactoryRunAttemptV1]]:
    return [
        history for history in histories if len(history) <= 3 and all(
            row.attempt.attempt_no == number
            and (row.run.state != RunStatus.COMPLETED
                 or (row.run.released_at is not None and row.attempt.finished_at is not None))
            for number, row in enumerate(history, start=1)
        )
    ]


def project_mission_attempts(
    histories: Sequence[Sequence[FactoryRunAttemptV1]], *, expected_tasks: int, complete: bool,
) -> dict:
    """Count validated per-task attempt histories from the configured roster."""
    by_state = dict.fromkeys((state.value for state in RunStatus), 0)
    total = retries = 0
    for history in histories:
        total += len(history)
        retries += max(0, len(history) - 1)
        for row in history:
            by_state[row.run.state] += 1

    completed = by_state[RunStatus.COMPLETED]
    return {
        "scope": "configured_mission",
        "complete": complete,
        "expected_tasks": expected_tasks,
        "observed_tasks": len(histories),
        "total": total if complete else None,
        "completed": completed if complete else None,
        "retries": retries if complete else None,
        "by_state": by_state if complete else None,
        "completion_rate": completed / total if complete and total else None,
    }


def project_provider_usage(
    known_attempts: int, attempts_with_observations: int, subtotal: int | None, *, complete: bool,
) -> dict:
    return {
        "attempt_history_complete": complete,
        "total_attempts": known_attempts if complete else None,
        "known_attempts": known_attempts,
        "attempts_with_observations": attempts_with_observations,
        "known_subtotal_usd_micros": subtotal,
    }


def project_product_report(
    lifecycle: Mapping[str, object],
    attempts: Sequence[RunStatus | str],
    *,
    attempts_complete: bool = True,
    required_questions: int | None = None,
    voluntary_new_goals: int | None = None,
    whole_product_cost_micros: int | None = None,
) -> dict:
    """Summarize one product without copying private references from source rows.

    The caller owns authorization, cut consistency and coverage. Optional totals
    must come from the corresponding complete source, in its established unit.
    """
    for value in (required_questions, voluntary_new_goals, whole_product_cost_micros):
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError("invalid product report total")

    phase = lifecycle["phase"]
    health = lifecycle["operational_health"]
    if phase not in ("received", "observing", "ready") or health not in (
        "unavailable", "healthy", "degraded",
    ):
        raise ValueError("invalid product lifecycle projection")
    accepted_before = lifecycle["last_accepted_release"] is not None
    currently_working = accepted_before and phase == "ready" and health == "healthy"
    states = [RunStatus(state).value for state in attempts]

    return {
        "schema_version": 1,
        "phase": phase,
        "health": health,
        "accepted_before": accepted_before,
        "currently_working": currently_working,
        "attempts": {
            "complete": attempts_complete,
            "states": states,
            "total": len(states) if attempts_complete else None,
            "completed": states.count(RunStatus.COMPLETED) if attempts_complete else None,
        },
        "required_questions": required_questions,
        "voluntary_new_goals": voluntary_new_goals,
        "whole_product_cost_micros": whole_product_cost_micros,
        "cost_per_working_product_micros": whole_product_cost_micros if currently_working else None,
    }


PRODUCT_REPORT_V1_FIELDS = frozenset({
    "schema_version", "phase", "health", "accepted_before", "currently_working",
    "attempts", "interventions", "cost", "cost_per_completed_product_micros",
    "cost_per_working_product_micros", "recovery",
})
_INTERVENTION_KINDS = ("operator_intervention", "voluntary_new_goal")
_RECOVERY_FIELDS = ("phase_duration_micros", "completed_recovery_micros", "recovery_open")


def validate_product_report_v1(report) -> None:
    """Keep ProductReportV1 closed: additions and removals are explicit contract changes."""
    if not isinstance(report, Mapping):
        raise ValueError("invalid product report")
    unknown = set(report) - PRODUCT_REPORT_V1_FIELDS
    missing = PRODUCT_REPORT_V1_FIELDS - set(report)
    if unknown:
        raise ValueError(f"unknown product report fields: {','.join(sorted(unknown))}")
    if missing:
        raise ValueError(f"missing product report fields: {','.join(sorted(missing))}")


def project_interventions(records, *, complete: bool = True) -> dict:
    """Classify recorded human actions for the report.

    A required question to a human is an operator intervention; a voluntary new goal is its
    own event kind and never raises the intervention count. Counts without a complete source
    stay unknown (None), so an unconsulted source cannot read as an empty mission.
    """
    events = []
    for record in records:
        kind = record.get("kind") if isinstance(record, Mapping) else None
        if kind not in _INTERVENTION_KINDS:
            raise ValueError("unknown intervention record kind")
        reference = record.get("reference")
        if reference is not None and (
            not isinstance(reference, str) or not reference or reference != reference.strip()
        ):
            raise ValueError("invalid intervention reference")
        events.append({"kind": kind, "reference": reference})
    required = sum(1 for event in events if event["kind"] == "operator_intervention")
    voluntary = sum(1 for event in events if event["kind"] == "voluntary_new_goal")
    return {
        "complete": complete,
        "required_questions": required if complete else None,
        "voluntary_new_goals": voluntary if complete else None,
        "events": events,
    }


def build_product_report(
    lifecycle: Mapping[str, object],
    attempts: Sequence[FactoryRunAttemptV1],
    *,
    usage_observations: int = 0,
    usage_subtotal_micros: int | None = None,
    interventions: Mapping[str, object] | None = None,
    phase_timing: Mapping[str, object] | None = None,
) -> dict:
    """Compose the closed ProductReportV1 over the existing projections.

    The caller owns complete, authorized reads of the source cut. Counters come only from
    that cut: accounting without recorded observations means the cost is unknown (None),
    never zero — a zero total is legitimate only when observations were recorded, as for a
    writer without a model. Failed attempts stay in the completion denominator, and a zero
    completed count keeps the unit cost undefined instead of zero.
    """
    if type(usage_observations) is not int or usage_observations < 0:
        raise ValueError("invalid usage observation count")
    whole = None
    if usage_observations > 0:
        if type(usage_subtotal_micros) is not int or usage_subtotal_micros < 0:
            raise ValueError("invalid product cost subtotal")
        whole = usage_subtotal_micros

    report = project_product_report(lifecycle, [row.run.state for row in attempts])
    # The closed schema carries these totals only inside their structured sections,
    # so one value has exactly one place in the report.
    for flat in ("required_questions", "voluntary_new_goals", "whole_product_cost_micros"):
        del report[flat]
    report["attempts"]["details"] = project_root_attempt_details(attempts)
    completed = report["attempts"]["completed"]
    report["cost"] = {"whole_product_cost_micros": whole, "known": whole is not None}
    report["cost_per_completed_product_micros"] = (
        whole // completed if whole is not None and completed else None
    )
    if interventions is None:
        report["interventions"] = {
            "complete": None, "required_questions": None,
            "voluntary_new_goals": None, "events": None,
        }
    else:
        report["interventions"] = dict(interventions)
    if phase_timing is None:
        report["recovery"] = dict.fromkeys(_RECOVERY_FIELDS)
    else:
        report["recovery"] = {name: phase_timing[name] for name in _RECOVERY_FIELDS}
    return report


def product_status_summary(report: Mapping[str, object]) -> dict:
    """Readable external status from the same record, without internal identifiers.

    Internal task, run, attempt and release references are dropped here; the primary user
    flow needs no service metadata to read the state, and unknowns stay explicit.
    """
    validate_product_report_v1(report)
    return {
        "phase": report["phase"],
        "health": report["health"],
        "accepted_before": report["accepted_before"],
        "currently_working": report["currently_working"],
        "attempts": {
            "complete": report["attempts"]["complete"],
            "total": report["attempts"]["total"],
            "completed": report["attempts"]["completed"],
        },
        "required_questions": report["interventions"]["required_questions"],
        "voluntary_new_goals": report["interventions"]["voluntary_new_goals"],
        "cost": {
            "known": report["cost"]["known"],
            "whole_product_cost_micros": report["cost"]["whole_product_cost_micros"],
            "cost_per_completed_product_micros": report["cost_per_completed_product_micros"],
        },
        "cost_per_working_product_micros": report["cost_per_working_product_micros"],
        "recovery_open": report["recovery"]["recovery_open"],
    }
