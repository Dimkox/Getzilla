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
