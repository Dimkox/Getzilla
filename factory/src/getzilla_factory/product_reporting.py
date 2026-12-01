"""Read-only ProductReportV1 projection over a caller's authorized source cut."""

from collections.abc import Mapping, Sequence

from .models import FactoryRunAttemptV1, RunStatus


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
