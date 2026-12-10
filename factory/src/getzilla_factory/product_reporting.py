"""Read-only ProductReportV1 projection over a caller's authorized source cut."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta

from .models import FactoryRunAttemptV1, RunStatus
from .pricing import PriceTableV1, WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest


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
_INTERVENTION_REPORT_FIELDS = frozenset(
    {"complete", "required_questions", "voluntary_new_goals", "events"}
)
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
    attempts_complete: bool,
    priced: bool,
    usage_observations: int = 0,
    observed_attempts: int = 0,
    usage_subtotal_micros: int | None = None,
    usage_token_units: int | None = None,
    interventions: Mapping[str, object] | None = None,
    phase_timing: Mapping[str, object] | None = None,
) -> dict:
    """Compose the closed ProductReportV1 over the existing projections.

    The caller owns complete, authorized reads of the source cut and states what the cut
    covers: ``attempts_complete`` and ``priced`` are mandatory because a report may never
    assume a coverage or a pricing the caller did not declare. Counters come only from
    that cut:

    - failed attempts stay in the completion denominator;
    - the whole product cost is known only when the attempt history is complete and every
      attempt has usage observations; otherwise the observed sum goes to
      ``known_subtotal_micros`` and never poses as the whole cost;
    - an unpriced subscription (no per-request price) keeps the cost unknown and reports
      the actual ``token_units``, never a zero cost;
    - one root is one product: the completed product cost is the whole known cost when the
      product was accepted, and undefined otherwise; the working product cost is the whole
      known cost while the product currently works.

    A zero total is legitimate only when accounting recorded observations, as for a writer
    without a model.
    """
    if type(attempts_complete) is not bool:
        raise ValueError("invalid attempts completeness flag")
    if type(priced) is not bool:
        raise ValueError("invalid priced flag")
    if type(usage_observations) is not int or usage_observations < 0:
        raise ValueError("invalid usage observation count")
    if type(observed_attempts) is not int or observed_attempts < 0:
        raise ValueError("invalid observed attempt count")
    if observed_attempts > len(attempts):
        raise ValueError("more attempts with observations than attempts")
    if usage_observations == 0 and usage_subtotal_micros is not None:
        raise ValueError("subtotal without recorded observations")
    if usage_token_units is not None and (
        type(usage_token_units) is not int or usage_token_units < 0
    ):
        raise ValueError("invalid usage token units")

    whole = partial = None
    known = False
    if usage_observations > 0:
        if type(usage_subtotal_micros) is not int or usage_subtotal_micros < 0:
            raise ValueError("invalid product cost subtotal")
        if priced and attempts_complete and observed_attempts == len(attempts):
            known, whole = True, usage_subtotal_micros
        elif priced:
            partial = usage_subtotal_micros

    report = project_product_report(lifecycle, [row.run.state for row in attempts],
                                    attempts_complete=attempts_complete)
    # The closed schema carries these totals only inside their structured sections,
    # so one value has exactly one place in the report.
    for flat in ("required_questions", "voluntary_new_goals", "whole_product_cost_micros"):
        del report[flat]
    report["attempts"]["details"] = project_root_attempt_details(attempts)
    report["cost"] = {
        "known": known,
        "priced": priced,
        "whole_product_cost_micros": whole,
        "known_subtotal_micros": partial,
        "token_units": usage_token_units,
    }
    report["cost_per_completed_product_micros"] = (
        whole if whole is not None and report["accepted_before"] else None
    )
    report["cost_per_working_product_micros"] = (
        whole if whole is not None and report["currently_working"] else None
    )
    if interventions is None:
        report["interventions"] = {
            "complete": None, "required_questions": None,
            "voluntary_new_goals": None, "events": None,
        }
    else:
        if not isinstance(interventions, Mapping) or set(interventions) != _INTERVENTION_REPORT_FIELDS:
            raise ValueError("interventions must come from project_interventions")
        report["interventions"] = dict(interventions)
    if phase_timing is None:
        report["recovery"] = dict.fromkeys(_RECOVERY_FIELDS)
    else:
        report["recovery"] = {name: phase_timing[name] for name in _RECOVERY_FIELDS}
    return report


def store_cut_priced(digests: Sequence[str], recorded_tables: Mapping[str, object]) -> bool:
    """Derive the cut's pricing from recorded pricing, never from the caller.

    The cut is priced only when every recorded observation names pricing the store can
    reproduce from its records: the recorded zero-rate table of the no-model writer
    profile, or a recorded closed price table whose canonical digest matches the
    recorded digest. ``recorded_tables`` maps recorded digests to their recorded price
    tables; it is empty today because the store's runtime capability has no read path
    to the recorded proposal bodies, so only the recorded profile digest resolves. A
    usage fact whose digest has no recorded pricing - a subscription without a
    per-request price - keeps the cut unpriced, and an unobserved cut records no
    pricing either.
    """
    if not digests or not isinstance(recorded_tables, Mapping):
        return False
    zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
    for digest in digests:
        if digest == zero:
            continue
        table = recorded_tables.get(digest)
        if not isinstance(table, Mapping):
            return False
        try:
            priced = price_table_digest(PriceTableV1.from_dict(dict(table))) == digest
        except ValueError:
            priced = False
        if not priced:
            return False
    return True


_STORE_CUT_FIELDS = frozenset({
    "lifecycle", "attempts", "attempts_complete", "priced", "usage_observations",
})
_STORE_OBSERVATION_FIELDS = frozenset({"run_id", "cost_usd_micros", "token_units"})


def build_product_report_from_store_cut(cut: Mapping[str, object]) -> dict:
    """Compose the closed ProductReportV1 from a read-only store cut (GZDEV-274, 10933).

    The cut is what the store read for one authorized product: the T02 lifecycle
    projection, the declared attempt history, and the product's
    ``factory.usage_observations`` rows. The wiring only reads: it sums the recorded
    costs and token units, derives how many attempts have observations, and refuses an
    inconsistent cut - observations outside the attempt history, or any observation
    while no attempt is known - instead of reporting a known cost. The pricing policy
    stays declared, never assumed: a subscription caller (no per-request price) passes
    ``priced=False`` and the cost stays unknown while the report carries the actual
    token units. Interventions and phase timing stay explicit unknowns until their
    producers (T08-T14) exist.
    """
    if not isinstance(cut, Mapping) or set(cut) != _STORE_CUT_FIELDS:
        raise ValueError("invalid store cut shape")
    attempts = cut["attempts"]
    if not isinstance(attempts, Sequence) or isinstance(attempts, (str, bytes)):
        raise ValueError("invalid store cut shape")
    for attempt in attempts:
        if not isinstance(attempt, FactoryRunAttemptV1):
            raise ValueError("invalid store cut attempts")
    attempts_complete, priced = cut["attempts_complete"], cut["priced"]
    if type(attempts_complete) is not bool or type(priced) is not bool:
        raise ValueError("invalid store cut flags")
    rows = cut["usage_observations"]
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise ValueError("invalid store cut usage observations")
    if rows and not attempts:
        raise ValueError("inconsistent store cut: observations without attempts")

    known_runs = {row.run.run_id for row in attempts}
    observed_runs, subtotal, tokens = set(), 0, 0
    for row in rows:
        if not isinstance(row, Mapping) or set(row) != _STORE_OBSERVATION_FIELDS:
            raise ValueError("invalid usage observation record")
        run_id = row["run_id"]
        cost, units = row["cost_usd_micros"], row["token_units"]
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("invalid usage observation record")
        if type(cost) is not int or cost < 0 or type(units) is not int or units < 0:
            raise ValueError("invalid usage observation record")
        if run_id not in known_runs:
            raise ValueError("inconsistent store cut: observation outside the attempt history")
        observed_runs.add(run_id)
        subtotal += cost
        tokens += units

    report = build_product_report(
        cut["lifecycle"], attempts,
        attempts_complete=attempts_complete, priced=priced,
        usage_observations=len(rows), observed_attempts=len(observed_runs),
        usage_subtotal_micros=subtotal if rows else None,
        usage_token_units=tokens if rows else None,
    )
    validate_product_report_v1(report)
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
            "priced": report["cost"]["priced"],
            "whole_product_cost_micros": report["cost"]["whole_product_cost_micros"],
            "known_subtotal_micros": report["cost"]["known_subtotal_micros"],
            "token_units": report["cost"]["token_units"],
            "cost_per_completed_product_micros": report["cost_per_completed_product_micros"],
        },
        "cost_per_working_product_micros": report["cost_per_working_product_micros"],
        "recovery_open": report["recovery"]["recovery_open"],
    }
