"""Fold confirmed Factory lifecycle events; callers supply trusted journal rows only."""


_IDENTITY_FIELDS = frozenset({"kind", "expected_revision", "key", "root", "intent", "target"})
_REFERENCE_FIELDS = {
    "child_usage": ("child",),
    "acceptance": ("release", "acceptance_ref"),
    "target_observed": ("release", "observation_ref"),
    "product_failure": ("release", "observation_ref"),
}
_VALUE_FIELDS = {
    "child_usage": {"cost"},
    "target_observed": {"checks_passed"},
}
PRODUCT_TRANSITION_KINDS = frozenset(_REFERENCE_FIELDS)


def _is_reference(value):
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _validate_event(event):
    if not isinstance(event, dict) or not isinstance(event.get("kind"), str):
        raise ValueError("invalid lifecycle event")
    references = _REFERENCE_FIELDS.get(event["kind"])
    if references is None:
        raise ValueError("unsupported lifecycle event")
    if event.keys() != _IDENTITY_FIELDS.union(references, _VALUE_FIELDS.get(event["kind"], ())):
        raise ValueError("invalid lifecycle event fields")
    if not all(_is_reference(event[name]) for name in ("key", "root", "intent", "target", *references)):
        raise ValueError("invalid lifecycle event reference")
    if type(event["expected_revision"]) is not int or event["expected_revision"] < 0:
        raise ValueError("invalid expected product revision")
    if event["kind"] == "child_usage" and (type(event["cost"]) is not int or event["cost"] < 0):
        raise ValueError("invalid child budget charge")
    if event["kind"] == "target_observed" and event["checks_passed"] is not True:
        raise ValueError("current target observations required")


def project_product_lifecycle(root, intent, target, budget, events, *, legacy_state=None, phase_observer=None):
    """Fold one target's confirmed journal. Legacy task state cannot set readiness."""
    if not all(_is_reference(item) for item in (root, intent, target)):
        raise ValueError("missing product identity")
    if type(budget) is not int or budget < 0:
        raise ValueError("invalid root budget")
    result = dict(schema_version=1, root_task_id=root, intent_revision=intent, target=target,
                  revision=0, phase="received", operational_health="unavailable",
                  active_release=None, last_accepted_release=None, remaining_budget=budget)
    seen = {}
    acceptance_refs = set()
    observation_refs = set()
    pending_release = None
    for index, event in enumerate(events):
        _validate_event(event)
        key = event["key"]
        if key in seen:
            if seen[key] != event:
                raise ValueError("conflicting event replay")
            continue
        if (event["root"], event["intent"], event["target"]) != (root, intent, target):
            raise ValueError("product identity changed")
        if event["expected_revision"] != result["revision"]:
            raise ValueError("stale product revision")
        kind = event["kind"]
        if "observation_ref" in event:
            if event["observation_ref"] in observation_refs:
                raise ValueError("observation was already recorded")
            observation_refs.add(event["observation_ref"])
        if kind == "child_usage":
            cost = event["cost"]
            if cost > result["remaining_budget"]:
                raise ValueError("invalid child budget charge")
            result["remaining_budget"] -= cost
        elif kind == "acceptance":
            if event["acceptance_ref"] in acceptance_refs:
                raise ValueError("acceptance was already recorded")
            acceptance_refs.add(event["acceptance_ref"])
            pending_release = event["release"]
            result["phase"] = "observing"
        elif kind == "target_observed":
            if event["release"] != pending_release:
                raise ValueError("current target observations required")
            result.update(phase="ready", operational_health="healthy", active_release=pending_release,
                          last_accepted_release=pending_release)
        elif kind == "product_failure":
            if event["release"] != result["active_release"]:
                raise ValueError("failure does not identify the accepted release")
            if pending_release == event["release"]:
                pending_release = None
            result.update(phase="observing", operational_health="degraded")
        result["revision"] += 1
        seen[key] = event.copy()
        if phase_observer is not None:
            phase_observer(index, result["phase"], result["operational_health"])
    return result


def read_product_lifecycle(cursor, root, intent, target, budget, *, pending=None, max_events=None, timeline=None):
    """Read paired journal records from the caller's existing authorized transaction."""
    if timeline is not None and pending is not None:
        raise ValueError("unrecorded events have no journal time")
    cursor.execute("""
        SELECT e.idempotency_key, c.result,
               CASE WHEN %s AND isfinite(e.created_at) THEN e.created_at END
        FROM factory.task_events e
        LEFT JOIN factory.command_results c
          ON c.idempotency_key = e.idempotency_key AND c.actor_id = e.actor_id AND c.action = e.action
        WHERE e.task_id = %s AND e.action = 'product.transition.v1'
        ORDER BY e.event_sequence
        LIMIT %s
    """, (timeline is not None, root, None if max_events is None else max_events + 1))
    events = []
    timestamps = []
    for key, recorded, created_at in cursor:
        if max_events is not None and len(events) == max_events:
            raise ValueError("product lifecycle history exceeds report limit")
        event = recorded.get("event", recorded) if isinstance(recorded, dict) else None
        if not isinstance(event, dict) or event.get("key") != key:
            raise ValueError("lifecycle command missing or inconsistent")
        events.append(event)
        if timeline is not None:
            timestamps.append(created_at)
    if pending is not None:
        events.append(pending)

    def observe(index, phase, health):
        timeline.append((timestamps[index], phase, health))

    return project_product_lifecycle(root, intent, target, budget, events,
                                     phase_observer=None if timeline is None else observe)


def verify_native_product_grant(repository_root, actor, task_id):
    """Verify the exact root task grant under the controller owner's host session."""
    from getzilla.state import current_session, has_valid_approval

    return actor.actor_id == current_session() and has_valid_approval(
        repository_root, "external-write", action="factory-product-transition",
        resource=f"factory:root-task:{task_id}",
    )


def resolve_native_product_usage(scope, cursor, evidence_ref):
    """Derive a charge from a persisted observation of a verified child task."""
    from uuid import UUID

    repository, _, target, children = scope
    if str(UUID(evidence_ref)) != evidence_ref:
        return None
    cursor.execute("""
        SELECT observed.task_id, observed.cost_usd_micros
        FROM factory.usage_observations observed
        JOIN factory.runs r ON r.run_id=observed.run_id AND r.task_id=observed.task_id
        JOIN factory.tasks t ON t.task_id=r.task_id
        JOIN factory.accepted_intents i ON i.intent_id=t.intent_id AND i.repository_id=t.repository_id
        WHERE i.repository_id=%s AND t.task_id=ANY(%s::uuid[]) AND observed.observation_id=%s
    """, (repository, list(children), evidence_ref))
    row = cursor.fetchone()
    return dict(target=target, child=str(row[0]), cost=row[1]) if row else None
