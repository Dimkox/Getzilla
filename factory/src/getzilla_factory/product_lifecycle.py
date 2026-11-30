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


def project_product_lifecycle(root, intent, target, budget, events, *, legacy_state=None):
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
    for event in events:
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
    return result


def read_product_lifecycle(cursor, root, intent, target, budget):
    """Read paired journal records from the caller's existing authorized transaction."""
    cursor.execute("""
        SELECT e.idempotency_key, c.result
        FROM factory.task_events e
        LEFT JOIN factory.command_results c
          ON c.idempotency_key = e.idempotency_key AND c.actor_id = e.actor_id AND c.action = e.action
        WHERE e.task_id = %s AND e.action = 'product.transition.v1'
        ORDER BY e.event_sequence
    """, (root,))
    events = []
    for key, event in cursor:
        if not isinstance(event, dict) or event.get("key") != key:
            raise ValueError("lifecycle command missing or inconsistent")
        events.append(event)
    return project_product_lifecycle(root, intent, target, budget, events)
