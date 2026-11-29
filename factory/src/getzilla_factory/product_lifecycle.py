"""Fold confirmed Factory lifecycle events; callers supply trusted journal rows only."""
from copy import deepcopy


def project_product_lifecycle(root, intent, target, budget, events, *, legacy_state=None):
    if not all(isinstance(item, str) and item for item in (root, intent, target)):
        raise ValueError("missing product identity")
    if type(budget) is not int or budget < 0:
        raise ValueError("invalid root budget")
    result = dict(schema_version=1, root_task_id=root, intent_revision=intent, target=target,
                  revision=0, phase="received", operational_health="unavailable",
                  last_accepted_release=None, remaining_budget=budget)
    seen = {}
    pending_release = None
    for event in events:
        key = event.get("key")
        if not isinstance(key, str) or not key:
            raise ValueError("missing event identity")
        if key in seen:
            if seen[key] != event:
                raise ValueError("conflicting event replay")
            continue
        if (event.get("root"), event.get("intent"), event.get("target")) != (root, intent, target):
            raise ValueError("product identity changed")
        if type(event.get("expected_revision")) is not int or event["expected_revision"] != result["revision"]:
            raise ValueError("stale product revision")
        kind = event.get("kind")
        if kind == "child_usage":
            cost = event.get("cost")
            if not event.get("child") or type(cost) is not int or not 0 <= cost <= result["remaining_budget"]:
                raise ValueError("invalid child budget charge")
            result["remaining_budget"] -= cost
        elif kind == "acceptance":
            if not event.get("release") or not event.get("acceptance_ref"):
                raise ValueError("missing release acceptance")
            pending_release = event["release"]
            result["phase"] = "observing"
        elif kind == "target_observed":
            if (not pending_release or event.get("release") != pending_release
                    or not event.get("observation_ref") or event.get("checks_passed") is not True):
                raise ValueError("current target observations required")
            result.update(phase="ready", operational_health="healthy", last_accepted_release=pending_release)
        elif kind == "product_failure":
            if not event.get("observation_ref") or not event.get("release") or event["release"] != result["last_accepted_release"]:
                raise ValueError("failure does not identify the accepted release")
            pending_release = None
            result.update(phase="observing", operational_health="degraded")
        else:
            raise ValueError("unsupported lifecycle event")
        result["revision"] += 1
        seen[key] = deepcopy(event)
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
