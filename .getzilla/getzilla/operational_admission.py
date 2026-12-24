"""Current host operator custody for exact Core grants."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import state
from .continuity import context_binding, scope_gaps
from .operational_policy_facts import OperationalContextV2, derive_operational_grant
from .operational_policy_reader import current_policy

KIND = "operator-operational-grant-v2"
AUTHORIZATION = "delegated-operational-grant"


def _derive(root: Path, route: dict, record: dict, policy_id: str) -> tuple[dict, str]:
    from .grant_authoring import require_factory_transition_target

    if (record["scope"] != "external-write" or len(record["actions"]) != 1
            or len(record["resources"]) != 1 or not route or scope_gaps(root, route)):
        raise ValueError("operator grants require one exact external action in an acknowledged task")
    require_factory_transition_target(record["actions"], record["resources"])
    bound = context_binding(root, route)
    parent = current_policy(policy_id)
    if parent is None:
        raise ValueError("current operational parent unavailable or revoked")
    issued = datetime.fromisoformat(record["created_at"])
    expires = datetime.fromisoformat(record["expires_at"])
    context = OperationalContextV2(
        policy_revision=parent.revision, principal=state.current_session(), repository=record["repository"],
        scope=record["scope"], action=record["actions"][0], resource=record["resources"][0],
        route_id=route["route_id"], logical_task_id=record["logical_task_id"],
        authority_epoch=record["authority_epoch"], intent_revision=bound["context_revision"],
        artifact_sha=record["git_head"], environment_id=parent.environment_id,
        requested_ttl_seconds=int((expires - issued).total_seconds()),
    )
    draft = derive_operational_grant(policy_id, context, parent, now=issued)
    if draft.expires_at != expires:
        raise ValueError("operator grant lifetime is not exact")
    return draft.operational_binding(), bound["digest"]


def materialize(root: Path, route: dict, record: dict, policy_id: str) -> dict:
    binding, context_digest = _derive(root, route, record, policy_id)
    return {**record, "kind": KIND, "authorization": AUTHORIZATION,
            "source": "operator-policy-v2", "operational_binding": binding, "context_digest": context_digest}


def admits(root: Path, route: dict, record: dict, now: datetime, action: str | None,
           resource: str | None) -> bool:
    if (not action or not resource or record["actions"] != [action] or record["resources"] != [resource]):
        return False
    try:
        issued = datetime.fromisoformat(record["created_at"])
        expires = datetime.fromisoformat(record["expires_at"])
        if not issued <= now < expires:
            return False
        stored = record["operational_binding"]
        current, context_digest = _derive(root, route, record, stored["policy_id"])
        return (
            record["context_digest"] == context_digest
            and json.dumps(stored, sort_keys=True) == json.dumps(current, sort_keys=True)
            and issued <= datetime.now(timezone.utc) < expires
        )
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, OverflowError, RecursionError):
        return False
