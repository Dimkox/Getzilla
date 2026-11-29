"""Derive one exact local grant from an operator-owned policy.

This module accepts an already trusted policy value. It does not load policy
from the mutable checkout and does not turn candidate data into authority.
The resulting request still passes through the existing grant authorizer,
human gates, task binding, tree binding and expiry checks.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from . import state

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _identifier(value: Any, name: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise ValueError(f"invalid {name}")
    return value


def _time(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"invalid {name}")
    return value.astimezone(timezone.utc)


def _exact(scope: str, action: str, resource: str) -> tuple[str, str, str]:
    if scope not in state.APPROVAL_SCOPES or action not in state.SCOPE_ACTIONS.get(scope, set()):
        raise ValueError("unsupported grant scope or action")
    if type(resource) is not str or not resource.strip():
        raise ValueError("an exact resource is required")
    try:
        normalized = state._normalize_grant_resource(scope, resource)
    except ValueError as error:
        raise ValueError("an exact resource is required") from error
    if not normalized:
        raise ValueError("an exact resource is required")
    return scope, action, normalized


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class OperationalRuleV2:
    scope: str
    action: str
    resource: str

    def __post_init__(self) -> None:
        scope, action, resource = _exact(self.scope, self.action, self.resource)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "action", action)
        object.__setattr__(self, "resource", resource)


@dataclass(frozen=True)
class OperationalPolicyV2:
    schema_version: int
    policy_id: str
    revision: int
    principal: str
    repository: str
    rules: tuple[OperationalRuleV2, ...]
    max_grant_ttl_seconds: int
    expires_at: datetime
    revocation_ref: str

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 2:
            raise ValueError("unsupported operational policy version")
        _identifier(self.policy_id, "policy_id")
        _identifier(self.principal, "principal")
        _identifier(self.repository, "repository")
        _identifier(self.revocation_ref, "revocation_ref")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("invalid policy revision")
        if type(self.rules) is not tuple or not self.rules or any(
            not isinstance(rule, OperationalRuleV2) for rule in self.rules
        ):
            raise ValueError("invalid operational rules")
        identities = [(rule.scope, rule.action, rule.resource) for rule in self.rules]
        if len(identities) != len(set(identities)):
            raise ValueError("duplicate operational rule")
        if (
            type(self.max_grant_ttl_seconds) is not int
            or not 60 <= self.max_grant_ttl_seconds <= 86400
            or self.max_grant_ttl_seconds % 60
        ):
            raise ValueError("invalid grant TTL")
        object.__setattr__(self, "expires_at", _time(self.expires_at, "expires_at"))

    @property
    def digest(self) -> str:
        value = asdict(self)
        value["expires_at"] = self.expires_at.isoformat()
        return hashlib.sha256(b"getzilla.operational-policy/v2\0" + _canonical(value)).hexdigest()


@dataclass(frozen=True)
class OperationalContextV2:
    policy_revision: int
    principal: str
    repository: str
    scope: str
    action: str
    resource: str
    route_id: str
    logical_task_id: str
    authority_epoch: int
    intent_revision: int
    artifact_sha: str
    environment_id: str
    requested_ttl_seconds: int

    def __post_init__(self) -> None:
        if type(self.policy_revision) is not int or self.policy_revision < 1:
            raise ValueError("invalid policy revision")
        for name in ("principal", "repository", "route_id", "logical_task_id", "environment_id"):
            _identifier(getattr(self, name), name)
        scope, action, resource = _exact(self.scope, self.action, self.resource)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "action", action)
        object.__setattr__(self, "resource", resource)
        if type(self.authority_epoch) is not int or self.authority_epoch < 0:
            raise ValueError("invalid authority epoch")
        if type(self.intent_revision) is not int or self.intent_revision < 0:
            raise ValueError("invalid intent revision")
        if type(self.artifact_sha) is not str or _SHA.fullmatch(self.artifact_sha) is None:
            raise ValueError("invalid artifact identity")
        if (
            type(self.requested_ttl_seconds) is not int
            or self.requested_ttl_seconds < 60
            or self.requested_ttl_seconds % 60
        ):
            raise ValueError("invalid requested TTL")


@dataclass(frozen=True)
class OperationalGrantV2:
    schema_version: int
    policy_id: str
    policy_revision: int
    policy_digest: str
    principal: str
    repository: str
    scope: str
    action: str
    resource: str
    route_id: str
    logical_task_id: str
    authority_epoch: int
    intent_revision: int
    artifact_sha: str
    environment_id: str
    revocation_ref: str
    issued_at: datetime
    expires_at: datetime

    def operational_binding(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "policy_id": self.policy_id,
            "policy_revision": self.policy_revision,
            "policy_digest": self.policy_digest,
            "principal": self.principal,
            "repository": self.repository,
            "scope": self.scope,
            "action": self.action,
            "resource": self.resource,
            "route_id": self.route_id,
            "logical_task_id": self.logical_task_id,
            "authority_epoch": self.authority_epoch,
            "intent_revision": self.intent_revision,
            "artifact_sha": self.artifact_sha,
            "environment_id": self.environment_id,
            "revocation_ref": self.revocation_ref,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }

    def approval_arguments(self) -> dict[str, Any]:
        ttl = int((self.expires_at - self.issued_at).total_seconds())
        if ttl < 60 or ttl % 60:
            raise ValueError("grant TTL is not compatible with getzilla_approve.py")
        return {
            "scope": self.scope,
            "actions": [self.action],
            "resources": [self.resource],
            "source": "standing-user-consent",
            "ttl_minutes": ttl // 60,
            "expires_at": self.expires_at,
            "operational_binding": self.operational_binding(),
        }


def derive_grant(
    policy: OperationalPolicyV2,
    context: OperationalContextV2,
    *,
    now: datetime,
) -> OperationalGrantV2:
    """Derive a child for one current operation without expanding the parent."""
    current = _time(now, "now")
    identity = (context.scope, context.action, context.resource)
    allowed = {(rule.scope, rule.action, rule.resource) for rule in policy.rules}
    if (
        current >= policy.expires_at
        or context.policy_revision != policy.revision
        or context.principal != policy.principal
        or context.repository != policy.repository
        or identity not in allowed
        or context.requested_ttl_seconds > policy.max_grant_ttl_seconds
        or current + timedelta(seconds=context.requested_ttl_seconds) > policy.expires_at
    ):
        raise ValueError("operation is not authorized by current policy")
    return OperationalGrantV2(
        schema_version=2,
        policy_id=policy.policy_id,
        policy_revision=policy.revision,
        policy_digest=policy.digest,
        principal=context.principal,
        repository=context.repository,
        scope=context.scope,
        action=context.action,
        resource=context.resource,
        route_id=context.route_id,
        logical_task_id=context.logical_task_id,
        authority_epoch=context.authority_epoch,
        intent_revision=context.intent_revision,
        artifact_sha=context.artifact_sha,
        environment_id=context.environment_id,
        revocation_ref=policy.revocation_ref,
        issued_at=current,
        expires_at=current + timedelta(seconds=context.requested_ttl_seconds),
    )


def materialize_grant(root: Path, grant: OperationalGrantV2) -> dict[str, Any]:
    """Atomically rebind a derived child to the existing approval consumer."""
    return state.add_approval(
        root,
        reason=f"derived from {grant.policy_id} revision {grant.policy_revision}",
        **grant.approval_arguments(),
    )
