"""Prepare an inert exact-grant draft from the current trusted parent policy."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any, Callable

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
    environment_id: str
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
        _identifier(self.environment_id, "environment_id")
        _identifier(self.revocation_ref, "revocation_ref")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("invalid policy revision")
        if type(self.rules) is not tuple or not self.rules or any(
            type(rule) is not OperationalRuleV2 for rule in self.rules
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
        """Serialize provenance without creating a legacy approval record."""
        binding = asdict(self)
        binding["kind"] = "operational-grant-draft-v2"
        binding["issued_at"] = self.issued_at.isoformat()
        binding["expires_at"] = self.expires_at.isoformat()
        return binding


@dataclass(frozen=True)
class OperationalAuthority:
    """The host binds the parent resolver; the caller names only policy and operation."""

    current_parent: Callable[[str], OperationalPolicyV2 | None]

    def derive_grant(self, policy_id: str, context: OperationalContextV2, *, now: datetime) -> OperationalGrantV2:
        """Read current custody before deriving, without publishing an effective grant."""
        if type(context) is not OperationalContextV2:
            raise ValueError("invalid operational context")
        policy = self.current_parent(_identifier(policy_id, "policy_id"))
        if type(policy) is not OperationalPolicyV2 or policy.policy_id != policy_id:
            raise ValueError("current operational parent unavailable")

        issued = _time(now, "now")
        if context.requested_ttl_seconds > policy.max_grant_ttl_seconds:
            raise ValueError("requested lifetime exceeds current policy")
        expires = issued + timedelta(seconds=context.requested_ttl_seconds)
        rule = OperationalRuleV2(context.scope, context.action, context.resource)
        if (
            expires > policy.expires_at
            or context.policy_revision != policy.revision
            or context.principal != policy.principal
            or context.repository != policy.repository
            or context.environment_id != policy.environment_id
            or rule not in policy.rules
        ):
            raise ValueError("operation is not authorized by current policy")

        return OperationalGrantV2(
            schema_version=2,
            policy_id=policy.policy_id,
            policy_revision=policy.revision,
            policy_digest=policy.digest,
            principal=context.principal,
            repository=context.repository,
            scope=rule.scope,
            action=rule.action,
            resource=rule.resource,
            route_id=context.route_id,
            logical_task_id=context.logical_task_id,
            authority_epoch=context.authority_epoch,
            intent_revision=context.intent_revision,
            artifact_sha=context.artifact_sha,
            environment_id=context.environment_id,
            revocation_ref=policy.revocation_ref,
            issued_at=issued,
            expires_at=expires,
        )
