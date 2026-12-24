"""Disabled read-only operator artifact grant observation; no author or dispatcher."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re

from getzilla import state
from getzilla.continuity import has_task_context, task_identity
from getzilla.fsx import ReadOnlyBoundRoot
from getzilla.human_gates import gate_block_reason
from getzilla_factory.contracts import HEX64
from getzilla_factory.release_dispatch import ReleaseIntent
from scripts.getzilla_factory_release_ci_policy import _read_root_policy, _unique_pairs, _reject_constant
from scripts.getzilla_factory_release_qualification import _artifact, _source

_GRANT_PATH = Path("/etc/getzilla-factory/release-artifact-grant.json")
_REPOSITORY = "Dimkox/Getzilla"
_ACTIONS = {"tag": "git-push-tag", "release": "github-release"}
_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_FIELDS = {"schema_version", "issuer_role", "repository", "repository_id", "scope", "stage", "action", "resource",
           "baseline_grant_id", "baseline_grant_sha256", "route_id", "logical_task_id", "authority_epoch",
           "owner_session_id", "version", "tag", "source_commit", "source_tree", "artifact_name", "artifact_sha256",
           "artifact_size", "receipt_sha256", "issued_at", "expires_at", "revoked"}


@dataclass(frozen=True)
class ArtifactGrantObservation:
    stage: str
    action: str
    resource: str
    baseline_grant_id: str
    baseline_grant_sha256: str
    route_id: str
    logical_task_id: str
    authority_epoch: int
    owner_session_id: str
    intent: ReleaseIntent
    receipt_sha256: str
    operator_document_sha256: str
    expires_at: datetime


def _time(value):
    if type(value) is not str or len(value) > 40:
        raise ValueError("artifact-grant-time")
    moment = datetime.fromisoformat(value)
    if moment.utcoffset() is None:
        raise ValueError("artifact-grant-time")
    return moment


def _parse(raw, intent, stage, now):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    resource = intent.tag if stage == "tag" else f"{_REPOSITORY.lower()}@{intent.tag}"
    expected = dict(schema_version=1, issuer_role="operator", repository=_REPOSITORY, repository_id=1404516308,
                    scope="production", stage=stage, action=_ACTIONS[stage], resource=resource, version=intent.version,
                    tag=intent.tag, source_commit=intent.source_commit, source_tree=intent.source_tree,
                    artifact_name=intent.artifact_name, artifact_sha256=intent.artifact_sha256,
                    artifact_size=intent.artifact_size, revoked=False)
    if (type(data) is not dict or set(data) != _FIELDS
            or any(type(data.get(key)) is not type(value) or data[key] != value for key, value in expected.items())
            or type(data["baseline_grant_id"]) is not str or not re.fullmatch(r"[0-9a-f]{16}", data["baseline_grant_id"])
            or any(type(data[key]) is not str or not HEX64.fullmatch(data[key])
                   for key in ("baseline_grant_sha256", "receipt_sha256"))
            or any(type(data[key]) is not str or not _ID.fullmatch(data[key])
                   for key in ("route_id", "logical_task_id", "owner_session_id"))
            or data["owner_session_id"] == "manual" or type(data["authority_epoch"]) is not int
            or not 0 <= data["authority_epoch"] < 2**53):
        raise ValueError("artifact-grant-invalid")
    issued, expires = _time(data["issued_at"]), _time(data["expires_at"])
    if not issued <= now < expires or expires - issued > timedelta(days=1):
        raise ValueError("artifact-grant-expired")
    return data


def _baseline(root, document, intent, now):
    """Use exact existing Core read/predicate, not an arbitrary valid grant.

    This is read-only observation: repeat the route and ledger snapshot rather
    than taking the public serialized checker's write-capable task lock.
    """
    route = state.get_active_route(root)
    if (not route or not has_task_context(route) or state.require_route_owner(root, route) != route
            or route.get("route_id") != document["route_id"] or task_identity(route) != document["logical_task_id"]
            or type(route.get("authority_epoch")) is not int or route["authority_epoch"] != document["authority_epoch"]
            or route.get("session_id") != document["owner_session_id"] or state.current_session() != document["owner_session_id"]
            or gate_block_reason(root, "production", document["action"]) is not None):
        raise ValueError("artifact-grant-owner")
    repository = state._grant_repository_identity(root, "production")
    if repository.lower() != _REPOSITORY.lower():
        raise ValueError("artifact-grant-repository")
    with ReadOnlyBoundRoot(root) as binding:
        snapshot, records = state._read_approvals(root, binding)
    candidates = [record for record in records if record.get("id") == document["baseline_grant_id"]]
    if snapshot is None or len(candidates) != 1:
        raise ValueError("artifact-grant-baseline")
    record = candidates[0]
    if (state.approval_record_kind(record) != "active" or record.get("source") not in state.APPROVAL_SOURCES
            or state._grant_digest(record) != document["baseline_grant_sha256"]
            or record.get("scope") != "production" or record.get("authorization") != "delegated-local-grant"
            or record.get("actions") != [document["action"]] or record.get("resources") != [document["resource"]]
            or record.get("repository") != repository or record.get("git_head") != intent.source_commit
            or record.get("route_id") != document["route_id"] or record.get("logical_task_id") != document["logical_task_id"]
            or type(record.get("authority_epoch")) is not int or record["authority_epoch"] != document["authority_epoch"]
            or record.get("owner_session_id") != document["owner_session_id"]
            or type(record.get("grant_binding_digest")) is not str or not HEX64.fullmatch(record["grant_binding_digest"])
            or not _time(record["created_at"]) <= _time(document["issued_at"]) < _time(document["expires_at"]) <= _time(record["expires_at"])):
        raise ValueError("artifact-grant-baseline")
    bindings = dict(repository=repository, route_id=route["route_id"], change_id=state._active_change_id(root),
                    git_head=intent.source_commit, _query=("production", document["action"], document["resource"]))
    if not state._approval_matches(root, record, route, bindings, intent.source_commit, now):
        raise ValueError("artifact-grant-baseline")
    return route, snapshot.sha256, state._grant_digest(record)


def observe_artifact_grant(root: Path, artifact_root: Path, intent: ReleaseIntent, stage: str) -> ArtifactGrantObservation | None:
    """Observe root-owned operator document and exact active Core record only.

    No file is installed or issued; no runtime or journal calls this reader.
    The typed result is a point-in-time observation, not dispatch authority.
    """
    if type(intent) is not ReleaseIntent or type(stage) is not str or stage not in _ACTIONS:
        return None
    try:
        raw = _read_root_policy(_GRANT_PATH)
        document = _parse(raw, intent, stage, datetime.now(timezone.utc))
        source = _source(root, intent)
        artifact = _artifact(root, artifact_root, intent)
        if artifact[2] != document["receipt_sha256"]:
            return None
        baseline = _baseline(root, document, intent, datetime.now(timezone.utc))
        if (_source(root, intent) != source or _artifact(root, artifact_root, intent) != artifact
                or _read_root_policy(_GRANT_PATH) != raw
                or _baseline(root, document, intent, datetime.now(timezone.utc)) != baseline):
            return None
        _parse(raw, intent, stage, datetime.now(timezone.utc))
    except Exception:
        # No fallback, auto-renewal or grant issuance; do not surface ledger contents.
        return None
    return ArtifactGrantObservation(stage, document["action"], document["resource"], document["baseline_grant_id"],
                   document["baseline_grant_sha256"], document["route_id"], document["logical_task_id"],
                   document["authority_epoch"], document["owner_session_id"], intent, document["receipt_sha256"],
                   hashlib.sha256(raw).hexdigest(), _time(document["expires_at"]))
