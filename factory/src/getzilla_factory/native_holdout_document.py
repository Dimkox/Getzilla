"""Read an independently pinned native holdout document, without a verdict.

Identity readback remains deliberately unqualified. Source readback also
compares independently pinned original requirement records via the native
authority boundary, without executing a candidate or publishing a verdict.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import stat

from .contracts import ContractError, HEX40, HEX64, canonical_digest
from .execution_contracts import TaskPacketV1, WorkspaceResultV1
from .models import Actor
from .native_install import _read, _verify_directory
from .native_verification import NativeBehaviorProbe, NativeProbeObservation, execute_native_probe, _strict_json
from .semantic_contracts import RequirementRefV1
from .service import FactoryService
from .store import PostgresFactoryStore, PostgresSemanticCoordinatorStore
from .workspace import WorkspaceSnapshotV1
from .workflow import NativeWorkflowBoundary

INVALID = 'native_holdout_document_invalid'


@dataclass(frozen=True)
class HoldoutBinding:
    requirement: RequirementRefV1
    source_digest: str
    probe: NativeBehaviorProbe = field(repr=False)


@dataclass(frozen=True)
class NativeHoldoutDocument:
    document_digest: str
    repository_id: str
    task_id: str
    intent_digest: str
    input_head_sha: str
    risk_level: str
    diff_limit: int
    bindings: tuple[HoldoutBinding, ...] = field(repr=False)


@dataclass(frozen=True)
class NativeHoldoutIdentityReadback:
    document: NativeHoldoutDocument = field(repr=False)
    workspace_result_digest: str
    exact_head_sha: str
    requirement_count: int

    @property
    def source_records_qualified(self) -> bool:
        return False


@dataclass(frozen=True)
class NativeHoldoutSourceReadback(NativeHoldoutIdentityReadback):
    @property
    def source_records_qualified(self) -> bool:
        return True


@dataclass(frozen=True)
class NativeHoldoutObservation:
    document_digest: str
    workspace_result_digest: str
    exact_head_sha: str
    input_head_sha: str
    observations: tuple[tuple[RequirementRefV1, NativeProbeObservation], ...]

    @property
    def all_observed_probes_passed(self) -> bool:
        return bool(self.observations) and all(item.passed for _, item in self.observations)

    @property
    def evidence_digest(self) -> str:
        return canonical_digest({
            "schema_version": 1,
            "document_digest": self.document_digest,
            "workspace_result_digest": self.workspace_result_digest,
            "exact_head_sha": self.exact_head_sha,
            "input_head_sha": self.input_head_sha,
            "observations": [{"requirement": requirement.to_dict(), "evidence_digest": item.evidence_digest}
                             for requirement, item in self.observations],
        })


def _parse_document(raw, digest):
    try:
        if (type(raw) is not bytes or not 1 <= len(raw) <= 65536 or type(digest) is not str
                or not HEX64.fullmatch(digest) or sha256(raw).hexdigest() != digest):
            raise ValueError(INVALID)
        value = _strict_json(raw)
        if (type(value) is not dict or set(value) != {'schema_version', 'repository_id', 'task_id', 'intent_digest',
                'input_head_sha', 'risk_level', 'diff_limit', 'bindings'}
                or type(value['schema_version']) is not int or value['schema_version'] != 1
                or any(type(value[key]) is not str or not value[key] or len(value[key]) > 200
                       for key in ('repository_id', 'task_id'))
                or not HEX64.fullmatch(value['intent_digest']) or not HEX40.fullmatch(value['input_head_sha'])
                or value['risk_level'] not in ('low', 'medium', 'high', 'critical')
                or type(value['diff_limit']) is not int or not 1 <= value['diff_limit'] <= 1_000_000
                or type(value['bindings']) is not list or not 1 <= len(value['bindings']) <= 16):
            raise ValueError(INVALID)
        bindings = []
        for item in value['bindings']:
            if (type(item) is not dict or set(item) != {'requirement', 'source_digest', 'probe'}
                    or not HEX64.fullmatch(item['source_digest']) or type(item['probe']) is not dict
                    or not {'name', 'module', 'function', 'arguments_json', 'expected_json'}
                    <= set(item['probe']) <= {'name', 'module', 'function', 'arguments_json', 'expected_json',
                        'expected_arguments_json', 'utc_datetime_args', 'expected_value_error_sha256'}):
                raise ValueError(INVALID)
            bindings.append(HoldoutBinding(RequirementRefV1.from_dict(item['requirement']), item['source_digest'],
                                           NativeBehaviorProbe(**item['probe'])))
        keys = [binding.requirement.key for binding in bindings]
        if keys != sorted(set(keys)):
            raise ValueError(INVALID)
        return NativeHoldoutDocument(digest, value['repository_id'], value['task_id'], value['intent_digest'],
            value['input_head_sha'], value['risk_level'], value['diff_limit'], tuple(bindings))
    except (ValueError, KeyError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError(INVALID) from exc


def read_pinned_native_holdout(path, digest, *, enabled=False):
    """Read only an explicit, independently pinned root-custodied document."""
    if enabled is not True:
        raise ContractError('native_holdout_read_disabled')
    try:
        if not isinstance(path, Path) or not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError(INVALID)
        _verify_directory(path.parent)
        raw, info = _read(path, INVALID)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) not in (0o444, 0o644):
            raise ValueError(INVALID)
        return _parse_document(raw, digest)
    except (ValueError, OSError) as exc:
        raise ContractError(INVALID) from exc


def match_original_source_records(document, records):
    """Compare supplied records only; caller still needs an authoritative source read."""
    if (type(document) is not NativeHoldoutDocument or type(records) is not dict
            or set(records) != {binding.requirement.key for binding in document.bindings}):
        raise ContractError('native_holdout_source_mismatch')
    try:
        for binding in document.bindings:
            record = records[binding.requirement.key]
            if (type(record) is not dict or record.get('id') != binding.requirement.requirement_id
                    or type(record.get('statement')) is not str or not record['statement'].strip()
                    or canonical_digest(record) != binding.source_digest):
                raise ValueError('native_holdout_source_mismatch')
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError('native_holdout_source_mismatch') from exc


def read_native_holdout_identity(service, result, path, digest, *, actor, enabled=False):
    """Observe accepted identity and current requirement keys; never assert source qualification."""
    return _read_native_holdout(service, result, path, digest, actor=actor, enabled=enabled, source=False)


def read_native_holdout_source(service, result, path, digest, *, actor, enabled=False):
    """Read original canonical records through the authorized native source adapter."""
    return _read_native_holdout(service, result, path, digest, actor=actor, enabled=enabled, source=True)


def _read_native_holdout(service, result, path, digest, *, actor, enabled, source):
    document = read_pinned_native_holdout(path, digest, enabled=enabled)
    if (type(service) is not FactoryService or type(service.store) is not PostgresFactoryStore
            or type(service.semantic_store) is not PostgresSemanticCoordinatorStore
            or type(actor) is not Actor or actor.kind != 'operator'
            or actor.repositories != frozenset({document.repository_id}) or 'semantic:publish' not in actor.scopes):
        raise ContractError('native_holdout_identity_unqualified')
    if (type(result) is not WorkspaceResultV1 or result.task_id != document.task_id
            or result.terminal_stage != 'completed'
            or WorkspaceResultV1.from_facts(result.to_dict(include_digest=False)) != result):
        raise ContractError('native_holdout_identity_mismatch')
    if source:
        material, records = service.native_verification_source(
            result.task_id, result.workspace_result_digest, actor=actor)
    else:
        material = service.semantic_candidate(result.task_id, result.workspace_result_digest, actor=actor)
    packet, snapshot = material['packet'], material['snapshot']
    if (type(packet) is not TaskPacketV1 or type(snapshot) is not WorkspaceSnapshotV1
            or material['result'] != result or packet.task_id != document.task_id
            or packet.repository_id != document.repository_id
            or packet.legacy_intent_digest != document.intent_digest
            or snapshot.input_head_sha != document.input_head_sha
            or packet.authority.exact_head_sha != document.input_head_sha
            or snapshot.result_head_sha != result.exact_head_sha
            or packet.authority.prompt_template_digest == document.document_digest):
        raise ContractError('native_holdout_identity_mismatch')
    if source:
        match_original_source_records(document, records)
        return NativeHoldoutSourceReadback(document, result.workspace_result_digest,
                                           result.exact_head_sha, len(records))
    keys = service.store.workflow_semantic_requirements(packet)
    if keys != frozenset(binding.requirement.key for binding in document.bindings):
        raise ContractError('native_holdout_source_mismatch')
    # Legacy key-only readback must never imply canonical source qualification.
    return NativeHoldoutIdentityReadback(document, result.workspace_result_digest, result.exact_head_sha, len(keys))


def observe_native_holdout(service, result, path, digest, scratch, *, actor, enabled=False):
    """Execute source-bound probes on fenced Git evidence; no semantic publication or verdict."""
    qualified = read_native_holdout_source(service, result, path, digest, actor=actor, enabled=enabled)
    document = qualified.document
    boundary = service.store.workflow_boundary
    if (type(boundary) is not NativeWorkflowBoundary or boundary.repository_id != document.repository_id
            or not isinstance(scratch, Path)):
        raise ContractError('native_holdout_execution_unqualified')
    observations = []
    for binding in document.bindings:
        item = execute_native_probe(boundary.root, scratch, result, document.input_head_sha, binding.probe)
        if (type(item) is not NativeProbeObservation or item.workspace_result_digest != result.workspace_result_digest
                or item.exact_head_sha != result.exact_head_sha or item.input_head_sha != document.input_head_sha
                or item.probe_digest != binding.probe.digest):
            raise ContractError('native_holdout_execution_mismatch')
        observations.append((binding.requirement, item))
    reread = read_native_holdout_source(service, result, path, digest, actor=actor, enabled=enabled)
    if reread != qualified or service.store.workflow_boundary is not boundary:
        raise ContractError('native_holdout_execution_stale')
    return NativeHoldoutObservation(document.document_digest, result.workspace_result_digest,
                                    result.exact_head_sha, document.input_head_sha, tuple(observations))


def verify_pinned_native_holdout(service, result, path, digest, scratch, *, verifier,
                               validator_actor, adjudicator_actor, actor, enabled=False):
    """Publish an independent verdict only for a current root-custodied holdout.

    The legacy observation API does not publish. This coordinator path requires
    actual role-separated semantic authority and strict pure probes. Unknown or
    unsupported richer probes stay unproven, not accepted.
    """
    from .native_verification import NativeProbeBinding, verify_native_result

    qualified = read_native_holdout_source(service, result, path, digest, actor=actor, enabled=enabled)
    document = qualified.document
    boundary = service.store.workflow_boundary
    if (type(boundary) is not NativeWorkflowBoundary or boundary.repository_id != document.repository_id
            or not isinstance(scratch, Path)):
        raise ContractError('native_holdout_execution_unqualified')
    plan = tuple(NativeProbeBinding(binding.requirement, binding.source_digest, binding.probe)
                 for binding in document.bindings)

    def recheck():
        observed = read_native_holdout_source(service, result, path, digest, actor=actor, enabled=enabled)
        if observed != qualified or service.store.workflow_boundary is not boundary:
            raise ContractError('native_holdout_execution_stale')

    return verify_native_result(service, result, boundary.root, scratch, plan,
        verifier=verifier, validator_actor=validator_actor, adjudicator_actor=adjudicator_actor,
        actor=actor, risk_level=document.risk_level, diff_limit=document.diff_limit,
        _holdout_recheck=recheck, _holdout_digest=document.document_digest)
