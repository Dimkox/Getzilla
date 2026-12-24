"""Explicit host-only native verification composition; disabled until qualified.

An independently supplied, root-custodied plan pins the real candidate and
original requirements. No model or caller-supplied verdict is accepted.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import stat

from .contracts import ContractError, HEX40, HEX64, canonical_digest
from .execution_contracts import WorkspaceResultV1
from .models import Actor
from .native_package_verification import DRIVER, check_requirement
from .native_install import _read, _verify_directory
from .native_verification import (
    NativeBehaviorProbe, NativeProbeBinding, _OBSERVE, _canonical_json, _strict_json, verify_native_result,
)
from .semantic_contracts import RequirementRefV1, ValidatorIdentityV1
from .service import FactoryService
from .store import (
    PostgresFactoryStore, PostgresSemanticAdjudicatorStore,
    PostgresSemanticCoordinatorStore, PostgresSemanticValidatorStore,
)

DEFINITION_DIGEST = canonical_digest({"pure_observer": sha256(_OBSERVE.encode()).hexdigest(),
                                      "qualified_package_observer": sha256(DRIVER.encode()).hexdigest()})
NO_MODEL_DIGEST = canonical_digest({'native_verification': 'deterministic-no-model-v1'})
INVALID = 'native_verification_qualification_invalid'


def _parse_qualification(raw):
    try:
        value = _strict_json(raw)
        fields = {'schema_version', 'repository_id', 'task_id', 'result_digest', 'head_sha',
                  'input_head_sha', 'bindings', 'risk_level', 'diff_limit'}
        if type(value) is not dict or type(value.get('schema_version')) is not int:
            raise ValueError(INVALID)
        if value['schema_version'] == 2:
            fields.add('holdout_digest')
            if not HEX64.fullmatch(value.get('holdout_digest', '')):
                raise ValueError(INVALID)
        if set(value) != fields or value['schema_version'] not in (1, 2):
            raise ValueError(INVALID)
        if (any(type(value[key]) is not str or not value[key] or len(value[key]) > 200
                       for key in ('repository_id', 'task_id'))
                or not HEX64.fullmatch(value['result_digest'])
                or not HEX40.fullmatch(value['head_sha']) or not HEX40.fullmatch(value['input_head_sha'])
                or value['risk_level'] not in ('low', 'medium', 'high', 'critical')
                or type(value['diff_limit']) is not int or not 1 <= value['diff_limit'] <= 1_000_000
                or type(value['bindings']) is not list or not 1 <= len(value['bindings']) <= 16):
            raise ValueError(INVALID)
        bindings = []
        for item in value['bindings']:
            if type(item) is not dict or set(item) != {'requirement', 'source_digest', 'probe'}:
                raise ValueError(INVALID)
            if type(item['probe']) is not dict or set(item['probe']) not in (
                {'name', 'module', 'function', 'arguments_json', 'expected_json'},
                {'name', 'module', 'function', 'arguments_json', 'expected_json', 'expected_arguments_json'},
            ):
                raise ValueError(INVALID)
            bindings.append(NativeProbeBinding(RequirementRefV1.from_dict(item['requirement']),
                                               item['source_digest'], NativeBehaviorProbe(**item['probe'])))
        keys = [binding.requirement.key for binding in bindings]
        if keys != sorted(set(keys)):
            raise ValueError(INVALID)
        value['bindings'] = tuple(bindings)
        return value
    except (ValueError, TypeError, KeyError, RecursionError, UnicodeError) as exc:
        raise ContractError(INVALID) from exc


def _read_pinned_root_bytes(path, digest):
    try:
        if (type(digest) is not str or not HEX64.fullmatch(digest) or not isinstance(path, Path)
                or not path.is_absolute() or path.resolve(strict=True) != path):
            raise ValueError(INVALID)
        _verify_directory(path.parent)
        raw, info = _read(path, INVALID)
        if (info.st_uid != 0 or stat.S_IMODE(info.st_mode) not in (0o444, 0o644)
                or len(raw) > 65536 or sha256(raw).hexdigest() != digest):
            raise ValueError(INVALID)
        return raw
    except (ValueError, OSError) as exc:
        raise ContractError(INVALID) from exc


def _read_qualification(path, digest):
    return _parse_qualification(_read_pinned_root_bytes(path, digest))


@dataclass(frozen=True)
class CompiledNativePlan:
    qualification_bytes: bytes
    qualification_digest: str


def compile_qualified_native_plan(service, result, holdout_path, holdout_digest, *, actor, enabled=False):
    """Prepare immutable bytes only; the operator still approves and installs them.

    Holdout expectations must come from the separate independently approved
    root-owned input, not a result, candidate, inference, or arbitrary verdict.
    No timestamps in a caller-provided document prove independent authorship.
    """
    if enabled is not True:
        raise ContractError('native_verification_host_disabled')
    try:
        holdout = _strict_json(_read_pinned_root_bytes(holdout_path, holdout_digest))
        if (type(holdout) is not dict or set(holdout) != {
            'schema_version', 'repository_id', 'task_id', 'intent_digest', 'input_head_sha',
            'bindings', 'risk_level', 'diff_limit',
        } or type(holdout['schema_version']) is not int or holdout['schema_version'] != 1
                or any(type(holdout[key]) is not str or not holdout[key] or len(holdout[key]) > 200
                       for key in ('repository_id', 'task_id'))
                or not HEX40.fullmatch(holdout['input_head_sha'])
                or not HEX64.fullmatch(holdout['intent_digest'])):
            raise ValueError(INVALID)
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError(INVALID) from exc
    _check_role_ports(service)
    if (type(actor) is not Actor or actor.kind != 'operator'
            or actor.scopes != frozenset({'semantic:publish', 'semantic:assign', 'semantic:read'})
            or actor.repositories != frozenset({holdout['repository_id']})):
        raise ContractError('native_verification_role_ports_invalid')
    if (type(result) is not WorkspaceResultV1 or result.task_id != holdout['task_id']
            or service.store.get_task(result.task_id).repository_id != holdout['repository_id']):
        raise ContractError('native_verification_result_stale')
    material, source = service.native_verification_source(result.task_id, result.workspace_result_digest, actor=actor)
    packet, snapshot = material['packet'], material['snapshot']
    if (material['result'] != result or snapshot.result_head_sha != result.exact_head_sha
            or snapshot.input_head_sha != holdout['input_head_sha']
            or packet.authority.exact_head_sha != snapshot.input_head_sha):
        raise ContractError('native_verification_result_stale')
    if packet.legacy_intent_digest != holdout['intent_digest']:
        raise ContractError('native_verification_source_mismatch')
    plan = {key: value for key, value in holdout.items() if key != 'intent_digest'}
    plan.update(schema_version=2, result_digest=result.workspace_result_digest, head_sha=result.exact_head_sha,
                holdout_digest=holdout_digest)
    try:
        raw = _canonical_json(plan).encode()
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError(INVALID) from exc
    if len(raw) > 65536:
        raise ContractError(INVALID)
    validated = _parse_qualification(raw)
    bindings = validated['bindings']
    if (set(source) != {item.requirement.key for item in bindings}
            or any(canonical_digest(source[item.requirement.key]) != item.source_digest for item in bindings)):
        raise ContractError('native_verification_source_mismatch')
    for binding in bindings:
        check_requirement(binding.probe, binding.requirement.key, source[binding.requirement.key])
    return CompiledNativePlan(raw, sha256(raw).hexdigest())


def _check_role_ports(service):
    if type(service) is not FactoryService or type(service.store) is not PostgresFactoryStore:
        raise ContractError('native_verification_role_ports_invalid')
    ports = (
        (service.semantic_store, PostgresSemanticCoordinatorStore, 'factory_semantic_coordinator'),
        (service.semantic_validator_store, PostgresSemanticValidatorStore, 'factory_semantic_validator'),
        (service.semantic_adjudicator_store, PostgresSemanticAdjudicatorStore, 'factory_semantic_adjudicator'),
    )
    identities, endpoints = set(), set()
    for port, expected_type, expected_role in ports:
        if type(port) is not expected_type:
            raise ContractError('native_verification_role_ports_invalid')
        with port._connect() as connection, connection.cursor() as cursor:
            cursor.execute('SELECT session_user, current_user, current_database(), inet_server_addr(), inet_server_port()')
            login, role, database, address, number = cursor.fetchone()
        if login in identities or role != expected_role:
            raise ContractError('native_verification_role_ports_invalid')
        identities.add(login)
        endpoints.add((database, address, number))
    if len(endpoints) != 1:
        raise ContractError('native_verification_role_ports_invalid')


def verify_qualified_native_result(service, result, repository, scratch, plan_path, plan_digest, *,
                                   actor, validator_actor, adjudicator_actor, enabled=False):
    if enabled is not True:
        raise ContractError('native_verification_host_disabled')
    qualified = _read_qualification(plan_path, plan_digest)
    _check_role_ports(service)
    repo_id = qualified['repository_id']
    actors = (actor, validator_actor, adjudicator_actor)
    if (any(type(value) is not Actor or value.repositories != frozenset({repo_id}) for value in actors)
            or len({value.actor_id for value in actors}) != 3
            or (actor.kind, validator_actor.kind, adjudicator_actor.kind) != ('operator', 'validator', 'adjudicator')
            or actor.scopes != frozenset({'semantic:publish', 'semantic:assign', 'semantic:read'})
            or validator_actor.scopes != frozenset({'semantic:validate'})
            or adjudicator_actor.scopes != frozenset({'semantic:adjudicate'})):
        raise ContractError('native_verification_role_ports_invalid')
    if (type(result) is not WorkspaceResultV1 or result.task_id != qualified['task_id']
            or result.workspace_result_digest != qualified['result_digest']
            or result.exact_head_sha != qualified['head_sha']
            or service.store.get_task(result.task_id).repository_id != repo_id):
        raise ContractError('native_verification_result_stale')
    material, source = service.native_verification_source(result.task_id, result.workspace_result_digest, actor=actor)
    snapshot, plan = material['snapshot'], qualified['bindings']
    if (material['result'] != result or snapshot.input_head_sha != qualified['input_head_sha']
            or snapshot.result_head_sha != qualified['head_sha']):
        raise ContractError('native_verification_result_stale')
    if (set(source) != {item.requirement.key for item in plan}
            or any(canonical_digest(source[item.requirement.key]) != item.source_digest for item in plan)):
        raise ContractError('native_verification_source_mismatch')
    verifier = ValidatorIdentityV1.from_dict({
        'validator_id': validator_actor.actor_id, 'role': 'semantic_validator',
        'capabilities': ['repository_read', 'semantic_validate'], 'definition_digest': DEFINITION_DIGEST,
        'model_digest': NO_MODEL_DIGEST, 'context_digest': plan_digest,
    })
    return verify_native_result(service, result, repository, scratch, plan, verifier=verifier,
                                validator_actor=validator_actor, adjudicator_actor=adjudicator_actor, actor=actor,
                                risk_level=qualified['risk_level'], diff_limit=qualified['diff_limit'])
