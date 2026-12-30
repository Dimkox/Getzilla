"""Read an independently pinned native holdout document, without a verdict.

Identity readback remains deliberately unqualified. Source readback also
compares independently pinned original requirement records via the native
authority boundary, without executing a candidate or publishing a verdict.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import stat
import re
from uuid import UUID

from .contracts import ContractError, HEX40, HEX64, TaskIntakeV1, canonical_digest
from .execution_contracts import TaskPacketV1, WorkspaceResultV1
from .models import Actor
from .native_install import _read, _verify_directory
from .native_verification import NativeBehaviorProbe, NativeProbeObservation, execute_native_probe, _strict_json
from .semantic_contracts import RequirementRefV1
from .service import FactoryService
from .store import PostgresFactoryStore, PostgresSemanticCoordinatorStore
from .workspace import WorkspaceSnapshotV1
from .workflow import (NativeWorkflowBoundary, WorkflowRejected, predecessor_workflow_inputs,
                       root_workflow_continuation_key, root_workflow_publication_key)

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
class NativeHoldoutNode:
    node_key: str
    risk_level: str
    diff_limit: int
    bindings: tuple[HoldoutBinding, ...] = field(repr=False)


@dataclass(frozen=True)
class NativeHoldoutPlan:
    plan_digest: str
    repository_id: str
    product_root: str
    graph_digest: str
    nodes: tuple[NativeHoldoutNode, ...] = field(repr=False)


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


def _parse_bindings(value):
    if (value['risk_level'] not in ('low', 'medium', 'high', 'critical')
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
    return tuple(bindings)


def _parse_document(raw, digest):
    try:
        if (type(raw) is not bytes or not 1 <= len(raw) <= 65536 or type(digest) is not str
                or not HEX64.fullmatch(digest) or sha256(raw).hexdigest() != digest):
            raise ValueError(INVALID)
        value = _strict_json(raw)
        if (type(value) is not dict or type(value['schema_version']) is not int
                or type(value['repository_id']) is not str or not 1 <= len(value['repository_id']) <= 200):
            raise ValueError(INVALID)
        if value['schema_version'] == 2:
            if (set(value) != {'schema_version','repository_id','product_root','graph_digest','nodes'}
                    or type(value['product_root']) is not str or str(UUID(value['product_root'])) != value['product_root']
                    or not HEX64.fullmatch(value['graph_digest'])
                    or type(value['nodes']) is not list or len(value['nodes']) != 2):
                raise ValueError(INVALID)
            nodes = []
            for node in value['nodes']:
                if (type(node) is not dict or set(node) != {'node_key','risk_level','diff_limit','bindings'}
                        or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}',node['node_key'])):
                    raise ValueError(INVALID)
                nodes.append(NativeHoldoutNode(node['node_key'],node['risk_level'],node['diff_limit'],_parse_bindings(node)))
            if nodes[0].node_key == nodes[1].node_key:
                raise ValueError(INVALID)
            return NativeHoldoutPlan(digest,value['repository_id'],value['product_root'],value['graph_digest'],tuple(nodes))
        if (set(value) != {'schema_version', 'repository_id', 'task_id', 'intent_digest',
                'input_head_sha', 'risk_level', 'diff_limit', 'bindings'} or value['schema_version'] != 1
                or type(value['task_id']) is not str or not 1 <= len(value['task_id']) <= 200
                or not HEX64.fullmatch(value['intent_digest']) or not HEX40.fullmatch(value['input_head_sha'])):
            raise ValueError(INVALID)
        return NativeHoldoutDocument(digest, value['repository_id'], value['task_id'], value['intent_digest'],
            value['input_head_sha'], value['risk_level'], value['diff_limit'], _parse_bindings(value))
    except (ValueError, KeyError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError(INVALID) from exc


def _bound_document(plan,node,task_id,intent_digest,head):
    if (type(task_id) is not str or not 1 <= len(task_id) <= 200
            or type(intent_digest) is not str or not HEX64.fullmatch(intent_digest)
            or type(head) is not str or not HEX40.fullmatch(head)):
        raise ContractError('native_holdout_plan_binding')
    digest = canonical_digest({'contract':'factory.native.holdout-document/v2', 'plan_digest':plan.plan_digest,
        'node_key':node.node_key,'task_id':task_id,'intent_digest':intent_digest,'input_head_sha':head})
    return NativeHoldoutDocument(digest,plan.repository_id,task_id,intent_digest,head,node.risk_level,
                                 node.diff_limit,node.bindings)


def _validate_plan_nodes(plan,nodes,requirements):
    from .acceptance import requirement_ref

    first,second = (item.node_key for item in plan.nodes)
    if (set(nodes) != {first,second} or nodes[first]['depends_on'] or nodes[second]['depends_on'] != [first]):
        raise ContractError('native_holdout_plan_graph')
    for node in plan.nodes:
        # Same exact source scope as workflow_semantic_requirements. Verify
        # both nodes before selecting either, not just individual AC names.
        keys = set(nodes[node.node_key]['covers']) | {key for key in requirements if key.startswith(('INV-','FORBID-'))}
        records = {RequirementRefV1.from_dict(requirement_ref(key)).key:requirements[key] for key in keys}
        _match_source_bindings(node.bindings,records)


def _document_for_snapshot(plan,snapshot,nodes):
    try:
        if (snapshot['graph_digest'] != plan.graph_digest or snapshot['permission'] != 'allow'
                or snapshot['source_current'] is not True or snapshot['convergence'] != 'pass'):
            raise ContractError('native_holdout_plan_graph')
        context = snapshot['context']
        _validate_plan_nodes(plan,nodes,context['requirements'])
        first,second = plan.nodes
        if (set(snapshot['bindings']) != {first.node_key,second.node_key}
                or len(set(snapshot['bindings'].values())) != 2):
            raise ContractError('native_holdout_plan_binding')
        integration = context.get('observed_integration')
        node = first
        if integration is not None:
            if (integration['merged_node'] != first.node_key or integration['current_head_sha'] != context['head_sha']
                    or not HEX64.fullmatch(integration['operation_key'])
                    or snapshot['accepted'][first.node_key]['historical_integration'] != integration['operation_key']):
                raise ContractError('native_holdout_plan_integration')
            node = second
        if context['base_sha'][node.node_key] != context['head_sha']:
            raise ContractError('native_holdout_plan_binding')
        return _bound_document(plan,node,snapshot['bindings'][node.node_key],
                               context['intent_digests'][node.node_key],context['head_sha'])
    except (KeyError,TypeError,ValueError,AttributeError) as exc:
        raise ContractError('native_holdout_plan_binding') from exc


def _closed_recovery_document(plan,boundary,cursor,actor):
    """Recover only original first-node identity after a lost continuation cut.

    This is not a current source qualification. The tick may only read its
    existing exact verification receipt and independently observed closed merge.
    """
    cursor.execute("SELECT 1 FROM factory.command_results WHERE idempotency_key=%s AND action='workflow.continue/v1'",
                   (root_workflow_continuation_key(plan.product_root),))
    if cursor.fetchone() is not None:
        raise ContractError('native_holdout_plan_snapshot_unavailable')
    cursor.execute("SELECT result FROM factory.command_results WHERE idempotency_key=%s AND action='workflow.publish/v1'",
                   (root_workflow_publication_key(plan.product_root),))
    row=cursor.fetchone()
    publication=row[0] if row else None
    first,second=plan.nodes
    if (type(publication) is not dict or set(publication)!={'root_task_id','nodes','graph_digest','authority_digest'}
            or publication['root_task_id']!=plan.product_root or publication['graph_digest']!=plan.graph_digest
            or type(publication['nodes']) is not dict or set(publication['nodes'])!={first.node_key,second.node_key}
            or len(set(publication['nodes'].values()))!=2):
        raise ContractError('native_holdout_plan_snapshot_unavailable')
    task_id=publication['nodes'][first.node_key]
    cursor.execute('''SELECT i.body,t.created_at FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
        WHERE t.task_id=%s AND t.repository_id=%s AND t.source_type='api' AND t.state='ready_for_human'
          AND t.generation=(SELECT max(n.generation) FROM factory.tasks n WHERE n.repository_id=t.repository_id
            AND n.source_type=t.source_type AND n.source_id=t.source_id) FOR SHARE OF t''',(task_id,plan.repository_id))
    row=cursor.fetchone()
    if not row:
        raise ContractError('native_holdout_plan_snapshot_unavailable')
    body,admitted_at=row
    data={key:value for key,value in body.items() if key not in ('intent_digest','idempotency_key')}
    data['m0_authority']={key:value for key,value in body['m0_authority'].items() if value is not None}
    intake=TaskIntakeV1.from_dict(data,now=admitted_at)
    current=boundary._native_inputs()
    if (current['graph']['graph_digest']!=plan.graph_digest or current['head']==intake.exact_base_sha
            or current['route']['session_id']!=boundary.native_port.owner()):
        raise ContractError('native_holdout_plan_snapshot_unavailable')
    previous=predecessor_workflow_inputs(current,intake.exact_base_sha)
    root=boundary.admitted_root(cursor,previous,actor=actor,live=False,verify=False)
    keys={node['task_id']:node['key'] for node in current['graph']['tasks']}
    nodes={node['key']:dict(node,depends_on=[keys[item] for item in node['depends_on']]) for node in current['graph']['tasks']}
    requirements={item['id']:item for group in ('acceptance_criteria','invariants','forbidden_outcomes')
                  for item in current['native'].get(group,[])}
    _validate_plan_nodes(plan,nodes,requirements)
    if (previous['authority_digest']!=publication['authority_digest'] or root.exact_base_sha!=intake.exact_base_sha
            or intake.intent_digest!=body['intent_digest'] or intake.repository_id!=plan.repository_id
            or intake.source_type!='api' or intake.source_id!=boundary.source_id(root.change_id,first.node_key,plan.product_root)
            or intake.source_digest!=boundary.intent_source_digest(plan.graph_digest,previous['authority_digest'],first.node_key)
            or intake.route_id!=root.route_id or intake.change_id!=root.change_id
            or intake.spec_digest!=root.spec_digest or intake.spec_digest!=previous['authority']['spec_digest']
            or intake.policy_digest!=root.policy_digest or intake.governance.exact_head_sha!=intake.exact_base_sha
            or set(intake.acceptance_ids)!={key for key in nodes[first.node_key]['covers'] if key.startswith('AC-')}):
        raise ContractError('native_holdout_plan_snapshot_unavailable')
    return _bound_document(plan,first,task_id,intake.intent_digest,intake.exact_base_sha)


def resolve_native_holdout(service,document,*,actor,allow_closed_recovery=False):
    if type(document) is not NativeHoldoutPlan:
        return document,False
    plan=document
    boundary=service.store.workflow_boundary
    if (type(service) is not FactoryService or type(service.store) is not PostgresFactoryStore
            or type(service.semantic_store) is not PostgresSemanticCoordinatorStore
            or type(boundary) is not NativeWorkflowBoundary or boundary.repository_id!=plan.repository_id
            or boundary.product_root!=plan.product_root or type(actor) is not Actor or actor.kind!='operator'
            or actor.repositories!=frozenset({plan.repository_id}) or not {'task:read','semantic:publish'}<=actor.scopes):
        raise ContractError('native_holdout_plan_authority')
    try:
        with boundary.locked(),service.store._transaction() as cursor:
            try:
                snapshot,nodes=boundary._snapshot(cursor)
            except WorkflowRejected:
                if not allow_closed_recovery:
                    raise
                return _closed_recovery_document(plan,boundary,cursor,actor),True
            if snapshot['owner']!=boundary.native_port.owner():
                raise ContractError('native_holdout_plan_authority')
            resolved=_document_for_snapshot(plan,snapshot,nodes)
            if (snapshot['context'].get('observed_integration') is not None
                    and not boundary._satisfied_dependency(snapshot,plan.nodes[0].node_key)):
                raise ContractError('native_holdout_plan_integration')
            return resolved,False
    except (WorkflowRejected,KeyError,TypeError,AttributeError,ValueError) as exc:
        raise ContractError('native_holdout_plan_snapshot_unavailable') from exc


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
    if type(document) is not NativeHoldoutDocument:
        raise ContractError('native_holdout_source_mismatch')
    _match_source_bindings(document.bindings,records)


def _match_source_bindings(bindings,records):
    if type(records) is not dict or set(records) != {binding.requirement.key for binding in bindings}:
        raise ContractError('native_holdout_source_mismatch')
    try:
        for binding in bindings:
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
    pinned = read_pinned_native_holdout(path, digest, enabled=enabled)
    document,_ = resolve_native_holdout(service,pinned,actor=actor)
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
            or packet.authority.prompt_template_digest in (document.document_digest,digest)):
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
