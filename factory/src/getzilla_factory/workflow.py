"""Workflow admission at the existing Factory transaction boundary.

The installed loader is a trusted host port, not request data. It must compile,
validate and converge current native sources, lock mutable authority and accepted
result rows with the supplied transaction cursor, and retain those locks until
commit. Imported status and model output are never accepted result evidence.
"""
from dataclasses import dataclass
from contextlib import contextmanager
from threading import Lock
from collections.abc import Callable, Mapping
from uuid import UUID, NAMESPACE_URL, uuid5

from .contracts import HEX64, TaskIntakeV1, canonical_digest


class WorkflowRejected(ValueError):
    pass


_native_port_factory = None
_native_port_lock = Lock()


def configure_native_workflow_port(factory):
    """Seal the native runtime provider at trusted host startup.

    There is no request/config/module-name loader. The standalone packet
    worker does not need this provider; a native graph refuses without it.
    """
    global _native_port_factory
    if not callable(factory):
        raise WorkflowRejected('native-runtime-unavailable')
    with _native_port_lock:
        if _native_port_factory is not None and _native_port_factory is not factory:
            raise WorkflowRejected('native-runtime-already-configured')
        _native_port_factory = factory


def is_root_workflow_source(source_id):
    prefix = 'workflow:v1:'
    return source_id.startswith(prefix) and HEX64.fullmatch(source_id[len(prefix):]) is not None


def root_workflow_publication_key(task_id):
    return canonical_digest({'action': 'workflow.publish/v1', 'root_task_id': task_id})


_PROOF_FIELDS = ('run_id', 'fence', 'result_digest')


def parent_results(context, node_key):
    """The exact task and run of the accepted results that one node depends on.

    The acceptance of a workflow prerequisite carries the proof of the store: the exact run that was
    accepted, with its fence and result digest. The parent results of a node packet are derived from
    that proof alone. A search over the result refs of the repository by freshness would bind the run
    to any newer result of the same parent task, including the refs of a preflight. A context that
    carries no native graph structures yields no parents; a ready node whose dependency lost its
    proof is an integrity failure, not a fallback.
    """
    graph = context.get('graph') if isinstance(context, Mapping) else None
    bindings = context.get('factory_bindings') if isinstance(context, Mapping) else None
    evidence = context.get('dependency_evidence') if isinstance(context, Mapping) else None
    tasks = graph.get('tasks') if isinstance(graph, Mapping) else None
    if not (isinstance(tasks, list) and isinstance(bindings, Mapping) and isinstance(evidence, Mapping)):
        return ()
    node = next((task for task in tasks if isinstance(task, Mapping) and task.get('key') == node_key), None)
    if node is None:
        return ()
    keys = {task['task_id']: task['key'] for task in tasks if isinstance(task, Mapping)}
    parents = []
    for dependency in node.get('depends_on', []):
        accepted = evidence.get(keys.get(dependency))
        if not isinstance(accepted, Mapping):
            raise WorkflowRejected('parent-result-unavailable')
        proof = accepted.get('evidence')
        if (not isinstance(proof, Mapping) or any(name not in proof for name in _PROOF_FIELDS)
                or not isinstance(accepted.get('factory_task_id'), str)
                or not accepted.get('factory_task_id')):
            raise WorkflowRejected('parent-result-unavailable')
        parents.append(dict(task_id=accepted['factory_task_id'], run_id=str(proof['run_id']),
                            fence=proof['fence'], result_digest=str(proof['result_digest'])))
    return tuple(sorted(parents, key=lambda item: (item['task_id'], item['run_id'])))


OBSERVED_AUTHORITY = frozenset({'observed_at', 'check_name', 'exact_head_sha'})
EXCEPTION_AUTHORITY = frozenset({'bootstrap_exception', 'issuer', 'scope', 'expires_at'})


def build_root_workflow_intakes(root, root_id, plan, authority, *, now):
    """Derive ordinary node intakes from the admitted root and the server's frozen graph.

    `authority` is one closed form of the M0 authority of the nodes: an observation, or an installed
    exception. The store decides the trust of the authority on the database, for the nodes of one
    publication together.
    """
    if not isinstance(authority, dict) or set(authority) not in (OBSERVED_AUTHORITY, EXCEPTION_AUTHORITY):
        raise WorkflowRejected('node-authority-required')
    nodes = plan['nodes']
    if not 1 <= len(nodes) <= 500:
        raise WorkflowRejected('graph-limit')
    template = root.to_dict()
    template.pop('intent_digest')
    template.pop('idempotency_key')
    template['m0_authority'] = dict(authority)
    result = []
    for index, node in enumerate(nodes):
        key = node['node_key']
        if (node['repository_id'], node['route_id'], node['change_id'], node['exact_head_sha'],
                node['source_type'], node['source_id']) != (
            root.repository_id, root.route_id, root.change_id, root.governance.exact_head_sha, 'api',
            NativeWorkflowBoundary.source_id(root.change_id, key, root_id),
        ):
            raise WorkflowRejected('node-root-mismatch')
        limits = template['limits'].copy()
        for field in ('max_cost_usd_micros', 'max_token_units'):
            share, remainder = divmod(limits[field], len(nodes))
            limits[field] = share + int(index < remainder)
        request = canonical_digest({'root': root_id, 'authority': plan['authority_digest'],
                                    'graph': plan['graph_digest'], 'node': key})
        payload = dict(template, request_id=str(uuid5(NAMESPACE_URL, request)), source_type='api',
                       source_id=node['source_id'], source_digest=node['source_digest'],
                       spec_digest=node['spec_digest'], acceptance_ids=node['acceptance_ids'], limits=limits)
        result.append((key, TaskIntakeV1.from_dict(payload, now=now)))
    return result


def build_rebound_workflow_intake(previous, root_id, *, node, handoffs, remaining_seconds,
                                    operation_key, now):
    """Replace an unspent node only with fresh exact-head intake handoffs.

    The caller must lock and prove that the historical task has never had a run.
    The existing intake authority is independently checked by the store.
    """
    if (not isinstance(previous, TaskIntakeV1) or previous.source_type != 'api'
            or (node['repository_id'], node['route_id'], node['change_id'], node['source_type'],
                node['source_id'], node['spec_digest'], tuple(node['acceptance_ids'])) != (
                previous.repository_id, previous.route_id, previous.change_id, previous.source_type,
                previous.source_id, previous.spec_digest, previous.acceptance_ids)
            or node['source_id'] != NativeWorkflowBoundary.source_id(previous.change_id, node['node_key'], root_id)
            or node['exact_head_sha'] == previous.governance.exact_head_sha
            or node['source_digest'] == previous.source_digest
            or not isinstance(handoffs, dict) or set(handoffs) != {'architecture', 'governance', 'm0_authority'}
            or not isinstance(handoffs['m0_authority'], dict) or set(handoffs['m0_authority']) != OBSERVED_AUTHORITY
            or type(remaining_seconds) is not int or remaining_seconds <= 0):
        raise WorkflowRejected('continuation-intake-mismatch')
    template = previous.to_dict()
    template.pop('intent_digest')
    template.pop('idempotency_key')
    limits = dict(template['limits'], wall_seconds=min(previous.limits.wall_seconds, remaining_seconds))
    request = canonical_digest({'action': 'workflow.rebind/v1', 'root': root_id,
                                'operation': operation_key, 'node': node['node_key']})
    rebound = TaskIntakeV1.from_dict(dict(dict(template, **handoffs), request_id=str(uuid5(NAMESPACE_URL, request)),
        source_digest=node['source_digest'], exact_base_sha=node['exact_head_sha'], limits=limits), now=now)
    head = node['exact_head_sha']
    if (rebound.architecture.exact_base_sha != head or rebound.architecture.exact_head_sha != head
            or rebound.m0_authority.exact_head_sha != head
            or rebound.architecture.architecture_digest != previous.architecture.architecture_digest
            or rebound.governance.governance_digest != previous.governance.governance_digest):
        raise WorkflowRejected('continuation-intake-mismatch')
    return rebound


def root_workflow_continuation_key(root_id):
    """First exact integration only; the original publication is never overwritten."""
    return canonical_digest({'action': 'workflow.continue/v1', 'root_task_id': root_id})


def predecessor_workflow_inputs(current, old_head):
    """Reconstruct only the authority of an otherwise unchanged published graph."""
    authority = dict(current['authority'], head_sha=old_head)
    return dict(current, head=old_head, authority=authority, authority_digest=canonical_digest(authority))


def verify_historical_merge_identity(cursor, subject):
    """Protected predicate ties the exact candidate and semantic subject to durable evidence."""
    cursor.execute('SELECT factory.workflow_merge_identity_v1(%s,%s,%s,%s,%s,%s,%s,%s,%s)',
        (subject.task_id, subject.repository_id, subject.run_id, subject.fence,
         subject.workspace_result_digest, subject.subject_digest, subject.verdict_digest,
         subject.base_sha, subject.head_sha))
    row = cursor.fetchone()
    return bool(row and row[0] is True)


@dataclass(frozen=True)
class WorkflowCandidate:
    node_key: str
    factory_task_id: str
    snapshot_digest: str

    def to_dict(self):
        return dict(node_key=self.node_key, factory_task_id=self.factory_task_id,
                    snapshot_digest=self.snapshot_digest)


class WorkflowBoundary:
    MAX_SCOPE_BYTES = 1_048_576

    def __init__(self, load_current: Callable):
        self._load_current = load_current

    @staticmethod
    def acceptance_binding(state, key):
        node = next(node for node in state['nodes'] if node['key'] == key)
        return dict(graph_digest=state['graph_digest'], authority_digest=state['authority_digest'],
                    source_sha256=node['source_sha256'], factory_task_id=state['bindings'][key])

    def _snapshot(self, cursor):
        state = self._load_current(cursor)
        required = {'graph_digest', 'authority_digest', 'owner', 'permission', 'source_current',
                    'convergence', 'nodes', 'bindings', 'accepted', 'context'}
        if not isinstance(state, Mapping) or set(state) != required:
            raise WorkflowRejected('snapshot-unavailable')
        if state['permission'] != 'allow':
            raise WorkflowRejected('permission')
        if state['source_current'] is not True:
            raise WorkflowRejected('stale-source')
        if state['convergence'] != 'pass':
            raise WorkflowRejected('requirements-conflict')
        for field in ('graph_digest', 'authority_digest'):
            value = state[field]
            if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
                raise WorkflowRejected('snapshot-digest')
        nodes = state['nodes']
        if not isinstance(nodes, list) or len(nodes) > 500 or not nodes:
            raise WorkflowRejected('graph-limit')
        try:
            by_key = {node['key']: node for node in nodes}
            if len(by_key) != len(nodes) or set(state['bindings']) != set(by_key):
                raise WorkflowRejected('task-mapping')
            if len(set(state['bindings'].values())) != len(nodes):
                raise WorkflowRejected('task-mapping')
            dependencies = {key: set(node['depends_on']) for key, node in by_key.items()}
            for key, values in dependencies.items():
                if key in values:
                    raise WorkflowRejected('self-dependency')
                if values - set(by_key):
                    raise WorkflowRejected('missing-dependency')
            remaining = dict(dependencies)
            while remaining:
                ready = {key for key, values in remaining.items() if not values}
                if not ready:
                    raise WorkflowRejected('cycle')
                remaining = {key: values - ready for key, values in remaining.items() if key not in ready}
        except (KeyError, TypeError) as exc:
            raise WorkflowRejected('graph-invalid') from exc
        context = state['context']
        mandatory = {'goal', 'specification', 'decisions', 'requirements', 'base_sha', 'head_sha',
                     'verification', 'limits'}
        if not isinstance(context, dict) or not mandatory <= set(context) or any(
            not context[field] for field in mandatory - {'decisions'}
        ):
            raise WorkflowRejected('scope-unavailable')
        # Measure before digesting; do not truncate mandatory requirements or estimates.
        import json
        if len(json.dumps(context, ensure_ascii=True).encode()) > self.MAX_SCOPE_BYTES:
            raise WorkflowRejected('scope-limit')
        if not isinstance(state['accepted'], dict) or set(state['accepted']) - set(by_key):
            raise WorkflowRejected('result-binding')
        return state, by_key

    def _accepted_current(self, state, key):
        record = state['accepted'].get(key)
        expected = self.acceptance_binding(state, key)
        return isinstance(record, dict) and {field: record.get(field) for field in expected} == expected

    def _satisfied_dependency(self, state, key):
        return self._accepted_current(state, key)

    def _ready(self, state, nodes):
        ready, blocked = [], {}
        for key, node in sorted(nodes.items()):
            if self._satisfied_dependency(state, key):
                continue
            reasons = []
            if node.get('enrichment_required') or not any(value.startswith('AC-') for value in node.get('covers', [])):
                reasons.append('enrichment-required')
            if any(not node.get(field) for field in ('files', 'interfaces', 'red', 'green')):
                reasons.append('enrichment-required')
            if set(node.get('covers', [])) - set(state['context']['requirements']):
                reasons.append('requirements-conflict')
            for dependency in sorted(node['depends_on']):
                accepted = state['accepted'].get(dependency)
                if not self._satisfied_dependency(state, dependency):
                    reasons.append(('stale-result:' if accepted is not None else 'dependency:') + dependency)
            if reasons:
                blocked[key] = sorted(set(reasons))
            else:
                ready.append(key)
        return dict(ready=ready, blocked=blocked, snapshot_digest=canonical_digest(state))

    def ready(self, cursor):
        state, nodes = self._snapshot(cursor)
        return self._ready(state, nodes)

    def parent_results(self, cursor, task_id, owner):
        """The exact accepted results behind the node that one factory task is bound to.

        The acceptance proof of the store names the run that was accepted for every dependency of
        the node, so the launcher verifies the result ref of that run and no other: a fresher run of
        the same parent task and the ref of a preflight never satisfy it. A task outside the graph
        has no parent results; a node that is not ready under the current proof fails closed. A
        bound node with dependencies must name one parent per dependency: a context that lost the
        graph structures must never shrink the parents to zero silently.
        """
        state, nodes = self._snapshot(cursor)
        if state['owner'] != owner:
            raise WorkflowRejected('owner')
        key = next((name for name, value in state['bindings'].items() if value == str(task_id)), None)
        if key is None:
            return ()
        readiness = self._ready(state, nodes)
        if key not in readiness['ready']:
            raise WorkflowRejected(','.join(readiness['blocked'].get(key, ['node-unavailable'])))
        parents = parent_results(state['context'], key)
        if len(parents) < len(nodes[key].get('depends_on', [])):
            raise WorkflowRejected('parent-result-unavailable')
        return parents

    def candidate(self, cursor, key):
        state, nodes = self._snapshot(cursor)
        result = self._ready(state, nodes)
        if key not in result['ready']:
            raise WorkflowRejected(','.join(result['blocked'].get(key, ['node-unavailable'])))
        return WorkflowCandidate(key, state['bindings'][key], result['snapshot_digest'])

    def validate(self, cursor, candidate, owner, task_id):
        if not isinstance(candidate, WorkflowCandidate):
            raise WorkflowRejected('candidate-invalid')
        state, nodes = self._snapshot(cursor)
        if state['owner'] != owner:
            raise WorkflowRejected('owner')
        if state['bindings'].get(candidate.node_key) != task_id or candidate.factory_task_id != task_id:
            raise WorkflowRejected('task-mapping')
        result = self._ready(state, nodes)
        if result['snapshot_digest'] != candidate.snapshot_digest:
            raise WorkflowRejected('stale-candidate')
        if candidate.node_key not in result['ready']:
            raise WorkflowRejected('node-unavailable')
        return state['context']


class NativeWorkflowBoundary(WorkflowBoundary):
    """Production adapter for native sources and existing persisted Factory evidence.

    Mapping lives in accepted_intents, using the ordinary intake identity and
    supersession rules. No separate workflow task or result ledger is created.
    """

    def __init__(self, root, repository_id, *, verify_authority, product_root=None, native_port=None):
        from pathlib import Path
        self.root = Path(root).resolve(strict=True)
        if native_port is None and _native_port_factory is not None:
            native_port = _native_port_factory(self.root)
        if (native_port is None or getattr(native_port, 'root', None) != self.root
                or not all(callable(getattr(native_port, name, None)) for name in ('locked', 'read', 'owner'))):
            raise WorkflowRejected('native-runtime-unavailable')
        self.native_port = native_port
        self.repository_id = repository_id
        self.verify_authority = verify_authority
        if product_root is not None and str(UUID(product_root)) != product_root:
            raise WorkflowRejected('invalid-workflow-root')
        self.product_root = product_root
        super().__init__(self._load_native)

    @contextmanager
    def locked(self):
        try:
            with self.native_port.locked():
                yield
        except ValueError as exc:
            code = getattr(exc, 'workflow_code', None)
            if code is None:
                raise
            raise WorkflowRejected(code) from exc

    @staticmethod
    def source_id(change_id, node_key, product_root=None):
        if product_root is not None:
            identity = canonical_digest({'change': change_id, 'node': node_key, 'root': product_root})
            return f'workflow:v1:{identity}'
        value = f'workflow:v1:{change_id}:{node_key}'
        if len(value) > 128:
            raise WorkflowRejected('identity-limit')
        return value

    def _native_inputs(self):
        try:
            return self.native_port.read(self.product_root, canonical_digest)
        except ValueError as exc:
            code = getattr(exc, 'workflow_code', None)
            if code is None:
                raise
            raise WorkflowRejected(code) from exc

    @staticmethod
    def intent_source_digest(graph_digest, authority_digest, node_key):
        return canonical_digest(dict(contract='adaptive-factory.workflow-intent/v1',
            graph_digest=graph_digest, authority_digest=authority_digest, node_key=node_key))

    def describe(self, current=None):
        if current is None:
            current = self._native_inputs()
        return dict(workflow_binding_version=1, owner=current['route']['session_id'],
            graph_digest=current['graph']['graph_digest'], authority_digest=current['authority_digest'],
            nodes=[dict(node_key=node['key'], repository_id=self.repository_id, source_type='api',
                source_id=self.source_id(current['change'], node['key'], self.product_root),
                source_digest=self.intent_source_digest(current['graph']['graph_digest'],
                    current['authority_digest'], node['key']),
                route_id=current['route']['route_id'], change_id=current['change'],
                spec_digest=current['authority']['spec_digest'], exact_head_sha=current['head'],
                acceptance_ids=sorted(value for value in node['covers'] if value.startswith('AC-')))
                for node in sorted(current['graph']['tasks'], key=lambda item: item['key'])])

    def admitted_root(self, cursor, current, *, actor=None, live=True, verify=True):
        """The intake of the root of the product, bound to the current native inputs.

        `live` asks for a root that admits work now: open, before its deadline, without a run. The
        validation of a published graph does not ask for it. The nodes carry their own authority, and
        the receipt of the publication proves that the root admitted them.

        The immutable intake is parsed at the time of its admission. The window of an exception of the
        root ends after the publication; the admitted graph stays valid.
        """
        from .contracts import ContractError

        cursor.execute('''SELECT i.body, t.intake_actor_kind, t.intake_actor_id, t.created_at
            FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
            WHERE t.task_id=%s AND t.repository_id=%s AND i.source_type='manual'
              AND t.state NOT IN ('cancelled','superseded','dead')
              AND (%s OR (t.deadline_at>clock_timestamp() AND t.state='queued' AND t.current_run_id IS NULL))
            FOR SHARE OF t''', (self.product_root, self.repository_id, not live))
        row = cursor.fetchone()
        if row is None:
            raise WorkflowRejected('root-unavailable')
        body, actor_kind, actor_id, admitted_at = row
        if actor is not None and (actor.kind, actor.actor_id) != (actor_kind, actor_id):
            raise WorkflowRejected('root-intake-actor')
        if (body['route_id'], body['change_id'], body['governance']['exact_head_sha']) != (
            current['route']['route_id'], current['change'], current['head'],
        ):
            raise WorkflowRejected('root-native-mismatch')
        data = {key: value for key, value in body.items() if key not in {'intent_digest', 'idempotency_key'}}
        data['m0_authority'] = {key: value for key, value in body['m0_authority'].items() if value is not None}
        try:
            # Both forms of the authority are checked against the time of the admission. The age of the
            # observation and the end of the window of an exception do not decide trust: the database
            # does, below, when the caller asks for it.
            intake = TaskIntakeV1.from_dict(data, now=admitted_at)
        except (ContractError, ValueError, TypeError) as exc:
            raise WorkflowRejected('root-authority-unavailable') from exc
        # Any valid form of the authority of the root admits the graph: an observation, or an exception.
        if intake.intent_digest != body['intent_digest'] or (verify and not self.verify_authority(cursor, intake)):
            raise WorkflowRejected('root-authority-unavailable')
        return intake

    def validate(self, cursor, candidate, owner, task_id):
        if self.native_port.owner() != owner:
            raise WorkflowRejected('owner')
        return super().validate(cursor, candidate, owner, task_id)

    def _satisfied_dependency(self, state, key):
        if super()._satisfied_dependency(state, key):
            return True
        record = state['accepted'].get(key)
        integration = state['context'].get('observed_integration')
        return (isinstance(record, dict) and isinstance(integration, dict)
                and key == integration['merged_node']
                and record.get('historical_integration') == integration['operation_key']
                and record.get('factory_task_id') == state['bindings'][key]
                and record.get('graph_digest') == state['graph_digest']
                and integration['current_head_sha'] == state['context']['head_sha'])

    def _ready(self, state, nodes):
        result = super()._ready(state, nodes)
        # The installed Getzilla native product-root delivery profile supports
        # precisely one two-node chain followed by an exact merge/rebind.
        # Generic graphs (including non-product-root workflows) still use
        # semantic prerequisite readiness without this delivery fence.
        if self.product_root is None or self.repository_id != 'Dimkox/Getzilla' or len(nodes) != 2:
            return result
        first = [key for key, node in nodes.items() if not node['depends_on']]
        if len(first) != 1:
            return result
        first = first[0]
        successor = next(key for key in nodes if key != first)
        if nodes[successor]['depends_on'] != [first]:
            return result
        context = state['context']
        integration = context.get('observed_integration')
        record = state['accepted'].get(first)
        operation = integration.get('operation_key') if isinstance(integration, dict) else None
        historical = (isinstance(operation, str) and HEX64.fullmatch(operation) is not None
                      and isinstance(record, dict) and record.get('historical_integration') == operation
                      and not self._accepted_current(state, first)
                      and integration.get('merged_node') == first
                      and integration.get('current_head_sha') == context['head_sha']
                      and self._satisfied_dependency(state, first))
        if historical and context['base_sha'].get(successor) == context['head_sha']:
            return result
        # A current semantic PASS is sufficient to stop rescheduling A,
        # but cannot authorize a lease on the old B. On an inconsistent
        # integration readback, never redispatch the already merged first node.
        blocked = {successor: 'integration-required:' + first}
        if integration is not None and not historical:
            blocked[first] = 'integration-evidence-unavailable'
        result['ready'] = [key for key in result['ready'] if key not in blocked]
        for key, reason in blocked.items():
            result['blocked'][key] = sorted(set(result['blocked'].get(key, []) + [reason]))
        return result

    def _continuation_publication(self, cursor, initial, current):
        """Read the durable first-merge relation; it cannot mint a current PASS."""
        cursor.execute("""SELECT result FROM factory.command_results
            WHERE idempotency_key=%s AND action='workflow.continue/v1'""",
            (root_workflow_continuation_key(self.product_root),))
        row = cursor.fetchone()
        if row is None:
            return None, current
        from .github_delivery import DeliveryError, DeliverySubject
        from .github_delivery_merge import MergeExpectation, MergedEffectObservation

        record = row[0]
        try:
            observation = record['observation']
            expectation = MergeExpectation(DeliverySubject(**observation['subject']),
                observation['proposal_number'], observation['merge_sha'], observation['merge_tree'])
            effect = MergedEffectObservation(expectation, observation['observed_base_tip'])
            previous = predecessor_workflow_inputs(current, expectation.subject.base_sha)
            a = record['merged_node']
            old_nodes, new_nodes = initial['nodes'], record['nodes']
            proof = record['merged_evidence']
            if (record['predecessor'] != initial or initial['root_task_id'] != self.product_root
                    or record['root_task_id'] != self.product_root or initial['graph_digest'] != current['graph']['graph_digest']
                    or record['graph_digest'] != initial['graph_digest']
                    or initial['authority_digest'] != previous['authority_digest']
                    or record['authority_digest'] != current['authority_digest']
                    or expectation.merge_sha != current['head'] or effect.observed_base_tip != current['head']
                    or effect.to_dict() != observation or record['operation_key'] != effect.operation_key
                    or set(old_nodes) != set(new_nodes) or len(old_nodes) != 2 or a not in old_nodes
                    or new_nodes[a] != old_nodes[a] or old_nodes[a] != expectation.subject.task_id
                    or len(set(new_nodes.values()) & set(old_nodes.values())) != 1
                    or expectation.subject.repository_id != self.repository_id
                    or (proof['run_id'], proof['fence'], proof['result_digest'], proof['verdict_digest']) != (
                    expectation.subject.run_id, expectation.subject.fence,
                    expectation.subject.workspace_result_digest, expectation.subject.verdict_digest)):
                raise ValueError()
        except (DeliveryError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise WorkflowRejected('continuation-publication-mismatch') from exc
        graph_nodes = {node['key']: node for node in current['graph']['tasks']}
        if set(graph_nodes) != set(old_nodes) or graph_nodes[a]['depends_on']:
            raise WorkflowRejected('continuation-first-chain-required')
        successor = next(key for key in old_nodes if key != a)
        if graph_nodes[successor]['depends_on'] != [graph_nodes[a]['task_id']]:
            raise WorkflowRejected('continuation-first-chain-required')
        verify_merge = getattr(self.native_port, 'verify_merge_identity', None)
        if (not callable(verify_merge) or verify_merge(expectation.subject.base_sha,
                expectation.subject.head_sha, expectation.merge_sha, expectation.merge_tree) is not True):
            raise WorkflowRejected('continuation-merge-unverified')
        subject = expectation.subject
        proposal_key = canonical_digest({'contract': 'github.delivery.observed/v1',
                                         'operation_key': subject.operation_key})
        cursor.execute("""SELECT result FROM factory.command_results
            WHERE idempotency_key=%s AND action='github.delivery.observed/v1'""", (proposal_key,))
        proposal = cursor.fetchone()
        expected = dict(number=expectation.proposal_number, repository_id=subject.repository_id,
            base_ref=subject.base_ref, base_sha=subject.base_sha, head_ref=subject.head_ref,
            head_sha=subject.head_sha, operation_key=subject.operation_key, state='OPEN', draft=True)
        if not proposal or proposal[0] != dict(state='proposal_observed', observation=expected):
            raise WorkflowRejected('continuation-proposal-unavailable')
        return record, previous

    def _load_native(self, cursor):
        import json
        from .contracts import TaskIntakeV1
        current = self._native_inputs()
        publication = continuation = None
        predecessor = current
        if self.product_root is not None:
            # The receipt below proves admission. The root's old authority is
            # historical only after a separately observed exact integration.
            cursor.execute('''SELECT result FROM factory.command_results
                WHERE idempotency_key=%s AND action='workflow.publish/v1' ''',
                (root_workflow_publication_key(self.product_root),))
            row = cursor.fetchone()
            if row is None:
                # Preserve the original root refusal ordering when nothing has
                # been published; the reader cannot authorize an absent root.
                self.admitted_root(cursor, current, live=False, verify=False)
                raise WorkflowRejected('root-publication-unavailable')
            publication = row[0]
            continuation, predecessor = self._continuation_publication(cursor, publication, current)
            root = self.admitted_root(cursor, predecessor, live=False, verify=False)
            if continuation is not None:
                if root.intent_digest != continuation['root_intent_digest']:
                    raise WorkflowRejected('continuation-original-intent-mismatch')
                publication = {k: continuation[k] for k in ('root_task_id', 'nodes', 'graph_digest', 'authority_digest')}
        route, change, native, graph, head = (current[key] for key in ('route', 'change', 'native', 'graph', 'head'))
        authority, authority_digest, report, bundle = (current[key] for key in ('authority', 'authority_digest', 'report', 'bundle'))
        nodes = graph['tasks']
        key_by_id = {node['task_id']: node['key'] for node in nodes}
        nodes = [dict(node, depends_on=[key_by_id[value] for value in node['depends_on']]) for node in nodes]
        if any(not any(value.startswith('AC-') for value in node['covers']) for node in nodes):
            raise WorkflowRejected('enrichment-required:AC-coverage')
        bindings, accepted, limits = {}, {}, {}
        source_ids = {node['key']: self.source_id(change, node['key'], self.product_root) for node in nodes}
        # Use precisely the intake lock key. Replacement cannot race admission.
        for source_id in sorted(source_ids.values()):
            cursor.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',
                           (f'{self.repository_id}\x1fapi\x1f{source_id}',))
        cursor.execute('''SELECT t.task_id,t.state,t.current_run_id,i.body,t.created_at
            FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
            WHERE t.repository_id=%s AND i.source_type='api' AND i.source_id=ANY(%s)
            AND t.generation=(SELECT max(newer.generation) FROM factory.tasks newer
                WHERE newer.repository_id=t.repository_id AND newer.source_type=t.source_type
                AND newer.source_id=t.source_id)
            ORDER BY t.task_id FOR UPDATE OF t''', (self.repository_id, sorted(source_ids.values())))
        rows = cursor.fetchall()
        by_source = {}
        for row in rows:
            task_id, task_state, run_id, body = row[:4]
            body = json.loads(body) if isinstance(body, str) else body
            if body['source_id'] in by_source:
                raise WorkflowRejected('task-mapping')
            # The fifth column is the time of the admission of the node.
            by_source[body['source_id']] = (str(task_id), task_state, run_id, body,
                                            row[4] if len(row) > 4 else None)
        permission = 'allow'
        integrated_key = continuation['merged_node'] if continuation else None
        for node in nodes:
            row = by_source.get(source_ids[node['key']])
            if row is None:
                raise WorkflowRejected('task-mapping-unavailable')
            task_id, task_state, run_id, body = row[:4]
            # The fifth column is the time of the admission of the node.
            admitted_at = row[4] if len(row) > 4 else None
            if task_state in {'cancelled', 'superseded', 'dead'}:
                raise WorkflowRejected('task-cancelled')
            historical = node['key'] == integrated_key
            node_authority = predecessor['authority_digest'] if historical else authority_digest
            node_head = predecessor['head'] if historical else head
            if (body['source_digest'] != self.intent_source_digest(graph['graph_digest'], node_authority, node['key']) or body['route_id'] != route['route_id']
                    or body['change_id'] != change or body['spec_digest'] != authority['spec_digest']
                    or body['governance']['exact_head_sha'] != node_head
                    or sorted(body['acceptance_ids']) != sorted(value for value in node['covers'] if value.startswith('AC-'))):
                raise WorkflowRejected('stale-intent')
            intake_data = {key: value for key, value in body.items()
                           if key not in {'intent_digest', 'idempotency_key'}}
            intake_data['m0_authority'] = {key: value for key, value in intake_data['m0_authority'].items() if value is not None}
            try:
                # The immutable intake is parsed at the time of its admission, for both forms of the
                # authority. Current revocation and expiry are checked by the locked database function.
                intake = TaskIntakeV1.from_dict(intake_data, now=admitted_at)
            except ValueError as exc:
                raise WorkflowRejected('permission') from exc
            if (intake.intent_digest != body['intent_digest']
                    or (not historical and not self.verify_authority(cursor, intake))):
                permission = 'deny'
            bindings[node['key']] = task_id
            limits[node['key']] = body['limits']
        if publication is not None and publication != dict(root_task_id=self.product_root, nodes=bindings,
                graph_digest=graph['graph_digest'], authority_digest=authority_digest):
            raise WorkflowRejected('stale-graph-publication')
        context = dict(workflow_context_version=1, graph_digest=graph['graph_digest'],
                       authority_digest=authority_digest, goal=native.get('objective'), specification=native,
                       decisions=native.get('decisions', []),
                       requirements={item['id']: item for group in ('acceptance_criteria', 'invariants', 'forbidden_outcomes')
                                     for item in native.get(group, [])},
                       base_sha={node['key']: by_source[source_ids[node['key']]][3]['exact_base_sha'] for node in nodes},
                       head_sha=head, verification={node['key']: dict(red=node['red'], green=node['green']) for node in nodes},
                       limits=limits, graph=graph,
                       sources=bundle.to_dict(),
                       source_documents=[dict(identity=source.to_dict(), content=source.content) for source in bundle.sources])
        if continuation is not None:
            context['observed_integration'] = dict(merged_node=integrated_key,
                operation_key=continuation['operation_key'], current_head_sha=head,
                old_base_sha=continuation['observation']['subject']['base_sha'],
                parent_head_sha=continuation['observation']['subject']['head_sha'],
                merge_tree=continuation['observation']['merge_tree'])
        state = dict(graph_digest=graph['graph_digest'], authority_digest=authority_digest,
                     owner=route['session_id'], permission=permission, source_current=True,
                     convergence=report['status'], nodes=nodes, bindings=bindings, accepted=accepted,
                     context=context)
        for node in nodes:
            task_id, _, run_id, _, _ = by_source[source_ids[node['key']]]
            # A current, fenced completed result plus deterministic semantic pass is
            # acceptance. A terminal proposal or external phase alone cannot pass.
            historical = node['key'] == integrated_key
            node_authority = predecessor['authority_digest'] if historical else authority_digest
            node_head = predecessor['head'] if historical else head
            cursor.execute('SELECT factory.workflow_prerequisite_evidence_v1(%s,%s,%s,%s,%s)',
                           (task_id, self.repository_id, self.intent_source_digest(graph['graph_digest'], node_authority, node['key']), authority['spec_digest'], node_head))
            value = cursor.fetchone()[0]
            if isinstance(value, str):
                value = json.loads(value)
            if historical:
                from .github_delivery import DeliverySubject

                subject = DeliverySubject(**continuation['observation']['subject'])
                if (not isinstance(value, dict) or value.get('proof') != continuation['merged_evidence']
                        or not verify_historical_merge_identity(cursor, subject)):
                    raise WorkflowRejected('continuation-merged-evidence-unavailable')
                # Keep the old authority digest: this is a preserved dependency
                # from an observed identical-tree merge, not a new semantic PASS.
                binding = self.acceptance_binding(state, node['key'])
                accepted[node['key']] = dict(binding, authority_digest=node_authority,
                    evidence=value['proof'], historical_integration=continuation['operation_key'])
            elif value is not None and 'proof' in value:
                accepted[node['key']] = dict(self.acceptance_binding(state, node['key']), evidence=value['proof'])
            elif value is not None and value.get('stale') is True:
                accepted[node['key']] = {'stale': True}
        context['dependency_evidence'] = dict(accepted)
        context['factory_bindings'] = dict(bindings)
        context['intent_digests'] = {node['key']: by_source[source_ids[node['key']]][3]['intent_digest'] for node in nodes}
        return state
