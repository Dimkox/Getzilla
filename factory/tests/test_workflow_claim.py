"""Controlled workflow admission fixtures do not qualify a production writer."""
import unittest
from copy import deepcopy

from getzilla_factory.workflow import WorkflowBoundary, WorkflowCandidate, WorkflowRejected
from getzilla_factory.contracts import canonical_digest


def snapshot():
    nodes = [dict(task_id=key, key=key, depends_on=deps, covers=['AC-001'],
                  files=[key + '.py'], interfaces=['api'], red=['test'], green=['test'],
                  enrichment_required=[], source_sha256='1' * 64, source_status='complete')
             for key, deps in [('a', []), ('b', ['a']), ('c', [])]]
    return dict(graph_digest='2' * 64, authority_digest='3' * 64, owner='worker',
                permission='allow', source_current=True, convergence='pass', nodes=nodes,
                bindings={'a': 'factory-a', 'b': 'factory-b', 'c': 'factory-c'}, accepted={},
                context={'goal': 'vertical change', 'specification': 'complete spec',
                         'decisions': [], 'requirements': {'AC-001': 'observable'},
                         'base_sha': '4' * 40, 'head_sha': '5' * 40,
                         'verification': ['test'], 'limits': {'full_task_seconds': 100}})


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.state = snapshot()
        self.boundary = WorkflowBoundary(lambda cursor: deepcopy(self.state))

    def test_chain_and_imported_checkbox(self):
        ready = self.boundary.ready(None)
        self.assertEqual(ready['ready'], ['a', 'c'])
        self.assertEqual(ready['blocked']['b'], ['dependency:a'])
        self.state['accepted']['a'] = self.boundary.acceptance_binding(self.state, 'a')
        self.assertEqual(self.boundary.ready(None)['ready'], ['b', 'c'])

    def test_stale_acceptance_does_not_unlock(self):
        self.state['accepted']['a'] = {'graph_digest': '0' * 64}
        self.assertEqual(self.boundary.ready(None)['blocked']['b'], ['stale-result:a'])

    def test_missing_self_cycle_and_permission_fail_closed(self):
        for mutate, reason in [
            (lambda s: s['nodes'][0].update(depends_on=['missing']), 'missing-dependency'),
            (lambda s: s['nodes'][0].update(depends_on=['a']), 'self-dependency'),
            (lambda s: s['nodes'][0].update(depends_on=['b']), 'cycle'),
            (lambda s: s.update(permission='unknown'), 'permission'),
            (lambda s: s.update(source_current=False), 'stale-source'),
            (lambda s: s.update(convergence='block'), 'requirements-conflict'),
        ]:
            with self.subTest(reason=reason):
                self.state = snapshot()
                mutate(self.state)
                with self.assertRaisesRegex(WorkflowRejected, reason):
                    self.boundary.ready(None)

    def test_claim_reloads_owner_graph_and_prerequisites(self):
        candidate = self.boundary.candidate(None, 'a')
        self.boundary.validate(None, candidate, 'worker', 'factory-a')
        for field, value, reason in [('owner', 'handoff', 'owner'),
                                     ('graph_digest', 'f' * 64, 'stale-candidate'),
                                     ('permission', 'deny', 'permission')]:
            with self.subTest(field=field):
                old = self.state[field]
                self.state[field] = value
                with self.assertRaisesRegex(WorkflowRejected, reason):
                    self.boundary.validate(None, candidate, 'worker', 'factory-a')
                self.state[field] = old

    def test_mandatory_scope_is_bounded_without_truncation(self):
        self.state['context']['specification'] = 'x' * 1_048_577
        with self.assertRaisesRegex(WorkflowRejected, 'scope-limit'):
            self.boundary.ready(None)
        self.state['context'] = {}
        with self.assertRaisesRegex(WorkflowRejected, 'scope-unavailable'):
            self.boundary.ready(None)

    def test_no_fallback_or_caller_selected_task_mapping(self):
        with self.assertRaisesRegex(WorkflowRejected, 'dependency'):
            self.boundary.candidate(None, 'b')
        candidate = self.boundary.candidate(None, 'a')
        with self.assertRaisesRegex(WorkflowRejected, 'task-mapping'):
            self.boundary.validate(None, candidate, 'worker', 'factory-c')

    def test_a_context_without_native_graph_structures_yields_no_parent_results(self):
        from getzilla_factory.workflow import parent_results

        self.assertEqual(parent_results(self.state['context'], 'b'), ())
        self.assertEqual(parent_results({}, 'b'), ())

    def test_a_bound_node_with_dependencies_refuses_parents_shorter_than_its_dependencies(self):
        # A ready node without dependencies has no parents and stays composable.
        self.assertEqual(self.boundary.parent_results(None, 'factory-a', 'worker'), ())
        # The context of the plain boundary carries no native graph structures. Once the dependency
        # is accepted, the node is ready: it must not shrink to zero parents silently — that is the
        # same substitution the derivation closes, only quieter. It fails closed instead.
        self.state['accepted']['a'] = self.boundary.acceptance_binding(self.state, 'a')
        with self.assertRaisesRegex(WorkflowRejected, 'parent-result-unavailable'):
            self.boundary.parent_results(None, 'factory-b', 'worker')


class NativeBoundaryTests(unittest.TestCase):
    def setUp(self):
        import json
        import tempfile
        from unittest.mock import patch
        from datetime import datetime, timezone
        from getzilla import workflow_artifacts as artifacts
        from getzilla.spec import canonical_spec_digest
        from getzilla_factory.workflow import NativeWorkflowBoundary
        from getzilla_factory.contracts import TaskIntakeV1
        from factory.tests.test_contracts import valid_intake
        from factory.tests.workflow_fixture import workflow_root

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        tasks = [dict(key=key, title='Observable ' + key, depends_on=deps,
                      covers=['AC-001', 'INV-001', 'FORBID-001'], files=[key + '.py'],
                      interfaces=['api'], red=['python3', '-m', 'unittest'],
                      green=['python3', '-m', 'unittest'], status='complete')
                 for key, deps in [('a', []), ('b', ['a']), ('c', [])]]
        self.root, bundle = workflow_root(artifacts, self.temp.name, [('spec-kit', 'tasks', '.specify/specs/tasks.md',
            ''.join('<!-- AGB-TASK ' + json.dumps(task) + ' -->\n' for task in tasks))])
        self.route = dict(route_id='route', session_id='worker-01', write_agent='writer',
                          review_agents=['reviewer'], required_evidence=['verification'])
        runtime = self.root / '.getzilla/runtime'
        (runtime / 'active-route.json').write_text(json.dumps(self.route))
        (runtime / 'active-change.json').write_text(json.dumps(dict(change_id='change',
            path='.getzilla/runtime/changes/change')))
        self.graph = artifacts.compile_task_graph(self.root, 'change', bundle, self.route)
        artifacts.workflow_paths(self.root, 'change')['graph'].write_bytes(artifacts.canonical_json(self.graph))
        self.head_patch = patch('getzilla.util.git_head', return_value='3' * 40)
        self.head_patch.start()
        self.addCleanup(self.head_patch.stop)
        self.session_patch = patch('getzilla.state.current_session', return_value=None)
        self.session_patch.start()
        self.addCleanup(self.session_patch.stop)
        native = artifacts._load_native_spec(self.root, 'change')
        self.rows = []
        for i, node in enumerate(sorted(self.graph['tasks'], key=lambda node: node['key']), 1):
            body = valid_intake()
            body.update(source_type='api', source_id=NativeWorkflowBoundary.source_id('change', node['key']),
                        source_digest=NativeWorkflowBoundary.intent_source_digest(self.graph['graph_digest'],
                            canonical_digest(dict(route=self.route, spec_digest=canonical_spec_digest(native), head_sha='3' * 40)), node['key']), route_id='route', change_id='change',
                        spec_digest=canonical_spec_digest(native), acceptance_ids=sorted(value for value in node['covers'] if value.startswith('AC-')))
            body['m0_authority']['observed_at'] = datetime.now(timezone.utc).isoformat()
            intake = TaskIntakeV1.from_dict(body)
            self.rows.append((f'00000000-0000-0000-0000-{i:012d}', 'queued', None, intake.to_dict()))
        self.cursor = NativeCursor(self.rows)
        from getzilla.workflow_factory_port import NativeWorkflowPort
        self.boundary = NativeWorkflowBoundary(self.root, 'owner/repository', verify_authority=lambda c, i: True,
                                               native_port=NativeWorkflowPort(self.root))

    def test_native_boundary_requires_explicit_host_port(self):
        from unittest.mock import patch
        from getzilla_factory.workflow import NativeWorkflowBoundary

        with patch("getzilla_factory.workflow._native_port_factory", None):
            with self.assertRaisesRegex(WorkflowRejected, "native-runtime-unavailable"):
                NativeWorkflowBoundary(self.root, 'owner/repository', verify_authority=lambda c, i: True)

    def test_host_port_registration_cannot_be_replaced(self):
        from getzilla_factory.workflow import configure_native_workflow_port
        with self.assertRaisesRegex(WorkflowRejected, "native-runtime-already-configured"):
            configure_native_workflow_port(lambda root: None)

    def test_native_boundary_refuses_port_of_other_root(self):
        from getzilla_factory.workflow import NativeWorkflowBoundary
        from getzilla.workflow_factory_port import NativeWorkflowPort
        with self.assertRaisesRegex(WorkflowRejected, "native-runtime-unavailable"):
            NativeWorkflowBoundary(self.root, 'owner/repository', verify_authority=lambda c, i: True,
                                   native_port=NativeWorkflowPort(self.root.parent))

    def test_native_boundary_admits_exact_legacy_graph(self):
        from contextlib import redirect_stdout
        from hashlib import sha256
        from io import StringIO
        from unittest.mock import patch

        from getzilla import workflow_artifacts as artifacts
        from scripts import getzilla_artifacts as cli

        paths = artifacts.workflow_paths(self.root, 'change')
        bundle = artifacts.load_source_manifest(self.root, paths['manifest'])
        legacy = artifacts.compile_task_graph(self.root, 'change', bundle, self.route, _legacy_identity=True)
        self.assertNotEqual(legacy['graph_digest'], self.graph['graph_digest'])
        saved_bytes = artifacts.canonical_json(legacy)
        paths['graph'].write_bytes(saved_bytes)
        expected = sha256(saved_bytes).hexdigest()
        argv = ['getzilla_artifacts.py', 'compile', '--change-id', 'change', '--write', '--expected-digest', expected]
        with (
            patch.object(cli, 'find_root', return_value=self.root),
            patch.object(cli.sys, 'argv', argv),
            patch('getzilla.state.set_active_change'),
            patch.object(cli, 'cas_write', return_value=expected) as writer,
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(cli.main(), 0, output.getvalue())
        writer.assert_called_once_with(self.root, 'change', 'task-graph.json', saved_bytes, expected)
        self.assertEqual(paths['graph'].read_bytes(), saved_bytes)
        self.assertEqual(self.boundary.describe()['graph_digest'], legacy['graph_digest'])

    def test_real_compile_converge_binding_and_current_result(self):
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], ['a', 'c'])
        self.cursor.proofs[self.rows[0][0]] = ('a' * 64, 'b' * 64, 'c' * 64, 'run-a', 7)
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], ['b', 'c'])
        state, _ = self.boundary._snapshot(self.cursor)
        self.assertEqual(state['accepted']['a']['evidence']['fence'], 7)
        self.assertEqual(state['context']['limits']['b']['wall_seconds'], 14400)
        self.assertIn('AGB-TASK', state['context']['source_documents'][0]['content'])
        from pathlib import Path
        proof_sql = (Path(__file__).resolve().parents[1] / 'src/getzilla_factory/resources/028_workflow_admission_evidence.sql').read_text()
        for binding in ('s.fence=r.fence', 's.owner_id=r.owner_id', 'w.task_packet_digest=p.packet_digest',
                        "v.body->>'decision'='pass'", 'FOR SHARE OF t,r'):
            self.assertIn(binding, proof_sql)

    def test_parent_results_name_the_exact_accepted_run_of_each_dependency(self):
        from getzilla_factory.workflow import parent_results

        self.cursor.proofs[self.rows[0][0]] = ('a' * 64, 'b' * 64, 'c' * 64, 'run-a', 7)
        candidate = self.boundary.candidate(self.cursor, 'b')
        context = self.boundary.validate(self.cursor, candidate, 'worker-01', candidate.factory_task_id)
        # The proof of the acceptance names the exact task and run of the parent result. No search
        # over the result refs of the repository may substitute another run of the same parent task.
        self.assertEqual(parent_results(context, 'b'), (dict(
            task_id=self.rows[0][0], run_id='run-a', fence=7, result_digest='a' * 64),))
        self.assertEqual(parent_results(context, 'c'), ())
        self.assertEqual(parent_results({}, 'b'), ())
        # A ready node whose dependency lost its proof fails closed instead of falling back.
        context['dependency_evidence']['a'].pop('evidence')
        with self.assertRaisesRegex(WorkflowRejected, 'parent-result-unavailable'):
            parent_results(context, 'b')

    def test_parent_results_of_a_bound_task_come_from_its_accepted_proof(self):
        # The node that holds no dependency and a task outside the graph have no parent results.
        self.assertEqual(self.boundary.parent_results(self.cursor, self.rows[0][0], 'worker-01'), ())
        self.assertEqual(self.boundary.parent_results(
            self.cursor, '00000000-0000-0000-0000-ffffffffffff', 'worker-01'), ())
        self.cursor.proofs[self.rows[0][0]] = ('a' * 64, 'b' * 64, 'c' * 64, 'run-a', 7)
        # The exact accepted run of the dependency is the only parent result of the node.
        self.assertEqual(self.boundary.parent_results(self.cursor, self.rows[1][0], 'worker-01'),
                         (dict(task_id=self.rows[0][0], run_id='run-a', fence=7,
                               result_digest='a' * 64),))
        # Another owner is refused, and a dependency that lost its proof blocks the node.
        with self.assertRaisesRegex(WorkflowRejected, 'owner'):
            self.boundary.parent_results(self.cursor, self.rows[1][0], 'handoff')
        del self.cursor.proofs[self.rows[0][0]]
        self.cursor.old_results.add(self.rows[0][0])
        with self.assertRaisesRegex(WorkflowRejected, 'stale-result'):
            self.boundary.parent_results(self.cursor, self.rows[1][0], 'worker-01')

    def test_current_source_and_intent_and_owner_are_required(self):
        import json
        candidate = self.boundary.candidate(self.cursor, 'a')
        original_digest = self.rows[0][3]['source_digest']
        self.rows[0][3]['source_digest'] = '0' * 64
        with self.assertRaisesRegex(WorkflowRejected, 'stale-intent'):
            self.boundary.validate(self.cursor, candidate, 'worker-01', candidate.factory_task_id)
        self.rows[0][3]['source_digest'] = original_digest
        self.route['session_id'] = 'new-owner'
        (self.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(self.route))
        with self.assertRaisesRegex(WorkflowRejected, 'owner'):
            self.boundary.validate(self.cursor, candidate, 'worker-01', candidate.factory_task_id)

    def test_intake_descriptor_precedes_tasks_and_handoff_cannot_promote_old_result(self):
        import json
        saved = self.cursor.rows
        self.cursor.rows = []
        descriptor = self.boundary.describe()
        self.assertEqual(descriptor['workflow_binding_version'], 1)
        self.assertEqual(descriptor['nodes'][0]['source_digest'], self.rows[0][3]['source_digest'])
        self.cursor.rows = saved
        self.cursor.proofs[self.rows[0][0]] = ('a' * 64, 'b' * 64, 'c' * 64, 'run-a', 7)
        self.assertIn('b', self.boundary.ready(self.cursor)['ready'])
        original = descriptor['nodes'][0]['source_digest']
        self.route['session_id'] = 'new-owner'
        (self.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(self.route))
        self.assertNotEqual(self.boundary.describe()['nodes'][0]['source_digest'], original)
        with self.assertRaisesRegex(WorkflowRejected, 'stale-intent'):
            self.boundary.ready(self.cursor)

    def test_native_missing_cycle_self_and_unavailable_source(self):
        import json
        source = self.root / '.specify/specs/tasks.md'
        original = source.read_text()
        for dependency, reason in [('missing', 'native-dependency'), ('a', 'native-self-dependency'),
                                   ('b', 'native-cycle')]:
            tasks = [json.loads(line[len('<!-- AGB-TASK '):-len(' -->')]) for line in original.splitlines()]
            tasks[0]['depends_on'] = [dependency]
            source.write_text(''.join('<!-- AGB-TASK ' + json.dumps(task) + ' -->\n' for task in tasks))
            with self.subTest(reason=reason), self.assertRaisesRegex(WorkflowRejected, reason):
                self.boundary.ready(self.cursor)
        source.unlink()
        with self.assertRaisesRegex(WorkflowRejected, 'native-io'):
            self.boundary.ready(self.cursor)

    def test_native_current_permission_and_source_are_rechecked(self):
        candidate = self.boundary.candidate(self.cursor, 'a')
        self.boundary.verify_authority = lambda cursor, intake: False
        with self.assertRaisesRegex(WorkflowRejected, 'permission'):
            self.boundary.validate(self.cursor, candidate, 'worker-01', candidate.factory_task_id)
        self.boundary.verify_authority = lambda cursor, intake: True
        source = self.root / '.specify/specs/tasks.md'
        source.write_text(source.read_text() + '# changed source\n')
        with self.assertRaisesRegex(WorkflowRejected, 'stale-source'):
            self.boundary.validate(self.cursor, candidate, 'worker-01', candidate.factory_task_id)

    def test_cancelled_task_and_stale_result_are_not_done(self):
        self.cursor.old_results.add(self.rows[0][0])
        self.assertEqual(self.boundary.ready(self.cursor)['blocked']['b'], ['stale-result:a'])
        row = self.rows[0]
        self.rows[0] = (row[0], 'cancelled', row[2], row[3])
        with self.assertRaisesRegex(WorkflowRejected, 'task-cancelled'):
            self.boundary.ready(self.cursor)


class NativeCursor:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []
        self.proofs = {}
        self.old_results = set()
        self.one = None

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if 'workflow_prerequisite_evidence_v1' in sql:
            proof = self.proofs.get(params[0])
            value = None
            if proof is not None:
                value = {'proof': dict(result_digest=proof[0], verdict_digest=proof[1],
                                       packet_digest=proof[2], run_id=proof[3], fence=proof[4])}
            elif params[0] in self.old_results:
                value = {'stale': True}
            self.one = (value,)

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.one


class ClaimCursor(NativeCursor):
    def __init__(self, rows):
        super().__init__(rows)
        self.last_sql = ''
        self.lease_count = 0
        self.deadline = None
        self.expiry = None

    def execute(self, sql, params=()):
        from datetime import datetime, timedelta, timezone
        super().execute(sql, params)
        self.last_sql = sql
        if 'capacity_eligible_repositories' in sql:
            pass
        elif 'FROM factory.tasks t WHERE' in sql:
            wanted = params[1]
            row = next((row for row in self.rows if row[0] == wanted and row[1] == 'queued'), None)
            self.deadline = datetime.now(timezone.utc) + timedelta(hours=1)
            self.one = (row[0], 'owner/repository', row[3]['intent_digest'], self.deadline, 2, row[1]) if row else None
        elif 'COALESCE(max(attempt_no)' in sql:
            self.one = (1,)
        elif 'INSERT INTO factory.lease_sequences' in sql:
            self.one = (1,)
        elif 'SELECT LEAST(clock_timestamp()' in sql:
            self.expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
            self.one = (self.expiry,)
        elif 'INSERT INTO factory.runs' in sql:
            self.lease_count += 1
        elif 'SELECT factory.capacity_allocate' in sql:
            self.one = (True,)

    def fetchall(self):
        if 'capacity_eligible_repositories' in self.last_sql:
            return [('owner/repository',)]
        return self.rows


class AtomicClaimTests(NativeBoundaryTests):
    """Use the production claim implementation; replace only SQL transport."""
    # These inherited controls also run with this subclass's atomic fixture.
    # Declare them here so the closed inventory includes their existing IDs.

    def test_native_boundary_requires_explicit_host_port(self):
        super().test_native_boundary_requires_explicit_host_port()

    def test_host_port_registration_cannot_be_replaced(self):
        super().test_host_port_registration_cannot_be_replaced()

    def test_native_boundary_refuses_port_of_other_root(self):
        super().test_native_boundary_refuses_port_of_other_root()
    def test_native_boundary_admits_exact_legacy_graph(self):
        super().test_native_boundary_admits_exact_legacy_graph()

    def test_parent_results_name_the_exact_accepted_run_of_each_dependency(self):
        super().test_parent_results_name_the_exact_accepted_run_of_each_dependency()

    def test_parent_results_of_a_bound_task_come_from_its_accepted_proof(self):
        super().test_parent_results_of_a_bound_task_come_from_its_accepted_proof()

    def test_real_compile_converge_binding_and_current_result(self):
        super().test_real_compile_converge_binding_and_current_result()

    def test_current_source_and_intent_and_owner_are_required(self):
        super().test_current_source_and_intent_and_owner_are_required()

    def test_intake_descriptor_precedes_tasks_and_handoff_cannot_promote_old_result(self):
        super().test_intake_descriptor_precedes_tasks_and_handoff_cannot_promote_old_result()

    def test_native_missing_cycle_self_and_unavailable_source(self):
        super().test_native_missing_cycle_self_and_unavailable_source()

    def test_native_current_permission_and_source_are_rechecked(self):
        super().test_native_current_permission_and_source_are_rechecked()

    def test_cancelled_task_and_stale_result_are_not_done(self):
        super().test_cancelled_task_and_stale_result_are_not_done()

    def setUp(self):
        super().setUp()
        from contextlib import contextmanager
        from getzilla_factory.store import PostgresFactoryStore, FenceError
        from factory.tests.test_execution_service import FakeExecutionStore
        import threading
        test = self
        self.cursor = ClaimCursor(self.rows)

        class ControlledStore(PostgresFactoryStore):
            def __init__(self):
                super().__init__('controlled-fixture', workflow_boundary=test.boundary)
                self.calls, self.commands, self.packets = [], {}, {}
                self.start_error = None
                self.lock = threading.RLock()

            @contextmanager
            def _transaction(self):
                with self.lock:
                    yield test.cursor

            def _command_replay(self, cursor, key, actor, action, command):
                digest = canonical_digest(command)
                if key in self.commands:
                    old_digest, old_result = self.commands[key]
                    if old_digest != digest:
                        raise ValueError('idempotency mismatch')
                    return True, old_result, digest
                return False, None, digest

            def _record_command(self, cursor, key, actor, action, digest, correlation, result):
                if key:
                    self.commands[key] = (digest, result)

            def _is_killed(self, *args):
                return False

            def _apply_task_transition(self, cursor, task_id, current, target, command, **kwargs):
                for index, row in enumerate(test.rows):
                    if row[0] == task_id:
                        test.rows[index] = (row[0], target.value, kwargs['current_run_id'], row[3])

            def _event(self, *args, **kwargs):
                pass

            def _audit(self, *args, **kwargs):
                pass

            def _lock_grant(self, cursor, grant):
                row = next(row for row in test.rows if row[0] == grant.task_id)
                if row[1] != 'leased' or row[2] != grant.run_id or grant.fence != 1:
                    raise FenceError('stale or expired fence')

            def execution_material(self, grant, **kwargs):
                self._lock_grant(test.cursor, grant)
                row = next(row for row in test.rows if row[0] == grant.task_id)
                body = row[3]
                return dict(repository_id='owner/repository', legacy_intent_digest=body['intent_digest'],
                    route_id=body['route_id'], change_id=body['change_id'], exact_base_sha=body['exact_base_sha'],
                    exact_head_sha=body['governance']['exact_head_sha'], spec_digest=body['spec_digest'],
                    architecture_digest=body['architecture']['architecture_digest'],
                    governance_digest=body['governance']['governance_digest'], policy_digest=body['policy_digest'],
                    acceptance_ids=body['acceptance_ids'], limits=body['limits'],
                    deadline=test.cursor.deadline.isoformat())

            def start_execution(self, grant, packet, manifest, actor, **kwargs):
                self.packets[packet.packet_digest] = packet
                return FakeExecutionStore.start_execution(self, grant, packet, manifest, actor, **kwargs)

        self.store = ControlledStore()

    def _claim(self, candidate, key=None):
        from datetime import datetime, timezone
        from getzilla_factory.models import RunRole
        from getzilla_factory.service import FactoryService
        from factory.tests.test_execution_service import WORKER, trusted_registry, selection
        return FactoryService(self.store, execution_registry=trusted_registry()).claim_execution(
            owner=WORKER.actor_id, role=RunRole.WRITER, repositories=['owner/repository'], lease_seconds=300,
            selection=selection(), actor=WORKER, now=datetime.now(timezone.utc),
            idempotency_key=key, workflow_candidate=candidate)

    def test_compile_to_real_atomic_claim_and_packet(self):
        candidate = self.boundary.candidate(self.cursor, 'a')
        grant = self._claim(candidate, 'request-a')
        self.assertEqual(grant.lease.task_id, self.rows[0][0])
        self.assertEqual(self.cursor.lease_count, 1)
        packet = next(iter(self.store.packets.values()))
        self.assertEqual(packet.authority.spec_digest, self.rows[0][3]['spec_digest'])
        self.assertEqual(self.store.workflow_context(grant.lease)['graph']['graph_digest'], self.graph['graph_digest'])
        self.assertEqual(self._claim(candidate, 'request-a'), grant)
        self.assertEqual(len(self.store.packets), 1)
        self.assertEqual(self.cursor.lease_count, 1)

    def test_stale_owner_and_graph_refuse_before_lease(self):
        import json
        candidate = self.boundary.candidate(self.cursor, 'a')
        self.route['session_id'] = 'handoff'
        (self.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(self.route))
        with self.assertRaisesRegex(WorkflowRejected, 'owner'):
            self._claim(candidate)
        self.assertEqual(self.cursor.lease_count, 0)

    def test_competing_claims_create_one_lease(self):
        from concurrent.futures import ThreadPoolExecutor
        candidate = self.boundary.candidate(self.cursor, 'a')
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self._claim(candidate), range(2)))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.cursor.lease_count, 1)

    def test_replay_after_cancellation_and_stale_fence_refuse(self):
        from dataclasses import replace
        from getzilla_factory.store import FenceError
        candidate = self.boundary.candidate(self.cursor, 'a')
        grant = self._claim(candidate, 'request-a')
        with self.assertRaises(FenceError):
            self.store.workflow_context(replace(grant.lease, fence=0))
        row = self.rows[0]
        self.rows[0] = (row[0], 'cancelled', row[2], row[3])
        with self.assertRaisesRegex(WorkflowRejected, 'task-cancelled'):
            self._claim(candidate, 'request-a')
        self.assertEqual(self.cursor.lease_count, 1)


class PacketReservationTests(unittest.TestCase):
    def test_only_the_validated_packet_can_select_the_lab_issue(self):
        import sqlite3
        from contextlib import closing, nullcontext
        from unittest.mock import Mock, patch
        from factory.tests.test_contracts import NOW
        from getzilla_factory.models import Actor, RunRole
        from getzilla_factory.packet_scope import PacketBoundary
        from getzilla_factory.service import ClaimRequest
        from getzilla_factory.store import PostgresFactoryStore

        repo = "Dimkox/Getzilla"
        issue = "dimkox/getzilla/issues/857"
        projection = "github_issue_projection"
        actor = Actor("claw-worker", "worker", frozenset({"task:claim"}), frozenset({repo}))
        candidate = WorkflowCandidate("node", "reserved", "a" * 64)
        boundary = PacketBoundary(lambda _: None)
        store = PostgresFactoryStore("fixture")
        cursor = Mock()
        cursor.fetchone.return_value = None

        def selected(profile, work=None, repository=repo):
            request = ClaimRequest(actor.actor_id, RunRole.WRITER, (repository,), 300)
            store.workflow_boundary = profile
            cursor.reset_mock()
            cursor.fetchall.return_value = [(repository,)]
            with (patch.object(store, "_transaction", return_value=nullcontext(cursor)),
                  patch.object(store, "_is_killed", return_value=False),
                  patch.object(boundary, "validate") as validate):
                store.claim(request, actor, NOW, workflow_candidate=work)
                if work is not None and profile is boundary:
                    validate.assert_called_once_with(cursor, work, actor.actor_id, work.factory_task_id)
            (query, params), = [call.args for call in cursor.execute.call_args_list
                                if "FOR UPDATE SKIP LOCKED" in call.args[0]]
            # Run the real eligibility predicate. Adapt only PostgreSQL syntax and external functions.
            sql = (query.replace("=ANY(%s)", "=%s").replace("::uuid", "").replace("%s", "?")
                   .replace("FOR UPDATE SKIP LOCKED", "").replace("factory.semantic_task_claimable", "eligible"))
            return db.execute(sql, (params[0][0], *params[1:])).fetchone()

        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("ATTACH ':memory:' AS factory")
            db.create_function("clock_timestamp", 0, lambda: 1)
            db.create_function("eligible", 6, lambda *_: True)
            db.execute("CREATE TABLE factory.budget_reservations(task_id,released_at)")
            db.execute("CREATE TABLE factory.accepted_intents(intent_id,source_id,source_type,repository_id)")
            db.execute("""CREATE TABLE factory.tasks(task_id,repository_id,packet_digest,deadline_at,
                infrastructure_retries,state,intent_id,accounting_blocked,cost_reserved_micros,tokens_reserved,
                wall_reserved_seconds,intake_actor_kind,intake_actor_id,created_at,source_id,source_type)""")
            for index, (task, source, kind) in enumerate((
                ("reserved", issue, projection), ("native", "workflow:v1:node", "api"),
                ("other", "dimkox/getzilla/issues/858", projection), ("api", issue, "api"),
            )):
                db.execute("INSERT INTO factory.accepted_intents VALUES(?,?,?,?)", (index, source, kind, repo))
                db.execute("""INSERT INTO factory.tasks VALUES(?,?,'digest',2,1,'queued',?,0,0,0,0,
                           'operator','claw-operator',?,?,?)""", (task, repo, index, index, source, kind))
            self.assertEqual(selected(boundary, candidate)[0], "reserved")
            self.assertIsNone(selected(Mock(spec=WorkflowBoundary), candidate))
            for profile in (boundary, None):
                self.assertEqual(selected(profile)[0], "api")
            db.execute("UPDATE factory.tasks SET state='leased' WHERE task_id='other'")
            self.assertEqual(selected(None)[0], "api")
            db.execute("UPDATE factory.tasks SET state='leased' WHERE task_id='api'")
            self.assertIsNone(selected(None))
            db.execute("UPDATE factory.tasks SET repository_id='other/repo' WHERE task_id='reserved'")
            db.execute("UPDATE factory.accepted_intents SET repository_id='other/repo' WHERE intent_id=0")
            self.assertEqual(selected(None, repository="other/repo")[0], "reserved")
        # A change in the locked row must still stop the authorized packet before allocation.
        store.workflow_boundary = boundary
        cursor.reset_mock()
        cursor.fetchall.return_value = [(repo,)]
        cursor.fetchone.return_value = ("reserved", repo, "digest", NOW, 1, "queued")
        with (patch.object(store, "_transaction", return_value=nullcontext(cursor)),
              patch.object(store, "_is_killed", return_value=False),
              patch.object(boundary, "validate", side_effect=[None, WorkflowRejected("stale")]) as validate,
              self.assertRaisesRegex(WorkflowRejected, "stale")):
            store.claim(ClaimRequest(actor.actor_id, RunRole.WRITER, (repo,), 300),
                        actor, NOW, workflow_candidate=candidate)
        self.assertEqual(validate.call_count, 2)
        self.assertIn("FOR UPDATE SKIP LOCKED", cursor.execute.call_args.args[0])


    def test_only_the_exact_packet_boundary_type_may_reserve_the_pin(self):
        import sqlite3
        from contextlib import closing, nullcontext
        from unittest.mock import Mock, patch
        from factory.tests.test_contracts import NOW
        from getzilla_factory.models import Actor, RunRole
        from getzilla_factory.packet_scope import PacketBoundary
        from getzilla_factory.service import ClaimRequest
        from getzilla_factory.store import PostgresFactoryStore

        class Loose(PacketBoundary):
            pass

        repo = "Dimkox/Getzilla"
        issue = "dimkox/getzilla/issues/857"
        actor = Actor("claw-worker", "worker", frozenset({"task:claim"}), frozenset({repo}))
        candidate = WorkflowCandidate("node", "reserved", "a" * 64)
        store = PostgresFactoryStore("fixture")
        cursor = Mock()
        cursor.fetchone.return_value = None
        request = ClaimRequest(actor.actor_id, RunRole.WRITER, (repo,), 300)

        def selected(profile):
            store.workflow_boundary = profile
            cursor.reset_mock()
            cursor.fetchall.return_value = [(repo,)]
            with (patch.object(store, "_transaction", return_value=nullcontext(cursor)),
                  patch.object(store, "_is_killed", return_value=False),
                  patch.object(profile, "validate")):
                store.claim(request, actor, NOW, workflow_candidate=candidate)
            (query, params), = [call.args for call in cursor.execute.call_args_list
                                if "FOR UPDATE SKIP LOCKED" in call.args[0]]
            # Run the real eligibility predicate. Adapt only PostgreSQL syntax and external functions.
            sql = (query.replace("=ANY(%s)", "=%s").replace("::uuid", "").replace("%s", "?")
                   .replace("FOR UPDATE SKIP LOCKED", "").replace("factory.semantic_task_claimable", "eligible"))
            return db.execute(sql, (params[0][0], *params[1:])).fetchone()

        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("ATTACH ':memory:' AS factory")
            db.create_function("clock_timestamp", 0, lambda: 1)
            db.create_function("eligible", 6, lambda *_: True)
            db.execute("CREATE TABLE factory.budget_reservations(task_id,released_at)")
            db.execute("CREATE TABLE factory.accepted_intents(intent_id,source_id,source_type,repository_id)")
            db.execute("""CREATE TABLE factory.tasks(task_id,repository_id,packet_digest,deadline_at,
                infrastructure_retries,state,intent_id,accounting_blocked,cost_reserved_micros,tokens_reserved,
                wall_reserved_seconds,intake_actor_kind,intake_actor_id,created_at,source_id,source_type)""")
            db.execute("INSERT INTO factory.accepted_intents VALUES(?,?,?,?)",
                       (0, issue, "github_issue_projection", repo))
            db.execute("""INSERT INTO factory.tasks VALUES(?,?,'digest',2,1,'queued',?,0,0,0,0,
                       'operator','claw-operator',?,?,?)""",
                       ("reserved", repo, 0, 0, issue, "github_issue_projection"))
            self.assertEqual(selected(PacketBoundary(lambda _: None))[0], "reserved")
            self.assertIsNone(selected(Loose(lambda _: None)))


class WorkflowApiTests(unittest.TestCase):
    def test_ready_exposes_only_candidate_and_claim_rejects_added_done_bits(self):
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from factory.tests.test_api import FakeService
        from factory.tests.test_execution_service import WORKER, selection
        service = FakeService()
        candidate = WorkflowCandidate('a', '00000000-0000-0000-0000-000000000001', 'a' * 64)
        service.workflow_ready = lambda **kwargs: candidate
        service.workflow_intake_bindings = lambda **kwargs: {'workflow_binding_version': 1, 'nodes': []}
        client = TestClient(create_app(service, Authenticator({'fixture-token': WORKER})))
        headers = {'Authorization': 'Bearer fixture-token', 'Idempotency-Key': 'workflow-request',
                   'X-Correlation-ID': 'workflow-request'}
        self.assertEqual(client.post('/v2/workflow/intake-bindings', json={}, headers=headers).status_code, 200)
        self.assertEqual(client.post('/v2/workflow/intake-bindings', json={'permission': 'allow'}, headers=headers).status_code, 422)
        response = client.post('/v2/workflow/ready', json={'node_key': 'a'}, headers=headers)
        self.assertEqual(response.json(), candidate.to_dict())
        payload = dict(selection(), role='writer', repositories=['owner/repository'], lease_seconds=60,
                       workflow_candidate=response.json())
        self.assertEqual(client.post('/v2/execution/claims', json=payload, headers=headers).status_code, 200)
        self.assertEqual(service.calls[-1][1]['workflow_candidate'], candidate)
        payload['workflow_candidate']['done'] = True
        self.assertEqual(client.post('/v2/execution/claims', json=payload, headers=headers).status_code, 422)
        self.assertEqual(client.post('/v2/workflow/ready', json={'accepted': ['a']}, headers=headers).status_code, 422)
