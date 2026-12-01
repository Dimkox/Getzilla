"""Workspace ownership follows a native controller, not its transport sessions."""
import copy
import importlib.util
import os
import shutil
from pathlib import Path
import tempfile
import sys
import subprocess
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir
from functools import partial
from threading import Barrier
from unittest.mock import patch

from tests._support import PROJECT, activate_owned_route
sys.path.insert(0, str(PROJECT / '.getzilla'))
from getzilla import agent_lifecycle, continuity, native_owner, session_takeover, state, workspace_lease


def owner(name, pid):
    return {'name': name, 'process': {
        'pid': pid, 'start': str(pid * 10),
        'boot': '12345678-1234-1234-1234-123456789abc', 'namespace': 'pid:[1234]',
    }}


class WorkspaceLeaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-lease-'))).resolve()
        config = self.root / '.getzilla/config'
        config.mkdir(parents=True)
        shutil.copyfile(PROJECT / '.getzilla/config/policy.json', config / 'policy.json')
        self.enterContext(patch.dict(os.environ, {'GETZILLA_SESSION_ID': 'transport-A'}))
        self.addCleanup(state.bind_session, None)
        state.bind_session('transport-A')
        self.a, self.b = owner('controller-A', 200), owner('controller-B', 300)
        self.observer = self.enterContext(patch.object(native_owner, 'observe', return_value=None))
        self.statuses = {200: 'live', 300: 'live'}
        self.probe = self.enterContext(patch('getzilla.native_process.status',
                                            side_effect=lambda identity: self.statuses.get(identity['pid'], 'unknown')))
        self.route = {
            'route_id': 'lease-route', 'session_id': 'transport-A', 'origin_session_id': 'transport-A',
            'task': 'Preserve the exact original scope.', 'task_context_version': 1,
            'logical_task_id': 'task:lease', 'authority_epoch': 0, 'state_revision': 0,
            'workspace': str(self.root), 'context': continuity.new_context(), 'status': 'implementing',
            'risk': 'low', 'delivery_lane': 'light',
            'write_agent': 'general_implementer', 'allowed_agents': ['general_implementer', 'repo_explorer'],
        }
        activate_owned_route(self.root, self.route)
        self.observer.return_value = self.a

    def acquire(self, native=None, session=None):
        if native is not None:
            self.observer.return_value = native
        if session is not None:
            state.bind_session(session)
        session_takeover.acquire(self.root)
        return state.get_agent_state(self.root).get('workspace_lease')

    def canonical(self):
        return state.canonical_route(self.root, self.route['route_id'])

    def test_bootstrap_binds_native_owner_and_canonical_requirement(self):
        lease = self.acquire()
        self.assertIsInstance(lease, dict, 'SessionStart must establish the native workspace lease')
        self.assertEqual(lease['owner'], self.a)
        self.assertEqual(lease['workspace'], str(self.root))
        self.assertEqual(lease['route_id'], self.route['route_id'])
        self.assertEqual(lease['logical_task_id'], self.route['logical_task_id'])
        self.assertEqual(lease['epoch'], self.canonical()['authority_epoch'])
        self.assertIn('workspace_lease_required', self.canonical())
        self.assertTrue(lease['heartbeat_at'])
        self.assertEqual(self.canonical()['task'], self.route['task'])
        self.assertEqual(self.canonical()['context'], self.route['context'])

    def test_same_controller_rotates_transport_without_changing_authority(self):
        lease = self.acquire()
        before = self.canonical()
        second = self.acquire(session='transport-B')
        self.assertEqual(state.get_active_route(self.root), before)
        self.assertIsInstance(second, dict, 'transport rotation must retain the native lease')
        self.assertEqual(second['epoch'], lease['epoch'])
        self.assertEqual(second['owner'], lease['owner'])
        self.assertEqual(state.current_session(), 'transport-B')
        self.assertEqual(state.require_route_owner(self.root), before)
        self.assertNotIn('Read-only discovery', continuity.render_context(self.root, before))
        self.assertEqual(state.update_route(self.root, status='reviewing')['status'], 'reviewing')

    def test_live_owner_refuses_other_controller_even_with_same_session(self):
        self.acquire()
        before = state.get_agent_state(self.root)
        with self.assertRaisesRegex(ValueError, 'controller-A'):
            self.acquire(self.b, 'transport-A')
        self.assertIsNone(state.get_active_route(self.root))
        self.assertEqual(state.get_agent_state(self.root), before)

    def test_unobserved_owner_refuses_takeover_even_with_old_heartbeat(self):
        self.acquire()
        ledger = state.get_agent_state(self.root)
        self.assertIn('workspace_lease', ledger)
        ledger['workspace_lease']['heartbeat_at'] = '2000-01-01T00:00:00+00:00'
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        for status in ('live', 'unknown'):
            self.statuses[200] = status
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.acquire(self.b, 'transport-B')
        self.assertEqual(state.get_agent_state(self.root), ledger)

    def test_proven_death_adopts_without_session_end_and_increments_epoch(self):
        previous = self.acquire()
        self.statuses[200] = 'absent'
        lease = self.acquire(self.b, 'transport-B')
        self.assertIsInstance(lease, dict, 'native absence must allow automatic adoption')
        self.assertEqual(lease['epoch'], previous['epoch'] + 1)
        self.assertEqual(lease['owner'], self.b)
        self.assertEqual(state.require_route_owner(self.root), self.canonical())
        self.assertEqual(self.canonical()['task'], self.route['task'])
        self.assertEqual(self.canonical()['context'], self.route['context'])
        self.observer.return_value = self.a
        state.bind_session('transport-A')
        with self.assertRaises(ValueError):
            state.require_route_owner(self.root, self.canonical())

    def test_session_end_releases_lease_and_successor_consumes_once(self):
        self.maxDiff = None
        clock = self.enterContext(patch.object(
            workspace_lease, 'now_utc', return_value='2026-11-30T09:34:36+00:00',
        ))
        old = self.acquire()
        session_takeover.release(self.root)
        lease = self.acquire(self.b, 'transport-B')
        self.assertIsInstance(lease, dict, 'release must transfer the native lease')
        self.assertEqual(lease['epoch'], old['epoch'] + 1)
        self.assertEqual(lease['owner'], self.b)
        self.assertEqual(lease['heartbeat_at'], clock.return_value)
        canonical = self.canonical()
        clock.return_value = '2026-11-30T09:34:37+00:00'
        repeated = self.acquire()
        expected = {
            **lease, 'heartbeat_at': clock.return_value,
            'revision': lease['revision'] + 1,
        }
        self.assertEqual(repeated, expected)
        self.assertEqual(self.canonical(), canonical)
        self.assertEqual(self.acquire(), expected)
        self.assertEqual(self.canonical(), canonical)

    def test_delayed_session_end_cannot_release_newer_transport(self):
        self.acquire()
        self.acquire(session='transport-B')
        state.bind_session('transport-A')
        session_takeover.release(self.root)
        with self.assertRaisesRegex(ValueError, 'controller-A'):
            self.acquire(self.b, 'transport-C')

    def test_active_and_unconfirmed_workers_survive_release_and_dead_owner(self):
        self.acquire()
        worker = agent_lifecycle.start_agent(self.root, 'worker-1', 'repo_explorer')
        identity = (self.root, 'worker-1', worker['generation'], worker['route_id'], worker['task_id'])
        for lifecycle in ('running', 'interrupt-requested', 'interrupted'):
            self.observer.return_value = self.a
            state.bind_session('transport-A')
            self.statuses[200] = 'live'
            if lifecycle == 'interrupt-requested':
                worker = agent_lifecycle.update_agent(*identity, 'interrupt-request')
            elif lifecycle == 'interrupted':
                agent_lifecycle.update_agent(*identity, 'interrupt-ack', request_id=worker['interrupt_request']['request_id'])
            before = state.get_agent_state(self.root)
            with self.subTest(lifecycle=lifecycle):
                with self.assertRaises(ValueError):
                    session_takeover.release(self.root)
                self.statuses[200] = 'absent'
                with self.assertRaises(ValueError):
                    self.acquire(self.b, 'transport-B')
                self.assertEqual(state.get_agent_state(self.root), before)

    def test_missing_required_execution_store_blocks_release_and_adoption(self):
        self.acquire()
        route = self.canonical()
        updated = continuity._changed(route)
        updated['execution_store_required'] = {'version': 1, 'generation': 'a' * 32}
        state._commit_route(self.root, updated, expected=route)
        before = state.get_agent_state(self.root)
        with self.assertRaisesRegex(ValueError, 'execution'):
            session_takeover.release(self.root)
        self.statuses[200] = 'absent'
        with self.assertRaisesRegex(ValueError, 'execution'):
            self.acquire(self.b, 'transport-B')
        self.assertEqual(state.get_agent_state(self.root), before)

    def test_absent_or_malformed_ledger_never_restores_session_authority(self):
        self.acquire()
        path = state.agent_state_path(self.root)
        self.assertTrue(path.exists(), 'lease authority needs a durable ledger')
        original = path.read_bytes()
        for raw in (None, b'{', b'{"active":{},"history":[]}'):
            with self.subTest(raw=raw):
                path.unlink(missing_ok=True)
                if raw is not None:
                    path.write_bytes(raw)
                self.assertIsNone(state.get_active_route(self.root))
                with self.assertRaises(ValueError):
                    state.require_route_owner(self.root, self.canonical())
                with self.assertRaises(ValueError):
                    session_takeover.acquire(self.root)
                path.write_bytes(original)

    def test_matching_transport_without_native_proof_cannot_write(self):
        self.acquire()
        self.observer.return_value = None
        self.assertIsNone(state.get_active_route(self.root))
        with self.assertRaises(ValueError):
            state.update_route(self.root, status='reviewing')

    def test_lease_requirement_cannot_be_removed_from_canonical_route(self):
        self.acquire()
        route = self.canonical()
        changed = continuity._changed(route)
        changed.pop('workspace_lease_required', None)
        with self.assertRaisesRegex(ValueError, 'lease'):
            state._commit_route(self.root, changed, expected=route)

    def test_new_task_keeps_workspace_epoch_monotone_and_fences_previous_route(self):
        previous = self.acquire()
        old = self.canonical()
        new = copy.deepcopy(self.route)
        new.update(route_id='second-route', logical_task_id='task:second')
        state.set_active_route(self.root, new)
        lease = state.get_agent_state(self.root).get('workspace_lease')
        self.assertIsInstance(lease, dict, 'a new task must remain inside the workspace lease')
        self.assertGreater(lease['epoch'], previous['epoch'])
        self.assertEqual(state.require_route_owner(self.root)['route_id'], 'second-route')
        with self.assertRaises(ValueError):
            state.require_route_owner(self.root, old)

    def test_concurrent_live_controllers_have_one_winner(self):
        self.acquire()
        session_takeover.release(self.root)
        other = owner('controller-C', 400)
        self.statuses[400] = 'live'
        self.observer.side_effect = lambda root: self.b if state.current_session() == 'B' else other
        barrier = Barrier(2)
        def attempt(session):
            state.bind_session(session)
            barrier.wait(timeout=5)
            try:
                session_takeover.acquire(self.root)
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ('B', 'C')))
        self.assertEqual(results.count(True), 1)

    def _retry_pending(self):
        before = state.get_agent_state(self.root)['workspace_lease']
        self.assertIsNotNone(before['pending'])
        self.assertIsNone(state.get_active_route(self.root))
        self.assertTrue(state.route_authority_present(self.root))
        with self.assertRaises(ValueError):
            state.require_route_owner(self.root, self.canonical())
        self.acquire()
        after = state.get_agent_state(self.root)['workspace_lease']
        self.assertIsNone(after['pending'])
        self.assertEqual(after['epoch'], before['epoch'])
        self.assertEqual(state.require_route_owner(self.root), self.canonical())

    def test_crash_after_pending_recovers_once_without_restoring_old_authority(self):
        with patch.object(state, '_commit_route', side_effect=OSError('publication interrupted')):
            with self.assertRaises(OSError):
                self.acquire()
        self._retry_pending()

    def test_crash_after_canonical_write_repairs_projection_without_rotating_again(self):
        with patch.object(state, '_publish_route_projections', side_effect=OSError('projection interrupted')):
            with self.assertRaises(OSError):
                self.acquire()
        self._retry_pending()

    def test_crash_after_projection_repairs_final_lease_commit(self):
        replace = workspace_lease._replace
        def fail_finalize(root, expected, lease):
            if lease['pending'] is None:
                raise OSError('final lease interrupted')
            return replace(root, expected, lease)
        with patch.object(workspace_lease, '_replace', side_effect=fail_finalize):
            with self.assertRaises(OSError):
                self.acquire()
        self._retry_pending()

    def test_pending_repair_refuses_changed_scope_and_tampered_intent(self):
        with patch.object(state, '_commit_route', side_effect=OSError('publication interrupted')):
            with self.assertRaises(OSError):
                self.acquire()
        path = state.agent_state_path(self.root)
        original = path.read_bytes()
        ledger = state.get_agent_state(self.root)
        ledger['workspace_lease']['pending']['target']['task'] = 'unrelated task'
        state.durable_json(self.root, path, ledger)
        with self.assertRaises(ValueError):
            self.acquire()
        path.write_bytes(original)
        before = self.canonical()
        changed = continuity._changed(before)
        changed['task'] = 'Concurrent scope that must survive.'
        state._commit_route(self.root, changed, expected=before)
        with self.assertRaisesRegex(ValueError, 'canonical route changed'):
            self.acquire()
        self.assertEqual(self.canonical()['task'], changed['task'])

    def _isolate_hook_lib(self):
        missing = object()
        previous = sys.modules.pop('_lib', missing)
        def restore():
            if previous is missing:
                sys.modules.pop('_lib', None)
            else:
                sys.modules['_lib'] = previous
        self.addCleanup(restore)

    def _hook_write(self, worker=None, generation=None, **identity):
        self._isolate_hook_lib()
        self.enterContext(patch.object(sys, 'path', [str(PROJECT / '.getzilla/hooks'), *sys.path]))
        spec = importlib.util.spec_from_file_location('lease_pre_tool', PROJECT / '.getzilla/hooks/pre_tool_use.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        payload = {'cwd': str(self.root), 'session_id': state.current_session(), 'tool_name': 'Write',
                   'tool_input': {'file_path': str(self.root / 'new-file.py'), 'content': 'value = 1'}}
        if worker is not None:
            payload['agent_id'] = worker
        if generation is not None:
            payload['agent_generation'] = generation
        payload.update(identity)
        emitted = []
        with patch.object(module, '_read_tool_payload', return_value=payload), patch.object(module, 'emit', side_effect=emitted.append):
            module.main()
        self.assertEqual(len(emitted), 1)
        self.last_decision = emitted[0]
        return emitted[0]['hookSpecificOutput']['permissionDecision']

    def _epoch_only_fence(self):
        route = self.canonical()
        changed = continuity._changed(route)
        changed['authority_epoch'] += 1
        changed['handoff']['from_epoch'] = route['authority_epoch']
        changed['handoff']['from_revision'] = route['state_revision']
        ledger = state.get_agent_state(self.root)
        ledger['workspace_lease']['epoch'] = changed['authority_epoch']
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        state._commit_route(self.root, changed, expected=route)

    def test_worker_epoch_fences_ordinary_write_without_changing_worker_identity(self):
        self.acquire()
        worker = agent_lifecycle.start_agent(self.root, 'worker-1', 'general_implementer')
        self.assertEqual(self._hook_write('worker-1', worker['generation']), 'allow', self.last_decision)
        self._epoch_only_fence()
        before = state.agent_state_path(self.root).read_bytes()
        self.assertEqual(self._hook_write('worker-1', worker['generation']), 'deny')
        self.assertEqual(state.agent_state_path(self.root).read_bytes(), before)

    def test_worker_tools_require_explicit_generation(self):
        self.acquire()
        agent_lifecycle.start_agent(self.root, 'worker-1', 'general_implementer')
        self.assertEqual(self._hook_write('worker-1'), 'deny')

    def test_child_role_without_identity_never_becomes_root(self):
        self.acquire()
        agent_lifecycle.start_agent(self.root, 'worker-1', 'general_implementer')
        self._epoch_only_fence()
        before = state.agent_state_path(self.root).read_bytes()
        for key in ('agent_type', 'agentType', 'subagent_type', 'subagentType'):
            with self.subTest(key=key):
                self.assertEqual(self._hook_write(**{key: 'general_implementer'}), 'deny')
                self.assertEqual(state.agent_state_path(self.root).read_bytes(), before)

    def test_worker_epoch_fences_heartbeat_ack_resume_and_terminal_report(self):
        self.acquire()
        operations = []
        for action in ('heartbeat', 'interrupt-ack', 'resume', 'report'):
            name = 'worker-' + action
            worker = agent_lifecycle.start_agent(self.root, name, 'repo_explorer')
            identity = (self.root, name, worker['generation'], worker['route_id'], worker['task_id'])
            arguments = {}
            if action in {'interrupt-ack', 'resume'}:
                requested = agent_lifecycle.update_agent(*identity, 'interrupt-request')
                arguments = {'request_id': requested['interrupt_request']['request_id']}
                if action == 'resume':
                    agent_lifecycle.update_agent(*identity, 'interrupt-ack', **arguments)
                    arguments = {}
            if action == 'report':
                self.assertTrue(agent_lifecycle.stop_agent(self.root, name, 'repo_explorer',
                                                           generation=worker['generation'], final=True))
                operation = partial(agent_lifecycle.record_terminal_report, *identity, result='completed')
            else:
                operation = partial(agent_lifecycle.update_agent, *identity, action, **arguments)
            # Prove each operation is valid, then restore that exact fixture so
            # the epoch is the only changed precondition in the refusal check.
            before = state.get_agent_state(self.root)
            operation()
            state.durable_json(self.root, state.agent_state_path(self.root), before)
            operations.append((action, operation))
        self._epoch_only_fence()
        before = state.agent_state_path(self.root).read_bytes()
        for action, operation in operations:
            with self.subTest(action=action), self.assertRaises(ValueError):
                operation()
        self.assertEqual(state.agent_state_path(self.root).read_bytes(), before)

    def test_execution_survives_transport_rotation_and_records_real_transport(self):
        from getzilla import execution
        from tests.execution_contract_support import CountingBackend
        self.acquire()
        caller = execution.trusted_caller(self.root)
        execution.provision(self.root, caller)
        backend = CountingBackend()
        request = execution.SubmitRequest(intent_key='one', arguments={}, hard_timeout_seconds=30)
        view = execution.submit(self.root, caller, request, backend=backend)
        self.acquire(session='transport-B')
        renewed = execution.trusted_caller(self.root, execution_id=view['execution_id'])
        self.assertEqual(renewed.session_id, 'transport-B')
        self.assertEqual(execution.get(self.root, renewed, view['execution_id'])['execution_id'], view['execution_id'])
        self.assertEqual(execution.get(self.root, caller, view['execution_id'])['execution_id'], view['execution_id'])
        self.assertEqual(execution.restore(self.root)['unavailable'], 0)
        repeated = execution.submit(self.root, execution.trusted_caller(self.root), request, backend=backend)
        self.assertEqual(repeated['execution_id'], view['execution_id'])
        self.assertEqual(repeated['deadline'], view['deadline'])
        self.assertEqual(repeated['owner']['session_id'], 'transport-A')
        from getzilla.execution_store import load_registry
        self.assertEqual(len(load_registry(self.root)['records']), 1)
        self.assertEqual(backend.calls, 1)

    def test_missing_ledger_cannot_reactivate_a_prior_unleased_route(self):
        old = copy.deepcopy(self.route)
        self.observer.return_value = None
        state.bind_session('transport-B')
        other = copy.deepcopy(self.route)
        other.update(route_id='second-route', logical_task_id='task:second',
                     session_id='transport-B', origin_session_id='transport-B')
        state.set_active_route(self.root, other)
        self.acquire(self.b)
        state.agent_state_path(self.root).unlink()
        state.bind_session('transport-A')
        self.observer.return_value = None
        before = state.canonical_route(self.root, old['route_id'])
        self.assertIsNone(state.get_active_route(self.root))
        with self.assertRaises(ValueError):
            state.require_route_owner(self.root, old)
        with self.assertRaises(ValueError):
            state.update_route(self.root, status='ready')
        self.assertEqual(state.canonical_route(self.root, old['route_id']), before)
        self.assertFalse(state.agent_state_path(self.root).exists())

    def test_marker_failure_before_publication_keeps_pending_lease_fenced_and_recoverable(self):
        marker = self.root / '.getzilla/runtime/workspace-lease-required.json'
        before = self.canonical()
        write = state.durable_json

        def fail_marker(root, path, value, **kwargs):
            if path == marker:
                raise OSError('marker publication interrupted')
            return write(root, path, value, **kwargs)

        with patch.object(state, 'durable_json', side_effect=fail_marker), self.assertRaises(OSError):
            self.acquire()
        pending = state.get_agent_state(self.root)['workspace_lease']
        self.assertIsNotNone(pending['pending'])
        self.assertFalse(marker.exists())
        self.assertEqual(self.canonical(), before)
        self.assertIsNone(state.get_active_route(self.root))
        self.acquire()
        self.assertEqual(json.loads(marker.read_text()), {'version': 1, 'generation': pending['generation']})
        self.assertEqual(self.canonical()['authority_epoch'], pending['epoch'])
        self.assertIsNone(state.get_agent_state(self.root)['workspace_lease']['pending'])

    def test_marker_survives_crash_before_canonical_publication_without_replacement(self):
        marker = self.root / '.getzilla/runtime/workspace-lease-required.json'
        with patch.object(state, '_commit_route', side_effect=OSError('route publication interrupted')):
            with self.assertRaises(OSError):
                self.acquire()
        self.assertTrue(marker.is_file())
        original = marker.read_bytes()
        pending = state.get_agent_state(self.root)['workspace_lease']
        self.assertIsNone(state.get_active_route(self.root))
        self.acquire()
        self.assertEqual(marker.read_bytes(), original)
        self.assertEqual(self.canonical()['authority_epoch'], pending['epoch'])

    def test_missing_malformed_or_replaced_marker_never_restores_authority(self):
        lease = self.acquire()
        marker = self.root / '.getzilla/runtime/workspace-lease-required.json'
        valid = json.dumps({'version': 1, 'generation': lease['generation']})
        invalid = [None, '{broken', json.dumps({'version': True, 'generation': lease['generation']}),
                   json.dumps({'version': 1, 'generation': 'f' * 32}), valid[:-1] + ',"version":1}',
                   valid + ' ' * 4096]
        for raw in invalid:
            with self.subTest(raw=raw):
                if raw is None:
                    marker.unlink(missing_ok=True)
                else:
                    marker.write_text(raw)
                before = state.agent_state_path(self.root).read_bytes()
                with self.assertRaises(ValueError):
                    workspace_lease.load(self.root)
                with self.assertRaises(ValueError):
                    self.acquire()
                self.assertEqual(state.agent_state_path(self.root).read_bytes(), before)
                self.assertEqual(marker.read_text() if marker.exists() else None, raw)
        marker.write_text(valid)
        self.assertEqual(state.require_route_owner(self.root), self.canonical())

    @unittest.skipUnless(os.name == 'posix', 'native private initialization is POSIX-only')
    def test_initial_owner_can_initialize_normal_modes_without_admitting_private_reads(self):
        from getzilla.observation_privacy import initial_owner
        from getzilla.trace_storage import native_root
        self.observer.return_value = None
        self.route['route_id'] = '123456789abc'
        activate_owned_route(self.root, self.route)
        for leased in (False, True):
            if leased:
                self.acquire()
            else:
                self.observer.return_value = None
            runtime = self.root / '.getzilla/runtime'
            runtime.chmod(0o755)
            with self.subTest(leased=leased), chdir(self.root), native_root(self.root) as anchor:
                self.assertEqual(initial_owner(self.root, anchor), self.canonical())
                with self.assertRaises(ValueError):
                    state.require_route_owner(self.root, anchor=anchor)
            self.observer.return_value = self.a

    def test_worker_execution_never_refreshes_generation_from_agent_name(self):
        from getzilla import execution
        self.acquire()
        worker = agent_lifecycle.start_agent(self.root, 'worker-1', 'repo_explorer')
        with self.assertRaises(execution.ExecutionError):
            execution.trusted_caller(self.root, agent_id='worker-1')
        caller = execution.trusted_caller(self.root, agent_id='worker-1', agent_generation=worker['generation'])
        identity = (self.root, 'worker-1', worker['generation'], worker['route_id'], worker['task_id'])
        requested = agent_lifecycle.update_agent(*identity, 'interrupt-request')
        agent_lifecycle.update_agent(*identity, 'interrupt-ack', request_id=requested['interrupt_request']['request_id'])
        agent_lifecycle.update_agent(*identity, 'resume')
        with self.assertRaises(execution.ExecutionError):
            execution.trusted_caller(self.root, agent_id='worker-1', agent_generation=worker['generation'])
        with self.assertRaises(execution.ExecutionError):
            execution._caller(self.root, caller)

    def test_transport_rotation_preserves_existing_exact_grant_but_adoption_revokes_it(self):
        for command in (['git', 'init', '-b', 'lease-test'], ['git', 'add', '.getzilla/config/policy.json'],
                        ['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                         'commit', '-m', 'Fixture source']):
            subprocess.run(command, cwd=self.root, check=True, capture_output=True)
        self.acquire()
        grant = state.add_approval(self.root, 'protected-path', 'Fixture delegated exact file',
                                   actions=['protected-path-write'], resources=['AGENTS.md'],
                                   source='explicit-user-consent')
        self.assertTrue(state.has_valid_approval(self.root, 'protected-path',
                                                action='protected-path-write', resource='AGENTS.md'))
        self.acquire(session='transport-B')
        self.assertTrue(state.has_valid_approval(self.root, 'protected-path',
                                                action='protected-path-write', resource='AGENTS.md'))
        self.assertEqual(grant['session_id'], 'transport-A')
        self.assertEqual(state.current_session(), 'transport-B')
        self.statuses[200] = 'absent'
        self.acquire(self.b, 'transport-C')
        self.assertFalse(state.has_valid_approval(self.root, 'protected-path',
                                                 action='protected-path-write', resource='AGENTS.md'))

    def test_supervisor_environment_keeps_only_explicit_native_owner_claim(self):
        from getzilla import supervised_execution
        self.acquire()
        claim = json.dumps({'version': 1, 'workspace': str(self.root), **self.a})
        with patch.dict(os.environ, {native_owner.ENV_NAME: claim, 'UNRELATED_SECRET': 'not-for-child'}):
            environment = supervised_execution._environment('transport-B')
        self.assertEqual(environment.get(native_owner.ENV_NAME), claim)
        self.assertNotIn('UNRELATED_SECRET', environment)

    def test_circuit_breaker_does_not_reset_on_transport_rotation(self):
        self.acquire()
        self._isolate_hook_lib()
        self.enterContext(patch.object(sys, 'path', [str(PROJECT / '.getzilla/hooks'), *sys.path]))
        spec = importlib.util.spec_from_file_location('lease_breaker_hook', PROJECT / '.getzilla/hooks/pre_tool_use.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        payload = {'cwd': str(self.root), 'session_id': 'transport-A', 'tool_name': 'Write',
                   'tool_input': {'file_path': str(self.root / 'AGENTS.md'), 'content': 'blocked'}}
        emitted = []
        with patch.object(module, '_read_tool_payload', return_value=payload), patch.object(module, 'emit', side_effect=emitted.append):
            module.main()
            self.acquire(session='transport-B')
            payload['session_id'] = 'transport-B'
            module.main()
        self.assertIn('exact tool invocation was denied again', emitted[-1]['reason'])

    def _plain_start(self, session):
        self.observer.return_value = None
        state.bind_session(session)
        session_takeover.acquire(self.root)
        return state.get_agent_state(self.root)['workspace_lease']

    def test_plain_codex_without_launcher_acquires_released_native_lease_and_writes(self):
        previous = self.acquire()
        session_takeover.release(self.root)
        lease = self._plain_start('plain-B')
        self.assertEqual(lease['epoch'], previous['epoch'] + 1)
        self.assertIsNone(lease['owner']['process'], 'an absent native claim cannot invent a PID')
        self.assertEqual(state.require_route_owner(self.root), self.canonical())
        self.assertEqual(self._hook_write(), 'allow', self.last_decision)
        session_takeover.release(self.root)
        successor = self._plain_start('plain-C')
        self.assertEqual(successor['epoch'], lease['epoch'] + 1)
        self.assertEqual(self._hook_write(), 'allow', self.last_decision)

    def test_plain_codex_without_launcher_acquires_proven_dead_native_owner(self):
        previous = self.acquire()
        self.statuses[200] = 'absent'
        lease = self._plain_start('plain-B')
        self.assertEqual(lease['epoch'], previous['epoch'] + 1)
        self.assertEqual(self._hook_write(), 'allow', self.last_decision)

    def test_plain_codex_does_not_steal_live_or_unknown_native_owner(self):
        self.acquire()
        before = state.agent_state_path(self.root).read_bytes()
        for status in ('live', 'unknown'):
            self.statuses[200] = status
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, 'controller-A'):
                self._plain_start('plain-B')
        self.assertEqual(state.agent_state_path(self.root).read_bytes(), before)

    def test_unobserved_plain_owner_needs_release_not_timeout_death(self):
        self.acquire()
        session_takeover.release(self.root)
        lease = self._plain_start('plain-B')
        ledger = state.get_agent_state(self.root)
        ledger['workspace_lease']['heartbeat_at'] = '2000-01-01T00:00:00+00:00'
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        with self.assertRaisesRegex(ValueError, lease['owner']['name']):
            self._plain_start('plain-C')
        with self.assertRaises(ValueError):
            self.acquire(self.b, 'transport-C')
        self.observer.return_value = None
        state.bind_session('plain-B')
        self.assertEqual(self._hook_write(), 'allow', self.last_decision)

    def test_epoch_only_fences_execution_callbacks_without_changing_worker_generation(self):
        from getzilla import execution, execution_store
        from tests.execution_contract_support import CountingBackend
        self.acquire()
        execution.provision(self.root, execution.trusted_caller(self.root))
        worker = agent_lifecycle.start_agent(self.root, 'worker-1', 'repo_explorer')
        caller = execution.trusted_caller(self.root, agent_id='worker-1', agent_generation=worker['generation'])
        backend = CountingBackend(complete=False)
        request = execution.SubmitRequest(intent_key='epoch-callback', arguments={}, hard_timeout_seconds=30)
        view = execution.submit(self.root, caller, request, backend=backend)
        admission = backend.admissions[0]
        self._epoch_only_fence()
        before = (self.root / execution_store.REGISTRY_PATH).read_bytes()
        with self.assertRaises(execution.ExecutionError):
            execution.trusted_caller(self.root, agent_id='worker-1', agent_generation=worker['generation'])
        with self.assertRaises(execution.ExecutionError):
            execution.get(self.root, caller, view['execution_id'])
        with self.assertRaises(execution.ExecutionError):
            execution.record_event(self.root, admission.token, view['execution_id'], view['revision'],
                                   admission.execution_generation, 'stale-result',
                                   {'execution_status': 'succeeded', 'terminal_reason': 'exit_zero'})
        self.assertEqual((self.root / execution_store.REGISTRY_PATH).read_bytes(), before)
        self.assertEqual(backend.calls, 1)

    def test_epoch_change_before_adapter_has_zero_dispatch_calls(self):
        from getzilla import execution
        from tests.execution_contract_support import CountingBackend
        self.acquire()
        caller = execution.trusted_caller(self.root)
        execution.provision(self.root, caller)
        backend = CountingBackend()
        request = execution.SubmitRequest(intent_key='before-adapter', arguments={}, hard_timeout_seconds=30)
        original = execution._dispatch_ready
        def fence(root, record, registry=None):
            self._epoch_only_fence()
            return original(root, record, registry)
        with patch.object(execution, '_dispatch_ready', side_effect=fence):
            with self.assertRaises(execution.ExecutionError):
                execution.submit(self.root, caller, request, backend=backend)
        self.assertEqual(backend.calls, 0)

    def test_epoch_change_inside_adapter_fences_consumption_before_work(self):
        from getzilla import execution, execution_store
        from tests.execution_contract_support import CountingBackend
        self.acquire()
        caller = execution.trusted_caller(self.root)
        execution.provision(self.root, caller)
        test = self
        class FenceBeforeConsume(CountingBackend):
            def dispatch(inner, root, admission, request):
                test._epoch_only_fence()
                path = root / execution_store.REGISTRY_PATH
                before = path.read_bytes()
                try:
                    return super().dispatch(root, admission, request)
                finally:
                    test.assertEqual(path.read_bytes(), before)
        backend = FenceBeforeConsume()
        request = execution.SubmitRequest(intent_key='inside-adapter', arguments={}, hard_timeout_seconds=30)
        execution.submit(self.root, caller, request, backend=backend)
        self.assertEqual(backend.calls, 0)


if __name__ == '__main__':
    unittest.main()
