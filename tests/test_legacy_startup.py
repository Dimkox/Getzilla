"""Supported initial migration uses canonical authority and recoverable publication."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from tests._support import PROJECT, project_copy
sys.path.insert(0, str(PROJECT / '.getzilla'))
from getzilla import continuity, native_owner, session_takeover, state, workspace_lease


class LegacyStartupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-legacy-'))).resolve()
        config = self.root / '.getzilla/config'
        config.mkdir(parents=True)
        shutil.copyfile(PROJECT / '.getzilla/config/policy.json', config / 'policy.json')
        self.enterContext(patch.dict(os.environ, {'GETZILLA_SESSION_ID': 'legacy-owner'}))
        os.environ.pop(native_owner.ENV_NAME, None)
        state.bind_session('legacy-owner')
        self.addCleanup(state.bind_session, None)
        self.route = {'route_id': 'legacy-route', 'session_id': 'legacy-owner',
                      'task': '  Original task\r\nСохранить всё.\n', 'status': 'implementing',
                      'created_at': '2026-01-01T00:00:00+00:00', 'risk': 'low', 'delivery_lane': 'light',
                      'write_agent': 'general_implementer', 'allowed_agents': ['general_implementer', 'repo_explorer']}
        state._commit_route(self.root, self.route, expected=None)

    def canonical(self):
        return state.canonical_route(self.root, self.route['route_id'])

    def start(self, session='legacy-owner'):
        state.bind_session(session)
        session_takeover.acquire(self.root)
        return workspace_lease.load(self.root)

    def authority(self, root=None):
        runtime = (root or self.root) / '.getzilla/runtime'
        names = {'active-route.json', 'active-change.json', 'agent-state.json', 'workspace-lease-required.json'}
        return {path.relative_to(runtime).as_posix(): path.read_bytes() for path in runtime.rglob('*')
                if path.is_file() and (path.name in names or path.relative_to(runtime).parts[0] in
                                      {'routes', 'sessions', 'changes', 'executions'})}

    def store(self, route):
        state.durable_json(self.root, self.root / '.getzilla/runtime/routes/legacy-route.json', route)
        state.durable_json(self.root, state.active_route_path(self.root), route)

    def package(self, route_id='legacy-route'):
        path = self.root / '.getzilla/runtime/changes/legacy-package'
        path.mkdir(parents=True)
        state.durable_json(self.root, path / 'state.json', {
            'schema_version': 1, 'change_id': 'legacy-package', 'route_id': route_id,
            'status': 'implementing', 'history': [{'from': 'approved', 'to': 'implementing'}]})
        (path / 'requirements.md').write_bytes(b'Original package\r\n')
        state.durable_json(self.root, state.active_change_path(self.root), {
            'change_id': 'legacy-package', 'path': path.relative_to(self.root).as_posix()})
        return path

    def refused(self):
        before = self.authority()
        with self.assertRaises((ValueError, OSError)):
            self.start()
        self.assertEqual(self.authority(), before)

    def test_plain_legacy_preserves_large_original_package_and_history_once(self):
        self.route['task'] = '  ' + 'я' * 40000 + '\r\n'
        self.store(self.route)
        identity = continuity.task_identity(self.route)
        package = self.package()
        original = {p.name: p.read_bytes() for p in package.iterdir()}
        user_file = self.root / 'unfinished.txt'
        user_file.write_bytes(b'Uncommitted work\r\n')
        ledger = {'active': {}, 'history': [{'event': 'old-worker'}], 'retired_generations': ['old-generation']}
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        lease = self.start()
        self.assertIsNotNone(lease, 'SessionStart must publish the first workspace lease')
        route = self.canonical()
        self.assertEqual(route['task'].encode('utf-8'), self.route['task'].encode('utf-8'))
        self.assertEqual(route['logical_task_id'], identity)
        self.assertEqual(route['change_id'], 'legacy-package')
        self.assertEqual(route['authority_epoch'], 0)
        self.assertNotIn('handoff', route)
        self.assertIsNone(lease['owner']['process'])
        again = self.start()
        self.assertEqual((again['generation'], again['epoch']), (lease['generation'], lease['epoch']))
        self.assertEqual(self.canonical(), route)
        self.assertEqual({p.name: p.read_bytes() for p in package.iterdir()}, original)
        self.assertEqual(user_file.read_bytes(), b'Uncommitted work\r\n')
        saved = state.get_agent_state(self.root)
        self.assertEqual({key: saved[key] for key in ledger}, ledger)

    def modern_release(self):
        route = continuity.normalize_route(self.root)
        text = 'Pending acceptance — сохранить.'
        raw = text.encode('utf-8')
        context = copy.deepcopy(route['context'])
        context.update(revision=1, legacy_compatible=False, pending_bytes=len(raw), pending=[{
            'id': 'scope-one', 'event_id': 'event-one', 'text': text, 'bytes': len(raw),
            'digest': hashlib.sha256(raw).hexdigest(), 'at': '2026-01-01T00:00:00+00:00'}],
            rejected=continuity._rejection(b'not admitted', 'event-rejected', 'queue-count'))
        updated = continuity._changed(route)
        updated['context'] = context
        state._commit_route(self.root, updated, expected=route)
        session_takeover.release(self.root)
        return self.canonical()

    def test_exact_released_modern_route_preserves_pending_and_rejected_scope(self):
        released = self.modern_release()
        lease = self.start('successor')
        self.assertIsNotNone(lease, 'exact unleased release must bootstrap a plain lease')
        route = self.canonical()
        self.assertEqual(route['context'], released['context'])
        self.assertEqual(route['logical_task_id'], released['logical_task_id'])
        self.assertEqual(route['task'], released['task'])
        self.assertEqual(route['authority_epoch'], released['authority_epoch'] + 1)
        self.assertNotIn('ended_session_binding', route)
        self.assertIsNotNone(state.require_route_owner(self.root))

    def test_unidentified_or_foreign_legacy_owner_never_becomes_the_caller(self):
        state._session_pointer(self.root, 'legacy-owner').unlink()
        for owner in ('foreign', 'manual', None, 'invalid owner'):
            with self.subTest(owner=owner):
                route = {**self.route, 'session_id': owner}
                self.store(route)
                self.refused()
        incoming = {'name': 'new-controller', 'process': {'pid': 200, 'start': '20',
                    'boot': '12345678-1234-1234-1234-123456789abc', 'namespace': 'pid:[1234]'}}
        self.store({**self.route, 'session_id': 'foreign'})
        with patch.object(native_owner, 'observe', return_value=incoming):
            self.refused()

    def test_partial_modern_and_stale_release_are_not_legacy(self):
        modern = continuity.normalize_route(self.root)
        for route in ({key: value for key, value in modern.items() if key != 'authority_epoch'},
                      {**self.route, 'context': continuity.new_context()}):
            with self.subTest(keys=sorted(route)):
                self.store(route)
                self.refused()
        self.store(modern)
        session_takeover.release(self.root)
        released = self.canonical()
        self.store(continuity._changed(released))
        before = self.authority()
        with self.assertRaises(ValueError):
            self.start('successor')
        self.assertEqual(self.authority(), before)

    def test_missing_canonical_or_ambiguous_caller_pointer_is_not_authority(self):
        path = self.root / '.getzilla/runtime/routes/legacy-route.json'
        path.unlink()
        self.refused()
        self.store(self.route)
        state.durable_json(self.root, state._session_pointer(self.root, 'legacy-owner'),
                           {'route_id': 'missing-route', 'session_id': 'legacy-owner'})
        self.refused()

    def test_bad_package_and_invalid_native_claim_preserve_authority(self):
        self.package(route_id='another-route')
        self.refused()
        with patch.dict(os.environ, {native_owner.ENV_NAME: '{}'}):
            self.refused()

    def test_existing_workers_keep_every_old_binding_and_block_migration(self):
        record = {'agent_type': 'repo_explorer', 'route_id': self.route['route_id'],
                  'task_id': continuity.task_identity(self.route), 'generation': 'old-generation',
                  'workspace': str(self.root), 'native_binding': {'unconfirmed': True}}
        for lifecycle in ('running', 'interrupt-requested', 'interrupted'):
            with self.subTest(lifecycle=lifecycle):
                ledger = {'active': {'old-child': {**record, 'lifecycle': lifecycle}}, 'history': []}
                state.durable_json(self.root, state.agent_state_path(self.root), ledger)
                self.refused()
        state.agent_state_path(self.root).write_bytes(b'{broken')
        self.refused()

    def test_execution_blocker_and_missing_required_store_refuse(self):
        with patch('getzilla.execution.reap_block_reason', return_value='execution-cleanup-unconfirmed'):
            self.refused()
        self.store({**self.route, 'execution_store_required': {'version': 1, 'generation': 'a' * 32}})
        self.refused()

    def execution_registry(self, root, status='running', cleanup='not_required', outcome='not_applicable'):
        from getzilla import execution_store
        from tests.test_execution_store import record
        value = execution_store.empty_registry()
        item = record(root)
        item.update(execution_status=status, cleanup_status=cleanup, operation_outcome=outcome,
                    operation_id='fixture-operation' if outcome != 'not_applicable' else None,
                    terminal_reason=None if status == 'running' else 'fixture_terminal', dispatch_claim='consumed')
        value['records'][item['execution_id']] = item
        value['intents'][item['input']['intent_digest']] = item['execution_id']
        execution_store.commit_registry(root, None, value)
        return root / execution_store.REGISTRY_PATH

    def test_foreign_orphan_execution_blocks_selected_legacy_migration(self):
        registry = self.execution_registry(self.root)
        before = registry.read_bytes()
        self.refused()
        self.assertEqual(registry.read_bytes(), before)

    def test_workspace_execution_guard_preserves_task_scope_and_terminal_semantics(self):
        from getzilla import execution
        cases = [('running', 'not_required', 'not_applicable', True),
                 ('orphaned', 'confirmed', 'unknown', True),
                 ('failed', 'unconfirmed', 'not_applicable', True),
                 ('succeeded', 'not_required', 'not_applicable', False),
                 ('succeeded', 'confirmed', 'confirmed_applied', False)]
        for index, (status, cleanup, outcome, blocked) in enumerate(cases):
            with self.subTest(status=status, cleanup=cleanup, outcome=outcome):
                root = self.root / str(index)
                root.mkdir()
                registry = self.execution_registry(root, status, cleanup, outcome)
                before = registry.read_bytes()
                self.assertIsNone(execution.reap_block_reason(root, self.route), '596 remains task-scoped')
                for route in (self.route, None):
                    if blocked:
                        with self.assertRaisesRegex(ValueError, 'execution-cleanup-unconfirmed'):
                            workspace_lease._quiescent(root, route)
                    else:
                        workspace_lease._quiescent(root, route)
                if blocked:
                    with self.assertRaisesRegex(ValueError, 'execution-cleanup-unconfirmed'):
                        session_takeover.acquire(root)
                self.assertEqual(registry.read_bytes(), before)

    def test_unknown_registry_blocks_startup_without_a_selected_route(self):
        root = self.root / 'unknown-registry'
        root.mkdir()
        registry = self.execution_registry(root)
        registry.write_bytes(b'{unavailable')
        with self.assertRaisesRegex(ValueError, 'execution-store-unavailable'):
            session_takeover.acquire(root)
        self.assertEqual(registry.read_bytes(), b'{unavailable')

    def crash(self, stage):
        original = self.canonical()
        if stage == 'pending':
            failure = patch.object(workspace_lease, '_finish', side_effect=OSError('pending interrupted'))
        elif stage == 'marker':
            failure = patch.object(state, '_commit_route', side_effect=OSError('canonical interrupted'))
        elif stage == 'canonical':
            failure = patch.object(state, '_publish_route_projections', side_effect=OSError('projection interrupted'))
        else:
            replace = workspace_lease._replace
            def fail_final(root, expected, lease):
                if lease['pending'] is None:
                    raise OSError('final lease interrupted')
                return replace(root, expected, lease)
            failure = patch.object(workspace_lease, '_replace', side_effect=fail_final)
        with failure, self.assertRaises(OSError):
            self.start()
        pending = workspace_lease.load(self.root)
        self.assertEqual(pending['pending']['before_digest'], continuity.digest(original))
        self.assertEqual(pending['epoch'], 0)
        self.assertNotIn('handoff', pending['pending']['target'])
        if stage in {'pending', 'marker'}:
            self.assertEqual(self.canonical(), original, 'normalization must not publish before the lease')
        self.assertIsNone(state.get_active_route(self.root))
        recovered = self.start()
        self.assertIsNone(recovered['pending'])
        self.assertEqual((recovered['generation'], recovered['epoch']), (pending['generation'], pending['epoch']))
        self.assertEqual(self.canonical()['task'], original['task'])
        self.assertEqual(state.require_route_owner(self.root), self.canonical())

    def test_pending_crash_replays_initial_target(self):
        self.crash('pending')

    def test_marker_crash_replays_initial_target(self):
        self.crash('marker')

    def test_canonical_crash_repairs_projections_once(self):
        self.crash('canonical')

    def test_projection_crash_finalizes_the_same_lease(self):
        self.crash('projections')

    def test_changed_legacy_source_cannot_be_overwritten_on_retry(self):
        with patch.object(workspace_lease, '_finish', side_effect=OSError('interrupted')), self.assertRaises(OSError):
            self.start()
        pending = workspace_lease.load(self.root)
        changed = {**self.route, 'task': 'An independently changed original'}
        self.store(changed)
        with self.assertRaisesRegex(ValueError, 'canonical route changed'):
            self.start()
        self.assertEqual(self.canonical(), changed)
        self.assertEqual(workspace_lease.load(self.root), pending)

    def test_concurrent_plain_successors_consume_one_exact_release(self):
        previous = self.modern_release()
        barrier = Barrier(2)
        def attempt(session):
            state.bind_session(session)
            barrier.wait(timeout=5)
            try:
                session_takeover.acquire(self.root)
                return state.require_route_owner(self.root)['session_id']
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, ('successor-B', 'successor-C')))
        self.assertEqual(sum(value is not None for value in outcomes), 1)
        lease = workspace_lease.load(self.root)
        self.assertIsNotNone(lease)
        self.assertEqual(lease['epoch'], previous['authority_epoch'] + 1)

    def test_real_session_start_adapter_admits_only_the_supported_plain_case(self):
        for case in ('supported', 'foreign', 'missing-session', 'invalid-claim'):
            with self.subTest(case=case), project_copy(source_only_runtime=True) as root:
                route = {**self.route, 'session_id': 'foreign' if case == 'foreign' else 'legacy-owner'}
                state._commit_route(root, route, expected=None)
                before = self.authority(root)
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', GETZILLA_STATE_HOME=str(root / 'updater-state'))
                for key in (native_owner.ENV_NAME, 'CLAUDE_PROJECT_DIR', 'QWEN_PROJECT_DIR', 'GEMINI_PROJECT_DIR'):
                    env.pop(key, None)
                if case == 'invalid-claim':
                    env[native_owner.ENV_NAME] = '{}'
                payload = {'cwd': str(root), 'hook_event_name': 'SessionStart'}
                if case != 'missing-session':
                    payload['session_id'] = 'legacy-owner'
                result = subprocess.run([sys.executable, '-B', str(PROJECT / 'scripts/getzilla_hook.py'),
                                         '--script', '.getzilla/hooks/session_start.py', '--harness', 'codex'],
                                        cwd=root, env=env, input=json.dumps(payload).encode(),
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                output = json.loads(result.stdout)['hookSpecificOutput']['additionalContext']
                if case == 'supported':
                    self.assertNotIn('Workspace takeover refused', output)
                    lease = workspace_lease.load(root)
                    self.assertIsNotNone(lease, output)
                    self.assertEqual(state.canonical_route(root, route['route_id'])['task'], route['task'])
                else:
                    if case != 'missing-session':
                        self.assertIn('Workspace takeover refused', output)
                    self.assertEqual(self.authority(root), before)
