"""Direct passive lease acquisition and durable marker publication."""
import importlib.util
import os
import shutil
from pathlib import Path
import tempfile
import sys
import json
import unittest
from unittest.mock import patch

from tests._support import PROJECT, activate_owned_route
sys.path.insert(0, str(PROJECT / '.getzilla'))
from getzilla import continuity, native_owner, state


def owner(name, pid):
    return {'name': name, 'process': {
        'pid': pid, 'start': str(pid * 10),
        'boot': '12345678-1234-1234-1234-123456789abc', 'namespace': 'pid:[1234]',
    }}



class WorkspaceLeaseTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.workspace_lease'),
                             'workspace lease core is not implemented')
        self.lease = importlib.import_module('getzilla.workspace_lease')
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
        self.lease.acquire(self.root)
        return state.get_agent_state(self.root).get('workspace_lease')

    def canonical(self):
        return state.canonical_route(self.root, self.route['route_id'])

    def test_bootstrap_binds_native_owner_and_canonical_requirement(self):
        lease = self.acquire()
        self.assertIsInstance(lease, dict, 'Direct acquisition must establish the native workspace lease')
        self.assertEqual(lease['owner'], self.a)
        self.assertEqual(lease['workspace'], str(self.root))
        self.assertEqual(lease['route_id'], self.route['route_id'])
        self.assertEqual(lease['logical_task_id'], self.route['logical_task_id'])
        self.assertEqual(lease['epoch'], self.canonical()['authority_epoch'])
        self.assertIn('workspace_lease_required', self.canonical())
        self.assertTrue(lease['heartbeat_at'])
        self.assertEqual(self.canonical()['task'], self.route['task'])
        self.assertEqual(self.canonical()['context'], self.route['context'])

    def test_live_owner_refuses_other_controller_even_with_same_session(self):
        self.acquire()
        before = state.get_agent_state(self.root)
        with self.assertRaisesRegex(ValueError, 'controller-A'):
            self.acquire(self.b, 'transport-A')
        with self.assertRaises(ValueError):
            self.lease.require_owner(self.root, self.canonical())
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

    def test_lease_requirement_cannot_be_removed_from_canonical_route(self):
        self.acquire()
        route = self.canonical()
        changed = continuity._changed(route)
        changed.pop('workspace_lease_required', None)
        with self.assertRaisesRegex(ValueError, 'lease'):
            state._commit_route(self.root, changed, expected=route)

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
        with self.assertRaises(ValueError):
            self.lease.require_owner(self.root, self.canonical())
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
        with self.assertRaises(ValueError):
            self.lease.require_owner(self.root, self.canonical())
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
                    self.lease.load(self.root)
                with self.assertRaises(ValueError):
                    self.acquire()
                self.assertEqual(state.agent_state_path(self.root).read_bytes(), before)
                self.assertEqual(marker.read_text() if marker.exists() else None, raw)
        marker.write_text(valid)
        self.assertEqual(self.lease.selected(self.root, self.lease.load(self.root)), self.canonical())


if __name__ == '__main__':
    unittest.main()
