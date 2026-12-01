"""Native instance observations are required before stale worker recovery."""
from __future__ import annotations

from contextlib import ExitStack
import copy
from datetime import datetime, timedelta, timezone
import importlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))


class NativeProcessTests(unittest.TestCase):
    def setUp(self):
        self.native = importlib.import_module('getzilla.native_process')
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.files = {
            '/proc/self/stat': self.stat(100, '10'),
            '/proc/200/stat': self.stat(200, '20'),
            '/proc/sys/kernel/random/boot_id': '12345678-1234-1234-1234-123456789abc',
        }
        self.stack.enter_context(patch.object(self.native.sys, 'platform', 'linux'))
        self.stack.enter_context(patch.object(self.native.os, 'getpid', return_value=100))
        self.namespace = self.stack.enter_context(
            patch.object(self.native.os, 'readlink', return_value='pid:[1234]'))
        self.exists = self.stack.enter_context(
            patch.object(self.native.os, 'kill', side_effect=ProcessLookupError()))
        self.stack.enter_context(patch.object(self.native, '_read', side_effect=self.read))

    @staticmethod
    def stat(pid, start):
        return f'{pid} (native worker) ' + ' '.join(['S'] + ['0'] * 18 + [start])

    def read(self, path):
        value = self.files.get(str(path), FileNotFoundError())
        if isinstance(value, Exception):
            raise value
        return value

    def test_same_domain_absence_and_pid_reuse_are_distinct_from_liveness(self):
        identity = self.native.capture(200)
        self.assertEqual(self.native.status(identity), 'live')
        self.files['/proc/200/stat'] = self.stat(200, '21')
        self.assertEqual(self.native.status(identity), 'absent')
        del self.files['/proc/200/stat']
        self.assertEqual(self.native.status(identity), 'absent')
        with self.assertRaises(ValueError):
            self.native.capture(200)

    def test_unknown_observations_never_prove_death(self):
        identity = self.native.capture(200)
        for value in (PermissionError(), OSError(), 'malformed', self.stat(201, '20')):
            with self.subTest(value=type(value).__name__):
                self.files['/proc/200/stat'] = value
                self.assertEqual(self.native.status(identity), 'unknown')
        self.files['/proc/200/stat'] = self.stat(200, '20')
        self.namespace.return_value = 'pid:[9999]'
        self.assertEqual(self.native.status(identity), 'unknown')
        self.namespace.return_value = 'pid:[1234]'
        self.files['/proc/sys/kernel/random/boot_id'] = '87654321-1234-1234-1234-123456789abc'
        self.assertEqual(self.native.status(identity), 'unknown')
        self.files['/proc/sys/kernel/random/boot_id'] = identity['boot']
        self.files['/proc/self/stat'] = self.stat(999, '10')
        self.assertEqual(self.native.status(identity), 'unknown')

    def test_malformed_or_unsupported_identity_fails_closed(self):
        identity = self.native.capture(200)
        for value in ({}, None, {**identity, 'pid': True}, {**identity, 'pid': '../self'},
                      {**identity, 'start': ''}, {**identity, 'extra': 'unknown'}):
            with self.subTest(value=value):
                self.assertEqual(self.native.status(value), 'unknown')
        with patch.object(self.native.sys, 'platform', 'win32'):
            self.assertEqual(self.native.status(identity), 'unknown')
            with self.assertRaises(ValueError):
                self.native.capture(200)

    def test_hidden_or_inaccessible_live_pid_cannot_be_mistaken_for_absent(self):
        identity = self.native.capture(200)
        del self.files['/proc/200/stat']
        for failure in (None, PermissionError(), OSError()):
            with self.subTest(failure=type(failure).__name__):
                self.exists.side_effect = failure
                self.assertEqual(self.native.status(identity), 'unknown')
                self.exists.assert_called_with(200, 0)
        self.exists.side_effect = ProcessLookupError()
        self.assertEqual(self.native.status(identity), 'absent')


class AgentRecoveryTests(unittest.TestCase):
    def setUp(self):
        from getzilla import agent_lifecycle, state
        from tests._support import activate_owned_route
        self.recovery = importlib.import_module('getzilla.agent_recovery')
        self.lifecycle, self.state = agent_lifecycle, state
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-recovery-')))
        self.enterContext(patch.dict(os.environ, {'GETZILLA_SESSION_ID': 'owner-A'}))
        self.addCleanup(state.bind_session, None)
        activate_owned_route(self.root, {
            'route_id': 'recovery-route', 'session_id': 'owner-A',
            'risk': 'low', 'delivery_lane': 'light',
            'write_agent': 'general_implementer', 'allowed_agents': ['general_implementer', 'repo_explorer'],
        })
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.worker = agent_lifecycle.start_agent(self.root, 'worker-1', 'general_implementer', now=self.now)
        self.identity = (self.root, 'worker-1', self.worker['generation'],
                         self.worker['route_id'], self.worker['task_id'])
        self.capture = self.enterContext(patch('getzilla.native_process.capture', side_effect=lambda pid: {
            'pid': pid, 'start': str(pid), 'boot': '12345678-1234-1234-1234-123456789abc',
            'namespace': 'pid:[1234]',
        }))
        self.probe = self.enterContext(patch('getzilla.native_process.status', return_value='live'))

    def bind(self, **values):
        return self.recovery.bind_native(*self.identity, owner_pid=200, worker_pid=300,
                                        observation_id='controller-observation-1', now=self.now, **values)

    def test_controller_binding_is_exact_owned_and_immutable(self):
        bound = self.bind()
        self.assertEqual(bound['native_binding']['session_id'], 'owner-A')
        self.assertEqual(bound['native_binding']['generation'], self.worker['generation'])
        before = self.state.get_agent_state(self.root)
        self.assertEqual(self.bind(), bound)
        self.assertEqual(self.state.get_agent_state(self.root), before)
        with self.assertRaises(ValueError):
            self.recovery.bind_native(*self.identity, owner_pid=201, worker_pid=300,
                                      observation_id='different-observation', now=self.now)
        self.state.bind_session('successor-B')
        with self.assertRaises(ValueError):
            self.bind()
        self.assertEqual(self.state.get_agent_state(self.root), before)

    def test_binding_rejects_missing_native_proof_and_cli_process(self):
        before = self.state.get_agent_state(self.root)
        self.capture.side_effect = ValueError('native process absent')
        with self.assertRaises(ValueError):
            self.bind()
        self.assertEqual(self.state.get_agent_state(self.root), before)
        self.capture.side_effect = None
        with self.assertRaises(ValueError):
            self.recovery.bind_native(*self.identity, owner_pid=os.getpid(), worker_pid=300,
                                      observation_id='hook-is-not-owner', now=self.now)
        self.assertEqual(self.state.get_agent_state(self.root), before)

    def test_bind_native_cli_uses_the_owned_generation(self):
        cli = runpy.run_path(str(ROOT / 'scripts/getzilla_agent.py'))
        args = cli['parser']().parse_args([
            'bind-native', '--agent-id', 'worker-1', '--generation', self.worker['generation'],
            '--route-id', self.worker['route_id'], '--task-id', self.worker['task_id'],
            '--owner-pid', '200', '--worker-pid', '300', '--observation-id', 'controller-observation-1',
        ])
        with patch.object(self.lifecycle, '_now', return_value=self.now):
            result = cli['run'](args, self.root)
        self.assertEqual(result['native_binding']['owner']['pid'], 200)
        self.assertEqual(result['native_binding']['worker']['pid'], 300)

    def reap(self, seconds=541):
        return self.recovery.reap(*self.identity, now=self.now + timedelta(seconds=seconds))

    def test_stale_dead_instance_unblocks_handoff_and_fences_delayed_events(self):
        from getzilla import continuity
        self.bind()
        route = self.state.get_active_route(self.root)
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        values = dict(continue_route=route['route_id'], expected_epoch=route['authority_epoch'],
                      expected_revision=route['state_revision'], request_id='dead-owner-recovery')
        with self.assertRaisesRegex(ValueError, 'worker prevents task handoff'):
            continuity.submit(self.root, '', 'successor-B', **values)
        abandoned = self.reap()
        self.assertEqual(abandoned['lifecycle'], 'abandoned')
        self.assertEqual(abandoned['abandoned_generation'], self.worker['generation'])
        self.assertNotEqual(abandoned['generation'], self.worker['generation'])
        self.assertEqual(abandoned['generation_number'], self.worker['generation_number'] + 1)
        self.assertEqual(self.state.canonical_route(self.root, route['route_id']), route)
        ledger = self.state.get_agent_state(self.root)
        self.assertEqual(ledger['active'], {})
        self.assertEqual(ledger['history'][-1]['event'], 'abandoned')
        continued = continuity.submit(self.root, '', 'successor-B', **values)
        self.assertEqual(continued['authority_epoch'], route['authority_epoch'] + 1)
        self.assertEqual(continued['session_id'], 'successor-B')
        # The generation fence must survive the bounded diagnostic history.
        ledger['history'] = []
        self.state.durable_json(self.root, self.state.agent_state_path(self.root), ledger)
        with self.assertRaisesRegex(ValueError, 'generation-fenced'):
            self.lifecycle.start_agent(self.root, 'worker-1', 'repo_explorer', generation=self.worker['generation'])
        self.lifecycle.start_agent(self.root, 'worker-1', 'repo_explorer')
        replacement = self.state.get_agent_state(self.root)
        with self.assertRaises(ValueError):
            self.reap()
        with self.assertRaises(ValueError):
            self.lifecycle.update_agent(*self.identity, 'heartbeat')
        self.state.bind_session('owner-A')
        with self.assertRaises(ValueError):
            self.lifecycle.update_agent(*self.identity, 'heartbeat')
        self.assertEqual(self.state.get_agent_state(self.root), replacement)

    def test_live_fresh_unknown_and_unbound_records_are_never_reaped(self):
        self.bind()
        original = self.state.get_agent_state(self.root)
        self.state.bind_session('successor-B')
        cases = [('owner-live', 'live', 'absent', 541, {}),
                 ('worker-live', 'absent', 'live', 541, {}),
                 ('owner-unknown', 'unknown', 'absent', 541, {}),
                 ('worker-unknown', 'absent', 'unknown', 541, {}),
                 ('fresh', 'absent', 'absent', 60, {}),
                 ('lease-boundary', 'absent', 'absent', 540, {}),
                 ('future', 'absent', 'absent', 541, {'last_heartbeat_at': '2030-01-02T00:00:00+00:00'}),
                 ('missing-time', 'absent', 'absent', 541, {'last_heartbeat_at': None}),
                 ('malformed-time', 'absent', 'absent', 541, {'last_heartbeat_at': 'unknown'}),
                 ('unbound', 'absent', 'absent', 541, {'native_binding': None}),
                 ('missing-generation-number', 'absent', 'absent', 541, {'generation_number': None}),
                 ('boolean-generation-number', 'absent', 'absent', 541, {'generation_number': True}),
                 ('wrong-epoch', 'absent', 'absent', 541, {'authority_epoch': 1})]
        for name, owner, worker, seconds, changes in cases:
            with self.subTest(name=name):
                ledger = copy.deepcopy(original)
                ledger['active']['worker-1'].update(changes)
                self.state.durable_json(self.root, self.state.agent_state_path(self.root), ledger)
                self.probe.side_effect = lambda identity: owner if identity['pid'] == 200 else worker
                with self.assertRaises(ValueError):
                    self.reap(seconds)
                self.assertEqual(self.state.get_agent_state(self.root), ledger)

    def test_known_uncertain_executions_and_missing_required_store_block_reap(self):
        from getzilla import execution, execution_store as store
        from tests.execution_contract_support import CountingBackend
        caller = execution.trusted_caller(self.root)
        execution.provision(self.root, caller)
        result = execution.submit(self.root, caller, execution.SubmitRequest('reap-test', {}, 60),
                                  backend=CountingBackend())
        execution.stop(self.root, caller)
        saved = store.load_registry(self.root)
        self.bind()
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        before = self.state.get_agent_state(self.root)
        for status, cleanup, outcome in (('running', 'pending', 'not_applicable'),
                                         ('orphaned', 'unconfirmed', 'unknown'),
                                         ('succeeded', 'unconfirmed', 'confirmed_applied'),
                                         ('failed', 'failed', 'confirmed_not_applied'),
                                         ('cancelled', 'pending', 'not_applicable'),
                                         ('failed', 'confirmed', 'unknown')):
            with self.subTest(status=status, cleanup=cleanup, outcome=outcome):
                registry = copy.deepcopy(saved)
                registry['records'][result['execution_id']].update(
                    execution_status=status, cleanup_status=cleanup, operation_outcome=outcome)
                self.state.durable_json(self.root, self.root / store.REGISTRY_PATH, registry)
                store.load_registry(self.root)
                with self.assertRaisesRegex(ValueError, 'execution-cleanup-unconfirmed'):
                    self.reap()
                self.assertEqual(self.state.get_agent_state(self.root), before)
                self.assertEqual(store.load_registry(self.root), registry)
        for raw in (None, b'{'):
            with self.subTest(store=raw):
                path = self.root / store.REGISTRY_PATH
                if raw is None:
                    path.unlink()
                else:
                    self.state.durable_bytes(self.root, path, raw)
                with self.assertRaisesRegex(ValueError, 'execution-store-unavailable'):
                    self.reap()
                self.assertEqual(self.state.get_agent_state(self.root), before)
        self.state.durable_json(self.root, self.root / store.REGISTRY_PATH, saved)
        self.reap()
        self.assertEqual(store.load_registry(self.root), saved)

    def test_failed_ledger_publication_keeps_the_original_reservation(self):
        self.bind()
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        before = self.state.get_agent_state(self.root)
        with patch.object(self.state, 'durable_json', side_effect=OSError('fixture publication failure')):
            with self.assertRaises(OSError):
                self.reap()
        self.assertEqual(self.state.get_agent_state(self.root), before)

    def test_watchdog_distinguishes_abandoned_candidates_from_terminal_abandonment(self):
        self.bind()
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        observed = self.lifecycle.watchdog(self.root, now=self.now + timedelta(seconds=541))
        self.assertEqual(observed['agents'][0]['classification'], 'abandoned-candidate')
        self.assertTrue(observed['agents'][0]['recovery']['eligible'])
        self.assertIn('worker-1', self.state.get_agent_state(self.root)['active'])
        self.reap()
        observed = self.lifecycle.watchdog(self.root, now=self.now + timedelta(seconds=542))
        self.assertEqual(observed['agents'], [])
        self.assertEqual(observed['terminal'][0]['classification'], 'terminal-abandoned')

    def test_reap_cli_preserves_the_successor_identity(self):
        self.bind()
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        cli = runpy.run_path(str(ROOT / 'scripts/getzilla_agent.py'))
        argv = ['getzilla_agent.py', '--root', str(self.root),
                'reap', '--agent-id', 'worker-1', '--generation', self.worker['generation'],
                '--route-id', self.worker['route_id'], '--task-id', self.worker['task_id'],
                '--heartbeat-seconds', '180']
        output = io.StringIO()
        with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', output), \
                patch.object(self.lifecycle, '_now', return_value=self.now + timedelta(seconds=541)), \
                patch('getzilla.sprint_lifecycle.flush_after_scope', side_effect=AssertionError('foreign publication')):
            self.assertEqual(cli['main'](), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result['lifecycle'], 'abandoned')
        self.assertEqual(self.state.current_session(), 'successor-B')
        self.assertIsNone(self.state.get_active_route(self.root))

    def test_lost_publication_ack_keeps_the_durable_generation_fence(self):
        self.bind()
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        save = self.state.durable_json
        def lost_ack(*args):
            save(*args)
            raise OSError('fixture lost acknowledgement')
        with patch.object(self.state, 'durable_json', side_effect=lost_ack):
            with self.assertRaises(OSError):
                self.reap()
        after = self.state.get_agent_state(self.root)
        self.assertEqual(after['active'], {})
        self.assertIn(self.worker['generation'], after['retired_generations'])
        with self.assertRaises(ValueError):
            self.reap()
        self.assertEqual(self.state.get_agent_state(self.root), after)

    def test_heartbeat_after_diagnostic_snapshot_prevents_reap(self):
        self.bind()
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        diagnostic = self.lifecycle.watchdog(self.root, now=self.now + timedelta(seconds=541))
        self.assertTrue(diagnostic['agents'][0]['recovery']['eligible'])
        self.state.bind_session('owner-A')
        self.lifecycle.update_agent(*self.identity, 'heartbeat', now=self.now + timedelta(seconds=540))
        before = self.state.get_agent_state(self.root)
        self.state.bind_session('successor-B')
        with self.assertRaisesRegex(ValueError, 'heartbeat-lease-current'):
            self.reap()
        self.assertEqual(self.state.get_agent_state(self.root), before)

    def test_resume_requires_new_native_binding_and_rejects_old_reap(self):
        self.bind()
        requested = self.lifecycle.update_agent(*self.identity, 'interrupt-request', now=self.now)
        self.lifecycle.update_agent(*self.identity, 'interrupt-ack', now=self.now,
                                    request_id=requested['interrupt_request']['request_id'])
        resumed = self.lifecycle.update_agent(*self.identity, 'resume', now=self.now)
        before = self.state.get_agent_state(self.root)
        self.probe.return_value = 'absent'
        self.state.bind_session('successor-B')
        with self.assertRaisesRegex(ValueError, 'stale-or-mismatched-instance'):
            self.reap()
        with self.assertRaisesRegex(ValueError, 'native-binding-unavailable'):
            self.recovery.reap(self.root, 'worker-1', resumed['generation'], resumed['route_id'],
                               resumed['task_id'], now=self.now + timedelta(seconds=541))
        self.assertEqual(self.state.get_agent_state(self.root), before)


@unittest.skipUnless(sys.platform == 'linux', 'Linux native process observation')
class NativeProcessIntegrationTests(unittest.TestCase):
    def test_real_bound_instances_without_session_end_require_both_deaths_before_handoff(self):
        from getzilla import agent_lifecycle, agent_recovery, continuity, state
        from tests._support import activate_owned_route
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-native-reap-')))
        self.enterContext(patch.dict(os.environ, {'GETZILLA_SESSION_ID': 'native-owner-A'}))
        self.addCleanup(state.bind_session, None)
        activate_owned_route(root, {'route_id': 'native-route', 'session_id': 'native-owner-A',
                                   'risk': 'low', 'delivery_lane': 'light',
                                   'write_agent': 'general_implementer', 'allowed_agents': ['general_implementer']})
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        record = agent_lifecycle.start_agent(root, 'native-worker', 'general_implementer', now=now)
        identity = (root, 'native-worker', record['generation'], record['route_id'], record['task_id'])
        processes = []
        try:
            for _ in range(2):
                processes.append(subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.buffer.read()'],
                                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                                   stderr=subprocess.DEVNULL))
            agent_recovery.bind_native(*identity, owner_pid=processes[0].pid, worker_pid=processes[1].pid,
                                       observation_id='owned-native-process-fixture', now=now)
            route = state.get_active_route(root)
            state.bind_session('native-successor-B')
            for index, process in enumerate(processes):
                process.stdin.close()
                process.wait(timeout=5)
                if index == 0:
                    with self.assertRaisesRegex(ValueError, 'worker-live'):
                        agent_recovery.reap(*identity, now=now + timedelta(seconds=541))
            continued_args = dict(continue_route=route['route_id'], expected_epoch=route['authority_epoch'],
                                  expected_revision=route['state_revision'], request_id='native-recovery')
            with self.assertRaisesRegex(ValueError, 'worker prevents task handoff'):
                continuity.submit(root, '', 'native-successor-B', **continued_args)
            agent_recovery.reap(*identity, now=now + timedelta(seconds=541))
            continued = continuity.submit(root, '', 'native-successor-B', **continued_args)
            self.assertEqual(continued['authority_epoch'], route['authority_epoch'] + 1)
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()

    def test_actual_owned_child_changes_from_live_to_absent(self):
        from getzilla import native_process
        with subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.buffer.read()'],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                identity = native_process.capture(process.pid)
                self.assertEqual(native_process.status(identity), 'live')
                process.stdin.close()
                process.wait(timeout=5)
                self.assertEqual(native_process.status(identity), 'absent')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
