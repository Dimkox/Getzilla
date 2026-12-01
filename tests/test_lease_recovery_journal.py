"""Recovery proof is durable while publication remains explicitly unavailable."""
import copy
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib
import json
import unittest
from unittest.mock import patch

from tests import test_workspace_lease as fixtures
from getzilla import agent_lifecycle, agent_recovery, continuity, state, workspace_lease


class RecoveryJournalTests(unittest.TestCase):
    def setUp(self):
        fixtures.WorkspaceLeaseTests.setUp(self)
        self.prior = fixtures.WorkspaceLeaseTests.acquire(self)
        self.before = state.canonical_route(self.root, self.route['route_id'])
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        with patch('getzilla.native_process.capture', side_effect=lambda pid: fixtures.owner('fixture', pid)['process']):
            for index in range(2):
                identifier, pid = f'worker-{index}', 400 + index
                self.statuses[pid] = 'live'
                record = agent_lifecycle.start_agent(self.root, identifier, 'repo_explorer', now=self.now)
                agent_recovery.bind_native(self.root, identifier, record['generation'], record['route_id'],
                                           record['task_id'], owner_pid=200, worker_pid=pid,
                                           observation_id=f'observation-{index}', now=self.now)
        self.workers = copy.deepcopy(state.get_agent_state(self.root)['active'])
        self.statuses.update({200: 'absent', 400: 'absent', 401: 'absent'})
        self.observer.return_value = self.b
        state.bind_session('transport-B')
        self.enterContext(patch.object(agent_lifecycle, '_now', return_value=self.now + timedelta(seconds=541)))

    def intent(self):
        with patch.object(workspace_lease, '_replace'), patch.object(workspace_lease, '_finish', side_effect=lambda _, value: value):
            value = workspace_lease._publish(self.root, self.prior, self.b, self.before, self.before)
        recovery = {'version': 1, 'predecessor': copy.deepcopy(self.prior),
                    'before': copy.deepcopy(self.before), 'workers': copy.deepcopy(self.workers)}
        recovery['digest'] = continuity.digest(recovery)
        value['pending']['recovery'] = recovery
        return value

    def write(self, intent=None):
        with state.task_transition(self.root):
            workspace_lease._replace(self.root, self.prior, intent or self.intent())

    def snapshot(self):
        paths = [state.agent_state_path(self.root), state._runtime(self.root) / 'routes' / f"{self.route['route_id']}.json",
                 state._runtime(self.root) / 'active-route.json', state._session_pointer(self.root, 'transport-A')]
        return {str(path): path.read_bytes() for path in paths}

    def refused(self, reason, operation):
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, reason):
            operation()
        self.assertEqual(self.snapshot(), before)

    def test_valid_envelope_and_ordinary_pending_are_accepted(self):
        intent = self.intent()
        workspace_lease._validate(self.root, intent)
        del intent['pending']['recovery']
        workspace_lease._validate(self.root, intent)

    def test_prepare_preserves_original_records_and_long_task_without_publication(self):
        recovery = importlib.import_module('getzilla.lease_recovery')
        self.before['task'] = '🧭' * 20_000
        state.durable_json(self.root, state._runtime(self.root) / 'routes' / f"{self.route['route_id']}.json", self.before)
        original, ledger = self.snapshot(), state.get_agent_state(self.root)
        with patch.object(agent_recovery, 'reap', side_effect=AssertionError('inert preparation cannot reap')):
            intent = recovery.prepare(self.root, self.prior, self.before, self.workers)
        after = state.get_agent_state(self.root)
        self.assertEqual(workspace_lease.load(self.root), intent)
        self.assertEqual({k: v for k, v in after.items() if k != workspace_lease.KEY},
                         {k: v for k, v in ledger.items() if k != workspace_lease.KEY})
        self.assertEqual(intent['pending']['recovery']['predecessor'], self.prior)
        self.assertEqual(intent['pending']['recovery']['workers'], self.workers)
        self.assertEqual(intent['pending']['target']['task'], self.before['task'])
        self.assertEqual(intent['pending']['target']['context'], self.before['context'])
        for path, raw in original.items():
            if path != str(state.agent_state_path(self.root)):
                self.assertEqual(self.snapshot()[path], raw)
        self.refused('recovery', lambda: state._commit_route(self.root, intent['pending']['target'],
                                                            expected=self.before, lease_publication=True))

    def test_finish_cannot_publish_or_clear_recovery(self):
        intent = self.intent()
        ledger = state.get_agent_state(self.root)
        ledger[workspace_lease.KEY] = intent
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        with patch.object(workspace_lease, 'load', return_value=intent), \
                patch.object(state, '_commit_route', wraps=state._commit_route) as publication:
            self.refused('recovery', lambda: workspace_lease._finish(self.root, intent))
            publication.assert_not_called()

    def test_direct_publication_guard_is_independently_closed(self):
        intent = self.intent()
        with patch.object(workspace_lease, 'load', return_value=intent):
            self.refused('recovery', lambda: workspace_lease.validate_publication(
                self.root, intent['pending']['target'], self.before))

    def test_schema_rejects_rehashed_tampering_and_unsupported_proof(self):
        cases = [('unknown', lambda r: r.update(extra=True)), ('boolean-version', lambda r: r.update(version=True)),
                 ('plain', lambda r: r['predecessor']['owner'].update(process=None)),
                 ('missing-lease', lambda r: r.update(predecessor=None)),
                 ('nested-pending', lambda r: r['predecessor'].update(pending={})),
                 ('before-mismatch', lambda r: r['before'].update(task='different')),
                 ('foreign-worker', lambda r: r['workers']['worker-0'].update(task_id='task:foreign')),
                 ('missing-binding', lambda r: r['workers']['worker-0'].pop('native_binding')),
                 ('owner-mismatch', lambda r: r['workers']['worker-0']['native_binding'].update(owner=self.b['process'])),
                 ('wrong-number', lambda r: r['workers']['worker-0'].update(generation_number=True)),
                 ('wrong-heartbeat', lambda r: r['workers']['worker-0'].update(last_heartbeat_at=42)),
                 ('reversed-times', lambda r: r['workers']['worker-0'].update(started_at='2031-01-01T00:00:00Z')),
                 ('duplicate-token', lambda r: r['workers'].update({'worker-1': copy.deepcopy(r['workers']['worker-0'])})),
                 ('empty-workers', lambda r: r.update(workers={})), ('wrong-workers-type', lambda r: r.update(workers=[]))]
        for label, mutate in cases:
            with self.subTest(label=label):
                intent = self.intent()
                proof = intent['pending']['recovery']
                mutate(proof)
                proof['digest'] = continuity.digest({k: v for k, v in proof.items() if k != 'digest'})
                with self.assertRaisesRegex(ValueError, 'recovery'):
                    workspace_lease._validate(self.root, intent)
                self.refused('recovery', lambda: self.write(intent))
        intent = self.intent()
        intent['pending']['recovery']['digest'] = '0' * 64
        self.refused('recovery', lambda: self.write(intent))

    def test_target_cannot_change_original_context_or_skip_an_epoch(self):
        for key, value in [('epoch', self.prior['epoch'] + 2), ('revision', self.prior['revision'] + 2)]:
            with self.subTest(key=key):
                intent = self.intent()
                intent[key] = value
                if key == 'epoch':
                    intent['pending']['target']['authority_epoch'] = value
                    intent['pending']['target']['handoff']['from_epoch'] = value - 1
                    intent['pending']['target_digest'] = continuity.digest(intent['pending']['target'])
                self.refused('recovery', lambda: self.write(intent))
        intent = self.intent()
        intent['pending']['target']['task'] = 'replacement scope'
        intent['pending']['target_digest'] = continuity.digest(intent['pending']['target'])
        self.refused('recovery', lambda: self.write(intent))

    def test_current_or_unknown_native_proof_and_fresh_heartbeat_refuse(self):
        for pid, status in [(200, 'live'), (200, 'unknown'), (400, 'live'), (401, 'unknown')]:
            with self.subTest(pid=pid, status=status):
                self.statuses[pid] = status
                self.refused('live|unconfirmed|absent', self.write)
                self.statuses[pid] = 'absent'
        with patch.object(agent_lifecycle, '_now', return_value=self.now + timedelta(seconds=540)):
            self.refused('heartbeat-lease-current', self.write)

    def test_foreign_unknown_execution_cleanup_is_not_ignored(self):
        from tests.test_legacy_startup import LegacyStartupTests
        registry = LegacyStartupTests.execution_registry(self, self.root, 'failed', 'unconfirmed')
        before = registry.read_bytes()
        self.refused('execution-cleanup-unconfirmed', self.write)
        self.assertEqual(registry.read_bytes(), before)

    def test_locked_heartbeat_generation_or_foreign_worker_race_is_not_overwritten(self):
        original = state.get_agent_state(self.root)
        real_lock = agent_lifecycle._locked
        for field, value in [('last_heartbeat_at', (self.now + timedelta(seconds=541)).isoformat()),
                             ('generation', 'replacement-generation'), ('extra', 'changed')]:
            with self.subTest(field=field):
                state.durable_json(self.root, state.agent_state_path(self.root), original)
                changed = copy.deepcopy(original)
                changed['active']['worker-0'][field] = value

                @contextmanager
                def raced(root):
                    with real_lock(root):
                        state.durable_json(root, state.agent_state_path(root), changed)
                        yield

                with patch.object(agent_lifecycle, '_locked', raced):
                    with self.assertRaisesRegex(ValueError, 'workers changed'):
                        self.write()
                self.assertEqual(state.get_agent_state(self.root), changed)
                self.assertEqual(state.canonical_route(self.root, self.route['route_id']), self.before)

    def test_stale_lease_or_canonical_snapshot_refuses(self):
        for target in ('lease', 'canonical'):
            with self.subTest(target=target):
                if target == 'lease':
                    ledger = state.get_agent_state(self.root)
                    ledger[workspace_lease.KEY]['revision'] += 1
                    state.durable_json(self.root, state.agent_state_path(self.root), ledger)
                else:
                    route = copy.deepcopy(self.before)
                    route['state_revision'] += 1
                    state.durable_json(self.root, state._runtime(self.root) / 'routes' / f"{route['route_id']}.json", route)
                    ledger[workspace_lease.KEY] = self.prior
                    state.durable_json(self.root, state.agent_state_path(self.root), ledger)
                self.refused('changed', self.write)

    def test_missing_required_marker_does_not_turn_a_corrupt_predecessor_into_intent(self):
        (state._runtime(self.root) / workspace_lease.REQUIRED_FILE).unlink()
        self.refused('required workspace lease', self.write)

    def test_token_capacity_counts_all_originals_and_preserves_fences(self):
        ledger = state.get_agent_state(self.root)
        for count in (1023, 1022):
            ledger['retired_generations'] = [f'retired-{index}' for index in range(count)]
            state.durable_json(self.root, state.agent_state_path(self.root), ledger)
            if count == 1023:
                self.refused('capacity', self.write)
            else:
                self.write()
                self.assertEqual(state.get_agent_state(self.root)['retired_generations'], ledger['retired_generations'])

    def test_fenced_or_invalid_retired_tokens_refuse(self):
        ledger = state.get_agent_state(self.root)
        token = self.workers['worker-0']['generation']
        for retired in ([token], ['duplicate', 'duplicate'], 'invalid'):
            ledger['retired_generations'] = retired
            state.durable_json(self.root, state.agent_state_path(self.root), ledger)
            self.refused('generation-fence', self.write)

    def test_complete_utf8_ledger_bound_includes_existing_history(self):
        ledger = state.get_agent_state(self.root)
        ledger['history'].append({'fixture': ''})
        raw = (json.dumps(ledger, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')
        ledger['history'][-1]['fixture'] = '🧭' * ((1_048_576 - len(raw) - 64) // 4)
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        self.assertLess(len(state.agent_state_path(self.root).read_bytes()), 1_048_576)
        with patch.object(state, 'durable_json', wraps=state.durable_json) as writer:
            self.refused('size|capacity', self.write)
            writer.assert_not_called()

    def test_prewrite_failure_and_lost_ack_preserve_proof_without_effects(self):
        original, real_write = self.snapshot(), state.durable_json
        with patch.object(state, 'durable_json', side_effect=OSError('before replace')):
            with self.assertRaisesRegex(OSError, 'before replace'):
                self.write()
        self.assertEqual(self.snapshot(), original)
        intent = self.intent()

        def lost_ack(root, path, value):
            real_write(root, path, value)
            raise OSError('lost durable acknowledgment')

        with patch.object(state, 'durable_json', side_effect=lost_ack):
            with self.assertRaisesRegex(OSError, 'lost durable'):
                self.write(intent)
        self.assertEqual(workspace_lease.load(self.root), intent)
        self.assertEqual(state.get_agent_state(self.root)['active'], self.workers)
        self.assertEqual(state.canonical_route(self.root, self.route['route_id']), self.before)
        self.refused('changed|immutable', lambda: self.write(intent))

    def test_persisted_recovery_cannot_be_dropped_or_replaced(self):
        intent = self.intent()
        self.write(intent)
        for pending in (None, {k: v for k, v in intent['pending'].items() if k != 'recovery'}):
            changed = copy.deepcopy(intent)
            changed['pending'] = pending
            self.refused('immutable|recovery', lambda: workspace_lease._replace(self.root, intent, changed))

    def test_normal_startup_does_not_automatically_prepare_recovery(self):
        self.refused('worker', lambda: workspace_lease.acquire(self.root))
        self.assertIsNone(workspace_lease.load(self.root)['pending'])
