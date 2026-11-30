"""Replay preserves original proof and linearizes completion with store writers."""
import copy
from contextlib import contextmanager
from datetime import timedelta
import json
import threading
import unittest
from unittest.mock import patch

from tests import test_lease_recovery_journal as journal
from tests import test_legacy_startup as legacy
from getzilla import agent_lifecycle, agent_recovery, continuity, execution_store, lease_recovery, state, workspace_lease


class ReplayTests(unittest.TestCase):
    snapshot = journal.RecoveryJournalTests.snapshot
    refused = journal.RecoveryJournalTests.refused

    def setUp(self):
        journal.RecoveryJournalTests.setUp(self)
        self.lease = lease_recovery.prepare(self.root, self.prior, self.before, self.workers)
        self.target = self.lease['pending']['target']
        self.path = state._runtime(self.root) / 'routes' / f"{self.route['route_id']}.json"
        self.original = state.get_agent_state(self.root)

    def reap(self, identifier, **kwargs):
        record = self.workers[identifier]
        return agent_recovery.reap(self.root, identifier, record['generation'], record['route_id'], record['task_id'], **kwargs)

    def ready(self):
        for identifier in self.workers:
            self.reap(identifier)
        return state.get_agent_state(self.root)

    def restore(self, ledger, *, target=False):
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        state.durable_json(self.root, self.path, self.target if target else self.before)

    def replay(self):
        return lease_recovery.replay(self.root, self.lease)

    def assert_complete(self):
        saved = state.get_agent_state(self.root)
        self.assertIsNone(saved['workspace_lease']['pending'])
        self.assertEqual(saved['active'], {})
        self.assertEqual(set(saved['retired_generations']), {r['generation'] for r in self.workers.values()})
        self.assertEqual(state.canonical_route(self.root, self.route['route_id']), self.target)

    def test_ready_finish_and_direct_publication_do_not_reap(self):
        ready = self.ready()
        for direct in (False, True):
            with self.subTest(direct=direct):
                self.restore(ready)
                with patch.object(agent_recovery, 'reap', side_effect=AssertionError('readiness cannot reap')):
                    if direct:
                        state._commit_route(self.root, self.target, expected=self.before, lease_publication=True)
                    else:
                        workspace_lease._finish(self.root, self.lease)
                self.assert_complete()

    def test_missing_original_marker_refuses_ready_checks_without_repair(self):
        ready = self.ready()
        marker = state._runtime(self.root) / workspace_lease.REQUIRED_FILE
        for target in (False, True):
            for operation in (lambda: workspace_lease.validate_publication(self.root, self.target, self.before),
                              lambda: state._commit_route(self.root, self.target, expected=self.before, lease_publication=True),
                              lambda: workspace_lease._finish(self.root, self.lease), self.replay):
                with self.subTest(target=target, operation=operation):
                    self.restore(ready, target=target)
                    marker.unlink(missing_ok=True)
                    self.refused('marker', operation)
                    self.assertFalse(marker.exists())

    def test_two_originals_converge_without_changing_proof_or_generations(self):
        with patch.object(agent_recovery, 'reap', wraps=agent_recovery.reap) as reaper:
            self.replay()
        self.assertEqual(reaper.call_count, 2)
        for call in reaper.call_args_list:
            self.assertEqual(call.kwargs['expected_record'], self.workers[call.args[1]])
            self.assertEqual(call.kwargs['expected_lease'], self.lease)
            self.assertIs(call.kwargs['workspace_wide'], True)
        self.assert_complete()

    def test_lost_ack_after_each_reap_keeps_originals_and_does_not_repeat_effect(self):
        original = agent_recovery.reap
        for cut in (1, 2):
            with self.subTest(cut=cut):
                self.restore(self.original)
                calls = []
                def lost(*args, **kwargs):
                    result = original(*args, **kwargs)
                    calls.append(args[1])
                    if len(calls) == cut:
                        raise OSError('lost reap acknowledgment')
                    return result
                with patch.object(agent_recovery, 'reap', side_effect=lost):
                    with self.assertRaisesRegex(OSError, 'lost reap'):
                        self.replay()
                saved = state.get_agent_state(self.root)
                self.assertEqual(saved['workspace_lease'], self.lease)
                self.assertEqual(len(saved['retired_generations']), cut)
                self.assertEqual(state.canonical_route(self.root, self.route['route_id']), self.before)
                with patch.object(agent_recovery, 'reap', wraps=original) as reaper:
                    self.replay()
                self.assertEqual(reaper.call_count, 2 - cut)
                self.assert_complete()

    def test_publication_and_clear_crashes_keep_the_same_target(self):
        ready, writer = self.ready(), state.durable_json
        for phase in ('before-canonical', 'after-canonical', 'projection', 'before-clear', 'after-clear'):
            with self.subTest(phase=phase):
                self.restore(ready)
                def fail(root, path, value, **kwargs):
                    canonical = path == self.path
                    clear = path == state.agent_state_path(root) and value['workspace_lease']['pending'] is None
                    if phase == 'before-canonical' and canonical or phase == 'before-clear' and clear:
                        raise OSError(phase)
                    if phase == 'projection' and path == state.active_route_path(root):
                        raise OSError(phase)
                    writer(root, path, value, **kwargs)
                    if phase == 'after-canonical' and canonical or phase == 'after-clear' and clear:
                        raise OSError(phase)
                with patch.object(state, 'durable_json', side_effect=fail):
                    with self.assertRaises(OSError):
                        workspace_lease._finish(self.root, self.lease)
                saved = state.get_agent_state(self.root)
                if phase == 'after-clear':
                    self.assert_complete()
                    self.refused('changed', self.replay)
                else:
                    self.assertEqual(saved['workspace_lease'], self.lease)
                    with patch.object(agent_recovery, 'reap', side_effect=AssertionError('no old epoch reap')):
                        self.replay()
                    self.assert_complete()

    def test_history_is_not_completion_and_replacements_are_not_originals(self):
        ready = self.ready()
        ready['history'] = []
        self.restore(ready)
        self.replay()
        self.assert_complete()
        for kind in ('missing-fence', 'duplicate-fence', 'replacement', 'extra'):
            with self.subTest(kind=kind):
                changed = copy.deepcopy(ready)
                if kind == 'missing-fence':
                    changed['retired_generations'].pop()
                elif kind == 'duplicate-fence':
                    changed['retired_generations'].append(changed['retired_generations'][0])
                else:
                    record = copy.deepcopy(self.workers['worker-0'])
                    record['generation'] = 'replacement-generation'
                    changed['active']['worker-0' if kind == 'replacement' else 'extra'] = record
                self.restore(changed)
                self.refused('recovery|generation-fence', self.replay)

    def test_exact_record_and_lease_cas_are_inside_reap_lock(self):
        lock = agent_lifecycle._locked
        for field in ('heartbeat', 'generation', 'pending'):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.original)
                if field == 'pending':
                    changed['workspace_lease']['heartbeat_at'] = '2030-01-01T00:00:01Z'
                else:
                    changed['active']['worker-0']['last_heartbeat_at' if field == 'heartbeat' else 'generation'] = (
                        '2030-01-01T00:00:00.500000Z' if field == 'heartbeat' else 'replacement-generation')
                self.restore(self.original)
                @contextmanager
                def race(root):
                    with lock(root):
                        state.durable_json(root, state.agent_state_path(root), changed)
                        yield
                with patch.object(agent_lifecycle, '_locked', race):
                    with self.assertRaisesRegex(ValueError, 'changed|mismatched'):
                        self.reap('worker-0', expected_record=self.workers['worker-0'], expected_lease=self.lease)
                self.assertEqual(state.get_agent_state(self.root), changed)

    def test_ready_native_and_time_observations_are_rechecked_in_both_phases(self):
        ready = self.ready()
        for target in (False, True):
            for pid, status in ((200, 'live'), (200, 'unknown'), (400, 'live'), (401, 'unknown')):
                with self.subTest(target=target, pid=pid, status=status):
                    self.restore(ready, target=target)
                    self.statuses[pid] = status
                    self.refused('recovery|unconfirmed', lambda: workspace_lease._finish(self.root, self.lease))
                    self.statuses[pid] = 'absent'
            with patch.object(agent_lifecycle, '_now', return_value=self.now + timedelta(seconds=540)):
                self.refused('heartbeat', lambda: workspace_lease._finish(self.root, self.lease))

    def test_fully_ready_holder_admission_cannot_be_bypassed(self):
        ready = self.ready()
        for target in (False, True):
            for kind in ('live', 'unknown', 'plain', 'missing'):
                with self.subTest(target=target, kind=kind):
                    current = copy.deepcopy(ready)
                    if kind == 'plain':
                        current['workspace_lease']['owner']['process'] = None
                    self.restore(current, target=target)
                    lease = current['workspace_lease']
                    self.observer.return_value = None
                    state.bind_session(None if kind == 'missing' else 'foreign-caller')
                    self.statuses[300] = 'unknown' if kind == 'unknown' else 'live'
                    for operation in (lambda: workspace_lease.validate_publication(self.root, self.target, self.before),
                                      lambda: workspace_lease._finish(self.root, lease),
                                      lambda: state._commit_route(self.root, self.target, expected=self.before, lease_publication=True)):
                        self.refused('correlation|owned by|holder', operation)
        state.bind_session('foreign-caller')
        self.statuses[300] = 'absent'
        for target in (False, True):
            self.restore(ready, target=target)
            workspace_lease._finish(self.root, self.lease)
            self.assert_complete()
        self.assertEqual(self.target['session_id'], 'transport-B')

    def test_package_mismatch_and_unsafe_pointer_refuse_before_effects(self):
        ready = self.ready()
        change = '20300101-foreign'
        relative = '.getzilla/runtime/changes/' + change
        pointer = state.active_change_path(self.root)
        for target in (False, True):
            for kind in ('draft', 'released', 'corrupt', 'symlink'):
                with self.subTest(target=target, kind=kind):
                    self.restore(ready, target=target)
                    pointer.unlink(missing_ok=True)
                    package = self.root / relative / 'state.json'
                    state.durable_json(self.root, package, {'schema_version': 1, 'change_id': change,
                        'route_id': self.route['route_id'], 'status': 'draft' if kind == 'draft' else 'released', 'history': []})
                    if kind == 'symlink':
                        try:
                            pointer.symlink_to(package)
                        except OSError as error:
                            self.skipTest('symlink fixture unavailable: ' + str(error))
                    elif kind == 'corrupt':
                        pointer.write_bytes(b'{')
                    else:
                        state.durable_json(self.root, pointer, {'change_id': change, 'path': relative})
                    raw, original = pointer.read_bytes(), self.snapshot()
                    with self.assertRaises(ValueError):
                        if target:
                            workspace_lease._finish(self.root, self.lease)
                        else:
                            state._commit_route(self.root, self.target, expected=self.before, lease_publication=True)
                    self.assertEqual(self.snapshot(), original)
                    self.assertEqual(pointer.read_bytes(), raw)

    def test_foreign_execution_blocks_reap_but_596_default_remains_task_scoped(self):
        legacy.LegacyStartupTests.execution_registry(self, self.root)
        self.refused('execution-cleanup', self.replay)
        self.refused('execution-cleanup', lambda: self.reap('worker-0', workspace_wide=True))
        self.reap('worker-0')
        self.assertEqual(len(state.get_agent_state(self.root)['retired_generations']), 1)

    def test_target_repair_rechecks_unknown_and_unavailable_execution_store(self):
        ready = self.ready()
        registry = legacy.LegacyStartupTests.execution_registry(self, self.root, 'failed', 'unconfirmed')
        for target in (False, True):
            self.restore(ready, target=target)
            self.refused('execution-cleanup', lambda: workspace_lease._finish(self.root, self.lease))
        registry.write_bytes(b'{')
        self.refused('execution-store', lambda: workspace_lease._finish(self.root, self.lease))

    def test_reap_growth_and_token_capacity_fail_before_writing(self):
        for kind in ('bytes', 'tokens'):
            with self.subTest(kind=kind):
                ledger = copy.deepcopy(self.original)
                if kind == 'tokens':
                    ledger['retired_generations'] = [f'old-{n}' for n in range(1024)]
                else:
                    ledger['history'].append({'padding': ''})
                    raw = (json.dumps(ledger, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
                    ledger['history'][-1]['padding'] = '🧭' * ((1_048_576 - len(raw) - 20) // 4)
                self.restore(ledger)
                self.refused('size|capacity', lambda: self.reap('worker-0'))

    def test_missing_required_store_blocks_both_ready_phases(self):
        ready = self.ready()
        pending = ready['workspace_lease']['pending']
        before, target = pending['recovery']['before'], pending['target']
        for route in (before, target):
            route['execution_store_required'] = {'version': 1, 'generation': 'a' * 32}
        pending['before_digest'], pending['target_digest'] = continuity.digest(before), continuity.digest(target)
        proof = pending['recovery']
        proof['digest'] = continuity.digest({k: v for k, v in proof.items() if k != 'digest'})
        for canonical in (before, target):
            state.durable_json(self.root, state.agent_state_path(self.root), ready)
            state.durable_json(self.root, self.path, canonical)
            self.refused('execution-store', lambda: workspace_lease._finish(self.root, ready['workspace_lease']))

    def test_store_only_commit_after_precheck_is_seen_inside_guard(self):
        self.ready()
        trigger, done = threading.Event(), threading.Event()
        lock, errors = state.runtime_lock, []
        def commit():
            try:
                if not trigger.wait(2):
                    raise AssertionError('publication guard not entered')
                legacy.LegacyStartupTests.execution_registry(self, self.root)
            except BaseException as error:
                errors.append(error)
            finally:
                done.set()
        worker = threading.Thread(target=commit)
        @contextmanager
        def raced(root, name, **kwargs):
            if name == 'executions' and threading.current_thread() is not worker:
                trigger.set()
                self.assertTrue(done.wait(2))
            with lock(root, name, **kwargs):
                yield
        with patch.object(state, 'runtime_lock', raced):
            worker.start()
            try:
                self.refused('execution-cleanup', lambda: workspace_lease._finish(self.root, self.lease))
            finally:
                trigger.set()
                worker.join(3)
        self.assertTrue(done.is_set())
        self.assertEqual(errors, [])

    def test_store_only_writer_cannot_cross_canonical_and_clear_cut(self):
        ready = self.ready()
        for target in (False, True):
            with self.subTest(target=target):
                (self.root / execution_store.REGISTRY_PATH).unlink(missing_ok=True)
                self.restore(ready, target=target)
                self.writer_inside_cut()

    def writer_inside_cut(self):
        trigger, attempted, acquired, done = (threading.Event() for _ in range(4))
        errors, observed = [], []
        original_lock, writer = state.runtime_lock, state.durable_json
        def run_writer():
            try:
                if not trigger.wait(2):
                    raise AssertionError('publisher never reached canonical write')
                legacy.LegacyStartupTests.execution_registry(self, self.root)
                observed.append(state.get_agent_state(self.root)['workspace_lease']['pending'])
            except BaseException as error:
                errors.append(error)
            finally:
                done.set()
        worker = threading.Thread(target=run_writer)
        @contextmanager
        def lock(root, name, **kwargs):
            foreign = threading.current_thread() is worker and name == 'executions'
            if foreign:
                attempted.set()
            with original_lock(root, name, **kwargs):
                if foreign:
                    acquired.set()
                yield
        def write(root, path, value, **kwargs):
            if path == state.active_route_path(root):
                trigger.set()
                self.assertTrue(attempted.wait(2))
                self.assertFalse(acquired.wait(.05), 'store committed inside the publication cut')
            return writer(root, path, value, **kwargs)
        with patch.object(state, 'runtime_lock', lock), patch.object(state, 'durable_json', side_effect=write):
            worker.start()
            try:
                workspace_lease._finish(self.root, self.lease)
            finally:
                trigger.set()
                worker.join(3)
        self.assertTrue(done.is_set())
        self.assertEqual(errors, [])
        self.assertEqual(observed, [None])
        self.assertIsNotNone(execution_store.load_registry(self.root))
        self.assert_complete()
