"""Bounded native process cleanup and cold hook-fixture import controls."""
from pathlib import Path
import subprocess
import sys
import threading
import traceback
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / '.getzilla'))


class HandleRegistryTests(unittest.TestCase):
    def setUp(self):
        from getzilla import supervised_execution
        self.supervisor = supervised_execution
        self.handles = {}
        self.enterContext(patch.object(self.supervisor, '_HANDLES', self.handles))
        self.caller, self.reply = object(), object()
        self.authorize = self.enterContext(patch.object(
            self.supervisor.execution, 'trusted_caller', return_value=self.caller))
        self.get = self.enterContext(patch.object(self.supervisor.execution, 'get', return_value=self.reply))
        self.wait = self.enterContext(patch.object(self.supervisor.execution, 'wait', return_value=self.reply))

    def process(self, *, live=False):
        # Each child either exits or waits for EOF on a pipe owned by this test.
        process = subprocess.Popen([sys.executable, '-I', '-S', '-' if live else '-V'],
                                   stdin=subprocess.PIPE if live else subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def cleanup():
            if process.stdin is not None:
                process.stdin.close()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=3)
        self.addCleanup(cleanup)
        if live:
            self.assertIsNone(process.poll())
        else:
            self.assertEqual(process.wait(timeout=3), 0)
        return process

    def threads(self, *calls):
        errors, guard = [], threading.Lock()
        def invoke(call):
            try:
                call()
            except BaseException:
                with guard:
                    errors.append(traceback.format_exc())
        workers = [threading.Thread(target=invoke, args=(call,)) for call in calls]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(6)
        self.assertFalse([worker for worker in workers if worker.is_alive()], 'thread did not finish')
        self.assertEqual(errors, [])

    def observe(self, identity='target'):
        return self.supervisor.observe(ROOT, identity)

    def competition(self, *, observe=False, live=False):
        target, unrelated = self.process(live=live), self.process(live=True)
        self.handles.update(target=target, unrelated=unrelated)
        barrier, native_poll = threading.Barrier(2, timeout=3), target.poll
        def poll():
            barrier.wait()
            return native_poll()
        with patch.object(target, 'poll', side_effect=poll):
            self.threads(self.supervisor.reap, self.observe if observe else self.supervisor.reap)
        self.assertIs(self.handles.get('unrelated'), unrelated)
        if live:
            self.assertIs(self.handles.get('target'), target)
        else:
            self.assertNotIn('target', self.handles)

    def replacement(self, *, observe=False):
        stale, replacement, unrelated = self.process(), self.process(live=True), self.process(live=True)
        self.handles.update(target=stale, unrelated=unrelated)
        sampled, replaced, native_poll = threading.Event(), threading.Event(), stale.poll
        def poll():
            sampled.set()
            self.assertTrue(replaced.wait(3), 'replacement rendezvous timed out')
            return native_poll()
        def replace():
            self.assertTrue(sampled.wait(3), 'cleanup did not retain its handle')
            self.handles['target'] = replacement
            replaced.set()
        with patch.object(stale, 'poll', side_effect=poll):
            self.threads(self.observe if observe else self.supervisor.reap, replace)
        self.assertIs(self.handles.get('unrelated'), unrelated)
        self.assertIsNone(replacement.poll())
        self.assertIs(self.handles.get('target'), replacement)

    def test_reap_reap_retires_finished_handle_once(self):
        self.competition()

    def test_reap_observe_retires_finished_handle_once(self):
        self.competition(observe=True)

    def test_reap_preserves_replacement_after_snapshot(self):
        self.replacement()

    def test_observe_preserves_replacement_after_lookup(self):
        self.replacement(observe=True)

    def test_competing_reapers_keep_live_handles(self):
        self.competition(live=True)

    def test_absent_observation_preserves_other_live_and_finished_handles(self):
        live, finished = self.process(live=True), self.process()
        self.handles.update(live=live, finished=finished)
        self.assertIs(self.observe('absent'), self.reply)
        self.assertEqual(self.handles, {'live': live, 'finished': finished})
        self.authorize.assert_called_once_with(ROOT, execution_id='absent')
        self.get.assert_called_once_with(ROOT, self.caller, 'absent')

    def test_normal_reap_removes_only_finished_handles(self):
        live, finished = self.process(live=True), self.process()
        self.handles.update(live=live, finished=finished)
        self.supervisor.reap()
        self.assertEqual(self.handles, {'live': live})

    def test_poll_error_propagates_and_preserves_handle(self):
        live, error = self.process(live=True), RuntimeError('controlled poll failure')
        self.handles['target'] = live
        for call in (self.supervisor.reap, self.observe):
            with self.subTest(call=call.__name__), patch.object(live, 'poll', side_effect=error):
                with self.assertRaises(RuntimeError) as caught:
                    call()
                self.assertIs(caught.exception, error)
                self.assertIs(self.handles.get('target'), live)

    def test_authority_refusal_propagates_without_consuming_result(self):
        live = self.process(live=True)
        self.handles['target'] = live
        error = self.supervisor.execution.ExecutionError('execution_forbidden')
        self.authorize.side_effect = error
        with self.assertRaises(type(error)) as caught:
            self.observe()
        self.assertIs(caught.exception, error)
        self.assertIs(self.handles.get('target'), live)
        self.get.assert_not_called()
        self.wait.assert_not_called()


def hook_sequence(method, alias_state):
    from tests.test_workspace_lease import WorkspaceLeaseTests
    if 'getzilla.native_hook_binding' in sys.modules:
        raise AssertionError('hook sequence requires a cold native binding import')
    absent = object()
    alias = {'absent': absent, 'none': None, 'object': types.ModuleType('_lib')}[alias_state]
    if alias is absent:
        sys.modules.pop('_lib', None)
    else:
        sys.modules['_lib'] = alias
    result = unittest.TestResult()
    WorkspaceLeaseTests(method).run(result)
    # Observe cleanup before another import can heal a removed registry entry.
    registered = sys.modules.get('getzilla.native_hook_binding')
    same_module = registered is not None and sys.modules['getzilla'].__dict__.get('native_hook_binding') is registered
    same_alias = sys.modules.get('_lib', absent) is alias
    from tests.test_native_child_hooks import NativeChildHookTests
    NativeChildHookTests('test_binding_capacity_refuses_new_admission_without_eviction').run(result)
    if result.errors or result.failures:
        raise AssertionError(str(result.errors + result.failures))
    if result.skipped:
        raise unittest.SkipTest('; '.join(reason for _, reason in result.skipped))
    if result.testsRun != 2 or not same_module or not same_alias:
        raise AssertionError(f'hook cleanup changed module/alias identity: {same_module=}, {same_alias=}')


class HookFixtureIsolationTests(unittest.TestCase):
    def test_real_hook_cleanup_keeps_capacity_patch_bound_to_actual_module(self):
        from tests.test_native_child_hooks import HOOK_SUBPROCESS_TIMEOUT_SECONDS

        # The capacity fixture starts and stops a child in separate hook processes.
        # Keep the original allowance for cold imports and the rest of the fixture.
        sequence_timeout = 20 + 2 * HOOK_SUBPROCESS_TIMEOUT_SECONDS
        for method in ('test_worker_tools_require_explicit_generation',
                       'test_circuit_breaker_does_not_reset_on_transport_rotation'):
            for alias in ('absent', 'none', 'object'):
                result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                                         '--hook-sequence', method, alias],
                                        cwd=ROOT, capture_output=True, text=True, timeout=sequence_timeout)
                if result.returncode == 77:
                    self.skipTest('actual hook/capacity fixture unavailable: ' + result.stderr.strip())
                with self.subTest(method=method, alias=alias):
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--hook-sequence']:
        try:
            hook_sequence(*sys.argv[2:])
        except unittest.SkipTest as error:
            print(str(error), file=sys.stderr)
            raise SystemExit(77) from error
    else:
        unittest.main()
