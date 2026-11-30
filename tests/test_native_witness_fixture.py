"""Closed owned-child controls for the reusable native data-project fixture."""
import importlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


SOURCE = Path(__file__).resolve().parents[1]


def _owned(mode, budget=89):
    parent = SOURCE / '.getzilla/runtime'
    parent.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='native-witness-', dir=parent))
    deadline = time.monotonic() + budget
    timed_out = forced = False
    with (run / 'child.log').open('w+b') as output:
        process = subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()),
                                    '--owned', mode, str(run)], cwd=SOURCE,
                                   stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            process.wait(timeout=max(.05, deadline - time.monotonic() - 2))
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=max(.05, deadline - time.monotonic() - .5))
            except subprocess.TimeoutExpired:
                forced = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=max(.05, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=max(.05, deadline - time.monotonic()))
        output.seek(0)
        log = output.read(262145)
    return {'run': run, 'returncode': process.returncode, 'timeout': timed_out,
            'forced': forced, 'reaped': process.poll() is not None,
            'closed': output.closed, 'log': log.decode(errors='replace'),
            'bounded_output': len(log) <= 262144, 'elapsed': budget - (deadline - time.monotonic()),
            'cleanup_uncertain': timed_out}


def _result(observed):
    with (observed['run'] / 'result.json').open('rb') as stream:
        raw = stream.read(1048577)
    assert len(raw) <= 1048576
    return json.loads(raw)


class NativeWitnessFixtureTests(unittest.TestCase):
    def test_inert_interface(self):
        with mock.patch('subprocess.Popen', side_effect=AssertionError('unexpected child')), \
                mock.patch('os.mkdir', side_effect=AssertionError('unexpected mkdir')), \
                mock.patch('sys.addaudithook', side_effect=AssertionError('unexpected audit hook')), \
                mock.patch('signal.signal', side_effect=AssertionError('unexpected signal handler')):
            helper = importlib.import_module('tests._native_witness')
            importlib.reload(helper)
            importlib.reload(sys.modules[__name__])
            context = helper.native_witness_project(SOURCE, SOURCE)
            self.assertTrue(hasattr(context, '__enter__'))

    @unittest.skipIf(sys.platform == 'linux', 'actual unsupported platform only')
    def test_native_unsupported_refuses_before_effects(self):
        from tests._native_witness import native_witness_project
        with mock.patch('subprocess.Popen', side_effect=AssertionError('unexpected child')), \
                mock.patch('os.mkdir', side_effect=AssertionError('unexpected mkdir')):
            with self.assertRaisesRegex(RuntimeError, 'Linux'):
                with native_witness_project(SOURCE, SOURCE):
                    self.fail('unsupported native context yielded')

    @unittest.skipUnless(sys.platform == 'linux', 'native positive qualified on Linux only')
    def test_real_lifecycle_and_failure_restoration(self):
        observed = _owned('lifecycle')
        self.assertFalse(observed['timeout'], observed)
        self.assertEqual(observed['returncode'], 0, observed)
        self.assertTrue(observed['bounded_output'] and observed['closed'], observed)
        result = _result(observed)
        self.assertEqual(result['outcomes'], ['recorded', 'invalidated', 'body-released',
                                             'submit-released', 'release-error-retained'])

    @unittest.skipUnless(sys.platform == 'linux', 'native positive qualified on Linux only')
    def test_caller_policy_survives_real_fixture(self):
        observed = _owned('policy')
        self.assertFalse(observed['timeout'], observed)
        self.assertEqual(observed['returncode'], 0, observed)
        self.assertTrue(observed['bounded_output'] and observed['closed'], observed)
        result = _result(observed)
        self.assertEqual(result['outcomes'], ['recorded', 'fixed-python-probe'])

    @unittest.skipUnless(sys.platform == 'linux', 'loaded native source on Linux')
    def test_actual_foreign_loaded_source_refuses_before_fixture_creation(self):
        observed = _owned('source')
        self.assertFalse(observed['timeout'], observed)
        self.assertEqual(observed['returncode'], 0, observed)
        self.assertEqual(_result(observed)['outcomes'], ['loaded-source-refused'])

    @unittest.skipUnless(sys.platform == 'linux', 'owned POSIX group control')
    def test_watchdog_reports_incomplete_and_reaps_owned_group(self):
        observed = _owned('stall', budget=4)
        self.assertTrue(observed['timeout'] and observed['cleanup_uncertain'], observed)
        self.assertTrue(observed['reaped'] and observed['closed'], observed)
        self.assertFalse(observed['forced'], observed)
        self.assertLess(observed['elapsed'], 4.5, observed)
        self.assertNotEqual(observed['returncode'], 0, observed)
        self.assertTrue((observed['run'] / 'terminated').is_file(), observed)
        self.assertFalse((observed['run'] / 'result.json').exists(), observed)


def _child(mode, run):
    if mode not in {'lifecycle', 'policy', 'stall', 'source'} or sys.platform != 'linux':
        raise RuntimeError('unsupported owned child')
    git = str(Path(shutil.which('git')).resolve())
    python = str(Path(sys.executable).resolve())

    def policy(event, arguments):
        if event.startswith('socket.'):
            raise AssertionError('native witness caller forbids sockets')
        if event == 'subprocess.Popen':
            executable = os.fsdecode(arguments[0])
            resolved = str(Path(shutil.which(executable) or executable).resolve())
            permitted_probe = mode == 'policy' and arguments[1] == [sys.executable, '--version']
            if resolved != git and not (resolved == python and permitted_probe):
                raise AssertionError('unexpected child under caller policy')

    def terminate(_number, _frame):
        raise InterruptedError('owned child received SIGTERM')

    sys.addaudithook(policy)
    signal.signal(signal.SIGTERM, terminate)
    if mode == 'stall':
        try:
            signal.pause()
        finally:
            (run / 'terminated').write_text('SIGTERM reached owned finally\n')
        return
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(SOURCE / '.getzilla'), str(SOURCE)]
    if mode == 'source':
        foreign = run / 'foreign'
        (foreign / 'getzilla').mkdir(parents=True)
        shutil.copyfile(SOURCE / '.getzilla/getzilla/__init__.py', foreign / 'getzilla/__init__.py')
        sys.path.insert(0, str(foreign))
        importlib.import_module('getzilla')
        sys.path.remove(str(foreign))
        from tests._native_witness import native_witness_project
        existing = set(run.iterdir())
        with unittest.TestCase().assertRaisesRegex(RuntimeError, 'loaded source'):
            with native_witness_project(SOURCE, run):
                raise AssertionError('foreign loaded source yielded')
        assert set(run.iterdir()) == existing
        (run / 'result.json').write_text(json.dumps({'outcomes': ['loaded-source-refused']}))
        return
    from dataclasses import asdict
    from getzilla import continuity, git_ranges, receipts, session_takeover, state
    from getzilla import verification_plan, workspace_lease
    from getzilla.architecture_diff import _GitOperation, run_git_bounded
    from getzilla.trace_storage import native_root
    from tests import _native_witness as helper

    def process_state():
        mask = os.umask(0o077)
        os.umask(mask)
        return state._SESSION.get(), Path.cwd(), dict(os.environ), mask, tuple(sys.path), sys.dont_write_bytecode

    def released(root):
        assert workspace_lease.load(root)['state'] == 'released'

    def restored(before):
        after = process_state()
        names = ('session', 'cwd', 'environment', 'umask', 'import_path', 'bytecode_policy')
        changed = [name for name, prior, current in zip(names, before, after) if prior != current]
        assert not changed, 'process state changed: ' + ', '.join(changed)

    outcomes, facts, cleanup_failures = [], None, []
    os.environ.pop('GIT_CONFIG_GLOBAL', None)
    os.environ['CLAUDE_CODE_SESSION_ID'] = ''
    before = process_state()
    with mock.patch.object(helper, 'monotonic', wraps=helper.monotonic) as clock, \
            helper.native_witness_project(SOURCE, run) as facts:
        observations = []
        for _ in range(2):
            with native_root(facts['root']) as anchor:
                with _GitOperation(facts['root'], native_anchor=anchor, _budget_seconds=20) as scope:
                    route = state.require_route_owner(facts['root'], anchor=anchor)
                    assert continuity.context_binding(facts['root'], route, anchor=anchor) == facts['context']
                    observed = run_git_bounded(facts['root'], ['rev-parse', 'HEAD', 'HEAD^{tree}'],
                                               limit=256, _scope=scope)
                    assert observed.decode().splitlines() == [facts['head'], facts['tree']]
                    witness = git_ranges._qualified_architecture_comparison(facts['root'], route, facts['head'])
                    assert witness.comparison_base_sha == facts['comparison_base'] != facts['head']
                    assert witness.route_base_sha == facts['route_base']
                    ranges = git_ranges._git_range_selection(facts['root'], route, 'pr')
                    assert not ranges.findings and ranges.qualification_bases is not None
                    assert {item.comparison_base_sha for item in ranges.bases} == {
                        facts['route_base'], facts['comparison_base'], facts['head']}
                    assert {item.comparison_base_sha for item in ranges.qualification_bases} == {
                        facts['route_base'], facts['comparison_base']}
                    assert verification_plan.current_required_plan(facts['root'], mode='pr') == facts['plan']
                    scope.check()
                    anchor.check_cwd()
                    observations.append((anchor.identity, asdict(witness), asdict(ranges)))
        assert observations[0] == observations[1]
        original_digest = facts['context']['digest']
        facts['context']['digest'] = 'detached-observation'
        assert continuity.context_binding(facts['root'], route)['digest'] == original_digest
        outcomes.append('recorded')
        if mode == 'lifecycle':
            receipts.invalidate_receipts(facts['root'], facts['route']['route_id'], 'owned negative control')
            assert git_ranges._qualified_architecture_comparison(facts['root'], route, facts['head']) is None
            outcomes.append('invalidated')
        clock.return_value = time.monotonic() + 100
    restored(before)
    released(facts['root'])
    if mode == 'policy':
        probe = subprocess.run([sys.executable, '--version'], capture_output=True, timeout=3, check=True)
        assert probe.stdout.startswith(b'Python ')
        outcomes.append('fixed-python-probe')
    else:
        token = state._SESSION.set(None)
        os.environ['GIT_CONFIG_GLOBAL'] = ''
        before = process_state()
        try:
            try:
                with helper.native_witness_project(SOURCE, run) as body:
                    state.bind_session('body-local-correlation')
                    os.environ['CLAUDE_CODE_SESSION_ID'] = 'body-local-transport'
                    os.chdir(run)
                    raise KeyboardInterrupt('body failure')
            except KeyboardInterrupt as error:
                assert str(error) == 'body failure'
            else:
                raise AssertionError('body cancellation was suppressed')
            restored(before)
            released(body['root'])
            outcomes.append('body-released')
        finally:
            state._SESSION.reset(token)
        original_submit = continuity.submit
        for release_error in (False, True):
            published = []

            def publish_then_raise(root, *args, **kwargs):
                original_submit(root, *args, **kwargs)
                assert workspace_lease.load(root)['state'] != 'released'
                published.append(root)
                raise LookupError('submit published then failed')

            before = process_state()
            original_release = session_takeover.release
            failure = OSError('ordinary release failed')
            try:
                with mock.patch.object(continuity, 'submit', publish_then_raise), \
                        mock.patch.object(session_takeover, 'release', side_effect=failure if release_error else original_release):
                    with helper.native_witness_project(SOURCE, run):
                        raise AssertionError('failed submit yielded')
            except (LookupError, OSError) as error:
                if release_error:
                    assert error is failure and isinstance(error.__context__, LookupError)
                else:
                    assert str(error) == 'submit published then failed'
            assert len(published) == 1
            restored(before)
            if release_error:
                lease_state = workspace_lease.load(published[0])['state']
                assert lease_state != 'released'
                cleanup_failures.append({'root': str(published[0]), 'lease_state': lease_state,
                                         'cleanup_uncertain': True, 'error': str(failure)})
                outcomes.append('release-error-retained')
            else:
                released(published[0])
                outcomes.append('submit-released')
    result = {'outcomes': outcomes, 'source': facts['source_identity'],
              'checks': facts['report']['checks'], 'report': facts['report'],
              'receipt': facts['receipt'], 'observations': observations,
              'expected_cleanup_failures': cleanup_failures}
    (run / 'result.json').write_text(json.dumps(result, sort_keys=True, default=str) + '\n')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--owned':
        _child(sys.argv[2], Path(sys.argv[3]).resolve(strict=True))
    else:
        unittest.main()
