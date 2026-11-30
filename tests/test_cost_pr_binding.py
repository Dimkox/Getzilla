"""Native C2 controls; fixture observations never confer provider authority."""
import ast
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))


class CostPRBindingInterfaceTests(unittest.TestCase):
    def test_closed_native_binding_interface_exists(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.cost_pr_binding'),
                             'the closed inert native binding interface is absent')

    def test_inert_closed_inputs_and_loaded_source_owners(self):
        from getzilla import cost_pr_observer, github_metadata
        from getzilla.closed_loader_source import module_source
        from getzilla.verification_plan import policy_binding
        with mock.patch.object(github_metadata, 'AnonymousGitHubMetadata', side_effect=AssertionError), \
                mock.patch('subprocess.Popen', side_effect=AssertionError):
            binding = importlib.import_module('getzilla.cost_pr_binding')
            intent = cost_pr_observer.CostPRIntent('Owner/Repository', 7, 'main')
            binding._CostPRRun(ROOT, intent, mode='pr', profiles=None)
            with self.assertRaises(binding.CostPRBindingError):
                binding._CostPRRun(ROOT, vars(self), mode='pr', profiles=None)
            for key in ('graph', 'transport', 'owner', 'plan', 'validated'):
                with self.assertRaises(TypeError):
                    binding._CostPRRun(ROOT, intent, mode='pr', profiles=None, **{key: True})
        before = policy_binding(ROOT)
        for name in ('cost_pr_binding', 'trace_storage', 'git_read_view'):
            module = importlib.import_module('getzilla.' + name)
            raw = module_source(module)
            self.assertEqual(before['implementation'][name + '.py'], hashlib.sha256(raw).hexdigest())
            tree = ast.parse(raw)
            function = next(node for node in tree.body if isinstance(node, ast.FunctionDef))
            function.body.insert(0, ast.parse("raise ValueError('body mutation')").body[0])
            with mock.patch.object(module.__loader__, 'get_data', return_value=ast.unparse(tree).encode()):
                after = policy_binding(ROOT)
            self.assertEqual({key for key in before['implementation']
                              if before['implementation'][key] != after['implementation'][key]}, {name + '.py'})
            self.assertNotEqual(before['digest'], after['digest'])

    @unittest.skipUnless(os.name == 'nt', 'actual native Windows refusal runs in enrolled Windows CI')
    def test_native_windows_refuses_before_worker(self):
        from getzilla import cost_pr_binding as binding, cost_pr_observer
        intent = cost_pr_observer.CostPRIntent('Owner/Repository', 7, 'main')
        with mock.patch('subprocess.Popen', side_effect=AssertionError):
            with self.assertRaisesRegex(binding.CostPRBindingError, 'COST_PR_UNSUPPORTED'):
                with binding._CostPRRun(ROOT, intent, mode='pr', profiles=None)._early():
                    self.fail('unsupported native window yielded')


@unittest.skipUnless(sys.platform == 'linux', 'genuine native producer qualified on Linux only')
class CostPRNativeTests(unittest.TestCase):
    def test_real_graph_and_witness_matrix(self):
        self.run_owned('graph')

    def test_one_way_lifetime_and_original_cutoffs(self):
        self.run_owned('lifetime')

    def test_actual_native_drift_and_no_authority_creation(self):
        self.run_owned('drift')

    def run_owned(self, mode):
        run = Path(tempfile.mkdtemp(prefix='cost-pr-binding-', dir=ROOT / '.getzilla/runtime'))
        deadline, timed_out, forced = time.monotonic() + 75, False, False
        with (run / 'child.log').open('w+b') as output:
            child = subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()),
                                      '--owned', mode, str(run)], cwd=ROOT,
                                     stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                child.wait(timeout=max(.05, deadline - time.monotonic() - 2))
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=max(.05, deadline - time.monotonic() - .5))
                except subprocess.TimeoutExpired:
                    forced = True
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=max(.05, deadline - time.monotonic()))
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=max(.05, deadline - time.monotonic()))
            output.seek(0)
            log = output.read(262145)
        detail = (str(run), timed_out, forced, log.decode(errors='replace'))
        self.assertFalse(timed_out, detail)  # A forced stop never proves whole-tree cleanup.
        self.assertEqual(child.returncode, 0, detail)
        self.assertLessEqual(len(log), 262144, detail)
        self.assertTrue(output.closed and child.poll() is not None, detail)
        result = json.loads((run / 'result.json').read_text())
        self.assertEqual(result['mode'], mode)
        self.assertTrue(result['released'] and result['checks'], result)


def _child(mode, run):
    git, python = (str(Path(value).resolve()) for value in (shutil.which('git'), sys.executable))
    worker_command = []
    def policy(event, arguments):
        if event.startswith('socket.'):
            raise AssertionError('C2 owned caller forbids sockets')
        if event == 'subprocess.Popen':
            command = arguments[1]
            executable = str(Path(shutil.which(os.fsdecode(arguments[0])) or arguments[0]).resolve())
            worker = (executable == python and len(worker_command) == len(command) == 7
                      and command[:5] == worker_command[:5] and command[6] == worker_command[6]
                      and command[5].startswith('import sys\ndef deny_network(')
                      and command[5].endswith(worker_command[5]))
            if executable != git and not worker:
                raise AssertionError('C2 caller permits only Git and isolated HTTP-only fixture workers')
    def terminate(_number, _frame):
        raise InterruptedError('owned C2 child received SIGTERM')
    sys.addaudithook(policy)
    signal.signal(signal.SIGTERM, terminate)
    sys.path.insert(0, str(ROOT))
    from tests._native_witness import native_witness_project
    from getzilla import github_metadata, workspace_lease
    worker_command[:] = github_metadata._command()
    with native_witness_project(ROOT, run) as project:
        checks = _scenarios(mode, project, run)
    released = workspace_lease.load(project['root'])['state'] == 'released'
    (run / 'result.json').write_text(json.dumps({'mode': mode, 'checks': checks, 'released': released,
                                               'source': project['source_identity']}) + '\n')


def _scenarios(mode, p, run):
    from getzilla import architecture_diff, continuity, cost_pr_binding as binding, cost_pr_observer
    from getzilla import git_ranges, receipts, state, verification_plan
    from tests.test_cost_pr_observer import http_fixture, REPO, PR, PREFIX
    case, checks, root = unittest.TestCase(), [], p['root']
    intent = cost_pr_observer.CostPRIntent('Owner/Repository', 7, 'main')
    observe = cost_pr_observer._observe_window
    def git(*arguments):
        command = ['git', '-c', 'user.name=Owned C2 fixture', '-c', 'user.email=fixture@example.invalid',
                   '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=' + os.devnull, *arguments]
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=5, text=True)
        case.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()
    def holder():
        return binding._CostPRRun(root, intent, mode='pr', profiles=None)
    @contextmanager
    def provider(base, *, final_change=None, unavailable=False, base_tree=None):
        traces = []
        def observed(selected, **expected):
            repository, pull = deepcopy(REPO), deepcopy(PR)
            if traces and final_change:
                repository['default_branch'] = final_change
            pull['head'].update(sha=expected['head_sha'], repo=deepcopy(repository))
            pull['base'].update(sha=base, repo=deepcopy(repository))
            tree = base_tree or git('rev-parse', base + '^{tree}')
            rows = [(PREFIX, repository), (PREFIX + '/pulls/7', pull),
                    (PREFIX + '/git/commits/' + expected['head_sha'],
                     {'sha': expected['head_sha'], 'tree': {'sha': expected['head_tree']}}),
                    (PREFIX + '/git/commits/' + base, {'sha': base, 'tree': {'sha': tree}}),
                    (PREFIX + '/pulls/7', None if traces and unavailable else pull)]
            with http_fixture(rows) as trace:
                traces.append(trace)
                graph = observe(selected, **expected)
            return graph
        with mock.patch.object(cost_pr_observer, '_observe_window', observed):
            yield traces
        case.assertLessEqual(len(traces), 2)
        case.assertLessEqual(sum(len(trace.calls) for trace in traces), 10)
        case.assertTrue(all(len(trace.clients) == 1 for trace in traces))
    def accepted(current):
        with current._early() as window:
            window._accept_early()
        return window
    def refusal(label, operation):
        with case.assertRaises((ValueError, OSError, RuntimeError)) as failed:
            operation()
        checks.append({'control': label, 'failure': type(failed.exception).__name__, 'reason': str(failed.exception)})
    def enter(current, final=False):
        with (current._final() if final else current._early()):
            case.fail('refused window yielded')
    if mode == 'graph':
        for local in (p['comparison_base'], p['head']):
            git('update-ref', 'refs/remotes/origin/main', local)
            with provider(p['route_base']) as traces, \
                    mock.patch.object(binding, 'run_git_bounded', wraps=binding.run_git_bounded) as reads:
                current = holder()
                with current._early() as window:
                    captured = window.binding
                    case.assertEqual(window.comparison_base, p['route_base'])
                    case.assertEqual(captured['plan'], verification_plan.current_required_plan(root, mode='pr'))
                    case.assertEqual(captured['ranges'], json.loads(json.dumps(__import__('dataclasses').asdict(
                        git_ranges._git_range_selection(root, state.require_route_owner(root), 'pr')))))
                    captured['plan']['obligations'].clear()
                    window._accept_early()
                with mock.patch.object(binding, 'monotonic', return_value=window._graph.expires_at), \
                        current._final() as final:
                    case.assertTrue(final.binding['plan']['obligations'])
                case.assertEqual([len(trace.calls) for trace in traces], [5, 5])
                case.assertEqual({call.kwargs['_scope'] for call in reads.call_args_list},
                                 {window._scope, final._scope})
                case.assertEqual(current._state, 'CLOSED')
                case.assertNotEqual(window._graph.expires_at, final._graph.expires_at)
                case.assertTrue(window._scope._closed and final._scope._closed)
                case.assertEqual(len(json.loads(current._facts)), 10)
                refusal('third-window', lambda: enter(current, True))
                case.assertEqual(len(traces), 2)
            checks.append('provider-base-independent-' + local)
        descendant = git('commit-tree', p['tree'], '-p', p['head'], '-m', 'accepted descendant')
        for base in (p['head'], descendant):
            with provider(base):
                current = holder()
                with current._early() as window:
                    case.assertEqual(window.comparison_base, p['comparison_base'])
                    window._accept_early()
                with current._final() as final:
                    case.assertEqual(final.comparison_base, p['comparison_base'])
            checks.append('genuine-witness-' + base)
        unrelated = git('commit-tree', p['tree'], '-m', 'unrelated')
        for label, base, tree in [('unrelated', unrelated, None), ('missing', '0' * 40, p['tree']),
                                  ('wrong-tree', p['comparison_base'], p['tree'])]:
            with provider(base, base_tree=tree):
                refusal(label, lambda: enter(holder()))
        for relative, content in [('shallow', p['head'] + '\n'), ('objects/info/alternates', '/absent\n'),
                                  ('objects/pack/fixture.promisor', ''), ('config', '\n[core]\n fsmonitor = true\n')]:
            path = root / '.git' / relative
            original = path.read_bytes() if path.exists() else None
            path.write_bytes((original or b'') + content.encode())
            try:
                with mock.patch.object(cost_pr_observer, '_observe_window', side_effect=AssertionError):
                    refusal(relative, lambda: enter(holder()))
            finally:
                path.unlink() if original is None else path.write_bytes(original)
        git('update-ref', 'refs/remotes/origin/main', p['route_base'])
        x = git('commit-tree', p['tree'], '-p', p['route_base'], '-m', 'x')
        y = git('commit-tree', p['tree'], '-p', p['route_base'], '-m', 'y')
        left = git('commit-tree', p['tree'], '-p', x, '-p', y, '-m', 'left')
        right = git('commit-tree', p['tree'], '-p', y, '-p', x, '-m', 'right')
        git('update-ref', 'refs/heads/candidate', left)
        with provider(right):
            refusal('multiple-real-merge-bases', lambda: enter(holder()))
    elif mode == 'lifetime':
        for kind in ('unaccepted', 'cancelled', 'duplicate', 'expiry', 'native-expiry', 'late-result',
                     'final-provider', 'changed-provider', 'post-close', 'teardown', 'saved-early'):
            with provider(p['route_base'], final_change='other' if kind == 'changed-provider' else None,
                          unavailable=kind == 'final-provider') as traces:
                current = holder()
                if kind in {'unaccepted', 'cancelled', 'duplicate', 'expiry', 'native-expiry', 'late-result'}:
                    reached = False
                    with case.assertRaises((ValueError, KeyboardInterrupt)):
                        with current._early() as window:
                            reached = True
                            if kind == 'cancelled':
                                raise KeyboardInterrupt()
                            if kind == 'duplicate':
                                with current._early():
                                    case.fail('duplicate phase yielded')
                            if kind == 'expiry':
                                with mock.patch.object(binding, 'monotonic', return_value=window._graph.expires_at):
                                    window._check()
                            if kind == 'native-expiry':
                                with mock.patch.object(architecture_diff, 'time',
                                                       type('Clock', (), {'monotonic': lambda: window._scope._deadline})):
                                    window._check()
                            if kind == 'late-result':
                                capture, clock = window._capture, [time.monotonic()]
                                def late_capture():
                                    value = capture()
                                    clock[0] = window._graph.expires_at
                                    return value
                                with mock.patch.object(window, '_capture', late_capture), \
                                        mock.patch.object(binding, 'monotonic', lambda: clock[0]):
                                    window._check()
                    case.assertTrue(reached, 'failure occurred before the intended lifetime control: ' + kind)
                else:
                    old = accepted(current)
                    if kind in {'final-provider', 'changed-provider'}:
                        refusal(kind, lambda: enter(current, True))
                        case.assertEqual([len(trace.calls) for trace in traces], [5, 5])
                    else:
                        original_exit = architecture_diff._GitOperation.__exit__
                        clock, target = [None], [None]
                        def close(scope, *arguments):
                            original_exit(scope, *arguments)
                            if scope is target[0]:
                                if kind == 'teardown':
                                    raise OSError('actual close completed, caller teardown failed')
                                clock[0] = final._graph.expires_at
                        with case.assertRaises((ValueError, OSError)):
                            with mock.patch.object(binding, 'monotonic', lambda: clock[0] or time.monotonic()), \
                                    mock.patch.object(architecture_diff._GitOperation, '__exit__', close):
                                with current._final() as final:
                                    target[0] = final._scope
                                    if kind == 'saved-early':
                                        old._check()
                                    with mock.patch.object(cost_pr_observer, '_observe_window', side_effect=AssertionError):
                                        final._check()
                                case.fail('post-close or teardown failure was lost')
                case.assertEqual(current._state, 'FAILED')
                count = len(traces)
                refusal('terminal-' + kind, lambda: enter(current, True))
                case.assertEqual(len(traces), count)
            checks.append(kind)
    elif mode == 'drift':
        for object_format in ('sha1', 'sha256'):
            absent = run / object_format
            absent.mkdir(mode=0o700)
            git('-C', str(absent), 'init', '-q', '--object-format=' + object_format)
            git('-C', str(absent), 'commit', '--allow-empty', '-qm', 'unowned native fixture')
            os.chdir(absent)
            try:
                with mock.patch.object(cost_pr_observer, '_observe_window', side_effect=AssertionError):
                    refused = binding._CostPRRun(absent, intent, mode='pr', profiles=None)
                    refusal('unowned-' + object_format, lambda: enter(refused))
                case.assertFalse((absent / '.getzilla/runtime').exists())
            finally:
                os.chdir(root)
        for kind in ('source', 'head', 'ref', 'cwd', 'session', 'thread', 'process', 'receipt', 'context'):
            with provider(p['head'] if kind == 'receipt' else p['route_base']):
                current = holder()
                accepted(current)
                path, original, token = root / 'data/value.json', (root / 'data/value.json').read_bytes(), None
                try:
                    if kind == 'source':
                        path.write_text('{"value":4}\n')
                    elif kind in {'head', 'ref'}:
                        git('update-ref', 'refs/heads/candidate' if kind == 'head' else 'refs/remotes/origin/main', p['comparison_base'])
                    elif kind == 'cwd':
                        os.chdir(run)
                    elif kind == 'session':
                        token = state._SESSION.set('foreign-C2-fixture-session')
                    elif kind == 'context':
                        continuity.submit(root, 'Also preserve the original task and require the new data constraint.', p['session_id'])
                    elif kind == 'receipt':
                        receipts.invalidate_receipts(root, p['route']['route_id'], reason='owned C2 invalidation')
                    if kind == 'process':
                        child = os.fork()
                        if child == 0:
                            try:
                                enter(current, True)
                            except ValueError as error:
                                os._exit(0 if str(error) == 'COST_PR_OWNER_CHANGED' else 2)
                            os._exit(3)
                        case.assertEqual(os.waitpid(child, 0)[1], 0)
                    elif kind == 'thread':
                        errors = []
                        def other_thread():
                            try:
                                enter(current, True)
                            except ValueError as error:
                                errors.append(str(error))
                        thread = threading.Thread(target=other_thread)
                        thread.start()
                        thread.join(5)
                        case.assertFalse(thread.is_alive())
                        case.assertEqual(errors, ['COST_PR_OWNER_CHANGED'])
                    else:
                        refusal(kind, lambda: enter(current, True))
                finally:
                    os.chdir(root)
                    if token is not None:
                        state._SESSION.reset(token)
                    if kind == 'source':
                        path.write_bytes(original)
                    if kind in {'head', 'ref'}:
                        git('update-ref', 'refs/heads/candidate' if kind == 'head' else 'refs/remotes/origin/main', p['head'])
            checks.append(kind)
    else:
        raise AssertionError('unknown owned scenario')
    return checks


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--owned':
        _child(sys.argv[2], Path(sys.argv[3]))
    else:
        unittest.main()
