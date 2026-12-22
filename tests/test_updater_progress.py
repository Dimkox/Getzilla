"""Updater progress, size-aware deadlines and complete release responses."""
import builtins
import contextlib
import gzip
import http.client
import importlib.util
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import interpreter, release_transport, updater  # noqa: E402

NODE = 'https://nodejs.org/dist/v1.0.0/node-v1.0.0-linux-x64.tar.gz'
MIB = 1024 * 1024


class Response(io.BytesIO):
    def __init__(self, raw, headers, url):
        super().__init__(raw)
        self.headers, self.url = headers, url

    def geturl(self):
        return self.url


def clock(*values, then):
    """A monotonic clock that returns ``values`` and then ``then`` forever."""
    items = iter(values)
    return lambda: next(items, then)


def http_response(body, declared, encoding, url):
    raw = (f'HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nContent-Encoding: {encoding}\r\n\r\n'
           .encode('ascii') + body)
    sock = mock.Mock(makefile=mock.Mock(return_value=io.BytesIO(raw)))
    response = http.client.HTTPResponse(sock)
    response.begin()
    response.url = url
    return response


class DeadlineTests(unittest.TestCase):
    def fetch(self, headers, now, url=NODE, body=b'archive bytes'):
        response = Response(body, headers, url)
        with mock.patch.object(updater._RELEASE_OPENER, 'open', return_value=response), \
                mock.patch.object(release_transport.time, 'monotonic', side_effect=clock(0, then=now)):
            return updater._release_fetch(url)

    def test_deadline_is_fixed_without_a_declared_length(self):
        self.assertEqual(release_transport.transfer_deadline(60, None), 60.0)
        with self.assertRaisesRegex(ValueError, r'exceeded total deadline: 0\.0 MiB in 60 s'):
            self.fetch({'Content-Encoding': 'identity'}, 61)

    def test_declared_archive_gets_time_at_the_floor_rate(self):
        body = b'x' * MIB
        declared = len(body)
        deadline = release_transport.transfer_deadline(60, declared)
        self.assertEqual(deadline, 60 + declared / release_transport.MIN_TRANSFER_RATE)
        headers = {'Content-Encoding': 'identity', 'Content-Length': str(declared)}
        # A complete 1 MiB body gets 64 s, beyond the old fixed 60 s limit.
        self.assertEqual(self.fetch(headers, 61, body=body), body)
        with self.assertRaisesRegex(ValueError, rf'exceeded total deadline: 0\.0 of 1\.0 MiB in {deadline:.0f} s'):
            self.fetch(headers, deadline + 1)

    def test_official_python_source_archive_gets_a_fixed_700_second_deadline(self):
        url = 'https://www.python.org/ftp/python/3.15.3/Python-3.15.3.tgz'
        body = b'archive bytes'
        for headers in ({}, {'Content-Length': str(len(body))}):
            with self.subTest(headers=headers):
                self.assertEqual(self.fetch(headers, 699, url=url, body=body), body)
                with self.assertRaisesRegex(ValueError, r'exceeded total deadline: .* in 700 s'):
                    self.fetch(headers, 700, url=url, body=body)

    def test_python_metadata_and_unrelated_archives_keep_the_existing_deadline(self):
        for url in ('https://www.python.org/downloads/',
                    'https://www.python.org/ftp/python/3.15.3/Python-3.15.2.tgz',
                    NODE):
            with self.subTest(url=url):
                with self.assertRaisesRegex(ValueError, r'exceeded total deadline: .* in 60 s'):
                    self.fetch({}, 61, url=url)

    def test_short_stdlib_http_response_fails_before_success(self):
        for url, encoding, wire in ((NODE, 'identity', b'ab'),
                ('https://pypi.org/pypi/owned/json', 'gzip', gzip.compress(b'{}'))):
            response = http_response(wire, len(wire) + 2, encoding, url)
            stream = io.StringIO()
            progress = release_transport.TransferProgress(stream, clock=clock(0, then=3))
            with self.subTest(encoding=encoding), release_transport.reporting(progress), \
                    mock.patch.object(release_transport._RELEASE_OPENER, 'open', return_value=response), \
                    mock.patch('socket.create_connection', side_effect=AssertionError('network forbidden')):
                with self.assertRaisesRegex(ValueError, 'incomplete upstream release response'):
                    release_transport._release_fetch(url)
                self.assertTrue(response.closed)
                self.assertIn('     !! ', stream.getvalue())
                self.assertNotIn('     ok ', stream.getvalue())

    def test_complete_gzip_declares_wire_length_not_decoded_length(self):
        body = b'{}' * 4096
        wire = gzip.compress(body)
        self.assertNotEqual(len(wire), len(body))
        url = 'https://pypi.org/pypi/owned/json'
        response = http_response(wire, len(wire), 'gzip', url)
        with mock.patch.object(release_transport._RELEASE_OPENER, 'open', return_value=response):
            self.assertEqual(release_transport._release_fetch(url), body)

    def test_late_eof_reports_failure_without_success(self):
        from getzilla import security_acquisition as security
        for fetch, error, url in ((release_transport._release_fetch, ValueError, NODE),
                (security.fetch_public, security.SecurityDataError, 'https://www.cisa.gov/feed.json')):
            now, stream = [0.0], io.StringIO()
            response = Response(b'x', {}, url)
            response.status = 200
            original = response.read1
            def late(size):
                block = original(size)
                if not block:
                    now[0] = 100
                return block
            progress = release_transport.TransferProgress(stream, clock=lambda: now[0])
            with self.subTest(fetch=fetch.__name__), release_transport.reporting(progress), \
                    mock.patch.object(response, 'read1', late), \
                    mock.patch.object(release_transport._RELEASE_OPENER, 'open', return_value=response), \
                    mock.patch.object(security.urllib.request, 'build_opener') as builder, \
                    mock.patch.object(release_transport.time, 'monotonic', lambda: now[0]):
                builder.return_value.open.return_value = response
                with self.assertRaisesRegex(error, 'deadline|budget'):
                    fetch(url)
                self.assertTrue(response.closed)
                self.assertIn('     !! ', stream.getvalue())
                self.assertNotIn('     ok ', stream.getvalue())

    def test_declared_length_above_the_byte_bound_is_refused_before_reading(self):
        url = 'https://registry.npmjs.org/owned'
        headers = {'Content-Encoding': 'identity', 'Content-Length': str(3 * MIB)}
        with self.assertRaisesRegex(ValueError, 'wire byte bound exceeded'):
            self.fetch(headers, 0, url=url)

    def test_invalid_declared_length_keeps_the_fixed_deadline(self):
        for raw in ('-1', '1e9', ' 5', ''):
            with self.subTest(raw=raw):
                self.assertIsNone(release_transport.declared_length({'Content-Length': raw}))

    def test_security_download_budget_scales_with_its_declared_length(self):
        from getzilla import security_acquisition as module
        url = 'https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip'
        payload = b'\0' * (8 * MIB)
        budget = release_transport.transfer_deadline(module.SECURITY_DEADLINE_SECONDS, len(payload))

        class Security(Response):
            status = 200

        for now, ok in ((100, True), (budget + 1, False)):
            response = Security(payload, {'Content-Length': str(len(payload))}, url)
            with self.subTest(now=now), mock.patch.object(module.urllib.request, 'build_opener') as build, \
                    mock.patch.object(module.time, 'monotonic', side_effect=clock(0, then=now)):
                build.return_value.open.return_value = response
                if ok:
                    self.assertEqual(module.fetch_public(url).body, payload)
                else:
                    with self.assertRaisesRegex(module.SecurityDataError, rf'{budget:.0f}-second budget: 0\.0 of 8\.0 MiB'):
                        module.fetch_public(url)

    def test_incomplete_security_body_reports_failure_without_success(self):
        from getzilla import security_acquisition as module
        url = 'https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip'

        class Security(Response):
            status = 200

        response = Security(b'x', {'Content-Length': '2'}, url)
        stream = io.StringIO()
        progress = release_transport.TransferProgress(stream, clock=clock(0, then=3))
        with release_transport.reporting(progress), \
                mock.patch.object(module.urllib.request, 'build_opener') as build:
            build.return_value.open.return_value = response
            with self.assertRaisesRegex(module.SecurityDataError, 'incomplete'):
                module.fetch_public(url)
        self.assertIn('     !! ', stream.getvalue())
        self.assertNotIn('     ok ', stream.getvalue())


class ProgressTests(unittest.TestCase):
    def test_transfer_shows_ticks_and_the_end_of_a_long_download(self):
        stream, now = io.StringIO(), [0.0]
        progress = release_transport.TransferProgress(stream, interval=5, clock=lambda: now[0])
        transfer = progress.transfer(NODE, 4 * MIB, 100)
        for second in (1, 6, 7, 12):
            now[0] = second
            transfer.advance(MIB)
        transfer.finish()
        lines = stream.getvalue().splitlines()
        self.assertEqual(lines, [
            '     .. nodejs.org node-v1.0.0-linux-x64.tar.gz 2.0/4.0 MiB, 0.33 MiB/s, 6 s, limit 100 s',
            '     .. nodejs.org node-v1.0.0-linux-x64.tar.gz 4.0/4.0 MiB, 0.33 MiB/s, 12 s, limit 100 s',
            '     ok nodejs.org node-v1.0.0-linux-x64.tar.gz 4.0/4.0 MiB, 0.33 MiB/s, 12 s',
        ])

    def test_quick_success_is_silent_and_a_stop_is_shown(self):
        stream, now = io.StringIO(), [0.0]
        progress = release_transport.TransferProgress(stream, clock=lambda: now[0])
        progress.transfer(NODE, None, 60).finish()
        self.assertEqual(stream.getvalue(), '')
        progress.transfer(NODE, None, 60).finish('deadline')
        self.assertTrue(stream.getvalue().startswith('     !! nodejs.org node-v1.0.0-linux-x64.tar.gz 0.0 MiB'))
        self.assertTrue(stream.getvalue().rstrip().endswith(': deadline'))

    def test_steps_print_only_while_reporting(self):
        stream = io.StringIO()
        release_transport.progress_step('silent')
        with release_transport.reporting(release_transport.TransferProgress(stream)):
            release_transport.progress_step('agent:qwen')
        release_transport.progress_step('silent again')
        self.assertRegex(stream.getvalue(), r'^\d\d:\d\d:\d\d -> agent:qwen\n$')


class MainOutputTests(unittest.TestCase):
    def run_main(self, argv, results):
        def fake_run_all(root, *, components=None, mirror=None, report=None):
            if report is not None:
                report(results[0])  # one result streams early, the rest come at the end
            return results

        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {'GETZILLA_STATE_HOME': home}), \
                mock.patch.object(updater, 'run_all', side_effect=fake_run_all), \
                mock.patch.object(updater, 'export_environment', return_value=[]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = updater.main(argv)
        return code, stdout.getvalue().splitlines()

    results = [
        updater.Result('agent:qwen:node', 'fail', json.dumps({'error': 'upstream release response exceeded total deadline: 1 MiB'})),
        updater.Result('agent:qwen:npm', 'fail', json.dumps({'error': 'missing verified prerequisite: node'})),
        updater.Result('osv:PyPI', 'ok', '1 KiB'),
    ]

    def test_each_result_prints_once_and_a_summary_groups_failures(self):
        code, lines = self.run_main(['--now'], self.results)
        self.assertEqual(code, 1)
        self.assertEqual([line.split(':')[0] for line in lines[:3]],
                         ['FAIL agent', 'FAIL agent', 'OK   osv'])
        self.assertEqual(sum('agent:qwen:node' in line for line in lines), 1)
        self.assertRegex(lines[3], r'^Done in 0 min \d+ s: 1 ok, 2 fail\.$')
        self.assertEqual(lines[4:], ['FAIL reasons:',
                                     '    1 x upstream release response exceeded total deadline',
                                     '    1 x missing verified prerequisite (follows a failure above)'])

    def test_quiet_keeps_only_fail_lines_without_a_summary(self):
        code, lines = self.run_main(['--quiet'], self.results)
        self.assertEqual(code, 1)
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(line.startswith('FAIL ') for line in lines))


class EntrypointTests(unittest.TestCase):
    def test_entrypoint_moves_to_the_project_venv_before_the_updater_loads(self):
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name == 'getzilla.updater':
                self.fail('updater loaded before interpreter handoff')
            return original_import(name, *args, **kwargs)

        with mock.patch.object(builtins, '__import__', side_effect=guarded_import), \
                mock.patch('getzilla.interpreter.reexec_in_project_venv', side_effect=SystemExit(17)), \
                mock.patch.object(sys, 'path', list(sys.path)):
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(str(ROOT / 'scripts/getzilla_update.py'), run_name='__main__')
        self.assertEqual(stopped.exception.code, 17)


class BootstrapEntrypointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.home = self.base / 'sdk'
        self.lock_root = self.home / '.getzilla/runtime/environment-bootstrap'
        self.script = self.home / 'scripts/getzilla_update.py'
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'scripts/getzilla_update.py', self.script)
        self.events = []

    def environment(self, home):
        python = home / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
        python.parent.mkdir(parents=True)
        python.write_text('', encoding='utf-8')
        return python

    def invoke(self, arguments=(), *, install_code=0, activate=True, environment=None,
               launch_error=False, closed_stdout=False, on_bootstrap=None):
        installer = self.home / 'scripts/getzilla_install_managed.py'
        python = self.home / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')

        def run(command, **kwargs):
            if str(installer) in command:
                self.assertEqual(command, [sys.executable, '-I', '-B', str(installer),
                                           '--environment-only', '--if-missing', '--home', str(self.home)])
                if launch_error:
                    raise OSError('fixture launcher unavailable')
                if install_code:
                    self.events.append('bootstrap')
                    return subprocess.CompletedProcess(command, install_code, 'fixture dependency unavailable\n')
                spec = importlib.util.spec_from_file_location('owned_installer', ROOT / 'scripts/getzilla_install_managed.py')
                cli = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(cli)

                def install(*args, **kwargs):
                    self.events.append('bootstrap')
                    if on_bootstrap is not None:
                        self.assertEqual(self.events.count('bootstrap'), 1,
                                         'one SDK started concurrent installers under distinct state homes')
                        on_bootstrap()
                    return self.environment(self.home) if activate else python

                output = io.StringIO()
                with mock.patch('getzilla.managed_software.ensure_python', return_value=sys.executable), \
                        mock.patch.object(cli, 'install_environment', side_effect=install), contextlib.redirect_stdout(output):
                    result = cli.main(command[4:])
                return subprocess.CompletedProcess(command, result, output.getvalue())
            self.events.append('child')
            self.assertEqual(command, [str(python), str(self.script), *arguments])
            self.assertTrue(python.is_file())
            self.assertFalse((self.base / 'state' / updater.LOCK_FILE).exists())
            self.assertFalse((self.lock_root / updater.LOCK_FILE).exists())
            self.assertEqual(kwargs['env']['GETZILLA_NO_VENV'], '1')
            return subprocess.CompletedProcess(command, 23)

        output, error = io.StringIO(), io.StringIO()
        if closed_stdout:
            output.close()
        environ = {'GETZILLA_STATE_HOME': str(self.base / 'state'),
                   'GETZILLA_HOME': str(self.base / 'other'), **(environment or {})}
        with mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(Path, 'home', return_value=self.base / 'user'), \
                mock.patch.object(sys, 'argv', [str(self.script), *arguments]), \
                mock.patch.object(sys, 'path', list(sys.path)), \
                mock.patch('getzilla.interpreter.subprocess.run', side_effect=run), \
                mock.patch.object(updater, 'run_all', return_value=[]) as update, \
                mock.patch.object(updater, 'export_environment', return_value=[]), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(str(self.script), run_name='__main__')
        return stopped.exception.code, '' if output.closed else output.getvalue(), error.getvalue(), update.call_count

    def test_absent_environment_bootstraps_before_components_and_propagates_child_status(self):
        code, _, _, updates = self.invoke(('--only', 'agents', '--only', 'jscpd'))
        self.assertEqual(code, 23)
        self.assertEqual(self.events, ['bootstrap', 'child'])
        self.assertEqual(updates, 0)
        self.assertFalse((self.base / 'state/update-state.json').exists())

    def test_other_checkout_environment_does_not_replace_the_updaters_own_environment(self):
        self.environment(self.base / 'other')
        code, _, _, updates = self.invoke()
        self.assertEqual(code, 23)
        self.assertEqual(self.events, ['bootstrap', 'child'])
        self.assertEqual(updates, 0)

    def test_bootstrap_failure_stops_before_updates_and_remains_visible_in_quiet_mode(self):
        code, output, error, updates = self.invoke(('--quiet',), install_code=7)
        self.assertEqual(code, 7)
        self.assertEqual(output, '')
        self.assertIn('fixture dependency unavailable', error)
        self.assertEqual(self.events, ['bootstrap'])
        self.assertEqual(updates, 0)

    def test_success_without_an_activated_interpreter_is_not_accepted(self):
        code, _, error, updates = self.invoke(activate=False)
        self.assertEqual(code, 1)
        self.assertIn('managed interpreter', error)
        self.assertEqual(self.events, ['bootstrap'])
        self.assertEqual(updates, 0)

    def test_installer_launch_failure_stops_before_updates(self):
        code, _, error, updates = self.invoke(launch_error=True)
        self.assertEqual(code, 1)
        self.assertIn('fixture launcher unavailable', error)
        self.assertEqual(updates, 0)

    def test_quiet_success_does_not_print_bootstrap_output(self):
        code, output, error, updates = self.invoke(('--quiet',))
        self.assertEqual(code, 23)
        self.assertEqual((output, error, updates), ('', '', 0))

    def test_closed_stdout_does_not_interrupt_successful_bootstrap(self):
        try:
            code, _, _, updates = self.invoke(closed_stdout=True)
        except ValueError as exc:
            self.fail(f'bootstrap did not reach the managed child: {exc}')
        self.assertEqual((code, self.events, updates), (23, ['bootstrap', 'child'], 0))

    def test_existing_environment_is_reused_without_bootstrap(self):
        self.environment(self.home)
        code, _, _, updates = self.invoke()
        self.assertEqual(code, 23)
        self.assertEqual(self.events, ['child'])
        self.assertEqual(updates, 0)

    def test_running_in_own_environment_does_not_start_another_process(self):
        self.environment(self.home)
        with mock.patch.object(sys, 'prefix', str(self.home / '.venv')):
            code, _, _, updates = self.invoke()
        self.assertEqual((code, self.events, updates), (0, [], 1))

    def test_explicit_opt_out_keeps_the_current_interpreter(self):
        code, _, _, updates = self.invoke(environment={'GETZILLA_NO_VENV': '1'})
        self.assertEqual((code, self.events, updates), (0, [], 1))

    def test_read_only_and_invalid_requests_have_no_bootstrap_effects(self):
        for arguments, expected in ((('--status',), 0), (('--stat',), 0),
                                    (('--help',), 0), (('-h',), 0), (('--only', 'invalid'), 2)):
            with self.subTest(arguments=arguments):
                code, _, _, updates = self.invoke(arguments)
                self.assertEqual((code, self.events, updates), (expected, [], 0))

    def test_offline_mirror_does_not_bootstrap_from_the_network(self):
        mirror = self.base / 'mirror'
        mirror.mkdir()
        code, _, _, updates = self.invoke(environment={'GETZILLA_UPDATE_MIRROR': str(mirror)})
        self.assertEqual((code, self.events, updates), (0, [], 1))

    def test_another_update_blocks_bootstrap_without_starting_components(self):
        with updater.update_lock(self.lock_root, 0) as acquired:
            self.assertTrue(acquired)
            code, _, _, updates = self.invoke()
        self.assertEqual((code, self.events, updates), (1, [], 0))

    def test_environment_created_while_waiting_for_the_lock_is_reused(self):
        original = updater.update_lock

        @contextlib.contextmanager
        def concurrent_activation(root, now):
            with original(root, now) as acquired:
                self.environment(self.home)
                yield acquired

        with mock.patch.object(updater, 'update_lock', concurrent_activation):
            code, _, _, updates = self.invoke()
        self.assertEqual((code, self.events, updates), (23, ['child'], 0))

    def test_distinct_state_homes_still_serialize_one_sdk_bootstrap(self):
        def competing_invocation():
            with mock.patch.dict(os.environ, {'GETZILLA_STATE_HOME': str(self.base / 'other-state')}):
                with self.assertRaises(SystemExit) as stopped:
                    interpreter.bootstrap_project_venv(self.home, quiet=True)
            self.assertEqual(stopped.exception.code, 1)

        code, _, _, updates = self.invoke(on_bootstrap=competing_invocation)
        self.assertEqual((code, self.events, updates), (23, ['bootstrap', 'child'], 0))

    def test_lost_activation_after_lock_release_refuses_ambient_updates(self):
        original = updater.update_lock

        @contextlib.contextmanager
        def remove_activation(root, now):
            with original(root, now) as acquired:
                yield acquired
            python = self.home / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
            python.unlink(missing_ok=True)

        with mock.patch.object(updater, 'update_lock', remove_activation):
            code, _, error, updates = self.invoke()
        self.assertEqual((code, self.events, updates), (1, ['bootstrap'], 0))
        self.assertIn('managed interpreter', error)

    def test_interrupted_updater_does_not_release_a_live_installers_activation_lock(self):
        release = self.base / 'release'
        fixture = self.home / 'scripts/getzilla_install_managed.py'
        fixture.write_text(
            'import os, runpy, sys, time\nfrom pathlib import Path\n'
            f'sys.path.insert(0, {str(ROOT / ".getzilla")!r})\n'
            'from getzilla import managed_environment, managed_software\n'
            f'base = Path({str(self.base)!r})\n'
            'started = base / (str(os.getpid()) + ".started")\n'
            'def install(*args, **kwargs):\n'
            '    started.write_text("entered", encoding="utf-8")\n'
            '    deadline = time.monotonic() + 15\n'
            '    while not (base / "release").exists():\n'
            '        if time.monotonic() >= deadline: raise OSError("fixture release timed out")\n'
            '        time.sleep(0.01)\n'
            '    return Path(sys.executable)\n'
            'managed_environment.install_environment = install\n'
            'managed_software.ensure_python = lambda *args, **kwargs: Path(sys.executable)\n'
            'try:\n'
            f'    runpy.run_path({str(ROOT / "scripts/getzilla_install_managed.py")!r}, run_name="__main__")\n'
            'finally:\n'
            '    if started.exists(): started.with_suffix(".finished").write_text("done", encoding="utf-8")\n',
            encoding='utf-8')
        probe = (f'import runpy, sys; sys.path.insert(0, {str(ROOT / ".getzilla")!r}); '
                 f'runpy.run_path({str(self.script)!r}, run_name="__main__")')
        environment = {key: value for key, value in os.environ.items()
                       if key not in {'GETZILLA_NO_VENV', 'GETZILLA_UPDATE_MIRROR'}}
        environment.update(GETZILLA_STATE_HOME=str(self.base / 'state'), GETZILLA_HOME=str(self.home))
        processes = []
        with contextlib.ExitStack() as stack:
            try:
                def start():
                    process = stack.enter_context(subprocess.Popen(
                        [sys.executable, '-I', '-B', '-c', probe], env=environment,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE))
                    processes.append(process)
                    return process

                first = start()
                deadline = time.monotonic() + 10
                while not list(self.base.glob('*.started')) and first.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(len(list(self.base.glob('*.started'))), 1, 'first installer did not enter')
                first.terminate()
                first.wait(timeout=10)
                second = start()
                deadline = time.monotonic() + 10
                while second.poll() is None and len(list(self.base.glob('*.started'))) == 1 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(len(list(self.base.glob('*.started'))), 1,
                                 'retry started another installer while the original installer was alive')
                self.assertEqual(second.poll(), 1, 'retry must refuse the live installer lock')
            finally:
                release.touch()
                # Orphan fixtures inherit stderr; drain it before removing their
                # directory, including while Windows still owns process handles.
                for process in processes:
                    try:
                        process.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=10)
                deadline = time.monotonic() + 10
                while any(not item.with_suffix('.finished').exists() for item in self.base.glob('*.started')):
                    if time.monotonic() >= deadline:
                        self.fail('test-owned installer did not finish after release')
                    time.sleep(0.01)


if __name__ == '__main__':
    unittest.main()
