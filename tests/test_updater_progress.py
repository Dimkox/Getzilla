"""Updater progress, size-aware deadlines and complete release responses."""
import builtins
import contextlib
import gzip
import http.client
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import release_transport, updater  # noqa: E402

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


if __name__ == '__main__':
    unittest.main()
