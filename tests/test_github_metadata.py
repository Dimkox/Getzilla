"""Offline boundaries for the fixed anonymous metadata leaf, not provider proof."""
from __future__ import annotations

import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import ssl
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))


class Response(io.BytesIO):
    def __init__(self, body=b'{"id":1}', headers=None, status=200, finish=None):
        super().__init__(body)
        self.headers, self.status, self.finish = headers or {}, status, finish

    def read(self, size=-1):
        result = super().read(size)
        if not result and self.finish:
            self.finish()
        return result


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.github_metadata'),
                             'core has no bounded anonymous metadata transport')
        self.module = importlib.import_module('getzilla.github_metadata')
        self.clock = [10.0]
        clock_patch = patch.object(self.module, 'time', SimpleNamespace(monotonic=lambda: self.clock[0]))
        clock_patch.start()
        self.addCleanup(clock_patch.stop)

    def frame(self, body=b'{"id":1}', status=200):
        return struct.pack('!II', status, len(body)) + body

    def test_only_fixed_endpoints_are_built_from_typed_operands(self):
        metadata = self.module.AnonymousGitHubMetadata('Dimkox/Getzilla')
        with patch.object(self.module, '_run_owned', return_value=self.frame()) as worker:
            for method, args, suffix in (('repository', (), ''), ('pull', (622,), '/pulls/622'),
                                        ('commit', ('a' * 40,), '/git/commits/' + 'a' * 40),
                                        ('tag_ref', ('v2.3.1',), '/git/ref/tags/v2.3.1'),
                                        ('tag_object', ('b' * 40,), '/git/tags/' + 'b' * 40),
                                        ('release', ('v2.3.1',), '/releases/tags/v2.3.1'),
                                        ('release_asset', (123,), '/releases/assets/123')):
                self.assertEqual(getattr(metadata, method)(*args), {'id': 1})
                payload, deadline = worker.call_args.args
                url, remaining, maximum = self.module._decode_request(payload)
                self.assertEqual(url, 'https://api.github.com/repos/Dimkox/Getzilla' + suffix)
                self.assertEqual(deadline, 15.0)
                self.assertLessEqual(remaining, 5)
                self.assertEqual(maximum, 1048576)
        for slug in ('', '../repo', 'owner/..', 'owner/repo/path', 'owner/repo?x',
                     'owner%2fother/repo', 'owner/repo#x', 'owner/рroject', None):
            with self.subTest(slug=slug), self.assertRaises(self.module.MetadataUnavailable):
                self.module.AnonymousGitHubMetadata(slug)
        with patch.object(self.module, '_run_owned') as worker:
            for method, argument in (('pull', True), ('pull', 0), ('pull', '1'),
                                     ('commit', 'main'), ('commit', 'A' * 40),
                                     ('tag_ref', 'v2.3.1/../main'), ('tag_ref', 'main'),
                                     ('release', 'v2.3.1?x=y'), ('tag_object', 'main'),
                                     ('release_asset', True), ('release_asset', -1)):
                with self.subTest(method=method, argument=argument), self.assertRaises(self.module.MetadataUnavailable):
                    getattr(self.module.AnonymousGitHubMetadata('o/r'), method)(argument)
            worker.assert_not_called()

    def test_json_limits_duplicates_and_object_shape(self):
        invalid = (b'', b'[]', b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1.5}',
                   b'{"a":9223372036854775808}', b'{"a":"\\ud800"}', b'\xff',
                   b'[' * 25 + b'0' + b']' * 25,
                   json.dumps({'a': 'x' * 65537}).encode(), json.dumps({'a': [0] * 4097}).encode())
        for raw in invalid:
            with self.subTest(raw=raw[:40]), patch.object(self.module, '_run_owned', return_value=self.frame(raw)):
                with self.assertRaises(self.module.MetadataUnavailable):
                    self.module.AnonymousGitHubMetadata('o/r').repository()

    def test_request_count_bytes_and_original_deadline_are_shared(self):
        metadata = self.module.AnonymousGitHubMetadata('o/r')
        with patch.object(self.module, '_run_owned', return_value=self.frame()) as worker:
            for _ in range(14):
                metadata.repository()
            with self.assertRaises(self.module.MetadataUnavailable):
                metadata.pull(1)
            self.assertEqual(worker.call_count, 14)
        body = b'{"id":1}' + b' ' * (1048576 - 8)
        metadata = self.module.AnonymousGitHubMetadata('o/r')
        with patch.object(self.module, '_run_owned', return_value=self.frame(body)) as worker:
            for _ in range(4):
                metadata.repository()
            with self.assertRaises(self.module.MetadataUnavailable):
                metadata.repository()
            self.assertEqual(worker.call_count, 4)
        metadata = self.module.AnonymousGitHubMetadata('o/r')
        with patch.object(self.module, '_run_owned', return_value=self.frame()) as worker:
            self.clock[0] = 29
            metadata.repository()
            self.assertEqual(worker.call_args.args[1], 30)
            self.clock[0] = 30
            with self.assertRaises(self.module.MetadataUnavailable):
                metadata.repository()
            self.assertEqual(worker.call_count, 1)

    def test_every_failure_poisoned_session_prevents_another_worker(self):
        for framed in (b'bad', self.frame(status=404), self.frame() + b' ', self.frame(b'null')):
            metadata = self.module.AnonymousGitHubMetadata('o/r')
            with self.subTest(framed=framed), patch.object(self.module, '_run_owned', return_value=framed) as worker:
                for _ in range(2):
                    with self.assertRaises(self.module.MetadataUnavailable):
                        metadata.repository()
                self.assertEqual(worker.call_count, 1)

    def test_late_exchange_or_parent_parse_cannot_return_metadata(self):
        for stage in ('exchange', 'parse'):
            self.clock[0] = 10
            metadata = self.module.AnonymousGitHubMetadata('o/r')
            original = self.module._json
            def later(*args, **kwargs):
                result = self.frame() if stage == 'exchange' else original(*args, **kwargs)
                self.clock[0] = 15
                return result
            with self.subTest(stage=stage), patch.object(self.module, '_run_owned', return_value=self.frame()), \
                    patch.object(self.module, '_run_owned' if stage == 'exchange' else '_json', side_effect=later):
                with self.assertRaisesRegex(self.module.MetadataUnavailable, 'deadline'):
                    metadata.repository()

    def test_response_eof_length_encoding_and_size_are_checked(self):
        url = 'https://api.github.com/repos/o/r'
        cases = (Response(), Response(finish=lambda: self.clock.__setitem__(0, 15)),
                 Response(headers={'Content-Length': '99'}), Response(headers={'Content-Length': '9999999'}),
                 Response(headers={'Content-Encoding': 'gzip'}), Response(status=206), Response(b'x' * 33))
        for index, response in enumerate(cases):
            self.clock[0] = 10
            opener = Mock(open=Mock(return_value=response))
            with self.subTest(case=index):
                if index == 0:
                    self.assertEqual(self.module._read_response(opener, url, 15, 32), b'{"id":1}')
                else:
                    with self.assertRaises(self.module.MetadataUnavailable):
                        self.module._read_response(opener, url, 15, 32)
                self.assertTrue(response.closed)
                request = opener.open.call_args.args[0]
                self.assertEqual(request.get_method(), 'GET')
                self.assertNotIn('Authorization', request.headers)
                self.assertNotIn('Cookie', request.headers)
                self.assertEqual(request.get_header('Accept-encoding'), 'identity')

    def test_opener_has_verified_tls_no_proxy_and_no_redirect(self):
        with patch.object(self.module.urllib.request, 'build_opener') as build:
            self.module._opener()
        proxy, redirect, https = build.call_args.args
        self.assertEqual(proxy.proxies, {})
        self.assertTrue(https._context.check_hostname)
        self.assertEqual(https._context.verify_mode, ssl.CERT_REQUIRED)
        with self.assertRaisesRegex(self.module.MetadataUnavailable, 'redirect'):
            redirect.redirect_request(None, None, 302, '', {}, 'https://api.github.com/repos/other/r')

    def test_worker_input_cannot_override_scope_headers_or_limits(self):
        valid = {'repository': 'o/r', 'operation': 'repository', 'argument': None,
                 'remaining_ns': 1000000000, 'maximum': 32}
        for change in ({'url': 'https://example.invalid'}, {'headers': {'Authorization': 'test-only'}},
                       {'remaining_ns': True}, {'remaining_ns': 5000000001}, {'maximum': 0},
                       {'operation': 'delete'}, {'repository': 'o/../r'}, {'argument': 1}):
            with self.subTest(change=change), self.assertRaises(self.module.MetadataUnavailable):
                self.module._decode_request(json.dumps({**valid, **change}).encode())

    def test_fixed_bootstrap_and_early_unsupported_platform(self):
        command = self.module._command()
        self.assertEqual(command[:5], [sys.executable, '-I', '-S', '-B', '-c'])
        self.assertEqual(command[-1], str(ROOT / '.getzilla'))
        self.assertIn('from getzilla.github_metadata import _worker_main', command[-2])
        # The worker removes the variable that the system adds, before it loads the package.
        self.assertTrue(command[-2].startswith('import os;os.environ.pop("__CF_USER_TEXT_ENCODING",None);'))
        with patch.object(self.module, 'os', SimpleNamespace(name='nt')), patch.object(self.module.subprocess, 'Popen') as launch:
            with self.assertRaises(self.module.MetadataUnavailable):
                self.module.AnonymousGitHubMetadata('o/r').repository()
            launch.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'owned POSIX IPC controls; unsupported refusal is portable')
    def test_cleanup_attempts_reap_and_all_pipes_after_signal_or_close_error(self):
        streams = [Mock() for _ in range(3)]
        streams[0].close.side_effect = OSError('close')
        proc = SimpleNamespace(stdin=streams[0], stdout=streams[1], stderr=streams[2], pid=123, returncode=None)
        proc.wait = Mock(side_effect=lambda **kwargs: setattr(proc, 'returncode', 0))
        with patch.object(self.module.subprocess, 'Popen', return_value=proc) as launch, \
                patch.object(self.module.os, 'set_blocking', side_effect=OSError('setup')), \
                patch.object(self.module.os, 'killpg', side_effect=PermissionError('signal')):
            with self.assertRaisesRegex(self.module.MetadataUnavailable, 'cleanup'):
                self.module._run_owned(b'{}', 15)
        self.assertEqual(proc.wait.call_count, 1)
        self.assertLessEqual(proc.wait.call_args.kwargs['timeout'], 5)
        for stream in streams:
            stream.close.assert_called_once()
        self.assertEqual(launch.call_args.kwargs['env'], {'PATH': os.defpath, 'LANG': 'C.UTF-8'})
        self.assertTrue(launch.call_args.kwargs['start_new_session'])

    def test_actual_loaded_module_is_in_policy_binding(self):
        from getzilla.closed_loader_source import module_source
        from getzilla.verification_policy_source import implementation_source_binding
        self.assertEqual(implementation_source_binding()['github_metadata.py'],
                         hashlib.sha256(module_source(self.module)).hexdigest())
