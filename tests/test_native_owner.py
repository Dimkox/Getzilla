"""An inherited owner claim must name a live, observed controller ancestor."""
from __future__ import annotations

from contextlib import ExitStack
import copy
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
ENV_NAME = 'GETZILLA_WORKSPACE_OWNER'
BOOT = '12345678-1234-1234-1234-123456789abc'


def stat(pid, parent, start):
    return f'{pid} (controller with ) parentheses) ' + ' '.join(
        ['S', str(parent)] + ['0'] * 17 + [start]) + '\n'


class NativeOwnerTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.native_owner'),
                             'native owner contract is not implemented')
        self.owner = importlib.import_module('getzilla.native_owner')
        self.native = importlib.import_module('getzilla.native_process')
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='getzilla-native-owner-')))
        self.stack.enter_context(patch.dict(os.environ))
        os.environ.pop(ENV_NAME, None)
        self.files = {
            '/proc/self/stat': stat(400, 300, '40'),
            '/proc/400/stat': stat(400, 300, '40'),
            '/proc/300/stat': stat(300, 200, '30'),
            '/proc/200/stat': stat(200, 1, '20'),
            '/proc/sys/kernel/random/boot_id': BOOT,
        }
        self.stack.enter_context(patch.object(self.native.sys, 'platform', 'linux'))
        self.stack.enter_context(patch.object(self.native.os, 'getpid', return_value=400))
        self.stack.enter_context(patch.object(self.native.os, 'readlink', return_value='pid:[1234]'))
        self.stack.enter_context(patch.object(self.native, '_read', side_effect=self.read))
        self.stack.enter_context(patch.object(self.native.os, 'kill', side_effect=ProcessLookupError()))
        self.identity = {'pid': 200, 'start': '20', 'boot': BOOT, 'namespace': 'pid:[1234]'}
        self.claim = {'version': 1, 'workspace': str(self.root.resolve()),
                      'name': 'Codex_618.main', 'process': self.identity}

    def read(self, path):
        value = self.files.get(str(path), FileNotFoundError())
        if isinstance(value, Exception):
            raise value
        return value() if callable(value) else value

    def supply(self, claim=None):
        os.environ[ENV_NAME] = json.dumps(self.claim if claim is None else claim,
                                          ensure_ascii=False, separators=(',', ':'))

    def test_absent_claim_is_legacy_compatible_even_without_linux(self):
        with patch.object(self.native.sys, 'platform', 'win32'):
            self.assertIsNone(self.owner.observe(self.root))

    def test_prepare_captures_self_and_returns_only_one_environment_entry(self):
        before = dict(os.environ)
        result = self.owner.prepare_environment(self.root / '.', 'Codex_618.main')
        self.assertEqual(set(result), {ENV_NAME})
        self.assertEqual(json.loads(result[ENV_NAME]), {
            'version': 1, 'workspace': str(self.root.resolve()), 'name': 'Codex_618.main',
            'process': {'pid': 400, 'start': '40', 'boot': BOOT, 'namespace': 'pid:[1234]'},
        })
        self.assertEqual(dict(os.environ), before)

    def test_prepare_rejects_invalid_names_and_unobservable_self(self):
        for name in ('', 'a b', '../owner', '-owner', 'é', 'x' * 129, True, None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.owner.prepare_environment(self.root, name)
        self.files['/proc/400/stat'] = PermissionError()
        with self.assertRaises(ValueError):
            self.owner.prepare_environment(self.root, 'owner')

    def test_observe_accepts_stable_explicit_ancestor_without_transport_session(self):
        self.supply()
        for session in ('transport-A', 'transport-B'):
            with self.subTest(session=session), patch.dict(os.environ, {'GETZILLA_SESSION_ID': session}):
                self.assertEqual(self.owner.observe(self.root),
                                 {'name': 'Codex_618.main', 'process': self.identity})

    def test_observe_accepts_owner_itself(self):
        self.claim['process'] = {'pid': 400, 'start': '40', 'boot': BOOT, 'namespace': 'pid:[1234]'}
        self.supply()
        self.assertEqual(self.owner.observe(self.root),
                         {'name': 'Codex_618.main', 'process': self.claim['process']})

    def test_present_claim_requires_exact_closed_fields_and_types(self):
        invalid = [None, [], {}, {**self.claim, 'version': True}, {**self.claim, 'version': 1.0},
                   {**self.claim, 'version': 2}, {**self.claim, 'session_id': 'transport-A'},
                   {**self.claim, 'name': ' '}, {**self.claim, 'workspace': 1}]
        for field in self.claim:
            missing = copy.deepcopy(self.claim)
            del missing[field]
            invalid.append(missing)
        for process in (None, {}, {**self.identity, 'pid': True}, {**self.identity, 'pid': 0},
                        {**self.identity, 'pid': 2**31}, {**self.identity, 'pid': '200'},
                        {**self.identity, 'start': 20}, {**self.identity, 'start': ''},
                        {**self.identity, 'boot': 'unknown'}, {**self.identity, 'namespace': 'pid:1234'},
                        {**self.identity, 'extra': 1}):
            invalid.append({**self.claim, 'process': process})
        for claim in invalid:
            with self.subTest(claim=claim):
                os.environ[ENV_NAME] = json.dumps(claim)
                with self.assertRaises(ValueError):
                    self.owner.observe(self.root)

    def test_duplicate_malformed_and_deep_json_are_invalid_not_absent(self):
        raw = json.dumps(self.claim, separators=(',', ':'))
        for value in ('', '{', raw[:-1], raw + '{}',
                      raw.replace('"version":1', '"version":1,"version":1'),
                      raw.replace('"pid":200', '"pid":200,"pid":200'),
                      '[' * 1001 + '0' + ']' * 1001, '\ud800'):
            with self.subTest(value=value[:50]), patch.object(os, 'environ', {ENV_NAME: value}):
                with self.assertRaises(ValueError):
                    self.owner.observe(self.root)

    def test_workspace_must_match_the_resolved_caller_workspace(self):
        for workspace in (str(self.root / 'other'), str(self.root / 'child' / '..'), '.', ''):
            with self.subTest(workspace=workspace):
                self.supply({**self.claim, 'workspace': workspace})
                with self.assertRaises(ValueError):
                    self.owner.observe(self.root)

    def test_cap_counts_utf8_bytes_and_accepts_the_exact_boundary(self):
        unicode_root = self.root / ('é' * 40)
        unicode_root.mkdir()
        raw = json.dumps({**self.claim, 'workspace': str(unicode_root.resolve())},
                         ensure_ascii=False, separators=(',', ':'))
        os.environ[ENV_NAME] = raw + ' ' * (2048 - len(raw.encode('utf-8')))
        self.assertEqual(self.owner.observe(unicode_root)['process'], self.identity)
        os.environ[ENV_NAME] += ' '
        with self.assertRaises(ValueError):
            self.owner.observe(unicode_root)
        os.environ[ENV_NAME] = raw + ' ' * (2048 - len(raw))
        with self.assertRaises(ValueError):
            self.owner.observe(unicode_root)

    def test_prepare_refuses_claim_larger_than_the_transport_cap(self):
        with patch.object(Path, 'resolve', return_value=Path('/' + 'x' * 2048)):
            with self.assertRaises(ValueError):
                self.owner.prepare_environment(self.root, 'owner')

    def test_owner_reuse_domain_change_and_unknown_never_validate(self):
        self.supply()
        for bad in (stat(200, 1, '21'), PermissionError(), FileNotFoundError(),
                    'truncated', stat(201, 1, '20'), stat(200, 1, '20').replace(' S ', ' Z ')):
            with self.subTest(observation=bad):
                self.files['/proc/200/stat'] = bad
                with self.assertRaises(ValueError):
                    self.owner.observe(self.root)
        self.files['/proc/200/stat'] = stat(200, 1, '20')
        for field, value in (('boot', '87654321-1234-1234-1234-123456789abc'),
                             ('namespace', 'pid:[9999]')):
            self.supply({**self.claim, 'process': {**self.identity, field: value}})
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.owner.observe(self.root)
        self.supply()
        with patch.object(self.native, 'status', return_value='unknown'):
            with self.assertRaises(ValueError):
                self.owner.observe(self.root)

    def test_present_claim_fails_closed_on_unsupported_platform(self):
        self.supply()
        with patch.object(self.native.sys, 'platform', 'win32'):
            with self.assertRaises(ValueError):
                self.owner.observe(self.root)
            with self.assertRaises(ValueError):
                self.owner.prepare_environment(self.root, 'owner')

    def test_unrelated_missing_malformed_cyclic_or_truncated_ancestry_is_rejected(self):
        self.supply()
        for observation in (stat(300, 0, '30'), stat(300, 400, '30'), stat(300, -1, '30'),
                            stat(300, 2**31, '30'), stat(300, 'unknown', '30'),
                            stat(300, 200, '30').rstrip('\n'), '300 (parent) S 200',
                            PermissionError(), FileNotFoundError()):
            with self.subTest(observation=observation):
                self.files['/proc/300/stat'] = observation
                with self.assertRaises(ValueError):
                    self.owner.observe(self.root)

    def test_ancestry_and_intermediate_identity_must_stay_unchanged(self):
        self.supply()
        self.files['/proc/201/stat'] = stat(201, 200, '21')
        for changed in (stat(300, 201, '30'), stat(300, 200, '31')):
            observations = iter((stat(300, 200, '30'), changed))
            self.files['/proc/300/stat'] = lambda: next(observations, changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.owner.observe(self.root)

    def test_unbounded_ancestry_is_rejected(self):
        self.supply()
        self.files['/proc/300/stat'] = stat(300, 1000, '30')
        for pid in range(1000, 1200):
            self.files[f'/proc/{pid}/stat'] = stat(pid, pid + 1, str(pid))
        self.files['/proc/1200/stat'] = stat(1200, 200, '1200')
        with self.assertRaises(ValueError):
            self.owner.observe(self.root)


@unittest.skipUnless(sys.platform == 'linux', 'native owner observation requires Linux procfs')
class NativeOwnerProcessTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.native_owner'),
                             'native owner contract is not implemented')
        self.owner = importlib.import_module('getzilla.native_owner')
        self.native = importlib.import_module('getzilla.native_process')
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-native-owner-live-')))

    def child(self, mode, environment):
        return subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                               '--native-owner-child', mode, str(self.root)],
                              env={**os.environ, **environment}, text=True,
                              capture_output=True, timeout=10, check=False)

    def test_real_pre_exec_capture_preserves_pid_start_and_self_observation(self):
        result = self.child('prepare-exec', {})
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value['observation']['name'], 'ExecController')
        self.assertEqual(value['observation']['process'], value['identity'])
        self.assertEqual(value['pid'], value['identity']['pid'])

    def test_real_child_observes_the_inherited_controller_claim(self):
        environment = self.owner.prepare_environment(self.root, 'ParentController')
        claim = json.loads(environment[ENV_NAME])
        result = self.child('observe', environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value['observation'], {'name': 'ParentController', 'process': claim['process']})
        self.assertNotEqual(value['pid'], claim['process']['pid'])

    def test_real_live_sibling_is_not_an_owner_ancestor(self):
        sibling = subprocess.Popen([sys.executable, '-B', '-c', 'import sys; sys.stdin.buffer.read()'],
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            identity = self.native.capture(sibling.pid)
            claim = {'version': 1, 'workspace': str(self.root.resolve()),
                     'name': 'UnrelatedSibling', 'process': identity}
            result = self.child('observe', {ENV_NAME: json.dumps(claim)})
            self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
            self.assertNotIn('observation', json.loads(result.stdout))
            self.assertEqual(self.native.status(identity), 'live')
        finally:
            sibling.stdin.close()
            try:
                sibling.wait(timeout=3)
            except subprocess.TimeoutExpired:
                sibling.kill()
                sibling.wait(timeout=3)


def _child_main():
    from getzilla import native_owner, native_process
    root = Path(sys.argv[3])
    if sys.argv[2] == 'prepare-exec':
        environment = native_owner.prepare_environment(root, 'ExecController')
        os.execve(sys.executable, [sys.executable, '-B', str(Path(__file__).resolve()),
                                  '--native-owner-child', 'observe', str(root)],
                  {**os.environ, **environment})
    try:
        value = native_owner.observe(root)
    except ValueError as error:
        print(json.dumps({'error': str(error)}))
        return 3
    print(json.dumps({'observation': value, 'pid': os.getpid(),
                      'identity': native_process.capture(os.getpid())}))
    return 0


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--native-owner-child':
        raise SystemExit(_child_main())
    unittest.main()
