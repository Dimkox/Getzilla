"""The ordinary CLI must correlate with startup without acquiring new authority."""
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from tests._support import PROJECT, project_copy
from tests.test_control_plane_sessions import prompt

sys.path.insert(0, str(PROJECT / '.getzilla'))
from getzilla import native_owner, session_takeover, state, workspace_lease


class CodexCliSessionTests(unittest.TestCase):
    owner = 'fixture-root'
    session_keys = ('GETZILLA_SESSION_ID', 'CLAUDE_CODE_SESSION_ID',
                    'CODEX_SESSION_ID', 'CODEX_THREAD_ID')

    def setUp(self):
        self.root = self.enterContext(project_copy(git=True))
        self.enterContext(patch.dict(os.environ))
        for key in (*self.session_keys, native_owner.ENV_NAME):
            os.environ.pop(key, None)
        self.route_id = prompt(self.root, self.owner, 'Fix the README spelling error')
        state.bind_session(self.owner)

    def invoke(self, script, arguments=(), *, environment=None, raw=None):
        env = dict(os.environ)
        for key in (*self.session_keys, native_owner.ENV_NAME):
            env.pop(key, None)
        env.update(environment or {})
        return subprocess.run([sys.executable, '-B', str(script), *arguments],
                              cwd=self.root, env=env, input=raw, capture_output=True,
                              text=True, encoding='utf-8', timeout=30, check=False)

    def cli(self, *arguments, environment=None):
        return self.invoke(PROJECT / 'scripts/getzilla_route.py', (*arguments, '--json'),
                           environment=environment)

    def hook(self, event, *, payload=None, environment=None, raw=None):
        if raw is None:
            data = {'cwd': str(self.root), 'hook_event_name': event,
                    'session_id': self.owner} if payload is None else payload
            raw = json.dumps(data)
        name = {'SessionStart': 'session_start.py', 'SessionEnd': 'session_end.py'}[event]
        result = self.invoke(self.root / '.getzilla/hooks' / name, ('--harness', 'codex'),
                             environment=environment, raw=raw)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        return (data.get('hookSpecificOutput') or {}).get('additionalContext', '')

    def canonical(self):
        return state.canonical_route(self.root, self.route_id)

    def authority(self):
        runtime = self.root / '.getzilla/runtime'
        names = {'active-route.json', 'active-change.json', 'agent-state.json',
                 workspace_lease.REQUIRED_FILE}
        return {path.relative_to(runtime).as_posix(): path.read_bytes()
                for path in runtime.rglob('*') if path.is_file() and
                (path.name in names or path.relative_to(runtime).parts[0] in
                 {'routes', 'sessions', 'changes', 'executions'})}

    def acquire_plain(self):
        original = self.canonical()
        self.hook('SessionEnd')
        context = self.hook('SessionStart')
        lease = workspace_lease.load(self.root)
        self.assertIsNotNone(lease, context)
        self.assertIsNone(lease['owner']['process'])
        self.assertEqual(lease['startup_session'], self.owner)
        self.assertEqual(lease['state'], 'owned')
        self.assertIsNone(lease['pending'])
        current = self.canonical()
        self.assertEqual(current['logical_task_id'], original['logical_task_id'])
        self.assertEqual(current['task'], original['task'])
        self.assertIn(self.route_id, context)

    def assert_selected(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), self.canonical())

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertTrue('No owned active route' in result.stderr or
                        'Route operation refused:' in result.stderr, result.stderr)

    def default_after_startup(self, environment):
        self.acquire_plain()
        before = self.authority()
        result = self.cli('--show', environment=environment)
        self.assertEqual(self.authority(), before)
        # The reported manual comparator runs after ordinary lookup, never before it.
        self.assert_selected(self.cli('--continue', self.route_id, '--session', self.owner))
        self.assertEqual(self.authority(), before)
        self.assert_selected(result)

    def test_actual_startup_then_cli_with_thread_identity(self):
        self.default_after_startup({'CODEX_THREAD_ID': self.owner})

    def test_actual_startup_then_cli_with_shared_session_identity(self):
        self.default_after_startup({'CODEX_SESSION_ID': self.owner})

    def test_shared_session_precedes_a_different_thread(self):
        self.default_after_startup({'CODEX_SESSION_ID': self.owner, 'CODEX_THREAD_ID': 'child-thread'})

    def test_explicit_and_existing_environment_precedence_is_preserved(self):
        self.acquire_plain()
        before = self.authority()
        cases = [
            (('--show', '--session', self.owner), {key: 'foreign' for key in self.session_keys}),
            (('--show',), {'GETZILLA_SESSION_ID': self.owner, 'CLAUDE_CODE_SESSION_ID': 'foreign',
                          'CODEX_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': 'foreign'}),
            (('--show',), {'CLAUDE_CODE_SESSION_ID': self.owner, 'CODEX_SESSION_ID': 'foreign',
                          'CODEX_THREAD_ID': 'foreign'}),
        ]
        for arguments, environment in cases:
            with self.subTest(arguments=arguments, environment=environment):
                self.assert_selected(self.cli(*arguments, environment=environment))
                self.assertEqual(self.authority(), before)

    def test_foreign_or_invalid_selected_identity_does_not_try_an_owned_fallback(self):
        self.acquire_plain()
        before = self.authority()
        for selected in ('foreign', 'invalid owner', 'manual'):
            for index, key in enumerate(self.session_keys[:-1]):
                environment = {lower: self.owner for lower in self.session_keys[index + 1:]}
                environment[key] = selected
                with self.subTest(key=key, selected=selected):
                    self.assert_refused(self.cli('--show', environment=environment))
                    self.assertEqual(self.authority(), before)
        self.assert_refused(self.cli('--show', '--session', 'foreign',
                                    environment={'CODEX_SESSION_ID': self.owner}))
        self.assert_refused(self.cli('--show', environment={
            'CODEX_SESSION_ID': '', 'CODEX_THREAD_ID': self.owner}))
        self.assertEqual(self.authority(), before)

    def test_no_identity_remains_unbound(self):
        self.acquire_plain()
        before = self.authority()
        self.assert_refused(self.cli('--show'))
        self.assert_refused(self.cli('--continue', self.route_id))
        self.assertEqual(self.authority(), before)

    def change(self, *arguments, environment=None):
        return self.invoke(PROJECT / 'scripts/getzilla_change.py', arguments, environment=environment)

    def test_change_cli_selects_the_session_like_the_route_cli(self):
        self.acquire_plain()
        refused = [
            {},
            {'CODEX_SESSION_ID': 'invalid owner', 'CODEX_THREAD_ID': self.owner},
            {'CODEX_SESSION_ID': '', 'CODEX_THREAD_ID': self.owner},
            {'CODEX_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': self.owner},
            {'CLAUDE_CODE_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': self.owner},
            {'GETZILLA_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': self.owner},
        ]
        before = self.authority()
        for environment in refused:
            with self.subTest(environment=environment):
                result = self.change('start', '--title', 'Thread of the owner', environment=environment)
                self.assertNotEqual(result.returncode, 0, result.stdout)
        refused = self.change('--session', 'foreign', 'start', '--title', 'Thread of the owner',
                              environment={'CODEX_THREAD_ID': self.owner})
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        self.assertEqual(self.authority(), before)
        environment = {'CODEX_THREAD_ID': self.owner}
        result = self.change('start', '--title', 'Thread of the owner', environment=environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        started = json.loads(result.stdout)
        self.assertEqual(started['route_id'], self.route_id)
        result = self.change('transition', started['change_id'], 'cancelled', '--reason', 'session test',
                             environment=environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'cancelled')

    def approve(self, *arguments, environment=None):
        return self.invoke(PROJECT / 'scripts/getzilla_approve.py', arguments, environment=environment)

    def test_approve_cli_selects_the_session_like_the_route_cli(self):
        self.acquire_plain()
        command = ('protected-path', '--reason', 'Thread of the owner', '--source', 'explicit-user-consent',
                   '--action', 'protected-path-write', '--resource', 'README.md')
        refused = [
            {},
            {'CODEX_SESSION_ID': 'invalid owner', 'CODEX_THREAD_ID': self.owner},
            {'CODEX_SESSION_ID': '', 'CODEX_THREAD_ID': self.owner},
            {'CODEX_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': self.owner},
            {'CLAUDE_CODE_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': self.owner},
            {'GETZILLA_SESSION_ID': 'foreign', 'CODEX_THREAD_ID': self.owner},
        ]
        before = self.authority()
        for environment in refused:
            with self.subTest(environment=environment):
                result = self.approve(*command, environment=environment)
                self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.authority(), before)
        result = self.approve(*command, environment={'CODEX_THREAD_ID': self.owner})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['route_id'], self.route_id)

    def test_hook_payload_keeps_precedence_over_cli_environment(self):
        self.acquire_plain()
        before = self.authority()
        environment = {'CODEX_SESSION_ID': self.owner, 'CODEX_THREAD_ID': self.owner}
        base = {'cwd': str(self.root), 'hook_event_name': 'SessionStart'}
        for fields in ({'session_id': 'foreign'}, {'sessionId': 'foreign'},
                       {'session_id': 'invalid owner'}, {'thread_id': self.owner}, {}):
            with self.subTest(fields=fields):
                context = self.hook('SessionStart', payload={**base, **fields}, environment=environment)
                self.assertNotIn(' Active route ', context)
                self.assertEqual(self.authority(), before)
        for raw in ('', '{malformed'):
            with self.subTest(raw=raw):
                context = self.hook('SessionStart', raw=raw, environment=environment)
                self.assertNotIn(' Active route ', context)
                self.assertEqual(self.authority(), before)
        context = self.hook('SessionStart', payload={**base, 'sessionId': self.owner},
                            environment={'CODEX_SESSION_ID': 'foreign'})
        self.assertIn(self.route_id, context)
        self.assertEqual(self.canonical()['session_id'], self.owner)

    def test_foreign_plain_holder_remains_unconfirmed_and_unchanged(self):
        self.acquire_plain()
        before = self.authority()
        environment = {'CODEX_SESSION_ID': 'incoming'}
        context = self.hook('SessionStart', payload={'cwd': str(self.root),
                            'hook_event_name': 'SessionStart', 'session_id': 'incoming'},
                            environment=environment)
        self.assertIn('live or unconfirmed', context)
        self.assertNotIn(f'--continue {self.route_id} --session incoming', context)
        self.assert_refused(self.cli('--show', environment=environment))
        self.assert_refused(self.cli('--continue', self.route_id, environment=environment))
        self.assertEqual(self.authority(), before)

    def test_missing_required_marker_cannot_be_repaired_by_session_fallback(self):
        self.acquire_plain()
        (self.root / '.getzilla/runtime' / workspace_lease.REQUIRED_FILE).unlink()
        before = self.authority()
        environment = {'CODEX_SESSION_ID': self.owner}
        context = self.hook('SessionStart', environment=environment)
        self.assertNotIn(f'--continue {self.route_id} --session {self.owner}', context)
        self.assert_refused(self.cli('--show', environment=environment))
        self.assert_refused(self.cli('--continue', self.route_id, environment=environment))
        self.assertEqual(self.authority(), before)

    def test_pending_publication_cannot_be_selected_or_replayed_by_cli(self):
        self.hook('SessionEnd')
        with patch.object(state, '_commit_route', side_effect=OSError('publication interrupted')):
            with self.assertRaisesRegex(OSError, 'publication interrupted'):
                session_takeover.acquire(self.root)
        self.assertIsNotNone(workspace_lease.load(self.root)['pending'])
        before = self.authority()
        environment = {'CODEX_SESSION_ID': self.owner}
        self.assert_refused(self.cli('--show', environment=environment))
        self.assert_refused(self.cli('--continue', self.route_id, environment=environment))
        self.assertEqual(self.authority(), before)

    def test_same_owner_refusal_names_supported_concrete_continue_command(self):
        canonical = self.canonical()
        pointer = state._session_pointer(self.root, self.owner)
        wrong = json.loads(pointer.read_text(encoding='utf-8'))
        wrong['authority_epoch'] += 1
        state.durable_json(self.root, pointer, wrong)
        before = self.authority()
        context = self.hook('SessionStart')
        self.assertIn('workspace caller pointer authority unavailable', context)
        self.assertEqual(self.authority(), before)
        result = self.cli('--show', environment={'CODEX_SESSION_ID': self.owner})
        self.assertEqual(self.authority(), before)
        continued = self.cli('--continue', self.route_id, '--session', self.owner)
        self.assert_selected(continued)
        self.assertEqual(self.canonical(), canonical)
        self.assertIsNone(workspace_lease.load(self.root))
        command = f'python3 scripts/getzilla_route.py --continue {self.route_id} --session {self.owner}'
        self.assertIn(command, context)
        self.assert_refused(result)
        self.assertIn(command, result.stderr)

    def test_foreign_or_missing_canonical_has_no_same_owner_command(self):
        before = self.authority()
        context = self.hook('SessionStart', payload={'cwd': str(self.root),
                            'hook_event_name': 'SessionStart', 'session_id': 'incoming'})
        self.assertNotIn(f'--continue {self.route_id} --session incoming', context)
        self.assertEqual(self.authority(), before)
        canonical = self.root / '.getzilla/runtime/routes' / f'{self.route_id}.json'
        canonical.unlink()
        before = self.authority()
        context = self.hook('SessionStart')
        self.assertNotIn(f'--continue {self.route_id} --session {self.owner}', context)
        self.assertEqual(self.authority(), before)


if __name__ == '__main__':
    unittest.main()
