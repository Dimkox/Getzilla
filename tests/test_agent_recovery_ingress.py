"""Successor recovery passes only its closed command through the normal policy."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from getzilla import execution, policy, state
from tests.execution_contract_support import owned_route


class AgentRecoveryIngressTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-reap-ingress-')))
        self.enterContext(patch.dict(os.environ, {'GETZILLA_SESSION_ID': 'owner-A'}))
        self.addCleanup(state.bind_session, None)
        config = self.root / '.getzilla/config'
        config.mkdir(parents=True)
        (config / 'policy.json').write_text('{"schema_version": 2}')
        owned_route(self.root, session='owner-A')
        self.command = ('python3 scripts/getzilla_agent.py reap --agent-id worker-1 '
                        '--generation generation-1 --route-id recovery-route --task-id task-1')
        state.bind_session('successor-B')

    def evaluate(self, command, **kwargs):
        return policy.evaluate_pre_tool(self.root, {'tool_name': 'Bash', 'tool_input': {'command': command}},
                                        execution_cwd=kwargs.get('cwd', self.root))

    def test_identified_successor_can_invoke_only_bounded_reap(self):
        for suffix in ('', ' --heartbeat-seconds 1', ' --heartbeat-seconds 180', ' --heartbeat-seconds 86400'):
            with self.subTest(suffix=suffix):
                allowed, reason = self.evaluate(self.command + suffix)
                self.assertTrue(allowed, reason)
        self.assertIsNone(state.get_active_route(self.root))
        for tool in ('Write', 'Edit'):
            self.assertFalse(policy.evaluate_pre_tool(self.root, {
                'tool_name': tool, 'tool_input': {'file_path': 'ordinary.txt', 'content': 'fixture'},
            })[0])
        self.assertFalse(self.evaluate('python3 scripts/ordinary.py')[0])

    def test_wrappers_compounds_unknown_cwd_and_non_reap_actions_remain_denied(self):
        forms = [
            'env ' + self.command, 'X=1 ' + self.command, '/tmp/python3 ' + self.command[8:],
            self.command.replace('python3 ', 'python3 -I ', 1),
            self.command + '; true', self.command + ' && true', self.command + '\ntrue',
            self.command + ' > ordinary.txt', self.command + ' --root /tmp',
            self.command + ' --session-id owner-A', self.command + ' --generation duplicate',
            self.command.replace('--agent-id worker-1 ', ''),
            self.command.replace('worker-1', '$(id)'), self.command.replace('worker-1', 'unknown'),
            self.command.replace('worker-1', 'x' * 129),
        ]
        forms.extend(self.command.replace('reap', action) for action in ('start', 'bind-native', 'resume', 'terminated'))
        forms.extend(self.command + ' --heartbeat-seconds ' + value
                     for value in ('0', '-1', '86401', 'nan', '1.5', '1e2'))
        for command in forms:
            with self.subTest(command=command):
                self.assertFalse(self.evaluate(command)[0])
        self.assertFalse(self.evaluate(self.command, cwd=None)[0])
        self.assertFalse(self.evaluate(self.command, cwd=self.root / 'other')[0])

    def test_trust_and_symlink_secret_guards_still_run(self):
        with patch.object(policy, 'check_tool_trust', return_value=(False, 'fixture trust refusal')):
            self.assertEqual(self.evaluate(self.command), (False, 'fixture trust refusal'))
        scripts = self.root / 'scripts'
        scripts.mkdir()
        secret = self.root / '.env'
        secret.write_text('SYNTHETIC_FIXTURE_ONLY=not-a-credential\n')
        (scripts / 'getzilla_agent.py').symlink_to(secret)
        allowed, reason = self.evaluate(self.command)
        self.assertFalse(allowed)
        self.assertIn('secret', reason.lower())

    def test_reap_control_preserves_stop_and_does_not_authorize_normal_work(self):
        from getzilla import execution_store
        state.bind_session('owner-A')
        execution.stop(self.root, execution.trusted_caller(self.root))
        before = execution_store.load_registry(self.root)
        allowed, reason = self.evaluate(self.command)
        self.assertTrue(allowed, reason)
        allowed, reason = self.evaluate('python3 scripts/ordinary.py')
        self.assertFalse(allowed)
        self.assertIn('execution_stopped', reason)
        self.assertEqual(execution_store.load_registry(self.root), before)
