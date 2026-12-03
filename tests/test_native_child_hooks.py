"""Native child events retain the generation issued at their accepted start."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests._support import PROJECT, activate_owned_route

sys.path.insert(0, str(PROJECT / '.getzilla'))
from getzilla import agent_lifecycle, continuity, native_owner, session_takeover, state


HOOK_SUBPROCESS_TIMEOUT_SECONDS = 15


class NativeChildHookTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='getzilla-native-child-'))).resolve()
        for directory in ('getzilla', 'hooks', 'config'):
            shutil.copytree(PROJECT / '.getzilla' / directory, self.root / '.getzilla' / directory,
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (self.root / 'scripts').mkdir()
        shutil.copyfile(PROJECT / 'scripts/getzilla_hook.py', self.root / 'scripts/getzilla_hook.py')
        self.enterContext(patch.dict(os.environ))
        for key in ('GETZILLA_SESSION_ID', 'CLAUDE_CODE_SESSION_ID', native_owner.ENV_NAME,
                    'CLAUDE_PROJECT_DIR', 'QWEN_PROJECT_DIR', 'GEMINI_PROJECT_DIR'):
            os.environ.pop(key, None)
        self.addCleanup(state._SESSION.reset, state._SESSION.set(None))
        self.route = {
            'route_id': 'native-route', 'session_id': 'native-session', 'origin_session_id': 'native-session',
            'task': 'Verify immutable native child enrollment.', 'task_context_version': 1,
            'logical_task_id': 'task:native-child', 'authority_epoch': 0, 'state_revision': 0,
            'workspace': str(self.root), 'context': continuity.new_context(), 'status': 'implementing',
            'risk': 'low', 'delivery_lane': 'light', 'write_agent': 'general_implementer',
            'allowed_agents': ['general_implementer', 'repo_explorer'],
        }
        activate_owned_route(self.root, self.route)
        if sys.platform == 'linux':
            os.environ.update(native_owner.prepare_environment(self.root, 'native-hook-test-controller'))
        else:
            # A released fixture lease admits an ordinary unobserved holder on
            # platforms where native process observation is unsupported.
            bootstrap = {'name': 'bootstrap', 'process': {
                'pid': 200, 'start': '2000', 'boot': '12345678-1234-1234-1234-123456789abc',
                'namespace': 'pid:[1234]',
            }}
            with patch.object(native_owner, 'observe', return_value=bootstrap):
                session_takeover.acquire(self.root)
                session_takeover.release(self.root)
        session_takeover.acquire(self.root)
        self.payload = {'cwd': str(self.root), 'session_id': 'native-session', 'agent_id': 'native-child',
                        'agent_type': 'general_implementer', 'tool_name': 'Write',
                        'tool_input': {'file_path': str(self.root / 'child-output.py'), 'content': 'value = 1'}}

    def hook(self, event, *, payload=None, harness='codex', raw=None):
        request = {**(self.payload if payload is None else payload), 'hook_event_name': event}
        script = {'SubagentStart': 'subagent_start.py', 'PreToolUse': 'pre_tool_use.py',
                  'PostToolUse': 'post_tool_use.py', 'SubagentStop': 'subagent_stop.py'}[event]
        proc = subprocess.run([sys.executable, '-B', str(self.root / 'scripts/getzilla_hook.py'),
                               '--script', '.getzilla/hooks/' + script, '--harness', harness],
                              input=json.dumps(request).encode() if raw is None else raw, capture_output=True, cwd=self.root,
                              timeout=HOOK_SUBPROCESS_TIMEOUT_SECONDS, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors='replace'))
        return json.loads(proc.stdout)

    def start(self, **identity):
        payload = {**self.payload, **identity}
        self.assertIn('hookSpecificOutput', self.hook('SubagentStart', payload=payload))
        return state.get_agent_state(self.root)['active'][payload['agent_id']]

    def ledger(self):
        return state.agent_state_path(self.root).read_bytes()

    def event(self, record, event, **values):
        return agent_lifecycle.update_agent(self.root, 'native-child', record['generation'],
                                             record['route_id'], record['task_id'], event, **values)

    def assert_fenced(self, payload=None, *, harness='codex'):
        before = self.ledger()
        self.assertEqual(self.hook('PreToolUse', payload=payload, harness=harness)
                         .get('hookSpecificOutput', {}).get('permissionDecision'), 'deny')
        self.assertEqual(self.ledger(), before)
        for event in ('PostToolUse', 'SubagentStop', 'SubagentStart'):
            self.assertNotIn('hookSpecificOutput', self.hook(event, payload=payload, harness=harness))
            self.assertEqual(self.ledger(), before, event)

    def test_real_adapter_lifecycle_needs_no_generation_in_native_payload(self):
        record = self.start()
        self.assertNotIn('generation', self.payload)
        tool_payload = {key: value for key, value in self.payload.items() if key != 'agent_type'}
        self.assertEqual(self.hook('PreToolUse', payload=tool_payload), {})
        self.assertEqual(state.get_agent_state(self.root)['active']['native-child']['activity'], 'tool')
        self.hook('PostToolUse', payload=tool_payload)
        self.assertEqual(state.get_agent_state(self.root)['active']['native-child']['activity'], 'idle')
        self.assertEqual(self.hook('SubagentStop'), {})
        ledger = state.get_agent_state(self.root)
        self.assertNotIn('native-child', ledger['active'])
        self.assertEqual(ledger['history'][-1]['generation'], record['generation'])
        self.assert_fenced()
        self.start(agent_id='fresh-native-child')

    @unittest.skipIf(os.name == 'nt', 'exercises the generated POSIX command launcher')
    def test_configured_codex_child_lifecycle_needs_no_manual_generation(self):
        hooks = json.loads((PROJECT / '.codex/hooks.json').read_text())['hooks']
        tools = self.root / 'controlled-bin'
        tools.mkdir()
        shell = shutil.which('sh')
        self.assertIsNotNone(shell)
        for name, executable in (('sh', shell), ('python3', sys.executable)):
            (tools / name).symlink_to(executable)
        environment = {**os.environ, 'PATH': str(tools)}

        def configured(event):
            outputs = []
            payload = {**self.payload, 'hook_event_name': event}
            for group in hooks.get(event, []):
                for hook in group['hooks']:
                    process = subprocess.run([shell, '-c', hook['command']], cwd=self.root,
                                             env=environment, input=json.dumps(payload),
                                             capture_output=True, text=True, timeout=15, check=False)
                    self.assertEqual(process.returncode, 0, process.stderr)
                    if process.stdout.strip():
                        outputs.append(json.loads(process.stdout))
            return outputs

        self.assertNotIn('generation', self.payload)
        configured('SubagentStart')
        self.assertIn('native-child', state.get_agent_state(self.root)['active'])
        self.assertEqual(configured('PreToolUse'), [{}])
        self.assertEqual(state.get_agent_state(self.root)['active']['native-child']['activity'], 'tool')
        configured('PostToolUse')
        self.assertEqual(state.get_agent_state(self.root)['active']['native-child']['activity'], 'idle')
        configured('SubagentStop')
        self.assertNotIn('native-child', state.get_agent_state(self.root)['active'])
        before = self.ledger()
        self.assertEqual(configured('PreToolUse')[0]['hookSpecificOutput']['permissionDecision'], 'deny')
        self.assertEqual(self.ledger(), before)

    def test_resume_cannot_refresh_native_enrollment_even_with_current_payload_token(self):
        record = self.start()
        requested = self.event(record, 'interrupt-request')
        self.event(record, 'interrupt-ack', request_id=requested['interrupt_request']['request_id'])
        resumed = self.event(record, 'resume')
        self.assertNotEqual(resumed['generation'], record['generation'])
        self.assert_fenced()
        self.assert_fenced({**self.payload, 'generation': resumed['generation']})
        self.assertNotIn('hookSpecificOutput', self.hook('SubagentStart',
                         payload={**self.payload, 'agent_id': 'another-writer'}))
        self.assertEqual(set(state.get_agent_state(self.root)['active']), {'native-child'})

    def test_coherent_epoch_change_cannot_rebind_an_old_native_instance(self):
        record = self.start()
        route = state.canonical_route(self.root, self.route['route_id'])
        changed = continuity._changed(route)
        changed['authority_epoch'] += 1
        changed['handoff']['from_epoch'] = route['authority_epoch']
        changed['handoff']['from_revision'] = route['state_revision']
        ledger = state.get_agent_state(self.root)
        ledger['workspace_lease']['epoch'] = changed['authority_epoch']
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        state._commit_route(self.root, changed, expected=route)
        self.assert_fenced({**self.payload, 'generation': record['generation']})

    def test_identity_aliases_missing_identity_and_role_only_children_refuse(self):
        record = self.start()
        invalid = [
            {**self.payload, 'agentId': 'other'}, {**self.payload, 'sessionId': 'other'},
            {**self.payload, 'agent_id': None}, {**self.payload, 'agent_id': ''},
            {**self.payload, 'agent_id': ['native-child']}, {**self.payload, 'session_id': None},
            {key: value for key, value in self.payload.items() if key != 'agent_id'},
        ]
        for payload in invalid:
            with self.subTest(payload=payload):
                self.assert_fenced({**payload, 'generation': record['generation']})
        self.assert_fenced({**self.payload, 'generation': record['generation']}, harness='claude')

    @unittest.skipUnless(sys.platform == 'linux', 'real native owner observation requires Linux')
    def test_same_observed_owner_with_another_transport_does_not_alias_child(self):
        record = self.start()
        state.bind_session('another-transport')
        self.assertIsNotNone(state.require_route_owner(self.root))
        self.assert_fenced({**self.payload, 'session_id': 'another-transport',
                            'generation': record['generation']})

    def test_manual_generation_workflow_still_uses_explicit_token(self):
        record = agent_lifecycle.start_agent(self.root, 'native-child', 'general_implementer')
        self.assertEqual(self.hook('PreToolUse')['hookSpecificOutput']['permissionDecision'], 'deny')
        payload = {**self.payload, 'generation': record['generation']}
        self.assertEqual(self.hook('PreToolUse', payload=payload), {})
        self.assertEqual(self.hook('SubagentStop', payload=payload), {})
        self.assertFalse(state.get_agent_state(self.root)['active'])

    def test_native_stop_needs_only_the_enrolled_child_identity(self):
        self.start()
        payload = {key: self.payload[key] for key in ('cwd', 'session_id', 'agent_id')}
        self.assertEqual(self.hook('SubagentStop', payload=payload), {})
        self.assertFalse(state.get_agent_state(self.root)['active'])

    def test_missing_or_malformed_enrollment_never_falls_back_to_current_generation(self):
        record = self.start()
        original = state.get_agent_state(self.root)
        for corrupted in (None, {'version': 1, 'entries': []}):
            ledger = copy.deepcopy(original)
            if corrupted is None:
                ledger.pop('native_hook_bindings', None)
            else:
                ledger['native_hook_bindings'] = corrupted
            state.durable_json(self.root, state.agent_state_path(self.root), ledger)
            self.assert_fenced({**self.payload, 'generation': record['generation']})

    def test_binding_capacity_refuses_new_admission_without_eviction(self):
        from getzilla import native_hook_binding
        self.start()
        self.hook('SubagentStop')
        before = self.ledger()
        with patch.object(native_hook_binding, 'MAX_BINDINGS', 1), self.assertRaises(ValueError):
            agent_lifecycle.start_agent(self.root, 'fresh', 'general_implementer',
                                        native_instance=('codex', 'native-session', 'fresh'))
        self.assertEqual(self.ledger(), before)

    def test_payload_harness_cannot_override_adapter_and_manual_generation_aliases_must_agree(self):
        record = self.start()
        self.assert_fenced({**self.payload, 'harness': 'codex', 'generation': record['generation']}, harness='claude')
        self.assert_fenced({**self.payload, 'generation': record['generation'], 'agentGeneration': 'other'})
        self.assert_fenced({**self.payload, 'agent_id': None, 'agent_type': None, 'generation': None})

    def test_duplicate_native_identity_fields_cannot_select_a_child(self):
        self.start()
        self.hook('PreToolUse')
        before = self.ledger()
        raw = (json.dumps(self.payload)[:-1] + ',"agent_id":"native-child"}').encode()
        for event in ('PostToolUse', 'SubagentStop', 'SubagentStart'):
            self.hook(event, raw=raw)
            self.assertEqual(self.ledger(), before, event)

    def test_lost_tombstones_after_stop_do_not_reenroll_the_old_child(self):
        self.start()
        self.hook('SubagentStop')
        ledger = state.get_agent_state(self.root)
        ledger.pop('native_hook_bindings', None)
        state.durable_json(self.root, state.agent_state_path(self.root), ledger)
        before = self.ledger()
        self.assertNotIn('hookSpecificOutput', self.hook('SubagentStart'))
        self.assertEqual(self.ledger(), before)

    def test_empty_or_partially_lost_tombstones_cannot_reenroll_old_child(self):
        self.start()
        self.hook('SubagentStop')
        self.start(agent_id='second-child')
        self.hook('SubagentStop', payload={**self.payload, 'agent_id': 'second-child'})
        original = state.get_agent_state(self.root)
        entries = original['native_hook_bindings']['entries']
        self.assertEqual(len(entries), 2)
        partial = {key: entry for key, entry in entries.items() if entry['agent_id'] == 'second-child'}
        for label, retained in (('empty', {}), ('partial', partial)):
            with self.subTest(label=label):
                damaged = copy.deepcopy(original)
                damaged['native_hook_bindings']['entries'] = retained
                state.durable_json(self.root, state.agent_state_path(self.root), damaged)
                before = self.ledger()
                response = self.hook('SubagentStart')
                tool = self.hook('PreToolUse')
                self.assertNotIn('hookSpecificOutput', response)
                self.assertEqual(tool.get('hookSpecificOutput', {}).get('permissionDecision'), 'deny')
                self.assertEqual(self.ledger(), before)

    def test_unleased_legacy_hook_flow_remains_available(self):
        legacy = self.root / 'legacy'
        shutil.copytree(self.root / '.getzilla', legacy / '.getzilla',
                        ignore=shutil.ignore_patterns('runtime', '__pycache__'))
        shutil.copytree(self.root / 'scripts', legacy / 'scripts')
        os.environ.pop(native_owner.ENV_NAME, None)
        route = {**self.route, 'workspace': str(legacy), 'session_id': 'legacy-session',
                 'origin_session_id': 'legacy-session'}
        activate_owned_route(legacy, route)
        self.root = legacy
        self.payload.update(cwd=str(legacy), session_id='legacy-session',
                            tool_input={'file_path': str(legacy / 'output.py'), 'content': 'value = 1'})
        self.start()
        self.assertEqual(self.hook('PreToolUse'), {})
        self.assertEqual(self.hook('SubagentStop'), {})
        ledger = state.get_agent_state(legacy)
        self.assertFalse(ledger['active'])
        self.assertNotIn('native_hook_bindings', ledger)


if __name__ == '__main__':
    unittest.main()
