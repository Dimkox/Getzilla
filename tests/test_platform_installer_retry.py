"""Contract for the single Linux x64 installer download retry."""
import fnmatch
import hashlib
import importlib.util
import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'scripts/getzilla_platform_installer_retry.py'
HEAD, TREE = 'a' * 40, 'b' * 40
IDENTITY = {'schema': 'getzilla-platform-install-v1', 'authority': 'observations-only',
            'head': HEAD, 'head_after': HEAD, 'tree': TREE, 'tree_after': TREE,
            'source_clean': True, 'cell': 'linux-x64', 'os': 'linux', 'arch': 'x64',
            'repository': 'Dimkox/Getzilla', 'run_id': '123', 'run_attempt': '2'}
ENV = {'GITHUB_REPOSITORY': 'Dimkox/Getzilla', 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2'}


class InstallerRetryTests(unittest.TestCase):
    def setUp(self):
        self.api = runpy.run_path(str(HELPER))
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temporary)
        self.workspace = self.root / 'platform-linux-x64'

    def fail_with(self, rows, *, record_overrides=None, command_overrides=None):
        self.workspace.mkdir()
        report = {'status': 'incomplete', 'tool_bin': '/fixture/bin', 'components': rows}
        raw = ('installer heading\n' + json.dumps(report, indent=2) + '\n').encode()
        key = '002.log'
        command = {'log': key, 'exit': 1, 'logs_complete': True, 'cleanup_confirmed': True,
                   'retained_bytes': len(raw), 'observed_bytes': len(raw), 'dropped_bytes': 0,
                   'seconds': 1, 'sha256': hashlib.sha256(raw).hexdigest(),
                   **(command_overrides or {})}
        record = {**IDENTITY, 'scenarios': {'clean': {'status': 'pass', 'logs': ['001.log']},
                    'upgrade': {'status': 'fail', 'logs': [key],
                                'error': f'command {key} failed or its full report is unavailable'}},
                  'commands': [{**command, 'log': '001.log', 'exit': 0, 'retained_bytes': 0,
                                'observed_bytes': 0, 'dropped_bytes': 0, 'logs_complete': True,
                                'cleanup_confirmed': True, 'sha256': hashlib.sha256(b'').hexdigest()},
                               command], **(record_overrides or {})}
        (self.workspace / '001.log').touch()
        (self.workspace / key).write_bytes(raw)
        (self.workspace / 'result.json').write_text(json.dumps(record))

    def eligible(self):
        return self.api['eligible'](self.workspace, HEAD, TREE, ENV)

    def test_accepts_node_timeout_with_only_its_dependent_npm_refusal(self):
        self.fail_with([{'component': 'node', 'status': 'incomplete', 'error': 'The read operation timed out'},
                        {'component': 'npm', 'status': 'incomplete', 'error': 'missing verified prerequisite: node'}])
        self.assertTrue(self.eligible())

    def test_refuses_timeout_with_other_unqualified_component(self):
        self.fail_with([{'component': 'node', 'status': 'incomplete', 'error': 'The read operation timed out'},
                        {'component': 'git', 'status': 'incomplete', 'error': 'checksum mismatch'}])
        self.assertFalse(self.eligible())

    def test_refuses_wrong_binding_or_incomplete_custody(self):
        timeout = [{'component': 'npm', 'status': 'incomplete', 'error': 'The read operation timed out'}]
        self.fail_with(timeout, command_overrides={'cleanup_confirmed': False})
        self.assertFalse(self.eligible())
        for entry in self.workspace.iterdir():
            entry.unlink()
        self.workspace.rmdir()
        self.fail_with(timeout, record_overrides={'head_after': 'c' * 40})
        self.assertFalse(self.eligible())
        for entry in self.workspace.iterdir():
            entry.unlink()
        self.workspace.rmdir()
        self.fail_with(timeout)
        self.assertTrue(self.eligible())
        (self.workspace / '002.log').write_text('tampered')
        self.assertFalse(self.eligible())

    def test_refuses_unqualified_passing_scenario_evidence(self):
        self.fail_with([{'component': 'npm', 'status': 'incomplete', 'error': 'The read operation timed out'}])
        path = self.workspace / 'result.json'
        record = json.loads(path.read_text())
        record['scenarios']['clean']['logs'].append('002.log')
        path.write_text(json.dumps(record))
        self.assertFalse(self.eligible())
        record['scenarios']['clean']['logs'].pop()
        record['commands'][0]['cleanup_confirmed'] = False
        path.write_text(json.dumps(record))
        self.assertFalse(self.eligible())

    def test_run_preserves_first_failure_and_propagates_failed_retry(self):
        runs = []
        timeout = [{'component': 'npm', 'status': 'incomplete', 'error': 'The read operation timed out'}]

        def execute(argv, *, env):
            self.assertFalse(self.workspace.exists())
            runs.append((argv, env))
            if len(runs) == 1:
                self.fail_with(timeout)
                return 1
            return 7

        with patch('subprocess.check_output', return_value=TREE + '\n'), patch('subprocess.call', side_effect=execute):
            self.assertEqual(self.api['run']('linux-x64', self.workspace, HEAD, ENV), 7)
        self.assertEqual(len(runs), 2)
        self.assertNotEqual(runs[0][1]['HOME'], runs[1][1]['HOME'])
        self.assertFalse(self.workspace.exists())
        diagnostic = self.workspace.with_name(self.workspace.name + '-first-failure')
        self.assertTrue((diagnostic / 'result.json').is_file())


    def test_disposable_home_provides_the_xdg_directories_and_tool_bin_path(self):
        first = self.api["disposable_home"](self.workspace, {"PATH": "/runner/bin"})
        second = self.api["disposable_home"](self.workspace, {"PATH": "/runner/bin"})
        self.assertNotEqual(first["HOME"], second["HOME"])
        for env in (first, second):
            home = Path(env["HOME"])
            self.assertEqual(env["UV_TOOL_BIN_DIR"], str(home / ".local/bin"))
            self.assertEqual(env["PATH"].split(os.pathsep), [env["UV_TOOL_BIN_DIR"], "/runner/bin"])
            for variable in ("XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
                directory = Path(env[variable])
                self.assertTrue(directory.is_relative_to(home))
                self.assertTrue(directory.is_dir())
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)


    def test_other_platforms_keep_single_normal_invocation(self):
        with patch('subprocess.call', return_value=1) as execute:
            self.assertEqual(self.api['run']('linux-arm64', self.workspace, HEAD, ENV), 1)
        self.assertEqual(execute.call_count, 1)
        self.assertEqual(execute.call_args.kwargs['env'], ENV)

    @unittest.skipUnless(importlib.util.find_spec('yaml'), 'requires YAML')
    def test_first_failure_artifact_is_outside_linux_aggregate(self):
        import yaml
        jobs = yaml.safe_load((ROOT / '.github/workflows/getzilla.yml').read_text())['jobs']
        uploads = [step['with'] for step in jobs['platform-install']['steps']
                   if 'upload-artifact@' in step.get('uses', '')]
        pattern = next(step['with']['pattern'] for step in jobs['platform-install-results']['steps']
                       if 'download-artifact@' in step.get('uses', ''))
        primary = next(row for row in uploads if row['name'].startswith('getzilla-platform-'))
        diagnostic = next(row for row in uploads if row['name'].startswith('getzilla-installer-first-failure-'))
        cell, token = 'linux-x64', '${{ matrix.id }}'
        self.assertTrue(fnmatch.fnmatchcase(primary['name'].replace(token, cell), pattern))
        self.assertFalse(fnmatch.fnmatchcase(diagnostic['name'].replace(token, cell), pattern))
        self.assertIn('-first-failure/result.json', diagnostic['path'])
        self.assertNotIn('-first-failure', primary['path'])


if __name__ == '__main__':
    unittest.main()
