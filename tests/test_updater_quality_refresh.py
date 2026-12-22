"""Refresh the already-installed managed quality environment once per updater run."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


class QualityRefreshTests(unittest.TestCase):
    def test_stale_existing_venv_rebuilt_once_and_probed_under_new_interpreter(self):
        from getzilla.managed_update_environment import QualityRefresh
        from getzilla.managed_environment import PROJECTS
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            venv = home / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
            venv.parent.mkdir(parents=True)
            venv.touch()
            installer = home / 'scripts/getzilla_install_managed.py'
            installer.parent.mkdir()
            installer.touch()
            managed_python = home / 'python'
            managed_python.touch()
            expected = {name: '2.0' for name in PROJECTS}
            old = {name: '1.0' for name in PROJECTS}
            commands = []
            def run(command, cwd=None, **kwargs):
                commands.append(command)
                if '--environment-only' in command:
                    self.assertEqual(command[0], str(managed_python))
                    old.update(expected)
                    return subprocess.CompletedProcess(command, 0, '{}', '')
                self.assertEqual(command[:3], [str(venv), '-I', '-c'])
                return subprocess.CompletedProcess(command, 0, json.dumps({
                    'python_version': '3.15.3', 'versions': old}), '')
            refresh = QualityRefresh(home / 'state')
            with mock.patch('getzilla.managed_update_environment.pypi_version', return_value='2.0'):
                first = refresh(home, None, python=managed_python, python_version='3.15.3', run=run)
                second = refresh(home, None, python=managed_python, python_version='3.15.3', run=run)
            self.assertEqual(first['status'], 'complete')
            self.assertEqual(first['actual'], expected)
            self.assertEqual(second, first)
            self.assertEqual(sum('--environment-only' in c for c in commands), 1)
            self.assertEqual(len(commands), 4)

    def test_current_environment_is_not_rebuilt_and_failed_refresh_is_not_retried(self):
        from getzilla.managed_update_environment import QualityRefresh
        from getzilla.managed_environment import PROJECTS
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            venv = home / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
            venv.parent.mkdir(parents=True)
            venv.touch()
            installer = home / 'scripts/getzilla_install_managed.py'
            installer.parent.mkdir()
            installer.touch()
            expected = {name: '2.0' for name in PROJECTS}
            facts = {'python_version': '3.15.3', 'versions': expected}
            commands = []
            def run(command, cwd=None, **kwargs):
                commands.append(command)
                if '--environment-only' in command:
                    return subprocess.CompletedProcess(command, 7, '', '')
                return subprocess.CompletedProcess(command, 0, json.dumps(facts), '')
            with mock.patch('getzilla.managed_update_environment.pypi_version', return_value='2.0'):
                current = QualityRefresh(home / 'state')
                self.assertEqual(current(home, None, python=home/'python', python_version='3.15.3', run=run)['actual'], expected)
                self.assertFalse(any('--environment-only' in c for c in commands))
                facts['versions'] = {name: '1.0' for name in PROJECTS}
                stale = QualityRefresh(home / 'state')
                for _ in range(2):
                    with self.assertRaisesRegex(ValueError, 'refresh failed'):
                        stale(home, None, python=home/'python', python_version='3.15.3', run=run)
                self.assertEqual(sum('--environment-only' in c for c in commands), 1)

    def test_run_all_shares_refresh_across_agents_and_jscpd_but_honors_opt_out(self):
        from getzilla import updater
        from getzilla.interpreter import OPT_OUT, UPDATER_HANDOFF
        with tempfile.TemporaryDirectory() as temp:
            for environ, should_refresh in (({}, True), ({OPT_OUT: '1'}, False),
                                            ({OPT_OUT: '1', UPDATER_HANDOFF: '1'}, True)):
                with self.subTest(environ=environ), mock.patch.dict(os.environ, environ, clear=True), \
                        mock.patch.object(updater, 'update_agents', return_value=[]) as agents, \
                        mock.patch.object(updater, 'update_jscpd', return_value=[]) as tools:
                    updater.run_all(Path(temp), components=('agents', 'jscpd'))
                    first = agents.call_args.kwargs['environment_verifier']
                    second = tools.call_args.kwargs['environment_verifier']
                    self.assertIs(first, second)
                    self.assertEqual(first is not None, should_refresh)
