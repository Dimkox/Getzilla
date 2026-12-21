"""The single `getzilla` command: dispatch, project-local resolution and the bin shims."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import getzilla_cli as cli  # noqa: E402

CLI = ROOT / 'scripts/getzilla_cli.py'


def run(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(CLI), *args], cwd=cwd, capture_output=True, text=True,
                          timeout=120, check=False)


class GetzillaCliTests(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        # Outside the checkout so the repository inventory never walks this fixture
        # (same mechanism as test_architecture_comparison_selection.py).
        temporary = tempfile.TemporaryDirectory(prefix='owned-cli-journals-')
        self.addCleanup(temporary.cleanup)
        parent = Path(temporary.name)
        sequence = 0
        def journal_root():
            nonlocal sequence
            sequence += 1
            root = parent / str(sequence)
            root.mkdir(mode=0o700)
            (root / '.getzilla').mkdir(mode=0o700)
            return root
        selection = mock.patch('getzilla.util.find_root', side_effect=journal_root)
        selection.start()
        self.addCleanup(selection.stop)

    def test_required_parallel_backend_refuses_failed_second_probe(self) -> None:
        from unittest import mock
        options = ['tests', '--max-worker-restart=0', '--durations=20']
        with mock.patch.object(cli, 'project_python', return_value='fixture-python'), \
                mock.patch.object(cli.subprocess, 'run', side_effect=[
                    subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 2),
                    subprocess.CompletedProcess([], 0)]) as calls:
            # The workflow's first observation can succeed before the CLI's fails.
            outer = cli.subprocess.run([cli.project_python(cli.HOME), '-c', 'import pytest, xdist'], check=True)
            self.assertEqual(outer.returncode, 0)
            self.assertEqual(cli.main(['test', '--require-parallel', *options]), 2)
        self.assertEqual(calls.call_count, 2)
        self.assertEqual([call.args[0] for call in calls.call_args_list],
                         [['fixture-python', '-c', 'import pytest, xdist']] * 2)

    def test_local_test_backend_keeps_default_serial_fallback(self) -> None:
        from unittest import mock
        with mock.patch.object(cli, 'project_python', return_value='fixture-python'), \
                mock.patch.object(cli.subprocess, 'run', side_effect=[
                    subprocess.CompletedProcess([], 2), subprocess.CompletedProcess([], 0)]) as calls:
            self.assertEqual(cli.main(['test', 'tests']), 0)
        self.assertEqual(calls.call_count, 2)
        self.assertEqual(calls.call_args_list[1].args[0],
                         ['fixture-python', str(cli.HOME / 'scripts/getzilla_unittest.py'), '--journal-only', 'discover', '-s', 'tests', '-t', '.'])

    def test_required_parallel_backend_preserves_bare_default_and_runner_status(self) -> None:
        from unittest import mock
        for options in ([], ['tests', '--max-worker-restart=0', '--durations=20']):
            for status in (0, 1, 2, 3, 5):
                with self.subTest(options=options, status=status), \
                        mock.patch.object(cli, 'project_python', return_value='fixture-python'), \
                        mock.patch.object(cli, 'test_workers', return_value=2), \
                        mock.patch.object(cli.subprocess, 'run', side_effect=[
                            subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], status)]) as calls:
                    self.assertEqual(cli.main(['test', '--require-parallel', *options]), status)
                self.assertEqual(calls.call_args_list[1].args[0],
                    ['fixture-python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-p', 'getzilla.pytest_progress', '-n', '2',
                     *(options or ['tests'])])

    def test_parallel_workers_use_measured_capacity_with_two_cpu_reserve(self) -> None:
        from unittest import mock
        from getzilla import startup_cpu
        environment = {key: value for key, value in os.environ.items() if key != 'GETZILLA_TEST_CPU_RESERVE'}
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(startup_cpu, 'measure', return_value={'chosen_capacity': 2}) as measure:
            self.assertEqual(cli.test_workers(), 2)
        measure.assert_called_once_with(reserve=2, probe=False)

    def test_ci_runner_can_lower_the_test_cpu_reserve_with_a_bounded_value(self) -> None:
        from unittest import mock
        from getzilla import startup_cpu
        cases = [('0', 0), ('1', 1), ('64', 64), ('', 2), ('65', 2), ('-1', 2), ('abc', 2), (' 0', 2),
                 ('٠', 2), ('007', 2)]
        for value, expected in cases:
            with self.subTest(value=value), mock.patch.dict(os.environ, {'GETZILLA_TEST_CPU_RESERVE': value}), \
                    mock.patch.object(startup_cpu, 'measure', return_value={'chosen_capacity': 4}) as measure:
                self.assertEqual(cli.test_cpu_reserve(), expected)
                self.assertEqual(cli.test_workers(), 4)
                measure.assert_called_once_with(reserve=expected, probe=False)
        with mock.patch.dict(os.environ, {'GETZILLA_TEST_CPU_RESERVE': '0'}), \
                mock.patch.object(startup_cpu, 'measure', side_effect=RuntimeError('no topology')), \
                mock.patch.object(cli.os, 'cpu_count', return_value=4):
            self.assertEqual(cli.test_workers(), 4)

    def test_parallel_entrypoint_preserves_full_discovery_options_and_failure_status(self) -> None:
        from unittest import mock
        arguments = ['tests', '--max-worker-restart=0', '--durations=20']
        for status in (0, 1, 2, 3, 5):
            with self.subTest(status=status), \
                    mock.patch.object(cli, 'project_python', return_value='fixture-python') as selected, \
                    mock.patch.object(cli, 'test_workers', return_value=2), \
                    mock.patch.object(cli.subprocess, 'run', side_effect=[
                        subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], status)]) as run_call:
                self.assertEqual(cli.main(['test', *arguments]), status)
            selected.assert_called_once_with(cli.HOME)
            self.assertEqual(run_call.call_args_list[0].args[0], ['fixture-python', '-c', 'import pytest, xdist'])
            self.assertEqual(run_call.call_args_list[1].args[0],
                ['fixture-python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-p', 'getzilla.pytest_progress', '-n', '2', *arguments])
            self.assertFalse(run_call.call_args_list[1].kwargs['check'])

    def test_help_lists_every_command(self) -> None:
        for args in ((), ('help',), ('--help',)):
            with self.subTest(args=args):
                proc = run(*args)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                for name in [*cli.COMMANDS, 'test']:
                    self.assertIn(f'  {name} ', proc.stdout)

    def test_unknown_command_fails_with_usage(self) -> None:
        proc = run('no-such-command')
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown command 'no-such-command'", proc.stderr)

    def test_every_command_maps_to_an_existing_script(self) -> None:
        for name, (script, _) in cli.COMMANDS.items():
            with self.subTest(command=name):
                self.assertTrue((ROOT / 'scripts' / script).is_file(), script)

    def test_uninstall_uses_global_root_bound_component_command(self) -> None:
        from unittest import mock
        with mock.patch.object(cli, 'project_python', return_value='fixture-python'), \
                mock.patch.object(cli.subprocess, 'run', return_value=subprocess.CompletedProcess([], 23)) as call:
            self.assertEqual(cli.main(['uninstall']), 23)
        self.assertEqual(call.call_args.args[0], ['fixture-python', str(ROOT / 'scripts/getzilla_components.py'), 'uninstall'])

    def test_remove_and_uninstall_reject_new_project_operand(self) -> None:
        for args in (('remove', 'agent:codex', '--project', 'unused'), ('uninstall', '--project', 'unused')):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, str(ROOT / 'scripts/getzilla_components.py'), *args],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertIn('unrecognized arguments', result.stderr)

    def test_windows_test_run_uses_utf8_mode(self) -> None:
        from unittest import mock
        calls = []

        def fake_run(command, **kwargs):
            calls.append((command, kwargs.get('env')))
            return subprocess.CompletedProcess(command, 0)

        for name, utf8 in (('nt', '1'), ('posix', None)):
            calls.clear()
            platform = SimpleNamespace(name=name, environ=os.environ, pathsep=os.pathsep)
            with mock.patch.object(cli, 'os', platform), mock.patch.object(cli.subprocess, 'run', fake_run), \
                    mock.patch.object(cli, 'project_python', return_value='python'), \
                    mock.patch.object(cli, 'test_workers', return_value=2):
                self.assertEqual(cli.run_tests(['tests/test_x.py']), 0)
            command, environment = calls[-1]
            self.assertEqual(command[1:3], ['-m', 'pytest'], name)
            self.assertEqual((environment or {}).get('PYTHONUTF8'), utf8, name)

    def test_arguments_pass_through_to_the_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / '.getzilla').mkdir()
            (project / 'scripts').mkdir()
            (project / 'scripts/getzilla_route.py').write_text(
                'import json, sys\nprint(json.dumps(sys.argv[1:]))\nraise SystemExit(23)\n', encoding='utf-8')
            arguments = ('--session', 'owner with spaces', '--continue', 'task:abc', '--', 'value; other', '')
            proc = run('route', *arguments, cwd=project)
            self.assertEqual(proc.returncode, 23, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), list(arguments))

    def test_route_help_exposes_task_and_session_options(self) -> None:
        proc = run('route', '--help')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for option in ('--session', '--continue', '--new-task'):
            self.assertIn(option, proc.stdout)

    def test_deploy_preflight_arguments_pass_through_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / '.getzilla').mkdir()
            (project / 'scripts').mkdir()
            (project / 'scripts/getzilla_deploy.py').write_text(
                'import json, sys\nprint(json.dumps(sys.argv[1:]))\nraise SystemExit(23)\n', encoding='utf-8')
            arguments = ('preflight', '--root', 'root with spaces', '--manifest', 'public.json', '--json')
            proc = run('deploy', *arguments, cwd=project)
            self.assertEqual(proc.returncode, 23, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), list(arguments))

    def test_every_command_answers_help_with_usage(self) -> None:
        for name in cli.COMMANDS:
            with self.subTest(command=name):
                proc = run(name, '--help')
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn('usage:', proc.stdout.lower())

    def test_project_scripts_take_precedence_inside_a_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            (parent / '.getzilla').mkdir()
            (parent / 'scripts').mkdir()
            (parent / 'scripts/getzilla_status.py').write_text("print('ancestor status')\n", encoding='utf-8')
            project = parent / 'project'
            (project / '.getzilla').mkdir(parents=True)
            (project / 'scripts').mkdir()
            (project / 'scripts/getzilla_status.py').write_text("print('project status')\n", encoding='utf-8')
            nested = project / 'src' / 'pkg'
            nested.mkdir(parents=True)
            self.assertEqual(cli.script_path('getzilla_status.py', nested), project / 'scripts/getzilla_status.py')
            proc = run('status', cwd=nested)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), 'project status')
            outside = Path(tmp) / 'elsewhere'
            outside.mkdir()
            # Runtime scratch can itself be inside a real Getzilla checkout.
            # Give the ancestor its own marker instead of assuming no project.
            self.assertEqual(cli.script_path('getzilla_status.py', outside), parent / 'scripts/getzilla_status.py')
            proc = run('status', cwd=outside)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), 'ancestor status')


class ShimTests(unittest.TestCase):
    def test_windows_shim_is_a_crlf_batch_file(self) -> None:
        data = (ROOT / 'bin/getzilla.cmd').read_bytes()
        self.assertIn(b'\r\n', data)
        self.assertNotIn(b'\n', data.replace(b'\r\n', b''))
        self.assertIn(b'%~dp0..\\scripts\\getzilla_cli.py', data)

    @unittest.skipIf(os.name == 'nt', 'POSIX shell shim')
    def test_posix_shim_runs_the_cli(self) -> None:
        shim = ROOT / 'bin/getzilla'
        self.assertTrue(os.access(shim, os.X_OK))
        proc = subprocess.run([str(shim), 'help'], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('usage: getzilla <command>', proc.stdout)


    @unittest.skipIf(os.name == 'nt', 'POSIX shell shim')
    def test_posix_shim_follows_the_installer_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / 'getzilla'
            link.symlink_to(ROOT / 'bin/getzilla')
            proc = subprocess.run([str(link), 'help'], capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('usage: getzilla <command>', proc.stdout)

    def test_both_installers_put_getzilla_on_path(self) -> None:
        shell = (ROOT / 'scripts/install.sh').read_text(encoding='utf-8')
        powershell = (ROOT / 'scripts/install.ps1').read_text(encoding='utf-8')
        self.assertIn('ln -s "$home/bin/getzilla" "$command"', shell)
        self.assertIn('User command conflict: $command; existing bytes preserved.', shell)
        self.assertNotIn('ln -sf', shell)
        self.assertLess(shell.index('  fetch_getzilla "$repo" "$ref" "$home"\n'),
                        shell.index('  link_getzilla_command "$home"\n'))
        self.assertIn("Add-UserPath (Join-Path $GetzillaHome 'bin')", powershell)
        for text in (shell, powershell):
            self.assertIn('getzilla help', text)

if __name__ == '__main__':
    unittest.main()
