"""Exercise the machine preview via the installed CLI, against an isolated user."""
import os
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = next((p for p in ROOT.parents if p.name == 'runtime' and p.parent.name == '.getzilla'),
               ROOT / '.getzilla/runtime')
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import machine_uninstall


class MachineUninstallPreviewTests(unittest.TestCase):
    def setUp(self):
        scratch = RUNTIME / 'scratch'
        scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.project = self.home / 'project'
        scripts = self.project / 'scripts'
        scripts.mkdir(parents=True)
        (self.project / '.getzilla').mkdir()
        (scripts / 'getzilla_self_uninstall.py').write_text("raise SystemExit(77)")
        self.state = self.home / 'private state'
        self.state.mkdir()
        self.marker = self.state / 'retained'
        self.marker.write_bytes(b'owned fixture')
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                        LOCALAPPDATA=str(self.home / 'Local'), GETZILLA_HOME=str(ROOT),
                        GETZILLA_STATE_HOME=str(self.state), TEMP=str(self.home), TMP=str(self.home),
                        PYTHONDONTWRITEBYTECODE='1')
        self.env.pop('GETZILLA_TOOLCHAINS', None)

    def cli(self, *args):
        return subprocess.run([sys.executable, '-B', str(ROOT / 'scripts/getzilla_cli.py'),
                               'self-uninstall', *args], cwd=self.project, env=self.env,
                              capture_output=True, text=True, timeout=20)

    def test_preview_uses_installed_cli_and_only_reports_paths(self):
        result = self.cli('--dry-run')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(self.state), result.stdout)
        self.assertIn(str(ROOT), result.stdout)
        self.assertNotIn('owned fixture', result.stdout)
        self.assertEqual(self.marker.read_bytes(), b'owned fixture')

    @unittest.skipIf(os.name == 'nt', 'POSIX shell entrypoint')
    def test_shell_wrapper_ignores_foreign_home_and_preserves_exit_status(self):
        env = {**self.env, 'GETZILLA_HOME': str(self.project)}
        for argument, status in (('--dry-run', 0), ('--not-an-uninstall-option', 2)):
            with self.subTest(argument=argument):
                result = subprocess.run(['sh', str(ROOT / 'scripts/uninstall.sh'), argument],
                                        cwd=self.project, env=env, capture_output=True,
                                        text=True, timeout=20)
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                if argument == '--dry-run':
                    self.assertIn(str(ROOT), result.stdout)
                    self.assertIn(str(self.state), result.stdout)
                self.assertEqual(self.marker.read_bytes(), b'owned fixture')
                self.assertEqual((self.project / 'scripts/getzilla_self_uninstall.py').read_text(),
                                 'raise SystemExit(77)')

    @unittest.skipIf(os.name == 'nt', 'POSIX command link')
    def test_identifies_only_the_installed_link(self):
        link = self.home / '.local/bin/getzilla'
        link.parent.mkdir(parents=True)
        link.symlink_to(os.path.relpath(ROOT / 'bin/getzilla', link.parent))
        self.assertIn(str(link), self.cli('--dry-run').stdout)
        link.unlink()
        link.symlink_to(self.project)
        result = self.cli('--dry-run')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(str(link), result.stdout)
        self.assertEqual(link.readlink(), self.project)

    def test_keep_options_exclude_only_the_selected_roots(self):
        tools = self.home / 'custom-toolchains'
        tools.mkdir()
        self.env['GETZILLA_TOOLCHAINS'] = str(tools)
        result = self.cli('--dry-run', '--keep-checkout')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('Getzilla checkout [', result.stdout)
        self.assertIn(str(self.state), result.stdout)
        self.assertIn(str(tools), result.stdout)
        result = self.cli('--dry-run', '--keep-state')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(ROOT), result.stdout)
        self.assertNotIn(str(self.state), result.stdout)
        self.assertNotIn(str(tools), result.stdout)
        self.assertEqual(self.marker.read_bytes(), b'owned fixture')

    def test_preview_identifies_shared_checkouts_before_removal(self):
        checkout = self.home / 'install'
        scripts = checkout / 'scripts'
        scripts.mkdir(parents=True)
        shutil.copyfile(ROOT / 'scripts/getzilla_self_uninstall.py', scripts / 'getzilla_self_uninstall.py')
        env = {**self.env, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}

        def git(*args):
            subprocess.run(['git', '-C', str(checkout), '-c', 'user.name=Fixture',
                            '-c', 'user.email=fixture@example.invalid', *args], env=env,
                           check=True, capture_output=True, timeout=20)

        def preview(path, user_home=None):
            return subprocess.run([sys.executable, '-I', '-B',
                                   str(path / 'scripts/getzilla_self_uninstall.py'), '--dry-run'],
                                  env={**env, 'HOME': str(user_home or self.home),
                                       'USERPROFILE': str(user_home or self.home)},
                                  cwd=self.project, check=True, capture_output=True,
                                  text=True, timeout=20).stdout

        self.assertIn('Git metadata unavailable', preview(checkout))
        self.assertIn('contains the user home', preview(checkout, checkout))
        git('init', '-q')
        self.assertIn('cannot verify local commits', preview(checkout))
        git('add', 'scripts/getzilla_self_uninstall.py')
        git('commit', '-qm', 'fixture')
        self.assertIn('locally held commits', preview(checkout))
        git('update-ref', 'refs/remotes/origin/main', 'HEAD')
        self.assertIn('Getzilla checkout [present]', preview(checkout))
        git('commit', '--allow-empty', '-qm', 'local change')
        git('reset', '--hard', 'HEAD~')
        self.assertIn('locally held commits', preview(checkout))  # reachable only via the reflog
        git('reflog', 'expire', '--expire=now', '--all')
        tracked = scripts / 'getzilla_self_uninstall.py'
        tracked.write_bytes(tracked.read_bytes() + b'\n# local changes\n')
        git('stash', 'push', '-q')
        self.assertIn('locally held commits', preview(checkout))
        git('stash', 'drop', '-q')
        self.assertIn('Getzilla checkout [present]', preview(checkout))
        linked = self.home / 'linked'
        git('worktree', 'add', '--detach', str(linked), 'HEAD')
        self.assertIn('registered worktrees', preview(checkout))
        self.assertIn('external Git metadata', preview(linked))
        self.assertTrue((linked / 'scripts/getzilla_self_uninstall.py').exists())
        self.assertEqual(self.marker.read_bytes(), b'owned fixture')

    @unittest.skipUnless(os.name == 'nt', 'native Windows refusal')
    def test_windows_apply_refuses_in_standalone_fixture(self):
        script = self.project / 'scripts/getzilla_self_uninstall.py'
        shutil.copyfile(ROOT / 'scripts/getzilla_self_uninstall.py', script)
        result = subprocess.run([sys.executable, '-I', '-B', str(script), '--yes'], env=self.env,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 2)
        self.assertIn('cannot verify Windows installation', result.stderr)
        self.assertEqual(self.marker.read_bytes(), b'owned fixture')

@unittest.skipIf(os.name == 'nt', 'POSIX apply')
class MachineUninstallApplyTests(unittest.TestCase):
    def setUp(self):
        scratch = RUNTIME / 'scratch'
        scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temp.cleanup)
        self.user = Path(temp.name)
        self.install = self.user / 'Getzilla'
        self.project = self.user / 'consumer'
        self.project.mkdir()
        (self.project / 'important').write_bytes(b'operator data')
        (self.install / 'scripts').mkdir(parents=True)
        for name in ('getzilla_self_uninstall.py', 'getzilla_cli.py'):
            shutil.copyfile(ROOT / 'scripts' / name, self.install / 'scripts' / name)
        (self.install / '.getzilla').mkdir()
        (self.install / '.getzilla/getzilla').symlink_to(ROOT / '.getzilla/getzilla', target_is_directory=True)
        (self.install / 'bin').mkdir()
        (self.install / 'bin/getzilla').touch()
        self.link = self.user / '.local/bin/getzilla'
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to(os.path.relpath(self.install / 'bin/getzilla', self.link.parent))
        self.state = self.user / '.getzilla'
        (self.state / 'bin').mkdir(parents=True)
        (self.state / 'bin/opengrep').touch()
        self.profile = self.user / '.bashrc'
        self.profile.write_bytes(b'echo preserved\n\n# Getzilla: tools in ~/.getzilla/bin\n'
                                 b'export PATH="$HOME/.getzilla/bin:$PATH"\n')
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'GETZILLA_'))}
        self.env.update(HOME=str(self.user), USERPROFILE=str(self.user), GETZILLA_HOME=str(self.project),
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', XDG_CONFIG_HOME=str(self.user),
                        TMPDIR=str(self.user), PYTHONDONTWRITEBYTECODE='1')
        self.git('init', '-q')
        self.git('add', '-A')
        self.git('commit', '-qm', 'installation fixture')
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')

    def git(self, *args):
        subprocess.run(['git', '-C', str(self.install), '-c', 'user.name=Fixture', '-c', 'user.email=t@t',
                        *args], env=self.env, check=True, capture_output=True, timeout=15)

    def invoke(self, *args):
        return subprocess.run([sys.executable, '-I', '-B', str(self.install / 'scripts/getzilla_cli.py'),
                               'self-uninstall', *args], cwd=self.project, env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=20)

    def confirmed(self, *args):
        result = self.invoke('--yes', *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_only_confirmed_installed_checkout_and_owned_state_are_removed(self):
        self.assertEqual(self.invoke('--dry-run', '--yes').returncode, 2)
        self.assertEqual(self.invoke().returncode, 2)
        self.assertEqual(self.invoke('--yes', '--home', str(self.project)).returncode, 2)
        self.assertTrue(self.link.is_symlink() and self.state.is_dir() and self.install.is_dir())
        self.confirmed()
        self.assertFalse(self.install.exists() or self.state.exists() or self.link.is_symlink())
        self.assertEqual(self.profile.read_bytes(), b'echo preserved\n')
        self.assertEqual((self.project / 'important').read_bytes(), b'operator data')

    def test_force_acknowledges_visible_changes_only(self):
        (self.install / 'operator-note.txt').write_bytes(b'private fixture bytes')
        (self.install / 'control-\x1b[A').touch()
        refused = self.invoke('--yes')
        self.assertEqual(refused.returncode, 2)
        self.assertIn('?? operator-note.txt', refused.stdout)
        self.git('update-index', '--assume-unchanged', 'scripts/getzilla_cli.py')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        self.git('update-index', '--no-assume-unchanged', 'scripts/getzilla_cli.py')
        self.git('commit', '--allow-empty', '-qm', 'local history')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        self.assertTrue(self.link.is_symlink() and self.state.is_dir())
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')
        result = self.confirmed('--force')
        self.assertIn('?? operator-note.txt', result.stdout)
        self.assertNotIn('\x1b', result.stdout)
        self.assertNotIn('private fixture bytes', result.stdout + result.stderr)

    def test_unrelated_command_link_does_not_authorize_checkout_removal(self):
        self.link.unlink()
        self.link.symlink_to(self.project / 'important')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        self.assertTrue(self.install.is_dir() and self.state.is_dir())
        self.assertEqual(self.link.readlink(), self.project / 'important')
        self.confirmed('--keep-checkout')
        self.assertEqual(self.link.readlink(), self.project / 'important')

    def test_force_preserves_reflog_stash_shared_and_unreadable_metadata(self):
        self.git('commit', '--allow-empty', '-qm', 'local')
        self.git('reset', '--hard', 'HEAD~')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        self.git('reflog', 'expire', '--expire=now', '--all')
        (self.install / 'bin/getzilla').write_bytes(b'local edit')
        self.git('stash', 'push', '-q')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        self.git('stash', 'drop', '-q')
        linked = self.user / 'linked'
        self.git('worktree', 'add', '--detach', str(linked), 'HEAD')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        (self.install / '.git').rename(self.user / 'metadata')
        self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
        self.assertTrue(self.link.is_symlink() and self.state.is_dir() and self.install.is_dir())
        self.assertTrue((linked / 'bin/getzilla').is_file())

    def test_unproven_custom_state_is_preserved(self):
        for target in (self.project, self.user, self.install):
            with self.subTest(target=target):
                self.env['GETZILLA_STATE_HOME'] = str(target)
                self.assertEqual(self.invoke('--yes', '--force').returncode, 2)
                self.assertTrue(self.link.is_symlink() and self.state.is_dir() and self.install.is_dir())
                self.assertEqual((self.project / 'important').read_bytes(), b'operator data')

    def test_keep_flags_retain_agent_config_and_toolchains(self):
        self.env['GETZILLA_TOOLCHAINS'] = str(self.project)
        (self.state / 'openrouter.env').write_bytes(b"export OPENROUTER_API_KEY='test-key'\n")
        real = self.user / '.claude/settings.json'
        real.parent.mkdir()
        real.write_bytes(b'{"signIn":"native"}')
        result = self.confirmed('--keep-state', '--keep-checkout', '--keep-agent-config')
        self.assertTrue(self.state.is_dir() and self.install.is_dir() and self.project.is_dir())
        self.assertEqual(real.read_bytes(), b'{"signIn":"native"}')
        self.assertFalse(self.link.is_symlink())
        self.assertNotIn('test-key', result.stdout + result.stderr)

    def script(self):
        spec = importlib.util.spec_from_file_location('fixture_uninstaller', self.install / 'scripts/getzilla_self_uninstall.py')
        script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(script)
        return script

    def test_changed_target_after_confirmation_retains_new_directory(self):
        script = self.script()
        def editor(_):
            self.state.rename(self.user / 'old-state')
            self.state.mkdir()
            (self.state / 'operator-file').touch()
            return 'yes'
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys.stdin, 'isatty', return_value=True), \
                mock.patch('builtins.input', side_effect=editor), mock.patch.object(sys, 'argv', ['uninstall']):
            self.assertNotEqual(script.main(), 0)
        self.assertTrue((self.state / 'operator-file').exists())
        self.assertTrue(self.install.is_dir() and self.link.is_symlink())

    def test_declined_confirmation_changes_no_files(self):
        before = self.profile.read_bytes()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys.stdin, 'isatty', return_value=True), \
                mock.patch('builtins.input', return_value='no'), mock.patch.object(sys, 'argv', ['uninstall']):
            self.assertEqual(self.script().main(), 1)
        self.assertEqual(self.profile.read_bytes(), before)
        self.assertTrue(self.install.is_dir() and self.state.is_dir() and self.link.is_symlink())

    def test_partial_failure_returns_nonzero_and_stops(self):
        script = self.script()
        remove = machine_uninstall.remove_tree
        def fail_checkout(path):
            if (path / '.git').is_dir():
                raise OSError('fixture checkout retirement failed')
            remove(path)
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys, 'argv', ['uninstall', '--yes']), \
                mock.patch.object(machine_uninstall, 'remove_tree', side_effect=fail_checkout):
            self.assertEqual(script.main(), 3)
        self.assertEqual(self.profile.read_bytes(), b'echo preserved\n')
        self.assertTrue(self.install.is_dir() and self.link.is_symlink())
        self.assertEqual(self.invoke('--yes').returncode, 0)

    def test_preserve_native_sign_in_and_operator_owned_provider(self):
        settings = self.user / '.qwen/settings.json'
        settings.parent.mkdir()
        content = {'modelProviders': {'openai': [{'id': 'operator', 'baseUrl': 'https://openrouter.ai/api/v1',
                                                  'envKey': 'MY_OWN_KEY'}]}, 'signIn': 'local-fixture'}
        settings.write_text(json.dumps(content))
        auth = self.user / '.codex/auth.json'
        auth.parent.mkdir()
        auth.write_bytes(b'local-fixture-sign-in')
        result = self.confirmed()
        self.assertEqual(json.loads(settings.read_bytes()), content)
        self.assertEqual(auth.read_bytes(), b'local-fixture-sign-in')
        self.assertNotIn('local-fixture', result.stdout + result.stderr)

    def test_remove_owned_settings_and_both_profile_blocks(self):
        settings = self.user / '.claude/settings.json'
        settings.parent.mkdir()
        settings.write_text(json.dumps({'signIn': 'native', 'env': {'ANTHROPIC_BASE_URL': 'https://openrouter.ai/api',
                                                                     'ANTHROPIC_API_KEY': '', 'OTHER': 'keep'}}))
        (self.state / 'openrouter.env').write_bytes(b"export OPENROUTER_API_KEY='test-key'\n")
        key_block = b'\n# Getzilla: model keys for coding agents\n[ -f "$HOME/.getzilla/openrouter.env" ] && . "$HOME/.getzilla/openrouter.env"\n'
        path_block = self.profile.read_bytes()[len(b'echo preserved\n'):]
        self.profile.write_bytes(b'echo preserved\n' + key_block + path_block)
        result = self.confirmed()
        self.assertEqual(json.loads(settings.read_bytes()), {'signIn': 'native', 'env': {'OTHER': 'keep'}})
        self.assertEqual(self.profile.read_bytes(), b'echo preserved\n')
        self.assertNotIn('test-key', result.stdout + result.stderr)

    def test_custom_toolchain_removes_only_marked_version(self):
        tools = self.project / 'tools'
        self.env['GETZILLA_TOOLCHAINS'] = str(tools)
        version = tools / 'python/3.12'
        version.mkdir(parents=True)
        (version / '.getzilla-toolchain.json').write_text(json.dumps({'schema': 'getzilla-toolchain-v1',
                                                                    'stack': 'python', 'version': '3.12'}))
        other = tools / 'python/operator.txt'
        other.touch()
        self.confirmed()
        self.assertFalse(version.exists())
        self.assertTrue(other.is_file())

    def test_keep_agent_config_preserves_credentials_inside_selected_state(self):
        env = self.state / 'openrouter.env'
        content = b"export OPENROUTER_API_KEY='test-key'\n"
        env.write_bytes(content)
        result = self.confirmed('--keep-agent-config')
        self.assertEqual(env.read_bytes(), content)
        self.assertFalse((self.state / 'bin').exists() or self.install.exists())
        self.assertNotIn('test-key', result.stdout + result.stderr)

    def test_keep_state_preserves_operator_env_lines_and_osv(self):
        env = self.state / 'openrouter.env'
        retained = b"# operator\r\nexport GETZILLA_OSV_DB='fixture-osv'\r\n"
        env.write_bytes(retained + b"export OPENROUTER_API_KEY='test-key'\n")
        self.confirmed('--keep-state')
        self.assertEqual(env.read_bytes(), retained)
        self.assertTrue((self.state / 'bin/opengrep').exists())

    def test_intervening_directory_swap_is_restored(self):
        script = self.script()
        expected = script._tree_stamp(self.state)
        rename = machine_uninstall.workflow_artifacts._rename_noreplace

        def editor(parent, source, target):
            if source == self.state.name:
                self.state.rename(self.user / 'saved-installation')
                self.state.mkdir()
                (self.state / 'operator-file').touch()
            return rename(parent, source, target)

        with mock.patch.object(machine_uninstall.workflow_artifacts, '_rename_noreplace', side_effect=editor):
            with self.assertRaisesRegex(ValueError, 'target changed'):
                script._remove(self.state, expected, [], self.user, machine_uninstall)
        self.assertTrue((self.state / 'operator-file').exists())
        self.assertTrue((self.user / 'saved-installation/bin/opengrep').exists())
        self.assertEqual(list(self.user.glob('.getzilla-uninstall-*')), [])
        with mock.patch.object(machine_uninstall, 'dirty_files', return_value=['?? later']), self.assertRaisesRegex(ValueError, 'checkout changed'):
            script._remove(self.install, script._tree_stamp(self.install, checkout=True), [], self.user, machine_uninstall)
        self.assertTrue(self.install.is_dir() and self.link.is_symlink())
