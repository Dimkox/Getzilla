"""Windows uninstall contract. Native calls use only a disposable HKCU subkey."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path, PureWindowsPath
from unittest import mock

from tests.test_machine_uninstall_preview import ROOT, RUNTIME

sys.path.insert(0, str(ROOT / 'scripts'))
import getzilla_self_uninstall as core
from getzilla import windows_uninstall as windows


class WindowsUninstallTests(unittest.TestCase):
    def test_exact_entries_only(self):
        checkout = PureWindowsPath(r'C:\Apps\Getzilla')
        prefix = r'%DONT_EXPAND%;C:\missing;;C:\Apps\Getzilla\bin\extra'
        path = prefix + r';C:\Apps\Getzilla\bin;C:\APPS\GETZILLA\.venv\Scripts;'
        self.assertEqual(windows.without_checkout(path, checkout), prefix + ';')
        with self.assertRaisesRegex(ValueError, 'PATH'):
            windows.without_checkout(prefix + r';C:\Apps\Getzilla\bin', checkout)

    def test_worker_must_live_outside_every_selected_target(self):
        external = Path(sys.executable).resolve()
        windows.check_worker([ROOT / 'bin'])
        with self.assertRaisesRegex(ValueError, 'interpreter'):
            windows.check_worker([external.parent])

    def test_retirement_restores_registration_only_after_intact_checkout_recovery(self):
        backend = mock.Mock()
        calls = []
        @contextlib.contextmanager
        def transaction(expected, updated):
            calls.append(('prepare', expected))
            yield lambda: calls.append(('commit', updated))
        backend.transaction = transaction
        before, after = ('original', 1), ('retained', 1)
        def fail_after_commit(commit):
            commit()
            raise OSError('injected removal failure')
        for captured in (b'intact', b'partial'):
            with self.subTest(captured=captured):
                calls.clear()
                with self.assertRaisesRegex(OSError, 'injected removal failure'):
                    windows.retire_checkout(backend, (before, after), b'intact', ROOT, lambda *_a, **_kw: captured,
                                            fail_after_commit)
                expected = [('prepare', before), ('commit', after)]
                if captured == b'intact':
                    expected.extend([('prepare', after), ('commit', before)])
                self.assertEqual(calls, expected)

    def test_windows_git_lookup_rejects_checkout_command_before_execution(self):
        with mock.patch('shutil.which', return_value=str(ROOT / 'bin/git.exe')):
            self.assertIsNone(core._external_windows_git(ROOT))

    def test_command_routes_before_venv_python(self):
        batch = (ROOT / 'bin/getzilla.cmd').read_text().lower()
        self.assertLess(batch.index('uninstall.ps1'), batch.index('getzilla_cli.py'))


@unittest.skipUnless(os.name == 'nt', 'native Windows registry and filesystem')
class NativeWindowsUninstallTests(unittest.TestCase):
    def setUp(self):
        import winreg
        self.reg = winreg
        self.key = r'Software\GetzillaUninstallTest-' + uuid.uuid4().hex
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key):
            pass
        self.addCleanup(winreg.DeleteKey, winreg.HKEY_CURRENT_USER, self.key)
        self.backend = windows.UserPath(self.key)
        scratch = RUNTIME / 'scratch'
        scratch.mkdir(parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temp.cleanup)
        self.user = Path(temp.name).resolve()
        self.checkout = self.user / 'Getzilla'
        self.checkout.mkdir()
        self.original = f'operator;{self.checkout / "bin"};{self.checkout / ".venv/Scripts"};%UNKNOWN%'
        self.save(self.original)

    def save(self, value):
        with self.reg.OpenKey(self.reg.HKEY_CURRENT_USER, self.key, 0, self.reg.KEY_SET_VALUE) as key:
            self.reg.SetValueEx(key, 'Path', 0, self.reg.REG_EXPAND_SZ, value)

    def test_commit_rollback_and_competing_operator_save(self):
        expected = self.backend.read()
        retained = ('operator;%UNKNOWN%', self.reg.REG_EXPAND_SZ)
        with self.backend.transaction(expected, retained):
            pass
        self.assertEqual(self.backend.read(), expected)
        with self.backend.transaction(expected, retained) as commit:
            commit()
        self.assertEqual(self.backend.read(), retained)
        self.save(self.original + ';new')
        with self.assertRaisesRegex(ValueError, 'changed'), self.backend.transaction(expected, retained):
            self.fail('accepted stale PATH')
        self.assertEqual(self.backend.read()[0], self.original + ';new')

    def test_conflicting_native_write_preserves_the_final_operator_value(self):
        changed = self.original + ';operator-save'
        original = self.backend.read()
        retained = 'operator;%UNKNOWN%', self.reg.REG_EXPAND_SZ
        saved = False
        with self.backend.transaction(original, retained) as commit:
            try:
                self.save(changed)
                saved = True
            except OSError as exc:
                # KTM may serialize by rejecting the competing writer.
                self.assertEqual(exc.winerror, 6800)
            else:
                with self.assertRaises(OSError):
                    commit()
        if not saved:
            self.save(changed)
        self.assertEqual(self.backend.read()[0], changed)

    def test_batch_forwards_options_and_status_through_external_python(self):
        for name in ('bin/getzilla.cmd', 'scripts/uninstall.ps1'):
            path = self.checkout / name
            path.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / name, path)
        script = self.checkout / 'scripts/getzilla_self_uninstall.py'
        script.write_text('import json,sys; print(json.dumps([sys.executable, *sys.argv[1:]])); sys.exit(29)')
        env = {**os.environ, 'HOME': str(self.user), 'USERPROFILE': str(self.user),
               'LOCALAPPDATA': str(self.user / 'Local'), 'GETZILLA_HOME': str(self.user / 'wrong'),
               'TEMP': str(self.user), 'TMP': str(self.user)}
        subprocess.run([sys.executable, '-I', '-B', '-m', 'venv', '--copies', '--without-pip',
                        str(self.checkout / '.venv')], env=env, check=True, capture_output=True, timeout=30)
        args = ['--home', str(self.user / 'with spaces'), '--yes', '--keep-state']
        result = subprocess.run([str(self.checkout / 'bin/getzilla.cmd'), 'self-uninstall', *args],
                                env=env, cwd=self.user, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 29, result.stderr)
        worker, *forwarded = json.loads(result.stdout)
        self.assertFalse(Path(worker).resolve().is_relative_to(self.checkout))
        self.assertEqual(forwarded, args)

    def test_windows_refuses_junction_without_touching_destination(self):
        outside = self.user / 'operator directory'
        outside.mkdir()
        marker = outside / 'notes'
        marker.write_bytes(b'keep')
        junction = self.checkout / 'link'
        subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/j', str(junction), str(outside)],
                       check=True, capture_output=True, timeout=15)
        with self.assertRaisesRegex(ValueError, 'reparse'):
            core._tree_stamp(self.checkout, checkout=True)
        self.assertEqual(marker.read_bytes(), b'keep')

    def test_git_guards_and_registry_commit_failure_restore_checkout(self):
        from getzilla import machine_uninstall as mu
        for name in ('bin/getzilla.cmd', 'scripts/getzilla_cli.py', '.getzilla/getzilla/__init__.py'):
            path = self.checkout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        env = {**os.environ, 'HOME': str(self.user), 'USERPROFILE': str(self.user),
               'LOCALAPPDATA': str(self.user / 'Local'), 'GIT_CONFIG_GLOBAL': os.devnull,
               'GIT_CONFIG_NOSYSTEM': '1', 'GETZILLA_HOME': str(self.user / 'foreign')}
        def git(*args):
            subprocess.run(['git', '-C', str(self.checkout), '-c', 'user.name=Fixture',
                            '-c', 'user.email=t@t', *args], env=env, check=True, capture_output=True, timeout=15)
        @contextlib.contextmanager
        def conflicted(*_args):
            def refuse():
                raise OSError('transaction conflict')
            yield refuse

        git('init', '-q')
        git('add', '.')
        git('commit', '-qm', 'fixture')
        with mock.patch.object(core, 'ROOT', self.checkout), mock.patch.dict(os.environ, env), \
                mock.patch.object(sys, 'argv', ['fixture', '--yes', '--keep-state', '--force']):
            self.assertNotEqual(core.main(windows_path=self.backend), 0)
            git('update-ref', 'refs/remotes/origin/main', 'HEAD')
            git('update-index', '--skip-worktree', 'bin/getzilla.cmd')
            self.assertNotEqual(core.main(windows_path=self.backend), 0)
            git('update-index', '--no-skip-worktree', 'bin/getzilla.cmd')
            self.assertEqual(mu.dirty_files(self.checkout), [])
            with mock.patch.object(self.backend, 'transaction', conflicted):
                self.assertNotEqual(core.main(windows_path=self.backend), 0)
                self.assertTrue(self.checkout.is_dir())
                self.assertEqual(self.backend.read()[0], self.original)
            self.assertEqual(core.main(windows_path=self.backend), 0)
            self.assertFalse(self.checkout.exists())
            self.assertEqual(self.backend.read()[0], 'operator;%UNKNOWN%')
