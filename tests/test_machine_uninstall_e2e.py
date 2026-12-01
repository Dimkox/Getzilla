"""Native subprocess uninstall acceptance, using only private fixture homes."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = next((p for p in ROOT.parents if p.name == 'runtime' and p.parent.name == '.getzilla'),
               ROOT / '.getzilla/runtime')
spec = importlib.util.spec_from_file_location('uninstall_observer', ROOT / '.github/ci/uninstall_e2e.py')
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)


class PrivateFixture(unittest.TestCase):
    def setUp(self):
        scratch = RUNTIME / 'scratch'
        scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.user = Path(temporary.name)
        private_tmp = mock.patch.object(tempfile, 'tempdir', str(self.user))
        private_tmp.start()
        self.addCleanup(private_tmp.stop)
        self.project = self.user / 'consumer'
        self.project.mkdir()
        self.env = {key: value for key, value in os.environ.items()
                    if not key.upper().startswith(('GIT_', 'GETZILLA_'))
                    and not any(part in key.upper() for part in ('_TOKEN', '_KEY', '_SECRET'))
                    and key.upper() not in ('BASH_ENV', 'ENV', 'PYTHONPATH', 'PYTHONSTARTUP')}
        self.env.update(HOME=str(self.user), USERPROFILE=str(self.user),
                        XDG_CONFIG_HOME=str(self.user / 'config'), APPDATA=str(self.user / 'Roaming'),
                        LOCALAPPDATA=str(self.user / 'Local'), TMPDIR=str(self.user), TEMP=str(self.user),
                        TMP=str(self.user), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
                        GIT_TERMINAL_PROMPT='0', PYTHONNOUSERSITE='1', PYTHONDONTWRITEBYTECODE='1')
        self.git(self.project, 'init', '-q')
        (self.project / '.gitignore').write_text('ignored.txt\n', encoding='utf-8')
        (self.project / 'tracked.txt').write_bytes(b'committed consumer fixture\n')
        self.git(self.project, 'add', '-A')
        self.git(self.project, 'commit', '-qm', 'consumer fixture')
        self.private = (b'PRIVATE-PROFILE-FIXTURE', b'PRIVATE-NATIVE-SIGNIN-FIXTURE',
                        b'PRIVATE-CONSUMER-FIXTURE', b'PRIVATE-IGNORED-FIXTURE')
        (self.project / 'tracked.txt').write_bytes(self.private[2])
        (self.project / 'untracked.txt').write_bytes(self.private[2] + b'-untracked')
        (self.project / 'ignored.txt').write_bytes(self.private[3])
        (self.user / '.bashrc').write_bytes(b'echo ' + self.private[0] + b'\n')
        (self.user / '.zshrc').write_bytes(b'echo retained\r\n')
        (self.user / '.codex').mkdir()
        (self.user / '.codex/auth.json').write_bytes(self.private[1])
        (self.user / '.getzilla').mkdir()
        (self.user / '.getzilla/operator-note.txt').write_bytes(self.private[2])

    def git(self, directory, *arguments):
        return subprocess.run(['git', '-C', str(directory), '-c', 'user.name=Fixture',
                               '-c', 'user.email=fixture@example.invalid', *arguments],
                              env=self.env, check=True, capture_output=True, timeout=30)


class PreservationObserverTests(PrivateFixture):
    def test_observer_refuses_incomplete_file_inventory(self):
        original = os.scandir
        def scan(directory):
            if directory in (self.project, str(self.project)):
                raise PermissionError('private fixture')
            return original(directory)
        with mock.patch.object(observer.os, 'scandir', side_effect=scan):
            with self.assertRaisesRegex(ValueError, '^fixture file inventory unavailable$'):
                observer.project_state(self.project)

    def test_hash_observer_reports_missing_or_changed_data_without_contents(self):
        before = observer.snapshot(self.user, self.project)
        self.assertEqual(observer.verify(before, self.user, self.project), [])
        (self.user / '.bashrc').write_bytes(b'changed ' + self.private[0])
        (self.user / '.codex/auth.json').unlink()
        (self.project / 'ignored.txt').write_bytes(b'changed ' + self.private[3])
        errors = observer.verify(before, self.user, self.project)
        self.assertIn('profile changed: .bashrc', errors)
        self.assertIn('retained file changed: .codex/auth.json', errors)
        self.assertIn('consumer file inventory changed', errors)
        self.assertFalse(any(value.decode() in repr(errors) for value in self.private),
                         'diagnostic contains fixture payload')

    def test_observer_detects_untracked_loss_and_unexpected_removal_residue(self):
        before = observer.snapshot(self.user, self.project)
        (self.project / 'untracked.txt').unlink()
        residue = self.user / 'owned-target'
        residue.mkdir()
        errors = observer.verify(before, self.user, self.project, removed=[residue])
        self.assertIn('consumer file inventory changed', errors)
        self.assertIn('consumer Git state changed', errors)
        self.assertIn('owned removal target remains', errors)


class NativeUninstallEndToEndTests(PrivateFixture):
    def installation(self):
        install = self.user / 'Getzilla installation'
        (install / 'scripts').mkdir(parents=True)
        (install / 'bin').mkdir()
        for name in ('getzilla_cli.py', 'getzilla_self_uninstall.py', 'uninstall.sh', 'uninstall.ps1'):
            shutil.copy2(ROOT / 'scripts' / name, install / 'scripts' / name)
        for name in ('getzilla', 'getzilla.cmd'):
            shutil.copy2(ROOT / 'bin' / name, install / 'bin' / name)
        shutil.copytree(ROOT / '.getzilla/getzilla', install / '.getzilla/getzilla',
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (install / '.gitignore').write_text('.venv/\n.getzilla/runtime/\n', encoding='utf-8')
        self.git(install, 'init', '-q')
        self.git(install, 'add', '-A')
        self.git(install, 'commit', '-qm', 'exact source installation fixture')
        self.git(install, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
        (install / '.venv/Scripts').mkdir(parents=True)
        (install / '.venv/ignored.txt').write_bytes(self.private[3])
        tools = self.user / '.getzilla/bin'
        tools.mkdir()
        (tools / 'opengrep').write_bytes(b'owned non-executable tool fixture')
        self.env['GETZILLA_HOME'] = str(self.project)
        return install

    def run_command(self, command, expected):
        result = subprocess.run([str(value) for value in command], cwd=self.project, env=self.env,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        self.assertFalse(any(value.decode() in result.stdout + result.stderr for value in self.private),
                         'command output contains fixture payload')
        self.assertEqual(result.returncode, expected, 'unexpected uninstall exit status')
        return result

    @unittest.skipIf(os.name == 'nt', 'native POSIX launcher')
    def test_posix_launcher_preserves_consumer_profiles_and_native_sign_in(self):
        before = observer.snapshot(self.user, self.project)
        install = self.installation()
        link = self.user / '.local/bin/getzilla'
        link.parent.mkdir(parents=True)
        link.symlink_to(os.path.relpath(install / 'bin/getzilla', link.parent))
        for name, newline in (('.bashrc', b'\n'), ('.zshrc', b'\r\n')):
            profile = self.user / name
            profile.write_bytes(profile.read_bytes() + newline +
                                b'# Getzilla: tools in ~/.getzilla/bin' + newline +
                                b'export PATH="$HOME/.getzilla/bin:$PATH"' + newline)
        command = ['sh', install / 'scripts/uninstall.sh']
        preflight = observer.snapshot(self.user, self.project)
        self.run_command([*command, '--dry-run'], 0)
        self.run_command(command, 2)
        self.run_command([*command, '--yes'], 2)
        self.assertEqual(observer.verify(preflight, self.user, self.project), [])
        self.assertTrue(install.is_dir() and link.is_symlink())
        self.run_command([*command, '--yes', '--force'], 0)
        self.assertEqual(observer.verify(before, self.user, self.project,
                         removed=[install, link, self.user / '.getzilla/bin']), [])
        self.assertEqual(list(self.user.glob('.getzilla-uninstall-*')), [])

    @unittest.skipIf(os.name == 'nt', 'native POSIX launcher')
    def test_keep_agent_config_refuses_redirected_native_data(self):
        install = self.installation()
        native = self.user / '.getzilla/cache/native-agent'
        native.mkdir(parents=True)
        private = native / 'sign-in-fixture'
        private.write_bytes(self.private[1])
        (self.user / '.claude').symlink_to(native, target_is_directory=True)
        before = observer.snapshot(self.user, self.project)
        self.run_command(['sh', install / 'scripts/uninstall.sh', '--yes',
                          '--keep-checkout', '--keep-agent-config'], 2)
        self.assertEqual(observer.verify(before, self.user, self.project), [])
        self.assertTrue(private.exists() and private.read_bytes() == self.private[1],
                        'redirected native fixture was not preserved')
        self.assertTrue(install.is_dir())

    @unittest.skipUnless(os.name == 'nt', 'native Windows transaction and filesystem')
    def test_windows_core_uses_private_hkcu_and_preserves_unrelated_paths(self):
        import winreg
        before = observer.snapshot(self.user, self.project)
        install = self.installation()
        subkey = 'Software\\GetzillaUninstallE2E\\' + uuid.uuid4().hex
        original = r'%USERPROFILE%\unrelated-missing;C:\fixture-missing'
        installed = original + ';' + ';'.join(map(str, (install / 'bin', install / '.venv/Scripts',
                                                         self.user / '.getzilla/bin')))
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            winreg.SetValueEx(key, 'Path', 0, winreg.REG_EXPAND_SZ, installed)
        self.addCleanup(winreg.DeleteKey, winreg.HKEY_CURRENT_USER, subkey)
        bootstrap = self.user / 'private-registry-bootstrap.py'
        bootstrap.write_text(
            "import importlib.util,sys\nfrom pathlib import Path\n"
            "root=Path(sys.argv[1]); subkey=sys.argv[2]\n"
            "sys.path.insert(0,str(root/'.getzilla'))\n"
            "from getzilla.windows_uninstall import UserPath\n"
            "spec=importlib.util.spec_from_file_location('fixture_core',root/'scripts/getzilla_self_uninstall.py')\n"
            "core=importlib.util.module_from_spec(spec); spec.loader.exec_module(core)\n"
            "sys.argv=['self-uninstall',*sys.argv[3:]]\n"
            "raise SystemExit(core.main(windows_path=UserPath(subkey)))\n", encoding='utf-8')
        wrapper = [os.environ['COMSPEC'], '/d', '/c', install / 'bin/getzilla.cmd', 'self-uninstall']
        self.run_command([*wrapper, '--dry-run'], 0)
        self.run_command([*wrapper, '--not-an-option'], 2)
        command = [sys.executable, '-I', '-B', bootstrap, install, subkey]
        self.run_command(command, 2)
        self.run_command([*command, '--yes'], 2)
        self.assertEqual(observer.verify(before, self.user, self.project), [])
        self.assertTrue(install.is_dir())
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            self.assertEqual(winreg.QueryValueEx(key, 'Path'), (installed, winreg.REG_EXPAND_SZ))
        self.run_command([*command, '--yes', '--force'], 0)
        self.assertEqual(observer.verify(before, self.user, self.project,
                         removed=[install, self.user / '.getzilla/bin']), [])
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            self.assertEqual(winreg.QueryValueEx(key, 'Path'), (original, winreg.REG_EXPAND_SZ))
        self.assertEqual(list(self.user.glob('.getzilla-uninstall-*')), [])
