"""Helpers for the machine uninstaller: .getzilla/getzilla/machine_uninstall.py."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import machine_uninstall as mu  # noqa: E402
from getzilla import updater

PATH_LINES = '\n# Getzilla: tools in ~/.getzilla/bin\nexport PATH="$HOME/.getzilla/bin:$PATH"\n'


class MachineUninstallHelpersTest(unittest.TestCase):
    def setUp(self) -> None:
        runtime = next((p for p in ROOT.parents if p.name == 'runtime' and p.parent.name == '.getzilla'),
                       ROOT / '.getzilla/runtime')
        scratch = runtime / 'scratch'
        scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        private_tmp = mock.patch.object(tempfile, 'tempdir', str(self.temp))
        private_tmp.start()
        self.addCleanup(private_tmp.stop)

    def checkout(self) -> Path:
        home = self.temp / 'Getzilla'
        (home / 'scripts').mkdir(parents=True)
        (home / 'scripts/getzilla_cli.py').write_text('', encoding='utf-8')
        (home / '.getzilla/getzilla').mkdir(parents=True)
        return home

    def test_checkout_detection(self) -> None:
        self.assertTrue(mu.is_checkout(self.checkout()))
        self.assertFalse(mu.is_checkout(self.temp))

    def test_unsafe_targets(self) -> None:
        user = self.temp / 'user'
        user.mkdir()
        self.assertTrue(mu.unsafe_target(user, user))
        self.assertTrue(mu.unsafe_target(self.temp, user))
        self.assertTrue(mu.unsafe_target(Path(user.anchor), user))
        self.assertFalse(mu.unsafe_target(user / '.getzilla', user))

    def test_agent_directory_and_file_aliases_protect_only_overlapping_targets(self):
        cache = self.temp / '.getzilla/cache'
        cache.mkdir(parents=True)
        record = cache / 'private-fixture'
        record.touch()
        for relative, destination in (('.claude', cache), ('.codex/auth.json', record), ('.qwen/settings.json', record)):
            alias = self.temp / relative
            alias.parent.mkdir(exist_ok=True)
            alias.symlink_to(destination, target_is_directory=destination.is_dir())
            with self.subTest(relative=relative):
                self.assertTrue(mu.unsafe_target(cache.parent, self.temp))
                self.assertTrue(mu.unsafe_target(cache, self.temp))
                self.assertTrue(mu.unsafe_target(record, self.temp))
                self.assertFalse(mu.unsafe_target(self.temp / '.getzilla/bin', self.temp))
            alias.unlink()
        with mock.patch.object(os, 'scandir', side_effect=PermissionError):
            self.assertTrue(mu.unsafe_target(cache, self.temp))

    def test_unresolvable_agent_directory_refuses_cleanup(self):
        alias = self.temp / '.codex'
        alias.symlink_to(alias, target_is_directory=True)
        self.assertTrue(mu.unsafe_target(self.temp / '.getzilla', self.temp))

    def test_path_block_is_removed_and_other_lines_stay(self) -> None:
        profile = self.temp / '.bashrc'
        profile.write_text('alias ll="ls -l"\n' + PATH_LINES + 'export EDITOR=vi\n', encoding='utf-8')
        self.assertTrue(mu.strip_path_block(profile, apply=False))
        self.assertIn(mu.PATH_MARKER, profile.read_text(encoding='utf-8'))
        self.assertTrue(mu.strip_path_block(profile, apply=True))
        self.assertEqual(profile.read_text(encoding='utf-8'), 'alias ll="ls -l"\nexport EDITOR=vi\n')
        self.assertFalse(mu.strip_path_block(profile, apply=True))
        self.assertFalse(mu.strip_path_block(self.temp / 'missing', apply=True))

    def test_incomplete_or_edited_blocks_are_untouched(self) -> None:
        profile = self.temp / '.profile'
        for marker, command in (
            (mu.PATH_MARKER, 'echo "$HOME/.getzilla/bin"'),
            (mu.PATH_MARKER, '# keep ~/.getzilla/bin visible'),
            (mu.PATH_MARKER, 'export PATH="$HOME/.getzilla/bin:$PATH" # customized'),
            (' ' + mu.PATH_MARKER, 'export PATH="$HOME/.getzilla/bin:$PATH"'),
            (mu.PATH_MARKER, ''), (mu.PATH_MARKER, '\n'),
        ):
            with self.subTest(marker=marker, command=command):
                original = ('alias x=y\r\n\n' + marker + '\n' + command).encode()
                profile.write_bytes(original)
                self.assertFalse(mu.strip_path_block(profile, apply=False))
                self.assertFalse(mu.strip_path_block(profile, apply=True))
                self.assertEqual(profile.read_bytes(), original)

    @unittest.skipIf(os.name == 'nt', 'POSIX shell installer')
    def test_installer_round_trip_preserves_original_profile_bytes(self) -> None:
        profile = self.temp / '.bashrc'
        with mock.patch.object(Path, 'home', return_value=self.temp), mock.patch.object(mu.agent_setup, '_store_env',
                                                                                        return_value=[]):
            for original in (b'', b'echo retained', b'echo retained\n', b'echo retained\r\n'):
                with self.subTest(original=original):
                    profile.write_bytes(original)
                    updater.export_environment(self.temp / 'state')
                    installed = profile.read_bytes()
                    self.assertTrue(mu.strip_path_block(profile, apply=False))
                    self.assertEqual(profile.read_bytes(), installed)
                    self.assertTrue(mu.strip_path_block(profile, apply=True))
                    self.assertEqual(profile.read_bytes(), original)
                    self.assertFalse(mu.strip_path_block(profile, apply=True))

    def test_remove_exact_crlf_block_preserves_neighbor_bytes(self) -> None:
        profile = self.temp / '.profile'
        before, after = '# café\r\n \t\r\n'.encode(), b'echo tail'
        block = PATH_LINES.replace('\n', '\r\n').encode()
        profile.write_bytes(before + block + after)
        self.assertTrue(mu.strip_path_block(profile, apply=True))
        self.assertEqual(profile.read_bytes(), before + after)
        self.assertFalse(mu.strip_path_block(profile, apply=True))

    @unittest.skipIf(os.name == 'nt', 'POSIX shell installer')
    def test_operator_shell_data_is_not_an_installed_command(self) -> None:
        profile = self.temp / '.bashrc'
        for start, finish in (("cat <<'CONFIG'", 'CONFIG'), ("example='", "'"), ('echo \\', '')):
            with self.subTest(start=start):
                original = (start + '\n' + PATH_LINES + finish + '\n').encode()
                profile.write_bytes(original)
                with mock.patch.object(Path, 'home', return_value=self.temp), mock.patch.object(
                    mu.agent_setup, '_store_env', return_value=[],
                ):
                    self.assertEqual(updater.export_environment(self.temp / 'state'), [])
                self.assertFalse(mu.strip_path_block(profile, apply=False))
                self.assertFalse(mu.strip_path_block(profile, apply=True))
                self.assertEqual(profile.read_bytes(), original)

    def test_intervening_profile_save_wins(self) -> None:
        profile = self.temp / '.profile'
        original = ('echo kept\n' + PATH_LINES).encode()
        later = original + b'echo operator-save\n'
        pattern = mu._PATH_BLOCK
        for replace in (False, True):
            with self.subTest(replace=replace):
                profile.write_bytes(original)

                def save_after_read(text):
                    if replace:
                        replacement = self.temp / 'editor-save'
                        replacement.write_bytes(original)
                        replacement.replace(profile)
                    else:
                        profile.write_bytes(later)
                    return pattern.finditer(text)

                with mock.patch.object(mu, '_PATH_BLOCK', wraps=pattern) as matcher:
                    matcher.finditer.side_effect = save_after_read
                    with self.assertRaises(OSError):
                        mu.strip_path_block(profile, apply=True)
                    matcher.finditer.assert_called_once()
                self.assertEqual(profile.read_bytes(), original if replace else later)

    def test_operator_save_at_native_exchange_is_restored(self) -> None:
        profile = self.temp / '.profile'
        original = ('echo kept\n' + PATH_LINES).encode()
        later = original + b'echo operator-save\n'
        profile.write_bytes(original)
        module, name = ((mu.fsx, 'exchange_at') if os.name == 'nt'
                        else (mu.workflow_artifacts, '_renameat2_exchange_call'))
        exchange = getattr(module, name)
        calls = []

        def save_before_exchange(*args):
            if not calls:
                replacement = self.temp / 'operator-save'
                replacement.write_bytes(later)
                replacement.replace(profile)
            calls.append(name)
            return exchange(*args)

        with mock.patch.object(module, name, side_effect=save_before_exchange), self.assertRaises(OSError):
            mu.strip_path_block(profile, apply=True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(profile.read_bytes(), later)
        self.assertEqual(list(self.temp.iterdir()), [profile])

    def test_another_marker_prevents_installation(self) -> None:
        profile = self.temp / '.profile'
        original = ('# My notes quote ' + mu.PATH_MARKER + '\n' + PATH_LINES).encode()
        profile.write_bytes(original)
        self.assertFalse(mu.strip_path_block(profile, apply=True))
        self.assertEqual(profile.read_bytes(), original)

    def test_removal_cannot_turn_operator_lines_into_another_owned_block(self) -> None:
        profile = self.temp / '.profile'
        original = (mu.PATH_MARKER + PATH_LINES + 'export PATH="$HOME/.getzilla/bin:$PATH"\n').encode()
        profile.write_bytes(original)
        self.assertFalse(mu.strip_path_block(profile, apply=False))
        self.assertFalse(mu.strip_path_block(profile, apply=True))
        self.assertEqual(profile.read_bytes(), original)

    def test_only_the_link_into_this_checkout_is_owned(self) -> None:
        home = self.checkout()
        link = self.temp / 'getzilla-cli'
        self.assertNotEqual(link.name.casefold(), home.name.casefold())
        link.symlink_to(home / 'bin' / 'getzilla')
        self.assertTrue(mu.owned_link(link, home))
        self.assertFalse(mu.owned_link(link, self.temp / 'other'))
        self.assertFalse(mu.owned_link(self.temp / 'missing', home))

    def test_link_must_name_the_checkout_command_directly(self) -> None:
        home = self.checkout()
        link = self.temp / '.local/bin/getzilla'
        link.parent.mkdir(parents=True)
        command = home / 'bin/getzilla'
        link.symlink_to(os.path.relpath(command, link.parent))
        self.assertTrue(mu.owned_link(link, home))
        alias = self.temp / 'alias'
        alias.symlink_to(command)
        link.unlink()
        link.symlink_to(os.path.relpath(alias, link.parent))
        self.assertFalse(mu.owned_link(link, home))

    def test_path_entries_inside_roots(self) -> None:
        root = self.temp / 'Getzilla'
        self.assertTrue(mu.inside(str(root / 'bin'), [root]))
        self.assertTrue(mu.inside(str(root), [root]))
        self.assertFalse(mu.inside(str(self.temp / 'Getzilla2'), [root]))

    def test_dirty_files(self) -> None:
        home = self.checkout()
        if not shutil.which('git'):
            self.skipTest('git is missing')
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_')}
        env.update(HOME=str(self.temp), USERPROFILE=str(self.temp), GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_NOSYSTEM='1', XDG_CONFIG_HOME=str(self.temp))
        git = ['git', '-C', str(home), '-c', 'user.name=t', '-c', 'user.email=t@t']
        (home / '.gitignore').write_text('notes.local\n', encoding='utf-8')
        for args in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'x']):
            subprocess.run([*git, *args], env=env, check=True, timeout=15)
        overridden = {**env, 'GIT_DIR': str(self.temp / 'elsewhere'), 'GIT_INDEX_FILE': str(self.temp / 'wrong-index')}
        with mock.patch.dict(os.environ, overridden, clear=True):
            self.assertEqual(mu.dirty_files(home), [])
            (home / 'scripts/getzilla_cli.py').write_text('edit\n', encoding='utf-8')
            (home / 'operator notes').touch()
            status = mu.dirty_files(home)
            self.assertTrue(any('scripts/getzilla_cli.py' in line for line in status), status)
            self.assertTrue(any('operator notes' in line for line in status), status)
            (home / 'notes.local').write_bytes(b'local notes')
            with self.subTest(ignored=True):
                self.assertIn('!! notes.local', mu.dirty_files(home))

        for flag in ('assume-unchanged', 'skip-worktree'):
            with self.subTest(flag=flag):
                subprocess.run([*git, 'update-index', '--' + flag, 'scripts/getzilla_cli.py'],
                               env=env, check=True, timeout=15)
                with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(OSError):
                    mu.dirty_files(home)
                subprocess.run([*git, 'update-index', '--no-' + flag, 'scripts/getzilla_cli.py'],
                               env=env, check=True, timeout=15)
        # A parent index records only the nested commit, not ignored data inside its working tree.
        commit = subprocess.check_output([*git, 'rev-parse', 'HEAD'], env=env, timeout=15).decode().strip()
        subprocess.run([*git, 'update-index', '--add', '--cacheinfo', f'160000,{commit},vendor'],
                       env=env, check=True, timeout=15)
        with mock.patch.dict(os.environ, env, clear=True), self.assertRaisesRegex(OSError, 'index'):
            mu.dirty_files(home)

    def test_status_uses_private_metadata_and_reports_same_size_edit(self) -> None:
        home = self.checkout()
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_')}
        env.update(HOME=str(self.temp), USERPROFILE=str(self.temp), XDG_CONFIG_HOME=str(self.temp),
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        (home / '.gitattributes').write_bytes(b'tracked filter=fixture\n')
        tracked = home / 'tracked'
        tracked.write_bytes(b'old\n')
        git = ['git', '-C', str(home), '-c', 'user.name=Fixture', '-c', 'user.email=t@t']
        for args in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'fixture'],
                     ['config', 'filter.fixture.required', 'true'],
                     ['config', 'filter.fixture.clean', 'nonexistent-fixture-callback']):
            subprocess.run([*git, *args], env=env, check=True, timeout=15)
        self.assertIn(b'nonexistent-fixture-callback', (home / '.git/config').read_bytes())
        tracked.write_bytes(b'new\n')
        os.utime(tracked, (1, 1))
        launch = subprocess.Popen
        inspected = []

        def observe(command, **options):
            if 'status' in command:
                directory = Path(next((arg.removeprefix('--git-dir=') for arg in command if arg.startswith('--git-dir=')), '.'))
                self.assertTrue(directory.is_absolute() and directory.resolve() != home / '.git',
                                'refused live repository status before spawning Git')
                self.assertEqual(Path(options['env']['GIT_COMMON_DIR']), directory)
                self.assertNotIn(b'nonexistent-fixture-callback', (directory / 'config').read_bytes())
                inspected.append(directory)
            return launch(command, **options)

        with mock.patch.object(subprocess, 'Popen', side_effect=observe):
            self.assertIn(' M tracked', mu.dirty_files(home))
        self.assertEqual(len(inspected), 1)
        self.assertFalse(inspected[0].exists())

    def test_missing_external_or_unusable_git_metadata_refuses(self) -> None:
        home = self.checkout()
        git = home / '.git'
        external = self.temp / 'metadata'
        external.mkdir()
        with mock.patch.object(mu, 'run_git_read') as command:
            with self.assertRaises(OSError):
                mu.dirty_files(home)
            git.write_bytes(b'gitdir: ../metadata\n')
            with self.assertRaises(OSError):
                mu.dirty_files(home)
            git.unlink()
            git.symlink_to(external, target_is_directory=True)
            with self.assertRaises(OSError):
                mu.dirty_files(home)
            command.assert_not_called()

    def test_failed_or_timed_out_status_refuses(self) -> None:
        home = self.checkout()
        (home / '.git').mkdir()
        failures = ((1, b'', b'private diagnostic'), subprocess.TimeoutExpired('git', 1),
                    OSError('private diagnostic'), ValueError('private diagnostic'))
        for outcome in failures:
            with self.subTest(outcome=type(outcome).__name__), mock.patch.object(mu, 'run_git_read') as run:
                if isinstance(outcome, BaseException):
                    run.side_effect = outcome
                else:
                    run.return_value = outcome
                with self.assertRaises(OSError) as exc:
                    mu.dirty_files(home)
                self.assertNotIn('private diagnostic', str(exc.exception))
                self.assertLessEqual(run.call_args.kwargs['timeout'], 30)

    def test_symlink_to_protected_directory_is_only_unlinked(self) -> None:
        home = self.temp / 'user'
        home.mkdir()
        retained = home / 'keep'
        retained.touch()
        link = self.temp / 'linked'
        link.symlink_to(home, target_is_directory=True)
        self.assertTrue(mu.unsafe_target(link, home))
        mu.remove_tree(link)
        self.assertFalse(link.is_symlink())
        self.assertTrue(retained.is_file())

    def test_remove_tree_handles_read_only_files(self) -> None:
        folder = self.temp / 'tree'
        (folder / 'sub').mkdir(parents=True)
        (folder / 'sub/file').write_text('x', encoding='utf-8')
        os.chmod(folder / 'sub/file', 0o444)
        mu.remove_tree(folder)
        self.assertFalse(folder.exists())


if __name__ == '__main__':
    unittest.main()
