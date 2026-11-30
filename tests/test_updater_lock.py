"""Offline updater ownership checks with a real, test-owned second process."""

from __future__ import annotations

import contextlib
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import fsx, state, updater


def hold_lock(root: Path, ready: Path) -> None:
    with updater.update_lock(root, time.time()) as acquired:
        if not acquired:
            raise RuntimeError('fixture owner could not acquire its lock')
        ready.write_text('held', encoding='utf-8')
        sys.stdin.read(1)


class UpdaterLockTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix='getzilla-updater-lock-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / 'state'

    @contextlib.contextmanager
    def owner(self):
        ready = self.root.parent / 'owner-ready'
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), '--hold', str(self.root), str(ready)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 15
            while not ready.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    self.fail(f'fixture owner did not become ready; returncode={process.poll()}')
                time.sleep(0.01)
            yield process
        finally:
            try:
                process.communicate('x' if process.poll() is None else None, timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=15)

    def test_live_process_keeps_lock_beyond_marker_age_limit(self) -> None:
        with self.owner() as process:
            marker = self.root / updater.LOCK_FILE
            before = marker.read_bytes(), marker.stat().st_ino
            later = marker.stat().st_mtime + updater.LOCK_STALE_SECONDS + 1
            with updater.update_lock(self.root, later) as acquired:
                self.assertFalse(acquired, 'a live updater lost ownership to an aged marker')
            self.assertIsNone(process.poll())
            self.assertEqual((marker.read_bytes(), marker.stat().st_ino), before)
        self.assertFalse(marker.exists())
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)

    def test_owned_process_crash_releases_guard_for_stale_marker_recovery(self) -> None:
        with self.owner() as process:
            process.kill()
            process.wait(timeout=15)
            marker = self.root / updater.LOCK_FILE
            self.assertTrue(marker.exists())
            later = marker.stat().st_mtime + updater.LOCK_STALE_SECONDS + 1
            with updater.update_lock(self.root, later) as acquired:
                self.assertTrue(acquired)
        self.assertFalse(marker.exists())

    def test_exception_releases_marker_and_guard(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
            with updater.update_lock(self.root, time.time()) as acquired:
                self.assertTrue(acquired)
                raise RuntimeError('fixture failure')
        self.assertFalse((self.root / updater.LOCK_FILE).exists())
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)

    def test_guard_inode_persists_between_owners(self) -> None:
        guard = self.root / (updater.LOCK_FILE + '.guard')
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)
            original = guard.stat()
        self.assertTrue(guard.is_file())
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)
            current = guard.stat()
            self.assertEqual((current.st_dev, current.st_ino), (original.st_dev, original.st_ino))

    def test_fresh_legacy_marker_refusal_does_not_leak_guard(self) -> None:
        self.root.mkdir()
        marker = self.root / updater.LOCK_FILE
        marker.write_text('legacy-owner', encoding='utf-8')
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertFalse(acquired)
        self.assertEqual(marker.read_text(encoding='utf-8'), 'legacy-owner')
        marker.unlink()
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)

    def test_unexpected_lock_error_is_not_contention(self) -> None:
        with mock.patch.object(fsx, 'lock_file', side_effect=OSError(errno.EIO, 'fixture I/O failure')):
            with self.assertRaisesRegex(OSError, 'fixture I/O failure'):
                with updater.update_lock(self.root, time.time()):
                    self.fail('an unavailable OS lock admitted the update')
        self.assertFalse((self.root / updater.LOCK_FILE).exists())

    def test_guard_symlink_cannot_admit_an_update(self) -> None:
        self.root.mkdir()
        target = self.root.parent / 'other-file'
        target.write_text('retained', encoding='utf-8')
        try:
            (self.root / (updater.LOCK_FILE + '.guard')).symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest('host cannot create a symlink')
        with self.assertRaises(OSError):
            with updater.update_lock(self.root, time.time()):
                self.fail('unsafe guard admitted the update')
        self.assertEqual(target.read_text(encoding='utf-8'), 'retained')

    def test_marker_write_failure_closes_descriptor_and_releases_guard(self) -> None:
        descriptors = []

        def failed_write(descriptor, data):
            descriptors.append(descriptor)
            raise OSError(errno.EIO, 'marker write failed')

        with mock.patch.object(os, 'write', side_effect=failed_write):
            with self.assertRaisesRegex(OSError, 'marker write failed'):
                with updater.update_lock(self.root, time.time()):
                    self.fail('unwritten marker admitted the update')
        self.assertEqual(len(descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])
        self.assertFalse((self.root / updater.LOCK_FILE).exists())
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)


    def test_marker_write_failure_preserves_a_replacement(self):
        marker = self.root / updater.LOCK_FILE
        replaced = False

        def replace_during_write(descriptor, data):
            nonlocal replaced
            incoming = self.root / 'replacement'
            incoming.write_bytes(b'')
            try:
                os.replace(incoming, marker)
            except PermissionError:
                self.assertEqual(os.name, 'nt')
                self.assertEqual(marker.stat().st_ino, os.fstat(descriptor).st_ino)
            else:
                replaced = True
            raise OSError(errno.EIO, 'marker write failed')

        with mock.patch.object(os, 'write', side_effect=replace_during_write):
            with self.assertRaisesRegex(OSError, 'marker write failed'):
                with updater.update_lock(self.root, time.time()):
                    self.fail('unwritten marker admitted the update')
        if replaced:
            self.assertTrue(marker.exists(), 'cleanup removed a replacement marker')
            self.assertEqual(marker.read_bytes(), b'')
        else:
            self.assertFalse(marker.exists(), 'cleanup left its own failed marker')

    def test_short_marker_write_does_not_admit_an_update(self):
        write = os.write
        with mock.patch.object(os, 'write', side_effect=lambda fd, data: write(fd, data[:1])):
            with self.assertRaisesRegex(OSError, 'incomplete updater marker'):
                with updater.update_lock(self.root, time.time()):
                    self.fail('a partial marker admitted the update')
        self.assertFalse((self.root / updater.LOCK_FILE).exists())


class UpdateLockTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.getzilla/runtime/scratch'
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='updater-lock-', dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_live_owner_outlives_the_largest_transfer_budget(self):
        now = time.time()
        budget = 4176  # The planned 1 GiB transfer budget exceeds the legacy one-hour marker age.
        with updater.update_lock(self.root, now) as first:
            self.assertTrue(first)
            with updater.update_lock(self.root, now + budget + 3600) as second:
                self.assertFalse(second, 'a live updater lost exclusive ownership')
            self.assertTrue((self.root / updater.LOCK_FILE).exists())

    def test_release_does_not_remove_a_replaced_marker(self):
        path = self.root / updater.LOCK_FILE
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired)
            path.write_text('different owner', encoding='utf-8')
        self.assertTrue(path.exists(), 'cleanup removed another owner marker')
        self.assertEqual(path.read_text(encoding='utf-8'), 'different owner')

    def test_guard_keeps_ownership_after_marker_removal_attempt(self):
        with updater.update_lock(self.root, time.time()) as first:
            self.assertTrue(first)
            marker = self.root / updater.LOCK_FILE
            try:
                marker.unlink()
            except PermissionError:
                self.assertEqual(os.name, 'nt')
                self.assertTrue(marker.exists())
            else:
                self.assertFalse(marker.exists())
            with updater.update_lock(self.root, time.time()) as second:
                self.assertFalse(second)

    def test_crashed_owner_is_recovered_without_waiting_for_an_age_limit(self):
        code = ('import os, sys, time; from pathlib import Path; '
                'sys.path.insert(0, sys.argv[1]); from getzilla.updater import update_lock\n'
                'with update_lock(Path(sys.argv[2]), time.time()) as acquired:\n'
                '    os._exit(0 if acquired else 3)\n')
        subprocess.run([sys.executable, '-B', '-c', code, str(ROOT / '.getzilla'), str(self.root)],
                       check=True, timeout=10, capture_output=True)
        self.assertTrue((self.root / updater.LOCK_FILE).exists())
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertTrue(acquired, 'a dead process still owns the updater lock')
        self.assertFalse((self.root / updater.LOCK_FILE).exists())

    def test_a_live_legacy_pid_marker_is_not_removed_after_the_age_limit(self):
        path = self.root / updater.LOCK_FILE
        path.write_text(str(os.getpid()), encoding='utf-8')
        old = time.time() - 7200
        os.utime(path, (old, old))
        with updater.update_lock(self.root, time.time()) as acquired:
            self.assertFalse(acquired)
        self.assertEqual(path.read_text(encoding='utf-8'), str(os.getpid()))

    @unittest.skipIf(os.name == 'nt', 'POSIX process observation')
    def test_unknown_legacy_owner_does_not_allow_recovery(self):
        path = self.root / updater.LOCK_FILE
        previous = str(os.getpid()).encode()
        path.write_bytes(previous)
        os.utime(path, (time.time() - 7200,) * 2)
        with mock.patch.object(state.os, 'kill', side_effect=OSError(errno.EIO, 'unavailable')):
            with updater.update_lock(self.root, time.time()) as acquired:
                self.assertFalse(acquired)
        self.assertEqual(path.read_bytes(), previous)

    def test_replaced_dead_marker_is_preserved(self):
        path = self.root / updater.LOCK_FILE
        previous = b'2147483646'
        for replacement in (str(os.getpid()).encode(), previous):
            with self.subTest(replacement=replacement):
                path.write_bytes(previous)

                def replace_marker(pid):
                    self.assertEqual(pid, int(previous))
                    incoming = self.root / 'incoming'
                    incoming.write_bytes(replacement)
                    os.replace(incoming, path)
                    return False

                with mock.patch.object(state, '_process_alive', side_effect=replace_marker):
                    with updater.update_lock(self.root, time.time()) as acquired:
                        self.assertFalse(acquired)
                self.assertEqual(path.read_bytes(), replacement)

    def test_windows_owner_observation_fails_closed(self):
        import ctypes

        kernel = mock.Mock()
        kernel.OpenProcess.return_value = 0
        with mock.patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
                mock.patch.object(ctypes, 'get_last_error', create=True) as error:
            for code, alive in ((5, True), (6, True), (8, True)):
                with self.subTest(error=code):
                    error.return_value = code
                    self.assertIs(state._windows_process_alive(1234), alive)
            error.return_value = 87
            cases = ((4321, 1, True, False), (1234, 1, True, True),
                     (4321, 4096, True, True), (4321, 1, False, True), (4321, 0.5, True, True))
            for listed, count, success, alive in cases:
                with self.subTest(listed=listed, count=count, success=success):
                    def enumerate_processes(pids, capacity, needed):
                        pids[0] = listed
                        needed._obj.value = int(count * ctypes.sizeof(pids._type_))
                        return success

                    kernel.K32EnumProcesses.side_effect = enumerate_processes
                    self.assertIs(state._windows_process_alive(1234), alive)
            del kernel.K32EnumProcesses
            self.assertTrue(state._windows_process_alive(1234))
            kernel.OpenProcess.return_value = 42
            kernel.GetExitCodeProcess.return_value = False
            self.assertTrue(state._windows_process_alive(1234))
            kernel.CloseHandle.assert_called_once_with(42)

    def test_unreadable_legacy_marker_blocks_recovery(self):
        path = self.root / updater.LOCK_FILE
        previous = b'2147483646'
        path.write_bytes(previous)
        with mock.patch.object(state, '_process_alive', return_value=False), \
                mock.patch.object(Path, 'open', side_effect=OSError(errno.EIO, 'unavailable')):
            with updater.update_lock(self.root, time.time()) as acquired:
                self.assertFalse(acquired)
        self.assertEqual(path.read_bytes(), previous)



if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--hold':
        hold_lock(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        unittest.main()
