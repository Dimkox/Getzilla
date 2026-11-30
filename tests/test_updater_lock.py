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

from getzilla import fsx, updater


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


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--hold':
        hold_lock(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        unittest.main()
