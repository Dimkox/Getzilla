"""Updater ownership survives long transfers and releases only its own marker."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import release_transport, security_acquisition, updater  # noqa: E402


class UpdateLockTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.getzilla/runtime/scratch'
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='updater-lock-', dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_live_owner_outlives_the_largest_transfer_budget(self):
        now = time.time()
        budget = release_transport.transfer_deadline(security_acquisition.SECURITY_DEADLINE_SECONDS,
                                                    security_acquisition.MAX_DOWNLOAD)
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

    def test_guard_keeps_ownership_when_the_marker_is_removed(self):
        with updater.update_lock(self.root, time.time()) as first:
            self.assertTrue(first)
            (self.root / updater.LOCK_FILE).unlink()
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


if __name__ == '__main__':
    unittest.main()
