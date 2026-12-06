"""Issue #736 tests: local secret-scan inputs must follow verified surviving paths.

A clean committed branch that deletes a file currently sends the deleted path to
the secret reader; the read refuses and the local gate reports
``secret-input-unavailable`` while the hosted selector passes on the same base
and head. The selection added here narrows scan inputs only when Git verifies
the deletion, and keeps fail-closed behavior for missing inputs without a
verified deletion status and for an untrusted status inventory.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import verification
from getzilla.git_ranges import GitRangeBase, GitRangeSelection
from getzilla.security_tools import native_secret_observations
from getzilla.util import changed_files
from getzilla.verification import _secret_scan, _surviving_secret_scan_inputs


class SurvivingInputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Surviving input tests')
        self.git('config', 'user.email', 'tests@example.invalid')
        self.write('README.md', b'fixture\n')
        self.write('gone.py', b'print("deleted later")\n')
        self.write('keep.py', b'print("kept")\n')
        self.commit()
        self.base = self.git('rev-parse', 'HEAD').stdout.strip()
        self.git('rm', '-q', 'gone.py')
        self.write('keep.py', b'print("kept and modified")\n')
        self.commit()
        self.head = self.git('rev-parse', 'HEAD').stdout.strip()
        self.selection = GitRangeSelection(bases=[GitRangeBase(
            kind='push', source='tests', target_sha=self.head,
            comparison_base_sha=self.base,
        )])

    def git(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(['git', *args], cwd=self.root, check=True,
                              capture_output=True, text=True)

    def write(self, relative: str, raw: bytes) -> None:
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)

    def commit(self) -> None:
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')

    def test_committed_deletion_is_skipped_from_scan_inputs(self) -> None:
        files = changed_files(self.root, self.base)
        self.assertIn('gone.py', files)
        self.assertNotIn('gone.py', [item.name for item in self.root.iterdir()])
        survivors, selection = _surviving_secret_scan_inputs(self.root, files, self.selection)
        self.assertEqual(survivors, ['keep.py'])
        self.assertTrue(selection['narrowed'])
        self.assertEqual(selection['skipped'], ['gone.py'])

    def test_scan_with_surviving_inputs_passes_while_full_inventory_refuses(self) -> None:
        files = changed_files(self.root, self.base)
        survivors, _ = _surviving_secret_scan_inputs(self.root, files, self.selection)
        self.assertEqual(_secret_scan(self.root, survivors).status, 'pass')
        refused = _secret_scan(self.root, files)
        self.assertEqual(refused.status, 'fail')
        observed = native_secret_observations(self.root, ['gone.py'])
        self.assertNotEqual(observed['outcome'], 'pass')

    def test_missing_input_without_deletion_status_stays_and_fails_closed(self) -> None:
        files = changed_files(self.root, self.base) + ['ghost.py']
        survivors, selection = _surviving_secret_scan_inputs(self.root, files, self.selection)
        self.assertIn('ghost.py', survivors)
        self.assertEqual(selection['skipped'], ['gone.py'])
        refused = _secret_scan(self.root, ['ghost.py'])
        self.assertEqual(refused.status, 'fail')

    def test_untrusted_status_inventory_keeps_all_inputs(self) -> None:
        files = changed_files(self.root, self.base) + ['ghost.py']
        with patch.object(verification, 'changed_file_statuses', lambda *a, **k: None):
            survivors, selection = _surviving_secret_scan_inputs(self.root, files, self.selection)
        self.assertEqual(survivors, files)
        self.assertFalse(selection['narrowed'])
        self.assertEqual(selection['reason'], 'status-inventory-unavailable')

    def test_inputs_that_exist_on_disk_are_never_dropped(self) -> None:
        files = ['README.md', 'keep.py']
        survivors, selection = _surviving_secret_scan_inputs(self.root, files, self.selection)
        self.assertEqual(survivors, files)
        self.assertFalse(selection['narrowed'])
        self.assertEqual(selection['reason'], 'no-missing-inputs')


if __name__ == '__main__':
    unittest.main()
