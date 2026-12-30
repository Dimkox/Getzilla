"""The scanner processes of a source scan reach their run directory by name.

After a drop from root without an exec, the kernel keeps /proc/<pid>/fd of the dropped
process unreachable for its children; the run directory is named for them and bound to
the owned descriptor.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import security_opengrep  # noqa: E402


@unittest.skipUnless(sys.platform.startswith('linux'), 'the owned run is a Linux component')
class OwnedRunDirectoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='opengrep-run-')
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name)
        rules = self.project / '.getzilla/sast/rules'
        rules.mkdir(parents=True)
        for path in (self.project, self.project / '.getzilla', self.project / '.getzilla/sast', rules):
            os.chmod(path, 0o755)

    def test_children_reach_the_run_directory_by_a_name_bound_to_the_descriptor(self):
        with security_opengrep.OwnedRun(self.project / '.getzilla/sast/rules') as run:
            self.assertEqual(run.directory, self.project.resolve() / '.getzilla/runtime' / run.name)
            self.assertEqual(os.path.realpath(run.path), os.path.realpath(run.directory))
            environment = run.environment()
            for name in ('XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'TMPDIR', 'OPENGREP_LOG_FILE', 'SEMGREP_LOG_FILE'):
                self.assertTrue(environment[name].startswith(str(run.directory) + '/'), name)
            child = subprocess.run(
                [sys.executable, '-I', '-c', 'import os, sys; print(os.getcwd()); os.mkdir(sys.argv[1])',
                 environment['XDG_CACHE_HOME'] + '/written-by-child'],
                cwd=run.directory, env=environment, capture_output=True, text=True, timeout=60)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertEqual(Path(child.stdout.strip()), run.directory)
            self.assertTrue((run.directory / 'cache/written-by-child').is_dir())
            run.assert_current()
            # Another directory under the owned name is not the run directory.
            moved = run.directory.with_name(run.name + '-moved')
            os.rename(run.directory, moved)
            os.mkdir(run.directory, 0o700)
            with self.assertRaises(security_opengrep.OpenGrepError):
                run.assert_current()
            os.rmdir(run.directory)
            os.rename(moved, run.directory)
            run.assert_current()
        self.assertFalse(run.directory.exists())


if __name__ == '__main__':
    unittest.main()
