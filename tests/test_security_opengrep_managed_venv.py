from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))
scanner = importlib.import_module("getzilla.security_opengrep")


@unittest.skipIf(os.name == "nt", "POSIX symlink activation only")
class OpenGrepManagedVenvSourceTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root.chmod(0o700)
        (self.root / "src").mkdir()
        (self.root / "src/app.py").write_text('print("public")\n')
        (self.root / "src/app.py").chmod(0o644)
        self.managed = self.root / ".getzilla/runtime/environments/current-abc123"
        self.managed.mkdir(parents=True)

    def paths(self):
        with scanner.SourceCut(self.root, "native") as cut:
            return [entry.path for entry in cut.entries]

    def test_managed_activation_link_is_not_source(self):
        (self.root / ".venv").symlink_to(self.managed, target_is_directory=True)
        self.assertEqual(["src/app.py"], self.paths())

    def test_venv_link_outside_managed_environments_stays_unavailable(self):
        outside = self.root / "elsewhere"
        outside.mkdir()
        (self.root / ".venv").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(scanner.OpenGrepError, "^source_unavailable$"):
            self.paths()

    def test_nested_venv_link_stays_unavailable(self):
        (self.root / "src/.venv").symlink_to(self.managed, target_is_directory=True)
        with self.assertRaisesRegex(scanner.OpenGrepError, "^source_unavailable$"):
            self.paths()

    def test_other_root_link_stays_unavailable(self):
        (self.root / "venv").symlink_to(self.managed, target_is_directory=True)
        with self.assertRaisesRegex(scanner.OpenGrepError, "^source_unavailable$"):
            self.paths()


if __name__ == "__main__":
    unittest.main()
