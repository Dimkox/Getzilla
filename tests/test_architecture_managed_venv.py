from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))
architecture = importlib.import_module("getzilla.architecture")


@unittest.skipIf(os.name == "nt", "POSIX symlink activation only")
class ManagedVenvInventoryTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "README.md").write_text("x\n", encoding="utf-8")
        self.environments = self.root / ".getzilla/runtime/environments"
        self.managed = self.environments / "current-abc123"
        self.managed.mkdir(parents=True)

    def symlinks(self):
        return [item.path for item in architecture._bounded_repository_inventory(self.root)
                if item.kind == "symlink"]

    def test_managed_activation_link_is_not_an_artifact(self):
        (self.root / ".venv").symlink_to(self.managed, target_is_directory=True)
        self.assertEqual([], self.symlinks())

    def test_managed_link_with_a_different_observed_identity_is_rejected(self):
        (self.root / ".venv").symlink_to(self.managed, target_is_directory=True)
        other = (self.root / "README.md").lstat()
        self.assertFalse(architecture._is_managed_venv_activation(
            self.root, architecture._inventory_identity(other)))
        observed = architecture._inventory_identity((self.root / ".venv").lstat())
        self.assertTrue(architecture._is_managed_venv_activation(self.root, observed))

    def test_venv_link_outside_managed_environments_is_rejected(self):
        outside = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / ".venv").symlink_to(outside, target_is_directory=True)
        self.assertEqual([".venv"], self.symlinks())

    def test_venv_link_to_non_current_environment_is_rejected(self):
        other = self.environments / "other"
        other.mkdir()
        (self.root / ".venv").symlink_to(other, target_is_directory=True)
        self.assertEqual([".venv"], self.symlinks())

    def test_nested_venv_link_is_rejected(self):
        (self.root / "pkg").mkdir()
        (self.root / "pkg/.venv").symlink_to(self.managed, target_is_directory=True)
        self.assertEqual(["pkg/.venv"], self.symlinks())

    def test_other_link_to_managed_environment_is_rejected(self):
        (self.root / "env").symlink_to(self.managed, target_is_directory=True)
        self.assertEqual(["env"], self.symlinks())

    def test_venv_link_through_linked_environments_directory_is_rejected(self):
        outside = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (outside / "current-x").mkdir()
        runtime = self.root / ".getzilla/runtime"
        self.environments.rename(runtime / "environments-real")
        (runtime / "environments").symlink_to(outside, target_is_directory=True)
        (self.root / ".venv").symlink_to(runtime / "environments/current-x", target_is_directory=True)
        self.assertIn(".venv", self.symlinks())

    def test_activation_link_replaced_after_validation_is_refused(self):
        (self.root / ".venv").symlink_to(self.managed, target_is_directory=True)
        outside = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        real = architecture._is_managed_venv_activation
        swapped = []

        def validate_then_swap(root, observed=None):
            accepted = real(root, observed)
            if accepted and not swapped:
                link = self.root / ".venv"
                link.unlink()
                link.symlink_to(outside, target_is_directory=True)
                swapped.append(True)
            return accepted

        architecture._is_managed_venv_activation = validate_then_swap
        self.addCleanup(setattr, architecture, "_is_managed_venv_activation", real)
        with self.assertRaises(architecture.ArchitectureError):
            architecture._bounded_repository_inventory(self.root)
        self.assertEqual([True], swapped)


if __name__ == "__main__":
    unittest.main()
