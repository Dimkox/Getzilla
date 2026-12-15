"""Exercise the Linux units stage without access to the host service manager."""
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(sys.platform == "linux", "the release toolkit uses Linux systemd")
class WorkerUnitInstallTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        runtime = Path(__file__).resolve().parents[1] / "runtime"
        self.sha = "a" * 40
        templates = self.root / "releases" / self.sha / "repository/factory/runtime"
        templates.mkdir(parents=True)
        for unit in ("getzilla-factory", "getzilla-factory-worker"):
            shutil.copy(runtime / f"{unit}.service.in", templates)
        self.units = self.root / "units"
        self.units.mkdir()
        self.boundary = self.units / "getzilla-factory-worker.service.d/99-model-boundary.conf"
        self.script = self.root / "deploy.sh"
        # Redirect the fixed deployment paths in this private copy only.
        script = (runtime / "gf_deploy.sh").read_text(encoding="utf-8")
        script = script.replace("/opt/getzilla-factory", "$PWD")
        self.script.write_text(script.replace("/etc/systemd/system", "$PWD/units"), encoding="utf-8")
        systemctl = self.root / "systemctl"
        systemctl.write_text(
            '#!/bin/sh\nif [ "$1" = daemon-reload ]; then\n'
            '  cat units/getzilla-factory-worker.service.d/99-model-boundary.conf > reloaded\nfi\n',
            encoding="utf-8",
        )
        systemctl.chmod(0o700)

    def install_units(self):
        return subprocess.run(
            ["bash", str(self.script), "units", self.sha], cwd=self.root, capture_output=True,
            env={"PATH": f"{self.root}:/usr/bin:/bin"}, timeout=15,
        )

    def check_installed(self):
        expected = b"[Service]\nEnvironment=FACTORY_WORKER_ISOLATION=bubblewrap\n"
        result = self.install_units()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "reloaded").read_bytes(), expected)
        self.assertEqual(self.boundary.read_bytes(), expected)
        self.assertEqual(stat.S_IMODE(self.boundary.stat().st_mode), 0o644)
        before = self.boundary.stat().st_ino
        self.assertEqual(self.install_units().returncode, 0)
        self.assertEqual(self.boundary.stat().st_ino, before)

    def test_installs_missing_worker_boundary(self):
        self.check_installed()

    def test_repairs_empty_worker_boundary_and_preserves_siblings(self):
        self.boundary.parent.mkdir(mode=0o755)
        self.boundary.touch()
        other = self.boundary.with_name("90-local.conf")
        other.write_bytes(b"[Service]\n")
        self.check_installed()
        self.assertEqual(other.read_bytes(), b"[Service]\n")

    def test_conflicting_worker_boundary_stops_before_reload(self):
        self.boundary.parent.mkdir(mode=0o755)
        self.boundary.write_bytes(b"[Service]\nRestart=no\n")
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertEqual(self.boundary.read_bytes(), b"[Service]\nRestart=no\n")
        self.assertFalse((self.root / "reloaded").exists())

    def test_refuses_linked_worker_boundary(self):
        self.boundary.parent.mkdir(mode=0o755)
        target = self.root / "outside"
        target.touch()
        self.boundary.symlink_to(target)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertTrue(self.boundary.is_symlink())
        self.boundary.unlink()
        self.boundary.hardlink_to(target)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertTrue(self.boundary.samefile(target))
        self.assertEqual(target.read_bytes(), b"")
        self.assertFalse((self.root / "reloaded").exists())

    def test_refuses_unsafe_drop_in_directory(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o755)
        self.boundary.parent.symlink_to(outside, target_is_directory=True)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertEqual(list(outside.iterdir()), [])
        self.boundary.parent.unlink()
        self.boundary.parent.mkdir()
        self.boundary.parent.chmod(0o770)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertFalse(self.boundary.exists())
        self.assertFalse((self.root / "reloaded").exists())
