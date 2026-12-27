"""Dependency-only checker custody; no installed project or pip fallback."""
import csv
from pathlib import Path
import tempfile
import unittest

from getzilla_factory.writer_confine import dependency_entries


class CheckerDependencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for entry in ("httpx", "getzilla_factory", "pip", "httpx-0.28.1.dist-info",
                      "getzilla_factory-0.1.0.dist-info", "pip-24.0.dist-info"):
            path = self.root / entry
            path.mkdir()
            (path / "marker.txt").write_text(entry)
        for name, info in (("httpx", "httpx-0.28.1.dist-info"),
                           ("getzilla_factory", "getzilla_factory-0.1.0.dist-info"),
                           ("pip", "pip-24.0.dist-info")):
            with (self.root / info / "RECORD").open("w", newline="") as stream:
                csv.writer(stream).writerows(((name + "/marker.txt", "", ""),
                                              (info + "/marker.txt", "", ""),
                                              (info + "/RECORD", "", "")))

    def test_dependency_only_entries_never_include_project_or_installer(self):
        self.assertEqual(["httpx", "httpx-0.28.1.dist-info"],
                         [p.name for p in dependency_entries(self.root)])

    def test_executable_pth_and_symbolic_link_refused(self):
        for name in ("sitecustomize.py", "injected.pth", "link"):
            with self.subTest(name=name):
                path = self.root / name
                if name == "link":
                    path.symlink_to(self.root / "httpx")
                else:
                    path.write_text("untrusted")
                try:
                    with self.assertRaises(ValueError):
                        dependency_entries(self.root)
                finally:
                    path.unlink()

    def test_unrecorded_package_file_is_rejected(self):
        (self.root / "httpx" / "unexpected.py").write_text("untracked")
        with self.assertRaises(ValueError):
            dependency_entries(self.root)

    def test_autoexecuted_package_directory_is_refused(self):
        import csv
        path = self.root / "sitecustomize"
        path.mkdir()
        (path / "__init__.py").write_text("raise RuntimeError('must not execute')")
        with (self.root / "httpx-0.28.1.dist-info" / "RECORD").open("a", newline="") as stream:
            csv.writer(stream).writerow(("sitecustomize/__init__.py", "", ""))
        with self.assertRaises(ValueError):
            dependency_entries(self.root)

    def test_outside_record_is_refused_except_registered_console_entrypoint(self):
        info = self.root / "httpx-0.28.1.dist-info"
        record = info / "RECORD"
        original = record.read_text()
        for path in ("../outside.py", "../../../bin/unregistered", "../../../lib/escape.py"):
            with self.subTest(path=path):
                record.write_text(original + path + ",,\n")
                with self.assertRaises(ValueError):
                    dependency_entries(self.root)
        (info / "entry_points.txt").write_text("[console_scripts]\nhttpx = httpx:main\n")
        record.write_text(original + "httpx-0.28.1.dist-info/entry_points.txt,,\n../../../bin/httpx,,\n")
        self.assertEqual(["httpx", "httpx-0.28.1.dist-info"],
                         [p.name for p in dependency_entries(self.root)])
