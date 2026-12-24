"""Pure lab harness guards: no real /run, database, or native writer."""
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from factory.tests import native_writer_chain_case as chain


@unittest.skipUnless(sys.platform == "linux", "native lab mount and symlink semantics are Linux-only")
class NativeChainSafetyTest(unittest.TestCase):
    def test_invalid_lab_never_constructs_database_fixture(self):
        class Probe(chain.NativeWriterChain):
            pass

        try:
            with mock.patch.dict(os.environ, {"GETZILLA_NATIVE_CHAIN_LAB": "0"}), mock.patch.object(
                    chain.postgres, "ExecutionPersistencePostgresTests") as database:
                with self.assertRaises(RuntimeError):
                    Probe.setUpClass()
                database.assert_not_called()
        finally:
            Probe.doClassCleanups()

    def test_existing_unrelated_symlink_is_never_removed(self):
        with TemporaryDirectory() as work:
            parent = Path(work) / "proxy"
            parent.symlink_to("unrelated")
            with self.assertRaises(FileExistsError):
                chain.create_lab_proxy_link(parent, Path(work) / "own")
            self.assertEqual(os.readlink(parent), "unrelated")
            parent.unlink()
            parent.write_text("unrelated")
            with self.assertRaises(FileExistsError):
                chain.create_lab_proxy_link(parent, Path(work) / "own")
            self.assertEqual(parent.read_text(), "unrelated")

    def test_cleanup_removes_only_own_unchanged_link(self):
        with TemporaryDirectory() as work:
            parent = Path(work) / "proxy"
            target = Path(work) / "own"
            cleanup = chain.create_lab_proxy_link(parent, target)
            self.assertEqual(os.readlink(parent), str(target))
            cleanup()
            self.assertFalse(os.path.lexists(parent))
            cleanup = chain.create_lab_proxy_link(parent, target)
            parent.unlink()
            parent.symlink_to("replacement")
            cleanup()
            self.assertEqual(os.readlink(parent), "replacement")
            parent.unlink()
            cleanup = chain.create_lab_proxy_link(parent, target)
            parent.unlink()
            parent.symlink_to(target)
            cleanup()
            self.assertEqual(os.readlink(parent), str(target))

    def test_private_run_preflight_rejects_host_shared_or_root(self):
        private = "42 1 0:42 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n"
        own = SimpleNamespace(st_uid=1234, st_mode=stat.S_IFDIR | 0o700, st_dev=os.makedev(0, 42))
        chain.validate_lab_run(private, own, 1234, True)
        for mountinfo, run_stat, uid, explicit in (
                (private, own, 1234, False),
                (private, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755, st_dev=os.makedev(0, 42)), 1234, True),
                (private.replace(" - ", " shared:2 - "), own, 1234, True),
                (private.replace("tmpfs tmpfs", "ext4 /dev/x"), own, 1234, True),
                (private, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700, st_dev=os.makedev(0, 42)), 0, True)):
            with self.subTest(mountinfo=mountinfo, uid=uid, explicit=explicit):
                with self.assertRaises(RuntimeError):
                    chain.validate_lab_run(mountinfo, run_stat, uid, explicit)
