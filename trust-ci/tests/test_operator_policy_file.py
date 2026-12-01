"""Custody and atomic replacement for the operator's effective policy path."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from adaptive_trust_ci.operator_policy_file import OperatorPolicyFile
from adaptive_trust_ci.public_admission import read_file


@unittest.skipUnless(os.name == 'posix', 'operator policy files require POSIX directory descriptors')
class OperatorPolicyFileTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.parent = root / 'ancestor'
        self.directory = self.parent / 'operator'
        self.directory.mkdir(parents=True)
        self.path = self.directory / 'policy.json'
        self.path.write_bytes(b'first')
        self.source = self.enterContext(OperatorPolicyFile.open(self.path))
        self.read = self.source.read

    def test_accepts_atomic_replacement_and_trusted_sticky_ancestor(self):
        self.parent.chmod(0o1777)
        self.assertEqual(self.read(), b'first')
        replacement = self.directory / 'next'
        replacement.write_bytes(b'second')
        replacement.replace(self.path)
        self.assertEqual(self.read(), b'second')

    def test_refuses_unsafe_permissions_and_recovers(self):
        for entry in (self.path, self.directory, self.parent):
            with self.subTest(entry=entry.name):
                original = entry.stat().st_mode
                entry.chmod(original | 0o022)
                try:
                    with self.assertRaises((OSError, ValueError)):
                        self.read()
                finally:
                    entry.chmod(original)
                self.assertEqual(self.read(), b'first')

    def test_refuses_directory_replacement_and_symlink(self):
        saved = self.parent / 'original'
        self.directory.rename(saved)
        self.directory.mkdir()
        self.path.write_bytes(b'other')
        with self.assertRaises((OSError, ValueError)):
            self.read()
        self.path.unlink()
        self.directory.rmdir()
        self.directory.symlink_to(saved, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            self.read()
        self.directory.unlink()
        saved.rename(self.directory)
        self.assertEqual(self.read(), b'first')

    def test_refuses_missing_linked_nonregular_and_oversized_leaf(self):
        saved = self.directory / 'saved'
        self.path.rename(saved)
        for setup in (lambda: None, lambda: self.path.symlink_to(saved),
                      lambda: os.link(saved, self.path), lambda: os.mkfifo(self.path),
                      lambda: self.path.write_bytes(b'x' * 1048577)):
            with self.subTest(setup=setup):
                setup()
                with self.assertRaises((OSError, ValueError)):
                    self.read()
                self.path.unlink(missing_ok=True)
        saved.rename(self.path)
        self.assertEqual(self.read(), b'first')

    def test_default_public_read_keeps_existing_permission_contract(self):
        self.path.chmod(0o666)
        self.assertEqual(read_file(self.path, 5), b'first')
        with self.assertRaises(ValueError):
            read_file(self.path, 4)

    def test_lifetime_ends_on_exception_and_closes_descriptors(self):
        proc = Path('/proc/self/fd')
        before = len(list(proc.iterdir())) if proc.is_dir() else None
        with self.assertRaises(FileNotFoundError), OperatorPolicyFile.open(self.path) as source:
            self.path.unlink()
            source.read()
        self.path.write_bytes(b'present again')
        with self.assertRaises(ValueError):
            source.read()
        if before is not None:
            self.assertEqual(len(list(proc.iterdir())), before)

    def test_operator_directory_mode_requires_a_single_leaf(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        for name in (str(self.path), '../operator/policy.json', '..', '.', ''):
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_file(name, 5, operator_directory=fd)
        self.assertEqual(read_file(self.path.name, 5, operator_directory=fd), b'first')

    def test_policy_file_requires_absolute_path_and_accepts_exact_limit(self):
        for path in (Path('policy.json'), self.directory / '..' / 'operator' / 'policy.json'):
            with self.subTest(path=path), self.assertRaises(ValueError), OperatorPolicyFile.open(path):
                self.fail('invalid path acquired a binding')
        self.path.write_bytes(b'x' * 1048576)
        self.assertEqual(len(self.read()), 1048576)

    def test_directory_rename_during_read_discards_real_bytes(self):
        def read_then_rename(*args, **kwargs):
            contents = read_file(*args, **kwargs)
            self.directory.rename(self.parent / 'retired')
            return contents

        with patch('adaptive_trust_ci.operator_policy_file.read_file', side_effect=read_then_rename):
            with self.assertRaises((OSError, ValueError)):
                self.read()
