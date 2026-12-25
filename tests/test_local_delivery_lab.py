from pathlib import Path
import hashlib
import tempfile
import unittest

from scripts import getzilla_local_delivery as lab


class LocalDeliveryLabTests(unittest.TestCase):
    def test_exact_target_reads_mode_bytes_and_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            item = root / 'app.txt'
            item.write_bytes(b'hello')
            item.chmod(0o644)
            plan = {'entries': [{'action': 'create', 'path': 'app.txt', 'size': 5,
                                'mode': 0o644, 'sha256': hashlib.sha256(b'hello').hexdigest()}]}
            self.assertEqual(lab.verify_target(root, plan), 1)
            item.write_bytes(b'wrong')
            with self.assertRaises(lab.LabError):
                lab.verify_target(root, plan)
            item.write_bytes(b'hello')
            item.chmod(0o600)
            with self.assertRaises(lab.LabError):
                lab.verify_target(root, plan)
            item.chmod(0o644)
            (root / 'declared' / 'nested').mkdir(parents=True)
            self.assertEqual(lab.verify_target(root, plan, empty_directories=('declared/nested',)), 1)
            (root / 'extra').write_text('extra')
            with self.assertRaises(lab.LabError):
                lab.verify_target(root, plan, empty_directories=('declared/nested',))

    def test_wrong_git_identity_refuses_before_new_lab(self):
        with self.assertRaisesRegex(lab.LabError, 'source_identity_mismatch'):
            lab.deliver_local('0' * 40, '1' * 40)
