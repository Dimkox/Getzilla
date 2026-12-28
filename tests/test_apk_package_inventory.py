"""Read-only package inventory fixtures; no APK execution or qualification."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))
from getzilla.apk_package_inventory import InventoryError, read_installed_packages

SAMPLE = b'P:tiny\nV:1.2-r0\nA:x86_64\nL:MIT\no:tiny\nF:usr/bin\nR:tiny\nZ:Q1abc\nF:usr/share/licenses/tiny\nR:LICENSE\n\nP:other\nV:2-r1\nA:noarch\nL:Apache-2.0\nF:usr/share/other\nR:data\n\n'

class ApkInventoryTests(unittest.TestCase):
    def test_records_are_separate_and_declarations_not_qualification(self):
        rows = read_installed_packages(SAMPLE)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].name, 'tiny')
        self.assertEqual(rows[0].version, '1.2-r0')
        self.assertEqual(rows[0].architecture, 'x86_64')
        self.assertEqual(rows[0].declared_license, 'MIT')
        self.assertEqual(rows[0].paths, ('usr/bin/tiny', 'usr/share/licenses/tiny/LICENSE'))
        self.assertEqual(rows[1].paths, ('usr/share/other/data',))
        self.assertFalse(hasattr(rows[0], 'qualification'))

    def test_all_or_nothing_for_bad_records(self):
        for malformed in (b'P:x\nV:1\n', b'P:x\nP:y\nV:1\nA:x86_64\nL:MIT\n',
                          b'P:x\nV:1\nA:x86_64\nL:MIT\nR:a\n',
                          b'P:x\nV:1\nA:x86_64\nL:MIT\nF:../etc\nR:a\n',
                          b'P:x\nV:1\nA:x86_64\nL:MIT\nF:usr/bin\nR:../a\n',
                          b'P:x\nV:1\nA:x86_64\nL:MIT\nF:usr/bin\nR:a\nR:a\n',
                          b'P:x\nV:1\nA:x86_64\nL:MIT\nf:f\n',
                          b'P:x\nV:1\nA:x86_64\nL:MIT\n\x00\n'):
            with self.subTest(malformed=malformed), self.assertRaises(InventoryError):
                read_installed_packages(SAMPLE + malformed)

    def test_duplicate_identity_and_empty_database_refused(self):
        for db in (SAMPLE + SAMPLE, b'', b'\n\n', b'\xff'):
            with self.subTest(db=db), self.assertRaises(InventoryError):
                read_installed_packages(db)

if __name__ == '__main__':
    unittest.main()
