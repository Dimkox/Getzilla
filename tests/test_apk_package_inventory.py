"""Read-only package inventory fixtures; no APK execution or qualification."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))
from getzilla.apk_package_inventory import InventoryError, read_installed_packages

SAMPLE = b'P:tiny\nV:1.2-r0\nA:x86_64\nL:MIT\no:tiny\nF:usr/bin\nR:tiny\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nF:usr/share/licenses/tiny\nR:LICENSE\n\nP:other\nV:2-r1\nA:noarch\nL:Apache-2.0\nF:usr/share/other\nR:data\n\n'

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

    def test_apk3_truncated_sha256_marker_is_not_a_broken_record(self):
        import base64
        import hashlib
        digest = hashlib.sha256(b"file").digest()[:20]
        db = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nf:S\nF:usr/bin\nR:tiny\nZ:Q1" + base64.b64encode(digest) + b"\n"
        row = read_installed_packages(db)[0]
        self.assertEqual(row.file_checksums, (("usr/bin/tiny", "sha256-160", digest.hex()),))
        for flags in (b"f", b"s", b"x", b"Sf", b"?", b"SS"):
            with self.subTest(flags=flags), self.assertRaises(InventoryError):
                read_installed_packages(db.replace(b"f:S", b"f:" + flags))

    def test_file_checksums_bound_to_declarations(self):
        import base64
        import hashlib
        digest = hashlib.sha1(b"file", usedforsecurity=False).digest()
        base = b"P:tiny\nV:1-r0\nA:x86_64\nL:MIT\nF:usr/bin\nR:tiny\n"
        row = read_installed_packages(base + b"Z:Q1" + base64.b64encode(digest) + b"\n")[0]
        self.assertEqual(row.file_checksums, (("usr/bin/tiny", "sha1", digest.hex()),))
        for extra in (b"Z:Q1abc\n", b"Z:Q9abc\n", b"Z:Q1" + base64.b64encode(digest) + b"\nZ:Q1" + base64.b64encode(digest) + b"\n"):
            with self.subTest(extra=extra), self.assertRaises(InventoryError):
                read_installed_packages(base + extra)

    def test_virtual_zero_size_package_has_identity_not_license_credit(self):
        db = b"P:.postgresql-rundeps\nV:20261216.022527\nA:noarch\nI:0\nL:\nD:libc\n"
        row = read_installed_packages(db)[0]
        self.assertEqual(row.name, ".postgresql-rundeps")
        self.assertEqual(row.declared_license, "")
        self.assertEqual(row.paths, ())
        for bad in (db.replace(b"I:0", b"I:1"), db.replace(b"P:.postgresql", b"P:postgresql"),
                    db + b"F:usr/bin\nR:payload\n"):
            with self.subTest(bad=bad), self.assertRaises(InventoryError):
                read_installed_packages(bad)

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
