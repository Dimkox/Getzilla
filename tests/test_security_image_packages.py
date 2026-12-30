"""Package inventory rules of the image report reader and the state of the dropped controller."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla.security_data import SecurityDataError  # noqa: E402
from getzilla.security_tools import image_report  # noqa: E402
from getzilla.security_image_producer import _restore_dumpable  # noqa: E402

REFERENCE = 'ghcr.io/example/tool@sha256:' + 'a' * 64
ROOT_MODULE = {'ID': 'github.com/example/tool', 'Name': 'github.com/example/tool', 'Relationship': 'root',
               'DependsOn': ['stdlib@v1.27.5']}
STDLIB = {'ID': 'stdlib', 'Name': 'stdlib', 'Version': 'v1.27.5', 'Relationship': 'direct'}


def report(*packages, kind='gobinary'):
    return {'SchemaVersion': 2, 'ArtifactType': 'container_image',
            'Metadata': {'RepoDigests': [REFERENCE], 'ImageID': 'sha256:' + 'b' * 64, 'OS': {'Family': 'alpine'}},
            'Results': [{'Class': 'lang-pkgs', 'Type': kind, 'Target': 'usr/local/bin/tool',
                         'Packages': list(packages), 'Vulnerabilities': []}]}


class ImagePackageInventoryTests(unittest.TestCase):
    def test_go_main_module_without_a_version_is_part_of_the_inventory(self):
        validated = image_report(report(ROOT_MODULE, STDLIB), REFERENCE)
        self.assertEqual(validated['package_count'], 2)
        self.assertEqual(validated['findings'], [])

    def test_any_other_package_without_a_version_is_refused(self):
        for kind, package in (('gobinary', {'Name': 'stdlib', 'Relationship': 'direct'}),
                              ('python-pkg', ROOT_MODULE),
                              ('gobinary', {'Name': '', 'Version': '1.0'}),
                              ('gobinary', 'stdlib')):
            with self.subTest(kind=kind, package=package), self.assertRaises(SecurityDataError):
                image_report(report(package, kind=kind), REFERENCE)


@unittest.skipUnless(sys.platform.startswith('linux'), 'the controller state is a Linux property')
class DroppedControllerTests(unittest.TestCase):
    def test_restore_keeps_an_ordinary_process_dumpable(self):
        _restore_dumpable()
        self.assertEqual(os.stat('/proc/self').st_uid, os.getuid())
