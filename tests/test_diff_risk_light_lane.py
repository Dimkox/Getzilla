"""Confirm that review risk and light-lane eligibility stay independent."""

import sys
import tempfile
import unittest
from pathlib import Path

from tests.branch_support import git

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))


class DiffRiskLightLaneTests(unittest.TestCase):
    def test_low_risk_harness_path_stays_ineligible(self):
        from getzilla.light_lane import inspect_light_diff

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git(root, 'init', '-q', '-b', 'work')
            git(root, 'commit', '--allow-empty', '-qm', 'base')
            base = git(root, 'rev-parse', 'HEAD')
            path = '.getzilla/getzilla/service.py'
            source = root / path
            source.parent.mkdir(parents=True)
            source.write_text('value = 1\n', encoding='utf-8')
            git(root, 'add', '.')
            git(root, 'commit', '-qm', 'add harness fixture')

            result = inspect_light_diff(root, [base], risk='low', complete=True)

        self.assertFalse(result['admitted'])
        self.assertEqual((result['reason'], result['path']), ('sensitive_path', path))
