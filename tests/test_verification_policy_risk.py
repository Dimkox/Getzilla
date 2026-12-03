"""The recorded verification implementation determines review coverage."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla.diff_risk import load_rules, matches
from getzilla.review_plan import _audits
from getzilla.verification_policy_source import implementation_source_binding


class VerificationPolicyRiskTests(unittest.TestCase):
    def test_bound_source_has_at_least_medium_risk_and_expected_audit(self):
        matrix = load_rules(ROOT / '.getzilla/config/diff-risk-rules.json')
        security_rules = set(_audits(matrix)['security']['rules'])
        for name in implementation_source_binding():
            with self.subTest(source=name):
                folder = 'config' if name in {'stacks.json', 'toolchain.json'} else 'getzilla'
                path = f'.getzilla/{folder}/{name}'
                self.assertTrue((ROOT / path).is_file())
                exempt = name.startswith(('retrieval/', 'language_quality/'))
                expected = 'POLICY_SOURCE_NO_AUDIT' if exempt else 'POLICY_SOURCE'
                covered = {
                    rule['id']: rule['risk'] for rule in matrix['rules']
                    if matches(path, rule['paths'])
                }
                self.assertEqual(covered.get(expected), 'medium')
                self.assertEqual(bool(security_rules.intersection(covered)), not exempt)
