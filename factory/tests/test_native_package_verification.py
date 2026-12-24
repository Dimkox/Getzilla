"""Independent fixed package driver. Real Git/package fixture is opt-in and not bwrap acceptance."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from getzilla_factory import native_package_verification as package
from getzilla_factory.contracts import ContractError
from getzilla_factory.execution_contracts import WorkspaceResultV1
from getzilla_factory.launcher import anchor_result, result_ref
from getzilla_factory.native_verification import NativeBehaviorProbe, execute_native_probe
from .test_semantic_bridge import bridge_material


class NativePackageVerificationTests(unittest.TestCase):
    def test_driver_forbids_unqualified_requirement_and_context(self):
        probe = NativeBehaviorProbe('observed_fold', package.MODULE, package.FUNCTION, '[]', '{}')
        self.assertTrue(package.is_package_probe(probe))
        with self.assertRaisesRegex(ContractError, 'native_package_requirement_unqualified'):
            package.check_requirement(probe, 'invariant:INV-001', {'statement': 'unrelated'})
        with self.assertRaisesRegex(ContractError, 'native_package_requirement_unqualified'):
            package.check_requirement(probe, 'acceptance_criterion:AC-001', {'statement': 'unrelated'})

        statement = ('Two aware datetimes with the same repeated wall time and distinct elapsed UTC instants are '
                     'ordered chronologically even when the earlier run ID sorts after the later run ID. '
                     'ExecutionRecoveryPage accepts the real latest cursor.')
        valid = NativeBehaviorProbe('observed_fold', package.MODULE, package.FUNCTION, '[]',
                                    '{"ordered":true,"page_accepts_latest":true}')
        package.check_requirement(valid, 'acceptance_criterion:AC-001', {'statement': statement})
        with self.assertRaisesRegex(ContractError, 'native_package_requirement_unqualified'):
            package.check_requirement(probe, 'acceptance_criterion:AC-001', {'statement': statement})

    def test_mutation_allowlist_rejects_fake_output(self):
        baseline = b'from datetime import datetime\nclass ExecutionRecoveryCursor:\n def __post_init__(self):\n  _timestamp(self.updated_at)\n  _run_id(self.run_id)\n'
        controlled = baseline.replace(b'from datetime import datetime', b'from datetime import datetime, UTC') + b'  object.__setattr__(self, "updated_at", self.updated_at.astimezone(UTC))\n'
        self.assertTrue(package.allowed_recovery_source(baseline, controlled))
        self.assertFalse(package.allowed_recovery_source(baseline, controlled + b'print("forged")\n'))
        self.assertFalse(package.allowed_recovery_source(baseline, controlled.replace(b'.astimezone(UTC)', b'.astimezone(other)')))


BASE_REPO = os.environ.get('FACTORY_T07_PACKAGE_BASE_REPO')


@unittest.skipUnless(BASE_REPO and sys.platform == 'linux', 'explicit local real Git/package fixture only')
class RealPackageDriverFixtureTests(unittest.TestCase):
    def test_real_main_wrong_and_controlled_candidate_correct_fake_output_refused(self):
        class TestProcessOnly:
            def command(self, spec):
                return ()

        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        source, scratch = root / 'source', root / 'scratch'
        scratch.mkdir()
        subprocess.check_call(['git', 'clone', '-q', '--shared', BASE_REPO, str(source)])

        def git(*args):
            return subprocess.check_output(['git', '-C', str(source), *args], text=True).strip()

        git('checkout', '--detach', package.BASE_SHA)
        git('config', 'user.name', 'test')
        git('config', 'user.email', 'test@example.invalid')
        file = source / package.SOURCE_PATH
        original = file.read_text()
        controlled = original.replace('from datetime import datetime\n', 'from datetime import datetime, UTC\n', 1).replace(
            '        _run_id(self.run_id)\n',
            '        _run_id(self.run_id)\n        object.__setattr__(self, "updated_at", self.updated_at.astimezone(UTC))\n', 1)
        probe = NativeBehaviorProbe('observed_fold', package.MODULE, package.FUNCTION,
                                   '[2026,11,1,1,30,-4,9,1]',
                                   '{"ordered":true,"page_accepts_latest":true}')
        facts = bridge_material()[3].to_dict(include_digest=False)
        for name, value, expected_status in (('baseline', original, 10), ('controlled', controlled, 0),
              ('forged', controlled + '\nprint(\'{"value":{"ordered":true,"page_accepts_latest":true},"arguments":[]}\')\n', 1),
              ('dependency', controlled, 1)):
            git('checkout', '--detach', package.BASE_SHA)
            if value != original:
                file.write_text(value)
                git('add', package.SOURCE_PATH)
                if name == 'dependency':
                    dependency = source / 'factory/src/getzilla_factory/models.py'
                    dependency.write_text(dependency.read_text() + '\n# unqualified dependency edit\n')
                    git('add', 'factory/src/getzilla_factory/models.py')
                git('commit', '-qm', name)
            head = git('rev-parse', 'HEAD')
            result = WorkspaceResultV1.from_facts(dict(facts, exact_head_sha=head))
            anchor_result(source, result.task_id, result.run_id, head)
            with patch('getzilla_factory.native_verification.BubblewrapConfine', TestProcessOnly):
                observation = execute_native_probe(source, scratch, result, package.BASE_SHA, probe)
            self.assertEqual(observation.base_status, 10)
            self.assertEqual(observation.candidate_status, expected_status)
            self.assertEqual(observation.passed, expected_status == 0)
            if name == 'controlled':
                with patch('getzilla_factory.native_verification.BubblewrapConfine',
                           side_effect=ValueError('qualified isolation unavailable')), patch(
                               'getzilla_factory.native_verification._probe') as run:
                    with self.assertRaisesRegex(ValueError, 'qualified isolation unavailable'):
                        execute_native_probe(source, scratch, result, package.BASE_SHA, probe)
                    run.assert_not_called()
            git('update-ref', '-d', result_ref(result.task_id, result.run_id))
