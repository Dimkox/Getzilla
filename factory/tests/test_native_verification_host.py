"""Closed host qualification is never an implicit or model-derived approval."""
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from getzilla_factory.contracts import ContractError
from getzilla_factory import native_verification_host as host


class NativeVerificationHostTests(unittest.TestCase):
    def test_disabled_before_any_file_or_service_read(self):
        with patch.object(host, '_read_qualification') as read:
            with self.assertRaisesRegex(ContractError, 'native_verification_host_disabled'):
                host.verify_qualified_native_result(None, None, None, None, None, None,
                                                    actor=None, validator_actor=None, adjudicator_actor=None)
            read.assert_not_called()

    def test_compiler_disabled_before_read(self):
        with patch.object(host, '_read_pinned_root_bytes') as read:
            with self.assertRaisesRegex(ContractError, 'native_verification_host_disabled'):
                host.compile_qualified_native_plan(None, None, None, None, actor=None)
            read.assert_not_called()
        with TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ContractError, 'native_verification_qualification_invalid'):
                host.compile_qualified_native_plan(None, None, Path(temp) / 'absent.json', 'a' * 64,
                                                   actor=None, enabled=True)

    def test_qualification_checks_custody_and_exact_digest(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'plan.json'
            raw = b'{}'
            path.write_bytes(raw)
            info = SimpleNamespace(st_uid=0, st_mode=0o100644)
            with patch.object(host, '_verify_directory'), patch.object(host, '_read', return_value=(raw, info)):
                with self.assertRaisesRegex(ContractError, 'native_verification_qualification_invalid'):
                    host._read_qualification(path, 'a' * 64)
                with self.assertRaisesRegex(ContractError, 'native_verification_qualification_invalid'):
                    host._read_qualification(path, sha256(raw).hexdigest())
                info.st_uid = 1000
                with self.assertRaisesRegex(ContractError, 'native_verification_qualification_invalid'):
                    host._read_qualification(path, sha256(raw).hexdigest())

    def test_closed_qualification_is_not_caller_defined_verdict(self):
        item = {'requirement': {'kind': 'acceptance_criterion', 'requirement_id': 'AC-1'},
                'source_digest': '1' * 64,
                'probe': {'name':'scenario', 'module':'demo', 'function':'run',
                          'arguments_json':'[]', 'expected_json':'42'}}
        plan = dict(schema_version=1, repository_id='owner/repository', task_id='task',
                    result_digest='2'*64, head_sha='3'*40, input_head_sha='4'*40,
                    bindings=[item], risk_level='low', diff_limit=10)
        q = host._parse_qualification(json.dumps(plan))
        self.assertEqual(q['bindings'][0].probe.expected_json, '42')
        plan['approved'] = True
        with self.assertRaisesRegex(ContractError, 'native_verification_qualification_invalid'):
            host._parse_qualification(json.dumps(plan))
