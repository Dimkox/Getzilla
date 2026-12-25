"""Read-only holdout document custody; never an acceptance authority."""
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from getzilla_factory import native_holdout_document as holdout
from getzilla_factory.contracts import ContractError, canonical_digest


def holdout_data():
    record = {'id': 'AC-001', 'statement': 'independent fixture expectation'}
    item = {'requirement': {'kind': 'acceptance_criterion', 'requirement_id': 'AC-001'},
            'source_digest': canonical_digest(record),
            'probe': {'name':'scenario', 'module':'demo', 'function':'run',
                      'arguments_json':'[]', 'expected_json':'42'}}
    return dict(schema_version=1, repository_id='owner/repository', task_id='task',
                intent_digest='2'*64, input_head_sha='4'*40,
                bindings=[item], risk_level='low', diff_limit=10)


class NativeHoldoutDocumentTests(unittest.TestCase):
    def test_explicit_disabled_before_custody_read(self):
        with patch.object(holdout, '_read') as read:
            with self.assertRaisesRegex(ContractError, 'native_holdout_read_disabled'):
                holdout.read_pinned_native_holdout(None, None)
            read.assert_not_called()

    def test_absent_and_untrusted_file_refused(self):
        with TemporaryDirectory() as temp:
            path = Path(temp).resolve() / 'plan.json'
            raw = json.dumps(holdout_data()).encode()
            digest = sha256(raw).hexdigest()
            with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                holdout.read_pinned_native_holdout(path, digest, enabled=True)
            path.write_bytes(raw)
            path.chmod(0o666)
            with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                holdout.read_pinned_native_holdout(path, digest, enabled=True)

    def test_exact_pinned_bytes_and_mode_in_explicit_custody_fixture(self):
        raw = json.dumps(holdout_data()).encode()
        digest = sha256(raw).hexdigest()
        with TemporaryDirectory() as temp:
            path = Path(temp).resolve() / 'plan.json'
            path.write_bytes(raw)
            # Synthetic stat/custody only; not a claim of actual root ownership.
            with patch.object(holdout, '_verify_directory'), patch.object(holdout, '_read') as read:
                read.return_value = (raw, SimpleNamespace(st_uid=0, st_mode=0o100644))
                document = holdout.read_pinned_native_holdout(path, digest, enabled=True)
                self.assertEqual(document.document_digest, digest)
                with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                    holdout.read_pinned_native_holdout(path, 'a'*64, enabled=True)
                read.return_value = (raw, SimpleNamespace(st_uid=1000, st_mode=0o100644))
                with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                    holdout.read_pinned_native_holdout(path, digest, enabled=True)
                link = path.with_name('link.json')
                link.symlink_to(path)
                with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                    holdout.read_pinned_native_holdout(link, digest, enabled=True)

    def test_closed_digest_and_exact_source_validation(self):
        data = holdout_data()
        raw = json.dumps(data).encode()
        document = holdout._parse_document(raw, sha256(raw).hexdigest())
        self.assertEqual(document.intent_digest, data['intent_digest'])
        self.assertNotIn('expected_json', repr(document))
        typed = holdout_data()
        typed["bindings"][0]["probe"].update(arguments_json='[{"$utc":"2026-12-25T00:00:00+00:00"}]',
            expected_json="null", utc_datetime_args=True, expected_value_error_sha256="e"*64)
        raw_typed = json.dumps(typed).encode()
        parsed = holdout._parse_document(raw_typed, sha256(raw_typed).hexdigest())
        self.assertTrue(parsed.bindings[0].probe.utc_datetime_args)
        self.assertEqual(parsed.bindings[0].probe.expected_value_error_sha256, "e"*64)

        holdout.match_original_source_records(document, {'acceptance_criterion:AC-001': {
            'id': 'AC-001', 'statement': 'independent fixture expectation'}})
        with self.assertRaisesRegex(ContractError, 'native_holdout_source_mismatch'):
            holdout.match_original_source_records(document, {'acceptance_criterion:AC-001': {
                'id': 'AC-001', 'statement': 'substituted'}})
        with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
            holdout._parse_document(raw, '9'*64)
        data['approved'] = True
        invalid = json.dumps(data).encode()
        with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
            holdout._parse_document(invalid, sha256(invalid).hexdigest())
