from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from _support import ROOT, policy_data, sha
from adaptive_trust_ci import cli
from adaptive_trust_ci.models import parse_datetime, utc_now
from adaptive_trust_ci.policy import PolicyCatalog, PolicyError


# factory.m0_authority_observations enforces this exact shape:
#   check_name text CHECK (check_name ~ '^adaptive-trust-ci/verified@[0-9a-f]{12}$')
#   exact_head_sha char(40) CHECK (exact_head_sha ~ '^[0-9a-f]{40}$')
#   evidence_digest char(64) UNIQUE CHECK (evidence_digest ~ '^[0-9a-f]{64}$')
CHECK_NAME_PATTERN = r'^adaptive-trust-ci/verified@[0-9a-f]{12}$'
HEAD_SHA_PATTERN = r'^[0-9a-f]{40}$'
EVIDENCE_DIGEST_PATTERN = r'^[0-9a-f]{64}$'

GETZILLA_EXAMPLE = ROOT / 'trust-ci' / 'config' / 'policy.getzilla.example.json'


def write_policy(directory: Path, *, document=None) -> Path:
    path = directory / 'policy.json'
    path.write_text(json.dumps(document or policy_data()), encoding='utf-8')
    return path


class FakeCursor:
    def __init__(self, rowcount: int, calls: list) -> None:
        self.rowcount = rowcount
        self._calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        return False

    def execute(self, statement, parameters):
        self._calls.append((statement, parameters))


class FakeConnection:
    def __init__(self, cursor: FakeCursor) -> None:
        self._cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        return False

    def cursor(self):
        return self._cursor


class FakePsycopg:
    def __init__(self, connection: FakeConnection) -> None:
        self._connection = connection
        self.connect_urls = []

    def connect(self, url, autocommit):
        self.connect_urls.append((url, autocommit))
        return self._connection


class GetzillaPolicyExampleTest(unittest.TestCase):
    """The checked-in Getzilla example must stay a loadable, Getzilla-only catalog."""

    def setUp(self):
        self.catalog = PolicyCatalog.load(GETZILLA_EXAMPLE)

    def test_profile_serves_exactly_getzilla(self):
        profile = self.catalog.resolve_repository('Dimkox/Getzilla')
        self.assertEqual(profile.allowed_repositories, ('Dimkox/Getzilla',))
        with self.assertRaises(PolicyError):
            self.catalog.resolve_repository('Dimkox/adaptive-grok-build-pro')
        with self.assertRaises(PolicyError):
            self.catalog.resolve_repository('Dimkox/ii-tonya-platform')

    def test_check_name_is_the_policy_epoch(self):
        profile = self.catalog.resolve_repository('Dimkox/Getzilla')
        self.assertIsNotNone(re.fullmatch(r'^[0-9a-f]{64}$', profile.digest))
        self.assertIsNotNone(re.fullmatch(CHECK_NAME_PATTERN, profile.check_name))
        self.assertEqual(profile.check_name.rsplit('@', 1)[1], profile.digest[:12])

    def test_commands_reference_getzilla_paths_only(self):
        profile = self.catalog.resolve_repository('Dimkox/Getzilla')
        argv_elements = [element for command in profile.commands for element in command.argv]
        argv_elements += [element for command in profile.holdout.commands for element in command.argv]
        flattened = ' '.join(argv_elements)
        self.assertIn('scripts/getzilla_verify.py', flattened)
        self.assertNotIn('grok', flattened.lower())
        self.assertNotIn('grok', str(profile.holdout.path).lower())

    def test_example_contains_no_secrets(self):
        text = GETZILLA_EXAMPLE.read_text(encoding='utf-8')
        for forbidden in (
            'REPLACE_WITH',
            'BEGIN PRIVATE KEY',
            'BEGIN OPENSSH PRIVATE KEY',
            'BEGIN RSA PRIVATE KEY',
            'ghp_',
            'github_pat_',
        ):
            self.assertNotIn(forbidden, text)
        document = json.loads(text)
        self.assertNotIn('allowed_repositories', document)
        self.assertNotIn('commands', document)
        self.assertNotIn('holdout', document)


class ObservationRowTest(unittest.TestCase):
    """The recorded row must satisfy the factory intake contract on fake data."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy_path = write_policy(Path(self.workspace.name))
        self.evidence = b'{"check_runs": [{"name": "adaptive-trust-ci/verified"}]}'

    def tearDown(self):
        self.workspace.cleanup()

    def build(self, *, repository='Dimkox/Getzilla', head_sha=None, issuer='operator:test',
              policy_path=None, evidence=None, observed_at=None):
        return cli._build_observation_row(
            repository=repository,
            head_sha=head_sha or sha('a'),
            issuer=issuer,
            policy_path=policy_path or self.policy_path,
            evidence_bytes=self.evidence if evidence is None else evidence,
            observed_at=observed_at,
        )

    def test_row_matches_factory_table_constraints(self):
        row, policy_digest = self.build()
        self.assertIsNotNone(re.fullmatch(CHECK_NAME_PATTERN, row['check_name']))
        self.assertEqual(row['check_name'].rsplit('@', 1)[1], policy_digest[:12])
        self.assertIsNotNone(re.fullmatch(r'^[0-9a-f]{64}$', policy_digest))
        self.assertIsNotNone(re.fullmatch(HEAD_SHA_PATTERN, row['exact_head_sha']))
        self.assertEqual(row['exact_head_sha'], sha('a'))
        self.assertIsNotNone(re.fullmatch(EVIDENCE_DIGEST_PATTERN, row['evidence_digest']))
        self.assertEqual(row['evidence_digest'], hashlib.sha256(self.evidence).hexdigest())
        self.assertEqual(
            set(row),
            {'observation_id', 'observed_at', 'check_name', 'exact_head_sha', 'issuer', 'evidence_digest'},
        )
        self.assertTrue(row['observed_at'].tzinfo is not None)

    def test_fresh_observation_fits_the_intake_age_window(self):
        row, _ = self.build()
        # Factory intake (M0AuthorityV1) accepts 0 <= age <= 300 seconds.
        fresh_age = (utc_now() - row['observed_at']).total_seconds()
        self.assertGreaterEqual(fresh_age, 0)
        self.assertLessEqual(fresh_age, 300)

    def test_intake_payload_round_trip(self):
        row, _ = self.build()
        payload = {
            'observed_at': row['observed_at'].isoformat(),
            'check_name': row['check_name'],
            'exact_head_sha': row['exact_head_sha'],
        }
        self.assertEqual(set(payload), {'observed_at', 'check_name', 'exact_head_sha'})
        self.assertIsNotNone(re.fullmatch(CHECK_NAME_PATTERN, payload['check_name']))
        reference = utc_now() + timedelta(seconds=150)
        age = (reference - parse_datetime(payload['observed_at'])).total_seconds()
        self.assertGreaterEqual(age, 0)
        self.assertLessEqual(age, 300)

    def test_rejects_head_sha_that_the_table_would_refuse(self):
        for bad in (sha('a')[:-1], 'z' * 40, sha('a') + 'ff'):
            with self.assertRaises(SystemExit):
                self.build(head_sha=bad)

    def test_accepts_uppercase_head_sha_normalized_to_lowercase(self):
        row, _ = self.build(head_sha=sha('a').upper())
        self.assertEqual(row['exact_head_sha'], sha('a'))

    def test_rejects_repository_outside_the_deployed_policy(self):
        with self.assertRaises(SystemExit):
            self.build(repository='Dimkox/adaptive-grok-build-pro')

    def test_rejects_future_observed_at(self):
        with self.assertRaises(SystemExit):
            self.build(observed_at=utc_now() + timedelta(seconds=60))

    def test_rejects_oversized_evidence(self):
        with self.assertRaises(SystemExit):
            self.build(evidence=b'x' * (cli._MAX_EVIDENCE_BYTES + 1))


class InsertObservationTest(unittest.TestCase):
    """The write path stays a single INSERT ... ON CONFLICT DO NOTHING statement."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy_path = write_policy(Path(self.workspace.name))
        self.calls = []
        self.fake_cursor = FakeCursor(rowcount=1, calls=self.calls)
        self.fake_psycopg = FakePsycopg(FakeConnection(self.fake_cursor))

    def tearDown(self):
        self.workspace.cleanup()

    def insert(self, rowcount=1):
        self.fake_cursor.rowcount = rowcount
        row, _ = cli._build_observation_row(
            repository='Dimkox/Getzilla',
            head_sha=sha('a'),
            issuer='operator:test',
            policy_path=self.policy_path,
            evidence_bytes=b'evidence',
            observed_at=None,
        )
        with patch.dict(sys.modules, {'psycopg': self.fake_psycopg}):
            recorded = cli._insert_observation('postgresql://m0_observer@example/db', row)
        return row, recorded

    def test_statement_is_a_single_conflict_safe_insert(self):
        row, recorded = self.insert()
        self.assertTrue(recorded)
        statement, parameters = self.calls[0]
        normalized = ' '.join(statement.split())
        self.assertIn('INSERT INTO factory.m0_authority_observations', normalized)
        self.assertIn('ON CONFLICT DO NOTHING', normalized)
        self.assertNotIn('UPDATE ', normalized)
        self.assertNotIn('DELETE ', normalized)
        self.assertEqual(
            list(parameters),
            [
                row['observation_id'],
                row['observed_at'],
                row['check_name'],
                row['exact_head_sha'],
                row['issuer'],
                row['evidence_digest'],
            ],
        )

    def test_existing_conflict_reports_recorded_false(self):
        _, recorded = self.insert(rowcount=0)
        self.assertFalse(recorded)

    def test_connects_with_autocommit(self):
        self.insert()
        self.assertEqual(self.fake_psycopg.connect_urls, [('postgresql://m0_observer@example/db', True)])


class RecordObservationCommandTest(unittest.TestCase):
    """The CLI writes one row from the INSERT-only role URL and prints the epoch binding."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy_path = write_policy(Path(self.workspace.name))
        self.evidence_path = Path(self.workspace.name) / 'check-runs.json'
        self.evidence_path.write_bytes(b'{"check_runs": []}')
        self.calls = []
        self.fake_cursor = FakeCursor(rowcount=1, calls=self.calls)
        self.fake_psycopg = FakePsycopg(FakeConnection(self.fake_cursor))

    def tearDown(self):
        self.workspace.cleanup()

    def run_command(self, *extra, environment=None):
        arguments = [
            'record-observation',
            '--repository', 'Dimkox/Getzilla',
            '--head-sha', sha('b'),
            '--issuer', 'operator:test',
            '--policy', str(self.policy_path),
            '--evidence', str(self.evidence_path),
            *extra,
        ]
        merged = environment if environment is not None else {
            'TRUST_CI_M0_DATABASE_URL': 'postgresql://m0_observer@example/db',
        }
        with patch.dict('os.environ', merged, clear=environment is None), \
                patch.dict(sys.modules, {'psycopg': self.fake_psycopg}), \
                redirect_stdout(StringIO()) as output:
            status = cli.main(arguments)
        return status, output.getvalue()

    def test_command_records_one_row_and_prints_the_epoch(self):
        status, rendered = self.run_command()
        self.assertEqual(status, 0)
        report = json.loads(rendered)
        self.assertTrue(report['recorded'])
        self.assertEqual(report['exact_head_sha'], sha('b'))
        self.assertIsNotNone(re.fullmatch(CHECK_NAME_PATTERN, report['check_name']))
        self.assertIsNotNone(re.fullmatch(r'^[0-9a-f]{64}$', report['policy_digest']))
        self.assertEqual(report['check_name'].rsplit('@', 1)[1], report['policy_digest'][:12])
        self.assertEqual(
            report['evidence_digest'],
            hashlib.sha256(self.evidence_path.read_bytes()).hexdigest(),
        )

    def test_command_requires_the_dedicated_database_url(self):
        with self.assertRaises(SystemExit):
            self.run_command(environment={})
        self.assertEqual(self.calls, [])

    def test_command_reports_conflict_as_recorded_false(self):
        self.fake_cursor.rowcount = 0
        status, rendered = self.run_command()
        self.assertEqual(status, 0)
        self.assertFalse(json.loads(rendered)['recorded'])


if __name__ == '__main__':
    unittest.main()
