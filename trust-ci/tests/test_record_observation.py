from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import timedelta
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from _support import ROOT, policy_data, sha
from adaptive_trust_ci import cli
from adaptive_trust_ci.m0_observation import (
    MAX_EVIDENCE_BYTES,
    ObservationError,
    build_observation_row,
    build_worker_recorder,
    canonical_response_digest,
    insert_observation,
    response_digest,
    verified_check_run,
)
from adaptive_trust_ci.models import canonical_json, parse_datetime, utc_now
from adaptive_trust_ci.policy import PolicyCatalog, PolicyError
from adaptive_trust_ci.runner import JobRunner
from adaptive_trust_ci.settings import WorkerSettings
from adaptive_trust_ci.signing import Signer
from adaptive_trust_ci.store import MemoryStore
from adaptive_trust_ci.worker import Worker


# factory.m0_authority_observations enforces this exact shape:
#   check_name text CHECK (check_name ~ '^adaptive-trust-ci/verified@[0-9a-f]{12}$')
#   exact_head_sha char(40) CHECK (exact_head_sha ~ '^[0-9a-f]{40}$')
#   evidence_digest char(64) UNIQUE CHECK (evidence_digest ~ '^[0-9a-f]{64}$')
CHECK_NAME_PATTERN = r'^adaptive-trust-ci/verified@[0-9a-f]{12}$'
HEAD_SHA_PATTERN = r'^[0-9a-f]{40}$'
EVIDENCE_DIGEST_PATTERN = r'^[0-9a-f]{64}$'

GETZILLA_EXAMPLE = ROOT / 'trust-ci' / 'config' / 'policy.getzilla.example.json'
APP_ID = 10907


def write_policy(directory: Path, *, document=None) -> Path:
    path = directory / 'policy.json'
    path.write_text(json.dumps(document or policy_data()), encoding='utf-8')
    return path


def load_getzilla_policy(directory: Path):
    return PolicyCatalog.load(write_policy(directory)).resolve_repository('Dimkox/Getzilla')


def check_run_response(*, app_id=APP_ID, name=None, head=None, conclusion='success', run_id=7, slug='adaptive-trust-ci'):
    return {
        'total_count': 1,
        'check_runs': [
            {
                'id': run_id,
                'name': name or 'adaptive-trust-ci/verified@198a4655a16b',
                'head_sha': head or sha('a'),
                'conclusion': conclusion,
                'html_url': 'https://github.com/Dimkox/Getzilla/commit',
                'app': {'id': app_id, 'slug': slug},
            }
        ],
    }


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


class VerifiedCheckRunTest(unittest.TestCase):
    """Only the configured App's own successful policy-epoch run may be observed."""

    def verify(self, response, *, name='adaptive-trust-ci/verified@198a4655a16b', head=sha('a'), app_id=APP_ID):
        return verified_check_run(response, check_name=name, head_sha=head, app_id=app_id)

    def test_accepts_the_configured_apps_success(self):
        run = self.verify(check_run_response())
        self.assertEqual(run['id'], 7)
        self.assertEqual(run['app']['slug'], 'adaptive-trust-ci')

    def test_rejects_a_foreign_app(self):
        with self.assertRaises(ObservationError):
            self.verify(check_run_response(app_id=999999))

    def test_rejects_a_non_integer_app_id(self):
        with self.assertRaises(ObservationError):
            self.verify(check_run_response(app_id='10907'))
        # bool is an int subclass; a JSON true must never match a numeric id.
        with self.assertRaises(ObservationError):
            self.verify(check_run_response(app_id=True, run_id=APP_ID))

    def test_rejects_a_different_check_name(self):
        with self.assertRaises(ObservationError):
            self.verify(check_run_response(name='adaptive-trust-ci/verified@ffffffffffff'))

    def test_rejects_a_different_head(self):
        with self.assertRaises(ObservationError):
            self.verify(check_run_response(head=sha('b')))

    def test_rejects_a_non_success_conclusion(self):
        for conclusion in ('failure', 'neutral', 'timed_out', None):
            with self.assertRaises(ObservationError):
                self.verify(check_run_response(conclusion=conclusion))

    def test_rejects_structurally_broken_responses(self):
        for broken in ({}, {'check_runs': []}, {'check_runs': 'no'}, [], None, 'ok'):
            with self.assertRaises(ObservationError):
                self.verify(broken)

    def test_rejects_ambiguous_runs_from_the_configured_app(self):
        doubled = check_run_response()
        doubled['check_runs'].append(dict(doubled['check_runs'][0], id=8))
        with self.assertRaises(ObservationError):
            self.verify(doubled)

    def test_success_conclusion_is_required_even_with_completed_status(self):
        response = check_run_response()
        response['check_runs'][0]['status'] = 'completed'
        self.verify(response)


class EvidenceDigestTest(unittest.TestCase):
    def test_raw_response_digest_is_sha256_of_the_body(self):
        body = b'{"check_runs": []}'
        self.assertEqual(response_digest(body), hashlib.sha256(body).hexdigest())

    def test_canonical_digest_is_stable_for_decoded_responses(self):
        response = check_run_response()
        first = canonical_response_digest(response)
        run = response['check_runs'][0]
        permuted = {'total_count': 1, 'check_runs': [{
            'html_url': run['html_url'], 'conclusion': run['conclusion'], 'head_sha': run['head_sha'],
            'name': run['name'], 'id': run['id'], 'app': {'slug': run['app']['slug'], 'id': run['app']['id']},
        }]}
        self.assertEqual(first, canonical_response_digest(permuted))
        self.assertNotEqual(first, canonical_response_digest(check_run_response(run_id=8)))


class ObservationRowTest(unittest.TestCase):
    """The recorded row must satisfy the factory intake contract on fake data."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy = load_getzilla_policy(Path(self.workspace.name))
        self.evidence = canonical_json(check_run_response())

    def tearDown(self):
        self.workspace.cleanup()

    def build(self, *, repository='Dimkox/Getzilla', head_sha=None, issuer='operator:test',
              policy=None, evidence=None, observed_at=None):
        return build_observation_row(
            repository=repository,
            head_sha=head_sha or sha('a'),
            issuer=issuer,
            policy=policy or self.policy,
            evidence_bytes=self.evidence if evidence is None else evidence,
            observed_at=observed_at,
        )

    def test_row_matches_factory_table_constraints(self):
        row, policy_digest = self.build()
        self.assertIsNotNone(re.fullmatch(CHECK_NAME_PATTERN, row['check_name']))
        self.assertEqual(row['check_name'].rsplit('@', 1)[1], policy_digest[:12])
        self.assertIsNotNone(re.fullmatch(r'^[0-9a-f]{64}$', policy_digest))
        self.assertEqual(row['repository_id'], 'Dimkox/Getzilla')
        self.assertEqual(row['policy_digest'], self.policy.digest)
        self.assertIsNotNone(re.fullmatch(HEAD_SHA_PATTERN, row['exact_head_sha']))
        self.assertEqual(row['exact_head_sha'], sha('a'))
        self.assertIsNotNone(re.fullmatch(EVIDENCE_DIGEST_PATTERN, row['evidence_digest']))
        self.assertEqual(row['evidence_digest'], hashlib.sha256(self.evidence).hexdigest())
        self.assertEqual(
            set(row),
            {'observation_id', 'observed_at', 'check_name', 'exact_head_sha', 'issuer', 'evidence_digest',
             'repository_id', 'policy_digest'},
        )
        self.assertTrue(row['observed_at'].tzinfo is not None)

    def test_refuses_a_repository_outside_the_exact_policy(self):
        for repository in ('Dimkox/Other', 'dimkox/getzilla', ' Dimkox/Getzilla '):
            with self.subTest(repository=repository), self.assertRaises(ObservationError):
                self.build(repository=repository)

    def test_owner_policy_preserves_repository_case_within_factory_byte_limit(self):
        policy = replace(self.policy, owner_scope='MixedOwner', allowed_repositories=('MixedOwner/*',))
        repository = 'MixedOwner/' + 'A' * 117
        row, _ = self.build(repository=repository, policy=policy)
        self.assertEqual(row['repository_id'], repository)
        with self.assertRaises(ObservationError):
            self.build(repository=repository + 'a', policy=policy)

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
            with self.assertRaises(ObservationError):
                self.build(head_sha=bad)

    def test_accepts_uppercase_head_sha_normalized_to_lowercase(self):
        row, _ = self.build(head_sha=sha('a').upper())
        self.assertEqual(row['exact_head_sha'], sha('a'))

    def test_rejects_future_observed_at(self):
        with self.assertRaises(ObservationError):
            self.build(observed_at=utc_now() + timedelta(seconds=60))

    def test_rejects_oversized_evidence(self):
        with self.assertRaises(ObservationError):
            self.build(evidence=b'x' * (MAX_EVIDENCE_BYTES + 1))

    def test_rejects_a_policy_epoch_the_table_would_refuse(self):
        foreign = SimpleNamespace(check_name='other-ci/verified@198a4655a16b', digest='c' * 64)
        with self.assertRaises(ObservationError):
            self.build(policy=foreign)

    def test_check_name_prefix_cannot_replace_the_full_policy_digest(self):
        with self.assertRaises(ObservationError):
            self.build(policy=replace(self.policy, digest=self.policy.digest[:12]))


class InsertObservationTest(unittest.TestCase):
    """The write path stays a single INSERT ... ON CONFLICT DO NOTHING statement."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy = load_getzilla_policy(Path(self.workspace.name))
        self.calls = []
        self.fake_cursor = FakeCursor(rowcount=1, calls=self.calls)
        self.fake_psycopg = FakePsycopg(FakeConnection(self.fake_cursor))

    def tearDown(self):
        self.workspace.cleanup()

    def insert(self, rowcount=1):
        self.fake_cursor.rowcount = rowcount
        row, _ = build_observation_row(
            repository='Dimkox/Getzilla',
            head_sha=sha('a'),
            issuer='operator:test',
            policy=self.policy,
            evidence_bytes=b'evidence',
            observed_at=None,
        )
        with patch.dict(sys.modules, {'psycopg': self.fake_psycopg}):
            recorded = insert_observation('postgresql://m0_observer@example/db', row)
        return row, recorded

    def test_statement_is_a_single_conflict_safe_insert(self):
        row, recorded = self.insert()
        self.assertTrue(recorded)
        statement, parameters = self.calls[0]
        normalized = ' '.join(statement.split())
        self.assertIn('INSERT INTO factory.m0_authority_observations', normalized)
        self.assertIn('evidence_digest, repository_id, policy_digest, revoked_at', normalized)
        self.assertIn('VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NULL)', normalized)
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
                'Dimkox/Getzilla',
                self.policy.digest,
            ],
        )

    def test_existing_conflict_reports_recorded_false(self):
        _, recorded = self.insert(rowcount=0)
        self.assertFalse(recorded)

    def test_connects_with_autocommit(self):
        self.insert()
        self.assertEqual(self.fake_psycopg.connect_urls, [('postgresql://m0_observer@example/db', True)])


def operator_environment():
    return {
        'TRUST_CI_M0_DATABASE_URL': 'postgresql://m0_observer@example/db',
        'TRUST_CI_GITHUB_TOKEN': 'read-token',
        'TRUST_CI_GITHUB_APP_ID': str(APP_ID),
    }


class RecordObservationCommandTest(unittest.TestCase):
    """The CLI fetches the check run itself and writes only verified evidence."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy_path = write_policy(Path(self.workspace.name))
        self.response = check_run_response(
            name=PolicyCatalog.load(self.policy_path).resolve_repository('Dimkox/Getzilla').check_name,
        )
        self.response_bytes = canonical_json(self.response)
        self.calls = []
        self.fake_cursor = FakeCursor(rowcount=1, calls=self.calls)
        self.fake_psycopg = FakePsycopg(FakeConnection(self.fake_cursor))

    def tearDown(self):
        self.workspace.cleanup()

    def run_command(self, *extra, environment=None, fetch_response=None):
        arguments = [
            'record-observation',
            '--repository', 'Dimkox/Getzilla',
            '--head-sha', sha('a'),
            '--issuer', 'operator:test',
            '--policy', str(self.policy_path),
            *extra,
        ]
        merged = environment if environment is not None else operator_environment()
        body = self.response_bytes if fetch_response is None else fetch_response

        def fake_fetch(*, repository, head_sha, check_name, token):
            self.fetched = {'repository': repository, 'head_sha': head_sha, 'check_name': check_name, 'token': token}
            return body

        with patch.dict('os.environ', merged, clear=True), \
                patch.dict(sys.modules, {'psycopg': self.fake_psycopg}), \
                patch.object(cli, '_fetch_check_run_response', side_effect=fake_fetch), \
                redirect_stdout(StringIO()) as output:
            status = cli.main(arguments)
        return status, output.getvalue()

    def test_command_verifies_then_records_one_row(self):
        status, rendered = self.run_command()
        self.assertEqual(status, 0)
        self.assertEqual(self.fetched['repository'], 'Dimkox/Getzilla')
        self.assertEqual(self.fetched['head_sha'], sha('a'))
        self.assertEqual(self.fetched['token'], 'read-token')
        report = json.loads(rendered)
        self.assertTrue(report['recorded'])
        self.assertIsNotNone(re.fullmatch(CHECK_NAME_PATTERN, report['check_name']))
        self.assertIsNotNone(re.fullmatch(r'^[0-9a-f]{64}$', report['policy_digest']))
        self.assertEqual(report['check_name'].rsplit('@', 1)[1], report['policy_digest'][:12])
        self.assertEqual(report['evidence_digest'], hashlib.sha256(self.response_bytes).hexdigest())
        self.assertEqual(report['check_run']['id'], 7)
        self.assertEqual(report['check_run']['app_id'], APP_ID)
        self.assertEqual(report['check_run']['conclusion'], 'success')
        self.assertEqual(self.calls[0][1][6:], (self.fetched['repository'], report['policy_digest']))

    def test_command_refuses_a_foreign_app_response_without_writing(self):
        forged = check_run_response(app_id=999999, name=self.response['check_runs'][0]['name'])
        with self.assertRaises(SystemExit):
            self.run_command(fetch_response=canonical_json(forged))
        self.assertEqual(self.calls, [])

    def test_command_still_requires_a_list_response(self):
        with self.assertRaises(SystemExit):
            self.run_command(fetch_response=canonical_json(self.response['check_runs'][0]))
        self.assertEqual(self.calls, [])

    def test_command_refuses_a_failed_check_without_writing(self):
        forged = check_run_response(conclusion='failure', name=self.response['check_runs'][0]['name'])
        with self.assertRaises(SystemExit):
            self.run_command(fetch_response=canonical_json(forged))
        self.assertEqual(self.calls, [])

    def test_command_refuses_a_different_head_without_writing(self):
        forged = check_run_response(head=sha('f'), name=self.response['check_runs'][0]['name'])
        with self.assertRaises(SystemExit):
            self.run_command(fetch_response=canonical_json(forged))
        self.assertEqual(self.calls, [])

    def test_command_refuses_a_foreign_check_name_without_writing(self):
        forged = check_run_response(name='other-ci/verified@198a4655a16b')
        with self.assertRaises(SystemExit):
            self.run_command(fetch_response=canonical_json(forged))
        self.assertEqual(self.calls, [])

    def test_command_refuses_a_running_check_without_writing(self):
        forged = check_run_response(conclusion=None, name=self.response['check_runs'][0]['name'])
        with self.assertRaises(SystemExit):
            self.run_command(fetch_response=canonical_json(forged))
        self.assertEqual(self.calls, [])

    def test_command_refuses_a_repository_outside_the_deployed_policy_without_fetching(self):
        with patch.dict('os.environ', operator_environment(), clear=True), \
                patch.dict(sys.modules, {'psycopg': self.fake_psycopg}), \
                patch.object(cli, '_fetch_check_run_response', side_effect=AssertionError('fetch must not run')), \
                redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit):
                cli.main([
                    'record-observation',
                    '--repository', 'Dimkox/ii-tonya-platform',
                    '--head-sha', sha('a'),
                    '--issuer', 'operator:test',
                    '--policy', str(self.policy_path),
                ])
        self.assertEqual(self.calls, [])

    def test_command_requires_the_dedicated_database_url(self):
        environment = operator_environment()
        del environment['TRUST_CI_M0_DATABASE_URL']
        with self.assertRaises(SystemExit):
            self.run_command(environment=environment)
        self.assertEqual(self.calls, [])

    def test_command_requires_the_github_token(self):
        environment = operator_environment()
        del environment['TRUST_CI_GITHUB_TOKEN']
        with self.assertRaises(SystemExit):
            self.run_command(environment=environment)
        self.assertEqual(self.calls, [])

    def test_command_requires_the_github_app_id(self):
        environment = operator_environment()
        del environment['TRUST_CI_GITHUB_APP_ID']
        with self.assertRaises(SystemExit):
            self.run_command(environment=environment)
        self.assertEqual(self.calls, [])

    def test_command_reports_conflict_as_recorded_false(self):
        self.fake_cursor.rowcount = 0
        status, rendered = self.run_command()
        self.assertEqual(status, 0)
        self.assertFalse(json.loads(rendered)['recorded'])


class WorkerRecorderTest(unittest.TestCase):
    """The worker records from its own completion response, never operator bytes."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy = load_getzilla_policy(Path(self.workspace.name))
        self.calls = []
        self.fake_cursor = FakeCursor(rowcount=1, calls=self.calls)
        self.fake_psycopg = FakePsycopg(FakeConnection(self.fake_cursor))
        self.settings = SimpleNamespace(
            m0_database_url='postgresql://m0_observer@example/db',
            github_app_id=APP_ID,
            worker_id='worker-01',
        )
        self.recorder = build_worker_recorder(self.settings)

    def tearDown(self):
        self.workspace.cleanup()

    def job(self):
        return SimpleNamespace(
            repository='Dimkox/Getzilla',
            head_sha=sha('a'),
        )

    def record(self, response, recorder=None):
        with patch.dict(sys.modules, {'psycopg': self.fake_psycopg}):
            return (recorder or self.recorder)(job=self.job(), policy=self.policy, response=response)

    def test_records_from_the_completion_response(self):
        report = self.record(check_run_response())
        self.assertTrue(report['recorded'])
        self.assertEqual(report['check_run_id'], 7)
        statement, parameters = self.calls[0]
        self.assertIn('INSERT INTO factory.m0_authority_observations', ' '.join(statement.split()))
        self.assertEqual(parameters[4], 'trust-ci-worker/worker-01')
        self.assertEqual(parameters[3], sha('a'))
        self.assertEqual(parameters[5], canonical_response_digest(check_run_response()))
        self.assertEqual(parameters[6:], (self.job().repository, self.policy.digest))

    def test_refuses_a_foreign_app_response(self):
        with self.assertRaises(ObservationError):
            self.record(check_run_response(app_id=999999))
        self.assertEqual(self.calls, [])

    def test_single_patch_result_binds_the_original_evidence(self):
        run = check_run_response(name=self.policy.check_name)['check_runs'][0]
        run['status'] = 'completed'
        report = self.record(run)
        self.assertTrue(report['recorded'])
        self.assertEqual(report['check_run_id'], run['id'])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][1][5:], (
            canonical_response_digest(run), self.job().repository, self.policy.digest,
        ))

    def test_single_patch_result_requires_all_verified_fields(self):
        run = check_run_response(name=self.policy.check_name)['check_runs'][0]
        run['status'] = 'completed'
        for field, wrong in (
            ('app', {'id': APP_ID + 1}), ('name', 'adaptive-trust-ci/verified@ffffffffffff'),
            ('head_sha', sha('b')), ('conclusion', 'failure'),
        ):
            missing = dict(run)
            del missing[field]
            for response in (missing, {**run, field: wrong}):
                with self.subTest(field=field, missing=field not in response), self.assertRaises(ObservationError):
                    self.record(response)
        self.assertEqual(self.calls, [])


class WorkerWiringTest(unittest.TestCase):
    """Worker._build hands the runner a recorder only when the M0 URL is configured."""

    def build_worker(self, extra):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        policy_path = write_policy(root)
        environment = {
            'TRUST_CI_PUBLIC_BASE_URL': 'http://127.0.0.1:18080',
            'TRUST_CI_DATABASE_URL': 'postgresql://trust_ci_worker@example/db',
            'TRUST_CI_POLICY_PATH': str(policy_path),
            'TRUST_CI_KILL_SWITCH_PATH': str(root / 'STOP'),
            'TRUST_CI_SIGNING_KEY_PATH': str(root / 'signing.pem'),
            'TRUST_CI_GITHUB_APP_ID': str(APP_ID),
            'TRUST_CI_GITHUB_INSTALLATION_ID': 'auto',
            'TRUST_CI_GITHUB_APP_PRIVATE_KEY_PATH': str(root / 'app.pem'),
            'TRUST_CI_RUNNER_IMAGE': 'runner@sha256:' + 'a' * 64,
            'TRUST_CI_WORKSPACE_ROOT': str(root / 'workspaces'),
            'TRUST_CI_WORKSPACE_HOST_ROOT': str(root / 'workspaces'),
            'TRUST_CI_HOLDOUT_HOST_PATH': str(root / 'holdout'),
            'TRUST_CI_HOLDOUT_PATH': str(root / 'holdout'),
            'TRUST_CI_WORKER_ID': 'worker-01',
        }
        environment.update(extra)
        signer = Signer.generate()
        signer.write_keypair(root / 'signing.pem', root / 'signing.pub.pem')
        with patch.dict('os.environ', environment, clear=True):
            settings = WorkerSettings.load()
            worker = Worker.build(settings)
        runner = worker.runner_factory(worker.catalog.profiles[0], 'Dimkox/Getzilla')
        return settings, runner

    def test_recorder_absent_without_the_m0_database_url(self):
        _, runner = self.build_worker({})
        self.assertIsNone(runner.m0_recorder)

    def test_recorder_present_with_the_m0_database_url(self):
        settings, runner = self.build_worker({
            'TRUST_CI_M0_DATABASE_URL': 'postgresql://m0_observer@example/db',
        })
        self.assertIsNotNone(runner.m0_recorder)
        fake_psycopg = FakePsycopg(FakeConnection(FakeCursor(rowcount=1, calls=[])))
        with patch.dict(sys.modules, {'psycopg': fake_psycopg}):
            report = runner.m0_recorder(
                job=SimpleNamespace(repository='Dimkox/Getzilla', head_sha=sha('a')),
                policy=worker_catalog_policy(settings),
                response=check_run_response(),
            )
        self.assertTrue(report['recorded'])
        self.assertEqual(fake_psycopg.connect_urls, [('postgresql://m0_observer@example/db', True)])


def worker_catalog_policy(settings):
    return PolicyCatalog.load(settings.common.policy_path).resolve_repository('Dimkox/Getzilla')


class RecordingGithub:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def complete_check_run(self, repository, check_run_id, **kwargs):
        self.calls.append({'repository': repository, 'check_run_id': check_run_id, **kwargs})
        return self.response


class RunnerCompleteCheckTest(unittest.TestCase):
    """_complete_check records M0 only for published successes and never fails a job."""

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.policy = load_getzilla_policy(Path(self.workspace.name))
        self.job = SimpleNamespace(
            repository='Dimkox/Getzilla',
            head_sha=sha('a'),
        )

    def tearDown(self):
        self.workspace.cleanup()

    def runner(self, recorder):
        return JobRunner(
            store=MemoryStore(),
            policy=self.policy,
            github=RecordingGithub(check_run_response()),
            signer=Signer.generate(),
            github_token_provider=lambda: 'token',
            public_base_url='http://127.0.0.1',
            workspace_root=Path(self.workspace.name),
            workspace_host_root=Path(self.workspace.name),
            holdout_host_path=Path(self.workspace.name),
            m0_recorder=recorder,
        )

    def test_success_completion_calls_the_recorder(self):
        recorded = []
        runner = self.runner(lambda **kwargs: recorded.append(kwargs))
        runner._complete_check(self.job, 7, 'passed', summary='ok')
        self.assertEqual(runner.github.calls[0]['conclusion'], 'success')
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]['job'], self.job)
        self.assertEqual(recorded[0]['policy'], self.policy)
        self.assertEqual(recorded[0]['response']['check_runs'][0]['id'], 7)

    def test_failure_completion_does_not_record(self):
        recorded = []
        runner = self.runner(lambda **kwargs: recorded.append(kwargs))
        runner._complete_check(self.job, 7, 'failed', summary='bad')
        self.assertEqual(runner.github.calls[0]['conclusion'], 'failure')
        self.assertEqual(recorded, [])

    def test_recorder_failure_does_not_break_the_published_check(self):
        def broken(**kwargs):
            raise ObservationError('database unavailable')

        runner = self.runner(broken)
        runner._complete_check(self.job, 7, 'passed', summary='ok')
        self.assertEqual(runner.github.calls[0]['conclusion'], 'success')


class WorkerSettingsM0Test(unittest.TestCase):
    def load_settings(self, extra):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        policy_path = write_policy(root)
        environment = {
            'TRUST_CI_PUBLIC_BASE_URL': 'http://127.0.0.1:18080',
            'TRUST_CI_DATABASE_URL': 'postgresql://trust_ci_worker@example/db',
            'TRUST_CI_POLICY_PATH': str(policy_path),
            'TRUST_CI_SIGNING_KEY_PATH': str(root / 'signing.pem'),
            'TRUST_CI_GITHUB_APP_ID': str(APP_ID),
            'TRUST_CI_GITHUB_INSTALLATION_ID': 'auto',
            'TRUST_CI_GITHUB_APP_PRIVATE_KEY_PATH': str(root / 'app.pem'),
            'TRUST_CI_RUNNER_IMAGE': 'runner@sha256:' + 'a' * 64,
            'TRUST_CI_WORKSPACE_ROOT': str(root / 'workspaces'),
            'TRUST_CI_WORKSPACE_HOST_ROOT': str(root / 'workspaces'),
            'TRUST_CI_HOLDOUT_HOST_PATH': str(root / 'holdout'),
            'TRUST_CI_HOLDOUT_PATH': str(root / 'holdout'),
            'TRUST_CI_WORKER_ID': 'worker-01',
        }
        environment.update(extra)
        with patch.dict('os.environ', environment, clear=True):
            return WorkerSettings.load()

    def test_m0_recording_is_disabled_by_default(self):
        settings = self.load_settings({})
        self.assertIsNone(settings.m0_database_url)

    def test_m0_database_url_enables_recording(self):
        settings = self.load_settings({'TRUST_CI_M0_DATABASE_URL': 'postgresql://m0_observer@example/db'})
        self.assertEqual(settings.m0_database_url, 'postgresql://m0_observer@example/db')

    def test_blank_m0_database_url_disables_recording(self):
        settings = self.load_settings({'TRUST_CI_M0_DATABASE_URL': '   '})
        self.assertIsNone(settings.m0_database_url)


class GetzillaPolicyExampleTest(unittest.TestCase):
    """The checked-in Getzilla example must stay a loadable, Getzilla-only catalog."""

    def setUp(self):
        self.catalog = PolicyCatalog.load(GETZILLA_EXAMPLE)

    def test_profile_serves_exactly_getzilla(self):
        profile = self.catalog.resolve_repository('Dimkox/Getzilla')
        self.assertEqual(profile.allowed_repositories, ('Dimkox/Getzilla',))
        with self.assertRaises(PolicyError):
            self.catalog.resolve_repository('Dimkox/retired-product')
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


if __name__ == '__main__':
    unittest.main()
