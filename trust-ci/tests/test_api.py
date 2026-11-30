from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from _support import now, policy_data, sha, standing_parent
from test_policy import catalog_data
from adaptive_trust_ci.api import create_app
from adaptive_trust_ci.models import ApprovalPayload, AttestationEnvelope, AttestationPayload, CommandResult, Job, JobRequest, utc_now
from adaptive_trust_ci.policy import Policy, PolicyCatalog
from adaptive_trust_ci.operator_policy_file import OperatorPolicyFile
from adaptive_trust_ci.settings import ApiSettings, CommonSettings
from adaptive_trust_ci.signing import Signer, TrustStore, sign_approval, sign_attestation, verify_attestation
from adaptive_trust_ci.store import MemoryStore


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.common = CommonSettings(
            database_url='postgresql://unused',
            policy_path=base / 'policy.json',
            public_base_url='https://ci.example.com',
            kill_switch_path=base / 'STOP',
        )
        self.settings = ApiSettings(
            common=self.common,
            webhook_secret='wh-secret',
            trust_store_path=base / 'trust-store.json',
            read_token='read-token',
        )
        self.policy = Policy.from_dict(policy_data())
        self.human = Signer.generate()
        self.trust_store = TrustStore.from_dict(
            {
                'schema_version': 1,
                'keys': [
                    {
                        'key_id': self.human.key_id,
                        'actor': 'dmitry',
                        'scopes': ['governance', 'database'],
                        'public_key_pem': self.human.public_key_pem().decode(),
                    }
                ],
            }
        )
        self.store = MemoryStore()
        self.client = TestClient(
            create_app(
                self.settings,
                store=self.store,
                policy=self.policy,
                trust_store=self.trust_store,
            )
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    @property
    def read_headers(self) -> dict[str, str]:
        return {'Authorization': 'Bearer read-token'}

    def webhook_body(self, action='opened', *, repository='Dimkox/Getzilla') -> bytes:
        return json.dumps(
            {
                'action': action,
                'repository': {'full_name': repository},
                'pull_request': {
                    'number': 15,
                    'draft': False,
                    'head': {'sha': sha('b'), 'ref': 'feat/x'},
                    'base': {'sha': sha('a'), 'ref': 'main'},
                },
            }
        ).encode()

    def headers(self, body: bytes) -> dict[str, str]:
        signature = hmac.new(self.settings.webhook_secret.encode(), body, hashlib.sha256).hexdigest()
        return {'X-Hub-Signature-256': f'sha256={signature}', 'X-GitHub-Event': 'pull_request'}

    def catalog(self, *, changed=False, include_platform=True) -> PolicyCatalog:
        common = policy_data()
        common.pop('allowed_repositories')
        common.pop('commands')
        common.pop('holdout')
        profiles = [
                {
                    'repository': 'Dimkox/Getzilla',
                    'commands': policy_data()['commands'],
                    'holdout': {**policy_data(holdout_digest='a' * 64)['holdout'], 'host_path': '/srv/holdouts/getzilla'},
                },
        ]
        if include_platform:
            profiles.append({
                    'repository': 'Dimkox/ii-tonya-platform',
                    'commands': [
                        {'name': 'platform-unit', 'argv': ['pytest', '-q'], 'timeout_seconds': 120, 'required': True},
                    ],
                    'holdout': {**policy_data(holdout_digest='b' * 64)['holdout'], 'host_path': '/srv/holdouts/ii-tonya-platform'},
                })
        data = {
            **common,
            'repository_profiles': profiles,
        }
        if changed:
            data['repository_profiles'][0]['commands'][0]['name'] = 'unit-v2'
        return PolicyCatalog.from_dict(data)

    def operator_document(self):
        if os.name != 'posix':
            self.skipTest('live operator source requires POSIX directory descriptors')
        data = policy_data()
        data['approval_rules'][0]['authority_source'] = 'operator-standing-delegation-v2'
        return data

    def file_client(self, data):
        self.common.policy_path.write_text(json.dumps(data), encoding='utf-8')
        return TestClient(create_app(self.settings, store=self.store, trust_store=self.trust_store))

    def deliver(self, client, action='opened'):
        body = self.webhook_body(action)
        return client.post('/webhooks/github', content=body, headers=self.headers(body))

    def test_parent_revision_rotates_live_job_identity(self):
        data = self.operator_document()
        parent = standing_parent()
        data['standing_delegations'] = [parent]
        path = self.common.policy_path
        with self.file_client(data) as client:
            old = self.store.get_job(self.deliver(client).json()['job_id'])
            parent['revision'] += 1
            replacement = path.with_suffix('.next')
            replacement.write_text(json.dumps(data), encoding='utf-8')
            replacement.replace(path)
            new = self.store.get_job(self.deliver(client).json()['job_id'])
            self.assertNotEqual(new.job_id, old.job_id)
            self.assertNotEqual(new.policy_digest, old.policy_digest)
            self.assertEqual(self.store.get_job(old.job_id), old)
            self.assertEqual(self.deliver(client).json()['job_id'], new.job_id)
            self.assertEqual(client.get('/health/ready').json()['policy_digest'], new.policy_digest)
            self.assertIn(Policy.from_dict(data).check_name, client.get('/metrics', headers=self.read_headers).text)
            del data['standing_delegations']
            replacement.write_text(json.dumps(data), encoding='utf-8')
            replacement.replace(path)
            removed = self.store.get_job(self.deliver(client).json()['job_id'])
            self.assertEqual(removed.policy_digest, Policy.from_dict(data).digest)
            self.assertNotIn(removed.job_id, (old.job_id, new.job_id))

    def test_malformed_parent_refuses_webhook_before_enqueue(self):
        data = self.operator_document()
        with self.file_client(data) as client, patch.object(self.store, 'enqueue', wraps=self.store.enqueue) as enqueue:
            data['standing_delegations'] = [{**standing_parent(), 'revision': True}]
            self.common.policy_path.write_text(json.dumps(data), encoding='utf-8')
            self.assertEqual(self.deliver(client).status_code, 503)
            enqueue.assert_not_called()

    def test_current_file_rotates_jobs_and_metadata(self):
        data = self.operator_document()
        path = self.common.policy_path
        with self.file_client(data) as client:
            old = self.store.get_job(self.deliver(client).json()['job_id'])
            data['max_attempts'] = 4
            replacement = path.with_suffix('.next')
            replacement.write_text(json.dumps(data), encoding='utf-8')
            replacement.replace(path)
            new = self.store.get_job(self.deliver(client).json()['job_id'])
            self.assertNotEqual(old.job_id, new.job_id)
            self.assertNotEqual(old.policy_digest, new.policy_digest)
            self.assertEqual((old.max_attempts, new.max_attempts), (3, 4))
            self.assertEqual(self.store.get_job(old.job_id).status, 'queued')
            self.assertEqual(self.deliver(client).json()['job_id'], new.job_id)
            self.assertEqual(client.get('/health/ready').json()['policy_digest'], new.policy_digest)
            labels = f'check_name="{Policy.from_dict(data).check_name}",policy_epoch="{new.policy_digest[:12]}"'
            self.assertIn(labels, client.get('/metrics', headers=self.read_headers).text)

    def test_invalid_live_source_refuses_writes_and_metadata(self):
        data = self.operator_document()
        path = self.common.policy_path
        raw = json.dumps(data).encode()
        documents = [None, b'{', b'\xff', b'[' * 1500 + b']' * 1500, raw + b' ' * 1048576,
                     json.dumps(policy_data()).encode(), json.dumps({**data, 'allowed_repositories': ['Org/other']}).encode()]
        for token in (b'{"x":1,"x":2}', b'NaN', b'1e999'):
            documents.append(b'{"ignored":' + token + b',' + raw[1:])
        with tempfile.TemporaryDirectory() as retired, self.file_client(data) as client:
            for index, document in enumerate(documents):
                with self.subTest(case=index):
                    path.unlink(missing_ok=True)
                    if document is not None:
                        path.write_bytes(document)
                    for response in (self.deliver(client), self.deliver(client, 'closed'), client.get('/health/ready'),
                                     client.get('/metrics', headers=self.read_headers)):
                        self.assertEqual(response.status_code, 503)
                        self.assertEqual(response.json(), {'detail': 'operator policy unavailable'})
                    self.assertIsNone(self.store.get_job_for_sha('Dimkox/Getzilla', sha('b')))
            path.write_bytes(raw)
            self.assertEqual(self.deliver(client).status_code, 200)
            path.parent.rename(Path(retired) / 'original')
            path.parent.mkdir()
            path.write_bytes(raw)
            self.assertEqual(self.deliver(client, 'closed').status_code, 503)
            self.assertEqual(self.store.get_job_for_sha('Dimkox/Getzilla', sha('b')).status, 'queued')

    def test_unsupported_marked_sources_refuse_startup(self):
        data = self.operator_document()
        catalog = catalog_data()
        catalog['approval_rules'] = data['approval_rules']
        profile = catalog['repository_profiles'][0]
        owner = {'owner': 'Dimkox', 'commands': profile['commands'], 'holdout': profile['holdout']}
        owners = {**catalog, 'repository_profiles': [], 'owner_profiles': [owner]}
        for source in (catalog, owners, {**data, 'allowed_repositories': ['Org/one', 'Org/two']},
                       {**data, 'allowed_repositories': data['allowed_repositories'] * 2}):
            with self.subTest(keys=list(source)), self.assertRaises(ValueError), self.file_client(source):
                self.fail('unsupported marked source started')

    def test_fixed_file_v1_and_injected_marked_snapshots(self):
        data = policy_data()
        with self.file_client(data) as client:
            data['approval_rules'][0]['authority_source'] = 'operator-standing-delegation-v2'
            self.common.policy_path.write_text(json.dumps(data), encoding='utf-8')
            self.assertEqual(client.get('/health/ready').json()['policy_digest'], self.policy.digest)
        self.common.policy_path.unlink()
        marked = Policy.from_dict(data)
        for fixed in (marked, PolicyCatalog.from_policy(marked)):
            app = create_app(self.settings, policy=fixed, store=self.store, trust_store=self.trust_store)
            with TestClient(app) as client:
                self.assertEqual(client.get('/health/ready').json()['policy_digest'], marked.digest)

    def test_health_reports_policy_digest_and_worker_publisher(self) -> None:
        response = self.client.get('/health/ready')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['policy_digest'], self.policy.digest)
        self.assertEqual(response.json()['status_publisher'], 'worker-github-app')

    def test_signed_webhook_only_enqueues_for_worker_publisher(self) -> None:
        body = self.webhook_body()
        response = self.client.post('/webhooks/github', content=body, headers=self.headers(body))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['created'])
        self.assertEqual(response.json()['status_publisher'], 'worker-github-app')
        self.assertEqual(self.store.get_job(response.json()['job_id']).status, 'queued')

    def test_duplicate_webhook_reuses_idempotent_job(self) -> None:
        body = self.webhook_body()
        first = self.client.post('/webhooks/github', content=body, headers=self.headers(body))
        second = self.client.post('/webhooks/github', content=body, headers=self.headers(body))
        self.assertEqual(first.json()['job_id'], second.json()['job_id'])
        self.assertFalse(second.json()['created'])

    def test_invalid_webhook_signature_is_rejected(self) -> None:
        body = self.webhook_body()
        response = self.client.post(
            '/webhooks/github',
            content=body,
            headers={'X-Hub-Signature-256': 'sha256=' + '0' * 64, 'X-GitHub-Event': 'pull_request'},
        )
        self.assertEqual(response.status_code, 401)

    def test_disallowed_repository_is_rejected(self) -> None:
        body = self.webhook_body(repository='attacker/repo')
        response = self.client.post('/webhooks/github', content=body, headers=self.headers(body))
        self.assertEqual(response.status_code, 403)

    def test_catalog_webhook_binds_selected_repository_digest(self) -> None:
        catalog = self.catalog()
        store = MemoryStore()
        client = TestClient(create_app(self.settings, store=store, policy=catalog, trust_store=self.trust_store))
        for repository in ('Dimkox/Getzilla', 'Dimkox/ii-tonya-platform'):
            body = self.webhook_body(repository=repository)
            response = client.post('/webhooks/github', content=body, headers=self.headers(body))
            self.assertEqual(response.status_code, 200)
            job = store.get_job(response.json()['job_id'])
            self.assertEqual(job.policy_digest, catalog.resolve_repository(job.repository).digest)

    def test_catalog_case_variant_is_rejected_and_health_is_low_cardinality(self) -> None:
        catalog = self.catalog()
        store = MemoryStore()
        client = TestClient(create_app(self.settings, store=store, policy=catalog, trust_store=self.trust_store))
        body = self.webhook_body(repository='dimkox/ii-tonya-platform')
        self.assertEqual(client.post('/webhooks/github', content=body, headers=self.headers(body)).status_code, 403)
        health = client.get('/health/ready')
        self.assertEqual(health.status_code, 200)
        payload = health.json()
        self.assertEqual(payload['catalog_digest'], catalog.digest)
        self.assertEqual(payload['policy_mode'], 'catalog')
        self.assertEqual(payload['profile_count'], 2)
        self.assertNotIn('Dimkox/ii-tonya-platform', health.text)

    def test_unknown_and_case_variant_closed_events_cannot_cancel_configured_jobs(self) -> None:
        opened = self.webhook_body()
        self.client.post('/webhooks/github', content=opened, headers=self.headers(opened))
        for repository in ('attacker/repo', 'dimkox/getzilla'):
            closed = self.webhook_body('closed', repository=repository)
            response = self.client.post('/webhooks/github', content=closed, headers=self.headers(closed))
            self.assertEqual(response.status_code, 403)
        self.assertEqual(self.store.get_job_for_sha('Dimkox/Getzilla', sha('b')).status, 'queued')

    def test_catalog_unknown_and_case_variant_closed_events_cannot_cancel_job(self) -> None:
        catalog = self.catalog()
        store = MemoryStore()
        client = TestClient(create_app(self.settings, store=store, policy=catalog, trust_store=self.trust_store))
        opened = self.webhook_body(repository='Dimkox/Getzilla')
        client.post('/webhooks/github', content=opened, headers=self.headers(opened))
        for repository in ('attacker/repo', 'dimkox/getzilla'):
            closed = self.webhook_body('closed', repository=repository)
            self.assertEqual(client.post('/webhooks/github', content=closed, headers=self.headers(closed)).status_code, 403)
        self.assertEqual(store.get_job_for_sha('Dimkox/Getzilla', sha('b')).status, 'queued')

    def test_catalog_approval_fails_closed_when_bound_profile_is_removed(self) -> None:
        catalog = self.catalog()
        store = MemoryStore()
        first_client = TestClient(create_app(self.settings, store=store, policy=catalog, trust_store=self.trust_store))
        body = self.webhook_body(repository='Dimkox/ii-tonya-platform')
        job = store.get_job(first_client.post('/webhooks/github', content=body, headers=self.headers(body)).json()['job_id'])
        assert job is not None
        claimed = store.claim('worker', catalog.lease_seconds, now=now())
        assert claimed is not None
        store.finish(job.job_id, 'worker', 'needs_approval', {'missing_scopes': ['governance']}, failure_code='approval-required', now=now())
        payload = ApprovalPayload.new(
            actor='dmitry', key_id=self.human.key_id, repository=job.repository,
            pr_number=job.pr_number, base_sha=job.base_sha, head_sha=job.head_sha,
            policy_digest=job.policy_digest, scope='governance', reason='reviewed', now=utc_now(),
        )
        changed_client = TestClient(create_app(self.settings, store=store, policy=self.catalog(include_platform=False), trust_store=self.trust_store))
        response = changed_client.post('/approvals', json=sign_approval(payload, self.human).to_dict())
        self.assertEqual(response.status_code, 409)
        self.assertEqual(store.get_job(job.job_id).status, 'needs_approval')

    def test_catalog_valid_approval_requeues_bound_job(self) -> None:
        catalog = self.catalog()
        store = MemoryStore()
        client = TestClient(create_app(self.settings, store=store, policy=catalog, trust_store=self.trust_store))
        request = JobRequest('Dimkox/Getzilla', 15, sha('a'), sha('b'), 'feat/x', 'main')
        profile = catalog.resolve_repository(request.repository)
        job, _ = store.enqueue(request, profile.digest, profile.max_attempts, now=now())
        claimed = store.claim('worker', profile.lease_seconds, now=now())
        assert claimed is not None
        store.finish(job.job_id, 'worker', 'needs_approval', {'missing_scopes': ['governance']}, failure_code='approval-required', now=now())
        payload = ApprovalPayload.new(
            actor='dmitry', key_id=self.human.key_id, repository=job.repository,
            pr_number=job.pr_number, base_sha=job.base_sha, head_sha=job.head_sha,
            policy_digest=profile.digest, scope='governance', reason='reviewed', now=utc_now(),
        )
        response = client.post('/approvals', json=sign_approval(payload, self.human).to_dict())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(store.get_job(job.job_id).status, 'queued')

    def test_catalog_digest_epoch_creates_distinct_job_and_preserves_old_binding(self) -> None:
        store = MemoryStore()
        first = self.catalog()
        second = self.catalog(changed=True)
        first_client = TestClient(create_app(self.settings, store=store, policy=first, trust_store=self.trust_store))
        second_client = TestClient(create_app(self.settings, store=store, policy=second, trust_store=self.trust_store))
        body = self.webhook_body(repository='Dimkox/Getzilla')
        old_job = store.get_job(first_client.post('/webhooks/github', content=body, headers=self.headers(body)).json()['job_id'])
        new_job = store.get_job(second_client.post('/webhooks/github', content=body, headers=self.headers(body)).json()['job_id'])
        assert old_job is not None and new_job is not None
        self.assertNotEqual(old_job.job_id, new_job.job_id)
        self.assertNotEqual(old_job.policy_digest, new_job.policy_digest)
        self.assertNotEqual(first.resolve_repository(old_job.repository).check_name, second.resolve_repository(new_job.repository).check_name)

    def test_kill_switch_blocks_new_jobs_without_needing_github_credentials(self) -> None:
        self.common.kill_switch_path.write_text('stop')
        body = self.webhook_body()
        response = self.client.post('/webhooks/github', content=body, headers=self.headers(body))
        self.assertEqual(response.status_code, 503)
        self.assertIsNone(self.store.get_job_for_sha('Dimkox/Getzilla', sha('b')))

    def test_closed_pull_request_cancels_active_job(self) -> None:
        opened = self.webhook_body()
        self.client.post('/webhooks/github', content=opened, headers=self.headers(opened))
        closed = self.webhook_body('closed')
        response = self.client.post('/webhooks/github', content=closed, headers=self.headers(closed))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['cancelled_jobs'], 1)

    def waiting_approval(self):
        request = JobRequest(
            repository='Dimkox/Getzilla',
            pr_number=15,
            base_sha=sha('a'),
            head_sha=sha('b'),
            head_ref='feat/x',
            base_ref='main',
        )
        job, _ = self.store.enqueue(request, self.policy.digest, self.policy.max_attempts, now=now())
        claimed = self.store.claim('worker', self.policy.lease_seconds, now=now())
        assert claimed is not None
        self.store.finish(
            job.job_id,
            'worker',
            'needs_approval',
            {'missing_scopes': ['governance']},
            failure_code='approval-required',
            now=now(),
        )
        payload = ApprovalPayload.new(
            actor='dmitry',
            key_id=self.human.key_id,
            repository=job.repository,
            pr_number=job.pr_number,
            base_sha=job.base_sha,
            head_sha=job.head_sha,
            policy_digest=job.policy_digest,
            scope='governance',
            reason='reviewed exact SHA',
            now=utc_now(),
        )
        return job, payload

    def test_waiting_approval_uses_one_live_snapshot(self):
        data = self.operator_document()
        self.policy = Policy.from_dict(data)
        job, payload = self.waiting_approval()
        signed = sign_approval(payload, self.human).to_dict()
        path = self.common.policy_path
        with patch.object(OperatorPolicyFile, 'read', autospec=True, side_effect=OperatorPolicyFile.read) as reads:
            with self.file_client(data) as client:
                path.write_text(json.dumps({**data, 'max_attempts': 4}), encoding='utf-8')
                self.assertEqual(client.post('/approvals', json=signed).status_code, 409)
                path.unlink()
                self.assertEqual(client.post('/approvals', json=signed).status_code, 503)
                path.write_text(json.dumps(data), encoding='utf-8')
                self.assertFalse(self.store.has_valid_approval(job.repository, job.pr_number, job.base_sha,
                                                              job.head_sha, job.policy_digest, payload.scope, utc_now()))
                self.assertEqual(self.store.get_job(job.job_id).status, 'needs_approval')
                self.assertEqual(reads.call_count, 3)
                for index, operation in enumerate((lambda: self.deliver(client), lambda: client.get('/health/ready'),
                                                   lambda: client.get('/metrics', headers=self.read_headers)), 4):
                    self.assertEqual(operation().status_code, 200)
                    self.assertEqual(reads.call_count, index)
                source = reads.call_args.args[0]
        with self.assertRaises(ValueError):
            source.read()

    def test_signed_approval_requeues_matching_waiting_job(self) -> None:
        job, payload = self.waiting_approval()
        response = self.client.post('/approvals', json=sign_approval(payload, self.human).to_dict())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['requeued_jobs'], 1)
        self.assertEqual(response.json()['status_publisher'], 'worker-github-app')
        self.assertEqual(self.store.get_job(job.job_id).status, 'queued')

    def test_tampered_approval_is_rejected(self) -> None:
        request = JobRequest(
            repository='Dimkox/Getzilla',
            pr_number=15,
            base_sha=sha('a'),
            head_sha=sha('b'),
            head_ref='feat/x',
            base_ref='main',
        )
        job, _ = self.store.enqueue(request, self.policy.digest, self.policy.max_attempts, now=now())
        payload = ApprovalPayload.new(
            actor='dmitry',
            key_id=self.human.key_id,
            repository=job.repository,
            pr_number=job.pr_number,
            base_sha=job.base_sha,
            head_sha=job.head_sha,
            policy_digest=job.policy_digest,
            scope='governance',
            reason='reviewed',
            now=now(),
        )
        envelope = sign_approval(payload, self.human).to_dict()
        envelope['payload']['reason'] = 'tampered'
        response = self.client.post('/approvals', json=envelope)
        self.assertEqual(response.status_code, 403)

    def test_server_trust_store_revocation_is_reloaded_without_api_restart(self) -> None:
        issued = utc_now()
        trust_data = {
            'schema_version': 2,
            'keys': [
                {
                    'key_id': self.human.key_id,
                    'actor': 'dmitry',
                    'scopes': ['governance'],
                    'not_before': (issued - timedelta(days=1)).isoformat(),
                    'not_after': (issued + timedelta(days=1)).isoformat(),
                    'revoked_at': None,
                    'public_key_pem': self.human.public_key_pem().decode(),
                }
            ],
        }
        self.settings.trust_store_path.write_text(json.dumps(trust_data), encoding='utf-8')
        dynamic_store = MemoryStore()
        client = TestClient(
            create_app(
                self.settings,
                store=dynamic_store,
                policy=self.policy,
                trust_store=None,
            )
        )
        request = JobRequest(
            repository='Dimkox/Getzilla',
            pr_number=15,
            base_sha=sha('a'),
            head_sha=sha('b'),
            head_ref='feat/x',
            base_ref='main',
        )
        job, _ = dynamic_store.enqueue(request, self.policy.digest, self.policy.max_attempts, now=issued)
        payload = ApprovalPayload.new(
            actor='dmitry',
            key_id=self.human.key_id,
            repository=job.repository,
            pr_number=job.pr_number,
            base_sha=job.base_sha,
            head_sha=job.head_sha,
            policy_digest=job.policy_digest,
            scope='governance',
            reason='reviewed',
            now=issued,
        )
        envelope = sign_approval(payload, self.human).to_dict()
        trust_data['keys'][0]['revoked_at'] = (utc_now() - timedelta(seconds=1)).isoformat()
        self.settings.trust_store_path.write_text(json.dumps(trust_data), encoding='utf-8')
        response = client.post('/approvals', json=envelope)
        self.assertEqual(response.status_code, 403)
        self.assertIn('revoked', response.text)

    def test_job_and_attestation_reads_require_bearer_token(self) -> None:
        request = JobRequest(
            repository='Dimkox/Getzilla',
            pr_number=15,
            base_sha=sha('a'),
            head_sha=sha('b'),
            head_ref='feat/x',
            base_ref='main',
        )
        job, _ = self.store.enqueue(request, self.policy.digest, self.policy.max_attempts, now=now())
        self.assertEqual(self.client.get(f'/jobs/{job.job_id}').status_code, 401)
        self.assertEqual(self.client.get(f'/jobs/{job.job_id}', headers={'Authorization': 'Bearer wrong'}).status_code, 401)
        self.assertEqual(self.client.get(f'/jobs/{job.job_id}', headers=self.read_headers).status_code, 200)
        self.assertEqual(self.client.get(f'/attestations/{job.job_id}').status_code, 401)
        self.assertEqual(self.client.get(f'/attestations/{job.job_id}', headers=self.read_headers).status_code, 404)

    def test_authorized_job_endpoint_does_not_return_command_output(self) -> None:
        request = JobRequest(
            repository='Dimkox/Getzilla',
            pr_number=15,
            base_sha=sha('a'),
            head_sha=sha('b'),
            head_ref='feat/x',
            base_ref='main',
        )
        job, _ = self.store.enqueue(request, self.policy.digest, self.policy.max_attempts, now=now())
        claimed = self.store.claim('worker', self.policy.lease_seconds, now=now())
        assert claimed is not None
        self.store.finish(
            job.job_id,
            'worker',
            'failed',
            {'commands': [{'name': 'unit', 'status': 'fail', 'stdout_tail': 'secret output'}]},
            now=now(),
        )
        response = self.client.get(f'/jobs/{job.job_id}', headers=self.read_headers)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('stdout_tail', response.text)
        self.assertNotIn('secret output', response.text)

    def test_attestation_endpoint_preserves_signed_argv_and_legacy_envelopes(self) -> None:
        signer = Signer.generate()
        command = CommandResult(
            'eu-ai-act-audit', 'pass', 0, 0.1, 'private output', '', 'd' * 64,
            ('python3', 'scripts/getzilla_audit_bundle.py', '--ci-check'),
        )
        payload = AttestationPayload(
            schema_version=2, attestation_id='argv-api', job_id='argv-job',
            repository='Dimkox/Getzilla', pr_number=15, base_sha=sha('a'), head_sha=sha('b'),
            policy_digest=self.policy.digest, status='passed', command_results=(command.attestation_dict(),),
            changed_files=(), approved_scopes=(), started_at=now().isoformat(),
            completed_at=now().isoformat(), key_id=signer.key_id,
        )
        current = sign_attestation(payload, signer).to_dict()
        legacy = json.loads((Path(__file__).parent / 'fixtures/pre-m1-attestation-postgres.json').read_text(encoding='utf-8'))
        for original, public_key in ((current, signer.public_key_pem()),
                                     (legacy['envelope'], legacy['public_key_pem'].encode())):
            with self.subTest(job=original['payload']['job_id']):
                envelope = AttestationEnvelope.from_dict(json.loads(json.dumps(original)))
                proof = envelope.payload
                self.store._jobs[proof.job_id] = Job(
                    proof.job_id, proof.repository, proof.pr_number, proof.base_sha, proof.head_sha,
                    'main', 'main', 'pull_request', proof.policy_digest, 'legacy-fixture',
                    status=proof.status, result={'attestation': original},
                )
                self.store.record_attestation(proof.job_id, envelope)
                url = f'/attestations/{envelope.payload.job_id}'
                self.assertEqual(self.client.get(url).status_code, 401)
                for _ in range(2):
                    response = self.client.get(url, headers=self.read_headers)
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json(), original)
                    self.assertNotIn('private output', response.text)
                    verified = verify_attestation(AttestationEnvelope.from_dict(response.json()), public_key)
                    self.assertEqual(verified.job_id, envelope.payload.job_id)
                self.assertEqual(self.store.get_attestation(envelope.payload.job_id).to_dict(), original)
                with self.file_client(self.operator_document()) as rotated:
                    self.assertEqual(rotated.get(url, headers=self.read_headers).json(), original)

    def test_operator_result_release_checks_terminal_state_and_live_parent(self):
        data = self.operator_document()
        signer = Signer.generate()
        expiry = utc_now() + timedelta(minutes=5)
        data['standing_delegations'] = [
            {**standing_parent(), 'principal': signer.key_id, 'expires_at': expiry.isoformat()},
        ]
        selected = Policy.from_dict(data)
        for terminal in ('needs_approval', 'passed'):
            self.store = MemoryStore()
            with self.file_client(data) as client:
                request = JobRequest('Dimkox/Getzilla', 15, sha('a'), sha('b'), 'feat/x', 'main')
                job, _ = self.store.enqueue(request, selected.digest, 3, now=now())
                self.store.claim('worker', 90, now=now())
                payload = AttestationPayload(
                    1, 'candidate-proof', job.job_id, job.repository, job.pr_number, job.base_sha, job.head_sha,
                    job.policy_digest, 'passed', (), ('AGENTS.md',), (), now().isoformat(),
                    now().isoformat(), signer.key_id,
                )
                envelope = sign_attestation(payload, signer)
                self.store.record_attestation(job.job_id, envelope)
                path = f'/attestations/{job.job_id}'
                fallback = TestClient(create_app(
                    self.settings, store=self.store, policy=self.policy, trust_store=self.trust_store))
                self.assertEqual(client.get(path, headers=self.read_headers).status_code, 404)
                self.assertEqual(fallback.get(path, headers=self.read_headers).status_code, 404)
                grants = selected.review_grants(job, {'governance'}, signer.key_id, utc_now())
                self.store.finish(job.job_id, 'worker', terminal, {
                    'attestation': envelope.to_dict(), 'operator_review_grants': grants,
                }, now=now())
                job_path = f'/jobs/{job.job_id}'
                if terminal == 'needs_approval':
                    self.assertEqual(client.get(path, headers=self.read_headers).status_code, 404)
                    self.assertEqual(fallback.get(path, headers=self.read_headers).status_code, 404)
                    for reader in (client, fallback):
                        self.assertNotIn('attestation', reader.get(job_path, headers=self.read_headers).json()['result'])
                    continue
                self.assertEqual(client.get(path, headers=self.read_headers).json(), envelope.to_dict())
                for url in (path, job_path):
                    self.assertEqual(fallback.get(url, headers=self.read_headers).status_code, 404)
                with patch('adaptive_trust_ci.api.utc_now', return_value=expiry):
                    self.assertEqual(client.get(path, headers=self.read_headers).status_code, 404)
                    self.assertEqual(client.get(job_path, headers=self.read_headers).status_code, 404)
                self.common.policy_path.write_text(json.dumps({**data, 'standing_delegations': []}), encoding='utf-8')
                self.assertEqual(client.get(path, headers=self.read_headers).status_code, 404)
                self.assertEqual(client.get(job_path, headers=self.read_headers).status_code, 404)

    def test_metrics_require_bearer_and_expose_no_high_cardinality_data(self) -> None:
        body = self.webhook_body()
        queued = self.client.post('/webhooks/github', content=body, headers=self.headers(body)).json()
        self.assertEqual(self.client.get('/metrics').status_code, 401)
        response = self.client.get('/metrics', headers=self.read_headers)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers['content-type'].startswith('text/plain'))
        self.assertIn('adaptive_trust_ci_jobs{status="queued"} 1', response.text)
        self.assertIn(self.policy.check_name, response.text)
        self.assertNotIn('Dimkox', response.text)
        self.assertNotIn(sha('b'), response.text)
        self.assertNotIn(queued['job_id'], response.text)

    def test_metrics_reflect_kill_switch(self) -> None:
        self.common.kill_switch_path.write_text('stop')
        response = self.client.get('/metrics', headers=self.read_headers)
        self.assertEqual(response.status_code, 200)
        self.assertIn('adaptive_trust_ci_kill_switch 1', response.text)


if __name__ == '__main__':
    unittest.main()
