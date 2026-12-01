from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from _support import now, policy_data, sha
from test_runner import FakeExecutor, FakeGitHub, FakeWorkspace, result
from adaptive_trust_ci import worker as module
from adaptive_trust_ci.holdout import bundle_digest
from adaptive_trust_ci.operator_policy_file import OperatorPolicyFile
from adaptive_trust_ci.models import JobRequest
from adaptive_trust_ci.policy import Policy, PolicyCatalog, PolicyError
from adaptive_trust_ci.settings import CommonSettings, SettingsError, WorkerSettings, _trusted_root
from adaptive_trust_ci.runner import JobRunner
from adaptive_trust_ci.signing import Signer, verify_attestation
from adaptive_trust_ci.store import MemoryStore
from adaptive_trust_ci.worker import Worker


class RecordingRunner:
    def __init__(self, policy, calls):
        self.policy = policy
        self.calls = calls

    def process(self, job, worker_id):
        self.calls.append((job.job_id, worker_id, self.policy))


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        common = policy_data()
        common.pop('allowed_repositories')
        common.pop('commands')
        common.pop('holdout')
        data = {
            **common,
            'repository_profiles': [
                {
                    'repository': 'Dimkox/Getzilla',
                    'commands': policy_data()['commands'],
                    'holdout': {**policy_data(holdout_digest='a' * 64)['holdout'], 'host_path': '/srv/holdouts/getzilla'},
                },
                {
                    'repository': 'Dimkox/ii-tonya-platform',
                    'commands': [{'name': 'platform-unit', 'argv': ['pytest'], 'timeout_seconds': 120, 'required': True}],
                    'holdout': {**policy_data(holdout_digest='b' * 64)['holdout'], 'host_path': '/srv/holdouts/ii-tonya-platform'},
                },
            ],
        }
        self.catalog = PolicyCatalog.from_dict(data)
        self.settings = WorkerSettings(
            common=CommonSettings('postgresql://unused', Path('/tmp/policy'), 'https://ci.example.com', Path('/tmp/stop')),
            ci_signing_key_path=Path('/tmp/signing'), github_app_id=1, github_installation_id=2,
            github_app_private_key_path=Path('/tmp/app'), runner_image='runner@sha256:' + 'a' * 64,
            workspace_root=Path('/tmp/workspaces'), workspace_host_root=Path('/tmp/host'),
            holdout_host_path=Path('/tmp/holdout'), holdout_path=Path('/tmp/holdout'), worker_id='worker', poll_interval_seconds=0.1,
        )

    def _job(self, repository: str, digest: str):
        store = MemoryStore()
        request = JobRequest(repository, 15, sha('a'), sha('b'), 'feat/x', 'main')
        job, _ = store.enqueue(request, digest, 3, now=now())
        return store, job

    def prepare_file(self, *, marked=True):
        if marked and os.name != 'posix':
            self.skipTest('operator source custody requires POSIX')
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / 'operator' / 'policy.json'
        holdout, workspace = root / 'holdout', root / 'work'
        for directory in (self.path.parent, holdout, workspace):
            directory.mkdir()
        self.settings = replace(self.settings, common=replace(self.settings.common, policy_path=self.path),
                                workspace_root=workspace, holdout_path=holdout)
        self.data = policy_data(holdout_path=str(holdout))
        if marked:
            self.data['approval_rules'][0]['authority_source'] = 'operator-standing-delegation-v2'
        self.path.write_text(json.dumps(self.data), encoding='utf-8')
        self.store, self.calls = MemoryStore(), []
        self.enterContext(patch.object(module, 'PostgresStore', return_value=self.store))
        self.key_loader = self.enterContext(patch.object(module.Signer, 'from_private_file'))
        self.token = self.enterContext(patch.object(module.GitHubAppAuth, 'token_for'))
        self.runner = self.enterContext(patch.object(module, 'JobRunner',
            side_effect=lambda **kwargs: RecordingRunner(kwargs['policy'], self.calls)))
        self.enterContext(patch.object(module, 'utc_now', now))

    def enqueue(self, policy):
        request = JobRequest('Dimkox/Getzilla', 15, sha('a'), sha('b'), 'feat/x', 'main')
        return self.store.enqueue(request, policy.digest, policy.max_attempts, now=now())[0]

    def rotate_file(self):
        changed = {**self.data, 'max_attempts': 4, 'lease_seconds': 120}
        next_path = self.path.with_suffix('.next')
        next_path.write_text(json.dumps(changed), encoding='utf-8')
        next_path.replace(self.path)
        return Policy.from_dict(changed)

    def test_built_worker_runs_and_signs_rotated_epoch(self):
        self.prepare_file()
        holdout = self.settings.holdout_path
        (holdout / 'validate.py').write_text('fixture', encoding='utf-8')
        self.data['holdout']['digest'] = bundle_digest(holdout)
        self.path.write_text(json.dumps(self.data), encoding='utf-8')
        signer = Signer.generate()
        self.key_loader.return_value = signer
        self.token.return_value = 'fixture'
        github = FakeGitHub()
        self.enterContext(patch.object(module, 'GitHubClient', return_value=github))
        executor = FakeExecutor([result('external-holdout'), result('unit'), result('compile')])
        self.runner.side_effect = partial(
            JobRunner, workspace_factory=partial(FakeWorkspace, changed_files=['README.md']),
            executor_factory=lambda sandbox: executor, now_fn=now,
        )
        worker = Worker.build(self.settings)
        self.addCleanup(worker.close)
        current = self.rotate_file()
        job = self.enqueue(current)
        with patch.object(self.store, 'claim', wraps=self.store.claim) as claim:
            worker.run(once=True)
        self.assertEqual(claim.call_args.args[1], 120)
        self.assertEqual(self.store.get_job(job.job_id).status, 'passed')
        signed = verify_attestation(self.store.get_attestation(job.job_id), signer.public_key_pem())
        self.assertEqual((signed.job_id, signed.head_sha, signed.policy_digest, signed.status),
                         (job.job_id, job.head_sha, current.digest, 'passed'))
        self.assertEqual(github.ensured[0][2]['name'], current.check_name)
        self.assertEqual(github.completed[-1][2]['conclusion'], 'success')

    def test_stale_job_after_rotation_records_current_digest(self):
        self.prepare_file()
        worker = Worker.build(self.settings)
        self.addCleanup(worker.close)
        old = self.enqueue(Policy.from_dict(self.data))
        current = self.rotate_file()
        worker.run(once=True)
        failed = self.store.get_job(old.job_id)
        self.assertEqual((failed.status, failed.attempts, failed.failure_code), ('failed', 1, 'policy-binding-unavailable'))
        self.assertEqual(failed.result, {'expected_policy_digest': current.digest, 'job_policy_digest': old.policy_digest})
        self.assertIsNone(self.store.get_attestation(old.job_id))
        self.runner.assert_not_called()
        self.token.assert_not_called()

    def test_live_preclaim_refusals_and_recovery(self):
        self.prepare_file()
        worker = Worker.build(self.settings)
        self.addCleanup(worker.close)
        job = self.enqueue(Policy.from_dict(self.data))
        valid = self.path.read_bytes()
        holdout = self.data['holdout']
        variants = [None, b'{', json.dumps({**self.data, 'sandbox': {**self.data['sandbox'], 'image': 'runner@sha256:' + 'b' * 64}}).encode()]
        for override in ({'path': str(self.settings.workspace_root)}, {'host_path': '/other'},
                         {'path': str(self.settings.holdout_path / '..' / 'holdout')}):
            variants.append(json.dumps({**self.data, 'holdout': {**holdout, **override}}).encode())
        for content in variants:
            self.path.unlink(missing_ok=True)
            if content is not None:
                self.path.write_bytes(content)
            with self.subTest(content=content), self.assertRaises(PolicyError):
                worker.run(once=True)
        self.path.parent.rename(self.path.parent.with_name('retired'))
        self.path.parent.mkdir()
        self.path.write_bytes(valid)
        with self.assertRaises(PolicyError):
            worker.run(once=True)
        self.assertEqual((self.store.get_job(job.job_id).status, self.store.get_job(job.job_id).attempts), ('queued', 0))
        self.runner.assert_not_called()
        self.path.parent.rename(self.path.parent.with_name('replacement'))
        self.path.parent.with_name('retired').rename(self.path.parent)
        self.path.write_bytes(valid)
        worker.run(once=True)
        self.assertEqual(self.calls[-1], (job.job_id, 'worker', Policy.from_dict(self.data)))
        worker.close()
        worker.close()
        with patch.object(self.store, 'claim', wraps=self.store.claim) as claim, self.assertRaises(PolicyError):
            worker.run(once=True)
        claim.assert_not_called()

    def test_source_loss_after_real_claim_fails_without_runner(self):
        self.prepare_file()
        worker = Worker.build(self.settings)
        self.addCleanup(worker.close)
        job = self.enqueue(Policy.from_dict(self.data))
        claim = self.store.claim

        def remove_after_claim(*args, **kwargs):
            leased = claim(*args, **kwargs)
            self.path.unlink()
            return leased

        with patch.object(self.store, 'claim', side_effect=remove_after_claim):
            worker.run(once=True)
        failed = self.store.get_job(job.job_id)
        self.assertEqual((failed.status, failed.attempts, failed.failure_code), ('failed', 1, 'policy-binding-unavailable'))
        self.assertEqual(failed.result, {'expected_policy_digest': None, 'job_policy_digest': job.policy_digest})
        self.runner.assert_not_called()
        self.token.assert_not_called()

    def test_build_rejects_unsafe_resources_before_loading_signer(self):
        self.prepare_file()
        for settings in (replace(self.settings, workspace_root=self.path.parent),
                         replace(self.settings, runner_image='runner@sha256:' + 'b' * 64)):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                Worker.build(settings)
        self.key_loader.assert_not_called()

    def test_build_failure_closes_pinned_source(self):
        self.prepare_file()
        self.key_loader.side_effect = RuntimeError('fixture build failure')
        with patch.object(OperatorPolicyFile, 'read', autospec=True, side_effect=OperatorPolicyFile.read) as reads:
            with self.assertRaisesRegex(RuntimeError, 'fixture build failure'):
                Worker.build(self.settings)
            self.assertEqual(reads.call_count, 1)
            source = reads.call_args.args[0]
        with self.assertRaises(ValueError):
            source.read()

    def test_unmarked_and_directly_constructed_workers_keep_snapshots(self):
        self.prepare_file(marked=False)
        fixed = Worker.build(self.settings)
        self.data['approval_rules'][0]['authority_source'] = 'operator-standing-delegation-v2'
        marked = PolicyCatalog.from_dict(self.data)
        direct = Worker(self.settings, self.store, marked, fixed.runner_factory, threading.Event())
        self.path.unlink()
        for worker in (fixed, direct):
            job = self.enqueue(worker.catalog.profiles[0])
            worker.run(once=True)
            self.assertEqual(self.calls[-1], (job.job_id, 'worker', worker.catalog.profiles[0]))

    def test_dispatches_each_job_to_its_bound_profile(self) -> None:
        calls = []
        def factory(policy, repository):
            return RecordingRunner(policy, calls)
        store = MemoryStore()
        for index, repository in enumerate(('Dimkox/Getzilla', 'Dimkox/ii-tonya-platform')):
            request = JobRequest(repository, 15, sha('a'), sha(str(index + 2)), 'feat/x', 'main')
            store.enqueue(request, self.catalog.resolve_repository(repository).digest, 3, now=now())
        worker = Worker(self.settings, store, self.catalog, factory, threading.Event())
        worker.run(once=True)
        worker.run(once=True)
        self.assertEqual([item[2] for item in calls], [
            self.catalog.resolve_repository('Dimkox/Getzilla'),
            self.catalog.resolve_repository('Dimkox/ii-tonya-platform'),
        ])

    def test_stale_binding_finishes_without_runner_or_retry(self) -> None:
        store, job = self._job('Dimkox/Getzilla', self.catalog.resolve_repository('Dimkox/Getzilla').digest)
        changed = policy_data()
        changed['max_attempts'] = 4
        changed_catalog = PolicyCatalog.from_policy(__import__('adaptive_trust_ci.policy', fromlist=['Policy']).Policy.from_dict(changed))
        calls = []
        worker = Worker(self.settings, store, changed_catalog, lambda policy, repository: RecordingRunner(policy, calls), threading.Event())
        worker.run(once=True)
        result = store.get_job(job.job_id)
        self.assertEqual(calls, [])
        self.assertEqual(result.status, 'failed')
        self.assertEqual(result.failure_code, 'policy-binding-unavailable')
        self.assertEqual(result.result['job_policy_digest'], job.policy_digest)

    def test_runner_factory_receives_profile_host_path(self) -> None:
        paths = []
        def factory(policy, repository):
            paths.append(policy.holdout.host_path)
            return RecordingRunner(policy, [])
        store, _ = self._job('Dimkox/ii-tonya-platform', self.catalog.resolve_repository('Dimkox/ii-tonya-platform').digest)
        Worker(self.settings, store, self.catalog, factory, threading.Event()).run(once=True)
        self.assertEqual(paths, [Path('/srv/holdouts/ii-tonya-platform')])

    def test_catalog_holdouts_must_match_strict_paired_trusted_roots(self) -> None:
        settings = SimpleNamespace(
            holdout_path=Path('/srv/local-holdouts'),
            holdout_host_path=Path('/srv/daemon-holdouts'),
        )
        valid = self.catalog_data_with_paths('/srv/local-holdouts/getzilla', '/srv/daemon-holdouts/getzilla')
        Worker._validate_catalog_paths(settings, valid)
        for local, host in (
            ('/srv/local-holdouts', '/srv/daemon-holdouts/getzilla'),
            ('/srv/local-holdouts/getzilla', '/srv/other/getzilla'),
        ):
            with self.assertRaisesRegex(SettingsError, 'holdout'):
                data = self.catalog_data_with_paths(local, host)
                Worker._validate_catalog_paths(settings, data)
        with self.assertRaisesRegex(PolicyError, 'parent traversal'):
            self.catalog_data_with_paths('/srv/local-holdouts/../other/getzilla', '/srv/daemon-holdouts/getzilla')

    def test_configured_holdout_roots_reject_filesystem_root(self) -> None:
        for name in ('TRUST_CI_HOLDOUT_PATH', 'TRUST_CI_HOLDOUT_HOST_PATH'):
            with self.assertRaisesRegex(SettingsError, name):
                _trusted_root(name, '/')

    def catalog_data_with_paths(self, local: str, host: str) -> PolicyCatalog:
        data = {
            'schema_version': 1, 'status_context': 'adaptive-trust-ci/verified', 'pipeline': 'pull_request',
            'checkout_depth': 100, 'lease_seconds': 90, 'max_attempts': 3,
            'max_approval_ttl_seconds': 1800, 'max_output_bytes': 20000, 'allowed_environment': [],
            'sandbox': {'runtime': 'docker', 'image': 'runner@sha256:' + 'a' * 64, 'user': '10001:10001', 'memory_mb': 1024, 'cpus': 1.0, 'pids_limit': 128, 'tmpfs_mb': 256},
            'approval_rules': [], 'repository_profiles': [
                {'repository': 'Dimkox/Getzilla', 'commands': policy_data()['commands'],
                 'holdout': {**policy_data()['holdout'], 'path': local, 'host_path': host}},
            ],
        }
        return PolicyCatalog.from_dict(data)


if __name__ == '__main__':
    unittest.main()
