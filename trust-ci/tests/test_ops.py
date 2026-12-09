from __future__ import annotations

from contextlib import contextmanager
import json
import os
import sys
import tempfile
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import patch

from _support import policy_data
from adaptive_trust_ci.github import branch_protection_payload
from adaptive_trust_ci.holdout import bundle_digest
from adaptive_trust_ci.policy import Policy, PolicyCatalog
from adaptive_trust_ci.sandbox import ContainerExecutor


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '.getzilla'))


class OperationsTests(unittest.TestCase):
    def test_sandbox_uses_daemon_host_paths_and_mounts_holdout_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / 'workspace'
            holdout = Path(directory) / 'holdout'
            (workspace / '.git').mkdir(parents=True)
            holdout.mkdir()
            (holdout / 'validate.py').write_text('print("ok")\n', encoding='utf-8')
            policy = Policy.from_dict(
                policy_data(holdout_path=str(holdout), holdout_digest=bundle_digest(holdout))
            )
            argv = ContainerExecutor(policy.sandbox).build_argv(
                workspace=workspace,
                workspace_host_path=Path('/var/lib/adaptive-trust-ci/workspaces/job-1'),
                command=('python3', '/holdout/validate.py', '/workspace'),
                env={'CI': 'true', 'TRUST_CI_HEAD_SHA': 'b' * 40},
                container_name='trust-ci-test',
                holdout_path=holdout,
                holdout_host_path=Path('/etc/adaptive-trust-ci/holdout'),
            )
        joined = ' '.join(argv)
        self.assertIn('--network none', joined)
        self.assertIn('--cap-drop ALL', joined)
        self.assertIn('no-new-privileges', joined)
        self.assertIn('--read-only', joined)
        self.assertIn('/run/trust-ci-tmp:rw,exec,nosuid,nodev,size=128m', joined)
        self.assertIn('TMPDIR=/run/trust-ci-tmp', argv)
        self.assertIn('PYTHONPYCACHEPREFIX=/run/trust-ci-tmp/pycache', argv)
        self.assertIn('COVERAGE_FILE=/run/trust-ci-tmp/.coverage', argv)
        self.assertIn('RUFF_CACHE_DIR=/run/trust-ci-tmp/ruff-cache', argv)
        self.assertIn('GIT_CONFIG_COUNT=1', argv)
        self.assertIn('GIT_CONFIG_KEY_0=safe.directory', argv)
        self.assertIn('GIT_CONFIG_VALUE_0=/workspace', argv)
        self.assertIn('TMPDIR=/run/trust-ci-tmp', argv)
        self.assertIn('/var/lib/adaptive-trust-ci/workspaces/job-1:/workspace:ro', joined)
        self.assertIn('/var/lib/adaptive-trust-ci/workspaces/job-1/.git:/workspace/.git:ro', joined)
        self.assertIn('/etc/adaptive-trust-ci/holdout:/holdout:ro', joined)
        self.assertNotIn(str(workspace), joined)
        self.assertNotIn('GITHUB_TOKEN', joined)
        self.assertNotIn('TRUST_CI_GITHUB', joined)

    def test_sandbox_exposes_workspace_as_python_package_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / 'workspace'
            (workspace / '.git').mkdir(parents=True)
            policy = Policy.from_dict(policy_data())
            argv = ContainerExecutor(policy.sandbox).build_argv(
                workspace=workspace,
                workspace_host_path=Path('/var/lib/adaptive-trust-ci/workspaces/job-1'),
                command=('python3', '-m', 'unittest', 'discover', '-s', 'tests'),
                env={},
                container_name='trust-ci-test',
            )
        self.assertIn('PYTHONPATH=/workspace', argv)

    def test_optional_vulnerability_mirror_is_mounted_read_only_and_keeps_old_digests(self) -> None:
        plain = Policy.from_dict(policy_data())
        self.assertNotIn('vulnerability_db_host_path', plain.sandbox.to_dict())
        data = policy_data()
        data['sandbox'] = {**data['sandbox'], 'vulnerability_db_host_path': '/var/lib/adaptive-trust-ci/osv'}
        mirrored = Policy.from_dict(data)
        self.assertNotEqual(mirrored.digest, plain.digest)
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / 'workspace'
            (workspace / '.git').mkdir(parents=True)
            argv = ContainerExecutor(mirrored.sandbox).build_argv(
                workspace=workspace,
                workspace_host_path=Path('/var/lib/adaptive-trust-ci/workspaces/job-1'),
                command=('python3', 'scripts/getzilla_vulns.py'),
                env={},
                container_name='trust-ci-test',
            )
            plain_argv = ContainerExecutor(plain.sandbox).build_argv(
                workspace=workspace,
                workspace_host_path=Path('/var/lib/adaptive-trust-ci/workspaces/job-1'),
                command=('python3', 'scripts/getzilla_vulns.py'),
                env={},
                container_name='trust-ci-test',
            )
        self.assertIn('/var/lib/adaptive-trust-ci/osv:/vulndb:ro', ' '.join(argv))
        self.assertIn('GETZILLA_OSV_DB=/vulndb', argv)
        self.assertIn('--network', argv)
        self.assertNotIn('/vulndb', ' '.join(plain_argv))
        for bad in ('relative/osv', '/var/../etc', '/srv/osv:rw', ' /srv/osv'):
            data['sandbox'] = {**data['sandbox'], 'vulnerability_db_host_path': bad}
            with self.subTest(path=bad), self.assertRaises(Exception):
                Policy.from_dict(data)

    def test_sandbox_rejects_relative_daemon_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / 'workspace'
            (workspace / '.git').mkdir(parents=True)
            policy = Policy.from_dict(policy_data())
            with self.assertRaisesRegex(ValueError, 'workspace_host_path'):
                ContainerExecutor(policy.sandbox).build_argv(
                    workspace=workspace,
                    workspace_host_path=Path('relative/workspace'),
                    command=('python3', '--version'),
                    env={},
                    container_name='trust-ci-test',
                )

    def test_postgres_schema_has_durable_lease_and_replay_constraints(self) -> None:
        sql = (ROOT / 'trust-ci/sql/001_schema.sql').read_text(encoding='utf-8')
        self.assertIn('FOR UPDATE SKIP LOCKED', sql)
        self.assertIn('idempotency_key char(64) NOT NULL UNIQUE', sql)
        self.assertIn('nonce text NOT NULL UNIQUE', sql)
        self.assertIn('lease_expires_at', sql)
        self.assertIn('attempts-exhausted-after-worker-loss', sql)

    def test_packaged_migrations_match_deployment_migrations(self) -> None:
        deployment = ROOT / 'trust-ci/sql'
        packaged = ROOT / 'trust-ci/src/adaptive_trust_ci/resources'
        deployment_files = sorted(path.name for path in deployment.glob('[0-9][0-9][0-9]_*.sql'))
        packaged_files = sorted(path.name for path in packaged.glob('[0-9][0-9][0-9]_*.sql'))
        self.assertEqual(deployment_files, packaged_files)
        self.assertGreaterEqual(len(deployment_files), 2)
        for name in deployment_files:
            self.assertEqual((deployment / name).read_bytes(), (packaged / name).read_bytes(), name)

    def test_production_compose_uses_prebuilt_images_and_isolated_dind(self) -> None:
        compose = (ROOT / 'trust-ci/compose.yaml').read_text(encoding='utf-8')
        self.assertNotIn('build:', compose)
        self.assertIn('TRUST_CI_POSTGRES_IMAGE:?', compose)
        self.assertIn('TRUST_CI_API_IMAGE:?', compose)
        self.assertIn('TRUST_CI_WORKER_IMAGE:?', compose)
        self.assertIn('TRUST_CI_DIND_IMAGE:?', compose)
        self.assertIn('  docker-engine:', compose)
        docker_engine = compose.split('  docker-engine:', 1)[1].split('  worker:', 1)[0]
        worker = compose.split('  worker:', 1)[1]
        before_worker = compose.split('  worker:', 1)[0]
        self.assertNotIn('/var/run/docker.sock', compose)
        self.assertIn('privileged: true', docker_engine)
        self.assertIn('trust-ci-docker-data:/home/rootless/.local/share/docker', docker_engine)
        self.assertIn('DOCKER_HOST: tcp://docker-engine:2375', worker)
        self.assertIn('github-app-private-key.pem:/run/secrets', worker)
        self.assertIn('/var/lib/adaptive-trust-ci/workspaces', docker_engine)
        self.assertIn('/etc/adaptive-trust-ci/holdout:ro', docker_engine)
        self.assertNotIn('github-app-private-key.pem:/run/secrets', before_worker)

    def test_build_override_requires_digest_pinned_python_base(self) -> None:
        override = (ROOT / 'trust-ci/compose.build.yaml').read_text(encoding='utf-8')
        self.assertIn('PYTHON_BASE_IMAGE', override)
        self.assertIn('immutable Python base image', override)
        for name in ('Dockerfile.api', 'Dockerfile.worker', 'runner.Dockerfile', 'Dockerfile.test'):
            text = (ROOT / 'trust-ci' / name).read_text(encoding='utf-8')
            self.assertTrue(text.startswith('ARG PYTHON_BASE_IMAGE\nFROM ${PYTHON_BASE_IMAGE}'), name)

    def test_runner_tools_and_build_backend_are_exactly_pinned(self) -> None:
        runner = (ROOT / 'trust-ci/runner.Dockerfile').read_text(encoding='utf-8')
        profile = (ROOT / 'trust-ci/requirements-runner.txt').read_text(encoding='utf-8')
        self.assertIn('--require-hashes', runner)
        self.assertIn('-r requirements-runner.txt', runner)
        self.assertIn('--no-deps --no-compile --no-build-isolation .', runner)
        for pin in ('coverage==7.15.4', 'pytest==9.1.1', 'pytest-xdist==3.8.0',
                    'pytest-cov==7.1.0', 'ruff==0.16.3', 'bandit==1.9.4', 'tomli==2.5.0'):
            self.assertIn(pin, profile)
        self.assertIn('ARG OPENGREP_VERSION=1.30.1', runner)
        self.assertRegex(runner, r'ARG OPENGREP_SHA256=[0-9a-f]{64}\n')
        self.assertIn('sha256sum -c -', runner)
        pyproject = (ROOT / 'trust-ci/pyproject.toml').read_text(encoding='utf-8')
        self.assertIn('setuptools==84.1.0', pyproject)
        self.assertNotIn('setuptools>=', pyproject)

    def test_example_catalog_profiles_have_bound_holdouts(self) -> None:
        import json

        raw = json.loads((ROOT / 'trust-ci/config/policy.example.json').read_text(encoding='utf-8'))
        catalog = PolicyCatalog.from_dict(raw)
        self.assertEqual(catalog.profile_count, 3)
        paths = {profile.holdout.host_path for profile in catalog.profiles}
        self.assertEqual(len(paths), 3)
        for profile in catalog.profiles:
            self.assertTrue(profile.holdout.path.is_absolute())
            self.assertTrue(profile.holdout.host_path.is_absolute())
            self.assertRegex(profile.holdout.digest, r'^[0-9a-f]{64}$')
        adaptive = catalog.resolve_repository('Dimkox/Getzilla')
        self.assertEqual(adaptive.holdout.digest, bundle_digest(ROOT / 'trust-ci/holdout.example'))
        consumer = catalog.resolve_repository('Dimkox/any-new-repository')
        self.assertEqual(consumer.owner_scope, 'Dimkox')
        self.assertEqual(consumer.holdout.digest, bundle_digest(ROOT / 'trust-ci/holdout.consumer.example'))

    def test_branch_protection_is_app_bound_and_actions_independent(self) -> None:
        payload = branch_protection_payload('adaptive-trust-ci/verified', app_id=12345)
        self.assertEqual(
            payload['required_status_checks']['checks'],
            [{'context': 'adaptive-trust-ci/verified', 'app_id': 12345}],
        )
        self.assertNotIn('actions', str(payload).lower())

    def test_backup_timer_and_restore_drill_are_explicit(self) -> None:
        service = (ROOT / 'trust-ci/systemd/adaptive-trust-ci-backup.service').read_text(encoding='utf-8')
        timer = (ROOT / 'trust-ci/systemd/adaptive-trust-ci-backup.timer').read_text(encoding='utf-8')
        self.assertIn('backup-create', service)
        self.assertIn('TRUST_CI_BACKUP_DIR', service)
        self.assertIn('Persistent=true', timer)
        self.assertIn('OnCalendar=', timer)
        script = (ROOT / 'trust-ci/scripts/restore-drill.sh').read_text(encoding='utf-8')
        self.assertIn('--confirm-disposable', script)
        self.assertIn('backup-verify', script)

    def test_postgres_integration_runner_cleans_up_after_itself(self) -> None:
        script = (ROOT / 'trust-ci/scripts/postgres-integration.sh').read_text(encoding='utf-8')
        self.assertIn('exec python3 "$root/scripts/getzilla_live.py"', script)
        self.assertIn('--cell trust-ci', script)
        for primary, cleanup in ((None, None), (RuntimeError('suite failed'), None),
                                 (RuntimeError('suite failed'), OSError('cleanup failed')),
                                 (None, OSError('cleanup failed'))):
            with self.subTest(primary=primary, cleanup=cleanup), self._trust_ci_harness(
                    primary=primary, cleanup_error=cleanup) as (live, state, output):
                if primary is not None or cleanup is not None:
                    with self.assertRaises(type(primary or cleanup)) as raised:
                        live._trust_ci(ROOT, output, state.binding)
                    self.assertIs(raised.exception, primary or cleanup)
                else:
                    live._trust_ci(ROOT, output, state.binding)
                self.assertEqual(state.cleanup_calls, 1)
                if primary is not None:
                    self.assertFalse((output / 'trust-ci-restart.json').exists())
                    self.assertFalse(any(command[:2] == ['docker', 'restart'] for command in state.commands))

    def test_postgres_restart_drill_uses_named_volume_and_container_restart(self) -> None:
        script = (ROOT / 'trust-ci/scripts/postgres-restart-drill.sh').read_text(encoding='utf-8')
        self.assertIn('--cell trust-ci', script)
        with self._trust_ci_harness() as (live, state, output):
            live._trust_ci(ROOT, output, state.binding)
            postgres = state.containers['db']
            self.assertEqual(postgres['volume'], state.volumes['data'])
            self.assertEqual(postgres['network'], state.network)
            restart = [command for command in state.commands if command[:2] == ['docker', 'restart']]
            self.assertEqual(restart, [['docker', 'restart', 'b' * 64]])
            commands = [command[-1] for command in state.commands]
            self.assertLess(commands.index('seed'), commands.index('b' * 64))
            self.assertLess(commands.index('b' * 64), commands.index('verify'))
            report = json.loads((output / 'trust-ci-restart.json').read_text(encoding='utf-8'))
            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['restarts'][0]['cluster'], '123456789')
            self.assertNotEqual(report['restarts'][0]['before'], report['restarts'][0]['after'])
            self.assertEqual(state.image_proofs,
                [(ROOT, state.pins[key]) for key in ('postgres', 'python', 'python')])

    def test_postgres_restart_refuses_changed_cluster_job_or_unchanged_postmaster(self) -> None:
        for drift in ('cluster', 'job', 'postmaster'):
            with self.subTest(drift=drift), self._trust_ci_harness(drift=drift) as (live, state, output):
                with self.assertRaises((RuntimeError, ValueError)):
                    live._trust_ci(ROOT, output, state.binding)
                self.assertEqual(state.cleanup_calls, 1)
                self.assertFalse((output / 'trust-ci-restart.json').exists())

    def test_trust_image_configuration_mismatch_refuses_before_suite_or_restart(self) -> None:
        for key in ('postgres', 'python'):
            with self.subTest(image=key), self._trust_ci_harness(image_drift=key) as (live, state, output):
                with self.assertRaisesRegex(ValueError, 'Runtime image store identity'):
                    live._trust_ci(ROOT, output, state.binding)
                self.assertEqual(state.cleanup_calls, 1)
                self.assertFalse((output / 'trust-ci-suite.json').exists())
                self.assertFalse((output / 'trust-ci-restart.json').exists())
                self.assertFalse(any('tests/run_postgres_suite.py' in command for command in state.commands))
                self.assertFalse(any(command[:2] == ['docker', 'restart'] for command in state.commands))

    @contextmanager
    def _trust_ci_harness(self, *, primary=None, cleanup_error=None, drift=None, image_drift=None):
        # Closed current-protocol orchestration fixture. No real input, DB,
        # allocation, discovery or execution qualification is asserted.
        from getzilla import live_acceptance as live
        from getzilla import live_contracts
        from getzilla import disposable_resources as resources
        binding = dict(head='a'*40, tree='b'*40, run_id='local', attempt='1', cell='trust-ci',
                       namespace='gz-test', nonce='c'*32, producer_sha256='d'*64)
        expected = ['test_postgres_integration.Owned.test_case']
        inventory = {'trust-ci/tests/test_postgres_integration.py': 'e'*64}
        pins = live.image_pins(ROOT)
        state = SimpleNamespace(commands=[], volumes={}, containers={}, cleanup_calls=0, pins=pins, image_proofs=[],
            postmaster_reads=0, network={'identity': {'Id': 'd'*64}}, binding=binding)
        with tempfile.TemporaryDirectory(dir=ROOT / '.getzilla/runtime') as raw:
            output = Path(raw)
            def image_proof(root, pin):
                self.assertEqual(root, ROOT)
                self.assertIn(pin, (pins['postgres'], pins['python']))
                state.image_proofs.append((root, dict(pin)))
                inspection = {'Id': pin['image_id'], 'RepoDigests': [pin['reference']],
                              'Os': 'linux', 'Architecture': 'amd64'}
                if image_drift is not None and pin == pins[image_drift]:
                    inspection['Id'] = 'sha256:' + '0'*64
                # Retain actual saved manifest/configuration/platform validation.
                return resources.runtime_image_id(root, pin, inspection=inspection)
            def volume(suffix):
                item = {'kind':'volume', 'name':'gz-test-'+suffix}
                state.volumes[suffix] = item
                return item
            def container(suffix, image, **options):
                state.containers[suffix] = options
                key = 'postgres' if suffix == 'db' else 'python'
                self.assertEqual(image, pins[key]['reference'])
                return {'id': {'provision':'a','db':'b','tests':'c'}[suffix]*64,
                        'name':'gz-test-'+suffix, 'image_id':pins[key]['image_id']}
            def cleanup():
                state.cleanup_calls += 1
                if cleanup_error is not None:
                    raise cleanup_error
                owner.cleanup_status = 'removed'
                owner.manifest.write_text('{}')
            def command(argv, **options):
                state.commands.append(argv)
                if argv[:3] == ['docker','container','inspect']:
                    return json.dumps({'Running':False, 'ExitCode':0})
                if 'pg_isready' in argv[-1]:
                    return ''
                if 'tests/run_postgres_suite.py' in argv:
                    if primary is not None:
                        raise primary
                    return json.dumps({'schema':'getzilla-live-suite-v1', 'binding':binding, 'status':'pass',
                        'expected_ids':expected, 'collected_ids':expected, 'required_ids':expected,
                        'started':expected, 'executed':expected, 'missing_required':[], 'inapplicable_ids':[],
                        'tests_run':1, 'failures':0, 'errors':0, 'loader_errors':0, 'problems':[],
                        'requirements_complete':True, 'source_stable':True, 'allowed_skips':{},
                        'skipped':[], 'applicability':None, 'source_inventory':inventory})
                if 'psql' in argv:
                    state.postmaster_reads += 1
                    after = state.postmaster_reads > 1
                    clock = '2026-11-01T00:00:01+00:00' if after and drift != 'postmaster' else '2026-11-01T00:00:00+00:00'
                    cluster = '987654321' if after and drift == 'cluster' else '123456789'
                    return clock+'|'+cluster
                if argv[-1] in ('seed','verify'):
                    return 'changed' if argv[-1]=='verify' and drift=='job' else 'durable-job'
                if argv[:2] == ['docker','restart']:
                    return ''
                raise AssertionError('Unexpected owned command')
            owner = SimpleNamespace(volume=volume, network=lambda suffix:state.network, container=container,
                cleanup=cleanup, manifest=output/'trust-ci-resources.json', namespace='gz-test',
                nonce='f'*32, resources=[], cleanup_status='allocated')
            with patch.object(live, '_require_trust_producer'), \
                 patch.dict(os.environ, {'GETZILLA_LIVE_WHEELHOUSE':raw}), \
                 patch.object(live_contracts, 'trust_source_contract', return_value=(inventory,expected)), \
                 patch.object(live, 'OwnedDocker', return_value=owner), \
                 patch.object(live, 'owned_postgres_endpoint', return_value=('172.28.0.2',5432)), \
                 patch.object(live, 'runtime_image_id', side_effect=image_proof), \
                 patch.object(resources, '_docker', side_effect=AssertionError('unmocked Docker forbidden')), \
                 patch('subprocess.Popen', side_effect=AssertionError('unmocked child forbidden')), \
                 patch('socket.socket', side_effect=AssertionError('unmocked network forbidden')), \
                 patch.object(live, '_run', side_effect=command):
                yield live, state, output

    def test_repository_workflows_are_hardened(self) -> None:
        workflows = ROOT / '.github' / 'workflows'
        self.assertEqual(sorted(path.name for path in workflows.iterdir()), ['getzilla-macos.yml', 'getzilla-public-producer.yml', 'getzilla.yml', 'windows-full-suite.yml'])
        for name in ('getzilla-macos.yml', 'getzilla-public-producer.yml', 'getzilla.yml', 'windows-full-suite.yml'):
            source = (workflows / name).read_text(encoding='utf-8')
            self.assertIn('permissions:\n  contents: read', source)
            self.assertNotIn('secrets.', source)
            self.assertNotIn('pull_request_target', source)
        self.assertNotIn('workflow_dispatch', (workflows / 'getzilla.yml').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
