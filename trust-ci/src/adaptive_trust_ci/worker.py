from __future__ import annotations

import signal
import threading
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import Callable

from .github import GitHubClient
from .github_app import GitHubAppAuth
from .m0_observation import build_worker_recorder
from .models import utc_now
from .operator_policy_file import OperatorPolicyFile
from .policy import Policy, PolicyCatalog, PolicyError, live_repository, read_operator_catalog
from .runner import JobRunner
from .settings import SettingsError, WorkerSettings
from .signing import Signer
from .store import PostgresStore, Store


@dataclass
class Worker:
    settings: WorkerSettings
    store: Store
    catalog: PolicyCatalog
    runner_factory: Callable[[Policy, str], JobRunner]
    stop_event: threading.Event
    _binding: tuple[OperatorPolicyFile, str] | None = field(default=None, init=False, repr=False)
    _lifetime: ExitStack = field(default_factory=ExitStack, init=False, repr=False)

    @classmethod
    def build_public(cls, config_path):
        from .public_runtime import PublicWorker
        return PublicWorker.load(config_path)

    @classmethod
    def build(cls, settings: WorkerSettings) -> 'Worker':
        catalog = PolicyCatalog.load(settings.common.policy_path)
        repository = live_repository(catalog)
        if repository is None:
            return cls._build(settings, catalog)
        path = settings.common.policy_path
        if path.parent.is_relative_to(settings.workspace_root.resolve()):
            raise SettingsError('operator policy directory must be outside the workspace')
        with ExitStack() as pending:
            source = pending.enter_context(OperatorPolicyFile.open(path))
            catalog = cls._read_live(settings, source, repository)
            worker = cls._build(settings, catalog)
            worker._binding = (source, repository)
            worker._lifetime = pending.pop_all()
            return worker

    @classmethod
    def _build(cls, settings: WorkerSettings, catalog: PolicyCatalog) -> 'Worker':
        cls._validate_catalog_paths(settings, catalog)
        for policy in catalog.profiles:
            if policy.sandbox.image != settings.runner_image:
                raise SettingsError(
                    'TRUST_CI_RUNNER_IMAGE must exactly match policy.sandbox.image: '
                    f'env={settings.runner_image} policy={policy.sandbox.image}'
                )
        store = PostgresStore(settings.common.database_url)
        signer = Signer.from_private_file(settings.ci_signing_key_path)
        m0_recorder = build_worker_recorder(settings) if settings.m0_database_url else None
        github_auth = GitHubAppAuth(
            app_id=settings.github_app_id,
            installation_id=settings.github_installation_id,
            private_key_path=settings.github_app_private_key_path,
        )
        def runner_factory(policy: Policy, repository: str) -> JobRunner:
            # Every job gets a token for its own repository's installation, so a
            # public App installed on many accounts publishes to the right one.
            def token() -> str:
                return github_auth.token_for(repository)

            return JobRunner(
                store=store,
                policy=policy,
                github=GitHubClient(token_provider=token),
                signer=signer,
                github_token_provider=token,
                public_base_url=settings.common.public_base_url,
                workspace_root=settings.workspace_root,
                workspace_host_root=settings.workspace_host_root,
                holdout_host_path=policy.holdout.host_path or settings.holdout_host_path,
                operator_catalog=worker._current_catalog if worker._binding is not None else None,
                m0_recorder=m0_recorder,
            )
        worker = cls(settings=settings, store=store, catalog=catalog, runner_factory=runner_factory, stop_event=threading.Event())
        return worker

    @staticmethod
    def _validate_catalog_paths(settings: WorkerSettings, catalog: PolicyCatalog) -> None:
        if catalog.mode == 'legacy':
            return
        local_root = settings.holdout_path.resolve()
        host_root = settings.holdout_host_path.resolve()
        for policy in catalog.profiles:
            local = policy.holdout.path
            host = policy.holdout.host_path
            if host is None:
                raise SettingsError('catalog profile holdout.host_path is required')
            if any(part == '..' for part in local.parts + host.parts):
                raise SettingsError('catalog holdout paths must not contain parent traversal')
            local_resolved = local.resolve()
            host_resolved = host.resolve()
            try:
                local_suffix = local_resolved.relative_to(local_root)
                host_suffix = host_resolved.relative_to(host_root)
            except ValueError as exc:
                raise SettingsError('catalog holdout paths must be strict descendants of trusted roots') from exc
            if not local_suffix.parts or not host_suffix.parts or local_suffix != host_suffix:
                raise SettingsError('catalog holdout local and host path suffixes must match')


    @staticmethod
    def _read_live(settings: WorkerSettings, source: OperatorPolicyFile, repository: str) -> PolicyCatalog:
        try:
            catalog = read_operator_catalog(source, repository)
            policy = catalog.profiles[0]
            local = policy.holdout.path
            host = policy.holdout.host_path or settings.holdout_host_path
            if '..' in local.parts or '..' in host.parts:
                raise PolicyError('holdout path contains parent traversal')
            resolved = local.resolve()
            if (resolved != settings.holdout_path or resolved.is_relative_to(settings.workspace_root)
                    or host != settings.holdout_host_path or policy.sandbox.image != settings.runner_image):
                raise PolicyError('operator policy does not match worker resources')
            return catalog
        except (OSError, ValueError, TypeError, OverflowError, RuntimeError) as exc:
            raise PolicyError('operator policy unavailable') from exc

    def _current_catalog(self) -> PolicyCatalog:
        if self._binding is None:
            return self.catalog
        return self._read_live(self.settings, *self._binding)

    def close(self) -> None:
        self._lifetime.close()

    def run(self, *, once: bool = False) -> int:
        self.store.ping()
        while not self.stop_event.is_set():
            if self.settings.common.stopped:
                if once:
                    return 0
                self.stop_event.wait(self.settings.poll_interval_seconds)
                continue
            job = self.store.claim(
                self.settings.worker_id,
                self._current_catalog().lease_seconds,
                now=utc_now(),
            )
            if job is None:
                if once:
                    return 0
                self.stop_event.wait(self.settings.poll_interval_seconds)
                continue
            current = None
            try:
                current = self._current_catalog()
                selected = current.resolve_bound(job.repository, job.policy_digest)
            except PolicyError:
                try:
                    self.store.finish(
                        job.job_id,
                        self.settings.worker_id,
                        'failed',
                        {
                            'expected_policy_digest': current.resolve_repository(job.repository).digest
                            if current is not None and any(p.allows_repository(job.repository) for p in current.profiles)
                            else None,
                            'job_policy_digest': job.policy_digest,
                        },
                        failure_code='policy-binding-unavailable',
                        now=utc_now(),
                    )
                except Exception:  # nosec B110: lease expiry reconciles a failed binding record
                    pass
                if once:
                    return 0
                continue
            runner = self.runner_factory(selected, job.repository)
            try:
                runner.process(job, self.settings.worker_id)
            except BaseException as exc:
                try:
                    result = self.store.retry(
                        job.job_id,
                        self.settings.worker_id,
                        str(exc),
                        now=utc_now(),
                    )
                    if result.status == 'dead':
                        runner.publish_dead_job(result, str(exc))
                except Exception:  # nosec B110
                    # Lease expiry and the PostgreSQL claim function provide reconciliation.
                    pass
            if once:
                return 0
        return 0


def install_signal_handlers(worker: Worker) -> None:
    def stop(_signum, _frame) -> None:
        worker.stop_event.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
