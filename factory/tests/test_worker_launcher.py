from datetime import datetime, timezone
from pathlib import Path
import unittest
from unittest.mock import Mock

from getzilla_factory.models import Actor, ExecutionGrant, ExecutionStage, RunRole
from getzilla_factory.recovery import ExecutionRecovery
from getzilla_factory.store import FenceError
from getzilla_factory.worker import (
    WORKER_SCOPES,
    FactoryWorker,
    WorkerCompositionError,
    WorkerProcess,
    compose_worker,
    compose_worker_from_environment,
)
from getzilla_factory.workspace import FakeGitBroker, FakeWorkspaceBroker

from factory.tests.test_execution_service import GRANT, selection

NOW = datetime(2026, 9, 2, tzinfo=timezone.utc)
REPOSITORY = "owner/repository"
WORKER = Actor("worker-01", "worker", frozenset(WORKER_SCOPES), frozenset({REPOSITORY}))
RECOVERY = Actor("reconcile-01", "operator", frozenset({"factory:reconcile"}), frozenset({"*"}))
EXECUTION = ExecutionGrant(GRANT, "a" * 64, "b" * 64, "workspace", "provider", ExecutionStage.PREPARED)


class Broker:
    """A broker that is not one of the fakes of the package."""

    def attest_artifact(self, request):
        raise AssertionError("the composition does not attest")

    def snapshot(self, request, *, timeout_seconds):
        raise AssertionError("the composition does not snapshot")


class Releaser:
    def __init__(self):
        self.released = []

    def release(self, handle, *, timeout_seconds):
        self.released.append(handle)


class Service:
    """The attributes of a FactoryService that the composition reads."""

    execution_registry = Mock(resolve=Mock())
    artifact_broker = Broker()
    snapshot_broker = Broker()
    store = object()

    def __init__(self, **changes):
        for name, value in changes.items():
            setattr(self, name, value)


def compose(service=None, **changes):
    parts = dict(actor=WORKER, repository=REPOSITORY, recovery_actor=RECOVERY,
                 workspace_releaser=Releaser(), dispatch=lambda *arguments: None, selection=selection())
    parts.update(changes)
    return compose_worker(service or Service(), **parts)


class ComposeWorkerTests(unittest.TestCase):
    def test_composes_the_worker_the_recovery_and_the_dispatch(self):
        service, dispatch, releaser = Service(), Mock(), Releaser()
        process = compose(service, dispatch=dispatch, workspace_releaser=releaser, lease_seconds=120,
                          role=RunRole.READER, idle_seconds=2, max_steps=5, clock=lambda: NOW)
        self.assertIsInstance(process, WorkerProcess)
        self.assertIsInstance(process.worker, FactoryWorker)
        self.assertIsInstance(process.recovery, ExecutionRecovery)
        self.assertIs(process.worker.service, service)
        self.assertIs(process.dispatch, dispatch)
        self.assertIs(process.recovery.store, service.store)
        self.assertEqual((process.worker.actor, process.worker.repository, process.worker.role),
                         (WORKER, REPOSITORY, RunRole.READER))
        self.assertEqual((process.worker.lease_seconds, process.worker.idle_delay.total_seconds(),
                          process.worker.max_steps, process.worker.clock()), (120, 2, 5, NOW))
        self.assertIsNone(process.cursor)

    def test_service_without_execution_or_with_a_fake_broker_is_refused(self):
        for registry in (None, object()):
            with self.subTest(registry=registry), self.assertRaisesRegex(WorkerCompositionError, "^execution_disabled$"):
                compose(Service(execution_registry=registry))
        for name in ("artifact_broker", "snapshot_broker"):
            for broker in (None, object()):
                with self.subTest(name=name, broker=broker), self.assertRaisesRegex(
                    WorkerCompositionError, "^execution_broker_required$"
                ):
                    compose(Service(**{name: broker}))
        for broker in (FakeGitBroker(FakeWorkspaceBroker()), FakeWorkspaceBroker()):
            for name in ("artifact_broker", "snapshot_broker"):
                with self.subTest(broker=type(broker).__name__, attribute=name):
                    with self.assertRaisesRegex(WorkerCompositionError, "^fake_broker_forbidden$"):
                        compose(Service(**{name: broker}))

    def test_worker_actor_needs_every_scope_and_the_exact_repository(self):
        for scope in sorted(WORKER_SCOPES):
            actor = Actor("worker-01", "worker", WORKER_SCOPES - {scope}, frozenset({REPOSITORY}))
            with self.subTest(missing=scope), self.assertRaisesRegex(WorkerCompositionError, "^worker_scopes_required$"):
                compose(actor=actor)
        for repositories in (frozenset({"*"}), frozenset({REPOSITORY, "*"}), frozenset({"other/repository"})):
            with self.subTest(repositories=repositories), self.assertRaisesRegex(
                    WorkerCompositionError, "^worker_repository_required$"):
                compose(actor=Actor("worker-01", "worker", WORKER_SCOPES, repositories))
        with self.assertRaisesRegex(WorkerCompositionError, "^worker_repository_required$"):
            compose(repository="other/repository")
        with self.assertRaisesRegex(WorkerCompositionError, "^worker_scopes_required$"):
            compose(actor="worker-01")
        with self.assertRaisesRegex(WorkerCompositionError, "^worker_scopes_required$"):
            compose(actor=Actor("operator-01", "operator", WORKER_SCOPES, frozenset({REPOSITORY})))

    def test_unusable_parts_are_refused_before_any_cycle(self):
        for lease_seconds in (0, -1, 29, 301, 86_401, True, 1.5, "300"):
            with self.subTest(lease_seconds=lease_seconds), self.assertRaisesRegex(
                    WorkerCompositionError, "^lease_seconds_invalid$"):
                compose(lease_seconds=lease_seconds)
        with self.assertRaisesRegex(WorkerCompositionError, "^dispatch_required$"):
            compose(dispatch=None)
        with self.assertRaisesRegex(WorkerCompositionError, "^workspace_releaser_required$"):
            compose(workspace_releaser=object())
        for actor in (Actor("reconcile-01", "worker", frozenset({"factory:reconcile"}), frozenset({"*"})),
                      Actor("reconcile-01", "operator", frozenset(), frozenset({"*"})),
                      Actor("reconcile-01", "operator", frozenset({"factory:reconcile"}), frozenset({REPOSITORY}))):
            with self.subTest(actor=actor), self.assertRaisesRegex(WorkerCompositionError, "^recovery_actor_required$"):
                compose(recovery_actor=actor)
        with self.assertRaises(ValueError):
            compose(max_steps=0)

    def test_dispatch_renews_the_lease_once_and_hands_off_the_packet(self):
        service = Service(store=Mock())
        service.heartbeat = Mock(return_value=GRANT)
        dispatch = Mock()
        process = compose(service, dispatch=dispatch, clock=lambda: NOW)
        packet = Mock()
        self.assertTrue(process._dispatch(EXECUTION, packet))
        service.heartbeat.assert_called_once_with(GRANT, actor=WORKER, now=NOW)
        (grant, handed, renew, stop), _ = dispatch.call_args
        self.assertIsNone(stop)
        self.assertIs(handed, packet)
        self.assertEqual(grant.lease, GRANT)
        self.assertIs(renew(), GRANT)
        self.assertEqual(service.heartbeat.call_count, 2)

    def test_lost_fence_before_the_handoff_is_reported_and_nothing_is_dispatched(self):
        service = Service(store=Mock())
        service.heartbeat = Mock(side_effect=FenceError("lease-lost"))
        dispatch = Mock()
        process = compose(service, dispatch=dispatch, clock=lambda: NOW)
        self.assertFalse(process._dispatch(EXECUTION, Mock()))
        dispatch.assert_not_called()




# --- Settings driven composition ---------------------------------------------------------------


class ComposeWorkerFromEnvironmentTests(unittest.TestCase):
    def setUp(self):
        from dataclasses import replace

        from getzilla_factory.settings import FactorySettings

        base = FactorySettings(
            database_url="postgresql://factory_runtime@localhost/factory",
            socket_path=Path("/run/getzilla-factory/control.sock"),
            actors_file=Path("/etc/getzilla/factory-actors.json"),
            artifact_attestor_database_url="postgresql://factory_artifact_attestor@localhost/factory",
            execution_enabled=True,
            worker_id="worker-01",
            worker_repository=REPOSITORY,
            worker_recovery_actor_id="reconcile-01",
        )
        self.actors = {"worker-01": WORKER, "reconcile-01": RECOVERY}
        self.changes = {}

        def compose(**changes):
            settings = replace(base, **changes) if changes else base
            return compose_worker_from_environment(
                settings, Service(), actors=self.actors, dispatch=lambda *arguments: None,
                workspace_releaser=Releaser(), selection=selection())

        self.compose = compose

    def test_composes_the_named_worker_and_recovery_actor_from_the_settings(self):
        process = self.compose(
            worker_id="worker-01", worker_repository=REPOSITORY, worker_recovery_actor_id="reconcile-01",
            worker_lease_seconds=90, worker_idle_seconds=0.5, worker_max_steps=7)
        self.assertIsInstance(process, WorkerProcess)
        self.assertEqual((process.worker.actor, process.worker.repository),
                         (WORKER, REPOSITORY))
        self.assertEqual(process.recovery.actor, RECOVERY)
        self.assertEqual((process.worker.lease_seconds, process.worker.max_steps),
                         (90, 7))
        self.assertEqual(process.worker.idle_delay.total_seconds(), 0.5)

    def test_a_name_that_the_actor_file_does_not_hold_is_refused(self):
        for changes in ({"worker_id": "admin"}, {"worker_recovery_actor_id": "worker-01x"},
                        {"worker_id": ""}):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    WorkerCompositionError, "^worker_actor_unknown$|^worker_settings_invalid$"):
                self.compose(**changes)
        with self.assertRaisesRegex(WorkerCompositionError, "^worker_actor_unknown$"):
            compose_worker_from_environment(
                _settings(), Service(), actors=None,
                dispatch=None, workspace_releaser=None, selection=None)

    def test_actor_registry_key_must_match_the_selected_actor_id(self):
        for key, actor in (("worker-01", Actor("other-worker", "worker", WORKER_SCOPES, WORKER.repositories)),
                           ("reconcile-01", Actor("other-operator", "operator", RECOVERY.scopes, RECOVERY.repositories))):
            with self.subTest(key=key), self.assertRaisesRegex(WorkerCompositionError, "^worker_actor_unknown$"):
                compose_worker_from_environment(
                    _settings(), Service(), actors={**self.actors, key: actor},
                    dispatch=lambda *arguments: None, workspace_releaser=Releaser(), selection=selection()
                )

    def test_invalid_settings_are_refused_before_composition(self):
        for changes in ({"worker_lease_seconds": 29}, {"worker_lease_seconds": 301}, {"worker_idle_seconds": 0}, {"worker_max_steps": 0},
                        {"worker_repository": ""}, {"worker_id": "bad id"}, {"worker_repository": "*"},
                        {"worker_idle_seconds": True}):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    WorkerCompositionError, "^worker_settings_invalid$"):
                self.compose(**changes)

    def test_composition_refusals_still_apply(self):
        with self.assertRaisesRegex(WorkerCompositionError, "^execution_disabled$"):
            self.compose(execution_enabled=False)
        with self.assertRaisesRegex(WorkerCompositionError, "^fake_broker_forbidden$"):
            compose_worker_from_environment(
                _settings(), Service(snapshot_broker=FakeWorkspaceBroker()), actors=self.actors,
                dispatch=lambda *arguments: None, workspace_releaser=Releaser(), selection=selection())

    def test_environment_is_read_into_the_settings(self):
        import os
        from unittest.mock import patch

        from getzilla_factory.settings import FactorySettings, SettingsError

        environment = {
            "FACTORY_DATABASE_URL": "postgresql://factory_runtime@localhost/factory",
            "FACTORY_ACTORS_FILE": "/etc/getzilla/factory-actors.json",
            "FACTORY_WORKER_ID": "worker-01",
            "FACTORY_WORKER_REPOSITORY": REPOSITORY,
            "FACTORY_WORKER_RECOVERY_ACTOR": "reconcile-01",
            "FACTORY_WORKER_LEASE_SECONDS": "120",
            "FACTORY_WORKER_IDLE_SECONDS": "0.25",
            "FACTORY_WORKER_MAX_STEPS": "5",
        }
        with patch.dict(os.environ, environment, clear=True):
            settings = FactorySettings.from_environment()
            self.assertEqual(
                (settings.worker_id, settings.worker_repository, settings.worker_recovery_actor_id,
                 settings.worker_lease_seconds, settings.worker_idle_seconds, settings.worker_max_steps),
                ("worker-01", REPOSITORY, "reconcile-01", 120, 0.25, 5))
            for name, value in (("FACTORY_WORKER_LEASE_SECONDS", "0"), ("FACTORY_WORKER_MAX_STEPS", "x"),
                                ("FACTORY_WORKER_IDLE_SECONDS", "0"), ("FACTORY_WORKER_ID", "bad id")):
                with self.subTest(name=name, value=value), self.assertRaises(SettingsError):
                    with patch.dict(os.environ, {name: value}):
                        FactorySettings.from_environment()

    def test_isolation_request_fails_closed_when_bubblewrap_is_unavailable(self):
        import sys
        from unittest.mock import patch

        if sys.platform != 'linux':
            self.skipTest('the regular worker runs on Linux')
        from getzilla_factory.launcher import LauncherError, configured_writer_confine

        self.assertIsNone(configured_writer_confine(''))
        with self.assertRaisesRegex(LauncherError, '^worker_isolation_invalid$'):
            configured_writer_confine('another-mode')
        with patch('getzilla_factory.launcher.BubblewrapConfine', side_effect=ValueError('unavailable')):
            with self.assertRaisesRegex(LauncherError, '^worker_isolation_unavailable$'):
                configured_writer_confine('bubblewrap')


def _settings():
    from getzilla_factory.settings import FactorySettings

    return FactorySettings(
        database_url="postgresql://factory_runtime@localhost/factory",
        socket_path=Path("/run/getzilla-factory/control.sock"),
        actors_file=Path("/etc/getzilla/factory-actors.json"),
        artifact_attestor_database_url="postgresql://factory_artifact_attestor@localhost/factory",
        execution_enabled=True,
        worker_id="worker-01",
        worker_repository=REPOSITORY,
        worker_recovery_actor_id="reconcile-01",
    )


if __name__ == "__main__":
    unittest.main()
