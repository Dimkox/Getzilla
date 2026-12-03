from dataclasses import replace
from datetime import datetime, timedelta, timezone
from threading import Event
import unittest
from unittest.mock import Mock, call

from factory.tests.test_execution_service import GRANT, WORKER, selection, trusted_registry
from getzilla_factory.models import RunRole
from getzilla_factory.service import FactoryService
from getzilla_factory.store import FenceError
from getzilla_factory.worker import FactoryWorker
from getzilla_factory.workflow import WorkflowCandidate, WorkflowRejected

from factory.tests import test_workflow_claim

NOW = datetime(2026, 9, 2, tzinfo=timezone.utc)
REPOSITORY = 'owner/repository'
SNAPSHOT = 'a' * 64


def worker(service, **kwargs):
    return FactoryWorker(
        service, actor=WORKER, repository=REPOSITORY, role=RunRole.WRITER,
        selection=selection(), lease_seconds=300, clock=lambda: NOW, **kwargs,
    )


class FactoryWorkerTests(unittest.TestCase):
    def test_graph_blocked_node_does_not_starve_independent_ready_task(self):
        fixture = test_workflow_claim.AtomicClaimTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        service = FactoryService(fixture.store, execution_registry=trusted_registry())
        self.assertEqual(service.workflow_ready(actor=WORKER)['blocked']['b'], ['dependency:a'])
        first = worker(service).step(datetime.now(timezone.utc))
        self.assertEqual(first.task_id, fixture.rows[0][0])
        second = worker(service).step(datetime.now(timezone.utc))
        self.assertEqual(second.task_id, fixture.rows[2][0])
        self.assertEqual(second.transition, 'prepared')
        self.assertTrue(second.run_id)
        self.assertEqual(fixture.cursor.lease_count, 2)
        self.assertEqual({packet.task_id for packet in fixture.store.packets.values()},
                         {first.task_id, second.task_id})

    def test_no_grant_is_idle_with_a_retry_time_and_no_unscoped_fallback(self):
        service = Mock(spec=FactoryService)
        candidate = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        service.workflow_ready.side_effect = [dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT), candidate]
        service.claim_execution.return_value = None
        result = worker(service, idle_seconds=2).step(NOW)
        self.assertEqual((result.transition, result.reason), ('idle', 'no-grant'))
        self.assertEqual(result.next_due_at, NOW + timedelta(seconds=2))
        self.assertEqual(result.task_id, GRANT.task_id)
        self.assertIsNone(result.run_id)
        service.claim_execution.assert_called_once()
        self.assertIs(service.claim_execution.call_args.kwargs['workflow_candidate'], candidate)
        self.assertEqual(service.claim_execution.call_args.kwargs['repositories'], (REPOSITORY,))

    def test_candidate_changed_between_reads_is_not_claimed(self):
        service = Mock(spec=FactoryService)
        candidate = WorkflowCandidate('a', GRANT.task_id, 'b' * 64)
        service.workflow_ready.side_effect = [dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT), candidate]
        self.assertEqual(worker(service).step(NOW).reason, 'stale-candidate')
        service.claim_execution.assert_not_called()

    def test_claim_race_is_reported_without_retrying_an_unscoped_claim(self):
        service = Mock(spec=FactoryService)
        candidate = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        service.workflow_ready.side_effect = [dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT), candidate]
        service.claim_execution.side_effect = WorkflowRejected('stale-candidate')
        result = worker(service).step(NOW)
        self.assertEqual((result.transition, result.reason), ('idle', 'stale-candidate'))
        service.claim_execution.assert_called_once()

    def test_idle_wait_can_stop_without_claiming_or_resolving_a_provider(self):
        service = Mock(spec=FactoryService)
        service.workflow_ready.return_value = dict(ready=[], blocked={'b': ['dependency:a']}, snapshot_digest=SNAPSHOT)
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.return_value = True
        result, = worker(service, idle_seconds=2).run_until_idle(stop)
        self.assertEqual(result.reason, 'dependency:a')
        self.assertEqual(result.next_due_at, NOW + timedelta(seconds=2))
        stop.wait.assert_called_once_with(2)
        service.claim_execution.assert_not_called()

    def test_same_loop_picks_successor_and_observes_new_work_after_timer(self):
        service = Mock(spec=FactoryService)
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.side_effect = [False, True]
        first = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        second = WorkflowCandidate('b', GRANT.run_id, SNAPSHOT)
        def ready(key):
            return dict(ready=[key], blocked={}, snapshot_digest=SNAPSHOT)

        idle = dict(ready=[], blocked={}, snapshot_digest=SNAPSHOT)
        service.workflow_ready.side_effect = [idle, ready('a'), first, ready('b'), second, idle]
        service.claim_execution.side_effect = [Mock(lease=GRANT), Mock(lease=replace(GRANT, task_id=second.factory_task_id))]
        results = worker(service).run_until_idle(stop)
        self.assertEqual([result.grant.lease.task_id for result in results if result.grant],
                         [first.factory_task_id, second.factory_task_id])
        result = results[-1]
        self.assertEqual(result.reason, 'no-ready-task')
        self.assertEqual([call.kwargs['workflow_candidate'] for call in service.claim_execution.call_args_list],
                         [first, second])
        self.assertEqual(stop.wait.call_count, 2)

    def test_loop_is_bounded_even_when_work_stays_ready(self):
        service = Mock(spec=FactoryService)
        candidate = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        ready = dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT)
        service.workflow_ready.side_effect = [ready, candidate] * 2
        service.claim_execution.return_value = Mock(lease=GRANT)
        results = worker(service, max_steps=2).run_until_idle(Event())
        self.assertEqual([result.transition for result in results], ['prepared', 'prepared'])
        self.assertEqual(service.claim_execution.call_count, 2)

    def test_rejects_configuration_that_cannot_provide_a_positive_wait_or_step_count(self):
        service = Mock(spec=FactoryService)
        for settings in (dict(idle_seconds=1e-10), dict(max_steps=1.5), dict(max_steps=True)):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                worker(service, **settings)
        service.workflow_ready.assert_not_called()

    def test_worker_hands_off_each_durable_packet_before_next_claim(self):
        service = Mock(spec=FactoryService)
        provider = Mock()
        chronology = Mock()
        chronology.attach_mock(service, 'service')
        chronology.attach_mock(provider, 'provider')
        candidate = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        ready = dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT)
        idle = dict(ready=[], blocked={}, snapshot_digest=SNAPSHOT)
        first, second = Mock(lease=GRANT), Mock(lease=GRANT)
        first_packet, second_packet = object(), object()
        service.workflow_ready.side_effect = [ready, candidate, idle, ready, candidate]
        service.claim_execution.side_effect = [first, second]
        service.execution_packet.side_effect = [first_packet, second_packet]
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.return_value = False

        worker(service, max_steps=3).run_until_idle(stop, dispatch=provider)

        self.assertEqual(provider.call_args_list, [call(first, first_packet), call(second, second_packet)])
        self.assertEqual(
            [entry[0] for entry in chronology.mock_calls if entry[0] != 'service.workflow_ready'],
            ['service.claim_execution', 'service.execution_packet', 'provider',
             'service.claim_execution', 'service.execution_packet', 'provider'],
        )
        stop.wait.assert_called_once()

    def test_lost_lease_before_handoff_skips_provider(self):
        service = Mock(spec=FactoryService)
        candidate = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        service.workflow_ready.side_effect = [dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT), candidate]
        service.claim_execution.return_value = Mock(lease=GRANT)
        service.execution_packet.side_effect = FenceError('expired')
        provider = Mock()
        with self.assertRaises(FenceError):
            worker(service).run_until_idle(Event(), dispatch=provider)
        provider.assert_not_called()

    def test_worker_cycle_recovers_with_separate_runner_and_renews_only_claims(self):
        from getzilla_factory.worker import WorkerProcess

        service = Mock(spec=FactoryService)
        recovery = Mock()
        initial_cursor = object()
        recovery.reconcile.side_effect = [Mock(cursor=initial_cursor), Mock(cursor=None)]
        candidate = WorkflowCandidate('a', GRANT.task_id, SNAPSHOT)
        ready = dict(ready=['a'], blocked={}, snapshot_digest=SNAPSHOT)
        idle = dict(ready=[], blocked={}, snapshot_digest=SNAPSHOT)
        service.workflow_ready.side_effect = [ready, candidate, idle]
        from getzilla_factory.models import ExecutionGrant, ExecutionStage

        grant = ExecutionGrant(GRANT, "a" * 64, "b" * 64, "workspace", "provider", ExecutionStage.PREPARED)
        renewed = replace(GRANT, expires_at=GRANT.expires_at - timedelta(seconds=30))
        packet = object()
        service.claim_execution.return_value = grant
        service.execution_packet.return_value = packet
        service.heartbeat.return_value = renewed
        dispatch = Mock(side_effect=lambda _grant, _packet, renew: renew())
        process = WorkerProcess(worker(service, max_steps=1), recovery, dispatch)

        process.cycle(Event())
        process.cycle(Event())

        self.assertEqual(recovery.reconcile.call_args_list, [call(cursor=None), call(cursor=initial_cursor)])
        dispatch.assert_called_once()
        self.assertEqual(dispatch.call_args.args[:2], (replace(grant, lease=renewed), packet))
        self.assertEqual(service.heartbeat.call_args_list, [
            call(GRANT, actor=WORKER, now=NOW), call(renewed, actor=WORKER, now=NOW),
        ])
