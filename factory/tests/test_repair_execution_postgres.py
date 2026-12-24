"""Real PostgreSQL qualification of the bound repair writer parent proof."""
from dataclasses import replace
from datetime import datetime, timezone
import unittest

from factory.tests import test_postgres_integration as pg
from getzilla_factory.contracts import canonical_digest
from getzilla_factory.models import Actor, RunRole
from getzilla_factory.repair_child_broker import FactoryRepairChildBroker
from getzilla_factory.service import FactoryService
from getzilla_factory.store import FenceError, PostgresSemanticCoordinatorStore


@unittest.skipUnless(pg.DATABASE_URL, "requires disposable PostgreSQL")
class RepairExecutionPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg.PostgresFactoryTests.setUpClass()
        cls.addClassCleanup(pg.PostgresFactoryTests.tearDownClass)

    def setUp(self):
        self.fixture = pg.PostgresFactoryTests("test_repair_broker_intakes_exact_authorized_child_once")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)

    def test_exact_bound_child_claim_maps_parent_and_refuses_foreign_fence(self):
        f = self.fixture
        material = f.semantic_repair_fixture(namespace="repair-claim-native", source_id="repair-claim-native",
                                             result_head_sha="4" * 40)
        task = material["task"]
        coordinator = PostgresSemanticCoordinatorStore(f.semantic_coordinator_url)
        request = f.semantic_repair_request(material)
        key = canonical_digest({"test": "repair-claim-native"})
        repair = coordinator.request_repair(task.task_id, request, idempotency_key=key)
        proposal = repair.child_proposal
        qualified = f.payload(repository=task.repository_id, authority_at=datetime.now(timezone.utc))
        qualified["m0_authority"]["exact_head_sha"] = proposal.parent_exact_head_sha
        f.record_authority(qualified)
        service = FactoryService(f.store, semantic_store=coordinator)
        service.repair_child_broker = FactoryRepairChildBroker(
            service, actor=pg.REPAIR_CHILD_BROKER, prepare=f.store.prepare_repair_child_intake)
        actor = Actor("repair-coordinator", "operator", frozenset({"semantic:repair"}),
                      frozenset({task.repository_id}))
        self.assertEqual(service.request_semantic_repair(task.task_id, request, actor=actor, idempotency_key=key),
                         repair)
        binding = f.store.repair_child_binding(proposal, repository_id=task.repository_id)
        effective = f.store.repair_effective_binding(task.task_id, task.repository_id,
                                                     material["intent_digest"], pg.WORKER.actor_id)
        details = effective.pop("repair_details")
        self.assertEqual(details["directive_digest"], proposal.directive_digest)
        self.assertTrue(details["unproven_requirements"])
        self.assertEqual([finding["identity_digest"] for finding in details["findings"]],
                         list(proposal.finding_identity_digests))
        self.assertEqual(effective, {
            "task_id": binding.child_task_id, "intent_digest": binding.child_intent_digest,
            "source_digest": proposal.digest, "head_sha": proposal.parent_exact_head_sha,
            "parent": {"task_id": proposal.parent_task_id, "run_id": proposal.parent_run_id,
                       "fence": proposal.parent_fence, "result_digest": proposal.parent_workspace_result_digest},
        })
        from getzilla_factory.store import StoreError
        with self.assertRaises(StoreError):
            f.store.repair_effective_binding(task.task_id, task.repository_id, material["intent_digest"],
                                             "foreign-worker")
        grant = f.service.claim(owner=pg.WORKER.actor_id, role=RunRole.WRITER, repositories=(task.repository_id,),
                                lease_seconds=60, actor=pg.WORKER, now=datetime.now(timezone.utc))
        self.assertIsNotNone(grant)
        self.assertEqual(grant.task_id, binding.child_task_id)
        self.assertEqual(f.store.repair_execution_parent(grant), {
            "task_id": proposal.parent_task_id, "run_id": proposal.parent_run_id,
            "fence": proposal.parent_fence, "result_digest": proposal.parent_workspace_result_digest,
        })
        with self.assertRaises(FenceError):
            f.store.repair_execution_parent(replace(grant, fence=grant.fence + 1))
        with f.store._transaction() as cursor:
            for owner, fence in ((grant.owner, grant.fence + 1), ("foreign-worker", grant.fence)):
                cursor.execute("SELECT factory.semantic_repair_execution_parent(%s,%s,%s,%s,%s)",
                               (grant.task_id, grant.run_id, owner, fence, grant.packet_digest))
                self.assertIsNone(cursor.fetchone()[0])

    def test_ordinary_writer_has_no_repair_parent(self):
        f = self.fixture
        job = f.submit(repository="owner/repair-ordinary")
        grant = f.service.claim(owner=pg.WORKER.actor_id, role=RunRole.WRITER,
                                repositories=("owner/repair-ordinary",), lease_seconds=60,
                                actor=pg.WORKER, now=datetime.now(timezone.utc))
        self.assertEqual(grant.task_id, job.task.task_id)
        self.assertIsNone(f.store.repair_execution_parent(grant))
