"""Focused real-PostgreSQL coverage for Factory decision and repair lineage persistence."""

import unittest
from dataclasses import replace
from datetime import datetime, timezone

from getzilla_factory.contracts import canonical_digest
from getzilla_factory.models import Actor, RunRole
from getzilla_factory.service import FactoryService
from getzilla_factory.store import FenceError, PostgresSemanticCoordinatorStore

from factory.tests import test_postgres_integration as postgres_suite
from factory.tests.decision_persistence_cases import assert_v15_decision_persistence


class DecisionPersistencePostgresTests(postgres_suite.PostgresFactoryTests):
    def test_v15_decision_persistence(self):
        import psycopg

        assert_v15_decision_persistence(
            self,
            database_url=postgres_suite.DATABASE_URL,
            worker=postgres_suite.WORKER,
            now=postgres_suite.NOW,
            psycopg=psycopg,
        )


    def test_exact_bound_child_claim_maps_parent_and_refuses_foreign_fence(self):
        from getzilla_factory.repair_child_broker import FactoryRepairChildBroker

        f = self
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
            service, actor=postgres_suite.REPAIR_CHILD_BROKER, prepare=f.store.prepare_repair_child_intake)
        actor = Actor("repair-coordinator", "operator", frozenset({"semantic:repair"}),
                      frozenset({task.repository_id}))
        self.assertEqual(service.request_semantic_repair(task.task_id, request, actor=actor, idempotency_key=key),
                         repair)
        binding = f.store.repair_child_binding(proposal, repository_id=task.repository_id)
        grant = f.service.claim(owner=postgres_suite.WORKER.actor_id, role=RunRole.WRITER, repositories=(task.repository_id,),
                                lease_seconds=60, actor=postgres_suite.WORKER, now=datetime.now(timezone.utc))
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
        f = self
        job = f.submit(repository="owner/repair-ordinary")
        grant = f.service.claim(owner=postgres_suite.WORKER.actor_id, role=RunRole.WRITER,
                                repositories=("owner/repair-ordinary",), lease_seconds=60,
                                actor=postgres_suite.WORKER, now=datetime.now(timezone.utc))
        self.assertEqual(grant.task_id, job.task.task_id)
        self.assertIsNone(f.store.repair_execution_parent(grant))

def load_tests(loader, standard_tests, pattern):
    del loader, standard_tests, pattern
    return unittest.TestSuite(
        [DecisionPersistencePostgresTests(name) for name in (
            "test_v15_decision_persistence",
            "test_exact_bound_child_claim_maps_parent_and_refuses_foreign_fence",
            "test_ordinary_writer_has_no_repair_parent",
        )]
    )
