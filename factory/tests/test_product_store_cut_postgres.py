"""Verify the read-only store cut and the external product status with disposable PostgreSQL.

GZDEV-274 review 10997: the store read SELECTs the product's attempt history and its
factory.usage_observations rows in one REPEATABLE READ READ ONLY snapshot, so the
attempts and the observations of the cut are consistent with each other. priced comes
from the recorded pricing of the cut - a recorded closed price table per observed
digest, or the recorded zero-rate table of the no-model writer profile - never from a
caller's word. The status surface serves the readable summary under the same
task:read authorization as the neighbor report."""
import os
import unittest
import uuid

from getzilla_factory.models import Actor

DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")
FOREIGN_REPOSITORY = "owner/foreign"
READER = Actor("reader", "client", frozenset({"task:read"}), frozenset({"owner/repository"}))


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ProductStoreCutPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_postgres_integration import PostgresFactoryTests

        cls.fixture_type = PostgresFactoryTests
        cls.fixture_type.setUpClass()
        cls.addClassCleanup(cls.fixture_type.tearDownClass)

    def setUp(self):
        from factory.tests.test_postgres_integration import NOW, WORKER

        self.fixture = self.fixture_type()
        self.fixture.setUp()
        self.task = self.submit("store-cut-root")
        self.actor, self.now = WORKER, NOW
        self.root_lease = self.claim("writer")
        self.assertEqual(self.root_lease.task_id, self.task.task_id)

    def submit(self, source, repository="owner/repository"):
        return self.fixture.submit(repository=repository, source=source).task

    def claim(self, role="writer", *, repository=None):
        from getzilla_factory.models import RunRole

        return self.fixture.service.claim(
            owner=self.actor.actor_id, role=RunRole(role), repositories=(repository or self.task.repository_id,),
            lease_seconds=60, actor=self.actor, now=self.now,
        )

    def observe_usage(self, lease, call, cost, *, tokens=0, digest=None):
        return self.fixture.service.observe_usage(
            lease, provider_call_id=call, price_table_digest=digest or ("2" * 64),
            cost_usd_micros=cost, token_units=tokens, output_bytes=0, actor=self.actor,
        )

    def cut(self):
        return self.fixture.service.store.product_store_cut(
            self.task.task_id, self.task.repository_id, "fixture-target",
        )

    def summary(self):
        return self.fixture.service.product_status(self.task.task_id, actor=READER)

    def seed_priced_fact(self, run_id, call, table, *, input_tokens, output_tokens):
        """Record a priced usage fact the way the v2 protocol does: the store holds the
        price table in the usage proposal and the observation carries its digest."""
        import psycopg
        from getzilla_factory.pricing import (
            UsageTokens, calculate_cost_usd_micros, price_table_digest,
        )

        digest = price_table_digest(table)
        cost = calculate_cost_usd_micros(
            UsageTokens(input_tokens, output_tokens, 0, 0, 0), table, digest,
        )
        packet = uuid.uuid4().hex + uuid.uuid4().hex
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO factory.execution_packets
                (packet_digest,task_id,run_id,legacy_packet_digest,provider_id,body)
                VALUES (%s,%s,%s,%s,'fixture-provider','{}'::jsonb)""",
                (packet, self.task.task_id, run_id, uuid.uuid4().hex + uuid.uuid4().hex),
            )
            cur.execute(
                """INSERT INTO factory.execution_proposals
                (proposal_id,task_id,run_id,packet_digest,producer_sequence,idempotency_key,proposal_kind,body)
                VALUES (gen_random_uuid(),%s,%s,%s,1,%s,'usage',%s::jsonb)""",
                (self.task.task_id, run_id, packet, uuid.uuid4().hex + uuid.uuid4().hex,
                 {"provider_call_id": call, "price_table": table.to_dict(),
                  "price_table_digest": digest}),
            )
        return digest, cost

    def status_client(self, *, root=None):
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.service import FactoryService

        repository = self.task.repository_id
        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_scope=(repository, root or self.task.task_id, "fixture-target", ()),
        )
        scopes = frozenset({"task:read"})
        return TestClient(create_app(service, Authenticator({
            "fixture-reader": Actor("reader", "operator", scopes, frozenset({repository})),
            "fixture-foreign": Actor("foreign", "operator", scopes, frozenset({FOREIGN_REPOSITORY})),
        })), headers={"Authorization": "Bearer fixture-reader"})

    def test_cut_sums_recorded_priced_observations_into_a_known_whole_cost(self):
        from getzilla_factory.pricing import PriceTableV1

        table = PriceTableV1(1, 1_000_000, 2_000_000, 0, 0, 0)
        digest, cost = self.seed_priced_fact(
            self.root_lease.run_id, "priced-call", table,
            input_tokens=1_000_000, output_tokens=500_000,
        )
        self.assertTrue(self.observe_usage(
            self.root_lease, "priced-call", cost, tokens=1_500_000, digest=digest,
        ).created)
        cut = self.cut()
        self.assertTrue(cut["attempts_complete"])
        self.assertTrue(cut["priced"])
        self.assertEqual(len(cut["attempts"]), 1)
        self.assertEqual(cut["usage_observations"], [
            {"run_id": self.root_lease.run_id, "cost_usd_micros": cost,
             "token_units": 1_500_000},
        ])
        summary = self.summary()
        self.assertTrue(summary["cost"]["known"])
        self.assertTrue(summary["cost"]["priced"])
        self.assertEqual(summary["cost"]["whole_product_cost_micros"], cost)
        self.assertEqual(summary["cost"]["token_units"], 1_500_000)

    def test_subscription_style_fact_without_recorded_pricing_stays_unknown_and_reports_tokens(self):
        self.assertTrue(self.observe_usage(self.root_lease, "call", 0, tokens=5100).created)
        cut = self.cut()
        self.assertFalse(cut["priced"])
        summary = self.summary()
        self.assertFalse(summary["cost"]["known"])
        self.assertFalse(summary["cost"]["priced"])
        self.assertIsNone(summary["cost"]["whole_product_cost_micros"])
        self.assertIsNone(summary["cost"]["known_subtotal_micros"])
        self.assertEqual(summary["cost"]["token_units"], 5100)

    def test_recorded_no_model_writer_profile_prices_the_recorded_zero(self):
        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )

        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        self.assertTrue(self.observe_usage(self.root_lease, "writer-call", 0, digest=zero).created)
        cut = self.cut()
        self.assertTrue(cut["priced"])
        summary = self.summary()
        self.assertTrue(summary["cost"]["known"])
        self.assertEqual(summary["cost"]["whole_product_cost_micros"], 0)
        self.assertIsNone(summary["cost"]["cost_per_completed_product_micros"])
        self.assertIsNone(summary["cost_per_working_product_micros"])

    def test_partial_observed_history_reports_the_subtotal_never_the_whole(self):
        from getzilla_factory.models import FailureClass
        from getzilla_factory.pricing import PriceTableV1

        failed = self.claim("writer")
        self.assertEqual(failed.task_id, self.task.task_id)
        self.fixture.service.release(
            failed, outcome=FailureClass.WORKER_LOST, actor=self.actor, now=self.now,
        )
        retry = self.claim("writer")
        self.assertEqual(retry.task_id, self.task.task_id)
        table = PriceTableV1(1, 1_000_000, 2_000_000, 0, 0, 0)
        digest, cost = self.seed_priced_fact(
            retry.run_id, "retry-call", table, input_tokens=1_000_000, output_tokens=0,
        )
        self.assertTrue(self.observe_usage(
            retry, "retry-call", cost, tokens=1_000_000, digest=digest,
        ).created)
        self.fixture.service.release(retry, outcome="completed", actor=self.actor, now=self.now)
        summary = self.summary()
        self.assertFalse(summary["cost"]["known"])
        self.assertTrue(summary["cost"]["priced"])
        self.assertIsNone(summary["cost"]["whole_product_cost_micros"])
        self.assertEqual(summary["cost"]["known_subtotal_micros"], cost)
        self.assertEqual(summary["attempts"], {"complete": True, "total": 2, "completed": 1})

    def test_incomplete_attempt_history_keeps_the_cost_unknown(self):
        import psycopg
        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )

        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        self.assertTrue(self.observe_usage(self.root_lease, "call", 0, digest=zero).created)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            # A completed run without terminal timestamps is not a valid history.
            cur.execute(
                "UPDATE factory.runs SET state='completed' WHERE run_id=%s",
                (self.root_lease.run_id,),
            )
        cut = self.cut()
        self.assertFalse(cut["attempts_complete"])
        summary = self.summary()
        self.assertFalse(summary["attempts"]["complete"])
        self.assertIsNone(summary["attempts"]["total"])
        self.assertFalse(summary["cost"]["known"])
        self.assertTrue(summary["cost"]["priced"])

    def test_status_authorization_matches_the_neighbor_report(self):
        client = self.status_client()
        path = f"/v1/tasks/{self.task.task_id}/product-status"
        response = client.get(path)
        self.assertEqual(response.status_code, 200)
        # The primary user flow carries no internal identifiers.
        self.assertNotIn(self.task.task_id, response.text)
        self.assertNotIn(self.root_lease.run_id, response.text)
        self.assertEqual(
            client.get(path, headers={"Authorization": "Bearer fixture-foreign"}).status_code,
            403,
        )
        self.assertEqual(client.get(f"/v1/tasks/{uuid.uuid4()}/product-status").status_code, 404)

    def test_attempt_history_beyond_the_factory_limit_is_unavailable(self):
        import psycopg
        from getzilla_factory.store import StoreUnavailable

        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("""
                INSERT INTO factory.runs
                    (run_id,task_id,owner_id,role,packet_digest,fence,state,lease_expires_at,deadline_at)
                SELECT gen_random_uuid(),task_id,owner_id,role,packet_digest,fence+step,
                       'released',lease_expires_at,deadline_at
                FROM factory.runs CROSS JOIN generate_series(1,3) AS added(step)
                WHERE run_id=%s RETURNING run_id,fence
            """, (self.root_lease.run_id,))
            added = sorted(cur.fetchall(), key=lambda row: row[1])
            self.assertEqual(len(added), 3)
            for added_run, _number in added:
                cur.execute(
                    """INSERT INTO factory.attempts(attempt_id,task_id,run_id,attempt_no)
                    VALUES (%s,%s,%s,%s)""",
                    (uuid.uuid4(), self.task.task_id, added_run, 1),
                )
        with self.assertRaises(StoreUnavailable):
            self.cut()
        client = self.status_client()
        self.assertEqual(
            client.get(f"/v1/tasks/{self.task.task_id}/product-status").status_code, 503,
        )
