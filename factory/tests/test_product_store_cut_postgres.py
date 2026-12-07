"""Verify the read-only store cut and the external product status with disposable PostgreSQL.

GZDEV-274 review 10997: the store read SELECTs the product's attempt history and its
factory.usage_observations rows in one REPEATABLE READ READ ONLY snapshot, so the
attempts and the observations of the cut are consistent with each other. priced comes
from recorded pricing, never from a caller's word: the recorded zero-rate digest of the
no-model writer profile prices the recorded zero, while a fact whose digest has no
runtime-readable recorded price table (a subscription, or a priced proposal body the
runtime capability cannot read) keeps the cut unpriced and reports the actual tokens.
The status surface serves the readable summary under the same task:read authorization
as the neighbor report."""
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
        from getzilla_factory.service import FactoryService

        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_scope=(self.task.repository_id, self.task.task_id, "fixture-target", ()),
        )
        return service.product_status(self.task.task_id, actor=READER)

    def seed_priced_proposal(self, run_id, call, table):
        """Record a v2 priced usage proposal the way the store persists one: the price
        table lives in the proposal body, and the observation carries only its digest."""
        import psycopg
        from getzilla_factory.pricing import price_table_digest

        import json

        digest = price_table_digest(table)
        packet = uuid.uuid4().hex + uuid.uuid4().hex
        body = json.dumps({"provider_call_id": call, "price_table": table.to_dict(),
                           "price_table_digest": digest})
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
                (self.task.task_id, run_id, packet, uuid.uuid4().hex + uuid.uuid4().hex, body),
            )
        return digest

    def composition_store(self):
        """A runtime store whose configured boundary admits this root as the product root.

        Only the ``product_root`` attribute participates in the composition read; the
        stub stands in for the native boundary the runtime carries in production.
        """
        from types import SimpleNamespace

        store = self.fixture_type.runtime_store()
        store.workflow_boundary = SimpleNamespace(product_root=self.task.task_id)
        return store

    def seed_publication(self, *children, root_task_id=None):
        """Record the workflow.publish/v1 receipt the way the store persists one:
        the nodes map node keys to the composed child task identifiers."""
        import json
        import psycopg
        from getzilla_factory.workflow import root_workflow_publication_key

        key = root_workflow_publication_key(self.task.task_id)
        receipt = {
            "root_task_id": root_task_id or self.task.task_id,
            "graph_digest": "c" * 64, "authority_digest": "d" * 64,
            "nodes": {f"node-{index}": child for index, child in enumerate(children)},
        }
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO factory.command_results
                (idempotency_key,actor_id,action,request_digest,correlation_id,result)
                VALUES (%s,%s,'workflow.publish/v1',%s,%s,%s::jsonb)""",
                (key, self.actor.actor_id, uuid.uuid4().hex + uuid.uuid4().hex, key,
                 json.dumps(receipt)),
            )

    def composition_summary(self, store, children):
        from getzilla_factory.service import FactoryService

        service = FactoryService(
            store,
            product_scope=(self.task.repository_id, self.task.task_id, "fixture-target", children),
        )
        return service.product_status(self.task.task_id, actor=READER)

    def status_client(self, *, root=None, children=(), boundary=False):
        from types import SimpleNamespace

        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.service import FactoryService

        repository = self.task.repository_id
        store = self.fixture_type.runtime_store()
        if boundary:
            store.workflow_boundary = SimpleNamespace(
                product_root=root or self.task.task_id,
            )
        service = FactoryService(
            store,
            product_scope=(repository, root or self.task.task_id, "fixture-target", children),
        )
        scopes = frozenset({"task:read"})
        return TestClient(create_app(service, Authenticator({
            "fixture-reader": Actor("reader", "operator", scopes, frozenset({repository})),
            "fixture-foreign": Actor("foreign", "operator", scopes, frozenset({FOREIGN_REPOSITORY})),
        })), headers={"Authorization": "Bearer fixture-reader"})

    def test_cut_reads_history_observations_and_the_recorded_profile_pricing(self):
        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )

        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        self.assertTrue(self.observe_usage(self.root_lease, "writer-call", 0, digest=zero).created)
        cut = self.cut()
        self.assertEqual(len(cut["attempts"]), 1)
        self.assertTrue(cut["attempts_complete"])
        self.assertTrue(cut["priced"])
        self.assertEqual(cut["usage_observations"], [
            {"run_id": self.root_lease.run_id, "cost_usd_micros": 0, "token_units": 0},
        ])
        summary = self.summary()
        self.assertTrue(summary["cost"]["known"])
        self.assertTrue(summary["cost"]["priced"])
        # The recorded zero is a recorded amount, never an unknown posing as zero.
        self.assertEqual(summary["cost"]["whole_product_cost_micros"], 0)
        self.assertIsNone(summary["cost"]["cost_per_completed_product_micros"])
        self.assertIsNone(summary["cost_per_working_product_micros"])

    def test_v2_fact_without_a_runtime_readable_recorded_table_stays_unpriced(self):
        from getzilla_factory.pricing import PriceTableV1

        digest = self.seed_priced_proposal(
            self.root_lease.run_id, "v2-call", PriceTableV1(1, 1_000_000, 2_000_000, 0, 0, 0),
        )
        self.assertTrue(self.observe_usage(
            self.root_lease, "v2-call", 2_000_000, tokens=1_500_000, digest=digest,
        ).created)
        cut = self.cut()
        # The price table is recorded, but the runtime capability has no read path to
        # the proposal bodies: the cut cannot vouch for the price, so it stays unknown
        # with the actual tokens - never a guessed or borrowed cost.
        self.assertFalse(cut["priced"])
        summary = self.summary()
        self.assertFalse(summary["cost"]["known"])
        self.assertFalse(summary["cost"]["priced"])
        self.assertIsNone(summary["cost"]["whole_product_cost_micros"])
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

    def test_partial_observed_history_reports_the_subtotal_never_the_whole(self):
        from getzilla_factory.models import FailureClass
        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )

        # One product, two attempts: the failed first run records no usage, the retry
        # records the zero-priced profile usage and completes.
        self.fixture.service.release(
            self.root_lease, outcome=FailureClass.WORKER_LOST, actor=self.actor, now=self.now,
        )
        retry = self.claim("writer")
        self.assertEqual(retry.task_id, self.task.task_id)
        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        self.assertTrue(self.observe_usage(retry, "retry-call", 0, digest=zero).created)
        self.fixture.service.release(retry, outcome="completed", actor=self.actor, now=self.now)
        summary = self.summary()
        self.assertFalse(summary["cost"]["known"])
        self.assertTrue(summary["cost"]["priced"])
        self.assertIsNone(summary["cost"]["whole_product_cost_micros"])
        self.assertEqual(summary["cost"]["known_subtotal_micros"], 0)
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
        # The corrupted history is not covered: the cut carries no covered attempt and
        # no priced fact of it, and declares the composition incomplete.
        self.assertFalse(cut["attempts_complete"])
        self.assertEqual(cut["attempts"], [])
        self.assertEqual(cut["usage_observations"], [])
        summary = self.summary()
        self.assertFalse(summary["attempts"]["complete"])
        self.assertIsNone(summary["attempts"]["total"])
        self.assertFalse(summary["cost"]["known"])
        self.assertFalse(summary["cost"]["priced"])

    def test_cut_covers_the_published_composition_and_node_usage(self):
        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )

        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        node_a = self.submit("composition-node-a")
        node_a_lease = self.claim("reader")
        self.assertEqual(node_a_lease.task_id, node_a.task_id)
        self.assertTrue(self.observe_usage(
            node_a_lease, "node-call", 7, tokens=11, digest=zero,
        ).created)
        self.fixture.service.release(
            node_a_lease, outcome="completed", actor=self.actor, now=self.now,
        )
        node_b = self.submit("composition-node-b")
        node_b_lease = self.claim("reader")
        self.assertEqual(node_b_lease.task_id, node_b.task_id)
        children = (node_a.task_id, node_b.task_id)
        store = self.composition_store()
        self.seed_publication(*children)
        cut = store.product_store_cut(
            self.task.task_id, self.task.repository_id, "fixture-target",
            mission_children=children,
        )
        self.assertTrue(cut["attempts_complete"])
        # The observed node usage is in the cut, next to the root's runs.
        self.assertEqual(cut["usage_observations"], [
            {"run_id": node_a_lease.run_id, "cost_usd_micros": 7, "token_units": 11},
        ])
        self.assertEqual(
            {row.run.run_id for row in cut["attempts"]},
            {self.root_lease.run_id, node_a_lease.run_id, node_b_lease.run_id},
        )
        summary = self.composition_summary(store, children)
        self.assertTrue(summary["cost"]["priced"])
        self.assertFalse(summary["cost"]["known"])
        self.assertEqual(summary["cost"]["known_subtotal_micros"], 7)
        self.assertEqual(summary["attempts"], {"complete": True, "total": 3, "completed": 1})

    def test_node_without_a_covered_history_keeps_the_cut_incomplete_and_cost_unknown(self):
        import psycopg

        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )

        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        node_a = self.submit("composition-covered-node")
        node_a_lease = self.claim("reader")
        self.assertEqual(node_a_lease.task_id, node_a.task_id)
        self.assertTrue(self.observe_usage(
            node_a_lease, "node-call", 7, tokens=11, digest=zero,
        ).created)
        self.fixture.service.release(
            node_a_lease, outcome="completed", actor=self.actor, now=self.now,
        )
        node_b = self.submit("composition-corrupt-node")
        node_b_lease = self.claim("reader")
        self.assertEqual(node_b_lease.task_id, node_b.task_id)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            # A completed run without terminal timestamps is a history the store
            # cannot vouch for: the node loses its coverage.
            cur.execute(
                "UPDATE factory.runs SET state='completed' WHERE run_id=%s",
                (node_b_lease.run_id,),
            )
        self.assertTrue(self.observe_usage(self.root_lease, "root-call", 0, digest=zero).created)
        children = (node_a.task_id, node_b.task_id)
        store = self.composition_store()
        self.seed_publication(*children)
        cut = store.product_store_cut(
            self.task.task_id, self.task.repository_id, "fixture-target",
            mission_children=children,
        )
        # Every covered attempt is observed, yet the uncovered node breaks the
        # composition: it stays incomplete and its cost stays unknown - the observed
        # subtotal never poses as the whole cost.
        self.assertFalse(cut["attempts_complete"])
        self.assertEqual(
            {row.run.run_id for row in cut["attempts"]},
            {self.root_lease.run_id, node_a_lease.run_id},
        )
        self.assertEqual(
            {row["run_id"] for row in cut["usage_observations"]},
            {self.root_lease.run_id, node_a_lease.run_id},
        )
        summary = self.composition_summary(store, children)
        self.assertFalse(summary["attempts"]["complete"])
        self.assertIsNone(summary["attempts"]["total"])
        self.assertTrue(summary["cost"]["priced"])
        self.assertFalse(summary["cost"]["known"])
        self.assertEqual(summary["cost"]["known_subtotal_micros"], 7)

    def test_missing_publication_receipt_is_unavailable(self):
        from getzilla_factory.store import StoreUnavailable

        node = self.submit("receipt-node")
        store = self.composition_store()
        with self.assertRaises(StoreUnavailable):
            store.product_store_cut(
                self.task.task_id, self.task.repository_id, "fixture-target",
                mission_children=(node.task_id,),
            )
        client = self.status_client(children=(node.task_id,), boundary=True)
        self.assertEqual(
            client.get(f"/v1/tasks/{self.task.task_id}/product-status").status_code, 503,
        )

    def test_inconsistent_publication_receipt_is_unavailable(self):
        from getzilla_factory.store import StoreUnavailable

        node_a = self.submit("receipt-node-a")
        node_b = self.submit("receipt-node-b")
        children = (node_a.task_id, node_b.task_id)
        store = self.composition_store()
        # The recorded receipt lists only one of the two configured nodes.
        self.seed_publication(node_a.task_id)
        with self.assertRaises(StoreUnavailable):
            store.product_store_cut(
                self.task.task_id, self.task.repository_id, "fixture-target",
                mission_children=children,
            )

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
            # Two extra attempts fill the task's per-task attempt budget; the third
            # added run stays without an attempt row, which the validated history
            # refuses, so the read stays unavailable instead of guessing.
            for attempt_no, (added_run, _fence) in enumerate(added[:2], start=2):
                cur.execute(
                    """INSERT INTO factory.attempts(attempt_id,task_id,run_id,attempt_no)
                    VALUES (%s,%s,%s,%s)""",
                    (uuid.uuid4(), self.task.task_id, added_run, attempt_no),
                )
        with self.assertRaises(StoreUnavailable):
            self.cut()
        client = self.status_client()
        self.assertEqual(
            client.get(f"/v1/tasks/{self.task.task_id}/product-status").status_code, 503,
        )
