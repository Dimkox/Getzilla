"""Read committed T02 evidence through a fresh PostgreSQL connection."""
import hashlib
import json
import os
import unittest
import uuid

from getzilla_factory.migrations import PostgresMigrator
from getzilla_factory.product_lifecycle import read_product_lifecycle


DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ProductLifecyclePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PostgresMigrator(DATABASE_URL).apply()

    def seed_history(self, pairing="valid"):
        import psycopg

        root, intent = str(uuid.uuid4()), str(uuid.uuid4())
        key = hashlib.sha256(root.encode()).hexdigest()
        actor = "fixture-controller"
        event = dict(kind="child_usage", expected_revision=0, key=key, root=root,
                     intent=intent, target="fixture-target", child="child-1", cost=3)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("INSERT INTO factory.intake_identities VALUES ('fixture','manual',%s)", (root,))
            cur.execute("""INSERT INTO factory.accepted_intents
                (intent_id,intent_digest,idempotency_key,repository_id,source_type,source_id,source_digest,
                 exact_base_sha,spec_digest,architecture_digest,governance_digest,policy_digest,body)
                VALUES (%s,%s,%s,'fixture','manual',%s,%s,%s,%s,%s,%s,%s,'{}')""",
                        (intent,key,key,root,key,key[:40],key,key,key,key))
            cur.execute("""INSERT INTO factory.tasks
                (task_id,intent_id,repository_id,source_type,source_id,state,generation,packet_digest,
                 deadline_at,cost_limit_micros,token_limit,output_limit_bytes,event_limit,
                 repair_limit,wall_limit_seconds,infrastructure_retries,intake_actor_kind,intake_actor_id)
                VALUES (%s,%s,'fixture','manual',%s,'ready_for_human',1,%s,now()+interval '1 minute',
                        10,10,10,10,1,60,0,'operator',%s)""", (root,intent,root,key,actor))
            cur.execute("""INSERT INTO factory.task_events
                (event_id,task_id,event_sequence,idempotency_key,actor_id,action)
                VALUES (%s,%s,1,%s,%s,'product.transition.v1')""", (str(uuid.uuid4()), root, key, actor))
            if pairing != "missing":
                command_actor = "wrong-controller" if pairing == "wrong_actor" else actor
                cur.execute("""INSERT INTO factory.command_results
                    (idempotency_key,actor_id,action,request_digest,correlation_id,result)
                    VALUES (%s,%s,'product.transition.v1',%s,%s,%s::jsonb)""",
                            (key, command_actor, key, key, json.dumps(event)))
        return root, intent

    def test_history_survives_controller_reconnect(self):
        import psycopg

        root, intent = self.seed_history()
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE factory_runtime")
            state = read_product_lifecycle(cur, root, intent, "fixture-target", 10)
            self.assertEqual((state["revision"], state["remaining_budget"], state["phase"]), (1, 7, "received"))
            cur.execute("SELECT state FROM factory.tasks WHERE task_id=%s", (root,))
            self.assertEqual(cur.fetchone()[0], "ready_for_human")

    def test_rejects_missing_or_mismatched_command_pair(self):
        import psycopg

        for pairing in ("missing", "wrong_actor"):
            with self.subTest(pairing=pairing):
                root, intent = self.seed_history(pairing)
                with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE factory_runtime")
                    with self.assertRaisesRegex(ValueError, "command missing or inconsistent"):
                        read_product_lifecycle(cur, root, intent, "fixture-target", 10)


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ProductTransitionPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_execution_persistence_postgres import ExecutionPersistencePostgresTests

        cls.fixture_type = ExecutionPersistencePostgresTests
        cls.fixture_type.setUpClass()
        cls.addClassCleanup(cls.fixture_type.tearDownClass)

    def setUp(self):
        from factory.tests.test_execution_persistence_postgres import NOW, WORKER
        from getzilla_factory.models import RunRole

        self.fixture = self.fixture_type()
        self.fixture.setUp()
        self.task = self.fixture.submit("product-transition")
        self.actor = WORKER
        self.now = NOW
        self.lease = self.fixture.service.claim(
            owner=WORKER.actor_id, role=RunRole.WRITER, repositories=(self.task.repository_id,),
            lease_seconds=60, actor=WORKER, now=NOW,
        )
        self.assertIsNotNone(self.lease)
        self.key = hashlib.sha256(self.task.task_id.encode()).hexdigest()

    def controller(self, *, grant_check=None, evidence=None):
        from getzilla_factory.service import FactoryService

        return FactoryService(
            self.fixture_type.runtime_store(),
            product_grant_check=grant_check or (lambda actor, root: True),
            product_evidence=evidence or (lambda cursor, root, kind, reference: {
                "target": "fixture-target", "child": "child-1", "cost": 3,
            }),
        )

    def command(self, service, *, lease=None, key=None, revision=0, reference="cost-observation"):
        return service.record_product_transition(
            lease or self.lease, expected_revision=revision, kind="child_usage",
            evidence_ref=reference, actor=self.actor, idempotency_key=key or self.key,
        )

    def assert_journal_count(self, expected):
        import psycopg

        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("""SELECT count(*), count(c.idempotency_key)
                FROM factory.task_events e LEFT JOIN factory.command_results c
                ON c.idempotency_key=e.idempotency_key AND c.actor_id=e.actor_id AND c.action=e.action
                WHERE e.task_id=%s AND e.action='product.transition.v1'""", (self.task.task_id,))
            self.assertEqual(cur.fetchone(), (expected, expected))

    def test_replay_has_one_transition(self):
        first = self.command(self.controller())
        self.assertEqual(self.command(self.controller()), first)
        self.assertEqual(first["revision"], 1)
        self.assert_journal_count(1)

    def test_conflicting_revision_is_rejected(self):
        from getzilla_factory.store import TransitionError

        controller = self.controller()
        self.command(controller)
        with self.assertRaisesRegex(TransitionError, "stale product revision"):
            self.command(controller, key="a" * 64, reference="another-observation")
        self.assert_journal_count(1)

    def test_changed_command_is_rejected(self):
        from getzilla_factory.store import StoreError

        controller = self.controller()
        self.command(controller)
        with self.assertRaises(StoreError):
            self.command(controller, reference="different-observation")
        self.assert_journal_count(1)

    def test_replaced_fence_refuses_even_exact_replay(self):
        from getzilla_factory.models import FailureClass, RunRole
        from getzilla_factory.store import FenceError

        controller = self.controller()
        self.command(controller)
        self.fixture.service.release(self.lease, outcome=FailureClass.WORKER_LOST,
                                     actor=self.actor, now=self.now)
        new_lease = self.fixture.service.claim(
            owner=self.actor.actor_id, role=RunRole.WRITER, repositories=(self.task.repository_id,),
            lease_seconds=60, actor=self.actor, now=self.now,
        )
        self.assertGreater(new_lease.fence, self.lease.fence)
        with self.assertRaises(FenceError):
            self.command(controller)
        self.assert_journal_count(1)

    def test_revoked_authority_refuses_even_exact_replay(self):
        from getzilla.router import build_route
        from getzilla.state import add_approval, approvals_path
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import AuthorityError
        from tests._support import activate_owned_route, project_copy

        observation = self.fixture.service.observe_usage(
            self.lease, actor=self.actor, provider_call_id="product-usage", price_table_digest="2" * 64,
            cost_usd_micros=3, token_units=1, output_bytes=0,
        )
        with project_copy(git=True) as host:
            activate_owned_route(host, build_route(host, "Record product transition", self.actor.actor_id).to_dict())
            grant = add_approval(host, "external-write", "fixture", 5,
                                 actions=["factory-product-transition"],
                                 resources=[f"factory:root-task:{self.task.task_id}"])
            controller = FactoryService(self.fixture_type.runtime_store(),
                                        product_repository_root=host, product_target="fixture-target")
            first = self.command(controller, reference=observation.observation_id)
            self.assertEqual(self.command(controller, reference=observation.observation_id), first)
            grant["expires_at"] = "2000-01-01T00:00:00+00:00"
            for ledger in (json.dumps([grant]), "[]"):
                approvals_path(host).write_text(ledger, encoding="utf-8")
                with self.assertRaises(AuthorityError):
                    self.command(controller, reference=observation.observation_id)
        self.assert_journal_count(1)

    def test_ready_requires_verified_acceptance_and_target(self):
        from getzilla_factory.store import AuthorityError

        def verify(cursor, root, kind, reference):
            evidence = {
                ("acceptance", "verified-acceptance"): {"acceptance_ref": reference},
                ("target_observed", "verified-target"): {"observation_ref": reference, "checks_passed": True},
            }.get((kind, reference))
            return dict(evidence, target="fixture-target", release="release-1") if evidence else None

        controller = self.controller(evidence=verify)
        def record(kind, reference, revision, key):
            return controller.record_product_transition(
                self.lease, actor=self.actor, kind=kind, evidence_ref=reference,
                expected_revision=revision, idempotency_key=key,
            )
        with self.assertRaises(AuthorityError):
            record("target_observed", "model-says-ready", 0, "b" * 64)
        self.assertEqual(record("acceptance", "verified-acceptance", 0, "b" * 64)["phase"], "observing")
        self.assertEqual(record("target_observed", "verified-target", 1, "c" * 64)["phase"], "ready")
        self.assert_journal_count(2)

    def test_expired_or_unavailable_authority_writes_nothing(self):
        from getzilla_factory.store import AuthorityError

        def unavailable(actor, root):
            raise OSError("fixture authorization unavailable")

        for grant_check in (lambda actor, root: False, unavailable):
            with self.subTest(grant_check=grant_check), self.assertRaises(AuthorityError):
                self.command(self.controller(grant_check=grant_check))
        self.assert_journal_count(0)
