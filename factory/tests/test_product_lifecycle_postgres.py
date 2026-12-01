"""Read committed T02 evidence through a fresh PostgreSQL connection."""
import hashlib
import json
import os
import unittest
import uuid

from getzilla_factory.product_lifecycle import read_product_lifecycle


DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")


def journal_counts(cursor, root):
    cursor.execute("""SELECT
        (SELECT count(*) FROM factory.task_events WHERE task_id=%s AND action='product.transition.v1'),
        (SELECT count(*) FROM factory.command_results
         WHERE result->'event'->>'root'=%s AND action='product.transition.v1')""", (root, root))
    return cursor.fetchone()


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ProductLifecyclePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_execution_persistence_postgres import ExecutionPersistencePostgresTests

        cls.fixture_type = ExecutionPersistencePostgresTests
        cls.fixture_type.setUpClass()
        cls.addClassCleanup(cls.fixture_type.tearDownClass)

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

    def setUp(self):
        from factory.tests.test_execution_persistence_postgres import NOW, WORKER
        self.fixture = self.fixture_type()
        self.fixture.setUp()
        self.task = self.fixture.submit("product-transition")
        self.actor, self.now = WORKER, NOW
        self.lease = self.claim()
        self.assertIsNotNone(self.lease)
        self.key = hashlib.sha256(self.task.task_id.encode()).hexdigest()

    def claim(self, role="writer"):
        from getzilla_factory.models import RunRole
        return self.fixture.service.claim(
            owner=self.actor.actor_id, role=RunRole(role), repositories=(self.task.repository_id,),
            lease_seconds=60, actor=self.actor, now=self.now,
        )

    def command(self, *, key=None, revision=0, reference="cost-observation", grant_check=None, scoped=True):
        from getzilla_factory.service import FactoryService
        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_grant_check=grant_check or (lambda actor, root: True),
            product_scope=(self.task.repository_id, self.task.task_id, "fixture-target", ()) if scoped else None,
            product_evidence=lambda cursor, root, kind, reference: {
                "target": "fixture-target", "release": "fixture-release", "acceptance_ref": reference,
            },
        )
        return service.record_product_transition(
            self.lease, expected_revision=revision, kind="acceptance",
            evidence_ref=reference, actor=self.actor, idempotency_key=key or self.key,
        )

    def assert_journal_count(self, expected):
        import psycopg

        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            self.assertEqual(journal_counts(cur, self.task.task_id), (expected, expected))

    def test_replay_has_one_transition(self):
        from unittest.mock import Mock
        from getzilla_factory.store import AuthorityError, StoreError
        first = self.command()
        self.assertEqual(self.command(), first)
        with self.assertRaises(StoreError):
            self.command(reference="different-observation")
        unavailable = Mock(side_effect=OSError("approval unavailable"))
        with self.assertRaises(AuthorityError):
            self.command(grant_check=unavailable, key="a" * 64, revision=1, reference="next-observation")
        with self.assertRaises(AuthorityError):
            self.command(scoped=False)
        self.assert_journal_count(1)

    def test_product_report_reads_reconnected_root_without_private_references(self):
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.models import Actor
        from getzilla_factory.service import FactoryService

        self.command()
        reader = Actor("reader", "operator", frozenset({"task:read"}), frozenset({self.task.repository_id}))
        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_scope=(self.task.repository_id, self.task.task_id, "fixture-target", ()),
        )
        client = TestClient(create_app(service, Authenticator({"fixture-reader": reader})))
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        self.assertEqual(client.get(path).status_code, 401)
        response = client.get(path, headers={"Authorization": "Bearer fixture-reader"})
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertEqual(report["phase"], "observing")
        self.assertFalse(report["currently_working"])
        self.assertEqual(report["attempts"]["states"], ["leased"])
        self.assertEqual(report["attempts"]["scope"], "root_task")
        self.assertTrue(report["attempts"]["root_history_complete"])
        self.assertIsNone(report["whole_product_cost_micros"])
        self.assertNotIn(self.task.task_id, repr(report))
        self.assert_journal_count(1)

    def mission_client(self, *children, root=None):
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.models import Actor
        from getzilla_factory.service import FactoryService

        repository = self.task.repository_id
        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_scope=(repository, root or self.task.task_id, "fixture-target", children),
        )
        scopes = frozenset({"task:read"})
        return TestClient(create_app(service, Authenticator({
            "fixture-reader": Actor("reader", "operator", scopes, frozenset({repository})),
            "fixture-foreign": Actor("foreign", "operator", scopes, frozenset({"fixture"})),
        })), headers={"Authorization": "Bearer fixture-reader"})

    def test_product_report_summarizes_only_configured_mission_attempts(self):
        from unittest.mock import patch

        from getzilla_factory.models import FailureClass
        from getzilla_factory.store import PostgresFactoryStore

        service = self.fixture.service
        child = self.fixture.submit("mission-child")
        failed = self.claim("reader")
        self.assertEqual(failed.task_id, child.task_id)
        service.release(failed, outcome=FailureClass.WORKER_LOST, actor=self.actor, now=self.now)
        retry = self.claim("reader")
        self.assertEqual(retry.task_id, child.task_id)
        service.reserve_budget(retry, cost_usd_micros=0, token_units=0, wall_seconds=1,
                               reason_digest="a" * 64, idempotency_key="b" * 64, actor=self.actor)
        service.observe_usage(retry, provider_call_id="settled", price_table_digest="2" * 64,
                              cost_usd_micros=0, token_units=0, output_bytes=0, actor=self.actor)
        service.release(retry, outcome="completed", actor=self.actor, now=self.now)
        unlisted = self.fixture.submit("mission-unlisted")
        self.assertEqual(self.claim("reader").task_id, unlisted.task_id)
        empty = self.fixture.submit("mission-empty")

        path = f"/v1/tasks/{self.task.task_id}/product-report"
        client = self.mission_client(child.task_id, empty.task_id)
        with patch.object(PostgresFactoryStore, "_load_mission_child_attempts", autospec=True) as load:
            default = client.get(path).json()
            self.assertEqual(client.get(path, params={"mission_attempts": False}).json(), default)
            load.assert_not_called()
        self.assertNotIn("mission_attempts", default)
        response = client.get(path, params={"mission_attempts": True, "child_ids": unlisted.task_id})
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertEqual(report.pop("mission_attempts", None), {
            "scope": "configured_mission", "complete": True, "expected_tasks": 3,
            "observed_tasks": 3, "total": 3, "completed": 1, "retries": 1,
            "by_state": {"leased": 1, "released": 0, "failed": 1, "expired": 0, "completed": 1},
            "completion_rate": 1 / 3,
        })
        self.assertEqual(report, default)
        for value in (self.task.task_id, child.task_id, empty.task_id, unlisted.task_id,
                      failed.run_id, retry.run_id, self.actor.actor_id):
            self.assertNotIn(value, response.text)
        self.assertEqual(client.get(path, params={"mission_attempts": True},
                                    headers={"Authorization": "Bearer fixture-foreign"}).status_code, 403)
        self.assertEqual(client.get(f"/v1/tasks/{child.task_id}/product-report",
                                    params={"mission_attempts": True}).status_code, 404)

    def test_product_report_suppresses_mission_totals_for_absent_or_foreign_task(self):
        import psycopg

        foreign, _ = self.seed_history()
        mismatched, _ = self.seed_history()
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.tasks SET repository_id=%s WHERE task_id=%s",
                        (self.task.repository_id, mismatched))
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        for child in (str(uuid.uuid4()), foreign, mismatched):
            with self.subTest(child=child):
                response = self.mission_client(child).get(path, params={"mission_attempts": True})
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(child, response.text)
                self.assertEqual(response.json().get("mission_attempts"), {
                    "scope": "configured_mission", "complete": False, "expected_tasks": 2,
                    "observed_tasks": 1, "total": None, "completed": None, "retries": None,
                    "by_state": None, "completion_rate": None,
                })

    def test_product_report_mission_with_no_attempts_has_no_completion_rate(self):
        empty = self.fixture.submit("mission-empty-root")
        path = f"/v1/tasks/{empty.task_id}/product-report"
        response = self.mission_client(root=empty.task_id).get(path, params={"mission_attempts": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json().get("mission_attempts"), {
            "scope": "configured_mission", "complete": True, "expected_tasks": 1,
            "observed_tasks": 1, "total": 0, "completed": 0, "retries": 0,
            "by_state": {"leased": 0, "released": 0, "failed": 0, "expired": 0, "completed": 0},
            "completion_rate": None,
        })

    def test_product_report_suppresses_mission_totals_for_corrupt_child_history(self):
        import psycopg

        child = self.fixture.submit("mission-corrupt")
        run = self.claim("reader")
        self.assertEqual(run.task_id, child.task_id)
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        client = self.mission_client(child.task_id)
        incomplete = {
            "scope": "configured_mission", "complete": False, "expected_tasks": 2,
            "observed_tasks": 1, "total": None, "completed": None, "retries": None,
            "by_state": None, "completion_rate": None,
        }
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.attempts SET failure_class='worker_lost' WHERE run_id=%s", (run.run_id,))
        response = client.get(path, params={"mission_attempts": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json().get("mission_attempts"), incomplete)

        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.attempts SET failure_class=NULL WHERE run_id=%s", (run.run_id,))
            cur.execute("INSERT INTO factory.attempts(attempt_id,task_id,run_id,attempt_no) VALUES (%s,%s,%s,2)",
                        (uuid.uuid4(), child.task_id, run.run_id))
        response = client.get(path, params={"mission_attempts": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json().get("mission_attempts"), incomplete)

    def test_product_report_suppresses_mission_totals_when_child_exceeds_attempt_limit(self):
        import psycopg

        child = self.fixture.submit("mission-over-limit")
        run = self.claim("reader")
        self.assertEqual(run.task_id, child.task_id)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("""
                INSERT INTO factory.runs
                    (run_id,task_id,owner_id,role,packet_digest,fence,state,lease_expires_at,deadline_at)
                SELECT gen_random_uuid(),task_id,owner_id,role,packet_digest,fence+step,
                       'released',lease_expires_at,deadline_at
                FROM factory.runs CROSS JOIN generate_series(1,3) AS added(step)
                WHERE run_id=%s RETURNING run_id,fence
            """, (run.run_id,))
            for added_run, number in sorted(cur.fetchall(), key=lambda row: row[1])[:2]:
                cur.execute("INSERT INTO factory.attempts(attempt_id,task_id,run_id,attempt_no) VALUES (%s,%s,%s,%s)",
                            (uuid.uuid4(), child.task_id, added_run, number))
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        response = self.mission_client(child.task_id).get(path, params={"mission_attempts": True})
        self.assertEqual(response.status_code, 200)
        mission = response.json()["mission_attempts"]
        self.assertFalse(mission["complete"])
        self.assertEqual(mission["observed_tasks"], 1)
        self.assertIsNone(mission["total"])

    def test_product_report_opt_in_measures_journal_phases_and_target_recovery(self):
        from datetime import UTC, datetime, timedelta

        import psycopg
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.models import Actor
        from getzilla_factory.service import FactoryService

        root = self.task.task_id
        reader = Actor("reader", "operator", frozenset({"task:read"}), frozenset({self.task.repository_id}))
        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_scope=(self.task.repository_id, root, "fixture-target", ()),
        )
        client = TestClient(create_app(service, Authenticator({"fixture-reader": reader})))
        path = f"/v1/tasks/{root}/product-report"
        headers = {"Authorization": "Bearer fixture-reader"}
        origin = datetime.now(UTC) - timedelta(seconds=30)
        events = [
            (2, "acceptance", {"acceptance_ref": "first-acceptance"}),
            (3, "target_observed", {"observation_ref": "first-observation", "checks_passed": True}),
            (5, "product_failure", {"observation_ref": "first-failure"}),
            (6, "product_failure", {"observation_ref": "repeated-failure"}),
            (7, "acceptance", {"acceptance_ref": "second-acceptance"}),
            (8, "target_observed", {"observation_ref": "second-observation", "checks_passed": True}),
            (12, "product_failure", {"observation_ref": "latest-failure"}),
        ]
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.tasks SET created_at=%s WHERE task_id=%s RETURNING intent_id", (origin, root))
            intent = str(cur.fetchone()[0])
            cur.execute("SELECT COALESCE(max(event_sequence),0) FROM factory.task_events WHERE task_id=%s", (root,))
            seq = cur.fetchone()[0]
            for revision, (seconds, kind, evidence) in enumerate(events):
                key = hashlib.sha256(f"{root}:{revision}".encode()).hexdigest()
                event = dict(evidence, kind=kind, key=key, expected_revision=revision, root=root,
                             intent=intent, target="fixture-target", release="fixture-release")
                cur.execute("""INSERT INTO factory.task_events
                    (event_id,task_id,event_sequence,idempotency_key,actor_id,action,created_at)
                    VALUES (%s,%s,%s,%s,'fixture-controller','product.transition.v1',%s)""",
                            (str(uuid.uuid4()), root, seq + revision + 1, key, origin + timedelta(seconds=seconds)))
                cur.execute("""INSERT INTO factory.command_results
                    (idempotency_key,actor_id,action,request_digest,correlation_id,result)
                    VALUES (%s,'fixture-controller','product.transition.v1',%s,%s,%s::jsonb)""",
                            (key, key, key, json.dumps({"event": event})))

        self.assertNotIn("root_timing", client.get(path, headers=headers).json())
        response = client.get(path, headers=headers, params={"phase_timing": True})
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertEqual(report["health"], "degraded")
        self.assertFalse(report["currently_working"])
        timing = report["root_timing"]
        self.assertEqual(timing["scope"], "root_lifecycle")
        self.assertEqual(timing["phase_duration_micros"]["received"], 2_000_000)
        self.assertEqual(timing["phase_duration_micros"]["ready"], 6_000_000)
        self.assertGreaterEqual(timing["phase_duration_micros"]["observing"], 22_000_000)
        self.assertEqual(timing["completed_recovery_micros"], [3_000_000])
        self.assertTrue(timing["recovery_open"])
        self.assertNotIn("fixture-release", repr(report))
        self.assert_journal_count(len(events))

        # A transaction's journal time can precede a lower sequence number.
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.task_events SET created_at=%s WHERE task_id=%s AND event_sequence=%s",
                        (origin + timedelta(seconds=1), root, seq + 2))
        response = client.get(path, headers=headers, params={"phase_timing": True})
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertEqual(report["health"], "degraded")
        self.assertFalse(report["currently_working"])
        self.assertEqual(report["root_timing"], {
            "scope": "root_lifecycle", "phase_duration_micros": None,
            "completed_recovery_micros": None, "recovery_open": None,
        })
        self.assert_journal_count(len(events))

    def test_conflicting_revision_is_rejected(self):
        from getzilla_factory.store import TransitionError

        self.command()
        with self.assertRaisesRegex(TransitionError, "stale product revision"):
            self.command(key="a" * 64, reference="another-observation")
        self.assert_journal_count(1)

    def test_product_report_opt_in_preserves_all_root_attempts_and_retry_outcome(self):
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.models import Actor, FailureClass
        from getzilla_factory.service import FactoryService

        writer = self.fixture.service
        for failure in (FailureClass.WORKER_LOST, FailureClass.DATABASE_UNAVAILABLE):
            writer.release(self.lease, outcome=failure, actor=self.actor, now=self.now)
            self.lease = self.claim()
            self.assertIsNotNone(self.lease)

        reader = Actor("reader", "operator", frozenset({"task:read"}), frozenset({self.task.repository_id}))
        service = FactoryService(
            self.fixture_type.runtime_store(),
            product_scope=(self.task.repository_id, self.task.task_id, "fixture-target", ()),
        )
        client = TestClient(create_app(service, Authenticator({"fixture-reader": reader})))
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        headers = {"Authorization": "Bearer fixture-reader"}
        default = client.get(path, headers=headers).json()["attempts"]
        self.assertNotIn("details", default)
        open_attempts = client.get(path, headers=headers, params={"attempt_details": True}).json()["attempts"]
        self.assertEqual(open_attempts["states"], ["failed", "failed", "leased"])
        self.assertEqual(open_attempts["details"][1]["retry_outcome"], "later_attempt_open")

        writer.reserve_budget(self.lease, cost_usd_micros=0, token_units=0, wall_seconds=1,
                              reason_digest="a" * 64, idempotency_key="b" * 64, actor=self.actor)
        writer.observe_usage(self.lease, provider_call_id="settled", price_table_digest="2" * 64,
                             cost_usd_micros=0, token_units=0, output_bytes=0, actor=self.actor)
        writer.release(self.lease, outcome="completed", actor=self.actor, now=self.now)

        response = client.get(path, headers=headers, params={"attempt_details": True})
        self.assertEqual(response.status_code, 200)
        report = response.json()
        attempts = report["attempts"]
        self.assertEqual(attempts["states"], ["failed", "failed", "completed"])
        self.assertEqual([row["number"] for row in attempts["details"]], [1, 2, 3])
        self.assertEqual(attempts["details"][1]["failure_class"], "database_unavailable")
        self.assertEqual(attempts["details"][1]["retry_outcome"], "later_attempt_completed")
        self.assertNotIn(self.lease.run_id, response.text)
        self.assertTrue(attempts["root_history_complete"])
        self.assertIsNone(attempts["total"])
        self.assertFalse(report["currently_working"])
        self.assert_journal_count(0)

    def test_replaced_fence_refuses_even_exact_replay(self):
        from getzilla_factory.models import FailureClass
        from getzilla_factory.store import FenceError

        self.command()
        self.fixture.service.release(self.lease, outcome=FailureClass.WORKER_LOST,
                                     actor=self.actor, now=self.now)
        self.assertGreater(self.claim().fence, self.lease.fence)
        with self.assertRaises(FenceError):
            self.command()
        self.assert_journal_count(1)

    def test_authenticated_native_usage_and_grant_denials(self):
        from dataclasses import asdict
        from unittest.mock import patch
        from fastapi.testclient import TestClient
        from getzilla.router import build_route
        from getzilla.state import add_approval, approvals_path
        from getzilla_factory.server import build_app
        from getzilla_factory.settings import FactorySettings
        from tests._support import activate_owned_route, project_copy

        def observe(lease):
            return self.fixture.service.observe_usage(
                lease, actor=self.actor, provider_call_id="product-usage", price_table_digest="2" * 64,
                cost_usd_micros=3, token_units=1, output_bytes=0,
            ).observation_id

        def verify(cursor, root, kind, reference):
            proof = {
                ("acceptance", "verified-acceptance"): {"acceptance_ref": reference},
                ("target_observed", "verified-target"): {"observation_ref": reference, "checks_passed": True},
            }.get((kind, reference))
            return dict(proof, target="fixture-target", release="release-1") if proof else None

        child = self.fixture.submit("product-child")
        child_lease = self.claim("reader")
        child_observation, root_observation = observe(child_lease), observe(self.lease)
        with project_copy(git=True) as host:
            activate_owned_route(host, build_route(host, "Record product transition", self.actor.actor_id).to_dict())
            with self.assertRaises(ValueError):
                add_approval(host, "external-write", "fixture", 5, actions=["factory-product-transition"],
                             resources=["factory:root-task:*"])
            for task_id in (child.task_id, self.task.task_id):
                grant = add_approval(host, "external-write", "fixture", 5, actions=["factory-product-transition"],
                                     resources=[f"factory:root-task:{task_id}"])
            settings = FactorySettings(self.fixture.runtime_url, host / "socket", host / "actors")
            profile = (host, self.task.repository_id, self.task.task_id, "fixture-target", child.task_id)
            with patch("getzilla_factory.server.load_actors", return_value={"product-test-token": self.actor}):
                client = TestClient(build_app(settings, product_profile=profile, product_evidence=verify))

            def post(lease, observation, kind="child_usage", revision=0):
                return client.post("/v1/product-transitions", headers={
                    "Authorization": "Bearer product-test-token", "Idempotency-Key": f"transition-{revision}",
                    "X-Correlation-ID": "product-test",
                }, json=dict(grant=dict(asdict(lease), expires_at=lease.expires_at.isoformat()),
                             kind=kind, expected_revision=revision, evidence_ref=observation))

            self.assertEqual(post(child_lease, child_observation).status_code, 403)
            self.assertEqual(post(self.lease, root_observation).status_code, 403)
            first = post(self.lease, child_observation)
            self.assertEqual(first.status_code, 200, first.text)
            self.assertEqual(first.json()["revision"], 1)
            self.assertEqual(post(self.lease, "model-says-ready", "target_observed", 1).status_code, 403)
            self.assertEqual(post(self.lease, "verified-acceptance", "acceptance", 1).json()["status"], "observing")
            self.assertEqual(post(self.lease, "verified-target", "target_observed", 2).json()["status"], "ready")
            self.assertEqual(post(self.lease, child_observation).json(), first.json())
            grant["expires_at"] = "2000-01-01T00:00:00+00:00"
            for ledger in (json.dumps([grant]), "[]"):
                approvals_path(host).write_text(ledger, encoding="utf-8")
                self.assertEqual(post(self.lease, child_observation).status_code, 403)
        self.assert_journal_count(3)
