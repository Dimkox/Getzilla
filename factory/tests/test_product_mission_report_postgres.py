"""Verify the configured mission attempt report with disposable PostgreSQL."""
import os
import unittest
import uuid


DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")
FOREIGN_REPOSITORY = "owner/foreign"


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ProductMissionReportPostgresTests(unittest.TestCase):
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
        self.task = self.submit("mission-root")
        self.actor, self.now = WORKER, NOW
        self.root_lease = self.claim("writer")
        self.assertEqual(self.root_lease.task_id, self.task.task_id)

    def submit(self, source, repository="owner/repository"):
        return self.fixture.submit(repository=repository, source=source).task

    def claim(self, role="reader", *, repository=None):
        from getzilla_factory.models import RunRole

        return self.fixture.service.claim(
            owner=self.actor.actor_id, role=RunRole(role), repositories=(repository or self.task.repository_id,),
            lease_seconds=60, actor=self.actor, now=self.now,
        )

    def observe_usage(self, lease, call, cost, *, tokens=0):
        return self.fixture.service.observe_usage(
            lease, provider_call_id=call, price_table_digest="2" * 64, cost_usd_micros=cost,
            token_units=tokens, output_bytes=0, actor=self.actor,
        )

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
            "fixture-foreign": Actor("foreign", "operator", scopes, frozenset({FOREIGN_REPOSITORY})),
        })), headers={"Authorization": "Bearer fixture-reader"})

    def test_deployment_idle_counts_other_repository_and_open_run(self):
        from scripts.getzilla_factory_report import DEPLOYMENT_IDLE_QUERY

        self.submit("deploy-other", repository=FOREIGN_REPOSITORY)
        with self.fixture_type.runtime_store()._transaction(consistent_read=True) as cursor:
            cursor.execute(DEPLOYMENT_IDLE_QUERY)
            observed = cursor.fetchall()
            cursor.execute("SELECT current_database()='factory_lab'")
            is_lab = cursor.fetchone()[0]
        # The same SQL must report exact counts independently of the test DB name.
        self.assertEqual(observed, [(is_lab, 2, 1, 0)])

    def test_product_report_summarizes_only_configured_mission_attempts(self):
        from getzilla_factory.models import FailureClass

        service = self.fixture.service
        child = self.submit("mission-child")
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
        unlisted = self.submit("mission-unlisted")
        self.assertEqual(self.claim("reader").task_id, unlisted.task_id)
        empty = self.submit("mission-empty")

        path = f"/v1/tasks/{self.task.task_id}/product-report"
        client = self.mission_client(child.task_id, empty.task_id)
        default = client.get(path).json()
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

    def test_product_report_reads_no_children_without_opt_in(self):
        # A roster query would fail to cast this value to a PostgreSQL UUID.
        client = self.mission_client("invalid-child")
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        default = client.get(path)
        disabled = client.get(path, params={"mission_attempts": False, "provider_usage": False})
        self.assertEqual(default.status_code, 200)
        self.assertEqual(disabled.status_code, 200)
        self.assertEqual(disabled.json(), default.json())
        self.assertNotIn("mission_attempts", default.json())
        self.assertNotIn("provider_usage", default.json())

    def test_product_report_distinguishes_zero_provider_usage_from_missing_observations(self):
        client = self.mission_client()
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        requested = {"provider_usage": True}
        no_observations = client.get(path, params=requested)
        self.assertEqual(no_observations.status_code, 200)
        expected = {
            "attempt_history_complete": True, "total_attempts": 1, "known_attempts": 1,
            "attempts_with_observations": 0, "known_subtotal_usd_micros": None,
        }
        self.assertEqual(no_observations.json().get("provider_usage"), expected)
        self.observe_usage(self.root_lease, "recorded-zero", 0)
        response = client.get(path, params=requested)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json().get("provider_usage"), dict(
            expected, attempts_with_observations=1, known_subtotal_usd_micros=0,
        ))

    def test_product_report_sums_exact_observed_mission_attempts_and_keeps_partial_usage(self):
        import psycopg
        from getzilla_factory.models import FailureClass

        child = self.submit("usage-child")
        failed = self.claim()
        self.assertEqual(failed.task_id, child.task_id)
        first = self.observe_usage(failed, "shared-call", 7, tokens=2)
        replay = self.observe_usage(failed, "shared-call", 7, tokens=2)
        self.assertTrue(first.created)
        self.assertFalse(replay.created)
        self.assertEqual(first.observation_id, replay.observation_id)
        self.assertTrue(self.observe_usage(failed, "equal-cost-call", 7, tokens=2).created)
        service = self.fixture.service
        service.release(failed, outcome=FailureClass.WORKER_LOST, actor=self.actor, now=self.now)
        retry = self.claim()
        self.assertEqual(retry.task_id, child.task_id)
        self.assertTrue(self.observe_usage(retry, "shared-call", 5).created)
        service.release(retry, outcome="completed", actor=self.actor, now=self.now)

        unlisted = self.submit("usage-unlisted")
        unrelated_run = self.claim()
        self.assertEqual(unrelated_run.task_id, unlisted.task_id)
        self.observe_usage(unrelated_run, "unlisted-usage", 30)
        foreign = self.submit("usage-foreign", FOREIGN_REPOSITORY)
        foreign_run = self.claim(repository=FOREIGN_REPOSITORY)
        self.assertEqual(foreign_run.task_id, foreign.task_id)
        self.observe_usage(foreign_run, "foreign-usage", 41)
        future = self.observe_usage(self.root_lease, "future-usage", 50)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.usage_observations SET observed_at=now()+interval '1 hour' WHERE observation_id=%s",
                        (future.observation_id,))

        client = self.mission_client(child.task_id)
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        expected = {
            "attempt_history_complete": True, "total_attempts": 3, "known_attempts": 3,
            "attempts_with_observations": 2, "known_subtotal_usd_micros": 19,
        }
        response = client.get(path, params={"provider_usage": True, "child_ids": unlisted.task_id})
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertIs(type(report["provider_usage"]["known_subtotal_usd_micros"]), int)
        self.assertEqual(report.pop("provider_usage", None), expected)
        self.assertNotIn("mission_attempts", report)
        self.assertEqual(report, client.get(path).json())
        self.assertIsNone(report["whole_product_cost_micros"])
        self.assertIsNone(report["cost_per_working_product_micros"])
        for value in (self.task.task_id, child.task_id, failed.run_id, retry.run_id,
                      unlisted.task_id, foreign.task_id, first.observation_id, "shared-call"):
            self.assertNotIn(value, response.text)

        mission = client.get(path, params={"mission_attempts": True})
        self.assertEqual(client.get(path, params={"mission_attempts": True, "provider_usage": False}).content,
                         mission.content)
        both = client.get(path, params={"mission_attempts": True, "provider_usage": True}).json()
        self.assertEqual(both.pop("provider_usage"), expected)
        self.assertEqual(both, mission.json())

        incomplete = self.mission_client(child.task_id, foreign.task_id).get(path, params={"provider_usage": True})
        self.assertEqual(incomplete.status_code, 200)
        self.assertEqual(incomplete.json().get("provider_usage"), dict(
            expected, attempt_history_complete=False, total_attempts=None,
        ))
        self.assertEqual(client.get(path, params={"provider_usage": True},
                                    headers={"Authorization": "Bearer fixture-foreign"}).status_code, 403)
        self.assertEqual(client.get(f"/v1/tasks/{child.task_id}/product-report",
                                    params={"provider_usage": True}).status_code, 404)

    def test_product_report_suppresses_mission_totals_for_absent_or_foreign_task(self):
        import psycopg

        foreign = self.submit("foreign-child", FOREIGN_REPOSITORY).task_id
        mismatched = self.submit("mismatched-intent", FOREIGN_REPOSITORY).task_id
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.tasks SET repository_id=%s WHERE task_id=%s",
                        (self.task.repository_id, mismatched))
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        for child in (str(uuid.uuid4()), foreign, mismatched):
            with self.subTest(child=child):
                response = self.mission_client(child).get(path, params={"mission_attempts": True})
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(child, response.text)
                self.assert_incomplete(response.json().get("mission_attempts"))

    def assert_incomplete(self, mission, *, expected=2, observed=1):
        self.assertEqual(mission, {
            "scope": "configured_mission", "complete": False, "expected_tasks": expected,
            "observed_tasks": observed, "total": None, "completed": None, "retries": None,
            "by_state": None, "completion_rate": None,
        })

    def test_product_report_mission_with_no_attempts_has_no_completion_rate(self):
        empty = self.submit("mission-empty-root")
        path = f"/v1/tasks/{empty.task_id}/product-report"
        response = self.mission_client(root=empty.task_id).get(path, params={
            "mission_attempts": True, "provider_usage": True,
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json().get("mission_attempts"), {
            "scope": "configured_mission", "complete": True, "expected_tasks": 1,
            "observed_tasks": 1, "total": 0, "completed": 0, "retries": 0,
            "by_state": {"leased": 0, "released": 0, "failed": 0, "expired": 0, "completed": 0},
            "completion_rate": None,
        })
        self.assertEqual(response.json().get("provider_usage"), {
            "attempt_history_complete": True, "total_attempts": 0, "known_attempts": 0,
            "attempts_with_observations": 0, "known_subtotal_usd_micros": None,
        })

    def test_product_report_suppresses_mission_totals_for_corrupt_child_history(self):
        import psycopg

        child = self.submit("mission-corrupt")
        run = self.claim("reader")
        self.assertEqual(run.task_id, child.task_id)
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        client = self.mission_client(child.task_id)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.attempts SET failure_class='worker_lost' WHERE run_id=%s", (run.run_id,))
        response = client.get(path, params={"mission_attempts": True})
        self.assertEqual(response.status_code, 200)
        self.assert_incomplete(response.json().get("mission_attempts"))

        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.attempts SET failure_class=NULL WHERE run_id=%s", (run.run_id,))
            cur.execute("INSERT INTO factory.attempts(attempt_id,task_id,run_id,attempt_no) VALUES (%s,%s,%s,2)",
                        (uuid.uuid4(), child.task_id, run.run_id))
        response = client.get(path, params={"mission_attempts": True})
        self.assertEqual(response.status_code, 200)
        self.assert_incomplete(response.json().get("mission_attempts"))

    def test_product_report_keeps_root_when_child_timestamp_cannot_decode(self):
        import psycopg

        child = self.submit("mission-undecodable")
        run = self.claim()
        self.assertEqual(run.task_id, child.task_id)
        sibling = self.submit("mission-valid-with-undecodable")
        self.assertEqual(self.claim().task_id, sibling.task_id)
        client = self.mission_client(child.task_id, sibling.task_id)
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        default = client.get(path, params={"attempt_details": True})
        self.assertEqual(default.status_code, 200)

        for timestamp in ("infinity", "10000-01-01 00:00:00+00"):
            with self.subTest(timestamp=timestamp):
                with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
                    cur.execute("UPDATE factory.attempts SET finished_at=%s::timestamptz WHERE run_id=%s",
                                (timestamp, run.run_id))
                self.assertEqual(client.get(path, params={"attempt_details": True}).json(), default.json())
                response = client.get(path, params={"attempt_details": True, "mission_attempts": True})
                self.assertEqual(response.status_code, 200)
                report = response.json()
                self.assert_incomplete(report.pop("mission_attempts"), expected=3, observed=2)
                self.assertEqual(report, default.json())

    def test_product_report_requires_terminal_timestamps_for_completed_child(self):
        import psycopg

        child = self.submit("mission-unclosed-completion")
        run = self.claim()
        self.assertEqual(run.task_id, child.task_id)
        self.observe_usage(run, "invalid-completion-usage", 13)
        root_client = self.mission_client(root=child.task_id)
        root_path = f"/v1/tasks/{child.task_id}/product-report"
        valid = root_client.get(root_path)
        self.assertEqual(valid.status_code, 200)
        self.assertTrue(valid.json()["attempts"]["root_history_complete"])
        self.assertEqual(valid.json()["attempts"]["states"], ["leased"])
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("UPDATE factory.runs SET state='completed' WHERE run_id=%s", (run.run_id,))
        path = f"/v1/tasks/{self.task.task_id}/product-report"
        response = self.mission_client(child.task_id).get(path, params={"mission_attempts": True, "provider_usage": True})
        self.assertEqual(response.status_code, 200)
        self.assert_incomplete(response.json()["mission_attempts"])
        self.assertEqual(response.json().get("provider_usage"), {
            "attempt_history_complete": False, "total_attempts": None, "known_attempts": 1,
            "attempts_with_observations": 0, "known_subtotal_usd_micros": None,
        })
        default = root_client.get(root_path).json()
        self.assertEqual(default["attempts"]["states"], ["completed"])
        self.assertFalse(default["attempts"]["root_history_complete"])
        self.assertFalse(default["attempts"]["complete"])
        self.assertIsNone(default["attempts"]["total"])
        self.assertIsNone(default["attempts"]["completed"])
        report = root_client.get(root_path, params={"mission_attempts": True}).json()
        self.assert_incomplete(report.pop("mission_attempts"), expected=1, observed=0)
        self.assertEqual(report, default)

    def test_product_report_suppresses_mission_totals_when_child_exceeds_attempt_limit(self):
        import psycopg

        child = self.submit("mission-over-limit")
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
        self.assert_incomplete(response.json()["mission_attempts"])
