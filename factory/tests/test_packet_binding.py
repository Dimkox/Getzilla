"""Poll twice through the real intake, claim and packet paths. Substitute SQL and external I/O."""
import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from factory.tests.test_contracts import NOW
from factory.tests.test_github_intake_context import BASE
from factory.tests.test_workflow_claim import ClaimCursor
from getzilla_factory import launcher, packet_client, packet_scope
from getzilla_factory.models import Actor, RunRole
from getzilla_factory.store import AuthorityError, PostgresFactoryStore
from getzilla_factory.worker import FactoryWorker
from getzilla_factory.workflow import WorkflowRejected

REPO = "Dimkox/Getzilla"


class LabCursor(ClaimCursor):
    allowed = True
    available = True
    database = "factory_lab"
    now = NOW
    issuer = "claw-operator"

    def execute(self, sql, params=()):
        super().execute(sql, params)
        if "SELECT current_database()" in sql:
            self.one = (self.database,)
        elif "pg_try_advisory_xact_lock" in sql:
            self.one = (self.available,)
        elif "factory.m0_exception_valid" in sql:
            self.one = (self.allowed,)
        elif "WHERE i.idempotency_key" in sql:
            self.one = None
        elif "COALESCE(max(generation)" in sql:
            self.one = (1,)
        elif "INSERT INTO factory.accepted_intents" in sql:
            self.body = json.loads(params[-1])
        elif "INSERT INTO factory.tasks" in sql:
            self.issuer = params[-1]
            self.rows.append((str(params[0]), "queued", None, self.body))
            self.one = (NOW + timedelta(hours=1),)
        elif "ORDER BY t.generation DESC" in sql:
            if not self.rows:
                self.one = None
                return
            task_id, state, _, body = self.rows[-1]
            self.one = (task_id, state, self.issuer, self.body["intent_digest"], self.body["intent_digest"],
                        self.body["idempotency_key"], body, self.now)
        elif "FROM factory.tasks t WHERE" in sql and self.one:
            self.one = (self.one[0], REPO, *self.one[2:])
        elif "WHERE t.task_id=%s AND t.current_run_id" in sql:
            self.one = (REPO, self.body["intent_digest"], self.deadline, self.body)
        elif "WHERE t.task_id=%s" in sql:
            self.one = (params[0], REPO, "leased", 1, self.body["intent_digest"], self.body["intent_digest"],
                        self.deadline)

    def fetchall(self):
        if "capacity_eligible_repositories" in self.last_sql:
            return [(REPO,)]
        return super().fetchall()


class PacketBindingTests(unittest.TestCase):
    def setUp(self):
        from factory.tests.test_github_intake_runner import FactoryIntakeRunnerTests, feed
        from factory.tests.test_launcher import model_worker_profile_data, write_profile
        from factory.tests.test_workflow_claim import AtomicClaimTests
        from getzilla_factory.packet_install import install_profile

        fixture = AtomicClaimTests()
        runner = self.runner = FactoryIntakeRunnerTests()
        for case in (fixture, runner):
            self.addCleanup(case.doCleanups)
            case.setUp()
        fixture.rows.clear()
        self.sql = fixture.cursor = LabCursor(fixture.rows)
        self.store = fixture.store
        self.store.execution_material = PostgresFactoryStore.execution_material.__get__(self.store)
        runner.store = self.store
        runner.issues = [feed.issue(number=857, title=packet_scope.TITLE, body=packet_scope.BODY)]
        profile = model_worker_profile_data(runner.root)
        profile["model"].update(model_id=packet_client.MODEL, proxy_socket=packet_client.PROXY)
        profile["selection"]["provider"]["model_id"] = packet_client.MODEL
        self.target = runner.root / "packet.json"
        install_profile(write_profile(runner.root, profile), self.target)
        self.profile = launcher.load_worker_profile(self.target)
        self.settings = SimpleNamespace(worker_id="claw-worker", worker_repository=REPO, database_url="fixture")
        self.env = {"FACTORY_PACKET_BASE": BASE, "FACTORY_WORKER_ISOLATION": "bubblewrap"}

    def compose(self):
        with patch.dict(os.environ, self.env, clear=True), patch.object(
            PostgresFactoryStore, "_transaction", self.store._transaction
        ):
            new = launcher._worker_store(self.settings, self.profile, self.runner.root)
        self.store.workflow_boundary = new.workflow_boundary
        actor = Actor("claw-worker", "worker", frozenset({"task:execute", "task:claim"}), frozenset({REPO}))
        from getzilla_factory.service import FactoryService
        service = FactoryService(self.store, execution_registry=self.profile.registry)
        return FactoryWorker(service, actor=actor, repository=REPO, role=RunRole.WRITER,
                             selection=self.profile.selection, lease_seconds=300)

    def test_two_polls_one_task_and_one_fenced_execution(self):
        worker = self.compose()
        self.assertEqual(worker.step(NOW).transition, "idle")
        for _ in range(2):
            self.assertEqual(self.runner.invoke(0)[1]["submitted"], 1)
        self.assertEqual(len(self.sql.rows), 1)
        result = worker.step(NOW)
        self.assertEqual(result.transition, "prepared", result)
        self.assertEqual(result.task_id, self.sql.rows[0][0])
        self.assertEqual(worker.step(NOW).transition, "idle")
        self.assertEqual(self.sql.lease_count, 1)
        packet, = self.store.packets.values()
        packet_scope.verify_packet(packet, packet_scope.PROMPT.decode())
        self.assertEqual(packet.authority.exact_base_sha, BASE)
        self.assertEqual(packet.capability_policy.allowed_paths, tuple(sorted(packet_scope.NODE.files)))
        key, = [p for q, p in self.sql.calls if "SELECT pg_advisory_xact_lock" in q]
        self.assertEqual(key, (REPO + "\x1fgithub_issue_projection\x1fdimkox/getzilla/issues/857",))
        self.assertIn(key, [p for q, p in self.sql.calls if "pg_try_advisory_xact_lock" in q])

    def test_competing_steps_cannot_prepare_twice(self):
        workers = self.compose(), self.compose()
        self.runner.invoke(0)
        together = Barrier(2)
        def claim(worker):
            together.wait(timeout=10)
            return worker.step(NOW).transition

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(claim, workers), ["idle", "prepared"])
        self.assertEqual(self.sql.lease_count, 1)

    def test_only_installed_lab_worker(self):
        for field in ("worker_id", "worker_repository"):
            with patch.object(self.settings, field, "other"), self.assertRaises(ValueError):
                self.compose()
        for env in ({"FACTORY_PACKET_BASE": ""}, {"FACTORY_WORKFLOW_ROOT_TASK": "another"},
                    {"FACTORY_WORKER_ISOLATION": ""}):
            with patch.dict(self.env, env), self.assertRaises(ValueError):
                self.compose()
        with patch.object(self.sql, "database", "other"), self.assertRaises(AuthorityError) as caught:
            self.compose()
        self.assertIn("factory_lab", str(caught.exception))

    def test_superseded_request_fails_before_lease_or_capacity(self):
        worker = self.compose()
        self.runner.invoke(0)
        original = self.store.claim

        def supersede(*args, **kwargs):
            task, state, run, body = self.sql.rows[0]
            self.sql.rows.append(("00000000-0000-0000-0000-000000000123", state, run, body))
            return original(*args, **kwargs)

        with patch.object(self.store, "claim", supersede):
            self.assertEqual(worker.step(NOW).reason, "task-mapping")
        self.assertFalse(any("capacity_eligible" in sql for sql, _ in self.sql.calls))
        self.assertEqual(self.sql.lease_count, 0)

    def test_revalidate_on_claim_and_never_fall_back_to_old_generation(self):
        worker = self.compose()
        self.runner.invoke(0)
        boundary = self.store.workflow_boundary
        candidate = boundary.candidate(self.sql, packet_scope.NODE.node_key)
        for key, value in (("allowed", False), ("available", False), ("issuer", "other"),
                           ("now", NOW + timedelta(days=500))):
            with patch.object(self.sql, key, value), self.assertRaises(WorkflowRejected):
                boundary.validate(self.sql, candidate, "claw-worker", candidate.factory_task_id)
        for field in ("source_digest", "spec_digest", "intent_digest", "idempotency_key"):
            with patch.dict(self.sql.body, {field: "0" * 64}), self.assertRaises(WorkflowRejected):
                boundary.validate(self.sql, candidate, "claw-worker", candidate.factory_task_id)
        with patch.dict(self.env, FACTORY_PACKET_BASE="a" * 40):
            self.assertEqual(self.compose().step(NOW).transition, "idle")
        self.compose()
        self.sql.rows.append((candidate.factory_task_id, "cancelled", None, self.sql.body))
        self.assertEqual(worker.step(NOW).reason, "packet-inactive")
        self.assertEqual(self.sql.lease_count, 0)
