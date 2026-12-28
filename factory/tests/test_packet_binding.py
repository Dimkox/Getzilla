"""Poll twice through the real intake, claim and packet paths. Substitute SQL and external I/O."""
import json
import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from factory.tests import packet_fixture as fixture_issue
from factory.tests.test_contracts import NOW
from factory.tests.test_github_intake_context import BASE
from factory.tests.test_workflow_claim import ClaimCursor
from getzilla_factory import launcher, packet_client, packet_scope, server
from getzilla_factory.models import Actor, RunRole
from getzilla_factory.store import AuthorityError, PostgresFactoryStore
from getzilla_factory.worker import WORKER_SCOPES
from getzilla_factory.workflow import WorkflowRejected

REPO = "Dimkox/Getzilla"


class LabCursor(ClaimCursor):
    allowed = True
    available = True
    database = "factory_lab"
    now = NOW
    issuer = "claw-operator"
    kind = "operator"
    expired = False

    def latest(self, sql, params):
        # Execute the loader query, including the predicates and the generation order.
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("ATTACH ':memory:' AS factory")
            db.create_function("current_database", 0, lambda: self.database)
            db.create_function("clock_timestamp", 0, lambda: self.now.timestamp())
            db.execute("""CREATE TABLE factory.tasks(task_id,state,intake_actor_id,packet_digest,intent_id,
                       intake_actor_kind,deadline_at,repository_id,source_id,source_type,generation)""")
            db.execute("""CREATE TABLE factory.accepted_intents(intent_id,intent_digest,idempotency_key,
                       body,repository_id,source_id,source_type,source_digest,exact_base_sha,spec_digest,
                       policy_digest,governance_digest,architecture_digest)""")
            for generation, (task, state, _, body) in enumerate(self.rows):
                source = REPO, body["source_id"], "github_issue_projection"
                deadline = self.now.timestamp() + (0 if self.expired else 60)
                db.execute("INSERT INTO factory.tasks VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (task, state, self.issuer, body["intent_digest"], generation, self.kind,
                            deadline, *source, generation))
                db.execute("INSERT INTO factory.accepted_intents VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (generation, body["intent_digest"], body["idempotency_key"], json.dumps(body),
                            *source, body["source_digest"], BASE, body["spec_digest"], body["policy_digest"],
                            body["governance"]["governance_digest"], body["architecture"]["architecture_digest"]))
            row = db.execute(sql.replace("%s", "?"), params).fetchone()
            if "SELECT 1 FROM factory.tasks" in sql:
                return row
            return (*row[:-2], json.loads(row[-2]), self.now) if row else None

    def execute(self, sql, params=()):
        super().execute(sql, params)
        self.params = params
        if "SELECT current_database()" in sql:
            self.one = (self.database,)
        elif "pg_try_advisory_xact_lock" in sql:
            self.one = (self.available,)
        elif "factory.m0_exception_valid" in sql:
            self.one = (self.allowed,)
        elif "SELECT factory.execution_start(" in sql:
            self.one = (True,)
        elif "WHERE i.idempotency_key" in sql:
            self.one = None
        elif "COALESCE(max(generation)" in sql:
            self.one = (len(self.rows) + 1,)
        elif "SELECT factory.execution_recovery_cancel_task" in sql:
            self.one = ("already_terminal",)
        elif "INSERT INTO factory.accepted_intents" in sql:
            self.body = json.loads(params[-1])
        elif "INSERT INTO factory.tasks" in sql:
            self.issuer = params[-1]
            self.rows.append((str(params[0]), "queued", None, self.body))
            self.one = (NOW + timedelta(hours=1),)
        elif "WITH latest AS" in sql or "SELECT 1 FROM factory.tasks" in sql:
            self.one = self.latest(sql, params)
        elif "FROM factory.tasks t WHERE" in sql and self.one:
            self.one = (self.one[0], REPO, *self.one[2:])
        elif "WHERE t.task_id=%s AND t.current_run_id" in sql:
            body = next(row[3] for row in self.rows if row[0] == params[0])
            self.one = (REPO, body["intent_digest"], self.deadline, body)
        elif "WHERE t.task_id=%s" in sql:
            body = next(row[3] for row in self.rows if row[0] == params[0])
            self.one = (params[0], REPO, "leased", 1, body["intent_digest"], body["intent_digest"],
                        self.deadline)

    def fetchall(self):
        if "SELECT task_id FROM factory.tasks WHERE" in self.last_sql and "state NOT IN" in self.last_sql:
            return [(row[0],) for row in self.rows if row[1] in {"queued", "needs_human"}
                    and row[3]["source_id"] == self.params[2]]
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
        runner.issues = [feed.issue(number=857, title=fixture_issue.TITLE, body=fixture_issue.BODY)]
        runner.environment["FACTORY_PACKET_BASE"] = BASE
        runner.event = feed.event(fixture_issue.LABEL[0], at=fixture_issue.LABEL[1])
        self.enterContext(patch.object(packet_scope, "LEDGER", runner.state))
        self.enterContext(patch("scripts.getzilla_factory_intake.schedule_guard", return_value="stable"))
        profile = model_worker_profile_data(runner.root)
        profile["model"].update(model_id=packet_client.MODEL, proxy_socket=packet_client.PROXY)
        profile["selection"]["provider"]["model_id"] = packet_client.MODEL
        self.target = runner.root / "packet.json"
        install_profile(write_profile(runner.root, profile), self.target)
        self.profile = launcher.load_worker_profile(self.target)
        self.settings = SimpleNamespace(worker_id="claw-worker", worker_repository=REPO, database_url="fixture",
                                        actors_file=runner.config)
        self.env = {"FACTORY_PACKET_BASE": BASE, "FACTORY_WORKER_ISOLATION": "bubblewrap",
                    "FACTORY_WORKER_PROFILE_FILE": str(self.target),
                    "FACTORY_WORKER_WORKFLOW_ROOT": str(runner.root)}

    def compose(self):
        with patch.dict(os.environ, self.env, clear=True), patch.object(
            PostgresFactoryStore, "_transaction", self.store._transaction
        ):
            new = launcher._worker_store(self.settings, self.profile, self.runner.root)
        self.store.workflow_boundary = new.workflow_boundary
        actor = Actor("claw-worker", "worker", WORKER_SCOPES | {"task:budget"}, frozenset({REPO}))
        from getzilla_factory.service import FactoryService
        from getzilla_factory.worker import FactoryWorker
        service = FactoryService(self.store, execution_registry=self.profile.registry)
        return FactoryWorker(service, actor=actor, repository=REPO, role=RunRole.WRITER,
                             selection=self.profile.selection, lease_seconds=300)

    def settings_for_launch(self):
        return launcher.FactorySettings("fixture", self.runner.root / "control.sock", self.runner.config,
                                        "fixture-attestation", True, worker_id="claw-worker",
                                        worker_repository=REPO, worker_recovery_actor_id="recovery")

    def launched_worker(self):
        actor = Actor("claw-worker", "worker", WORKER_SCOPES | {"task:budget"}, frozenset({REPO}))
        recovery = Actor("recovery", "operator", frozenset({"factory:reconcile"}), frozenset({"*"}))
        actors = {a.actor_id: a for a in (actor, recovery)}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(launcher.FactorySettings, "from_environment", return_value=self.settings_for_launch()),
            patch.object(launcher, "_worker_actor", return_value=(actors, actor, self.target, "fixture")),
            patch.object(launcher, "private_runtime_root"),
            patch.object(launcher, "validate_writer_boundary"),
            patch.object(launcher, "configured_writer_confine"),
            patch.object(launcher, "ModelProxyLock"),
            patch.object(launcher, "default_writer_port"),
            patch.object(launcher, "compose_trusted_runtime"),
            patch.object(launcher, "WorkspaceJanitor"),
            patch.object(launcher.httpx, "Client"),
            patch.object(server, "_runtime_readiness", return_value={"session_user": "runtime"}),
            patch("getzilla_factory.store.PostgresArtifactAttestationStore") as attest,
            patch.object(PostgresFactoryStore, "_transaction", self.store._transaction),
        ):
            attest.return_value.readiness.return_value = dict(database_role="factory_artifact_attestor",
                                                             session_user="attestor")
            worker = launcher.worker_from_environment().worker
        store = worker.service.store
        self.assertEqual(store.database_url, self.settings_for_launch().database_url)
        self.assertIs(type(store.workflow_boundary), packet_scope.PacketBoundary)
        for name in ("_transaction", "_command_replay", "_record_command", "_is_killed", "_apply_task_transition",
                     "_event", "_audit", "_lock_grant"):
            self.enterContext(patch.object(store, name, getattr(self.store, name)))
        return worker

    def test_linux_reader_timeout_resumes_one_admission_across_committed_pin(self):
        import subprocess
        from getzilla_factory import github_reader
        from getzilla_factory.github_intake import initialize_admission_state
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH

        ledger = packet_scope.ledger_for(LINUX_ONLY_BRANCH)
        initialize_admission_state(ledger)
        self.runner.environment.update(FACTORY_PACKET_BASE_REF=LINUX_ONLY_BRANCH,
                                       FACTORY_LINUX_ONLY_ISSUE="857", FACTORY_INTAKE_LEDGER=str(ledger))
        self.runner.reply = lambda: json.dumps({"ref": "refs/heads/" + LINUX_ONLY_BRANCH,
                                               "object": {"type": "commit", "sha": BASE}}).encode()
        respond = self.runner.respond

        def pins():
            return db.execute("SELECT * FROM issue_admission").fetchall()

        def interrupt(argv, **kwargs):
            path = argv[-1].split("?")[0]
            if (stage == "scan" or (stage == "current" and path.endswith("/issues/857")
                                    and any(p.endswith("/events") for p in self.runner.requests))
                    or (stage in ("pin", "delivery") and path == github_reader._LINUX
                        and bool(pins()) == (stage == "delivery"))):
                raise subprocess.TimeoutExpired(argv, 15, stderr=b"test-only-operator-token")
            return respond(argv, **kwargs)

        with (closing(sqlite3.connect(ledger)) as db,
              patch.object(self.store, "intake", wraps=self.store.intake) as submit):
            self.runner.respond = interrupt
            for stage in ("scan", "current", "pin", "delivery"):
                self.runner.requests.clear()
                result = self.runner.invoke(1, scheduled=True)[1]
                self.assertEqual(result, dict(submitted=0, skipped=int(stage != "scan"), rejected=1,
                    rejections=[dict(issue_number=857, stage=stage, reason_code="github_reader_timeout")]))
                self.assertEqual(len(pins()), int(stage == "delivery"))
                self.assertFalse(self.sql.rows)
                submit.assert_not_called()
            pinned = pins()
            self.runner.respond = respond
            for count in (1, 2):
                self.runner.requests.clear()
                self.assertEqual(self.runner.invoke(0, scheduled=True)[1], dict(submitted=1, skipped=0, rejected=0))
                self.assertEqual(submit.call_count, count)
                self.assertEqual(pins(), pinned)
                self.assertEqual(sum(p.endswith("/events") for p in self.runner.requests), 2)
                self.assertEqual(self.runner.requests[-1], github_reader._LINUX)
                self.assertEqual(len(self.sql.rows), 1)
            self.assertEqual(sum("INSERT INTO factory.tasks" in q for q, _ in self.sql.calls), 1)
            first, replay = (c.args[0] for c in submit.call_args_list)
            self.assertEqual((first.request_id, first.idempotency_key), (replay.request_id, replay.idempotency_key))

    def test_same_commit_main_and_linux_admit_distinct_tasks_and_worker_claims(self):
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
        from getzilla_factory.github_intake import initialize_admission_state

        self.runner.invoke(0, scheduled=True)
        main_task, _, _, main_body = self.sql.rows[0]
        main_issue, main_context = packet_scope.read_admissions()[0]
        main_ledger = self.runner.state
        original_pin = main_ledger.read_bytes()
        linux_ledger = packet_scope.ledger_for(LINUX_ONLY_BRANCH)
        initialize_admission_state(linux_ledger)
        self.runner.environment.update(FACTORY_PACKET_BASE_REF=LINUX_ONLY_BRANCH,
                                       FACTORY_INTAKE_LEDGER=str(linux_ledger))
        self.runner.requests.clear()
        before = linux_ledger.read_bytes()
        self.runner.invoke(2, scheduled=True)
        self.assertEqual(self.runner.requests, [])
        self.assertEqual(linux_ledger.read_bytes(), before)
        self.assertEqual(len(self.sql.rows), 1)
        self.runner.environment["FACTORY_LINUX_ONLY_ISSUE"] = "857"
        from factory.tests.test_github_intake_runner import feed
        self.runner.issues.append(feed.issue(number=963, title="Historical backlog", body=fixture_issue.OTHER_BODY))
        self.runner.requests.clear()
        self.runner.reply = lambda: json.dumps({"ref": "refs/heads/" + LINUX_ONLY_BRANCH,
                                               "object": {"type": "commit", "sha": BASE}}).encode()
        # The real poller, authenticated Factory service and SQL loader receive the distinct source.
        self.runner.invoke(0, scheduled=True)
        self.assertEqual(len(self.sql.rows), 2)
        self.assertNotIn("/repos/dimkox/getzilla/issues", self.runner.requests)
        self.assertFalse(any("/963" in path for path in self.runner.requests))
        linux_task, _, _, linux_body = self.sql.rows[1]
        linux_issue, linux_context = packet_scope.read_admissions(base_ref=LINUX_ONLY_BRANCH)[0]
        self.assertEqual(main_issue, linux_issue)
        self.assertEqual(main_ledger.read_bytes(), original_pin)
        self.assertNotEqual(main_task, linux_task)
        for key in ("source_id", "route_id", "change_id", "spec_digest", "idempotency_key"):
            self.assertNotEqual(main_body[key], linux_body[key])
        self.assertEqual(main_body["exact_base_sha"], linux_body["exact_base_sha"])
        self.assertEqual(packet_scope.expected(BASE, linux_issue, base_ref=LINUX_ONLY_BRANCH)["source_id"],
                         linux_body["source_id"])
        self.assertFalse(packet_scope.historical_pin(
            dict(packet_version=2, title=linux_issue.plan.title, body=linux_issue.body, context=linux_context),
            linux_issue, BASE, base_ref=LINUX_ONLY_BRANCH))
        from getzilla_factory.github_intake import packet_envelope
        with self.assertRaises(WorkflowRejected):
            packet_scope.historical_pin(packet_envelope(main_issue, main_context), main_issue, BASE,
                                        base_ref=LINUX_ONLY_BRANCH)
        main_boundary = packet_scope.lab_boundary(BASE, self.store._verify_m0_authority, self.runner.config)
        linux_boundary = packet_scope.lab_boundary(BASE, self.store._verify_m0_authority, self.runner.config,
                                                  base_ref=LINUX_ONLY_BRANCH, issue_number=857)
        self.assertEqual(main_boundary.candidate(self.sql, main_issue.plan.node_key).factory_task_id, main_task)
        self.assertEqual(linux_boundary.candidate(self.sql, linux_issue.plan.node_key).factory_task_id, linux_task)
        other_boundary = packet_scope.lab_boundary(BASE, self.store._verify_m0_authority, self.runner.config,
                                                  base_ref=LINUX_ONLY_BRANCH, issue_number=963)
        with self.assertRaisesRegex(WorkflowRejected, "^packet-unavailable$"):
            other_boundary._load_current(self.sql)
        # A main-only process cannot load Linux input even if it shares the commit.
        self.assertNotEqual(main_boundary._load_current(self.sql)["authority_digest"],
                            linux_boundary._load_current(self.sql)["authority_digest"])
        self.runner.environment["FACTORY_INTAKE_LEDGER"] = str(main_ledger)
        self.runner.invoke(2, scheduled=True)
        self.assertEqual(main_ledger.read_bytes(), original_pin)
        self.assertEqual(len(self.sql.rows), 2)
        self.runner.environment["FACTORY_INTAKE_LEDGER"] = str(linux_ledger)
        self.runner.invoke(0, scheduled=True)
        self.assertEqual(len(self.sql.rows), 2)
        self.env.update(FACTORY_PACKET_BASE_REF=LINUX_ONLY_BRANCH, FACTORY_LINUX_ONLY_ISSUE="857")
        worker = self.launched_worker()
        result = worker.step(NOW)
        self.assertEqual(result.transition, "prepared", result)
        self.assertEqual(result.task_id, linux_task)
        from getzilla_factory.execution_contracts import TaskPacketV1
        raw, = [p[-2] for q, p in self.sql.calls if "SELECT factory.execution_start(" in q]
        data = json.loads(raw)
        digest = data.pop("packet_digest")
        packet = TaskPacketV1.from_dict(data)
        self.assertEqual(packet.packet_digest, digest)
        self.assertEqual(packet_scope.verify_packet(packet, fixture_issue.PROMPT.decode(),
                                                   base_ref=LINUX_ONLY_BRANCH), linux_issue)
        with self.assertRaises(WorkflowRejected):
            packet_scope.verify_packet(packet, fixture_issue.PROMPT.decode())
        with patch.dict(os.environ, self.env, clear=True):
            # The model writer uses the trusted default, not a second profile resolver.
            self.assertEqual(packet_scope.verify_packet(packet, fixture_issue.PROMPT.decode()), linux_issue)
            with self.assertRaises(WorkflowRejected):
                packet_scope.verify_packet(packet, fixture_issue.PROMPT.decode(), number=963)
            with patch.dict(os.environ, FACTORY_LINUX_ONLY_ISSUE="963"), self.assertRaises(WorkflowRejected):
                packet_scope.verify_packet(packet, fixture_issue.PROMPT.decode())
        self.assertEqual(self.sql.rows[0][1], "queued")

    def test_server_uses_same_packet_for_installed_profile(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(launcher.FactorySettings, "from_environment", return_value=self.settings_for_launch()),
            patch("getzilla_factory.store.PostgresArtifactAttestationStore"),
            patch.object(launcher, "compose_trusted_runtime"),
            patch.object(server, "build_app", side_effect=RuntimeError("captured")) as build,
            self.assertRaisesRegex(RuntimeError, "captured"),
        ):
            os.environ.pop("FACTORY_WORKER_ISOLATION")
            server.main()
        boundary = build.call_args.kwargs["packet_boundary"]
        self.assertIs(type(boundary), packet_scope.PacketBoundary)
        self.runner.invoke(0, scheduled=True)
        candidate = boundary.candidate(self.sql, fixture_issue.NODE.node_key)
        self.assertEqual(candidate.factory_task_id, self.sql.rows[0][0])

    def test_restored_empty_ledger_cannot_reissue_packet_on_new_base(self):
        from factory.tests.test_github_intake_runner import context, feed
        runner = self.runner
        runner.environment["FACTORY_PACKET_BASE"] = BASE
        runner.operator.update(scopes=["task:submit"], repositories=[REPO])
        runner.save_actor()
        runner.event = feed.event(38921588843, at="2026-12-10T17:43:20Z")
        backup = runner.state.read_bytes()
        with patch("scripts.getzilla_factory_intake.schedule_guard", return_value="stable"):
            for _ in range(2):
                runner.invoke(0, scheduled=True)
            self.assertEqual(len(self.sql.rows), 1)
            task, _, lease, body = self.sql.rows[0]
            runner.environment["FACTORY_PACKET_BASE"] = "a" * 40
            runner.reply = lambda: context.answer("a" * 40)
            for state in ("queued", "leased", "ready_for_human"):
                with self.subTest(state=state):
                    first = [(task, state, lease, body), ("later", "dead", None, body)]
                    self.sql.rows[:] = first
                    runner.state.write_bytes(backup)
                    runner.invoke(2, scheduled=True)
                    self.assertEqual(self.sql.rows, first)
            self.assertEqual(sum("INSERT INTO factory.tasks" in q for q, _ in self.sql.calls), 1)

    def test_new_base_after_needs_human_supersedes_once_and_replays(self):
        from factory.tests.test_github_intake_runner import context, feed
        from getzilla_factory.models import TaskStatus
        from getzilla_factory.state import TransitionOperation
        from getzilla_factory.store import TerminalizationResult
        from scripts.getzilla_factory_intake import retry_packet

        runner = self.runner
        runner.environment["FACTORY_PACKET_BASE"] = BASE
        runner.operator.update(scopes=["task:submit"], repositories=[REPO])
        runner.save_actor()
        runner.event = feed.event(38921588843, at="2026-12-10T17:43:20Z")
        with patch("scripts.getzilla_factory_intake.schedule_guard", return_value="stable"):
            runner.invoke(0, scheduled=True)
            task, _, lease, body = self.sql.rows[0]
            self.sql.rows[0] = (task, "needs_human", lease, body)
            retry_packet(runner.state, lambda: BASE)
            runner.environment["FACTORY_PACKET_BASE"] = "a" * 40
            runner.reply = lambda: context.answer("a" * 40)

            def supersede(cursor, old, target):
                self.assertEqual((old, target), (task, TaskStatus.SUPERSEDED))
                self.sql.rows[0] = (task, target.value, lease, body)
                return TerminalizationResult(True, False, TaskStatus.NEEDS_HUMAN, TransitionOperation.SUPERSEDE)

            with patch.object(self.store, "_terminalize_task", side_effect=supersede) as terminal:
                for _ in range(2):
                    runner.invoke(0, scheduled=True)
                terminal.assert_called_once()
            self.assertEqual([row[1] for row in self.sql.rows], ["superseded", "queued"])
            self.assertEqual([p[5] for q, p in self.sql.calls if "INSERT INTO factory.tasks" in q], [1, 2])

    def test_two_polls_one_task_and_one_fenced_execution(self):
        worker = self.launched_worker()
        self.assertEqual(worker.step(NOW).transition, "idle")
        for _ in range(2):
            self.assertEqual(self.runner.invoke(0, scheduled=True)[1]["submitted"], 1)
        self.assertEqual(len(self.sql.rows), 1)
        result = worker.step(NOW)
        self.assertEqual(result.transition, "prepared", result)
        self.assertEqual(result.task_id, self.sql.rows[0][0])
        self.assertEqual(worker.step(NOW).transition, "idle")
        self.assertEqual(self.sql.lease_count, 1)
        from getzilla_factory.execution_contracts import TaskPacketV1
        (start, raw), = [(i, p[-2]) for i, (q, p) in enumerate(self.sql.calls) if "SELECT factory.execution_start(" in q]
        data = json.loads(raw)
        digest = data.pop("packet_digest")
        packet = TaskPacketV1.from_dict(data)
        self.assertEqual(packet.packet_digest, digest)
        material, = [i for i, (q, _) in enumerate(self.sql.calls[:start])
                     if "SELECT t.repository_id,t.packet_digest,t.deadline_at,i.body" in q]
        # workflow_context and start_execution must each check current authority.
        self.assertEqual(sum("factory.m0_exception_valid" in q for q, _ in self.sql.calls[material:start]), 2)
        packet_scope.verify_packet(packet, fixture_issue.PROMPT.decode())
        self.assertEqual(packet.authority.exact_base_sha, BASE)
        self.assertEqual(packet.capability_policy.allowed_paths, tuple(sorted(fixture_issue.NODE.files)))
        key, = [p for q, p in self.sql.calls if "SELECT pg_advisory_xact_lock" in q]
        self.assertEqual(key, (REPO + "\x1fgithub_issue_projection\x1fdimkox/getzilla/issues/857",))
        self.assertIn(key, [p for q, p in self.sql.calls if "pg_try_advisory_xact_lock" in q])
        grant, = [i for i, (q, _) in enumerate(self.sql.calls) if "INSERT INTO factory.runs" in q]
        lock, = [i for i, (q, p) in enumerate(self.sql.calls[:grant])
                 if "FOR UPDATE SKIP LOCKED" in q and p[1] == result.task_id]
        self.assertTrue(any("WITH latest AS" in q for q, _ in self.sql.calls[lock + 1:grant]))

    def test_many_criteria_share_the_complete_specification_and_do_not_block_the_queue(self):
        from factory.tests.test_github_intake_runner import feed
        worker = self.compose()
        criteria = "\n".join(f"AC-{n:03} Criterion {n}" for n in range(1, 21))
        body = fixture_issue.BODY.replace("AC-001", criteria)
        body += "x" * (56310 - len(body.encode()))
        self.runner.issues[0]["body"] = body
        self.runner.issues.append(feed.issue(number=963, body=fixture_issue.OTHER_BODY))
        self.runner.events = {963: feed.event(42)}
        self.runner.invoke(0, scheduled=True)
        first = worker.step(NOW)
        self.assertEqual(first.transition, "prepared", first)
        context = self.store.workflow_context(first.grant.lease)
        self.assertEqual(context["specification"], body)
        self.assertEqual(set(context["requirements"]), {f"AC-{n:03}" for n in range(1, 21)})
        self.assertNotIn(body, context["requirements"].values())
        task, _, _, intent = self.sql.rows[0]
        self.sql.rows[0] = task, "ready_for_human", None, intent
        second = worker.step(NOW)
        self.assertEqual(second.transition, "prepared", second)
        self.assertEqual(second.task_id, self.sql.rows[1][0])

    def test_unsupported_criteria_or_scope_never_get_a_pin_or_lease(self):
        from factory.tests.test_github_intake_runner import feed
        worker = self.compose()
        criteria = " ".join(f"AC-{n:03}" for n in range(1, 65))
        self.runner.issues = [
            feed.issue(number=901, body=fixture_issue.BODY.replace("AC-001", criteria + " AC-065")),
            # Escaped Unicode in the mandatory scope can exceed 1 MiB even
            # when the UTF-8 prompt itself fits the packet.
            feed.issue(number=902, body=fixture_issue.BODY + "😀" * 50000),
            feed.issue(number=903, body=fixture_issue.BODY.replace("AC-001", criteria)),
        ]
        self.runner.events = {number: feed.event(number) for number in range(901, 904)}
        _, result = self.runner.invoke(1, scheduled=True)
        self.assertEqual(result["submitted"], 1)
        with closing(sqlite3.connect(self.runner.state)) as db:
            self.assertEqual(db.execute("SELECT number FROM issue_admission").fetchall(), [(903,)])
        self.assertEqual(len(self.sql.rows), 1)
        step = worker.step(NOW)
        self.assertEqual(step.transition, "prepared", step)
        self.assertEqual(len(self.store.workflow_context(step.grant.lease)["requirements"]), 64)
        self.assertEqual(self.sql.lease_count, 1)

    def test_isolated_export_reads_do_not_make_invalid_records_claimable(self):
        from unittest.mock import Mock

        self.runner.invoke(0, scheduled=True)
        with closing(sqlite3.connect(self.runner.state)) as db, db:
            db.execute("INSERT INTO issue_admission VALUES(?,?,?,?,?,?)",
                       ("dimkox/getzilla", 963, 42, fixture_issue.LABEL[1], fixture_issue.SOURCE, "{}"))
        with self.assertRaises(WorkflowRejected):
            packet_scope.read_admissions()
        refused = Mock()
        admissions = packet_scope.read_admissions(on_invalid=refused)
        refused.assert_called_once_with()
        self.assertEqual([issue.number for issue, _ in admissions], [857])
        self.assertEqual(packet_scope.read_admissions(number=857)[0][0].number, 857)
        with self.assertRaises(WorkflowRejected):
            packet_scope.read_admissions(number=963)

    def test_two_issues_do_not_exchange_their_files_prompt_or_lease(self):
        from factory.tests.test_github_intake_runner import feed
        worker = self.compose()
        self.runner.issues.append(feed.issue(number=963, title="Another issue", body=fixture_issue.OTHER_BODY))
        self.runner.events = {963: feed.event(42)}
        self.runner.invoke(0, scheduled=True)
        first, second = self.sql.rows
        self.assertNotEqual(first[0], second[0])
        self.assertEqual(worker.step(NOW).task_id, first[0])
        task, _, _, body = self.sql.rows[0]
        self.sql.rows[0] = task, "ready_for_human", None, body
        second_run = worker.step(NOW)
        self.assertEqual(second_run.transition, "prepared", second_run)
        self.assertEqual(second_run.task_id, second[0])
        packets = [row[2] for row in self.store.calls if row[0] == "start"]
        self.assertEqual(len(packets), 2)
        for packet, expected in zip(packets, self.runner.issues, strict=True):
            text = expected["title"] + "\n\n" + expected["body"]
            issue = packet_scope.verify_packet(packet, text)
            self.assertEqual(issue.number, expected["number"])
            self.assertEqual(packet.capability_policy.allowed_paths, tuple(sorted(issue.plan.files)))
        with self.assertRaises(WorkflowRejected):
            packet_scope.verify_packet(packets[1], fixture_issue.PROMPT.decode())
        self.assertEqual(self.profile.selection.capability_policy.allowed_paths, ())
        self.assertEqual(self.profile.checks, ())
        # A previously unavailable older pin cannot displace an active lease.
        self.sql.rows[0] = first
        lease = second_run.grant.lease
        self.assertEqual(self.store.workflow_context(lease)["number"], 963)

    def test_private_context_substitution_blocks_a_verified_task(self):
        worker = self.compose()
        self.runner.invoke(0, scheduled=True)
        with closing(sqlite3.connect(self.runner.state)) as db:
            row = db.execute("SELECT event_id, digest, context FROM issue_admission").fetchone()
            for change in ({"event_id": 12}, {"digest": "a" * 64}, {"body": fixture_issue.OTHER_BODY},
                           {"governance_evidence_digest": "0" * 64}):
                with self.subTest(change=tuple(change)), db:
                    data = json.loads(row[2])
                    if "body" in change:
                        data["body"] = change["body"]
                    if "governance_evidence_digest" in change:
                        data["context"]["governance"].update(change)
                    db.execute("UPDATE issue_admission SET event_id=?,digest=?,context=?",
                               (change.get("event_id", row[0]), change.get("digest", row[1]), json.dumps(data)))
                self.assertEqual(worker.step(NOW).transition, "idle")
        self.assertEqual(self.sql.lease_count, 0)

    def test_recheck_actor_after_task_lock_and_before_grant(self):
        worker = self.compose()
        self.runner.invoke(0, scheduled=True)
        execute = self.sql.execute

        def lock(sql, params=()):
            execute(sql, params)
            if "FOR UPDATE SKIP LOCKED" in sql:
                self.sql.issuer = "other"

        with patch.object(self.sql, "execute", lock):
            self.assertEqual(worker.step(NOW).reason, "packet-intent-mismatch")
        self.assertEqual(self.sql.lease_count, 0)

    def test_operator_access_and_packet_claim_required(self):
        worker = self.compose()
        self.runner.invoke(0, scheduled=True)
        with patch.object(self.store, "claim", return_value=None) as select:
            self.assertIsNone(worker.service.claim(owner=worker.actor.actor_id, role=RunRole.WRITER,
                                                   repositories=(REPO,), lease_seconds=300,
                                                   actor=worker.actor, now=NOW))
            select.assert_called_once()
        with self.assertRaises(WorkflowRejected):
            worker.service.workflow_intake_bindings(actor=worker.actor)
        self.runner.operator["scopes"] = ["task:read"]
        self.runner.save_actor()
        self.assertEqual(worker.step(NOW).reason, "packet-operator-unavailable")
        self.assertEqual(self.sql.lease_count, 0)

    def test_contended_terminal_pin_cannot_starve_another_queued_source(self):
        from factory.tests.test_github_intake_runner import feed

        worker = self.compose()
        self.runner.issues.append(feed.issue(number=963, title="Another issue", body=fixture_issue.OTHER_BODY))
        self.runner.events = {963: feed.event(42)}
        self.runner.invoke(0, scheduled=True)
        first, second = self.sql.rows
        self.sql.rows[0] = first[0], "ready_for_human", None, first[3]
        execute = self.sql.execute

        def busy_terminal(sql, params=()):
            if "pg_try_advisory_xact_lock" in sql and params[0].endswith("/857"):
                with patch.object(self.sql, "available", False):
                    return execute(sql, params)
            return execute(sql, params)

        with patch.object(self.sql, "execute", busy_terminal):
            step = worker.step(NOW)
        self.assertEqual(step.transition, "prepared", step)
        self.assertEqual(step.task_id, second[0])
        self.assertEqual(self.sql.lease_count, 1)
        self.assertFalse(any("pg_try_advisory_xact_lock" in query and params[0].endswith("/857")
                             for query, params in self.sql.calls))

    def test_precheck_does_not_authorize_generation_superseded_before_intake_lock(self):
        self.runner.invoke(0, scheduled=True)
        revision, context = self.accepted_revision()
        original = self.sql.rows[0]
        execute = self.sql.execute

        def supersede_on_lock(sql, params=()):
            execute(sql, params)
            if "pg_try_advisory_xact_lock" in sql:
                self.sql.rows.append(("00000000-0000-0000-0000-000000000123",
                                      "cancelled", None, original[3]))

        with patch.object(self.sql, "execute", supersede_on_lock):
            self.assertIsNone(packet_scope._accepted(self.sql, revision, context))
        self.assertEqual(self.sql.lease_count, 0)
        self.assertEqual(self.sql.rows[-1][1], "cancelled")

    def test_contention_after_lease_is_retryable(self):
        from getzilla_factory.state import classify_retry

        worker = self.compose()
        self.runner.invoke(0, scheduled=True)
        execute = self.sql.execute

        def busy(sql, params=()):
            if self.sql.lease_count:
                self.sql.available = False
            execute(sql, params)

        with patch.object(self.store, "release") as release, patch.object(self.sql, "execute", busy):
            self.assertEqual(worker.step(NOW).reason, "packet-intake-busy")
        decision = classify_retry(release.call_args.args[1], attempt_no=1, infrastructure_retries=2)
        self.assertTrue(decision.retry)

    def test_competing_steps_cannot_prepare_twice(self):
        workers = self.compose(), self.compose()
        self.runner.invoke(0, scheduled=True)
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
        self.runner.invoke(0, scheduled=True)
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
        self.runner.invoke(0, scheduled=True)
        boundary = self.store.workflow_boundary
        candidate = boundary.candidate(self.sql, fixture_issue.NODE.node_key)
        for key, value in (("allowed", False), ("available", False), ("issuer", "other"),
                           ("kind", "worker"), ("kind", None), ("expired", True), ("now", NOW + timedelta(days=500))):
            with patch.object(self.sql, key, value), self.assertRaises(WorkflowRejected):
                boundary.validate(self.sql, candidate, "claw-worker", candidate.factory_task_id)
        for field in ("source_digest", "spec_digest", "intent_digest", "idempotency_key"):
            with patch.dict(self.sql.body, {field: "0" * 64}), self.assertRaises(WorkflowRejected):
                boundary.validate(self.sql, candidate, "claw-worker", candidate.factory_task_id)
        with patch.dict(self.env, FACTORY_PACKET_BASE="a" * 40):
            self.assertEqual(self.compose().step(NOW).transition, "idle")
        self.compose()
        self.sql.rows.append((candidate.factory_task_id, "cancelled", None, self.sql.body))
        self.assertEqual(worker.step(NOW).reason, "packet-unavailable")
        self.assertEqual(self.sql.lease_count, 0)


    def reseal(self, body):
        # Recompute the identity the way packet_scope._accepted does for a changed body.
        # request_id covers the reserialized authority; intent_digest covers request_id.
        from getzilla_factory.contracts import TaskIntakeV1, canonical_digest
        raw = {key: value for key, value in body.items() if key not in {"intent_digest", "idempotency_key"}}
        raw["m0_authority"] = {key: value for key, value in raw["m0_authority"].items() if value is not None}
        expiry = TaskIntakeV1.from_dict(raw, now=NOW).m0_authority.expires_at.isoformat()
        raw["m0_authority"]["expires_at"] = expiry
        raw.pop("request_id")
        request_id = "github-" + canonical_digest(raw)
        intake = TaskIntakeV1.from_dict(dict(raw, request_id=request_id), now=NOW)
        return dict(body, request_id=request_id, intent_digest=intake.intent_digest,
                    idempotency_key=intake.idempotency_key)

    def accepted_revision(self):
        issue, context = packet_scope.read_admissions()[0]
        return packet_scope.expected(BASE, issue), context

    def test_accepted_intent_refuses_a_body_missing_the_optional_m0_fields(self):
        self.runner.invoke(0, scheduled=True)
        revision, context = self.accepted_revision()
        task, state, _, body = self.sql.rows[0]
        self.assertIsNotNone(packet_scope._accepted(self.sql, revision, context))
        altered = json.loads(json.dumps(body))
        for field in ("observed_at", "check_name", "exact_head_sha"):
            del altered["m0_authority"][field]
        self.sql.rows[0] = (task, state, None, self.reseal(altered))
        with self.assertRaises(WorkflowRejected):
            packet_scope._accepted(self.sql, revision, context)

    def test_accepted_intent_refuses_limits_below_the_contract_defaults(self):
        self.runner.invoke(0, scheduled=True)
        revision, context = self.accepted_revision()
        task, state, _, body = self.sql.rows[0]
        altered = json.loads(json.dumps(body))
        altered["limits"]["wall_seconds"] = 7200
        self.sql.rows[0] = (task, state, None, self.reseal(altered))
        altered_context = json.loads(json.dumps(context))
        altered_context["limits"]["wall_seconds"] = 7200
        with self.assertRaises(WorkflowRejected):
            packet_scope._accepted(self.sql, revision, altered_context)

    def test_lab_boundary_never_selects_a_pin_from_another_base(self):
        from dataclasses import asdict
        from getzilla_factory.contracts import TaskLimitsV1
        from getzilla_factory.github_intake import packet_envelope

        self.runner.invoke(0, scheduled=True)
        issue, _ = packet_scope.read_admissions()[0]
        task, _, _, body = self.sql.rows[0]
        self.sql.rows[0] = (task, "leased", None, body)
        old = "c" * 40
        revision = packet_scope.expected(old, issue)
        architecture = dict(architecture_contract_version=1, architecture_digest="4" * 64,
                            architecture_evidence_digest="4" * 64, exact_base_sha=old, exact_head_sha=old)
        governance = dict(governance_contract_version=1, governance_digest="5" * 64,
                          governance_evidence_digest="5" * 64, architecture_digest="4" * 64,
                          exact_base_sha=old, exact_head_sha=old)
        from getzilla_factory.service import _GITHUB_ADMISSION_CONTEXT
        saved = {key: revision[key] for key in revision.keys() & _GITHUB_ADMISSION_CONTEXT}
        saved.update(architecture=architecture, governance=governance, policy_digest="5" * 64,
                     limits=asdict(TaskLimitsV1()), contract_version=1)
        envelope = json.dumps(packet_envelope(issue, saved))
        with closing(sqlite3.connect(self.runner.state)) as db, db:
            db.execute("DELETE FROM issue_admission")
            db.execute("INSERT INTO issue_admission VALUES(?,?,?,?,?,?)",
                       ("dimkox/getzilla", 857, *fixture_issue.LABEL, issue.source_digest, envelope))
        boundary = packet_scope.lab_boundary(BASE, lambda cursor: True, "unused")
        with self.assertRaisesRegex(WorkflowRejected, "^packet-unavailable$"):
            boundary._load_current(self.sql)
