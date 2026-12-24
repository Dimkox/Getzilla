"""End-to-end verification runner path on real PostgreSQL (T07, GZDEV-266).

The whole runner path runs against a disposable PostgreSQL: the composition
builds the real role-separated stores, the runner publishes the verified
candidate and its verdict is read back from the store, and a stale revision is
refused before anything is written, so the semantic tables stay empty.
"""

import os
import json
from hashlib import sha256
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
import uuid
from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace

from factory.tests.test_contracts import valid_intake
from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import trusted_registry
from factory.tests.test_semantic_contracts import finding as finding_fixture
from getzilla_factory.contracts import canonical_digest
from getzilla_factory.migrations import PostgresMigrator
from getzilla_factory.models import Actor, ExecutionStage, RunRole
from getzilla_factory.semantic_contracts import (
    RequirementRefV1,
    SemanticFindingV1,
    SemanticVerdictV1,
    ValidatorIdentityV1,
)
from getzilla_factory.service import FactoryService
from getzilla_factory.store import (
    PostgresFactoryStore,
    PostgresSemanticAdjudicatorStore,
    PostgresSemanticCoordinatorStore,
    PostgresSemanticValidatorStore,
)
from getzilla_factory.verification_runner import (
    VerificationCheckV1,
    VerificationRunner,
    VerificationStaleError,
)
from getzilla_factory.workspace import WorkspaceSnapshotV1, TrustedGitBroker, TrustedWorkspaceBroker, WorkspaceHandle, WorkspacePolicy
from getzilla_factory.launcher import anchor_result
from getzilla_factory.workflow import NativeWorkflowBoundary
from getzilla_factory import native_verification_host as host
from getzilla_factory.native_verification import NativeProbeBinding, NativeBehaviorProbe
from getzilla_factory.contracts import ContractError

DATABASE_URL = os.environ.get("FACTORY_TEST_DATABASE_URL")

OPERATOR = Actor(
    "operator",
    "operator",
    frozenset({"task:submit", "task:cancel", "task:read"}),
    frozenset({"*"}),
)
WORKER = Actor(
    "worker",
    "worker",
    frozenset({"task:claim", "task:execute", "task:heartbeat", "task:release", "task:budget"}),
    frozenset({"*"}),
)

# The same reset the shared PostgreSQL integration suite applies between tests.
TRUNCATED_TABLES = (
    "factory.next_model_request_outbox_v1",
    "factory.result_admission_commands_v1",
    "factory.result_sources_v1",
    "factory.decision_records_v1",
    "factory.semantic_recovery_records",
    "factory.semantic_escalations",
    "factory.semantic_child_task_bindings",
    "factory.semantic_child_proposals",
    "factory.semantic_directives",
    "factory.semantic_verdicts",
    "factory.semantic_coverage",
    "factory.semantic_findings",
    "factory.semantic_assignments",
    "factory.semantic_metric_events",
    "factory.semantic_command_results",
    "factory.semantic_subjects",
    "factory.execution_recovery_outcomes",
    "factory.execution_recovery_claims",
    "factory.execution_recovery_jobs",
    "factory.workspace_results",
    "factory.execution_artifact_attestations",
    "factory.execution_proposals",
    "factory.execution_stage_events",
    "factory.execution_manifests",
    "factory.execution_packets",
    "factory.audit_log",
    "factory.audit_heads",
    "factory.task_events",
    "factory.command_results",
    "factory.metric_counters",
    "factory.budget_reservations",
    "factory.usage_observations",
    "factory.capacity_allocations",
    "factory.attempts",
    "factory.runs",
    "factory.lease_sequences",
    "factory.kill_switches",
    "factory.reconciliation_runs",
    "factory.tasks",
    "factory.accepted_intents",
    "factory.intake_identities",
    "factory.m0_authority_observations",
    "factory.m0_bootstrap_exceptions",
)


class TrustedSnapshotBroker:
    """The trusted workspace broker of the fixture: the result head is exact."""

    def __init__(self, result_head_sha="4" * 40):
        self.result_head_sha = result_head_sha

    def snapshot(self, request, *, timeout_seconds=5.0):
        return WorkspaceSnapshotV1.from_facts(
            {
                "contract_version": 1,
                "repository_id": request.repository_id,
                "workspace_handle": request.workspace_handle,
                "input_head_sha": request.input_head_sha,
                "result_head_sha": self.result_head_sha,
                "diff_digest": "6" * 64,
                "diff_lines": 12,
                "source": "trusted_git_broker",
            }
        )


@unittest.skipUnless(DATABASE_URL, "FACTORY_TEST_DATABASE_URL must name a disposable database")
class VerificationRunnerPostgresTests(unittest.TestCase):
    """Composition -> verification -> publication -> refusal -> store reads."""

    @classmethod
    def setUpClass(cls):
        PostgresMigrator(DATABASE_URL).apply()
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        from getzilla_factory.admin import (
            provision_runtime_login,
            provision_semantic_adjudicator_login,
            provision_semantic_coordinator_login,
            provision_semantic_validator_login,
        )

        cls.runtime_login = f"t07_runtime_{os.getpid()}"
        cls.semantic_coordinator_login = f"t07_semantic_{os.getpid()}"
        cls.semantic_validator_login = f"t07_validator_{os.getpid()}"
        cls.semantic_adjudicator_login = f"t07_adjudicator_{os.getpid()}"
        cls.runtime_password = "local-" + "t07-runtime-password"
        cls.semantic_coordinator_password = "local-" + "t07-semantic-coordinator"
        cls.semantic_validator_password = "local-" + "t07-semantic-validator"
        cls.semantic_adjudicator_password = "local-" + "t07-semantic-adjudicator"
        provision_runtime_login(DATABASE_URL, cls.runtime_login, cls.runtime_password)
        provision_semantic_coordinator_login(
            DATABASE_URL, cls.semantic_coordinator_login, cls.semantic_coordinator_password
        )
        provision_semantic_validator_login(
            DATABASE_URL, cls.semantic_validator_login, cls.semantic_validator_password
        )
        provision_semantic_adjudicator_login(
            DATABASE_URL, cls.semantic_adjudicator_login, cls.semantic_adjudicator_password
        )

        def role_url(login, password):
            return make_conninfo(
                **{**conninfo_to_dict(DATABASE_URL), "user": login, "password": password}
            )

        cls.runtime_url = role_url(cls.runtime_login, cls.runtime_password)
        cls.semantic_coordinator_url = role_url(
            cls.semantic_coordinator_login, cls.semantic_coordinator_password
        )
        cls.semantic_validator_url = role_url(
            cls.semantic_validator_login, cls.semantic_validator_password
        )
        cls.semantic_adjudicator_url = role_url(
            cls.semantic_adjudicator_login, cls.semantic_adjudicator_password
        )

    @classmethod
    def tearDownClass(cls):
        import psycopg
        from psycopg import sql

        with psycopg.connect(DATABASE_URL) as connection:
            for role in (
                cls.semantic_adjudicator_login,
                cls.semantic_validator_login,
                cls.semantic_coordinator_login,
                cls.runtime_login,
            ):
                connection.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))

    def setUp(self):
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("TRUNCATE " + ", ".join(TRUNCATED_TABLES) + " RESTART IDENTITY")
            cursor.execute("UPDATE factory.capacity_counters SET active_count=0")
            cursor.execute(
                "UPDATE factory.execution_metric_counters SET "
                "execution_claimed=0,stage_prepared=0,stage_running=0,stage_collecting=0,"
                "stage_completed=0,stage_failed=0,stage_needs_human=0,stage_cancelled=0,"
                "stage_orphaned=0,proposal_note=0,proposal_artifact=0,proposal_usage=0,"
                "proposal_terminal=0,recovery_claimed=0,recovery_orphaned=0,"
                "recovery_cancelled=0,cleanup_succeeded=0,cleanup_failed=0"
            )
        self.store = PostgresFactoryStore(self.runtime_url)
        self.service = FactoryService(self.store)

    def finalized_writer_result(self, source, repo=None, base=None):
        """Intake one task and run the writer to a finalized, verified-ready result."""
        import psycopg

        now = datetime.now(timezone.utc).replace(microsecond=0)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO factory.m0_authority_observations
                (observation_id,observed_at,check_name,exact_head_sha,issuer,
                 evidence_digest,repository_id,policy_digest)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    uuid.uuid4(),
                    now,
                    "adaptive-trust-ci/verified@06ecf1c875bc",
                    base or "3" * 40,
                    "external-trust-ci-api",
                    canonical_digest({"fixture": source}),
                    "owner/repository",
                    "06ecf1c875bc" + "9" * 52,
                ),
            )
        payload = valid_intake()
        payload["request_id"] = f"request-{uuid.uuid4()}"
        payload["repository_id"] = "owner/repository"
        payload["source_id"] = source
        payload["m0_authority"]["observed_at"] = now.isoformat()
        if base:
            payload["exact_base_sha"] = base
            for key in ("architecture", "governance"):
                payload[key].update(exact_base_sha=base, exact_head_sha=base)
            payload["m0_authority"]["exact_head_sha"] = base
        task = self.service.intake(payload, actor=OPERATOR, now=now).task
        packet = valid_packet()
        packet["provider"]["capabilities"] = ["structured_output", "usage"]
        selection = {
            "provider": packet["provider"],
            "capability_policy": packet["capability_policy"],
            "plan": packet["plan"],
            "workspace_handle": packet["workspace_handle"],
            "prompt_template_digest": "7" * 64,
            "role_definition_digest": "8" * 64,
            "tool_policy_digest": "9" * 64,
            "output_schema_digest": "a" * 64,
        }
        execution = FactoryService(
            self.store, execution_registry=trusted_registry(selection)
        ).claim_execution(
            owner=WORKER.actor_id,
            role=RunRole.WRITER,
            repositories=(task.repository_id,),
            lease_seconds=60,
            selection=selection,
            actor=WORKER,
            now=datetime.now(timezone.utc),
            idempotency_key="1" * 64,
        )
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="usage.reported",
            payload={
                "provider_call_id": "t07-runner-call",
                "price_table_digest": "d" * 64,
                "input_tokens": 10,
                "output_tokens": 5,
                "reasoning_tokens": 0,
                "cost_usd_micros": 25,
                "output_bytes": 20,
            },
            actor=WORKER,
            idempotency_key="2" * 64,
        )
        self.service.observe_usage(
            execution.lease,
            provider_call_id="t07-runner-call",
            price_table_digest="d" * 64,
            cost_usd_micros=25,
            token_units=15,
            output_bytes=20,
            actor=WORKER,
            idempotency_key="3" * 64,
        )
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=2,
            event_type="run.completed",
            payload={"summary": "t07 verification fixture complete"},
            actor=WORKER,
            idempotency_key="4" * 64,
        )
        for index, stage in enumerate(
            (ExecutionStage.RUNNING, ExecutionStage.COLLECTING), start=5
        ):
            self.service.advance_execution(
                execution.lease,
                packet_digest=execution.packet_digest,
                stage=stage,
                actor=WORKER,
                idempotency_key=str(index) * 64,
            )
        snapshot_broker = TrustedSnapshotBroker()
        if repo:
            workspace = TrustedWorkspaceBroker()
            workspace.register(WorkspaceHandle(execution.lease.task_id, execution.lease.run_id,
                                              execution.workspace_handle),
                               WorkspacePolicy(("answer.py",), ("read", "write"), (), ()), repo)
            snapshot_broker = TrustedGitBroker(workspace)
        result = FactoryService(
            self.store, snapshot_broker=snapshot_broker
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
            idempotency_key="7" * 64,
        )
        return task, result

    def verification_fixture(self, task, result):
        """The real role-separated composition with one independent verifier."""
        coordinator_store = PostgresSemanticCoordinatorStore(self.semantic_coordinator_url)
        validator_store = PostgresSemanticValidatorStore(self.semantic_validator_url)
        adjudicator_store = PostgresSemanticAdjudicatorStore(self.semantic_adjudicator_url)
        service = FactoryService(
            self.store,
            semantic_store=coordinator_store,
            semantic_validator_store=validator_store,
            semantic_adjudicator_store=adjudicator_store,
        )
        verifier = ValidatorIdentityV1.from_dict(
            {
                "validator_id": "t07-verifier",
                "role": "semantic_validator",
                "capabilities": ["repository_read", "semantic_validate"],
                "definition_digest": "b" * 64,
                "model_digest": "c" * 64,
                "context_digest": "e" * 64,
            }
        )
        validator_actor = Actor(
            "t07-verifier",
            "validator",
            frozenset({"semantic:validate"}),
            frozenset({task.repository_id}),
        )
        coordinator_actor = Actor(
            "t07-coordinator",
            "operator",
            frozenset({"semantic:publish", "semantic:assign", "semantic:read"}),
            frozenset({task.repository_id}),
        )
        adjudicator_actor = Actor(
            "t07-adjudicator",
            "adjudicator",
            frozenset({"semantic:adjudicate"}),
            frozenset({task.repository_id}),
        )
        inputs = {
            "schema_version": 1,
            "workspace_result_digest": result.workspace_result_digest,
            "requirements": [
                {"kind": "acceptance_criterion", "requirement_id": "AC-001"},
                {"kind": "acceptance_criterion", "requirement_id": "AC-002"},
                {"kind": "invariant", "requirement_id": "INV-001"},
            ],
            "holdout_evidence_digest": "b" * 64,
            "review_evidence_digest": "c" * 64,
            "original_writer_context_digest": "d" * 64,
            "risk_level": "high",
            "diff_limit": 100,
        }

        def session_checks(subject):
            # The verifier session: the primary scenario is broken, the unit
            # suite is green -- the green suite must not wash out the finding.
            broken_primary = SemanticFindingV1.from_dict(
                finding_fixture(subject.digest, validator=verifier.to_dict())
            )
            return (
                VerificationCheckV1(
                    requirement=RequirementRefV1.from_dict(
                        {"kind": "acceptance_criterion", "requirement_id": "AC-001"}
                    ),
                    status="contradicted",
                    evidence_refs=("scenario:primary-ui-flow",),
                    finding=broken_primary,
                ),
                VerificationCheckV1(
                    requirement=RequirementRefV1.from_dict(
                        {"kind": "acceptance_criterion", "requirement_id": "AC-002"}
                    ),
                    status="proven",
                    evidence_refs=("check:unit-suite-green",),
                ),
                VerificationCheckV1(
                    requirement=RequirementRefV1.from_dict(
                        {"kind": "invariant", "requirement_id": "INV-001"}
                    ),
                    status="proven",
                    evidence_refs=("check:unit-suite-green",),
                ),
            )

        runner = VerificationRunner(
            service,
            verifier=verifier,
            validator_actor=validator_actor,
            check_provider=session_checks,
            adjudicator_actor=adjudicator_actor,
        )
        return SimpleNamespace(
            service=service,
            coordinator_store=coordinator_store,
            runner=runner,
            inputs=inputs,
            coordinator_actor=coordinator_actor,
        )

    def _qualified_host_fixture(self, expected, decision):
        # Real Git commits and role-separated PG. Source plan and subprocess
        # confinement are synthetic fixture custody, not a live qualification.
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        repo, scratch = root / "repo", root / "scratch"
        repo.mkdir()
        scratch.mkdir()

        def git(*args):
            return subprocess.check_output(("git", "-C", str(repo), *args), text=True).strip()

        git("init", "-q")
        git("config", "user.name", "fixture")
        git("config", "user.email", "fixture@example.invalid")
        for value in (0, 41):
            (repo / "answer.py").write_text(f"def answer():\n    return {value}\n")
            git("add", "answer.py")
            git("commit", "-qm", "fixture")
            if value == 0:
                base = git("rev-parse", "HEAD")
        task, result = self.finalized_writer_result("t07-qualified-fixture", repo, base)
        self.assertEqual(result.exact_head_sha, git("rev-parse", "HEAD"))
        anchor_result(repo, result.task_id, result.run_id, result.exact_head_sha)
        fixture = self.verification_fixture(task, result)
        keys = (("acceptance_criterion", "AC-001"), ("acceptance_criterion", "AC-002"),
                ("forbidden_outcome", "FORBID-001"), ("invariant", "INV-001"))
        source = {f"{kind}:{name}": {"id": name, "statement": "synthetic expectation " + expected}
                  for kind, name in keys}
        plan = tuple(NativeProbeBinding(RequirementRefV1(kind, name), canonical_digest(source[f"{kind}:{name}"]),
                                       NativeBehaviorProbe(name, "answer", "answer", "[]", expected))
                     for kind, name in keys)

        class TestProcessOnly:
            def command(self, spec):
                return ()

        validator = Actor("t07-verifier", "validator", frozenset({"semantic:validate"}),
                          frozenset({task.repository_id}))
        adjudicator = Actor("t07-adjudicator", "adjudicator", frozenset({"semantic:adjudicate"}),
                            frozenset({task.repository_id}))
        host._check_role_ports(fixture.service)
        material = fixture.service.semantic_candidate(task.task_id, result.workspace_result_digest,
                                                       actor=fixture.coordinator_actor)
        packet = material["packet"]
        # Exercise the real source selector and DB read transaction rather than
        # mock its return. Native route/artifacts have explicit test custody.
        boundary = NativeWorkflowBoundary(repo, task.repository_id, verify_authority=None)
        self.store.workflow_boundary = boundary
        state = {"graph_digest": "1" * 64, "authority_digest": "2" * 64, "owner": packet.owner,
                 "permission": "allow", "source_current": True, "convergence": "pass",
                 "nodes": [{"key": "node-a", "depends_on": [], "covers": list(packet.acceptance_ids)}],
                 "bindings": {"node-a": task.task_id}, "accepted": {},
                 "context": {"goal": "test", "specification": "source", "decisions": [],
                     "requirements": {name: source[f"{kind}:{name}"] for kind, name in keys},
                     "base_sha": {"node-a": base}, "head_sha": base, "verification": ["test"],
                     "limits": {"node-a": 1}, "intent_digests": {"node-a": packet.legacy_intent_digest}}}
        with patch.object(boundary, "_load_current", return_value=state), patch.object(
            boundary, "locked", side_effect=nullcontext
        ), patch("getzilla_factory.native_verification.BubblewrapConfine", TestProcessOnly):
            _, selected_source = fixture.service.native_verification_source(task.task_id, result.workspace_result_digest,
                                                                            actor=fixture.coordinator_actor)
            self.assertEqual(selected_source, source)
            independent = {"schema_version": 1, "repository_id": task.repository_id, "task_id": task.task_id,
                           "intent_digest": material["packet"].legacy_intent_digest, "input_head_sha": base,
                           "risk_level": "low", "diff_limit": 100,
                           "bindings": [{"requirement": item.requirement.to_dict(), "source_digest": item.source_digest,
                                         "probe": item.probe.__dict__} for item in plan]}
            raw = json.dumps(independent).encode()
            digest = sha256(raw).hexdigest()
            with patch.object(host, "_read_pinned_root_bytes", return_value=raw):
                compiled = host.compile_qualified_native_plan(fixture.service, result, None, digest,
                    actor=fixture.coordinator_actor, enabled=True)
                self.assertEqual(compiled.qualification_digest, sha256(compiled.qualification_bytes).hexdigest())
                self.assertEqual(host._parse_qualification(compiled.qualification_bytes)["holdout_digest"], digest)
                stale = dict(independent, intent_digest="f" * 64)
                stale_raw = json.dumps(stale).encode()
                with patch.object(host, "_read_pinned_root_bytes", return_value=stale_raw):
                    with self.assertRaisesRegex(ContractError, "native_verification_source_mismatch"):
                        host.compile_qualified_native_plan(fixture.service, result, None, sha256(stale_raw).hexdigest(),
                            actor=fixture.coordinator_actor, enabled=True)
                changed = dict(independent, bindings=independent["bindings"][:-1])
                changed_raw = json.dumps(changed).encode()
                with patch.object(host, "_read_pinned_root_bytes", return_value=changed_raw):
                    with self.assertRaisesRegex(ContractError, "native_verification_source_mismatch"):
                        host.compile_qualified_native_plan(fixture.service, result, None, sha256(changed_raw).hexdigest(),
                            actor=fixture.coordinator_actor, enabled=True)
                import psycopg
                with psycopg.connect(DATABASE_URL) as connection:
                    self.assertEqual(connection.execute(
                        "SELECT count(*) FROM factory.semantic_subjects").fetchone()[0], 0)
                with patch.object(host, "_read_pinned_root_bytes", return_value=compiled.qualification_bytes):
                    verdict = host.verify_qualified_native_result(fixture.service, result, repo, scratch, None,
                        compiled.qualification_digest, actor=fixture.coordinator_actor,
                        validator_actor=validator, adjudicator_actor=adjudicator, enabled=True)
        self.assertEqual(verdict.decision, decision)
        self.assertEqual(fixture.service.get_semantic_verdict(task.task_id, verdict.subject_digest,
                         actor=fixture.coordinator_actor)["verdict"], verdict.to_dict())
        fixture.service.semantic_validator_store = fixture.service.semantic_store
        with self.assertRaisesRegex(ContractError, "native_verification_role_ports_invalid"):
            host._check_role_ports(fixture.service)

    def test_qualified_host_wrong_independent_expectation_is_repair(self):
        self._qualified_host_fixture("42", "repair")

    def test_qualified_host_matching_independent_expectation_passes_fixture(self):
        self._qualified_host_fixture("41", "pass")

    def test_verified_candidate_publishes_verdict_readable_from_store(self):
        task, result = self.finalized_writer_result("t07-runner-e2e")
        fixture = self.verification_fixture(task, result)

        verdict = fixture.runner.verify(result, fixture.inputs, actor=fixture.coordinator_actor)

        self.assertIsInstance(verdict, SemanticVerdictV1)
        # The broken primary scenario is not washed out by the green unit suite.
        self.assertEqual(verdict.decision, "needs_human")
        self.assertIn("acceptance_criterion:AC-001", verdict.contradicted_requirement_keys)
        # The verdict and the subject are readable back from the real store.
        read_back = fixture.service.get_semantic_verdict(
            task.task_id, verdict.subject_digest, actor=fixture.coordinator_actor
        )
        self.assertEqual(read_back["verdict"], verdict.to_dict())
        record = fixture.service.get_semantic_subject(
            task.task_id, verdict.subject_digest, actor=fixture.coordinator_actor
        )
        self.assertEqual(record.subject.exact_head_sha, result.exact_head_sha)
        verdict.validate_for(record.subject)

    def test_stale_revision_refusal_publishes_nothing(self):
        task, result = self.finalized_writer_result("t07-runner-stale")
        fixture = self.verification_fixture(task, result)
        # The candidate head moved on while the caller still presents the old
        # revision: the refusal must leave no written trace at all.
        stale_result = replace(result, exact_head_sha="f" * 40)

        with self.assertRaises(VerificationStaleError) as stale:
            fixture.runner.verify(stale_result, fixture.inputs, actor=fixture.coordinator_actor)

        self.assertEqual(stale.exception.code, "verification_head_sha_stale")
        # Exact end-to-end proof of "without publication": the semantic tables
        # of the disposable database stay empty.
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection:
            for table in (
                "semantic_subjects",
                "semantic_command_results",
                "semantic_assignments",
                "semantic_findings",
                "semantic_coverage",
                "semantic_verdicts",
            ):
                count = connection.execute(
                    "SELECT count(*) FROM factory." + table
                ).fetchone()[0]
                self.assertEqual(count, 0, table)
        # The refusal names every revision it decided on.
        self.assertEqual(stale.exception.presented_head_sha, "f" * 40)
        self.assertEqual(stale.exception.candidate_head_sha, result.exact_head_sha)
        material = fixture.coordinator_store.execution_material(
            task.task_id, result.workspace_result_digest
        )
        self.assertEqual(
            stale.exception.candidate_base_sha, material["packet"].authority.exact_base_sha
        )
        self.assertEqual(
            stale.exception.candidate_input_head_sha, material["snapshot"].input_head_sha
        )
        self.assertIn("f" * 40, str(stale.exception))


if __name__ == "__main__":
    unittest.main()
