"""End-to-end verification runner path on real PostgreSQL (T07, GZDEV-266).

The whole runner path runs against a disposable PostgreSQL: the composition
builds the real role-separated stores, the runner publishes the verified
candidate and its verdict is read back from the store, and a stale revision is
refused before anything is written, so the semantic tables stay empty.
"""

import os
import subprocess
import json
from copy import deepcopy
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace

from factory.tests.test_contracts import valid_intake
from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import trusted_registry
from factory.tests.test_semantic_contracts import finding as finding_fixture
from getzilla_factory.contracts import ContractError, canonical_digest
from getzilla_factory import native_holdout_document as holdout
from getzilla_factory.migrations import PostgresMigrator
from getzilla_factory.models import Actor, ExecutionStage, RunRole
from getzilla_factory.semantic_contracts import (
    RequirementRefV1,
    SemanticFindingV1,
    SemanticVerdictV1,
    ValidatorIdentityV1,
)
from getzilla_factory.service import AuthorizationError, FactoryService
from getzilla_factory.execution_contracts import ExecutionContractError
from getzilla_factory.workflow import NativeWorkflowBoundary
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
from getzilla_factory.workspace import (WorkspaceSnapshotV1, TrustedGitBroker, TrustedWorkspaceBroker,
                                        WorkspaceHandle, WorkspacePolicy)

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

    def finalized_writer_result(self, source, repo=None, base=None, native_fixture=None):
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
        workflow_candidate = None
        if native_fixture is None:
            if base:
                payload["exact_base_sha"] = base
                for key in ("architecture", "governance"):
                    payload[key].update(exact_base_sha=base, exact_head_sha=base)
                payload["m0_authority"]["exact_head_sha"] = base
            task = self.service.intake(payload, actor=OPERATOR, now=now).task
        else:
            from getzilla.workflow_factory_port import NativeWorkflowPort
            descriptors = {node['source_id']: node for node in native_fixture.boundary.describe()['nodes']}
            tasks = {}
            for row in native_fixture.rows:
                body = deepcopy(row[3])
                body.pop('intent_digest')
                body.pop('idempotency_key')
                body['request_id'] = f'request-{uuid.uuid4()}'
                body['source_digest'] = descriptors[body['source_id']]['source_digest']
                body['exact_base_sha'] = base
                for field in ('architecture', 'governance'):
                    body[field].update(exact_base_sha=base, exact_head_sha=base)
                body['m0_authority'] = valid_intake()['m0_authority']
                body['m0_authority'].update(observed_at=now.isoformat(), exact_head_sha=base)
                tasks[body['source_id']] = self.service.intake(body, actor=OPERATOR, now=now).task
            task = tasks[NativeWorkflowBoundary.source_id('change', 'a')]
            boundary = NativeWorkflowBoundary(native_fixture.root, 'owner/repository',
                verify_authority=self.store._verify_m0_authority, native_port=NativeWorkflowPort(native_fixture.root))
            self.store.workflow_boundary = boundary
            with boundary.locked(), self.store._transaction() as cursor:
                workflow_candidate = boundary.candidate(cursor, 'a')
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
            workflow_candidate=workflow_candidate,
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

    def test_native_source_readback_real_graph_pg_and_git_no_publication(self):
        # Real canonical native artifacts, durable intake/claim, actual Git
        # snapshot and real role-separated coordinator read. Test-only authority.
        from factory.tests.test_workflow_claim import NativeBoundaryTests
        native = NativeBoundaryTests()
        native.setUp()
        self.addCleanup(native.doCleanups)
        native.route['session_id'] = WORKER.actor_id
        (native.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(native.route))
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        repo = Path(temp.name).resolve()

        def git(*args):
            return subprocess.check_output(('git', '-C', str(repo), *args), text=True).strip()

        git('init', '-q')
        git('config', 'user.name', 'fixture')
        git('config', 'user.email', 'fixture@example.invalid')
        for number in (0, 41):
            (repo / 'answer.py').write_text(f'def answer():\n    return {number}\n')
            git('add', 'answer.py')
            git('commit', '-qm', 'fixture')
            if number == 0:
                base = git('rev-parse', 'HEAD')
        with patch('getzilla.util.git_head', return_value=base):
            task, result = self.finalized_writer_result('t07-canonical-source', repo, base, native)
            self.assertEqual(result.exact_head_sha, git('rev-parse', 'HEAD'))
            fixture = self.verification_fixture(task, result)
            material, records = fixture.service.native_verification_source(task.task_id,
                result.workspace_result_digest, actor=fixture.coordinator_actor)
            self.assertEqual(material['result'], result)
            self.assertEqual(records, {
                'acceptance_criterion:AC-001': {'id': 'AC-001', 'statement': 'safe import'},
                'invariant:INV-001': {'id': 'INV-001', 'statement': 'native authority'},
                'forbidden_outcome:FORBID-001': {'id': 'FORBID-001', 'statement': 'no elevation'},
            })
            self.assertEqual(self.store.workflow_semantic_requirements(material['packet']), frozenset(records))
            records['invariant:INV-001']['statement'] = 'caller substitution'
            _, reread = fixture.service.native_verification_source(task.task_id,
                result.workspace_result_digest, actor=fixture.coordinator_actor)
            self.assertEqual(reread['invariant:INV-001']['statement'], 'native authority')
            self.assertNotEqual(canonical_digest(records['invariant:INV-001']),
                                canonical_digest(reread['invariant:INV-001']))
            denied = replace(fixture.coordinator_actor, scopes=frozenset({'semantic:read'}))
            with self.assertRaises(AuthorizationError):
                fixture.service.native_verification_source(task.task_id, result.workspace_result_digest, actor=denied)
            # Original source changed in isolated temp native fixture only.
            spec = native.root / '.getzilla/runtime/changes/change/change-spec.yaml'
            amended = json.loads(spec.read_text())
            amended['invariants'][0]['statement'] = 'different source obligation'
            spec.write_text(json.dumps(amended))
            with self.assertRaisesRegex(ExecutionContractError, 'semantic_native_binding_mismatch'):
                fixture.service.native_verification_source(task.task_id, result.workspace_result_digest,
                    actor=fixture.coordinator_actor)
        import psycopg
        with psycopg.connect(DATABASE_URL) as connection:
            self.assertEqual(connection.execute('SELECT count(*) FROM factory.semantic_subjects').fetchone()[0], 0)

    def test_readonly_holdout_identity_matches_real_git_pg_and_current_source_keys(self):
        # Actual accepted writer material and Git snapshot, synthetic native
        # route/plan custody (not a qualified live original source artifact).
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        repo = Path(temp.name).resolve()

        def git(*args):
            return subprocess.check_output(("git", "-C", str(repo), *args), text=True).strip()

        git("init", "-q")
        git("config", "user.name", "fixture")
        git("config", "user.email", "fixture@example.invalid")
        for number in (0, 41):
            (repo / "answer.py").write_text(f"def answer():\n    return {number}\n")
            git("add", "answer.py")
            git("commit", "-qm", "fixture")
            if number == 0:
                base = git("rev-parse", "HEAD")
        task, result = self.finalized_writer_result("t07-pinned-identity", repo, base)
        self.assertEqual(result.exact_head_sha, git("rev-parse", "HEAD"))
        fixture = self.verification_fixture(task, result)
        material = fixture.service.semantic_candidate(task.task_id, result.workspace_result_digest,
                                                       actor=fixture.coordinator_actor)
        packet = material["packet"]
        keys = (("acceptance_criterion", "AC-001"), ("acceptance_criterion", "AC-002"),
                ("forbidden_outcome", "FORBID-001"), ("invariant", "INV-001"))
        source = {f"{kind}:{name}": {"id": name, "statement": "synthetic expectation"} for kind, name in keys}
        port = SimpleNamespace(root=repo, locked=nullcontext, read=lambda: None, owner=lambda: packet.owner)
        boundary = NativeWorkflowBoundary(repo, task.repository_id, verify_authority=None, native_port=port)
        self.store.workflow_boundary = boundary
        state = {"graph_digest": "1" * 64, "authority_digest": "2" * 64, "owner": packet.owner,
                 "permission": "allow", "source_current": True, "convergence": "pass",
                 "nodes": [{"key": "node-a", "depends_on": [], "covers": list(packet.acceptance_ids)}],
                 "bindings": {"node-a": task.task_id}, "accepted": {},
                 "context": {"goal": "test", "specification": "source", "decisions": [],
                     "requirements": {name: source[f"{kind}:{name}"] for kind, name in keys},
                     "base_sha": {"node-a": base}, "head_sha": base, "verification": ["test"],
                     "limits": {"node-a": 1}, "intent_digests": {"node-a": packet.legacy_intent_digest}}}
        original = {"schema_version": 1, "repository_id": task.repository_id, "task_id": task.task_id,
                    "intent_digest": packet.legacy_intent_digest, "input_head_sha": base,
                    "risk_level": "low", "diff_limit": 100,
                    "bindings": [{"requirement": RequirementRefV1(kind, name).to_dict(),
                                  "source_digest": canonical_digest(source[f"{kind}:{name}"]),
                                  "probe": {"name": name, "module": "answer", "function": "answer",
                                            "arguments_json": "[]", "expected_json": "42"}} for kind, name in keys]}

        def read_document(data):
            raw = json.dumps(data).encode()
            return holdout._parse_document(raw, sha256(raw).hexdigest())

        with patch.object(boundary, "_load_current", return_value=state), patch.object(boundary, "locked",
                side_effect=nullcontext), patch.object(holdout, "read_pinned_native_holdout",
                return_value=read_document(original)):
            observed = holdout.read_native_holdout_identity(fixture.service, result, None, None,
                                                            actor=fixture.coordinator_actor, enabled=True)
            self.assertEqual(observed.exact_head_sha, result.exact_head_sha)
            self.assertEqual(observed.requirement_count, 4)
            self.assertFalse(observed.source_records_qualified)
            holdout.match_original_source_records(observed.document, source)
            self.assertTrue(hasattr(holdout, "read_native_holdout_source"))
            qualified = holdout.read_native_holdout_source(fixture.service, result, None, None,
                actor=fixture.coordinator_actor, enabled=True)
            self.assertTrue(qualified.source_records_qualified)
            self.assertEqual(qualified.exact_head_sha, observed.exact_head_sha)
            self.assertEqual(qualified.requirement_count, 4)
            self.assertEqual(qualified.document.document_digest, observed.document.document_digest)
            self.assertTrue(hasattr(holdout, "observe_native_holdout"))
            from getzilla_factory.launcher import anchor_result
            anchor_result(repo, result.task_id, result.run_id, result.exact_head_sha)
            with TemporaryDirectory() as isolated:
                evidence = holdout.observe_native_holdout(fixture.service, result, None, None,
                    Path(isolated), actor=fixture.coordinator_actor, enabled=True)
                self.assertEqual(evidence.document_digest, qualified.document.document_digest)
                self.assertEqual(evidence.workspace_result_digest, result.workspace_result_digest)
                self.assertEqual(evidence.exact_head_sha, result.exact_head_sha)
                self.assertEqual(len(evidence.observations), 4)
                self.assertFalse(evidence.all_observed_probes_passed)
                self.assertTrue(all(item.candidate_status == 10 for _, item in evidence.observations))
                self.assertEqual(len(evidence.evidence_digest), 64)
                self.assertFalse(list(Path(isolated).iterdir()))
                matching = dict(original, bindings=[dict(binding, probe=dict(binding["probe"], expected_json="41"))
                                                     for binding in original["bindings"]])
                with patch.object(holdout, "read_pinned_native_holdout", return_value=read_document(matching)):
                    accepted_observations = holdout.observe_native_holdout(fixture.service, result, None, None,
                        Path(isolated), actor=fixture.coordinator_actor, enabled=True)
                self.assertTrue(accepted_observations.all_observed_probes_passed)
                self.assertNotEqual(accepted_observations.evidence_digest, evidence.evidence_digest)
                self.assertFalse(list(Path(isolated).iterdir()))
            changed_source = dict(original, bindings=[dict(original["bindings"][0], source_digest="f" * 64)]
                                  + original["bindings"][1:])
            with patch.object(holdout, "read_pinned_native_holdout", return_value=read_document(changed_source)):
                with self.assertRaisesRegex(ContractError, "native_holdout_source_mismatch"):
                    holdout.read_native_holdout_source(fixture.service, result, None, None,
                        actor=fixture.coordinator_actor, enabled=True)
            # Same real persisted result; changed intent or omitted original key fails.
            for changed, expected in ((dict(original, intent_digest="f" * 64), "native_holdout_identity_mismatch"),
                    (dict(original, bindings=original["bindings"][:-1]), "native_holdout_source_mismatch")):
                with patch.object(holdout, "read_pinned_native_holdout", return_value=read_document(changed)):
                    with self.assertRaisesRegex(ContractError, expected):
                        holdout.read_native_holdout_identity(fixture.service, result, None, None,
                            actor=fixture.coordinator_actor, enabled=True)
        import psycopg
        with psycopg.connect(DATABASE_URL) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM factory.semantic_subjects").fetchone()[0], 0)

        # The same real PG roles and actual Git/bwrap result now exercise the
        # new independent publisher. Only native route/holdout custody is a
        # synthetic fixture; no real target qualification is claimed.
        with patch.object(boundary, "_load_current", return_value=state), patch.object(boundary, "locked",
                side_effect=nullcontext), TemporaryDirectory() as isolated:
            args = dict(verifier=fixture.runner.verifier, validator_actor=fixture.runner.validator_actor,
                        adjudicator_actor=fixture.runner.adjudicator_actor, actor=fixture.coordinator_actor,
                        enabled=True)
            with patch.object(holdout, "read_pinned_native_holdout",
                    side_effect=[read_document(matching), read_document(original)]):
                with self.assertRaisesRegex(ContractError, "native_holdout_execution_stale"):
                    holdout.verify_pinned_native_holdout(fixture.service, result, None, None,
                        Path(isolated), **args)
            with psycopg.connect(DATABASE_URL) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM factory.semantic_subjects").fetchone()[0], 0)
            with patch.object(holdout, "read_pinned_native_holdout", return_value=read_document(matching)):
                verdict = holdout.verify_pinned_native_holdout(fixture.service, result, None, None,
                    Path(isolated), **args)
            self.assertEqual(verdict.decision, "pass")
            readback = fixture.service.get_semantic_verdict(task.task_id, verdict.subject_digest,
                actor=fixture.coordinator_actor)
            self.assertEqual(readback["verdict"], verdict.to_dict())
            from getzilla_factory.native_delivery_controller import verify_pinned_verdict_readback
            actual_subject=fixture.service.get_semantic_subject(task.task_id,verdict.subject_digest,
                actor=fixture.coordinator_actor).subject
            verify_pinned_verdict_readback(fixture.service,actual_subject,readback,
                read_document(matching),fixture.runner.verifier)
            with self.assertRaisesRegex(ContractError,'native_holdout_replay_authority_mismatch'):
                verify_pinned_verdict_readback(fixture.service,actual_subject,readback,
                    read_document(original),fixture.runner.verifier)
            with self.assertRaisesRegex(ContractError,'native_holdout_replay_authority_mismatch'):
                verify_pinned_verdict_readback(fixture.service,actual_subject,readback,
                    read_document(matching),replace(fixture.runner.verifier,context_digest='a'*64))
            self.assertFalse(list(Path(isolated).iterdir()))

    def test_merge_authority_reads_role_separated_exact_persisted_candidate(self):
        from factory.tests.test_workflow_claim import NativeBoundaryTests
        from getzilla_factory.github_delivery import (DeliveryError, DeliverySubject,
            PostgresDeliveryJournal, ProposalObservation, VerifiedDeliveryAuthority)
        from getzilla_factory.github_delivery_merge import MergeExpectation, VerifiedMergeAuthority

        native = NativeBoundaryTests()
        native.setUp()
        self.addCleanup(native.doCleanups)
        native.route['session_id'] = WORKER.actor_id
        (native.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(native.route))
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        repo = Path(temp.name).resolve()

        def git(*args):
            return subprocess.check_output(('git', '-C', str(repo), *args), text=True).strip()

        git('init', '-q')
        git('config', 'user.name', 'fixture')
        git('config', 'user.email', 'fixture@example.invalid')
        for number in (0, 41):
            (repo / 'answer.py').write_text(f'def answer():\n    return {number}\n')
            git('add', 'answer.py')
            git('commit', '-qm', 'fixture')
            if number == 0:
                base = git('rev-parse', 'HEAD')
        head = git('rev-parse', 'HEAD')
        with patch('getzilla.util.git_head', return_value=base):
            task, result = self.finalized_writer_result('t10-merge-binding', repo, base, native)
            self.assertEqual(result.exact_head_sha, head)
            fixture = self.verification_fixture(task, result)
            _, records = fixture.service.native_verification_source(task.task_id,
                result.workspace_result_digest, actor=fixture.coordinator_actor)
            fixture.inputs['requirements'] = [dict(kind=key.split(':')[0], requirement_id=key.split(':')[1])
                                              for key in sorted(records)]
            fixture.runner.check_provider = lambda subject: tuple(
                VerificationCheckV1(item, 'proven', evidence_refs=('check:independent-fixture',))
                for item in subject.requirements)
            verdict = fixture.runner.verify(result, fixture.inputs, actor=fixture.coordinator_actor)
        self.assertEqual(verdict.decision, 'pass')
        actor = replace(fixture.coordinator_actor, scopes=frozenset({'task:read', 'semantic:read'}))
        subject = DeliverySubject.from_verified(fixture.service, result, verdict.subject_digest,
                                                base_ref='main', actor=actor)
        # The same real runtime command journal must refuse ready before the
        # exact draft is durably observed, then reserve/replay it exactly once.
        journal = PostgresDeliveryJournal(fixture.service.store, actor)
        ready_key = subject.ready_operation_key(42)
        ready_request = subject.ready_request(42)
        self.assertTrue(VerifiedDeliveryAuthority(fixture.service, result, actor, lambda *_: True,
            proposal_number=42)(subject, ready_key))
        with self.assertRaises(DeliveryError):
            VerifiedDeliveryAuthority(fixture.service, result, actor, lambda *_: True)(subject, ready_key)
        with self.assertRaises(DeliveryError):
            VerifiedDeliveryAuthority(fixture.service, result, actor, lambda *_: True,
                proposal_number=43)(subject, ready_key)
        with self.assertRaisesRegex(DeliveryError, 'delivery_draft_unverified'):
            journal.prepare(ready_key, ready_request)
        draft = ProposalObservation(42, subject.repository_id, subject.base_ref, subject.base_sha,
            subject.head_ref, subject.head_sha, subject.operation_key, 'OPEN', True)
        self.assertTrue(journal.prepare(subject.operation_key, subject.request()))
        journal.complete(subject.operation_key, subject.request(), draft)
        self.assertTrue(journal.require_proposal(subject, 42))
        self.assertTrue(journal.prepare(ready_key, ready_request))
        self.assertFalse(journal.prepare(ready_key, ready_request))
        journal.complete(ready_key, ready_request, replace(draft, draft=False))
        journal.complete(ready_key, ready_request, replace(draft, draft=False))
        with self.assertRaises(DeliveryError):
            journal.complete(ready_key, ready_request, draft)
        # A restarted controller reads the real immutable journal and persisted
        # semantic verdict; the provider is deliberately a closed fixture.
        from unittest.mock import Mock
        from getzilla_factory.github_delivery import PublicationSnapshot
        from getzilla_factory.github_delivery_ci import CheckRequirement, CheckRun, CIObservation
        from getzilla_factory.native_delivery_controller import NativeDeliveryController
        transport = Mock(base_ref=subject.base_ref, repository_id=subject.repository_id)
        snapshot = PublicationSnapshot(subject.repository_id, subject.base_ref, subject.base_sha,
            subject.head_ref, subject.head_sha, (replace(draft, draft=False),))
        transport.observe.return_value = snapshot
        transport.observe_ready.return_value = snapshot
        ci = Mock()
        required = (CheckRequirement('github-actions', 'linux'),)
        ci.observe_ci.return_value = CIObservation(subject.repository_id, 42, subject.base_ref, subject.base_sha,
            subject.head_ref, subject.head_sha, subject.operation_key, 'open', False, True,
            (CheckRun(1, 'github-actions', 'linux', subject.head_sha, 'completed', 'success'),))
        from getzilla_factory.native_review_request import NativeReviewRequester
        review_transport = Mock()
        review_transport.observe.return_value = None
        def review_request(_text):
            review_transport.observe.return_value = '12345'
            raise TimeoutError('lost Jira response')
        review_transport.request.side_effect = review_request
        requester = NativeReviewRequester(fixture.service.store, actor, review_transport, 'operator-jira')
        controller = NativeDeliveryController(fixture.service, transport, ci, journal, actor=actor,
            external_grant=lambda *_: True, required_checks=required,
            review_requester=requester, review_external_grant=lambda *_: True)
        self.assertEqual(controller.advance_verified(task.task_id, result.workspace_result_digest,
            verdict.subject_digest).state, 'review_request_unknown')
        for _ in range(2):
            self.assertEqual(controller.advance_verified(task.task_id, result.workspace_result_digest,
                verdict.subject_digest).state, 'gate_required')
        review_transport.request.assert_called_once()
        transport.push_exact.assert_not_called()
        transport.create_draft.assert_not_called()
        transport.mark_ready.assert_not_called()
        git('checkout', '-q', '--detach', base)
        git('merge', '--no-ff', '-m', 'fixture integration', head)
        expectation = MergeExpectation(subject, 42, git('rev-parse', 'HEAD'), git('rev-parse', 'HEAD^{tree}'))
        self.assertEqual(expectation.merge_tree, git('rev-parse', head+'^{tree}'))
        calls = []
        def grant(value, operation_key):
            calls.append((value, operation_key))
            return True
        authority = VerifiedMergeAuthority(fixture.service, actor, grant)
        self.assertIs(authority(expectation), True)
        self.assertEqual(calls, [(expectation, expectation.operation_key)])
        # A supplied different candidate is not the independent stored subject.
        changed = replace(expectation, subject=replace(subject, head_sha='f'*40))
        with self.assertRaises(DeliveryError):
            authority(changed)
        self.assertEqual(calls, [(expectation, expectation.operation_key)])
        self.assertIs(VerifiedMergeAuthority(fixture.service, actor, lambda *_: False)(expectation), False)
        with self.assertRaises(DeliveryError):
            VerifiedMergeAuthority(fixture.service, replace(actor, scopes=frozenset({'semantic:read'})), grant)

        # Compose the real role-separated authority with the read-only merge
        # observer over actual Git. Only GitHub's REST replies and the grant
        # decision are controlled test fixtures, not a live merge approval.
        from hashlib import sha256
        import shutil
        from factory.tests.test_github_delivery_branch import LocalGitFixtureRunner
        from getzilla_factory.github_delivery_merge import GhMergeObserver
        from getzilla_factory.github_delivery_transport import GhBranchTransport

        git_path = Path(shutil.which('git')).resolve()
        gh = repo / 'fixture-gh'
        gh.write_bytes(b'fixture')
        gh.chmod(0o700)
        pr = dict(number=42, merged=True, state='closed', draft=False, maintainer_can_modify=False,
            body='<!-- getzilla-delivery:'+subject.operation_key+' -->', merge_commit_sha=expectation.merge_sha,
            base={'sha': base, 'ref': 'main', 'repo': {'full_name': subject.repository_id}},
            head={'sha': head, 'ref': subject.head_ref, 'repo': {'full_name': subject.repository_id}})
        commit = dict(sha=expectation.merge_sha, parents=[{'sha': base}, {'sha': head}],
                      tree={'sha': expectation.merge_tree})
        real = LocalGitFixtureRunner()
        class Runner:
            def run(self, **kw):
                argv=kw['argv']
                if argv[0] == str(git_path):
                    return real.run(**kw)
                if 'GET' not in argv:
                    raise AssertionError('read-only observation required')
                endpoint=argv[argv.index('GET')+1]
                if endpoint.endswith('/pulls/42'):
                    value=pr
                elif endpoint.endswith('/git/commits/'+expectation.merge_sha):
                    value=commit
                elif endpoint.endswith('/pulls'):
                    value=[pr]
                elif endpoint.endswith('/git/ref/heads/main'):
                    value={'ref':'refs/heads/main','object':{'type':'commit','sha':expectation.merge_sha}}
                elif endpoint.endswith('/git/ref/heads/'+subject.head_ref):
                    return SimpleNamespace(returncode=1,stdout=b'',stderr=b'gh: Not Found (HTTP 404)\n')
                else:
                    value={'full_name':subject.repository_id,'default_branch':'main'}
                return SimpleNamespace(returncode=0,stdout=json.dumps(value).encode(),stderr=b'')
        transport=GhBranchTransport(repository_id=subject.repository_id,base_ref='main',
            gh_path=gh,gh_sha256=sha256(gh.read_bytes()).hexdigest(),repository_root=repo,
            git_path=git_path,git_sha256=sha256(git_path.read_bytes()).hexdigest(),runner=Runner(),
            auth_environment=lambda: {'HOME':str(repo)})
        observation=GhMergeObserver(transport).observe_merged(expectation,authority=authority)
        self.assertEqual(observation.expectation,expectation)
        self.assertEqual(observation.observed_base_tip,expectation.merge_sha)
        self.assertEqual(calls,[(expectation,expectation.operation_key)]*3)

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
