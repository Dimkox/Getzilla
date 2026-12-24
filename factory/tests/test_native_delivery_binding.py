"""Actual native publication, finalized candidate and semantic proof on disposable PG."""
from datetime import datetime, timezone
import json
import subprocess
import uuid
from unittest.mock import patch

from factory.tests.test_contracts import valid_intake
from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import trusted_registry
from factory.tests.test_verification_runner_postgres import (
    DATABASE_URL, OPERATOR, WORKER, TrustedSnapshotBroker, VerificationRunnerPostgresTests,
)
from getzilla_factory.github_delivery import DeliveryError, DeliverySubject, NativeDeliverySourceReader
from getzilla_factory.launcher import result_ref
from getzilla_factory.models import ExecutionStage, RunRole
from getzilla_factory.service import FactoryService
from getzilla_factory.verification_runner import VerificationCheckV1
from getzilla_factory.workflow import NativeWorkflowBoundary
from tests._support import project_copy
from tests.test_intake_publication import PublicationTests


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


class NativeDeliverySourcePostgresTests(VerificationRunnerPostgresTests):

    def test_exact_native_root_candidate_is_bound_but_not_granted(self):
        import psycopg
        from getzilla import state, workflow_artifacts as artifacts
        from getzilla.workflow_factory_port import NativeWorkflowPort

        with project_copy(git=True) as root:
            git(root, "remote", "add", "origin", "https://github.com/owner/repository.git")
            publication = PublicationTests()
            package, record = publication.fixture(root)
            publication.publish(root, record)
            route = state.require_route_owner(root)
            worker = WORKER.__class__(route['session_id'], WORKER.kind, WORKER.scopes, WORKER.repositories)
            path = root / ".specify/specs/tasks.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            task = dict(key='retention', title='Retain records', depends_on=[], covers=['AC-001'],
                        files=['src/retention.py'], interfaces=['retain_records()'],
                        red=['python3', '-m', 'unittest', 'tests.test_requirements_intake'],
                        green=['python3', '-m', 'unittest', 'tests.test_requirements_intake'], status='complete')
            path.write_text(f'<!-- AGB-TASK {json.dumps(task)} -->\n')
            workflow = package / "workflow"
            workflow.mkdir(exist_ok=True)
            manifest = workflow / "manifest.json"
            manifest.write_text(json.dumps({"schema_version": 1, "sources": [{
                "source_type": "spec-kit", "source_version": "1", "role": "tasks",
                "path": path.relative_to(root).as_posix()}]}))
            bundle = artifacts.load_source_manifest(root, manifest)
            graph = artifacts.compile_task_graph(root, route['change_id'], bundle, route)
            (workflow / 'task-graph.json').write_bytes(artifacts.canonical_json(graph))
            base = git(root, 'rev-parse', 'HEAD')
            candidate = git(root, '-c', 'user.name=local', '-c', 'user.email=local@example.invalid',
                            'commit-tree', git(root, 'rev-parse', 'HEAD^{tree}'), '-p', base, '-m', 'candidate')
            now = datetime.now(timezone.utc).replace(microsecond=0)
            payload = valid_intake()
            payload.update(route_id=route['route_id'], change_id=route['change_id'], exact_base_sha=base)
            for section in ('architecture', 'governance'):
                payload[section].update(exact_base_sha=base, exact_head_sha=base)
            payload['m0_authority'].update(exact_head_sha=base, observed_at=now.isoformat())
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute("""INSERT INTO factory.m0_authority_observations
                    (observation_id,observed_at,check_name,exact_head_sha,issuer,evidence_digest,repository_id,policy_digest)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""", (uuid.uuid4(), now,
                    payload['m0_authority']['check_name'], base, 'external-trust-ci-api', 'e' * 64,
                    payload['repository_id'], payload['policy_digest']))
            admitted = self.service.intake(payload, actor=OPERATOR, now=now).task
            boundary = NativeWorkflowBoundary(root, payload['repository_id'], verify_authority=self.store._verify_m0_authority,
                                              product_root=admitted.task_id, native_port=NativeWorkflowPort(root))
            self.store.workflow_boundary = boundary
            plan = boundary.describe()
            published = self.service.publish_root_workflow(admitted.task_id, plan['graph_digest'], plan['authority_digest'],
                                                          payload['m0_authority'], actor=OPERATOR, now=now)
            packet = valid_packet()
            packet['provider']['capabilities'] = ['structured_output', 'usage']
            selection = dict(provider=packet['provider'], capability_policy=packet['capability_policy'], plan=packet['plan'],
                             workspace_handle=packet['workspace_handle'], prompt_template_digest='7' * 64,
                             role_definition_digest='8' * 64, tool_policy_digest='9' * 64, output_schema_digest='a' * 64)
            with boundary.locked(), self.store._transaction() as cursor:
                workflow_candidate = boundary.candidate(cursor, 'retention')
            execution = FactoryService(self.store, execution_registry=trusted_registry(selection)).claim_execution(
                owner=worker.actor_id, role=RunRole.WRITER, repositories=(payload['repository_id'],),
                lease_seconds=60, selection=selection, actor=worker, now=now, idempotency_key='1' * 64,
                workflow_candidate=workflow_candidate)
            self.assertEqual(execution.lease.task_id, published['nodes']['retention'])
            self.service.commit_execution_proposal(execution.lease, packet_digest=execution.packet_digest,
                sequence=1, event_type='usage.reported', payload=dict(provider_call_id='t09-call', price_table_digest='d' * 64,
                    input_tokens=10, output_tokens=5, reasoning_tokens=0, cost_usd_micros=25, output_bytes=20),
                actor=worker, idempotency_key='2' * 64)
            self.service.observe_usage(execution.lease, provider_call_id='t09-call', price_table_digest='d' * 64,
                cost_usd_micros=25, token_units=15, output_bytes=20, actor=worker, idempotency_key='3' * 64)
            self.service.commit_execution_proposal(execution.lease, packet_digest=execution.packet_digest,
                sequence=2, event_type='run.completed', payload={'summary': 'fixture complete'}, actor=worker, idempotency_key='4' * 64)
            for index, stage in enumerate((ExecutionStage.RUNNING, ExecutionStage.COLLECTING), start=5):
                self.service.advance_execution(execution.lease, packet_digest=execution.packet_digest,
                    stage=stage, actor=worker, idempotency_key=str(index) * 64)
            result = FactoryService(self.store, snapshot_broker=TrustedSnapshotBroker(candidate)).finalize_execution(
                execution.lease, packet_digest=execution.packet_digest, actor=worker, idempotency_key='7' * 64)
            git(root, 'update-ref', result_ref(result.task_id, result.run_id), candidate)
            fixture = self.verification_fixture(admitted, result)
            fixture.inputs['requirements'] = [{'kind': 'acceptance_criterion', 'requirement_id': 'AC-001'}]
            fixture.runner.check_provider = lambda subject: tuple(VerificationCheckV1(item, 'proven',
                evidence_refs=('check:fixture',)) for item in subject.requirements)
            verdict = fixture.runner.verify(result, fixture.inputs, actor=fixture.coordinator_actor)
            self.assertEqual(verdict.decision, 'pass')
            subject = DeliverySubject.from_verified(fixture.service, result, verdict.subject_digest,
                base_ref='main', actor=fixture.coordinator_actor)
            reader = NativeDeliverySourceReader(fixture.service, result, fixture.coordinator_actor)
            observed = reader.read(subject, subject.operation_key)
            self.assertEqual((observed.logical_task_id, observed.principal, observed.input_head_sha),
                             (route['logical_task_id'], route['session_id'], base))
            self.assertEqual(observed.product_root_task_id, admitted.task_id)
            self.assertEqual(observed.graph_digest, plan['graph_digest'])
            self.assertNotEqual(base, subject.head_sha)
            self.assertIsNot(observed, True)
            self.assertEqual(reader.read(subject, subject.branch_operation_key).subject, subject)
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_source_unavailable'):
                reader.read(subject, 'f' * 64)
            with patch('getzilla.state.current_session', return_value='foreign-owner'):
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_source_unavailable'):
                    reader.read(subject, subject.operation_key)
            git(root, 'update-ref', result_ref(result.task_id, result.run_id), base)
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_source_unavailable'):
                reader.read(subject, subject.operation_key)
