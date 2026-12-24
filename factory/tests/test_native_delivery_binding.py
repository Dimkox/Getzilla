"""Actual native publication, finalized candidate and semantic proof on disposable PG."""
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
import subprocess
import uuid
from unittest.mock import Mock, patch

from factory.tests.test_contracts import valid_intake
from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import trusted_registry
from factory.tests.test_verification_runner_postgres import (
    DATABASE_URL, OPERATOR, WORKER, TrustedSnapshotBroker, VerificationRunnerPostgresTests,
)
from getzilla_factory.github_delivery import (DeliveryError, DeliverySubject, NativeDeliveryGrantReader,
                                               NativeDeliverySourceReader)
from getzilla_factory.launcher import result_ref
from getzilla_factory.models import Actor, ExecutionStage, RunRole
from getzilla_factory.service import FactoryService
from getzilla_factory.workflow import NativeWorkflowBoundary
from tests._support import project_copy
from tests.test_intake_publication import PublicationTests


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


class NativeDeliverySourcePostgresTests(VerificationRunnerPostgresTests):

    def test_exact_native_root_candidate_is_bound_but_not_granted(self):
        self.exercise_native_qualified_delivery(candidate_days=7, expected_verdict='pass')

    def test_independent_original_holdout_repair_has_zero_delivery(self):
        self.exercise_native_qualified_delivery(candidate_days=6, expected_verdict='repair')

    def exercise_native_qualified_delivery(self, *, candidate_days, expected_verdict):
        import psycopg
        from hashlib import sha256
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory import native_verification_host
        from getzilla import state, workflow_artifacts as artifacts
        from getzilla.workflow_factory_port import NativeWorkflowPort

        with project_copy(git=True) as root:
            git(root, "remote", "add", "origin", "https://github.com/owner/repository.git")
            # Actual pure source at the base, and an independently committed
            # detached candidate, never touching the owned native checkout HEAD.
            (root / 'retention.py').write_text('def retention_days():\n    return 0\n')
            git(root, 'add', 'retention.py')
            git(root, '-c', 'user.name=local', '-c', 'user.email=local@example.invalid',
                'commit', '-qm', 'retention base')
            base = git(root, 'rev-parse', 'HEAD')
            with TemporaryDirectory() as temporary:
                candidate_worktree = Path(temporary).resolve() / 'candidate'
                git(root, 'worktree', 'add', '--detach', str(candidate_worktree), base)
                (candidate_worktree / 'retention.py').write_text(f'def retention_days():\n    return {candidate_days}\n')
                git(candidate_worktree, 'add', 'retention.py')
                git(candidate_worktree, '-c', 'user.name=local', '-c', 'user.email=local@example.invalid',
                    'commit', '-qm', 'candidate retention behavior')
                candidate = git(candidate_worktree, 'rev-parse', 'HEAD')
                git(root, 'worktree', 'remove', str(candidate_worktree))
            publication = PublicationTests()
            package, record = publication.fixture(root)
            record['snapshot']['scope'] = ['retention.py']
            publication.publish(root, record)
            route = state.require_route_owner(root)
            worker = WORKER.__class__(route['session_id'], WORKER.kind, WORKER.scopes, WORKER.repositories)
            path = root / ".specify/specs/tasks.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            task = dict(key='retention', title='Retain records', depends_on=[], covers=['AC-001'],
                        files=['retention.py'], interfaces=['retention_days()'],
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
            self.assertEqual(git(root, 'rev-parse', 'HEAD'), base)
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
            # Read the original obligation from actual native graph/PG material.
            # The expectation is seven days from the original requirement,
            # never from candidate behavior.
            _, original = fixture.service.native_verification_source(result.task_id,
                result.workspace_result_digest, actor=fixture.coordinator_actor)
            self.assertEqual(set(original), {'acceptance_criterion:AC-001'})
            self.assertEqual(original['acceptance_criterion:AC-001']['statement'], 'Keep records for seven days.')
            qualification = {'schema_version': 1, 'repository_id': admitted.repository_id,
                'task_id': result.task_id, 'result_digest': result.workspace_result_digest,
                'head_sha': result.exact_head_sha, 'input_head_sha': base, 'risk_level': 'low', 'diff_limit': 100,
                'bindings': [{'requirement': {'kind': 'acceptance_criterion', 'requirement_id': 'AC-001'},
                    'source_digest': canonical_digest(original['acceptance_criterion:AC-001']),
                    'probe': {'name': 'original-retention-days', 'module': 'retention', 'function': 'retention_days',
                              'arguments_json': '[]', 'expected_json': '7'}}]}
            raw_plan = json.dumps(qualification, sort_keys=True, separators=(',', ':')).encode()
            qualified = native_verification_host._parse_qualification(raw_plan)
            plan_digest = sha256(raw_plan).hexdigest()
            scratch = Path(self.enterContext(TemporaryDirectory())).resolve()
            validator = Actor('t07-verifier', 'validator', frozenset({'semantic:validate'}),
                              frozenset({admitted.repository_id}))
            adjudicator = Actor('t07-adjudicator', 'adjudicator', frozenset({'semantic:adjudicate'}),
                                frozenset({admitted.repository_id}))
            delivery_actor = Actor('t09-delivery-read', 'operator', frozenset({'task:read', 'semantic:read'}),
                                    frozenset({admitted.repository_id}))

            class TestProcessOnly:
                def command(self, spec):
                    return ()

            def verify():
                with (patch.object(native_verification_host, '_read_qualification', return_value=qualified),
                      patch('getzilla_factory.native_verification.BubblewrapConfine', TestProcessOnly)):
                    return native_verification_host.verify_qualified_native_result(fixture.service, result,
                        root, scratch, None, plan_digest, actor=fixture.coordinator_actor,
                        validator_actor=validator, adjudicator_actor=adjudicator, enabled=True)

            def qualified_delivery(host, transport, stage, **options):
                # Root-file ownership and real bwrap are not qualified here.
                # Actual original source, Git objects, isolated pure probe,
                # role stores, semantic adjudication, grant and journal are real.
                with (patch.object(native_verification_host, '_read_qualification', return_value=qualified),
                      patch('getzilla_factory.native_verification.BubblewrapConfine', TestProcessOnly)):
                    return host.verify_and_deliver(fixture.service, result, scratch, None, plan_digest,
                        coordinator_actor=fixture.coordinator_actor, validator_actor=validator,
                        adjudicator_actor=adjudicator, delivery_actor=delivery_actor,
                        transport=transport, stage=stage, **options)

            if expected_verdict == 'repair':
                host, transport, remote = self.delivery_fixture(root,
                    SimpleNamespace(repository_id=admitted.repository_id, base_ref='main'))
                # Disabled default does not invoke verification, and the actual
                # negative independent holdout may never invoke the transport.
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_disabled'):
                    qualified_delivery(host, transport, 'branch')
                verdict, delivery = qualified_delivery(host, transport, 'branch', enabled=True, reconcile_only=False)
                self.assertEqual(verdict.decision, 'repair')
                self.assertIsNone(delivery)
                self.assertEqual(remote.calls, [])
                self.assertEqual(remote.effects, [])
                self.assertEqual(fixture.service.get_semantic_verdict(result.task_id, verdict.subject_digest,
                    actor=fixture.coordinator_actor)['verdict'], verdict.to_dict())
                # The actual original repair verdict can be handed to the
                # existing T08 broker, but cannot create a child without a
                # separately observed exact candidate-head M0 authorization.
                from factory.tests.test_postgres_integration import REPAIR_CHILD_BROKER
                from getzilla_factory.repair_child_broker import FactoryRepairChildBroker
                from getzilla_factory.semantic_repair import RepairChildProposalV1
                from getzilla_factory.store import StoreError

                repair_actor = Actor('repair-coordinator', 'operator', frozenset({'semantic:repair'}),
                                     frozenset({admitted.repository_id}))
                broker_actor = replace(REPAIR_CHILD_BROKER, repositories=frozenset({admitted.repository_id}))
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_disabled'):
                    host.repair_accepted(fixture.service, result.task_id, verdict, delivery_actor, repair_actor)
                with self.assertRaisesRegex(DeliveryError, 'native_repair_broker_unavailable'):
                    host.repair_accepted(fixture.service, result.task_id, verdict, delivery_actor, repair_actor,
                                         enabled=True)
                broker = FactoryRepairChildBroker(fixture.service, actor=broker_actor,
                                                   prepare=self.store.prepare_repair_child_intake)
                with patch.object(fixture.service, 'repair_child_broker', broker):
                    # An altered verdict cannot plan a directive, and replay of
                    # the actual one cannot reserve a duplicate repair child.
                    with self.assertRaisesRegex(DeliveryError, 'native_delivery_accepted_candidate_unavailable'):
                        host.repair_accepted(fixture.service, result.task_id, replace(verdict, subject_digest='f'*64),
                                             delivery_actor, repair_actor, enabled=True)
                    for _ in range(2):
                        with self.assertRaisesRegex(StoreError, 'repair child authority unavailable'):
                            host.repair_accepted(fixture.service, result.task_id, verdict, delivery_actor,
                                                 repair_actor, enabled=True)
                with psycopg.connect(DATABASE_URL) as connection:
                    rows = connection.execute(
                        "SELECT body FROM factory.semantic_child_proposals WHERE subject_digest=%s",
                        (verdict.subject_digest,)).fetchall()
                    self.assertEqual(len(rows), 1)
                    proposal = RepairChildProposalV1.from_dict(rows[0][0])
                    self.assertEqual((proposal.parent_task_id, proposal.parent_run_id, proposal.parent_fence,
                                      proposal.parent_workspace_result_digest, proposal.parent_exact_head_sha),
                                     (result.task_id, result.run_id, execution.lease.fence,
                                      result.workspace_result_digest, candidate))
                    packet_limits = self.store.workspace_result(result.task_id, result.workspace_result_digest)['packet'].limits
                    for field in ('max_cost_usd_micros', 'max_token_units', 'max_output_bytes', 'max_events'):
                        self.assertLessEqual(getattr(proposal, field), getattr(packet_limits, field))
                    self.assertLessEqual(proposal.deadline_at, self.store.get_task(result.task_id).deadline_at)
                    self.assertEqual(connection.execute(
                        "SELECT count(*) FROM factory.tasks WHERE source_id=%s", (proposal.digest,)).fetchone()[0], 0)
                    self.assertEqual(connection.execute(
                        "SELECT count(*) FROM factory.semantic_child_task_bindings WHERE child_proposal_digest=%s",
                        (proposal.digest,)).fetchone()[0], 0)
                    self.assertEqual(connection.execute(
                        "SELECT count(*) FROM factory.m0_authority_observations WHERE exact_head_sha=%s",
                        (candidate,)).fetchone()[0], 0)
                self.assertEqual(remote.calls, [])
                self.assertEqual(remote.effects, [])
                with self.store._transaction() as cursor:
                    cursor.execute("SELECT count(*) FROM factory.command_results WHERE action LIKE 'github.delivery.%'")
                    self.assertEqual(cursor.fetchone()[0], 0)
                return
            verdict = verify()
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
            branch = reader.read(subject, subject.branch_operation_key)
            self.assertEqual(branch.subject, subject)
            self.exercise_explicit_grants(root, fixture, result, verdict, subject, observed, branch,
                                          delivery_actor, qualified_delivery)
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_source_unavailable'):
                reader.read(subject, 'f' * 64)
            with patch('getzilla.state.current_session', return_value='foreign-owner'):
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_source_unavailable'):
                    reader.read(subject, subject.operation_key)
            git(root, 'update-ref', result_ref(result.task_id, result.run_id), base)
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_source_unavailable'):
                reader.read(subject, subject.operation_key)

    def exercise_explicit_grants(self, root, fixture, result, verdict, subject, observed, branch,
                                 delivery_actor, qualified_delivery):
        from getzilla import state
        from getzilla.operational_policy import OperationalPolicyV2, OperationalRuleV2

        draft_resource = f'github-api:POST github.com/repos/{subject.repository_id}/pulls'
        branch_resource = f'https://github.com/{subject.repository_id}.git {subject.head_ref}'
        rules = (OperationalRuleV2('external-write', 'external-write', draft_resource),
                 OperationalRuleV2('production', 'git-push-branch', branch_resource))
        now = datetime.now(timezone.utc)
        policy = OperationalPolicyV2(2, 'owner-policy', 7, observed.principal, subject.repository_id,
                                     'local-test-host', rules, 600, now + timedelta(hours=1), 'owner-revocation')
        parent_data = asdict(policy)
        parent_data['expires_at'] = policy.expires_at.isoformat()
        parent_snapshot = dict(policy=parent_data, revoked=False)

        def row(binding, rule):
            return dict(binding=asdict(binding), scope=rule.scope, action=rule.action, resource=rule.resource,
                        policy_id=policy.policy_id, policy_revision=policy.revision, policy_digest=policy.digest,
                        environment_id=policy.environment_id, revocation_ref=policy.revocation_ref,
                        issued_at=(now-timedelta(seconds=1)).isoformat(),
                        expires_at=(now+timedelta(minutes=5)).isoformat(), revoked=False)

        grants = dict(schema_version=1, grants=[row(observed, rules[0]), row(branch, rules[1])])
        data = deepcopy(grants)

        def local_snapshot():
            return json.dumps(data).encode()

        def parent_file(_root, relative, **options):
            self.assertEqual(options, dict(limit=65_536, single_link=True, public_source=True))
            self.assertEqual(relative, 'getzilla/operational-policy.json')
            return json.dumps(parent_snapshot).encode()

        grant_reader = NativeDeliveryGrantReader(fixture.service, result, fixture.coordinator_actor)
        # This isolated PG host uses mapped non-root ownership for /etc, so simulate
        # only the operator custody owner and bytes; the actual Core baseline remains real.
        operator = Mock(spec=type(root))
        operator.lstat.return_value.st_uid = 0
        with (patch('getzilla.workflow_factory_port._DELIVERY_OPERATOR_ROOT', operator),
              patch('getzilla.operational_policy_reader._OPERATOR_ROOT', operator),
              patch('getzilla.workflow_factory_port._read_delivery_grant_file', side_effect=local_snapshot),
              patch('getzilla.operational_policy_reader.read_package_file', side_effect=parent_file)):
            # An explicitly qualified candidate is still insufficient without the existing Core grant.
            self.assertFalse(grant_reader(subject, subject.operation_key))
            host, transport, remote = self.delivery_fixture(root, subject)
            def deliver(stage, *, selected_task=subject.task_id, selected_verdict=verdict,
                        selected_actor=delivery_actor, **options):
                return host.deliver_accepted(fixture.service, selected_task, selected_verdict,
                    selected_actor, transport, stage, **options)
            with patch.object(fixture.service, 'get_semantic_subject', side_effect=AssertionError('disabled must not read')):
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_disabled'):
                    deliver('branch')
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_disabled'):
                deliver('branch')
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_disabled'):
                deliver('branch', enabled=1)
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_host_binding'):
                deliver('merge', enabled=True)
            from scripts.getzilla_native_delivery import NativeDeliveryHost
            with self.assertRaisesRegex(DeliveryError, 'native_delivery_host_binding'):
                NativeDeliveryHost(root.parent).deliver_verified(fixture.service, result, subject.subject_digest,
                    fixture.coordinator_actor, transport, 'branch', enabled=True)
            with self.assertRaisesRegex(DeliveryError, 'delivery_authority_refused'):
                deliver('branch', enabled=True, reconcile_only=False)
            self.assertEqual(remote.calls, [])
            self.assertEqual(remote.effects, [])
            for rule in rules:
                state.add_approval(root, rule.scope, 'disposable explicit baseline', 5,
                                   actions=[rule.action], resources=[rule.resource])
            from getzilla.operational_admission import current_policy
            self.assertEqual(current_policy(policy.policy_id), policy)
            for rule in rules:
                self.assertTrue(state.has_valid_approval(root, rule.scope, action=rule.action, resource=rule.resource), rule.scope)
            self.assertEqual(grant_reader.read(subject, subject.operation_key), observed)
            self.assertTrue(grant_reader(subject, subject.operation_key))
            self.assertTrue(grant_reader(subject, subject.branch_operation_key))
            # The persisted typed verdict, not a result or manual acceptance JSON,
            # selects the actual immutable workspace through scoped service reads.
            for options in (
                {'selected_verdict': verdict.to_dict()},
                {'selected_verdict': replace(verdict, subject_digest='f'*64)},
                {'selected_verdict': replace(verdict, residual_risk='low' if verdict.residual_risk != 'low' else 'high')},
                {'selected_task': str(uuid.uuid4())},
                {'selected_actor': replace(delivery_actor, scopes=frozenset({'semantic:read'}))},
                {'selected_actor': replace(delivery_actor, repositories=frozenset({'foreign/repo'}))},
            ):
                with self.subTest(selection=tuple(options)):
                    with self.assertRaisesRegex(DeliveryError, 'native_delivery_accepted_candidate_unavailable'):
                        deliver('branch', enabled=True, reconcile_only=False, **options)
            service = fixture.service
            material = service.get_workspace_result(subject.task_id, subject.workspace_result_digest, actor=delivery_actor)
            for altered in (
                {**material, 'result': replace(material['result'], exact_head_sha=observed.input_head_sha)},
                {**material, 'result': replace(material['result'], workspace_result_digest='f'*64)},
                {**material, 'packet': replace(material['packet'], fence=material['packet'].fence+1)},
                {**material, 'packet': replace(material['packet'], owner='foreign-owner')},
            ):
                with patch.object(service, 'get_workspace_result', return_value=altered):
                    with self.assertRaisesRegex(DeliveryError, 'native_delivery_accepted_candidate_unavailable'):
                        deliver('branch', enabled=True, reconcile_only=False)
            with patch.object(service, 'get_workspace_result', side_effect=KeyError('missing persisted evidence')):
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_accepted_candidate_unavailable'):
                    deliver('branch', enabled=True, reconcile_only=False)
            with patch.object(service, 'get_semantic_verdict', side_effect=KeyError('missing persisted verdict')):
                with self.assertRaisesRegex(DeliveryError, 'native_delivery_accepted_candidate_unavailable'):
                    deliver('branch', enabled=True, reconcile_only=False)
            with patch('getzilla.state.current_session', return_value='foreign-owner'):
                with self.assertRaisesRegex(DeliveryError, 'delivery_authority_refused'):
                    deliver('branch', enabled=True, reconcile_only=False)
            self.assertEqual(remote.calls, [])
            self.assertEqual(remote.effects, [])
            # The actual host composes the pinned transport and existing PG journal;
            # only the external command runner simulates effects. No network is used.
            self.assertEqual(deliver('branch', enabled=True).state, 'unknown')
            self.assertEqual(remote.effects, [])
            verified, delivery = qualified_delivery(host, transport, 'branch', enabled=True, reconcile_only=False)
            self.assertEqual(verified, verdict)
            self.assertEqual(delivery.state, 'branch_observed')
            self.assertEqual(len(remote.effects), 1)
            push = remote.effects[0]
            self.assertIn('--no-force', push)
            self.assertIn('--no-follow-tags', push)
            self.assertIn('--recurse-submodules=no', push)
            self.assertNotIn('--no-verify', push)
            self.assertEqual(push[-2:], (f'https://github.com/{subject.repository_id}.git',
                                          subject.head_sha + ':refs/heads/' + subject.head_ref))
            # Branch authority cannot publish a draft if its exact grant is revoked.
            data['grants'][0]['revoked'] = True
            calls = len(remote.calls)
            with self.assertRaisesRegex(DeliveryError, 'delivery_authority_refused'):
                deliver('draft', enabled=True, reconcile_only=False)
            self.assertEqual(len(remote.calls), calls)
            data['grants'][0]['revoked'] = False
            self.assertEqual(deliver('draft', enabled=True).state, 'unknown')
            self.assertEqual(len(remote.effects), 1)
            verified, proposal = qualified_delivery(host, transport, 'draft', enabled=True, reconcile_only=False)
            self.assertEqual(verified, verdict)
            self.assertEqual((proposal.state, proposal.proposal_number), ('proposal_observed', 42))
            self.assertEqual(len(remote.effects), 2)
            self.assertEqual(remote.effects[1], ('POST', f'repos/{subject.repository_id}/pulls'))
            self.assertEqual(remote.payload['head'], subject.head_ref)
            self.assertEqual(remote.payload['base'], subject.base_ref)
            self.assertIs(remote.payload['draft'], True)
            self.assertIs(remote.payload['maintainer_can_modify'], False)
            self.assertIn(subject.operation_key, remote.payload['body'])
            self.assertEqual(deliver('branch', enabled=True, reconcile_only=False).state, 'branch_observed')
            self.assertEqual(deliver('draft', enabled=True, reconcile_only=False), proposal)
            self.assertEqual(len(remote.effects), 2)
            with self.store._transaction() as cursor:
                cursor.execute("SELECT correlation_id, result->>'state' FROM factory.command_results "
                               "WHERE correlation_id IN (%s,%s)", (subject.branch_operation_key, subject.operation_key))
                self.assertEqual(set(cursor.fetchall()), {
                    (subject.branch_operation_key, 'prepared'), (subject.branch_operation_key, 'branch_observed'),
                    (subject.operation_key, 'prepared'), (subject.operation_key, 'proposal_observed')})
            # The root HEAD still differs from the candidate. A root-only approval cannot substitute.
            for field, altered in (
                ('principal', 'foreign'), ('authority_epoch', observed.authority_epoch+1),
                ('authority_epoch', bool(observed.authority_epoch)),
                ('context_revision', observed.context_revision+1), ('context_digest', 'f'*64),
                ('product_root_task_id', str(uuid.uuid4())), ('graph_digest', 'f'*64),
                ('input_head_sha', 'a'*40), ('authority_digest', 'e'*64),
            ):
                with self.subTest(field=field):
                    data['grants'][0]['binding'][field] = altered
                    self.assertFalse(grant_reader(subject, subject.operation_key))
                    data['grants'] = deepcopy(grants['grants'])
            for field, altered in (
                ('head_sha', observed.input_head_sha), ('base_ref', 'different'),
                ('base_sha', 'f'*40), ('repository_id', 'foreign/repo'),
            ):
                with self.subTest(subject_field=field):
                    data['grants'][0]['binding']['subject'][field] = altered
                    self.assertFalse(grant_reader(subject, subject.operation_key))
                    data['grants'] = deepcopy(grants['grants'])
            for field, altered in (
                ('scope', 'production'), ('resource', 'github-api:POST github.com/repos/foreign/repo/pulls'),
                ('revoked', True), ('policy_revision', 8), ('policy_digest', 'f'*64),
                ('expires_at', (now-timedelta(seconds=2)).isoformat()),
                ('issued_at', (now+timedelta(seconds=30)).isoformat()),
                ('environment_id', 'another-host'), ('revocation_ref', 'another-revocation'),
            ):
                with self.subTest(grant_field=field):
                    data['grants'][0][field] = altered
                    self.assertFalse(grant_reader(subject, subject.operation_key))
                    data['grants'] = deepcopy(grants['grants'])
            parent_snapshot['revoked'] = True
            self.assertFalse(grant_reader(subject, subject.operation_key))
            parent_snapshot['revoked'] = False
            parent_snapshot['policy']['revision'] = 8
            self.assertFalse(grant_reader(subject, subject.operation_key))
            parent_snapshot['policy']['revision'] = policy.revision
            data['grants'] = [deepcopy(grants['grants'][1])]
            self.assertFalse(grant_reader(subject, subject.operation_key))
            self.assertTrue(grant_reader(subject, subject.branch_operation_key))
            data['grants'] = [deepcopy(grants['grants'][0]), deepcopy(grants['grants'][0])]
            self.assertFalse(grant_reader(subject, subject.operation_key))
            data['grants'] = deepcopy(grants['grants'])
            # Snapshot changed between observations: no cached decision.
            changed = deepcopy(data)
            changed['grants'][0]['revoked'] = True
            with patch('getzilla.workflow_factory_port._read_delivery_grant_file', side_effect=[
                json.dumps(data).encode(), json.dumps(changed).encode()]):
                self.assertFalse(grant_reader(subject, subject.operation_key))
            with patch('getzilla.workflow_factory_port._read_delivery_grant_file', side_effect=FileNotFoundError()):
                self.assertFalse(grant_reader(subject, subject.operation_key))
            with patch('getzilla.workflow_factory_port._read_delivery_grant_file', return_value=b'{"schema_version":1,"schema_version":1,"grants":[]}'):
                self.assertFalse(grant_reader(subject, subject.operation_key))
            operator.lstat.return_value.st_uid = 1000
            self.assertFalse(grant_reader(subject, subject.operation_key))
            operator.lstat.return_value.st_uid = 0
            self.assertTrue(grant_reader(subject, subject.operation_key))
            with patch('getzilla.state.current_session', return_value='foreign-owner'):
                self.assertFalse(grant_reader(subject, subject.operation_key))
            ref = result_ref(result.task_id, result.run_id)
            git(root, 'update-ref', ref, observed.input_head_sha)
            try:
                self.assertFalse(grant_reader(subject, subject.operation_key))
            finally:
                git(root, 'update-ref', ref, subject.head_sha)

    def delivery_fixture(self, root, subject):
        """Actual Git read-only commands; explicit simulated GitHub boundary and effects."""
        from hashlib import sha256
        from pathlib import Path
        import shutil
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        from pilot.live_github import SubprocessCommandRunner
        from scripts.getzilla_native_delivery import NativeDeliveryHost

        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        gh = directory / 'fixture-gh'
        gh.write_bytes(b'local simulated CLI, never executes')
        gh.chmod(0o700)
        git_path = Path(shutil.which('git')).resolve()
        real = SubprocessCommandRunner()
        outer = self

        class Remote:
            def __init__(self):
                self.calls, self.effects, self.proposals = [], [], []
                self.head = None
                self.payload = None
                self.detail = None

            def run(self, **kw):
                argv = kw['argv']
                self.calls.append(argv)
                if argv[0] == str(git_path):
                    if 'push' in argv:
                        self.effects.append(argv)
                        self.head = subject.head_sha
                        raise TimeoutError('simulated lost reply after exact branch effect')
                    # No other Git mutation may escape the fake boundary.
                    outer.assertIn(argv[3], ('rev-parse', 'cat-file', 'merge-base', 'config', 'remote'))
                    outer.assertEqual(argv[1:3], ('-C', str(root)))
                    return real.run(**kw)
                outer.assertEqual(argv[0], str(gh))
                method = argv[argv.index('--method') + 1]
                endpoint = argv[argv.index('--method') + 2]
                prefix = f'repos/{subject.repository_id}'
                if method == 'POST':
                    outer.assertEqual(endpoint, prefix + '/pulls')
                    self.effects.append((method, endpoint))
                    self.payload = json.loads(kw['stdin'])
                    def observation(ref, sha):
                        return {'ref': ref, 'sha': sha, 'repo': {'full_name': subject.repository_id}}
                    self.detail = {
                        'number': 42, 'head': observation(subject.head_ref, subject.head_sha),
                        'base': observation(subject.base_ref, subject.base_sha), 'draft': True,
                        'state': 'open', 'body': self.payload['body'], 'maintainer_can_modify': False}
                    self.proposals = [{key: value for key, value in self.detail.items()
                                       if key != 'maintainer_can_modify'}]
                    raise TimeoutError('simulated lost reply after exact draft effect')
                outer.assertEqual(method, 'GET')
                if endpoint == prefix:
                    response = {'full_name': subject.repository_id, 'default_branch': subject.base_ref}
                elif endpoint == prefix + '/pulls':
                    response = self.proposals
                elif endpoint == prefix + '/pulls/42':
                    response = self.detail
                elif endpoint == prefix + '/git/ref/heads/' + subject.base_ref:
                    response = {'ref': 'refs/heads/' + subject.base_ref,
                                'object': {'type': 'commit', 'sha': subject.base_sha}}
                elif endpoint == prefix + '/git/ref/heads/' + subject.head_ref:
                    if self.head is None:
                        return SimpleNamespace(returncode=1, stdout=b'', stderr=b'gh: Not Found (HTTP 404)\n')
                    response = {'ref': 'refs/heads/' + subject.head_ref,
                                'object': {'type': 'commit', 'sha': self.head}}
                else:
                    raise AssertionError('unexpected simulated endpoint')
                return SimpleNamespace(returncode=0, stdout=json.dumps(response).encode(), stderr=b'')

        remote = Remote()
        transport = GhBranchTransport(repository_id=subject.repository_id, base_ref=subject.base_ref,
            repository_root=root, gh_path=gh, gh_sha256=sha256(gh.read_bytes()).hexdigest(),
            git_path=git_path, git_sha256=sha256(git_path.read_bytes()).hexdigest(),
            auth_environment=lambda: {'HOME': str(directory)}, runner=remote)
        return NativeDeliveryHost(root), transport, remote
