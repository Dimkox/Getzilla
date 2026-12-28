from datetime import datetime, timedelta, timezone
import unittest
from uuid import uuid4

from getzilla_factory.contracts import ContractError, TaskIntakeV1
from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected, build_root_workflow_intakes

from factory.tests.test_contracts import valid_intake


class _RootWorkflowFixture:
    """Share setup without inheriting another concrete test case."""
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        payload = valid_intake()
        payload['m0_authority']['observed_at'] = self.now.isoformat()
        self.root = TaskIntakeV1.from_dict(payload, now=self.now)
        self.proof = payload['m0_authority']
        self.root_id = str(uuid4())
        self.plan = dict(
            graph_digest='a' * 64, authority_digest='b' * 64,
            nodes=[dict(node_key=key, repository_id=self.root.repository_id, source_type='api',
                        source_id=NativeWorkflowBoundary.source_id(self.root.change_id, key, self.root_id),
                        source_digest=('c' if key == 'a' else 'd') * 64,
                        route_id=self.root.route_id, change_id=self.root.change_id,
                        exact_head_sha=self.root.governance.exact_head_sha, spec_digest='e' * 64,
                        acceptance_ids=[criterion]) for key, criterion in [('a', 'AC-001'), ('b', 'AC-002')]],
        )


class RootWorkflowPublicationTests(_RootWorkflowFixture, unittest.TestCase):
    def test_nodes_keep_the_root_handoffs_and_divide_spend(self):
        records = build_root_workflow_intakes(self.root, self.root_id, self.plan, self.proof, now=self.now)
        repeat = build_root_workflow_intakes(self.root, self.root_id, self.plan, self.proof, now=self.now)
        self.assertEqual(records, repeat)
        self.assertEqual([key for key, _ in records], ['a', 'b'])
        self.assertEqual([item.acceptance_ids for _, item in records], [('AC-001',), ('AC-002',)])
        self.assertEqual(len({item.request_id for _, item in records}), 2)
        self.assertEqual(sum(item.limits.max_cost_usd_micros for _, item in records),
                         self.root.limits.max_cost_usd_micros)
        for key, item in records:
            self.assertEqual(item.architecture, self.root.architecture)
            self.assertEqual(item.governance, self.root.governance)
            self.assertEqual(item.m0_authority, self.root.m0_authority)
            self.assertEqual(item.source_id, NativeWorkflowBoundary.source_id(self.root.change_id, key, self.root_id))
            self.assertNotEqual(item.source_id, NativeWorkflowBoundary.source_id(self.root.change_id, key, str(uuid4())))

    def test_wrong_native_change_and_bootstrap_proof_refuse_the_batch(self):
        with self.assertRaisesRegex(WorkflowRejected, 'node-root-mismatch'):
            nodes = [dict(node, change_id='wrong') for node in self.plan['nodes']]
            build_root_workflow_intakes(self.root, self.root_id, dict(self.plan, nodes=nodes), self.proof, now=self.now)
        with self.assertRaisesRegex(WorkflowRejected, 'node-authority-required'):
            build_root_workflow_intakes(self.root, self.root_id, self.plan, {'bootstrap_exception': 'claw'}, now=self.now)
        with self.assertRaisesRegex(WorkflowRejected, 'node-authority-required'):
            build_root_workflow_intakes(self.root, self.root_id, self.plan, dict(self.proof, issuer='extra'), now=self.now)

    def test_nodes_enter_on_an_installed_exception_as_on_an_observation(self):
        exception = dict(bootstrap_exception='claw-root-nodes', issuer='owner', scope='claw',
                         expires_at=(self.now + timedelta(hours=2)).isoformat())
        records = build_root_workflow_intakes(self.root, self.root_id, self.plan, exception, now=self.now)
        self.assertEqual([item.m0_authority.bootstrap_exception for _, item in records], ['claw-root-nodes'] * 2)
        self.assertEqual([item.m0_authority.expires_at for _, item in records],
                         [(self.now + timedelta(hours=2))] * 2)
        self.assertEqual([item.policy_digest for _, item in records], [self.root.policy_digest] * 2)


class FirstSuccessorRebindTests(_RootWorkflowFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.previous = build_root_workflow_intakes(
            self.root, self.root_id, self.plan, self.proof, now=self.now)[1][1]
        self.merge = "9" * 40
        self.node = dict(self.plan["nodes"][1], exact_head_sha=self.merge, source_digest="f" * 64)
        self.handoffs = {
            "architecture": dict(self.previous.to_dict()["architecture"], exact_base_sha=self.merge,
                                 exact_head_sha=self.merge, architecture_evidence_digest="8" * 64),
            "governance": dict(self.previous.to_dict()["governance"], exact_base_sha=self.merge,
                               exact_head_sha=self.merge, governance_evidence_digest="7" * 64),
            "m0_authority": dict(self.proof, exact_head_sha=self.merge),
        }

    def rebound(self, **overrides):
        from getzilla_factory.workflow import build_rebound_workflow_intake
        arguments = dict(node=self.node, handoffs=self.handoffs, remaining_seconds=100,
                         operation_key="4" * 64, now=self.now)
        arguments.update(overrides)
        return build_rebound_workflow_intake(self.previous, self.root_id, **arguments)

    def test_exact_unspent_successor_keeps_source_and_never_renews_budget(self):
        result = self.rebound()
        self.assertEqual(result.source_id, self.previous.source_id)
        self.assertEqual(result.acceptance_ids, self.previous.acceptance_ids)
        self.assertEqual(result.spec_digest, self.previous.spec_digest)
        self.assertEqual(result.policy_digest, self.previous.policy_digest)
        self.assertEqual(result.exact_base_sha, self.merge)
        self.assertEqual(result.architecture.exact_head_sha, self.merge)
        self.assertEqual(result.governance.exact_head_sha, self.merge)
        self.assertEqual(result.m0_authority.exact_head_sha, self.merge)
        self.assertEqual(result.limits.wall_seconds, 100)
        self.assertEqual(result.limits.max_token_units, self.previous.limits.max_token_units)
        self.assertEqual(result.limits.max_cost_usd_micros, self.previous.limits.max_cost_usd_micros)
        self.assertEqual(result, self.rebound())

    def test_old_head_handoff_and_changed_obligations_refuse(self):
        for changes in ({"node": dict(self.node, spec_digest="0" * 64)},
                        {"node": dict(self.node, acceptance_ids=["AC-001"])},
                        {"handoffs": dict(self.handoffs, architecture=self.previous.to_dict()["architecture"])},
                        {"handoffs": dict(self.handoffs, governance=self.previous.to_dict()["governance"])},
                        {"handoffs": dict(self.handoffs, m0_authority=self.proof)},
                        {"remaining_seconds": 0}):
            with self.subTest(changes=changes), self.assertRaises((WorkflowRejected, ValueError)):
                self.rebound(**changes)


    def test_deadline_cannot_extend_and_foreign_root_cannot_rebind(self):
        from getzilla_factory.workflow import build_rebound_workflow_intake

        result = self.rebound(remaining_seconds=self.previous.limits.wall_seconds + 500)
        self.assertEqual(result.limits, self.previous.limits)
        with self.assertRaises(WorkflowRejected):
            build_rebound_workflow_intake(self.previous, str(uuid4()), node=self.node,
                handoffs=self.handoffs, remaining_seconds=100, operation_key="4" * 64, now=self.now)

    def test_predecessor_and_continuation_identities_cannot_overwrite_publication(self):
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.workflow import (
            predecessor_workflow_inputs, root_workflow_continuation_key, root_workflow_publication_key,
        )

        current = dict(head=self.merge, authority={"head_sha": self.merge, "spec_digest": "a" * 64})
        current["authority_digest"] = canonical_digest(current["authority"])
        previous = predecessor_workflow_inputs(current, self.previous.exact_base_sha)
        self.assertEqual(previous["head"], self.previous.exact_base_sha)
        self.assertEqual(previous["authority"]["spec_digest"], current["authority"]["spec_digest"])
        self.assertEqual(previous["authority_digest"], canonical_digest(previous["authority"]))
        self.assertEqual(current["authority"]["head_sha"], self.merge)
        self.assertNotEqual(root_workflow_continuation_key(self.root_id), root_workflow_publication_key(self.root_id))
        self.assertNotEqual(root_workflow_continuation_key(self.root_id), root_workflow_continuation_key(str(uuid4())))


class FirstMergeTransactionTests(unittest.TestCase):
    """Actual native compiler/Git merge and observer; controlled SQL cursor.

    The test proves the transaction's decisions and resumed ready set, not
    the external GitHub effect or PostgreSQL concurrency qualification.
    """

    def setUp(self):
        from contextlib import contextmanager
        from dataclasses import replace
        from unittest.mock import patch
        import json

        from factory.tests.test_github_delivery_merge import MergedEffectTests
        from factory.tests.workflow_fixture import workflow_root
        from getzilla import state as native_state, workflow_artifacts as artifacts

        # This controlled legacy route fixture has no outer agent session. The
        # archived verifier runs under its own session; isolate it before any
        # source read (not only after constructing the boundary).
        session_token = native_state._SESSION.set(None)
        self.addCleanup(native_state._SESSION.reset, session_token)
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from getzilla_factory.models import Actor
        from getzilla_factory.store import PostgresFactoryStore
        from getzilla_factory.workflow import root_workflow_continuation_key, root_workflow_publication_key

        fixture = MergedEffectTests("test_exact_merge_observation_and_advanced_base")
        fixture.setUp(native_regression=True)
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.now = datetime.now(timezone.utc)
        self.transaction_at = self.before_intake = self.after_intake = self.now
        self.root_id, self.a, self.b, self.new_b, self.run_id = [str(uuid4()) for _ in range(5)]
        fixture.value = replace(fixture.value, task_id=self.a, run_id=self.run_id)
        fixture.expectation = replace(fixture.expectation, subject=fixture.value)
        fixture.pr["body"] = "<!-- getzilla-delivery:" + fixture.value.operation_key + " -->"
        root = fixture.observer.transport.repository_root
        fixture.run("checkout", "-q", "--detach", fixture.value.base_sha)
        tasks = [dict(key=key, title="Task " + key, depends_on=deps,
                      covers=["AC-001", "INV-001", "FORBID-001"], files=[key + ".py"],
                      interfaces=["api"], red=["python3", "-m", "unittest", "test_" + key],
                      green=["python3", "-m", "unittest", "test_" + key], status="pending")
                 for key, deps in (("a", []), ("b", ["a"]))]
        checkout, bundle = workflow_root(artifacts, str(root), [("spec-kit", "tasks", ".specify/specs/tasks.md",
            "".join("<!-- AGB-TASK " + json.dumps(task) + " -->\n" for task in tasks))])
        route = dict(route_id="route", session_id="worker", write_agent="writer",
                     review_agents=["reviewer"], required_evidence=["verification"])
        runtime = checkout / ".getzilla/runtime"
        (runtime / "active-route.json").write_text(json.dumps(route))
        (runtime / "active-change.json").write_text(json.dumps(dict(change_id="change",
            path=".getzilla/runtime/changes/change")))
        graph = artifacts.compile_task_graph(checkout, "change", bundle, route)
        artifacts.workflow_paths(checkout, "change")["graph"].write_bytes(artifacts.canonical_json(graph))
        self.actor = Actor("operator", "operator", frozenset({"task:submit", "semantic:read"}),
                           frozenset({fixture.value.repository_id}))
        self.boundary = NativeWorkflowBoundary(root, fixture.value.repository_id, product_root=self.root_id,
            verify_authority=lambda _cursor, intake: intake.governance.exact_head_sha == fixture.expectation.merge_sha,
            native_port=NativeWorkflowPort(root))
        previous = self.boundary._native_inputs()
        payload = valid_intake()
        old = fixture.value.base_sha
        payload.update(repository_id=fixture.value.repository_id, route_id="route", change_id="change",
                       exact_base_sha=old, spec_digest=previous["authority"]["spec_digest"])
        for name in ("architecture", "governance"):
            payload[name].update(exact_base_sha=old, exact_head_sha=old)
        payload["m0_authority"].update(observed_at=self.now.isoformat(), exact_head_sha=old)
        self.root = TaskIntakeV1.from_dict(payload, now=self.now)
        plan = self.boundary.describe(previous)
        prior = dict(build_root_workflow_intakes(self.root, self.root_id, plan,
                                                 payload["m0_authority"], now=self.now))
        self.prior_b = prior["b"]
        self.initial = dict(root_task_id=self.root_id, nodes={"a": self.a, "b": self.b},
                            graph_digest=plan["graph_digest"], authority_digest=plan["authority_digest"])
        value = fixture.value
        self.proof = dict(result_digest=value.workspace_result_digest, verdict_digest=value.verdict_digest,
                          packet_digest="5" * 64, run_id=self.run_id, fence=value.fence)
        self.publication = None
        self.merge_key = root_workflow_continuation_key(self.root_id)
        self.root_key = root_workflow_publication_key(self.root_id)
        self.rows = {self.a: ("ready_for_human", None, prior["a"].to_dict(), self.now, 200, True, True),
                     self.b: ("queued", None, prior["b"].to_dict(), self.now, 150, False, True)}
        self.intakes = []
        self.proposal = dict(state="proposal_observed", observation=dict(number=42, repository_id=value.repository_id,
            base_ref=value.base_ref, base_sha=value.base_sha, head_ref=value.head_ref, head_sha=value.head_sha,
            operation_key=value.operation_key, state="OPEN", draft=True))
        fixture.run("checkout", "-q", "--detach", fixture.expectation.merge_sha)
        head = fixture.expectation.merge_sha
        self.handoffs = {
            "architecture": dict(payload["architecture"], exact_base_sha=head, exact_head_sha=head,
                                 architecture_evidence_digest="8" * 64),
            "governance": dict(payload["governance"], exact_base_sha=head, exact_head_sha=head,
                               governance_evidence_digest="7" * 64),
            "m0_authority": dict(payload["m0_authority"], exact_head_sha=head),
        }
        outer = self

        class Cursor:
            result = None

            def execute(self, query, values=()):
                if "pg_advisory_xact_lock" in query:
                    return
                if query == "SELECT transaction_timestamp(), clock_timestamp()":
                    self.result = (outer.transaction_at, outer.before_intake)
                elif query == "SELECT clock_timestamp()":
                    self.result = (outer.after_intake,)
                elif "SELECT i.body, t.intake_actor_kind" in query:
                    self.result = (outer.root.to_dict(), outer.actor.kind, outer.actor.actor_id, outer.now)
                elif "action='workflow.publish/v1'" in query:
                    self.result = (outer.initial,)
                elif "action='workflow.continue/v1'" in query:
                    self.result = (outer.publication,) if outer.publication else None
                elif "action='github.delivery.observed/v1'" in query:
                    self.result = (outer.proposal,) if outer.proposal else None
                elif "SELECT t.state,t.current_run_id,i.body" in query:
                    self.result = outer.rows.get(values[0])
                elif "workflow_merge_identity_v1" in query:
                    value = fixture.value
                    self.result = (values == (value.task_id, value.repository_id, value.run_id, value.fence,
                        value.workspace_result_digest, value.subject_digest, value.verdict_digest,
                        value.base_sha, value.head_sha),)
                elif "workflow_prerequisite_evidence_v1" in query:
                    self.result = ({"proof": outer.proof} if values[0] == outer.a and
                                   values[-1] == fixture.value.base_sha else None,)
                elif "SELECT t.task_id,t.state,t.current_run_id,i.body" in query:
                    ids = [outer.a, outer.new_b if outer.publication else outer.b]
                    self.result = [(task, *outer.rows[task][:4]) for task in ids]
                else:
                    raise AssertionError(query)

            def fetchone(self):
                return self.result

            def fetchall(self):
                return self.result

        self.cursor = Cursor()
        self.store = PostgresFactoryStore.__new__(PostgresFactoryStore)
        self.store.workflow_boundary = self.boundary

        @contextmanager
        def tx():
            yield self.cursor

        def intake(replacement, actor, *, correlation_id, shared_cursor):
            from types import SimpleNamespace
            self.assertIs(shared_cursor, self.cursor)
            self.assertEqual(correlation_id, self.merge_key)
            self.intakes.append(replacement)
            self.rows[self.new_b] = ("queued", None, replacement.to_dict(), self.transaction_at, 150, False, True)
            return SimpleNamespace(task=SimpleNamespace(task_id=self.new_b), created=True)

        def record(cursor, key, actor, action, digest, correlation, response):
            self.assertEqual((key, action), (self.merge_key, "workflow.continue/v1"))
            self.assertIsNone(self.publication)
            self.publication = response

        self.patches = [
            patch.object(self.store, "_transaction", tx),
            patch.object(self.store, "_command_replay",
                side_effect=lambda *args: (self.publication is not None, self.publication, "a" * 64)),
            patch.object(self.store, "_record_command", side_effect=record),
            patch.object(self.store, "_intake_transaction", side_effect=intake),
            patch.object(self.store, "_verify_m0_authority", return_value=True),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def refresh(self):
        return self.store.refresh_workflow_after_integration(self.root_id, self.fixture.expectation,
            expected_intent_digest=self.root.intent_digest, observer=self.fixture.observer,
            authority=self.fixture.authority, handoffs=self.handoffs, actor=self.actor, now=self.now)

    def preflight(self, **overrides):
        from getzilla_factory.github_delivery_merge import MergedEffectObservation
        expectation = self.fixture.expectation
        observation = MergedEffectObservation(expectation, expectation.merge_sha)
        args = dict(expected_intent_digest=self.root.intent_digest, observation=observation,
            handoffs=self.handoffs, actor=self.actor, now=self.now)
        args.update(overrides)
        with self.boundary.locked(), self.store._transaction() as cursor:
            return self.store._preflight_workflow_after_integration(cursor, self.root_id, expectation, **args)

    def test_preflight_refuses_merge_changing_published_graph_source(self):
        from dataclasses import replace
        from getzilla_factory.github_delivery_merge import MergedEffectObservation
        fixture = self.fixture
        source = self.boundary.root / '.specify/specs/tasks.md'
        original = source.read_bytes()
        fixture.run('add', '-f', '--', '.specify/specs/tasks.md')
        fixture.run('commit', '-qm', 'changed graph source')
        changed_head = fixture.run('rev-parse', 'HEAD')
        fixture.run('checkout', '-q', '--detach', fixture.value.base_sha)
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(original)
        expectation = replace(fixture.expectation, merge_sha=changed_head)
        observation = MergedEffectObservation(expectation, changed_head)
        with self.boundary.locked(), self.store._transaction() as cursor:
            with self.assertRaisesRegex(WorkflowRejected, 'continuation-native-source-changed'):
                self.store._preflight_workflow_after_integration(cursor, self.root_id, expectation,
                    expected_intent_digest=self.root.intent_digest, observation=observation,
                    handoffs=self.handoffs, actor=self.actor, now=self.now)
        self.assertEqual(fixture.run('rev-parse', 'HEAD'), fixture.value.base_sha)
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)

    def test_preflight_validates_same_admission_without_effects_at_old_head(self):
        fixture = self.fixture
        fixture.run("checkout", "-q", "--detach", fixture.value.base_sha)
        self.preflight()
        self.assertEqual(fixture.run("rev-parse", "HEAD"), fixture.value.base_sha)
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)
        # The exact post-FF transaction independently reuses the same checks.
        fixture.run("checkout", "-q", "--detach", fixture.expectation.merge_sha)
        self.assertEqual(self.refresh()['nodes']['b'], self.new_b)
        self.assertEqual(len(self.intakes), 1)

    def test_preflight_missing_proposal_wrong_actor_and_intent_refuse_before_effect(self):
        from dataclasses import replace
        self.fixture.run("checkout", "-q", "--detach", self.fixture.value.base_sha)
        actor = replace(self.actor, actor_id="another-operator")
        with self.assertRaisesRegex(WorkflowRejected, "root-intake-actor"):
            self.preflight(actor=actor)
        with self.assertRaisesRegex(WorkflowRejected, "original-intent-mismatch"):
            self.preflight(expected_intent_digest="0" * 64)
        self.proposal = None
        with self.assertRaisesRegex(WorkflowRejected, "proposal-unavailable"):
            self.preflight()
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)
        self.assertEqual(self.fixture.run("rev-parse", "HEAD"), self.fixture.value.base_sha)

    def test_preflight_refuses_bad_source_mapping_handoffs_and_untrusted_m0(self):
        from copy import deepcopy
        self.fixture.run("checkout", "-q", "--detach", self.fixture.value.base_sha)
        old = self.rows[self.b]
        wrong_body = dict(old[2], policy_digest="0" * 64)
        self.rows[self.b] = (*old[:2], wrong_body, *old[3:])
        with self.assertRaisesRegex(WorkflowRejected, "task-mapping"):
            self.preflight()
        self.rows[self.b] = old
        handoffs = deepcopy(self.handoffs)
        handoffs["m0_authority"]["exact_head_sha"] = self.fixture.value.base_sha
        with self.assertRaises(ValueError):
            self.preflight(handoffs=handoffs)
        self.store._verify_m0_authority.return_value = False
        from getzilla_factory.store import AuthorityError
        with self.assertRaises(AuthorityError):
            self.preflight()
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)
        self.assertEqual(self.fixture.run("rev-parse", "HEAD"), self.fixture.value.base_sha)

    def test_compiled_product_graph_waits_for_merge_before_successor_claim(self):
        from unittest.mock import patch

        self.fixture.run('checkout', '-q', '--detach', self.fixture.value.base_sha)
        with patch.object(self.boundary, 'verify_authority', return_value=True):
            readiness = self.boundary.ready(self.cursor)
            self.assertEqual(readiness['ready'], [])
            self.assertIn('integration-required:a', readiness['blocked']['b'])
            with self.assertRaisesRegex(WorkflowRejected, 'integration-required:a'):
                self.boundary.candidate(self.cursor, 'b')
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)

    def test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow(self):
        result = self.refresh()
        self.assertEqual(result["predecessor"], self.initial)
        self.assertEqual(result["nodes"], {"a": self.a, "b": self.new_b})
        self.assertEqual(len(self.intakes), 1)
        self.assertEqual(self.intakes[0].limits.max_cost_usd_micros, self.prior_b.limits.max_cost_usd_micros)
        self.assertEqual(self.intakes[0].limits.wall_seconds, 150)
        self.assertEqual(self.refresh(), result)
        self.assertEqual(len(self.intakes), 1)
        state, nodes = self.boundary._snapshot(self.cursor)
        self.assertFalse(self.boundary._accepted_current(state, "a"))
        self.assertEqual(self.boundary._ready(state, nodes)["ready"], ["b"])
        self.assertEqual(self.boundary.parent_results(self.cursor, self.new_b, "worker"),
            (dict(task_id=self.a, run_id=self.run_id, fence=self.proof["fence"],
                  result_digest=self.proof["result_digest"]),))

    def test_continuation_rejects_m0_that_expired_before_transaction(self):
        self.handoffs["m0_authority"]["observed_at"] = (self.now - timedelta(seconds=299)).isoformat()
        self.transaction_at = self.before_intake = self.after_intake = self.now + timedelta(seconds=2)
        with self.assertRaisesRegex(ContractError, "stale_m0"):
            self.refresh()
        self.store._intake_transaction.assert_not_called()
        self.store._record_command.assert_not_called()

    def test_continuation_rejects_m0_that_expired_before_intake(self):
        self.handoffs["m0_authority"]["observed_at"] = (self.now - timedelta(seconds=299)).isoformat()
        self.before_intake = self.after_intake = self.now + timedelta(seconds=2)
        with self.assertRaisesRegex(ContractError, "stale_m0"):
            self.refresh()
        self.store._intake_transaction.assert_not_called()
        self.store._record_command.assert_not_called()

    def test_continuation_rejects_observation_after_task_creation_timestamp(self):
        self.transaction_at = self.now - timedelta(microseconds=1)
        with self.assertRaisesRegex(ContractError, "stale_m0"):
            self.refresh()
        self.store._intake_transaction.assert_not_called()
        self.store._record_command.assert_not_called()

    def test_continuation_aborts_transaction_if_m0_expires_during_intake(self):
        self.handoffs["m0_authority"]["observed_at"] = (self.now - timedelta(seconds=299)).isoformat()
        self.after_intake = self.now + timedelta(seconds=2)
        with self.assertRaisesRegex(ContractError, "stale_m0"):
            self.refresh()
        self.store._intake_transaction.assert_called_once()
        self.store._record_command.assert_not_called()
        self.assertIsNone(self.publication)

    def test_continuation_accepts_age_300_and_replays_after_expiry(self):
        self.handoffs["m0_authority"]["observed_at"] = (self.now - timedelta(seconds=299)).isoformat()
        self.transaction_at = self.before_intake = self.after_intake = self.now + timedelta(seconds=1)
        result = self.refresh()
        state, nodes = self.boundary._snapshot(self.cursor)
        self.assertEqual(self.boundary._ready(state, nodes)["ready"], ["b"])
        self.now += timedelta(seconds=2)
        self.transaction_at = self.before_intake = self.after_intake = self.now
        self.assertEqual(self.refresh(), result)
        self.store._intake_transaction.assert_called_once()
        self.store._record_command.assert_called_once()

    def test_continuation_authority_binds_canonical_exact_handoff_digest(self):
        from getzilla_factory.contracts import canonical_digest

        normalized = dict(self.handoffs, m0_authority=dict(self.handoffs["m0_authority"],
            observed_at=self.now.isoformat().replace("+00:00", "Z")))
        allowed = canonical_digest(normalized)
        self.fixture.authority.side_effect = lambda *args: args == (self.fixture.expectation, allowed)
        result = self.refresh()
        self.assertEqual(result["nodes"]["b"], self.new_b)
        self.assertEqual(len(self.intakes), 1)
        self.handoffs["architecture"]["architecture_evidence_digest"] = "0" * 64
        from getzilla_factory.github_delivery import DeliveryError

        with self.assertRaises(DeliveryError):
            self.refresh()
        self.assertEqual(len(self.intakes), 1)

    def test_continuation_refuses_advanced_remote_tip_before_transaction(self):
        from unittest.mock import patch

        fixture = self.fixture
        merge = fixture.expectation.merge_sha
        fixture.run("commit", "--allow-empty", "-qm", "concurrent remote integration")
        later = fixture.run("rev-parse", "HEAD")
        fixture.run("checkout", "-q", "--detach", merge)
        observe = fixture.observer.observe_merged

        def moved(*args, **kwargs):
            result = observe(*args, **kwargs)
            fixture.tip = later
            return result
        with patch.object(fixture.observer, "observe_merged", side_effect=moved):
            with self.assertRaisesRegex(WorkflowRejected, "continuation-advanced-base"):
                self.refresh()
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)

    def test_spent_successor_is_refused_before_any_new_intake(self):
        self.rows[self.b] = (*self.rows[self.b][:5], True, True)
        with self.assertRaisesRegex(WorkflowRejected, "successor-already-spent"):
            self.refresh()
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)

    def test_missing_durable_proposal_or_failed_authority_never_rebinds(self):
        self.proposal = None
        with self.assertRaisesRegex(WorkflowRejected, "proposal-unavailable"):
            self.refresh()
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)


    def test_not_finalized_or_revoked_merged_dependency_cannot_unlock(self):
        old = self.rows[self.a]
        self.rows[self.a] = ("reviewing", self.run_id, *old[2:])
        with self.assertRaisesRegex(WorkflowRejected, "merged-evidence-unavailable"):
            self.refresh()
        self.assertEqual(self.intakes, [])
        self.rows[self.a] = old
        self.refresh()
        self.proof = dict(self.proof, verdict_digest="0" * 64)
        with self.assertRaisesRegex(WorkflowRejected, "merged-evidence-unavailable"):
            self.boundary._snapshot(self.cursor)
        with self.assertRaisesRegex(WorkflowRejected, "merged-evidence-unavailable"):
            self.refresh()
        self.assertEqual(len(self.intakes), 1)

    def test_missing_current_m0_proof_never_rebinds(self):
        from getzilla_factory.store import AuthorityError
        self.store._verify_m0_authority.return_value = False
        with self.assertRaises(AuthorityError):
            self.refresh()
        self.assertEqual(self.intakes, [])
        self.assertIsNone(self.publication)


@unittest.skipUnless(__import__("os").getenv("FACTORY_TEST_DATABASE_URL"), "requires disposable Factory PostgreSQL")
class FirstMergePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_postgres_integration import PostgresFactoryTests
        cls.fixture_type = PostgresFactoryTests
        cls.fixture_type.setUpClass()
        cls.addClassCleanup(cls.fixture_type.tearDownClass)

    def test_real_postgres_rebind_rolls_back_replays_and_exposes_only_successor(self):
        from dataclasses import replace
        from unittest.mock import patch
        import psycopg
        from psycopg.types.json import Jsonb
        from factory.tests.test_postgres_integration import DATABASE_URL
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from getzilla_factory.github_delivery import PostgresDeliveryJournal, ProposalObservation
        from getzilla_factory.workflow import root_workflow_continuation_key

        # Actual isolated Git merge and native graph; synthetic external REST.
        sample = FirstMergeTransactionTests("test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow")
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        for item in reversed(sample.patches):
            item.stop()
        fixture = self.fixture_type()
        fixture.setUp()
        store = fixture.runtime_store()
        observer_fixture = sample.fixture
        observer_fixture.run("checkout", "-q", "--detach", observer_fixture.value.base_sha)
        root_payload = sample.root.to_dict()
        root_payload["m0_authority"] = {k: v for k, v in root_payload["m0_authority"].items() if v is not None}
        fixture.record_authority(root_payload)
        root = store.intake(sample.root, sample.actor, sample.now).task.task_id
        path = observer_fixture.observer.transport.repository_root
        boundary = NativeWorkflowBoundary(path, sample.root.repository_id, product_root=root,
            verify_authority=store._verify_m0_authority, native_port=NativeWorkflowPort(path))
        store.workflow_boundary = boundary
        plan = store.workflow_intake_bindings(owner="worker")
        published = store.publish_root_workflow(root, plan["graph_digest"], plan["authority_digest"],
            root_payload["m0_authority"], actor=sample.actor, now=sample.now)
        a, b = published["nodes"]["a"], published["nodes"]["b"]
        run = str(uuid4())
        value = replace(observer_fixture.value, task_id=a, run_id=run)
        observer_fixture.value = value
        observer_fixture.expectation = replace(observer_fixture.expectation, subject=value)
        observer_fixture.pr["body"] = "<!-- getzilla-delivery:" + value.operation_key + " -->"

        # Seed the durable historical semantic PASS in the disposable database.
        # The production SQL prerequisite reader and all subsequent writes are
        # real; this test does not qualify the earlier semantic writer itself.
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("SELECT i.body, t.packet_digest FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id WHERE t.task_id=%s", (a,))
            body, legacy = cur.fetchone()
            packet, manifest, terminal, snapshot = "5" * 64, "6" * 64, "7" * 64, "8" * 64
            cur.execute("""INSERT INTO factory.runs(run_id,task_id,owner_id,role,packet_digest,fence,state,
                lease_expires_at,deadline_at,released_at) VALUES (%s,%s,'worker','writer',%s,%s,'completed',
                now(),now(),now())""", (run, a, legacy, value.fence))
            cur.execute("""INSERT INTO factory.execution_packets(packet_digest,task_id,run_id,legacy_packet_digest,provider_id,body)
                VALUES (%s,%s,%s,%s,'fixture',%s)""", (packet, a, run, legacy, Jsonb(dict(
                    legacy_intent_digest=body["intent_digest"], authority=dict(exact_head_sha=value.base_sha,
                    spec_digest=body["spec_digest"]), acceptance_ids=body["acceptance_ids"]))))
            cur.execute("""INSERT INTO factory.execution_manifests(manifest_digest,task_id,run_id,packet_digest,
                workspace_handle,stage,body,terminal_at) VALUES (%s,%s,%s,%s,%s,'completed','{}',now())""",
                (manifest, a, run, packet, "workspace:" + "9" * 64))
            cur.execute("""INSERT INTO factory.execution_proposals(proposal_id,task_id,run_id,packet_digest,
                producer_sequence,idempotency_key,proposal_kind,body) VALUES (%s,%s,%s,%s,1,%s,'terminal','{}')""",
                (uuid4(), a, run, packet, terminal))
            cur.execute("""INSERT INTO factory.workspace_results(workspace_result_digest,task_id,run_id,
                task_packet_digest,run_manifest_digest,exact_head_sha,workspace_snapshot_digest,terminal_stage,
                terminal_proposal_digest,artifact_manifest_digest,note_manifest_digest,usage_evidence_digest,
                diagnostics_digest,workspace_snapshot,body,terminal_proposal_kind,m4_status)
                VALUES (%s,%s,%s,%s,%s,%s,%s,'completed',%s,%s,%s,%s,%s,'{}','{}','terminal','ready_for_human')""",
                (value.workspace_result_digest, a, run, packet, manifest, value.head_sha, snapshot, terminal,
                 "a" * 64, "b" * 64, "c" * 64, "d" * 64))
            cur.execute("""INSERT INTO factory.semantic_subjects(subject_digest,envelope_digest,execution_binding_digest,
                validation_inputs_digest,workspace_result_digest,task_id,run_id,fence,owner_id,repository_id,
                task_packet_digest,run_manifest_digest,workspace_snapshot_digest,terminal_proposal_digest,
                exact_base_sha,input_head_sha,exact_head_sha,publish_request_digest,
                execution_binding_body,validation_inputs_body,subject_body,envelope_body)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'worker',%s,%s,%s,%s,%s,%s,%s,%s,%s,'{}','{}','{}','{}')""",
                (value.subject_digest, "e" * 64, "f" * 64, "0" * 64, value.workspace_result_digest,
                 a, run, value.fence, value.repository_id, packet, manifest, snapshot, terminal,
                 value.base_sha, value.base_sha, value.head_sha, "a" * 64))
            cur.execute("""INSERT INTO factory.semantic_verdicts(verdict_digest,subject_digest,evidence_set_digest,
                request_digest,body) VALUES (%s,%s,%s,%s,%s)""", (value.verdict_digest, value.subject_digest,
                "b" * 64, "c" * 64, Jsonb(dict(decision="pass", decision_source="deterministic_adjudicator"))))
            cur.execute("UPDATE factory.tasks SET state='ready_for_human' WHERE task_id=%s", (a,))
            cur.execute("SELECT deadline_at, cost_limit_micros, token_limit FROM factory.tasks WHERE task_id=%s", (b,))
            old_budget = cur.fetchone()
        # The real SQL reader observes A's terminal PASS, but must never spend
        # the original B allocation before the merged authority replaces it.
        ready_before_merge = store.workflow_ready(owner="worker")
        self.assertEqual(ready_before_merge["ready"], [])
        self.assertIn("integration-required:a", ready_before_merge["blocked"]["b"])
        with self.assertRaisesRegex(WorkflowRejected, "integration-required:a"):
            store.workflow_ready(owner="worker", node_key="b")
        journal = PostgresDeliveryJournal(store, sample.actor)
        self.assertTrue(journal.prepare(value.operation_key, value.request()))
        journal.complete(value.operation_key, value.request(), ProposalObservation(
            42, value.repository_id, value.base_ref, value.base_sha, value.head_ref, value.head_sha,
            value.operation_key, "OPEN", True))
        observer_fixture.run("checkout", "-q", "--detach", observer_fixture.expectation.merge_sha)
        fixture.record_authority(dict(root_payload, m0_authority=sample.handoffs["m0_authority"]))
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.github_delivery import DeliveryError

        normalized = dict(sample.handoffs, m0_authority=dict(sample.handoffs["m0_authority"],
            observed_at=sample.now.isoformat().replace("+00:00", "Z")))
        authorized_digest = canonical_digest(normalized)
        observer_fixture.authority.side_effect = lambda *values: values == (observer_fixture.expectation, authorized_digest)
        args = dict(expected_intent_digest=sample.root.intent_digest, observer=observer_fixture.observer,
            authority=observer_fixture.authority, handoffs=sample.handoffs, actor=sample.actor, now=sample.now)
        # Execute the same read-only preflight against the actual original Git
        # head and PostgreSQL rows. Neither receipt nor successor may exist yet.
        from getzilla_factory.github_delivery_merge import MergedEffectObservation
        expectation = observer_fixture.expectation
        observation = MergedEffectObservation(expectation, expectation.merge_sha)
        observer_fixture.run("checkout", "-q", "--detach", value.base_sha)
        preflight_args = dict(expected_intent_digest=sample.root.intent_digest, observation=observation,
            handoffs=sample.handoffs, actor=sample.actor, now=sample.now)
        with boundary.locked(), store._transaction() as cursor:
            store._preflight_workflow_after_integration(cursor, root, expectation, **preflight_args)
            cursor.execute("SELECT count(*) FROM factory.tasks")
            self.assertEqual(cursor.fetchone()[0], 3)
            cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                           (root_workflow_continuation_key(root),))
            self.assertEqual(cursor.fetchone()[0], 0)
        with boundary.locked(), store._transaction() as cursor:
            with self.assertRaisesRegex(WorkflowRejected, "root-intake-actor"):
                store._preflight_workflow_after_integration(cursor, root, expectation,
                    **dict(preflight_args, actor=replace(sample.actor, actor_id="different-operator")))
        self.assertEqual(observer_fixture.run("rev-parse", "HEAD"), value.base_sha)
        observer_fixture.run("checkout", "-q", "--detach", expectation.merge_sha)
        from getzilla_factory.workflow import verify_historical_merge_identity
        with store._transaction() as cursor:
            from getzilla_factory.native_terminal import verify_terminal_root_actor
            verify_terminal_root_actor(cursor,root,value.repository_id,sample.actor)
            with self.assertRaisesRegex(DeliveryError,'terminal_merge_root_actor_mismatch'):
                verify_terminal_root_actor(cursor,root,value.repository_id,replace(sample.actor,actor_id='other'))
            self.assertTrue(verify_historical_merge_identity(cursor, value))
            for mismatched in (replace(value, head_sha="e" * 40), replace(value, subject_digest="9" * 64),
                               replace(value, verdict_digest="8" * 64), replace(value, fence=value.fence + 1)):
                self.assertFalse(verify_historical_merge_identity(cursor, mismatched))
        # A host callback alone is not semantic custody. Exercise the exact
        # same real Git effect and recorded proposal with a mismatched subject.
        original_expectation = observer_fixture.expectation
        wrong_subject = replace(value, subject_digest="9" * 64)
        wrong_expectation = replace(original_expectation, subject=wrong_subject)
        self.assertTrue(journal.prepare(wrong_subject.operation_key, wrong_subject.request()))
        journal.complete(wrong_subject.operation_key, wrong_subject.request(), ProposalObservation(
            42, wrong_subject.repository_id, wrong_subject.base_ref, wrong_subject.base_sha,
            wrong_subject.head_ref, wrong_subject.head_sha, wrong_subject.operation_key, "OPEN", True))
        observer_fixture.value, observer_fixture.expectation = wrong_subject, wrong_expectation
        observer_fixture.pr["body"] = "<!-- getzilla-delivery:" + wrong_subject.operation_key + " -->"
        try:
            with self.assertRaisesRegex(WorkflowRejected, "continuation-merged-evidence-unavailable"):
                store.refresh_workflow_after_integration(root, wrong_expectation, **args)
        finally:
            observer_fixture.value, observer_fixture.expectation = value, original_expectation
            observer_fixture.pr["body"] = "<!-- getzilla-delivery:" + value.operation_key + " -->"
        changed_handoffs = dict(sample.handoffs, architecture=dict(sample.handoffs["architecture"],
                                                                  architecture_evidence_digest="0" * 64))
        with self.assertRaises(DeliveryError):
            store.refresh_workflow_after_integration(root, observer_fixture.expectation,
                                                     **dict(args, handoffs=changed_handoffs))
        with psycopg.connect(DATABASE_URL) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM factory.tasks").fetchone()[0], 3)

        def refresh():
            return store.refresh_workflow_after_integration(root, observer_fixture.expectation, **args)

        original = store._record_command

        def interrupt(cursor, key, actor, action, digest, correlation, response):
            if action == "workflow.continue/v1":
                raise RuntimeError("interrupt continuation")
            return original(cursor, key, actor, action, digest, correlation, response)

        with patch.object(store, "_record_command", side_effect=interrupt):
            with self.assertRaisesRegex(RuntimeError, "interrupt continuation"):
                refresh()
        with psycopg.connect(DATABASE_URL) as conn:
            self.assertEqual(conn.execute("SELECT state FROM factory.tasks WHERE task_id=%s", (b,)).fetchone()[0], "queued")
            self.assertEqual(conn.execute("SELECT count(*) FROM factory.tasks").fetchone()[0], 3)
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)

        def compete():
            barrier.wait(timeout=5)
            return refresh()

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = [pool.submit(compete) for _ in range(2)]
            result = first.result(timeout=15)
            self.assertEqual(second.result(timeout=15), result)
        self.assertEqual(refresh(), result)
        new_b = result["nodes"]["b"]
        self.assertNotEqual(new_b, b)
        self.assertEqual(result["predecessor"], published)
        ready = store.workflow_ready(owner="worker")
        self.assertEqual(ready["ready"], ["b"])
        # Exactly the record committed by refresh() above (not a synthetic
        # INSERT) must stop satisfying the graph at any later actual Git head.
        with store._transaction(consistent_read=True) as cursor:
            cursor.execute("SELECT actor_id,request_digest,correlation_id,result FROM factory.command_results "
                           "WHERE idempotency_key=%s AND action='workflow.continue/v1'",
                           (root_workflow_continuation_key(root),))
            receipt = cursor.fetchone()
            self.assertEqual(receipt[3], result)
        integrated_head = observer_fixture.expectation.merge_sha
        observer_fixture.run("commit", "--allow-empty", "-qm", "unrelated newer head")
        self.assertNotEqual(observer_fixture.run("rev-parse", "HEAD"), integrated_head)
        with self.assertRaisesRegex(WorkflowRejected, "continuation-publication-mismatch"):
            store.workflow_ready(owner="worker")
        observer_fixture.run("checkout", "-q", "--detach", integrated_head)
        self.assertEqual(store.workflow_ready(owner="worker"), ready)
        with store._transaction(consistent_read=True) as cursor:
            cursor.execute("SELECT actor_id,request_digest,correlation_id,result FROM factory.command_results "
                           "WHERE idempotency_key=%s AND action='workflow.continue/v1'",
                           (root_workflow_continuation_key(root),))
            self.assertEqual(cursor.fetchone(), receipt)
        candidate = store.workflow_ready(owner="worker", node_key="b")
        self.assertEqual(candidate.factory_task_id, new_b)
        report = store.product_report(root, value.repository_id, 'fixture-target', mission_children=(a, b))
        self.assertEqual(report['mission_attempts']['expected_tasks'], 4)
        from getzilla_factory.models import Actor, RunRole
        from getzilla_factory.service import FactoryService
        worker = Actor("worker", "worker", frozenset({"task:claim", "task:release", "task:budget", "task:read"}),
                       frozenset({value.repository_id}))
        service = FactoryService(store, product_scope=(value.repository_id, root, "fixture-target", (a, b)),
                                 product_grant_check=lambda actor, task_id: actor == worker and task_id == root)
        root_lease = service.claim(owner="worker", role=RunRole.READER, repositories=(value.repository_id,),
                                   lease_seconds=60, actor=worker, now=sample.now)
        self.assertEqual(root_lease.task_id, root)
        lease = service.claim(owner="worker", role=RunRole.WRITER,
            repositories=(value.repository_id,), lease_seconds=60, actor=worker, now=sample.now,
            workflow_candidate=candidate)
        self.assertEqual(lease.task_id, new_b)
        with psycopg.connect(DATABASE_URL) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM factory.tasks").fetchone()[0], 4)
            self.assertEqual(conn.execute("SELECT state FROM factory.tasks WHERE task_id=%s", (b,)).fetchone()[0], "superseded")
            budget = conn.execute("SELECT deadline_at,cost_limit_micros,token_limit FROM factory.tasks WHERE task_id=%s", (new_b,)).fetchone()
            self.assertLessEqual(budget[0], old_budget[0])
            self.assertEqual(budget[1:], old_budget[1:])
            self.assertEqual(conn.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                                          (root_workflow_continuation_key(root),)).fetchone()[0], 1)

        from getzilla_factory.store import AuthorityError, BudgetError, TransitionError, StoreUnavailable
        with self.assertRaises(BudgetError):
            service.reserve_budget(lease, cost_usd_micros=old_budget[1]+1, token_units=0,
                wall_seconds=1, reason_digest="6" * 64, idempotency_key="7" * 64, actor=worker)
        observed = service.observe_usage(lease, provider_call_id="native-rebound-usage",
            price_table_digest="2" * 64, cost_usd_micros=3, token_units=1, output_bytes=0, actor=worker)
        root_observed = service.observe_usage(root_lease, provider_call_id="root-is-not-child",
            price_table_digest="2" * 64, cost_usd_micros=0, token_units=0, output_bytes=0, actor=worker)

        def charge(reference, *, revision=0, key="1" * 64):
            return service.record_product_transition(root_lease, expected_revision=revision, kind="child_usage",
                evidence_ref=reference, actor=worker, idempotency_key=key)

        foreign = fixture.submit(repository=value.repository_id, source="unrelated-native-mission").task
        foreign_lease = service.claim(owner="worker", role=RunRole.READER, repositories=(value.repository_id,),
                                      lease_seconds=60, actor=worker, now=sample.now)
        self.assertEqual(foreign_lease.task_id, foreign.task_id)
        foreign_observed = service.observe_usage(foreign_lease, provider_call_id="unrelated-usage",
            price_table_digest="2" * 64, cost_usd_micros=7, token_units=1, output_bytes=0, actor=worker)
        for excluded in (root_observed.observation_id, foreign_observed.observation_id, b, str(uuid4())):
            with self.assertRaises(AuthorityError):
                charge(excluded, key="2" * 64)
        projected = charge(observed.observation_id)
        self.assertEqual(projected["revision"], 1)
        self.assertEqual(projected["remaining_budget"], sample.root.limits.max_cost_usd_micros - 3)
        self.assertEqual(charge(observed.observation_id), projected)
        with self.assertRaises(TransitionError):
            charge(observed.observation_id, revision=1, key="3" * 64)
        report = service.product_report(root, actor=worker, mission_attempts=True, provider_usage=True)
        self.assertEqual(report["mission_attempts"]["expected_tasks"], 4)
        self.assertEqual(report["provider_usage"]["known_subtotal_usd_micros"], 3)
        # A's fixture proof has no qualified attempt history or cost observation.
        self.assertFalse(report["provider_usage"]["attempt_history_complete"])
        self.assertIsNone(report["provider_usage"]["total_attempts"])
        self.assertIsNone(report["whole_product_cost_micros"])
        # The static original roster permits only the exact, durable successor,
        # never an arbitrary child list or a later unrelated generation.
        service.product_scope = (value.repository_id, root, "fixture-target", (a, str(uuid4())))
        with self.assertRaises(StoreUnavailable):
            service.product_report(root, actor=worker, mission_attempts=True)

        service.product_scope = (value.repository_id, root, "fixture-target", (a, b))
        pending = service.observe_usage(lease, provider_call_id="unattached-usage",
            price_table_digest="2" * 64, cost_usd_micros=1, token_units=1, output_bytes=0, actor=worker)
        with psycopg.connect(DATABASE_URL) as conn:
            body = conn.execute("""SELECT i.body FROM factory.tasks t JOIN factory.accepted_intents i
                ON i.intent_id=t.intent_id WHERE t.task_id=%s""", (new_b,)).fetchone()[0]
        changed = {k: v for k, v in body.items() if k not in {"intent_digest", "idempotency_key"}}
        changed["m0_authority"] = {k: v for k, v in changed["m0_authority"].items() if v is not None}
        changed.update(request_id=str(uuid4()), source_digest="0" * 64)
        # No ordinary intake is allowed to create a later native generation.
        with self.assertRaisesRegex(WorkflowRejected, "root-workflow-publication-required"):
            store.intake(TaskIntakeV1.from_dict(changed, now=sample.now), sample.actor, sample.now)
        from getzilla_factory.models import FailureClass
        from getzilla_factory.store import FenceError

        service.release(root_lease, outcome=FailureClass.WORKER_LOST, actor=worker, now=sample.now)
        with self.assertRaises(FenceError):
            charge(pending.observation_id, revision=1, key="4" * 64)


class NativeContinuationAuthorityInventoryTests(unittest.TestCase):
    def test_tracked_authority_paths_and_exact_source_names_cannot_change(self):
        import subprocess
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from getzilla.workflow_factory_port import NativeWorkflowPort

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()
            git('init', '-q')
            git('config', 'user.name', 'test')
            git('config', 'user.email', 'test@example.invalid')
            paths = [' app-plan.md', 'app.py', '.getzilla/config/policy.json',
                     'architecture/requirements.json', 'schemas/change-spec.schema.json',
                     'engineering/changes/legacy/workflow/task-graph.json',
                     'engineering/changes/legacy/change-spec.yaml', 'engineering/changes/legacy/tasks.md',
                     'tests/contract.py', 'contracts/api.txt']
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('before\n')
            git('add', '--all')
            git('commit', '-qm', 'base')
            base = git('rev-parse', 'HEAD')
            current = {'head': base, 'bundle': SimpleNamespace(
                sources=[SimpleNamespace(identity={'path': ' app-plan.md'})]),
                'native': {'contracts': {'api': ['contracts/api.txt']},
                           'acceptance_criteria': [{'evidence': [{'test': 'tests/contract.py::case'}]}]}}
            port = NativeWorkflowPort(root)
            for name in paths:
                with self.subTest(path=name):
                    git('reset', '--hard', base)
                    (root / name).write_text('after\n')
                    git('add', '--all')
                    git('commit', '-qm', 'change')
                    self.assertEqual(port.verify_continuation_sources(current, git('rev-parse', 'HEAD')),
                                     name in {'app.py', 'tests/contract.py', 'contracts/api.txt'})
            for name in ('tests/contract.py', 'contracts/api.txt'):
                for replacement in ('delete', 'symlink', 'executable'):
                    with self.subTest(path=name, replacement=replacement):
                        git('reset', '--hard', base)
                        target = root / name
                        if replacement == 'executable':
                            target.chmod(0o755)
                        else:
                            target.unlink()
                            if replacement == 'symlink':
                                target.symlink_to(root / 'app.py')
                        git('add', '--all')
                        git('commit', '-qm', 'change contract target')
                        self.assertFalse(port.verify_continuation_sources(current, git('rev-parse', 'HEAD')))
class NativeProductReadinessTests(unittest.TestCase):
    """The selected two-node product profile may spend B only after rebind."""

    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import Mock

        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        port = Mock(root=root)
        port.owner.return_value = 'worker'
        self.boundary = NativeWorkflowBoundary(root, 'Dimkox/Getzilla', product_root=str(uuid4()),
            verify_authority=lambda *_: True, native_port=port)
        nodes = [dict(key=key, depends_on=deps, source_sha256=str(index) * 64,
                      covers=[f'AC-00{index}'], files=[key], interfaces=['api'], red=['red'], green=['green'])
                 for index, (key, deps) in enumerate((('a', []), ('b', ['a'])), 1)]
        self.initial = dict(graph_digest='a' * 64, authority_digest='b' * 64, owner='worker',
            permission='allow', source_current=True, convergence='pass', nodes=nodes,
            bindings={'a': 'first-task', 'b': 'old-successor'}, accepted={},
            context=dict(goal='product', specification={'id': 'spec'}, decisions=[],
                requirements={'AC-001': {}, 'AC-002': {}}, base_sha={'a': 'c' * 40, 'b': 'c' * 40},
                head_sha='c' * 40, verification={'a': 'red-green'}, limits={'a': 1}))
        self.initial['accepted']['a'] = self.boundary.acceptance_binding(self.initial, 'a')
        self.boundary._load_current = lambda _: self.initial
        self.cursor = Mock()

    def test_consumed_first_result_waits_for_exact_durable_integration(self):
        from getzilla_factory.workflow import WorkflowCandidate

        readiness = self.boundary.ready(self.cursor)
        self.assertEqual(readiness['ready'], [])
        self.assertIn('integration-required:a', readiness['blocked']['b'])
        with self.assertRaisesRegex(WorkflowRejected, 'integration-required:a'):
            self.boundary.candidate(self.cursor, 'b')
        with self.assertRaises(WorkflowRejected):
            self.boundary.validate(self.cursor, WorkflowCandidate('b', 'old-successor', readiness['snapshot_digest']),
                                   'worker', 'old-successor')

    def rebound(self):
        self.initial['authority_digest'] = 'e' * 64
        self.initial['bindings']['b'] = 'new-successor'
        self.initial['context']['head_sha'] = 'd' * 40
        self.initial['context']['base_sha']['b'] = 'd' * 40
        self.initial['context']['observed_integration'] = dict(merged_node='a', operation_key='f' * 64,
            current_head_sha='d' * 40, old_base_sha='c' * 40, parent_head_sha='9' * 40, merge_tree='8' * 40)
        self.initial['accepted']['a']['historical_integration'] = 'f' * 64

    def test_only_exact_rebound_successor_is_ready(self):
        self.rebound()
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], ['b'])
        candidate = self.boundary.candidate(self.cursor, 'b')
        self.assertEqual(candidate.factory_task_id, 'new-successor')
        self.boundary.validate(self.cursor, candidate, 'worker', 'new-successor')

    def test_same_content_with_wrong_history_or_stale_successor_base_is_not_ready(self):
        self.rebound()
        self.initial['accepted']['a']['historical_integration'] = '0' * 64
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], [])
        self.initial['accepted']['a']['historical_integration'] = 'f' * 64
        self.initial['context']['base_sha']['b'] = 'c' * 40
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], [])

    def test_generic_profiles_keep_semantic_dependency_readiness(self):
        self.boundary.product_root = None
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], ['b'])
        self.boundary.product_root = str(uuid4())
        self.boundary.repository_id = 'owner/repo'
        self.assertEqual(self.boundary.ready(self.cursor)['ready'], ['b'])
