from datetime import datetime, timezone
import unittest
from uuid import uuid4

from getzilla_factory.contracts import TaskIntakeV1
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
        from datetime import timedelta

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
