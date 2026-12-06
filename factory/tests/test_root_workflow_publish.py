from datetime import datetime, timezone
import unittest
from uuid import uuid4

from getzilla_factory.contracts import TaskIntakeV1
from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected, build_root_workflow_intakes

from factory.tests.test_contracts import valid_intake


class RootWorkflowPublicationTests(unittest.TestCase):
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
