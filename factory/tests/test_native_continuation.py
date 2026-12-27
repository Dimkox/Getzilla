from contextlib import contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from factory.tests.test_github_delivery import subject
from getzilla_factory.contracts import canonical_digest
from getzilla_factory.github_delivery_merge import GhMergeObserver, MergeExpectation, MergedEffectObservation
from getzilla_factory.github_delivery_transport import GhBranchTransport
from getzilla_factory.models import Actor
from getzilla_factory.native_continuation import NativeContinuation
from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected


class NativeContinuationTests(TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve()
        self.subject=subject()
        self.expectation=MergeExpectation(self.subject,42,'e'*40,'f'*40)
        self.effect=MergedEffectObservation(self.expectation,self.expectation.merge_sha)
        self.transport=Mock(spec=GhBranchTransport,repository_root=root)
        self.observer=GhMergeObserver(self.transport)
        self.root_id='11111111-1111-4111-8111-111111111111'
        self.actor=Actor('operator','operator',frozenset({'task:submit','task:read','semantic:read'}),
                         frozenset({self.subject.repository_id}))
        port=Mock(root=root)
        port.locked.side_effect=nullcontext
        port.owner.return_value='owner'
        self.boundary=NativeWorkflowBoundary(root,self.subject.repository_id,verify_authority=lambda *_:True,
            product_root=self.root_id,native_port=port)
        self.service=Mock()
        self.service.store.workflow_boundary=self.boundary
        self.service.get_task.return_value=SimpleNamespace(repository_id=self.subject.repository_id,intent_digest='a'*64)
        self.cursor=Mock()
        @contextmanager
        def transaction():
            yield self.cursor
        self.service.store._transaction=transaction
        self.source=Mock()
        self.source.handoffs.return_value={'architecture':{'exact_head_sha':self.expectation.merge_sha},
            'governance':{'exact_head_sha':self.expectation.merge_sha,'governance_digest':'b'*64}}
        self.grant=Mock(return_value=True)
        self.authority=Mock(return_value=True)
        self.consumer=NativeContinuation(self.service,self.actor,self.transport,self.source,self.root_id,'owner',self.grant)

    def test_absent_trust_m0_does_not_change_workflow_root(self):
        self.cursor.fetchone.return_value=None
        with patch.object(self.boundary,'_snapshot',side_effect=WorkflowRejected('no continuation')):
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                ('continuation_waiting_m0',None))
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()
        self.grant.assert_not_called()

    def test_fresh_trusted_handoff_calls_existing_exact_rebind(self):
        m0={'observed_at':'2026-01-01T00:00:00Z','check_name':'adaptive-trust-ci/verified@bbbbbbbbbbbb',
            'exact_head_sha':self.expectation.merge_sha}
        def refresh(root,expectation,**args):
            self.assertEqual(root,self.root_id)
            self.assertEqual(expectation,self.expectation)
            self.assertIs(args['observer'],self.observer)
            self.assertEqual(args['expected_intent_digest'],'a'*64)
            self.assertTrue(args['authority'](expectation,canonical_digest(args['handoffs'])))
            self.assertFalse(args['authority'](expectation,'c'*64))
            return {'operation_key':expectation.operation_key,'root_task_id':root,
                    'nodes':{'a':self.subject.task_id,'b':'new-successor'}}
        self.service.store.refresh_workflow_after_integration.side_effect=refresh
        with patch.object(self.boundary,'_snapshot',side_effect=WorkflowRejected('no continuation')), \
                patch.object(self.consumer,'_m0',return_value=m0):
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                ('continuation_observed','new-successor'))
        self.transport.advance_workflow_root.assert_called_once_with(self.subject,self.expectation.merge_sha)
        self.service.store.refresh_workflow_after_integration.assert_called_once()
