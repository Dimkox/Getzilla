from unittest import TestCase
from unittest.mock import Mock

from factory.tests.test_github_delivery import subject
from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.models import Actor
from getzilla_factory.native_merge_consumer import NativeMergeConsumer


class NativeMergeConsumerTests(TestCase):
    def setUp(self):
        self.subject=subject()
        self.actor=Actor('operator','operator',frozenset({'semantic:read','task:read'}),frozenset({self.subject.repository_id}))
        self.port=Mock()
        self.port.inspect.return_value={'confirmed':True,'review_digest':'a'*64}
        self.port.receipt.return_value=None
        self.transport=Mock()
        self.consumer=NativeMergeConsumer(Mock(),self.actor,self.transport,self.port,'owner')

    def test_existing_merger_result_is_not_merge_proof(self):
        self.port.execute.return_value=0
        result=self.consumer.advance(self.subject,42,authorize=Mock(return_value=True))
        self.assertEqual(result.state,'awaiting_merge')
        self.port.execute.assert_called_once()
        self.transport.fetch_merge_object.assert_not_called()
        self.assertEqual(self.consumer.observe(self.subject,42).state,'merge_observation_required')

    def test_grant_or_owner_refusal_never_calls_merge(self):
        with self.assertRaisesRegex(DeliveryError,'native_merge_authority_refused'):
            self.consumer.advance(self.subject,42,authorize=Mock(return_value=False))
        self.port.inspect.return_value={'confirmed':False}
        self.assertEqual(self.consumer.advance(self.subject,42,authorize=Mock(return_value=True)).state,'awaiting_owner_gate')
        self.port.execute.assert_not_called()

    def test_closed_uncertain_attempt_is_reconciled_before_independent_receipt(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        receipt={'merge_sha':'e'*40,'merge_tree':'f'*40}
        self.port.receipt.side_effect=[None,receipt]
        self.port.reconcile_closed.return_value=True
        with patch('getzilla_factory.native_merge_consumer.VerifiedMergeAuthority',return_value=Mock(return_value=True)), \
                patch('getzilla_factory.native_merge_consumer.GhMergeObserver') as observer:
            observer.return_value.observe_merged.return_value=SimpleNamespace(observed_base_tip='e'*40)
            result=self.consumer.observe(self.subject,42)
        self.assertEqual(result.state,'merge_observed')
        self.port.reconcile_closed.assert_called_once_with(self.subject,42)
        self.port.execute.assert_not_called()
        self.transport.fetch_merge_object.assert_called_once_with(self.subject,'e'*40)
