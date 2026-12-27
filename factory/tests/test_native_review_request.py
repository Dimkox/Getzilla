from contextlib import contextmanager
from unittest import TestCase
from unittest.mock import Mock

from factory.tests.test_github_delivery import subject
from getzilla_factory.contracts import canonical_digest
from getzilla_factory.native_review_request import NativeReviewRequester
from getzilla_factory.models import Actor


class NativeReviewRequestTests(TestCase):
    def setUp(self):
        self.subject=subject()
        self.actor=Actor('operator','operator',frozenset({'semantic:read'}),frozenset({self.subject.repository_id}))
        self.rows={}
        self.store=Mock()
        @contextmanager
        def transaction():
            yield None
        def replay(_cursor,key,_actor,action,request):
            digest=canonical_digest(request)
            if key not in self.rows:
                return False,None,digest
            self.assertEqual(self.rows[key][:2],(action,digest))
            return True,self.rows[key][2],digest
        def record(_cursor,key,_actor,action,digest,_correlation,result):
            self.assertNotIn(key,self.rows)
            self.rows[key]=(action,digest,result)
        self.store._transaction=transaction
        self.store._command_replay=replay
        self.store._record_command=record
        self.transport=Mock()
        self.transport.observe.return_value=None
        self.auth=Mock(return_value=True)
        self.consumer=NativeReviewRequester(self.store,self.actor,self.transport,'jira-author')

    def test_lost_response_then_readback_without_duplicate(self):
        def request(_text):
            self.transport.observe.return_value='123'
            raise TimeoutError('lost response')
        self.transport.request.side_effect=request
        self.assertEqual(self.consumer.advance(self.subject,42,authority=self.auth),'review_request_unknown')
        self.assertEqual(self.consumer.advance(self.subject,42,authority=self.auth),'review_requested')
        self.assertEqual(self.consumer.advance(self.subject,42,authority=self.auth),'review_requested')
        self.transport.request.assert_called_once()
        self.assertEqual(len(self.rows),2)

    def test_preexisting_request_not_adopted_without_journal(self):
        self.transport.observe.return_value='123'
        self.assertEqual(self.consumer.advance(self.subject,42,authority=self.auth),'review_request_conflict')
        self.transport.request.assert_not_called()
        self.assertFalse(self.rows)
