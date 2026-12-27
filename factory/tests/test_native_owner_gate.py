from contextlib import contextmanager
from unittest import TestCase
from unittest.mock import Mock

from factory.tests.test_github_delivery import subject
from getzilla_factory.contracts import canonical_digest
from getzilla_factory.models import Actor
from getzilla_factory.native_owner_gate import NativeOwnerGate


class OwnerGateTests(TestCase):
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
        self.auth=Mock(return_value=True)
        self.proof={'review_digest':'a'*64,'review_created':'2026-01-01T00:00:00+00:00',
                    'app_created':'2026-01-01T00:00:01+00:00','confirmed':False}
        self.port=Mock()
        self.port.inspect.side_effect=lambda *_:dict(self.proof)
        self.comments=Mock()
        self.port.for_confirmation.return_value=self.comments
        self.observed={}
        self.comments.observe.side_effect=lambda text,_:self.observed.get(text)
        def request(text):
            self.observed[text]=str(100+len(self.observed))
            if text.startswith('Подтверждаю слияние'):
                self.proof['confirmed']=True
        self.comments.request.side_effect=request
        self.gate=NativeOwnerGate(self.store,self.actor,self.port,'jira-owner','root-policy')

    def test_existing_gate_gets_provenance_then_exact_confirmation_once(self):
        self.assertEqual(self.gate.advance(self.subject,42,authorize=self.auth),'awaiting_merge')
        self.assertEqual(self.gate.advance(self.subject,42,authorize=self.auth),'awaiting_merge')
        texts=[call.args[0] for call in self.comments.request.call_args_list]
        self.assertEqual(len(texts),2)
        self.assertIn('не личное сообщение владельца',texts[0])
        self.assertEqual(texts[1],f'Подтверждаю слияние PR #42 на {self.subject.head_sha}.')
        self.assertEqual(len(self.rows),4)

    def test_absent_independent_proof_never_authorizes_or_writes(self):
        self.port.inspect.side_effect=None
        self.port.inspect.return_value=None
        self.assertEqual(self.gate.advance(self.subject,42,authorize=self.auth),'awaiting_owner_gate')
        self.comments.request.assert_not_called()
        self.auth.assert_not_called()
        self.assertFalse(self.rows)

    def test_native_app_receipt_precedes_owner_without_fabricated_verdict(self):
        review={'app_created':'2026-01-01T00:00:01+00:00','formal_exists':False}
        self.port.app_review.side_effect=lambda *_:dict(review)
        receipt_transport=Mock()
        receipts={}
        receipt_transport.observe.side_effect=lambda text,_:receipts.get(text)
        def request(text):
            receipts[text]='900'
            review['formal_exists']=True
        receipt_transport.request.side_effect=request
        self.port.for_review_receipt.return_value=receipt_transport
        gate=NativeOwnerGate(self.store,self.actor,self.port,'jira-owner','root-policy',reviewer='jira-reviewer')
        technical_grant=Mock(return_value=True)
        self.assertEqual(gate.advance(self.subject,42,authorize=self.auth,authorize_review=technical_grant),'awaiting_merge')
        text=receipt_transport.request.call_args.args[0]
        self.assertTrue(text.startswith(f'Ревью Codex, #42 на {self.subject.head_sha} — одобрено.'))
        self.assertIn('не самостоятельное ревью исполнителя',text)
        self.assertEqual(len(self.rows),6)
        receipt_transport.request.assert_called_once()
        self.assertEqual(gate.advance(self.subject,42,authorize=self.auth,authorize_review=technical_grant),'awaiting_merge')
        receipt_transport.request.assert_called_once()

    def test_native_app_unavailable_blocks_delegated_owner(self):
        self.port.app_review.return_value=None
        gate=NativeOwnerGate(self.store,self.actor,self.port,'jira-owner','root-policy',reviewer='jira-reviewer')
        self.assertEqual(gate.advance(self.subject,42,authorize=self.auth,authorize_review=self.auth),'awaiting_independent_review')
        self.comments.request.assert_not_called()
        self.auth.assert_not_called()
