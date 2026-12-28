from unittest import TestCase
from unittest.mock import Mock, patch
from factory.tests import test_native_continuation
from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.github_delivery_merge import GhMergeObserver
from getzilla_factory.native_merge_consumer import NativeMergeConsumer
from getzilla_factory.native_terminal import NativeTerminal


class NativeTerminalTests(test_native_continuation._NativeContinuationFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.terminal=NativeTerminal(self.service,self.actor,self.transport,self.root_id,'owner',self.grant,self.recheck)

    def terminal_snapshot(self):
        subject=self.expectation.subject
        integration={'merged_node':'a','operation_key':'d'*64,'current_head_sha':subject.base_sha}
        accepted={'a':{'historical_integration':'d'*64},'b':{'evidence':{
            'run_id':subject.run_id,'fence':subject.fence,'result_digest':subject.workspace_result_digest,
            'verdict_digest':subject.verdict_digest}}}
        nodes={'a':{'key':'a','depends_on':[]},'b':{'key':'b','depends_on':['a']}}
        return {'context':{'observed_integration':integration,'head_sha':subject.base_sha},
                'bindings':{'a':'first-task','b':subject.task_id},'accepted':accepted,'permission':'allow'},nodes

    def test_terminal_records_before_affecting_checkout(self):
        snapshot,nodes=self.terminal_snapshot()
        subject=self.expectation.subject
        proposal=dict(number=self.expectation.proposal_number,repository_id=subject.repository_id,base_ref=subject.base_ref,
            base_sha=subject.base_sha,head_ref=subject.head_ref,head_sha=subject.head_sha,
            operation_key=subject.operation_key,state='OPEN',draft=True)
        self.cursor.fetchone.side_effect=[None,(self.actor.kind,self.actor.actor_id),(True,),(True,),({'state':'proposal_observed','observation':proposal},)]
        self.service.store._command_replay.return_value=(False,None,'a'*64)
        with patch.object(self.boundary,'_snapshot',return_value=(snapshot,nodes)), \
                patch.object(self.boundary,'_satisfied_dependency',return_value=True), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            record=self.terminal.capture(self.expectation,self.effect,self.observer,self.authority)
        self.assertEqual(record['state'],'terminal_merge_observed')
        self.service.store._record_command.assert_called_once()
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_terminal_rejects_another_writer_fence_before_recording(self):
        snapshot,nodes=self.terminal_snapshot()
        snapshot['accepted']['b']['evidence']['fence']+=1
        self.cursor.fetchone.return_value=None
        with patch.object(self.boundary,'_snapshot',return_value=(snapshot,nodes)), \
                patch.object(self.boundary,'_satisfied_dependency',return_value=True), \
                patch.object(self.observer,'observe_merged',return_value=self.effect), \
                self.assertRaisesRegex(DeliveryError,'terminal_merge_evidence_unavailable'):
            self.terminal.advance_root(self.expectation,self.effect,self.observer,self.authority)
        self.service.store._record_command.assert_not_called()
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_saved_terminal_record_advances_checkout_only_once(self):
        record={'state':'terminal_merge_observed'}
        self.cursor.fetchone.side_effect=[(self.actor.kind,self.actor.actor_id),(True,),(True,)]
        self.transport._git.side_effect=[self.subject.base_sha.encode(),self.expectation.merge_sha.encode()]
        with patch.object(self.terminal,'capture',return_value=record), \
                patch.object(self.terminal,'_loaded',return_value=record), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            for _ in range(2):
                result=self.terminal.advance_root(self.expectation,self.effect,self.observer,self.authority)
                self.assertEqual(result,record)
                self.transport.advance_workflow_root.assert_called_once_with(self.subject,self.expectation.merge_sha)
                self.grant.assert_called_once()

    def test_pending_delivery_resumes_without_repeating_merge_or_continuation(self):
        gate,continuation,terminal=Mock(),Mock(),Mock()
        gate.receipt.return_value={'merge_sha':self.expectation.merge_sha,'merge_tree':self.expectation.merge_tree}
        continuation.advance.return_value=('continuation_terminal_required',None)
        terminal.pending.side_effect=[None,self.expectation,self.expectation]
        terminal.advance.side_effect=[{'state':'release_waiting_readback'},{'state':'activated'}]
        merger=NativeMergeConsumer(self.service,self.actor,self.transport,gate,'owner',continuation,terminal)
        with patch('getzilla_factory.native_merge_consumer.VerifiedMergeAuthority',return_value=self.authority), \
                patch.object(GhMergeObserver,'observe_merged',return_value=self.effect):
            observed=merger.observe(self.subject,self.expectation.proposal_number)
            self.assertEqual(observed.delivery,{'state':'release_waiting_readback'})
            self.assertEqual(merger.resume_terminal().delivery,{'state':'activated'})
        self.assertEqual(terminal.advance.call_count,2)
        for call in terminal.advance.call_args_list:
            self.assertEqual(call.args[:2],(self.expectation,self.effect))
        continuation.advance.assert_called_once()
        gate.execute.assert_not_called()
