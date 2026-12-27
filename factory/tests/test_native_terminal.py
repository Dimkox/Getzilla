from unittest import TestCase
from unittest.mock import Mock,patch
from factory.tests.test_native_continuation import NativeContinuationTests
from getzilla_factory.native_terminal import NativeTerminal
from getzilla_factory.github_delivery import DeliveryError


class NativeTerminalTests(NativeContinuationTests):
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
