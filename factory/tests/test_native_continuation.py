from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from factory.tests.test_contracts import NOW, valid_intake
from factory.tests.test_github_delivery import subject
from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.contracts import ContractError, M0AuthorityV1, TaskIntakeV1, canonical_digest
from getzilla_factory.github_delivery_merge import GhMergeObserver, MergeExpectation, MergedEffectObservation
from getzilla_factory.github_delivery_transport import GhBranchTransport
from getzilla_factory.models import Actor
from getzilla_factory.native_continuation import NativeContinuation
from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected


class _NativeContinuationFixture:
    """Shared setup without inheriting or exporting any concrete test cases."""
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
        self.service.store.refresh_workflow_after_integration.return_value={
            'operation_key':self.expectation.operation_key,'root_task_id':self.root_id,
            'nodes':{'a':self.subject.task_id,'b':'new-successor'}}
        payload=valid_intake()
        payload.update(repository_id=self.subject.repository_id,exact_base_sha=self.subject.base_sha)
        for field in ('architecture','governance','m0_authority'):
            payload[field]['exact_head_sha']=self.subject.base_sha
        self.admitted=TaskIntakeV1.from_dict(payload,now=NOW)
        self.m0={'observed_at':datetime.now(timezone.utc).isoformat(),
                 'check_name':self.admitted.m0_authority.check_name,'exact_head_sha':self.expectation.merge_sha}
        self.service.get_task.return_value=SimpleNamespace(repository_id=self.subject.repository_id,
                                                           intent_digest=self.admitted.intent_digest)
        port.read.return_value={'head':self.subject.base_sha,'authority':{},
                                'change':self.admitted.change_id,'route':{'route_id':self.admitted.route_id}}
        self.boundary.admitted_root=Mock(return_value=self.admitted)
        self.cursor=Mock()
        self.cursor.fetchone.return_value=(True,)
        @contextmanager
        def transaction():
            yield self.cursor
        self.service.store._transaction=transaction
        self.source=Mock()
        self.source.handoffs.return_value={'architecture':{'exact_head_sha':self.expectation.merge_sha},
            'governance':{'exact_head_sha':self.expectation.merge_sha,
                          'governance_digest':self.admitted.governance.governance_digest}}
        self.grant=Mock(return_value=True)
        self.authority=Mock(return_value=True)
        self.recheck=Mock(return_value=True)
        self.consumer=NativeContinuation(self.service,self.actor,self.transport,self.source,self.root_id,'owner',self.grant,
                                         recheck_grant=self.recheck)


class NativeContinuationTests(_NativeContinuationFixture, TestCase):
    def first_snapshot(self):
        nodes={'a':{'key':'a','depends_on':[]},'b':{'key':'b','depends_on':['a']}}
        return {'context':{'head_sha':self.subject.base_sha},'permission':'allow',
                'bindings':{'a':self.subject.task_id,'b':'new-successor'},'accepted':{'a':{'evidence':{
                    'run_id':self.subject.run_id,'fence':self.subject.fence,'result_digest':self.subject.workspace_result_digest,
                    'verdict_digest':self.subject.verdict_digest}}}},nodes

    def test_second_merge_defers_terminal_without_mutation(self):
        snapshot,nodes=self.first_snapshot()
        snapshot['context']['observed_integration']={'operation_key':'d'*64,'current_head_sha':self.subject.base_sha}
        with patch.object(self.boundary,'_snapshot',return_value=(snapshot,nodes)):
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_terminal_required',None))
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_nonfirst_candidate_fails_before_checkout(self):
        snapshot,nodes=self.first_snapshot()
        snapshot['bindings']={'a':'first-task','b':self.subject.task_id}
        with patch.object(self.boundary,'_snapshot',return_value=(snapshot,nodes)):
            with self.assertRaisesRegex(DeliveryError,'continuation_first_node_required'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_absent_trust_m0_does_not_change_workflow_root(self):
        self.cursor.fetchone.side_effect=[(True,),(True,),(True,),None]
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()):
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                ('continuation_waiting_m0',None))
        self.assertNotEqual(self.admitted.policy_digest,self.admitted.governance.governance_digest)
        self.assertEqual(self.cursor.execute.call_args.args[1][:3],
                         (self.subject.repository_id,self.admitted.policy_digest,self.expectation.merge_sha))
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()
        self.grant.assert_not_called()

    def test_root_intent_mismatch_stops_before_m0_or_checkout(self):
        self.service.get_task.return_value.intent_digest='0'*64
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=None) as lookup:
            with self.assertRaisesRegex(DeliveryError,'continuation_root_mismatch'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        lookup.assert_not_called()
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_restart_after_checkout_uses_original_root_policy(self):
        self.boundary.native_port.read.return_value['head']=self.expectation.merge_sha
        self.transport._git.return_value=self.expectation.merge_sha.encode('ascii')
        with patch.object(self.boundary,'_snapshot',side_effect=WorkflowRejected('stale-source')), \
                patch.object(self.consumer,'_m0',return_value=None) as lookup:
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_waiting_m0',None))
        self.boundary.admitted_root.assert_called_once()
        args,kwargs=self.boundary.admitted_root.call_args
        self.assertIs(args[0],self.cursor)
        self.assertEqual(args[1]['head'],self.subject.base_sha)
        self.assertEqual(kwargs,dict(actor=self.actor,live=False,verify=False))
        self.assertEqual(lookup.call_args.args[2],self.admitted.policy_digest)
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_changed_governance_stops_before_m0_or_checkout(self):
        self.source.handoffs.return_value['governance']['governance_digest']=self.admitted.policy_digest
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=None) as lookup:
            with self.assertRaisesRegex(DeliveryError,'continuation_handoff_invalid'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        lookup.assert_not_called()
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_fresh_trusted_handoff_calls_existing_exact_rebind(self):
        def refresh(root,expectation,**args):
            self.assertEqual(root,self.root_id)
            self.assertEqual(expectation,self.expectation)
            self.assertIs(args['observer'],self.observer)
            self.assertEqual(args['expected_intent_digest'],self.admitted.intent_digest)
            self.assertTrue(args['authority'](expectation,canonical_digest(args['handoffs'])))
            self.assertFalse(args['authority'](expectation,'c'*64))
            return {'operation_key':expectation.operation_key,'root_task_id':root,
                    'nodes':{'a':self.subject.task_id,'b':'new-successor'}}
        self.service.store.refresh_workflow_after_integration.side_effect=refresh
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=self.m0), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                ('continuation_observed','new-successor'))
        self.transport.advance_workflow_root.assert_called_once_with(self.subject,self.expectation.merge_sha)
        self.service.store.refresh_workflow_after_integration.assert_called_once()

    def test_expiry_during_provider_read_rechecks_preflight_time(self):
        observed=datetime.fromisoformat(self.m0['observed_at'])
        def verify(*args,**kwargs):
            self.assertEqual(kwargs['now'],observed+timedelta(seconds=301))
            M0AuthorityV1.from_dict(kwargs['handoffs']['m0_authority'],kwargs['now'])
        self.service.store._preflight_workflow_after_integration.side_effect=verify
        with (patch('getzilla_factory.native_continuation.datetime') as clock,
              patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()),
              patch.object(self.consumer,'_m0',return_value=self.m0),
              patch.object(self.observer,'observe_merged',return_value=self.effect) as observe):
            clock.now.return_value=observed+timedelta(seconds=299)
            def read(*args,**kwargs):
                clock.now.return_value=observed+timedelta(seconds=301)
                return self.effect
            observe.side_effect=read
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_waiting_m0',None))
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()

    def test_expiry_during_preflight_waits_before_checkout(self):
        observed=datetime.fromisoformat(self.m0['observed_at'])
        with (patch('getzilla_factory.native_continuation.datetime') as clock,
              patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()),
              patch.object(self.consumer,'_m0',return_value=self.m0),
              patch.object(self.observer,'observe_merged',return_value=self.effect)):
            clock.now.return_value=observed+timedelta(seconds=299)
            def preflight(*args,**kwargs):
                M0AuthorityV1.from_dict(kwargs['handoffs']['m0_authority'],kwargs['now'])
                clock.now.return_value=observed+timedelta(seconds=301)
            self.service.store._preflight_workflow_after_integration.side_effect=preflight
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_waiting_m0',None))
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()

    def test_expiry_after_checkout_retries_with_fresh_m0_without_second_merge(self):
        observed=datetime.fromisoformat(self.m0['observed_at'])
        fresh=dict(self.m0,observed_at=(observed+timedelta(seconds=301)).isoformat())
        current=self.boundary.native_port.read.return_value
        self.transport._subject.return_value=self.subject
        def git(command,*args):
            if command=='rev-parse':
                return current['head'].encode('ascii')
            if command=='cat-file':
                return b'commit'
            if command=='merge':
                current['head']=self.expectation.merge_sha
                clock.now.return_value=observed+timedelta(seconds=301)
            return b''
        self.transport._git.side_effect=git
        self.transport.advance_workflow_root.side_effect=lambda *args: GhBranchTransport.advance_workflow_root(
            self.transport,*args)
        def snapshot(cursor):
            if current['head']==self.expectation.merge_sha:
                raise WorkflowRejected('stale-source')
            return self.first_snapshot()
        refresh=self.service.store.refresh_workflow_after_integration
        with (patch('getzilla_factory.native_continuation.datetime') as clock,
              patch.object(self.boundary,'_snapshot',side_effect=snapshot),
              patch.object(self.consumer,'_m0',side_effect=[self.m0,fresh]),
              patch.object(self.observer,'observe_merged',return_value=self.effect)):
            clock.now.return_value=observed+timedelta(seconds=300)
            def publish(*args,**kwargs):
                self.assertEqual(kwargs['now'],observed+timedelta(seconds=301))
                M0AuthorityV1.from_dict(kwargs['handoffs']['m0_authority'],kwargs['now'])
                return refresh.return_value
            refresh.side_effect=publish
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_waiting_m0',None))
            self.assertEqual(current['head'],self.expectation.merge_sha)
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_observed','new-successor'))
        self.assertEqual([call.kwargs['handoffs']['m0_authority'] for call in refresh.call_args_list],
                         [self.m0,fresh])
        self.assertEqual(sum(call.args[0]=='merge' for call in self.transport._git.call_args_list),1)

    def test_other_admission_errors_do_not_become_m0_retries(self):
        self.service.store.refresh_workflow_after_integration.side_effect=ContractError('invalid_identifier')
        with (patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()),
              patch.object(self.consumer,'_m0',return_value=self.m0),
              patch.object(self.observer,'observe_merged',return_value=self.effect)):
            with self.assertRaisesRegex(ContractError,'invalid_identifier'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)

    def test_changed_observation_refuses_before_checkout(self):
        changed=MergedEffectObservation(self.expectation,'d'*40)
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=self.m0), \
                patch.object(self.observer,'observe_merged',return_value=changed):
            with self.assertRaisesRegex(DeliveryError,'continuation_merge_observation_changed'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()

    def test_revoked_external_grant_refuses_before_checkout(self):
        self.recheck.return_value=False
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=self.m0), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            with self.assertRaisesRegex(DeliveryError,'continuation_authority_refused'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()

    def test_store_callback_reconsults_external_and_merge_authority(self):
        def refresh(root,expectation,**args):
            authorize=args['authority']
            digest=canonical_digest(args['handoffs'])
            self.assertTrue(authorize(expectation,digest))
            self.recheck.return_value=False
            self.assertFalse(authorize(expectation,digest))
            self.recheck.return_value=True
            self.authority.return_value=False
            self.assertFalse(authorize(expectation,digest))
            raise DeliveryError('store refused revoked authority')
        self.service.store.refresh_workflow_after_integration.side_effect=refresh
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=self.m0), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            with self.assertRaisesRegex(DeliveryError,'store refused revoked authority'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_called_once()

    def test_restart_requires_current_exact_observation_before_reporting_successor(self):
        snapshot={'context':{'observed_integration':{'operation_key':self.expectation.operation_key,
                   'current_head_sha':self.expectation.merge_sha}},'permission':'allow',
                   'bindings':{'a':self.subject.task_id,'b':'new-successor'}}
        with patch.object(self.boundary,'_snapshot',return_value=(snapshot,{})), \
                patch.object(self.observer,'observe_merged',return_value=MergedEffectObservation(self.expectation,'d'*40)):
            with self.assertRaisesRegex(DeliveryError,'continuation_merge_observation_changed'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()

    def test_grant_authoring_never_occurs_under_native_lock(self):
        locked=False
        head=self.subject.base_sha
        authored=[]
        @contextmanager
        def native_lock():
            nonlocal locked
            self.assertFalse(locked)
            locked=True
            try:
                yield
            finally:
                locked=False
        def issue(*_):
            self.assertFalse(locked)
            authored.append(head)
            return True
        def check(*_):
            return head in authored
        def move(*_):
            nonlocal head
            self.assertTrue(locked)
            head=self.expectation.merge_sha
        def refresh(root,expectation,**args):
            with native_lock():
                self.assertTrue(args['authority'](expectation,canonical_digest(args['handoffs'])))
            return self.service.store.refresh_workflow_after_integration.return_value
        self.boundary.native_port.locked.side_effect=native_lock
        self.grant.side_effect=issue
        self.recheck.side_effect=check
        self.transport.advance_workflow_root.side_effect=move
        self.service.store.refresh_workflow_after_integration.side_effect=refresh
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=self.m0), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            self.assertEqual(self.consumer.advance(self.expectation,self.effect,self.observer,self.authority),
                             ('continuation_observed','new-successor'))
        self.assertEqual(authored,[self.subject.base_sha,self.expectation.merge_sha])

    def test_spent_successor_refuses_before_checkout(self):
        self.cursor.fetchone.side_effect=[(True,),(True,),None]
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()):
            with self.assertRaisesRegex(DeliveryError,'continuation_successor_already_spent'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_unfinalized_first_run_refuses_before_checkout(self):
        self.cursor.fetchone.side_effect=[(True,),None]
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()):
            with self.assertRaisesRegex(DeliveryError,'continuation_first_run_not_finalized'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.transport.advance_workflow_root.assert_not_called()
        self.grant.assert_not_called()

    def test_shared_preflight_refusal_keeps_checkout_unchanged(self):
        self.service.store._preflight_workflow_after_integration.side_effect = WorkflowRejected('continuation-proposal-unavailable')
        with patch.object(self.boundary,'_snapshot',return_value=self.first_snapshot()), \
                patch.object(self.consumer,'_m0',return_value=self.m0), \
                patch.object(self.observer,'observe_merged',return_value=self.effect):
            with self.assertRaisesRegex(WorkflowRejected,'continuation-proposal-unavailable'):
                self.consumer.advance(self.expectation,self.effect,self.observer,self.authority)
        self.service.store._preflight_workflow_after_integration.assert_called_once()
        self.transport.advance_workflow_root.assert_not_called()
        self.service.store.refresh_workflow_after_integration.assert_not_called()
