"""One verified native candidate crosses the existing delivery boundaries."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

from factory.tests.test_github_delivery_ready import ReadyJournal, ReadyTransport
from factory.tests.test_github_delivery_ci import observation, REQUIRED
from getzilla_factory.github_delivery import DeliverySubject, DeliveryError
from getzilla_factory.native_delivery_controller import NativeDeliveryController, BoundedGitHubRunner
from getzilla_factory.verification_runner import VerificationCheckV1, VerificationRunner
from factory.tests.test_verification_runner import runner_fixture


class ControllerTransport(ReadyTransport):
    def __init__(self, value):
        super().__init__(value)
        self.snapshot = replace(self.snapshot, head_sha=None)
        self.pushed = 0
        self.base_ref = value.base_ref
        self.repository_id = value.repository_id

    def push_exact(self, value, key):
        self.pushed += 1
        self.snapshot = replace(self.snapshot, head_sha=value.head_sha)
        raise TimeoutError('lost branch response')


class ControllerTests(unittest.TestCase):
    def setUp(self):
        f = runner_fixture()
        runner = VerificationRunner(f.service, verifier=f.verifier, validator_actor=f.validator_actor,
            adjudicator_actor=f.adjudicator_actor, check_provider=lambda subject: tuple(
                VerificationCheckV1(item, 'proven', evidence_refs=('check:independent',))
                for item in subject.requirements))
        verdict = runner.verify(f.result, f.specification, actor=f.coordinator_actor)
        self.assertEqual(verdict.decision, 'pass')
        self.fixture,self.verdict = f,verdict
        f.service.get_semantic_verdict = Mock(return_value={'verdict': verdict.to_dict(), 'verdict_digest': verdict.digest})
        f.service.get_workspace_result = Mock(return_value={'result': f.result})
        self.value = DeliverySubject.from_verified(f.service, f.result, verdict.subject_digest,
            base_ref='main', actor=f.coordinator_actor)
        self.transport = ControllerTransport(self.value)
        self.journal = ReadyJournal()
        self.ci = Mock()
        self.ci.observe_ci.return_value = observation(self.value)
        self.grant = Mock(return_value=True)
        self.controller = NativeDeliveryController(f.service,self.transport,self.ci,self.journal,
            actor=f.coordinator_actor,external_grant=self.grant,required_checks=REQUIRED)

    def test_one_candidate_reaches_gate_and_restart_does_not_repeat_writes(self):
        first = self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,self.value.subject_digest)
        self.assertEqual(first.state,'gate_required')
        self.assertEqual((self.transport.pushed,self.transport.created,self.transport.promoted),(1,1,1))
        second = self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,self.value.subject_digest)
        self.assertEqual(first,second)
        self.assertEqual((self.transport.pushed,self.transport.created,self.transport.promoted),(1,1,1))
        self.assertEqual(self.ci.observe_ci.call_count,2)

    def test_resume_closed_only_never_reenters_publication_or_merge(self):
        self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,self.value.subject_digest)
        self.controller.merge_consumer=Mock()
        self.assertIsNone(self.controller.observe_closed_verified(self.value.task_id,self.value.workspace_result_digest,
            self.value.subject_digest))
        self.controller.merge_consumer.observe.assert_not_called()
        current=self.transport.snapshot
        self.transport.snapshot=replace(current,proposals=(replace(current.proposals[0],state='CLOSED'),))
        self.controller.merge_consumer.observe.return_value='observed-merge'
        self.assertEqual(self.controller.observe_closed_verified(self.value.task_id,self.value.workspace_result_digest,
            self.value.subject_digest),'observed-merge')
        self.controller.merge_consumer.observe.assert_called_once_with(self.value,42)
        self.assertEqual((self.transport.pushed,self.transport.created,self.transport.promoted),(1,1,1))

    def test_confirmed_owner_invokes_existing_merge_consumer_with_exact_grant(self):
        owner=Mock()
        owner.advance.return_value='awaiting_merge'
        self.controller.owner_gate=owner
        self.controller.owner_external_grant=Mock(return_value=True)
        consumer=Mock()
        self.controller.merge_consumer=consumer
        self.controller.merge_external_grant=Mock(return_value=True)
        def advance(value,number,*,authorize):
            self.assertEqual(value,self.value)
            self.assertEqual(number,42)
            self.assertTrue(authorize(value,'merge-key'))
            return 'actual-merge-result'
        consumer.advance.side_effect=advance
        self.assertEqual(self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,
            self.value.subject_digest),'actual-merge-result')
        consumer.advance.assert_called_once()
        self.controller.merge_external_grant.assert_called_once_with(self.value,'merge-key')
        owner.advance.return_value='awaiting_owner_gate'
        consumer.reset_mock()
        outcome=self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,self.value.subject_digest)
        self.assertEqual(outcome.state,'awaiting_owner_gate')
        consumer.advance.assert_not_called()

    def test_red_ci_is_repair_and_grant_refusal_has_no_write(self):
        self.grant.return_value=False
        with self.assertRaises(DeliveryError):
            self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,self.value.subject_digest)
        self.assertEqual(self.transport.pushed,0)
        self.grant.return_value=True
        seen=observation(self.value)
        self.ci.observe_ci.return_value=replace(seen,checks=(replace(seen.checks[0],conclusion='failure'),seen.checks[1]))
        answer=self.controller.advance_verified(self.value.task_id,self.value.workspace_result_digest,self.value.subject_digest)
        self.assertEqual(answer.state,'repair_required')

    def test_pinned_verification_replay_reads_current_source_and_actual_verdict(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import patch
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.native_delivery_controller import verify_or_reuse_pinned
        f=self.fixture
        rows={}
        @contextmanager
        def transaction():
            yield None
        def replay(_cursor,key,_actor,action,request):
            digest=canonical_digest(request)
            if key not in rows:
                return False,None,digest
            self.assertEqual(rows[key][:2],(action,digest))
            return True,rows[key][2],digest
        def record(_cursor,key,_actor,action,digest,_correlation,result):
            self.assertNotIn(key,rows)
            rows[key]=(action,digest,result)
        f.service.store._transaction=transaction
        f.service.store._command_replay=replay
        f.service.store._record_command=record
        from getzilla_factory.semantic_adjudication import adjudicate
        from getzilla_factory.semantic_contracts import SemanticCoverageV1
        original=f.service.get_semantic_subject(f.result.task_id,self.verdict.subject_digest,actor=f.coordinator_actor)
        bindings=tuple(SimpleNamespace(requirement=item,source_digest='b'*64,probe=SimpleNamespace(digest='c'*64))
                       for item in original.subject.requirements)
        evidence=['d'*64 for _ in bindings]
        plan=[{'requirement':item.requirement.key,'source':item.source_digest,'probe':item.probe.digest} for item in bindings]
        evidence_digest=canonical_digest(evidence)
        root=replace(original.subject,holdout_evidence_digest=evidence_digest,
            review_evidence_digest=canonical_digest({'plan':canonical_digest(plan),'evidence':evidence_digest,
                'holdout_document_digest':'f'*64}))
        cov=SemanticCoverageV1.from_dict({'schema_version':1,'subject_digest':root.digest,'validator':f.verifier.to_dict(),
            'entries':[{'requirement':item.requirement.to_dict(),'status':'proven','evidence_refs':['native-holdout:'+digest]}
                       for item,digest in zip(bindings,evidence,strict=True)],'coverage_millionths':1_000_000})
        verdict=adjudicate(root,(),(cov,))
        record=replace(original,subject=root)
        f.service.get_semantic_subject=Mock(return_value=record)
        f.service.get_semantic_verdict=Mock(return_value={'verdict':verdict.to_dict(),'verdict_digest':verdict.digest,
            'evidence_set_digest':'e'*64})
        assignment={'schema_version':1,'subject_digest':root.digest,'validator':f.verifier.to_dict()}
        material={'subject':root,'evidence_set_digest':'e'*64,'assignment_bodies':{canonical_digest(assignment):assignment},
            'findings':(),'coverages':(cov,)}
        f.service.semantic_adjudicator_store=Mock()
        f.service.semantic_adjudicator_store.adjudication_material.return_value=material
        qualified=SimpleNamespace(document=SimpleNamespace(document_digest='f'*64,task_id=f.result.task_id,
            repository_id=record.binding.repository_id,input_head_sha=record.binding.exact_base_sha,
            risk_level=root.risk_level,diff_limit=root.diff_limit,bindings=bindings))
        with patch('getzilla_factory.native_holdout_document.read_native_holdout_source',return_value=qualified) as source, \
                patch('getzilla_factory.native_holdout_document.verify_pinned_native_holdout',return_value=verdict) as verify:
            args=dict(verifier=f.verifier,validator_actor=f.validator_actor,
                adjudicator_actor=f.adjudicator_actor,actor=f.coordinator_actor)
            first=verify_or_reuse_pinned(f.service,f.result,None,'f'*64,None,**args)
            second=verify_or_reuse_pinned(f.service,f.result,None,'f'*64,None,**args)
            self.assertEqual(first,second)
            self.assertEqual(source.call_count,2)
            verify.assert_called_once()
            self.assertEqual(len(rows),1)
            # Runtime journal can point to an existing PASS but it cannot change
            # the independent role's pinned verifier assignment/holdout evidence.
            from getzilla_factory.contracts import ContractError
            material['assignment_bodies']={}
            with self.assertRaisesRegex(ContractError,'native_holdout_replay_authority_mismatch'):
                verify_or_reuse_pinned(f.service,f.result,None,'f'*64,None,**args)
            material['assignment_bodies']={canonical_digest(assignment):assignment}
            qualified.document.document_digest='a'*64
            with self.assertRaisesRegex(ContractError,'native_holdout_replay_authority_mismatch'):
                verify_or_reuse_pinned(f.service,f.result,None,'f'*64,None,**args)


class BoundedRunnerTests(unittest.TestCase):
    def test_real_runner_keeps_separate_bounded_channels(self):
        runner=BoundedGitHubRunner()
        result=runner.run(argv=(sys.executable,'-c','import sys; d=sys.stdin.buffer.read();sys.stdout.buffer.write(d);sys.stderr.write("note")'),
            cwd=Path('/'),environment={},stdin=b'input',timeout_seconds=2,max_output_bytes=100)
        self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b'input',b'note'))
        with self.assertRaises(DeliveryError):
            runner.run(argv=(sys.executable,'-c','print("x"*4096)'),cwd=Path('/'),environment={},
                stdin=b'',timeout_seconds=2,max_output_bytes=100)


class HostCompositionTests(unittest.TestCase):
    def test_native_publisher_requires_the_installed_packet_off_state(self):
        import os
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        from getzilla_factory import native_delivery_host as host

        marker = b'FACTORY_PACKET_BASE_REF=main\n'
        env = {'FACTORY_NATIVE_DELIVERY_ENABLED': 'true', 'FACTORY_NATIVE_PACKET_SELECTOR': 'off',
               'FACTORY_PACKET_BASE_REF': 'main', 'GZ_AUTOMERGE_BASE_REF': 'l5/linux-only-20261225'}
        with (tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, env, clear=True),
              patch.object(host, 'PACKET_SELECTOR', Path(tmp) / 'getzilla-packet.conf', create=True),
              patch.object(host, '_verify_directory') as directory, patch.object(host, '_read') as read,
              patch.object(host, 'read_profile') as profile, patch.object(host.FactorySettings, 'from_environment') as settings,
              patch.object(host, 'run_host_tick', return_value={'state': 'waiting_result'}) as tick):
            def invoke():
                return host.main(authority_port=object(), review_transport=object(), owner_gate_transport=object())

            info = SimpleNamespace(st_uid=0, st_mode=0o100644)
            read.return_value = (marker, info)
            self.assertEqual(invoke(), 0)
            tick.assert_called_once()
            directory.assert_any_call(Path(tmp))
            profile.reset_mock()
            settings.reset_mock()
            for name in ('FACTORY_PACKET_BASE', 'FACTORY_LINUX_ONLY_ISSUE', 'FACTORY_WORKER_PROFILE_FILE',
                         'FACTORY_WORKER_REPOSITORY', 'FACTORY_PACKET_BASE_REF', 'FACTORY_NATIVE_PACKET_SELECTOR',
                         'GZ_AUTOMERGE_BASE_REF'):
                with self.subTest(name=name), patch.dict(os.environ, {name: 'other'}):
                    self.assertEqual(invoke(), 1)
            for name in ('FACTORY_PACKET_BASE_REF', 'FACTORY_NATIVE_PACKET_SELECTOR'):
                with patch.dict(os.environ):
                    del os.environ[name]
                    self.assertEqual(invoke(), 1)
            for raw, uid, mode in ((marker + b'FACTORY_PACKET_BASE=old\n', 0, 0o644),
                                   (marker, 123, 0o644), (marker, 0, 0o664)):
                read.return_value = raw, SimpleNamespace(st_uid=uid, st_mode=mode)
                self.assertEqual(invoke(), 1)
            read.return_value = marker, info
            for unit in ('getzilla-factory.service', 'getzilla-factory-worker.service'):
                packet = Path(tmp) / (unit + '.d') / '99-packet-worker.conf'
                packet.parent.mkdir()
                packet.touch()
                self.assertEqual(invoke(), 1)
                packet.unlink()
            read.side_effect = ValueError('missing selector')
            self.assertEqual(invoke(), 1)
            profile.assert_not_called()
            settings.assert_not_called()
            tick.assert_called_once()

    def test_native_host_refuses_simultaneous_packet_scope_before_reading_secrets(self):
        from unittest.mock import patch
        import os
        from getzilla_factory import native_delivery_host as host
        with patch.dict(os.environ, {'FACTORY_NATIVE_DELIVERY_ENABLED':'true','FACTORY_LINUX_ONLY_ISSUE':'1262'}, clear=True), \
                patch.object(host,'read_profile') as read,patch.object(host.FactorySettings,'from_environment') as settings:
            self.assertEqual(host.main(),1)
        read.assert_not_called()
        settings.assert_not_called()

    def test_native_tick_selects_one_completed_result_and_refuses_unverified(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from getzilla_factory.models import TaskStatus
        from getzilla_factory.native_delivery_controller import tick_native_candidate
        document=SimpleNamespace(task_id='task',repository_id='repo')
        service=Mock()
        service.get_task.return_value=SimpleNamespace(repository_id='repo',status=TaskStatus.READY_FOR_HUMAN)
        row={'terminal_stage':'completed','workspace_result_digest':'a'*64}
        service.list_task_results.return_value=[row,row]
        service.get_workspace_result.return_value={'result':SimpleNamespace(workspace_result_digest='a'*64)}
        controller=Mock()
        kwargs=dict(verifier=Mock(),validator_actor=Mock(),adjudicator_actor=Mock(),actor=Mock())
        with patch('getzilla_factory.native_holdout_document.read_pinned_native_holdout',return_value=document), \
                patch('getzilla_factory.native_delivery_controller.verify_or_reuse_pinned') as verify:
            self.assertEqual(tick_native_candidate(service,controller,None,None,None,**kwargs)['state'],'ambiguous_result')
            verify.assert_not_called()
            service.list_task_results.return_value=[row]
            verify.return_value=SimpleNamespace(decision='repair',subject_digest='b'*64)
            self.assertEqual(tick_native_candidate(service,controller,None,None,None,**kwargs)['state'],'repair_required')
            controller.advance_verified.assert_not_called()

    def test_v2_tick_resolves_rebound_successor_and_never_uses_old_task(self):
        import json
        from hashlib import sha256
        from types import SimpleNamespace
        from unittest.mock import patch
        from getzilla_factory import native_holdout_document as holdout
        from getzilla_factory.models import TaskStatus
        from getzilla_factory.native_delivery_controller import tick_native_candidate
        from factory.tests.test_native_holdout_document import plan_data,plan_snapshot

        raw=json.dumps(plan_data()).encode()
        plan=holdout._parse_document(raw,sha256(raw).hexdigest())
        selected=holdout._document_for_snapshot(plan,*plan_snapshot(continued=True))
        service=Mock()
        service.get_task.return_value=SimpleNamespace(repository_id=selected.repository_id,
            intent_digest=selected.intent_digest,status=TaskStatus.READY_FOR_HUMAN)
        service.list_task_results.return_value=[{'terminal_stage':'completed','workspace_result_digest':'a'*64}]
        result=SimpleNamespace(workspace_result_digest='a'*64)
        service.get_workspace_result.return_value={'result':result}
        controller=Mock()
        kwargs=dict(verifier=Mock(),validator_actor=Mock(),adjudicator_actor=Mock(),actor=Mock())
        with patch.object(holdout,'read_pinned_native_holdout',return_value=plan), \
                patch.object(holdout,'resolve_native_holdout',return_value=(selected,False)), \
                patch('getzilla_factory.native_delivery_controller.verify_or_reuse_pinned') as verify:
            verify.return_value=SimpleNamespace(decision='repair',subject_digest='b'*64)
            observed=tick_native_candidate(service,controller,None,None,None,holdout_version=2,**kwargs)
        self.assertEqual(observed['task_id'],'rebound-task-2')
        service.get_task.assert_called_once_with('rebound-task-2',actor=kwargs['actor'])
        verify.assert_called_once()
        controller.advance_verified.assert_not_called()

    def test_closed_recovery_without_pinned_receipt_never_runs_holdout_or_delivery(self):
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import patch
        from getzilla_factory import native_holdout_document as holdout
        from getzilla_factory.models import TaskStatus
        from getzilla_factory.native_delivery_controller import NativeDeliveryController,tick_native_candidate
        from factory.tests.test_native_holdout_document import plan_data,plan_snapshot
        import json
        from hashlib import sha256

        raw=json.dumps(plan_data()).encode()
        plan=holdout._parse_document(raw,sha256(raw).hexdigest())
        selected=holdout._document_for_snapshot(plan,*plan_snapshot())
        service=Mock()
        service.get_task.return_value=SimpleNamespace(repository_id=selected.repository_id,
            intent_digest=selected.intent_digest,status=TaskStatus.READY_FOR_HUMAN)
        service.list_task_results.return_value=[{'terminal_stage':'completed','workspace_result_digest':'a'*64}]
        result=SimpleNamespace(task_id=selected.task_id,workspace_result_digest='a'*64,exact_head_sha='e'*40)
        service.get_workspace_result.return_value={'result':result}
        service.store._transaction.return_value=nullcontext(Mock())
        service.store._command_replay.return_value=(False,None,'c'*64)
        controller=Mock(spec=NativeDeliveryController)
        controller.merge_consumer=Mock()
        verifier=Mock()
        verifier.to_dict.return_value={'identity':'fixture'}
        kwargs=dict(verifier=verifier,validator_actor=SimpleNamespace(actor_id='v'),
                    adjudicator_actor=SimpleNamespace(actor_id='a'),actor=Mock())
        with patch.object(holdout,'read_pinned_native_holdout',return_value=plan), \
                patch.object(holdout,'resolve_native_holdout',return_value=(selected,True)), \
                patch('getzilla_factory.native_delivery_controller.verify_or_reuse_pinned') as verify:
            observed=tick_native_candidate(service,controller,None,None,None,holdout_version=2,**kwargs)
        self.assertEqual(observed['state'],'continuation_waiting_reconciliation')
        verify.assert_not_called()
        controller.advance_verified.assert_not_called()
        controller.observe_closed_verified.assert_not_called()

    def test_host_profile_version_two_uses_same_pinned_custody_fields(self):
        import json
        from getzilla_factory import native_delivery_host as host
        from getzilla_factory.github_delivery import DeliveryError
        profile={'version':1,'repository':'Dimkox/Getzilla','base_ref':'l5/linux-only-20261225',
                 'workflow_root':'/var/lib/getzilla/root','product_root':'11111111-1111-4111-8111-111111111111',
                 'holdout_path':'/etc/getzilla/holdout.json','holdout_digest':'a'*64,'scratch':'/var/lib/getzilla/scratch',
                 'operator_id':'operator','validator':{'validator_id':'validator','role':'semantic_validator',
                     'capabilities':['semantic_validate'],'definition_digest':'a'*64,'model_digest':'b'*64,'context_digest':'c'*64},
                 'adjudicator_id':'adjudicator','gh_path':'/usr/bin/gh','gh_sha256':'b'*64,
                 'git_path':'/usr/bin/git','git_sha256':'c'*64,'auth_environment':{'HOME':'/home/operator'},
                 'policy_id':'policy','session_id':'session','review_request_author':'reviewer','owner_account':'owner',
                 'reviewer_account':'reviewer','review_mode':'native_app'}
        for version in (1,2):
            profile['version']=version
            self.assertEqual(host.parse_profile(json.dumps(profile).encode()),profile)
        profile['holdout_digest']='not-pinned'
        with self.assertRaises(DeliveryError):
            host.parse_profile(json.dumps(profile).encode())
