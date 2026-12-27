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
        qualified=SimpleNamespace(document=SimpleNamespace(document_digest='f'*64))
        with patch('getzilla_factory.native_holdout_document.read_native_holdout_source',return_value=qualified) as source, \
                patch('getzilla_factory.native_holdout_document.verify_pinned_native_holdout',return_value=self.verdict) as verify:
            args=dict(verifier=f.verifier,validator_actor=f.validator_actor,
                adjudicator_actor=f.adjudicator_actor,actor=f.coordinator_actor)
            first=verify_or_reuse_pinned(f.service,f.result,None,'f'*64,None,**args)
            second=verify_or_reuse_pinned(f.service,f.result,None,'f'*64,None,**args)
            self.assertEqual(first,second)
            self.assertEqual(source.call_count,2)
            verify.assert_called_once()
            self.assertEqual(len(rows),1)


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
