"""The repository operator timer retains its original packet mode by default."""
import unittest


class ExistingPublisherTests(unittest.TestCase):
    def test_native_override_without_mode_cannot_fall_back_to_packet_publication(self):
        import os
        from unittest.mock import patch
        from scripts import gz_publish
        with (patch.dict(os.environ, {'FACTORY_NATIVE_PACKET_SELECTOR': 'off'}, clear=True),
              patch.object(gz_publish, 'publish') as publish,
              patch.object(gz_publish, 'Operator') as operator):
            self.assertEqual(gz_publish.main(), 1)
            publish.assert_not_called()
            operator.assert_not_called()

    def test_native_schedule_keeps_the_packet_timer_and_bounds_idle_m0_latency(self):
        from pathlib import Path
        units = Path(__file__).resolve().parents[1] / 'factory/runtime'
        service = (units / 'gz-publish-native.service.conf.in').read_text()
        self.assertIn('EnvironmentFile=/etc/systemd/system/getzilla-packet.conf\n',
                      (units / 'gz-publish.service.in').read_text())
        self.assertNotIn('EnvironmentFile=', service)
        self.assertNotIn('UnsetEnvironment=', service)
        for value in ('FACTORY_NATIVE_DELIVERY_ENABLED=true', 'FACTORY_NATIVE_PACKET_SELECTOR=off',
                      'GZ_AUTOMERGE_BASE_REF=l5/linux-only-20261225'):
            self.assertIn(f'Environment={value}\n', service)
        for value in ('FACTORY_NATIVE_DELIVERY_ENABLED=true', 'FACTORY_NATIVE_PACKET_SELECTOR=off',
                      'FACTORY_PACKET_BASE_REF=main', 'GZ_AUTOMERGE_BASE_REF=l5/linux-only-20261225'):
            key, expected = value.split('=')
            self.assertIn('ExecStartPre=/usr/bin/test "${' + key + '}" = ' + expected + '\n', service)
        timer = (units / 'gz-publish-native.timer.conf.in').read_text()
        triggers = [line for line in timer.splitlines() if line.startswith('On')]
        self.assertEqual(triggers[:3], ['OnActiveSec=', 'OnUnitInactiveSec=', 'OnActiveSec=1s'])
        self.assertEqual(len(triggers), 4)
        self.assertTrue(triggers[-1].startswith('OnUnitInactiveSec='))
        self.assertIn('OnUnitInactiveSec=10min\n', (units / 'gz-publish.timer.in').read_text())
        sync = (units / 'getzilla-native-handoff-sync.timer.in').read_text()

        def seconds(text, name):
            value = [line.split('=', 1)[1] for line in text.splitlines() if line.startswith(name + '=')][-1]
            self.assertRegex(value, r'^[1-9][0-9]*s$')
            return int(value[:-1])

        idle = sum(seconds(unit, field) for unit in (timer, sync) for field in ('OnUnitInactiveSec', 'AccuracySec'))
        self.assertLess(idle, 300)
        # Each operator tick can read the public branch before and after the local handoff.
        self.assertLess(2 * (1 + 3600 // seconds(timer, 'OnUnitInactiveSec')), 60)

    def test_existing_publisher_only_switches_on_explicit_native_mode(self):
        from unittest.mock import patch
        import os
        from scripts import gz_publish
        with patch.dict(os.environ, {'FACTORY_NATIVE_DELIVERY_ENABLED':'true'}, clear=True), \
                patch('getzilla_factory.native_delivery_host.main',return_value=0) as native, \
                patch.object(gz_publish,'publish') as packet:
            self.assertEqual(gz_publish.main(),0)
        native.assert_called_once()
        packet.assert_not_called()
        with patch.dict(os.environ, {'FACTORY_NATIVE_DELIVERY_ENABLED':'wrong'}, clear=True), \
                patch.object(gz_publish,'publish') as packet:
            self.assertEqual(gz_publish.main(),1)
        packet.assert_not_called()

    def test_operator_command_does_not_replace_authority_readback(self):
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from getzilla.native_delivery_authority import NativeDeliveryAuthority

        runner=Mock()
        runner.run.return_value=SimpleNamespace(returncode=0)
        port=NativeDeliveryAuthority(runner)
        with patch('getzilla.native_delivery_authority.current_session',return_value='operator'), \
                patch('getzilla.native_delivery_authority.has_valid_approval',side_effect=[False,False]):
            self.assertFalse(port.grant(Path('/trusted-workflow'),'policy','mcp__github__native_ready','a'*64))
        call=runner.run.call_args.kwargs
        self.assertIn('--policy-id',call['argv'])
        self.assertEqual(call['environment']['GETZILLA_SESSION_ID'],'operator')
        self.assertEqual(call['max_output_bytes'],65_536)
        self.assertNotIn('GH_TOKEN',call['environment'])
        runner.reset_mock()
        with patch('getzilla.native_delivery_authority.has_valid_approval',return_value=True):
            self.assertTrue(port.grant(Path('/trusted-workflow'),'policy','mcp__github__native_ready','a'*64))
        runner.run.assert_not_called()

    def test_native_publisher_registers_workflow_port_in_fresh_process(self):
        import os
        import subprocess
        import sys
        from pathlib import Path
        root=Path(__file__).resolve().parents[1]
        code="""from unittest.mock import patch
from pathlib import Path
from scripts import gz_publish
from getzilla_factory.store import PostgresFactoryStore
from getzilla_factory.workflow import NativeWorkflowBoundary
import os
os.environ['FACTORY_NATIVE_DELIVERY_ENABLED']='true'
def native(**kwargs):
    store=PostgresFactoryStore('postgresql://not-connected',workflow_root=Path.cwd(),workflow_repository='Dimkox/Getzilla')
    assert type(store.workflow_boundary) is NativeWorkflowBoundary
    return 0
with patch('getzilla_factory.native_delivery_host.main',side_effect=native):
    assert gz_publish.main()==0
"""
        result=subprocess.run([sys.executable,'-c',code],cwd=root,
            env=dict(os.environ,PYTHONPATH=str(root/'factory/src')+os.pathsep+str(root/'.getzilla')),
            capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_native_review_readback_matches_author_and_exact_text(self):
        from unittest.mock import patch
        from scripts import gz_publish
        body='Готово к ревью Claude: PR #42, SHA: '+'a'*40
        rows=[{'id':'100','author':{'accountId':'other'},'body':body},
              {'id':'101','author':{'accountId':'operator'},'body':body+' changed'},
              {'id':'102','author':{'accountId':'operator'},'body':body}]
        with patch.object(gz_publish.api,'comments',return_value=rows):
            self.assertEqual(gz_publish.NativeReviewTransport().observe(body,'operator'),'102')
            rows.append({'id':'103','author':{'accountId':'operator'},'body':body})
            with self.assertRaisesRegex(ValueError,'ambiguous'):
                gz_publish.NativeReviewTransport().observe(body,'operator')

    def test_native_review_receipt_authenticates_distinct_reviewer_without_switching_owner(self):
        import base64
        import io
        import json
        import os
        from unittest.mock import patch
        from scripts import gz_publish
        api=gz_publish.api
        credentials={api.OWNER_ACCOUNT_ENV:'owner',api.REVIEWER_ACCOUNT_ENV:'reviewer',
                     'JIRA_EMAIL':'owner@example.invalid','JIRA_API_TOKEN':'owner-fixture',
                     'JIRA_REVIEWER_EMAIL':'reviewer@example.invalid','JIRA_REVIEWER_API_TOKEN':'reviewer-fixture'}
        calls=[]
        def request(req,timeout):
            auth=req.get_header('Authorization')
            identity=base64.b64decode(auth.split()[1]).decode()
            calls.append((req.get_method(),identity))
            return io.BytesIO(json.dumps({'accountId':'reviewer' if identity.startswith('reviewer@') else 'owner'}).encode())
        with patch.dict(os.environ,credentials,clear=True),patch.object(api,'open_api_request',side_effect=request):
            gate=gz_publish.NativeOwnerGateTransport()
            gate.for_review_receipt().request('exact app review')
            self.assertEqual(api.jira_get('/rest/api/3/myself')['accountId'],'owner')
        self.assertEqual(calls,[('GET','reviewer@example.invalid:reviewer-fixture'),
                                ('POST','reviewer@example.invalid:reviewer-fixture'),
                                ('GET','owner@example.invalid:owner-fixture')])

    def test_missing_independent_reviewer_credentials_never_posts_as_owner(self):
        import os
        from unittest.mock import patch
        from scripts import gz_publish
        api=gz_publish.api
        credentials={api.OWNER_ACCOUNT_ENV:'owner',api.REVIEWER_ACCOUNT_ENV:'reviewer',
                     'JIRA_EMAIL':'owner@example.invalid','JIRA_API_TOKEN':'owner-fixture'}
        with patch.dict(os.environ,credentials,clear=True),patch.object(api,'open_api_request') as request:
            with self.assertRaises((ValueError,RuntimeError)):
                gz_publish.NativeOwnerGateTransport().for_review_receipt().request('exact app review')
            request.assert_not_called()

    def test_shared_account_fallback_requires_the_explicit_existing_policy(self):
        import os
        from unittest.mock import patch
        from scripts import gz_publish
        api=gz_publish.api
        credentials={api.OWNER_ACCOUNT_ENV:'same',api.REVIEWER_ACCOUNT_ENV:'same',
                     'JIRA_EMAIL':'same@example.invalid','JIRA_API_TOKEN':'same-fixture'}
        with patch.dict(os.environ,credentials,clear=True):
            with self.assertRaises(ValueError):
                api.jira_credentials(reviewer=True)
            with patch.dict(os.environ,{api.SHARED_ACCOUNT_ENV:'1'}):
                self.assertEqual(api.jira_credentials(reviewer=True),('same@example.invalid','same-fixture'))

    def test_native_reviewer_identity_mismatch_refuses_before_write(self):
        import io
        import os
        from unittest.mock import patch
        from scripts import gz_publish
        api=gz_publish.api
        credentials={api.OWNER_ACCOUNT_ENV:'owner',api.REVIEWER_ACCOUNT_ENV:'reviewer',
                     'JIRA_EMAIL':'owner@example.invalid','JIRA_API_TOKEN':'owner-fixture',
                     'JIRA_REVIEWER_EMAIL':'reviewer@example.invalid','JIRA_REVIEWER_API_TOKEN':'reviewer-fixture'}
        with patch.dict(os.environ,credentials,clear=True),patch.object(api,'open_api_request',
                side_effect=lambda *_args,**_kwargs:io.BytesIO(b'{"accountId":"other"}')) as request:
            with self.assertRaisesRegex(ValueError,'identity mismatch'):
                gz_publish.NativeOwnerGateTransport().for_review_receipt().request('exact app review')
            self.assertEqual(request.call_count,1)
            self.assertEqual(request.call_args.args[0].get_method(),'GET')

    def test_native_gate_requires_current_owner_app_review_and_both_checks(self):
        from datetime import datetime, timezone
        from dataclasses import replace
        from unittest.mock import patch
        import os
        from factory.tests.test_github_delivery import subject
        from scripts import gz_publish
        value=replace(subject(),repository_id='Dimkox/Getzilla',base_ref=gz_publish.api.LINUX_ONLY_BRANCH)
        owner='actual-owner'
        pr={'number':42,'state':'open','draft':False,'mergeable':True,'maintainer_can_modify':False,
            'head':{'ref':value.head_ref,'sha':value.head_sha,'repo':{'full_name':value.repository_id}},
            'base':{'ref':value.base_ref,'sha':value.base_sha,'repo':{'full_name':value.repository_id}},
            'body':'<!-- getzilla-delivery:'+value.operation_key+' -->'}
        ref={'ref':'refs/heads/'+value.base_ref,'object':{'type':'commit','sha':value.base_sha}}
        review={'sha':value.head_sha,'decision':'одобрено','body':'actual review','created':'2026-01-01T00:00:00+00:00'}
        gate=gz_publish.NativeOwnerGateTransport()
        with patch.dict(os.environ,{gz_publish.api.BASE_REF_ENV:value.base_ref,gz_publish.api.OWNER_ACCOUNT_ENV:owner}), \
                patch.object(gz_publish.api,'jira_get',return_value={'accountId':owner}), \
                patch.object(gz_publish.api,'gh_api',side_effect=lambda path:pr if '/pulls/' in path else ref), \
                patch.object(gz_publish.api,'verdicts',return_value={42:review}), \
                patch.object(gz_publish.api,'native_codex_review_time',return_value=datetime(2026,1,1,tzinfo=timezone.utc)) as app, \
                patch.object(gz_publish,'native_required_checks_green',return_value=True) as checks, \
                patch.object(gz_publish.api,'review_threads_resolved',return_value=True), \
                patch.object(gz_publish.api,'owner_confirmed',return_value=False):
            self.assertFalse(gate.inspect(value,42,owner)['confirmed'])
            checks.return_value=False
            self.assertIsNone(gate.inspect(value,42,owner))
            checks.return_value=True
            app.return_value=None
            self.assertIsNone(gate.inspect(value,42,owner))

    def test_native_check_inventory_requires_correct_app_identity_latest_run_and_sha(self):
        from unittest.mock import patch
        from scripts import gz_publish
        sha='a'*40
        linux={'id':1,'app':{'id':15368,'slug':'github-actions'},'name':'linux','head_sha':sha,
               'status':'completed','conclusion':'success'}
        gg={'id':2,'app':{'id':46505,'slug':'gitguardian'},'name':'GitGuardian Security Checks','head_sha':sha,
            'status':'completed','conclusion':'success'}
        rows=[linux,gg]
        with patch.object(gz_publish.api,'gh_api',side_effect=lambda _: {'total_count':len(rows),'check_runs':rows}):
            self.assertTrue(gz_publish.native_required_checks_green(sha))
            rows[1]={**gg,'app':{'id':1,'slug':'gitguardian'}}
            self.assertFalse(gz_publish.native_required_checks_green(sha))
            rows[1]=gg
            rows.append({**linux,'id':3,'conclusion':'failure'})
            self.assertFalse(gz_publish.native_required_checks_green(sha))
            rows[2]={**rows[2],'head_sha':'b'*40}
            self.assertTrue(gz_publish.native_required_checks_green(sha))
            rows[2]={**linux}
            self.assertFalse(gz_publish.native_required_checks_green(sha))

    @unittest.skipUnless(__import__('sys').platform=='linux','Linux automerge custody')
    def test_merge_receipt_requires_existing_normal_merger_durable_record(self):
        import json
        from dataclasses import replace
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from factory.tests.test_github_delivery import subject
        from scripts import gz_publish
        value=replace(subject(),repository_id='Dimkox/Getzilla',base_ref=gz_publish.api.LINUX_ONLY_BRANCH)
        sha='e'*40
        tree='f'*40
        pr={'number':42,'state':'closed','draft':False,'merged':True,'merge_commit_sha':sha,
            'head':{'ref':value.head_ref,'sha':value.head_sha,'repo':{'full_name':value.repository_id}},
            'base':{'ref':value.base_ref,'sha':value.base_sha,'repo':{'full_name':value.repository_id}}}
        commit={'sha':sha,'tree':{'sha':tree},'parents':[{'sha':value.base_sha},{'sha':value.head_sha}]}
        with TemporaryDirectory() as folder:
            state=Path(folder)/'automerge.json'
            state.with_name(state.name+'.merge.lock').touch(mode=0o600)
            state.write_text(json.dumps({}))
            state.chmod(0o600)
            with patch.object(gz_publish.api,'STATE_FILE',state), \
                    patch.object(gz_publish.api,'gh_api',side_effect=lambda path:pr if '/pulls/' in path else commit) as api:
                gate=gz_publish.NativeOwnerGateTransport()
                self.assertIsNone(gate.receipt(value,42))
                api.assert_not_called()
                state.write_text(json.dumps({'42':f'# 42: слит SHA {value.head_sha}'}))
                self.assertEqual(gate.receipt(value,42),{'merge_sha':sha,'merge_tree':tree})
                state.write_text(json.dumps({'42':f'# 42: слит SHA {value.head_sha}',
                    '__merge_attempt__:42':{'sha':value.head_sha}}))
                self.assertIsNone(gate.receipt(value,42))

    @unittest.skipUnless(__import__('sys').platform=='linux','Linux automerge custody')
    def test_closed_exact_pending_merge_reconciles_using_existing_normal_gate(self):
        import os
        import json
        from dataclasses import replace
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from factory.tests.test_github_delivery import subject
        from scripts import gz_publish
        value=replace(subject(),repository_id='Dimkox/Getzilla',base_ref=gz_publish.api.LINUX_ONLY_BRANCH)
        pr={'number':42,'state':'closed','draft':False,'merged':True,
            'body':'<!-- getzilla-delivery:'+value.operation_key+' -->',
            'head':{'ref':value.head_ref,'sha':value.head_sha,'repo':{'full_name':value.repository_id}},
            'base':{'ref':value.base_ref,'sha':value.base_sha,'repo':{'full_name':value.repository_id}}}
        with TemporaryDirectory() as folder:
            state=Path(folder)/'automerge.json'
            state.with_name(state.name+'.merge.lock').touch(mode=0o600)
            state.write_text(json.dumps({'__merge_attempt__:42':{'sha':value.head_sha}}))
            state.chmod(0o600)
            with patch.dict(os.environ,{gz_publish.api.BASE_REF_ENV:value.base_ref}), \
                    patch.object(gz_publish.api,'STATE_FILE',state), \
                    patch.object(gz_publish.api,'gh_api',return_value=pr), \
                    patch.object(gz_publish.api,'main',return_value=0) as normal:
                gate=gz_publish.NativeOwnerGateTransport()
                self.assertTrue(gate.reconcile_closed(value,42))
                normal.assert_called_once_with(['--execute','--pr','42','--expected-head',value.head_sha,'--expected-base-sha',value.base_sha])
                normal.reset_mock()
                pr['state']='open'
                self.assertFalse(gate.reconcile_closed(value,42))
                normal.assert_not_called()
