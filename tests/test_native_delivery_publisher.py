"""The repository operator timer retains its original packet mode by default."""
import unittest


class ExistingPublisherTests(unittest.TestCase):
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
