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
