from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock,patch
import json
from scripts.getzilla_native_release_host import parse_release_profile
from getzilla_factory.github_delivery import DeliveryError


class NativeReleaseHostProfileTests(TestCase):
    def profile(self):
        return {'schema_version':1,'repository':'Dimkox/Getzilla','product_root':'11111111-1111-4111-8111-111111111111',
                'expected_version':'9.9.9','target_root':'/var/lib/getzilla-l5-lab-app','port':19379,
                'application_prefix':'getzilla/examples/l5-lab-app','entrypoint':'app.py','database':'state.db'}

    def test_exact_application_profile(self):
        value=self.profile()
        self.assertEqual(parse_release_profile(json.dumps(value).encode(),product_root=value['product_root']),value)

    def test_forbid_other_repository_scope_or_root_traversal(self):
        for change in ({'repository':'Other/Repo'},{'application_prefix':'getzilla/scripts'},
                       {'target_root':'/var/lib/../etc'},{'expected_version':'../../x'},{'product_root':'bad'}):
            value={**self.profile(),**change}
            with self.assertRaises(DeliveryError):
                parse_release_profile(json.dumps(value).encode(),product_root=self.profile()['product_root'])

    def test_application_grant_proof_is_actual_persisted_record_digest(self):
        from getzilla.native_delivery_authority import NativeDeliveryAuthority
        from unittest.mock import patch
        port=NativeDeliveryAuthority(Mock())
        resource='mcp__factory__native_application_activate'
        with patch('getzilla.native_delivery_authority.has_valid_approval',return_value='b'*64) as checked:
            self.assertEqual(port.proof(Path('/trusted-workflow'),'policy',resource,'a'*64),'b'*64)
        checked.assert_called_once_with(Path('/trusted-workflow'),'external-write',action='external-write',resource=resource,
            reason='Native delivery exact operation '+'a'*64,policy_id='policy',return_digest=True)
        with patch('getzilla.native_delivery_authority.has_valid_approval',return_value=True):
            with self.assertRaises(ValueError):
                port.proof(Path('/trusted-workflow'),'policy',resource,'a'*64)
