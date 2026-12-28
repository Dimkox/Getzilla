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

    def test_application_archive_is_checked_before_release_grants(self):
        from contextlib import nullcontext
        from hashlib import sha256
        from io import BytesIO
        from tempfile import TemporaryDirectory
        from zipfile import ZipFile

        from getzilla_delivery.landing_publication_contracts import PublicationError
        from getzilla_factory.release_dispatch import ReleaseIntent
        from scripts import getzilla_native_release_host as module

        release = self.profile()
        profile = dict(policy_id='policy', session_id='session', product_root=release['product_root'],
                       scratch='/scratch')
        transport = Mock(repository_root=Path('/workflow'))
        authority = Mock()
        authority.grant.return_value = False
        merge = Mock(merge_sha='a'*40, merge_tree='b'*40)
        transport._git.side_effect = lambda *args: (merge.merge_tree if args[-1] == 'HEAD^{tree}'
                                                   else merge.merge_sha).encode()
        with patch.object(module, 'NativeTerminal'):
            host = module.NativeReleaseHost(profile, release, Mock(), Mock(), transport, authority, Mock())
        prefix = release['application_prefix']
        for name, body, valid in (
            ('getzilla/README.md', b'source only', False),
            (prefix + '/config.json', b'{}', False),
            (prefix + '/nested/app.py', b'pass', False),
            (prefix + '/app.py', b'', False),
            (prefix + '/app.py', b'pass', True),
        ):
            with self.subTest(name=name, valid=valid), TemporaryDirectory() as directory:
                buffer = BytesIO()
                with ZipFile(buffer, 'w') as archive:
                    archive.writestr(name, body)
                raw = buffer.getvalue()
                path = Path(directory) / 'getzilla-v9.9.9.zip'
                path.write_bytes(raw)
                path.chmod(0o400)
                intent = ReleaseIntent('9.9.9', merge.merge_sha, merge.merge_tree, path.name,
                                       sha256(raw).hexdigest(), len(raw))
                authority.reset_mock()
                with (patch.object(module.GhReleaseObserver, 'for_operator'),
                      patch.object(module, 'prepare_native_release', return_value=nullcontext((intent, path))),
                      patch.object(module, 'ReleaseDispatchJournal') as journal,
                      patch.object(module, 'NativeReleaseCycle') as cycle):
                    if valid:
                        with self.assertRaisesRegex(DeliveryError, 'native_release_authority_refused'):
                            host.advance(merge, Mock(), Mock(), lambda _: True)
                        authority.grant.assert_called_once_with(transport.repository_root, profile['policy_id'],
                                                                module.RESOURCES['tag'], intent.key('tag'))
                    else:
                        with self.assertRaises(PublicationError):
                            host.advance(merge, Mock(), Mock(), lambda _: True)
                        authority.grant.assert_not_called()
                    journal.assert_not_called()
                    cycle.assert_not_called()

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
