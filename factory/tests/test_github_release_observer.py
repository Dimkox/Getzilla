"""Read-only release observation through the existing pinned GitHub transport."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from getzilla_factory.github_delivery_transport import GhDraftTransport
from getzilla_factory.github_release_observer import GhReleaseObserver, ReleaseReadback
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent


class ReleaseObserverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        executable = Path(self.temp.name) / 'gh'
        executable.write_bytes(b'fixture')
        executable.chmod(0o700)
        self.expect = ReleaseReadback('2.3.1', 'a'*40, 'b'*40,
                                      'getzilla-2.3.1.zip', 'c'*64, 42)
        self.tag = {'ref': 'refs/tags/v2.3.1', 'object': {'type': 'tag', 'sha': 'd'*40}}
        self.asset = {'id': 2, 'name': self.expect.artifact_name, 'size': 42,
                      'digest': 'sha256:'+'c'*64, 'state': 'uploaded'}
        self.release = {'id': 1, 'tag_name': 'v2.3.1', 'draft': False,
                        'prerelease': False, 'assets': [self.asset]}
        self.calls = []
        outer = self
        class Runner:
            def run(self, **args):
                argv = args['argv']
                outer.assertEqual(argv[4:6], ('--method', 'GET'))
                outer.assertEqual(args['stdin'], b'')
                outer.assertEqual(args['timeout_seconds'], 30)
                endpoint = argv[6]
                outer.calls.append(endpoint)
                value = outer.responses[endpoint].pop(0)
                return SimpleNamespace(returncode=0, stdout=json.dumps(value).encode(), stderr=b'')
        transport = GhDraftTransport(repository_id='Dimkox/Getzilla', base_ref='main',
            gh_path=executable, gh_sha256=sha256(b'fixture').hexdigest(),
            auth_environment=lambda: {'HOME': self.temp.name}, runner=Runner())
        self.observer = GhReleaseObserver(transport)
        self.responses = {
            'repos/Dimkox/Getzilla/git/ref/tags/v2.3.1': [self.tag, self.tag],
            'repos/Dimkox/Getzilla/git/tags/'+'d'*40: [{'sha': 'd'*40, 'object': {'type':'commit','sha':'a'*40}}],
            'repos/Dimkox/Getzilla/git/commits/'+'a'*40: [{'sha': 'a'*40, 'tree': {'sha':'b'*40}}],
            'repos/Dimkox/Getzilla/releases/tags/v2.3.1': [self.release, self.release],
            'repos/Dimkox/Getzilla/releases/assets/2': [self.asset],
        }

    def test_exact_historical_asset_readback_without_mutation(self):
        result = self.observer.observe(self.expect)
        self.assertEqual(result['asset_id'], 2)
        self.assertEqual(result['artifact_name'], 'getzilla-2.3.1.zip')
        self.assertEqual(result['source_tree'], 'b'*40)
        self.assertEqual(result['tag_object'], 'd'*40)
        self.assertEqual(len(self.calls), 7)

    def test_wrong_asset_digest_refused(self):
        self.responses['repos/Dimkox/Getzilla/releases/assets/2'] = [{**self.asset, 'digest':'sha256:'+'e'*64}]
        with self.assertRaises(ReleaseDispatchError):
            self.observer.observe(self.expect)

    def test_ref_change_after_asset_observation_refused(self):
        self.responses['repos/Dimkox/Getzilla/git/ref/tags/v2.3.1'][1] = {
            'ref': 'refs/tags/v2.3.1', 'object': {'type': 'tag', 'sha': 'e'*40},
        }
        with self.assertRaises(ReleaseDispatchError):
            self.observer.observe(self.expect)

    def test_historical_readback_name_does_not_authorize_new_dispatch(self):
        with self.assertRaises(ReleaseDispatchError):
            ReleaseIntent('2.3.1', 'a'*40, 'b'*40, 'getzilla-2.3.1.zip', 'c'*64, 42)
        with self.assertRaises(ReleaseDispatchError):
            replace(self.expect, artifact_name='../getzilla-2.3.1.zip')
        self.assertEqual(self.calls, [])

    def test_tag_readback_for_exact_new_intent(self):
        intent = ReleaseIntent('2.3.1', 'a'*40, 'b'*40, 'getzilla-v2.3.1.zip', 'c'*64, 42)
        result = self.observer.observe_tag(intent)
        self.assertTrue(result.matches(intent))
        self.assertEqual(len(self.calls), 4)
