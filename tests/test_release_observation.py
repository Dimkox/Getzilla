"""Independent exact release readback: no publication receipt or writer side effect."""

import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / ".getzilla")]

from getzilla import github_metadata, release_state  # noqa: E402
from getzilla.release_state import ReleaseStateError, observe_release, observe_local_release_artifact  # noqa: E402


COMMIT = 'c' * 40
TREE = 'd' * 40


def descriptor_available():
    return os.name == 'posix' and all(isinstance(getattr(os, name, None), int) for name in ('O_NOFOLLOW', 'O_NONBLOCK'))


class ReleaseObservationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.artifact = self.base / 'getzilla-2.3.1.zip'
        with zipfile.ZipFile(self.artifact, 'w') as archive:
            archive.writestr('VERSION', '2.3.1\n')
        self.data = self.artifact.read_bytes()
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.size = len(self.data)

    def responses(self):
        asset = dict(id=77, name=self.artifact.name, state='uploaded', digest='sha256:' + self.digest, size=self.size)
        return {
            '/git/ref/tags/v2.3.1': {'ref': 'refs/tags/v2.3.1', 'object': {'type': 'tag', 'sha': 'a' * 40}},
            '/git/tags/' + 'a' * 40: {'sha': 'a' * 40, 'tag': 'v2.3.1', 'object': {'type': 'commit', 'sha': COMMIT}},
            '/git/commits/' + COMMIT: {'sha': COMMIT, 'tree': {'sha': TREE}},
            '/releases/tags/v2.3.1': {'id': 88, 'tag_name': 'v2.3.1', 'draft': False, 'prerelease': False, 'assets': [asset]},
            '/releases/assets/77': dict(asset),
        }

    @staticmethod
    def worker(responses):
        def read(payload, _deadline):
            url, _, _ = github_metadata._decode_request(payload)
            prefix = 'https://api.github.com/repos/Dimkox/Getzilla'
            assert url.startswith(prefix)
            data = json.dumps(responses[url.removeprefix(prefix)]).encode()
            return struct.pack('!II', 200, len(data)) + data
        return read

    def provider(self):
        return observe_release('2.3.1', source_commit=COMMIT, source_tree=TREE, artifact_name=self.artifact.name,
                               artifact_sha256=self.digest, artifact_size=self.size)

    def local(self, **overrides):
        args = dict(source_commit=COMMIT, source_tree=TREE, artifact=self.artifact,
                    artifact_sha256=self.digest, artifact_size=self.size)
        return observe_local_release_artifact('2.3.1', **{**args, **overrides})

    def test_exact_provider_and_local_observation_do_not_record_publication(self):
        contents = set(self.base.iterdir())
        with patch.object(github_metadata, '_run_owned', side_effect=self.worker(self.responses())) as worker:
            result = self.provider()
            self.assertEqual((result['asset_id'], result['source_commit']), (77, COMMIT))
            self.assertNotIn('publication_status', result)
            worker.reset_mock()
            if descriptor_available():
                self.assertEqual(self.local(), result)
            else:
                with self.assertRaises(ReleaseStateError):
                    self.local()
                worker.assert_not_called()
        self.assertEqual(set(self.base.iterdir()), contents)
        self.assertEqual(self.artifact.read_bytes(), self.data)

    def test_missing_platform_capabilities_refuse_before_provider(self):
        unavailable = types.SimpleNamespace(**{key: value for key, value in vars(os).items()
                                               if key not in ('O_NOFOLLOW', 'O_NONBLOCK')})
        with patch.object(release_state, 'os', unavailable), patch.object(github_metadata, '_run_owned') as worker:
            with self.assertRaises(ReleaseStateError):
                self.local()
            worker.assert_not_called()

    def test_mismatch_unavailable_or_moved_provider_never_returns_evidence(self):
        tag, release, asset = '/git/ref/tags/v2.3.1', '/releases/tags/v2.3.1', '/releases/assets/77'
        for endpoint, update in (
            (tag, {'object': {'type': 'commit', 'sha': 'b' * 40}}),
            ('/git/commits/' + COMMIT, {'tree': {'sha': 'b' * 40}}),
            (release, {'draft': True}), (release, {'id': True}),
            (asset, {'digest': None}), (asset, {'digest': 'sha256:' + 'b' * 64}),
            (asset, {'name': 'other.zip'}), (asset, {'state': 'starter'}),
        ):
            responses = self.responses()
            responses[endpoint].update(update)
            with self.subTest(endpoint=endpoint, update=update), patch.object(
                    github_metadata, '_run_owned', side_effect=self.worker(responses)), self.assertRaises(ReleaseStateError):
                self.provider()
        with patch.object(github_metadata, '_run_owned', return_value=b'unavailable'), self.assertRaises(ReleaseStateError):
            self.provider()
        responses = self.responses()
        worker = self.worker(responses)
        calls = 0
        def moved(payload, deadline):
            nonlocal calls
            url, _, _ = github_metadata._decode_request(payload)
            if url.endswith('/git/ref/tags/v2.3.1'):
                calls += 1
                if calls == 2:
                    responses[tag]['object']['sha'] = 'b' * 40
            return worker(payload, deadline)
        with patch.object(github_metadata, '_run_owned', side_effect=moved), self.assertRaises(ReleaseStateError):
            self.provider()
        self.assertEqual(calls, 2)

    def test_unsafe_local_identity_refused_before_provider(self):
        with patch.object(github_metadata, '_run_owned') as worker:
            for params in (dict(artifact_sha256='f'*64), dict(artifact_size=self.size+1), dict(artifact_size=True)):
                with self.subTest(params=params), self.assertRaises(ReleaseStateError):
                    self.local(**params)
            if descriptor_available():
                linked = self.base / 'linked.zip'
                os.link(self.artifact, linked)
                with self.assertRaises(ReleaseStateError):
                    self.local()
                linked.unlink()
                linked.symlink_to(self.artifact)
                with self.assertRaises(ReleaseStateError):
                    self.local(artifact=linked)
                linked.unlink()
                mode = self.base.stat().st_mode & 0o777
                try:
                    self.base.chmod(0o777)
                    with self.assertRaises(ReleaseStateError):
                        self.local()
                finally:
                    self.base.chmod(mode)
            worker.assert_not_called()
        self.assertEqual(self.artifact.read_bytes(), self.data)

    def test_local_file_change_during_readback_refuses_without_recording(self):
        if not descriptor_available():
            with patch.object(github_metadata, '_run_owned') as worker, self.assertRaises(ReleaseStateError):
                self.local()
            worker.assert_not_called()
            return
        actual = self.worker(self.responses())
        def changed(payload, deadline):
            self.artifact.write_bytes(b'changed disposable fixture')
            return actual(payload, deadline)
        with patch.object(github_metadata, '_run_owned', side_effect=changed), self.assertRaises(ReleaseStateError):
            self.local()
        self.assertEqual(set(self.base.iterdir()), {self.artifact})
