"""R01 release state, R02 exact-source release gate, R03 artifact receipts without a hash cycle."""
from __future__ import annotations

import copy
import json
import os
import struct
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / '.getzilla')]

from getzilla import github_metadata  # noqa: E402
from getzilla.release_state import (  # noqa: E402
    CheckRun, ReleaseStateError, artifact_receipt, decide_release, load_release_state, mark_publication,
    observe_release, parse_release_state, record_artifact, validate_release_consistency,
)

COMMIT = 'c' * 40
TREE = 'd' * 40
REQUIRED = ('linux', 'windows')


def artifact_descriptor_available():
    return all(isinstance(getattr(os, name, None), int) for name in ('O_NOFOLLOW', 'O_NONBLOCK'))


def fixture() -> dict:
    return {
        'schema_version': 'release-state-v1',
        'source': {'version': '2.3.1', 'state': 'source_candidate'},
        'published': {'version': '2.3.0', 'tag': 'v2.3.0', 'tag_object': '1' * 40,
                      'commit': '2' * 40, 'tree': '3' * 40,
                      'artifact': {'name': 'getzilla-2.3.0.zip', 'sha256': '4' * 64}},
    }


class ReleaseStateTests(unittest.TestCase):
    def test_candidate_and_published_may_differ(self) -> None:
        state = parse_release_state(fixture())
        self.assertEqual(state.source_state, 'source_candidate')
        self.assertNotEqual(state.source_version, state.published_version)

    def test_published_repository_state_matches_release_documents(self) -> None:
        state = load_release_state(ROOT / 'RELEASE_STATE.json')
        self.assertEqual(state.source_state, 'released')
        self.assertEqual((state.source_version, state.published_version), ('2.3.1', '2.3.1'))
        self.assertTrue(validate_release_consistency(state, ROOT).ok, validate_release_consistency(state, ROOT).errors)

    def test_version_mismatch_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('VERSION', 'PROJECT_STATE.json', 'README.md', 'RELEASE_STATE.json'):
                shutil.copyfile(ROOT / name, root / name)
            (root / 'VERSION').write_text('9.9.9\n', encoding='utf-8')
            result = validate_release_consistency(load_release_state(root / 'RELEASE_STATE.json'), root)
            self.assertFalse(result.ok)
            self.assertTrue(any('VERSION' in error for error in result.errors))

    def test_unknown_published_state_not_fabricated(self) -> None:
        data = fixture()
        data['published'] = None
        state = parse_release_state(data)
        self.assertIsNone(state.published_version)
        data['source']['state'] = 'released'
        with self.assertRaises(ReleaseStateError):
            parse_release_state(data)

    def test_schema_rejects_invalid_oid_or_state(self) -> None:
        for mutate in (lambda d: d['published'].__setitem__('commit', 'HEAD'),
                       lambda d: d['published'].__setitem__('tag', 'latest'),
                       lambda d: d['source'].__setitem__('state', 'shipping'),
                       lambda d: d.__setitem__('schema_version', 'release-state-v9')):
            data = copy.deepcopy(fixture())
            mutate(data)
            with self.subTest(data=json.dumps(data)[:80]), self.assertRaises(ReleaseStateError):
                parse_release_state(data)


class ReleaseGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = parse_release_state(fixture())
        self.green = [CheckRun(name, 'success', COMMIT) for name in REQUIRED]
        self.review = {'tree': TREE, 'status': 'pass'}

    def decide(self, **overrides):
        args = dict(source_commit=COMMIT, source_tree=TREE, required_checks=REQUIRED, checks=self.green,
                    review=self.review, existing_tags={})
        args.update(overrides)
        return decide_release(self.state, **args)

    def test_all_exact_checks_allow_without_publishing(self) -> None:
        decision = self.decide()
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertEqual(decision.version, '2.3.1')

    def test_wrong_head_green_ci_rejected(self) -> None:
        decision = self.decide(checks=[CheckRun(name, 'success', 'e' * 40) for name in REQUIRED])
        self.assertIn('REQUIRED_CHECK_FOR_OTHER_HEAD:linux', decision.reasons)

    def test_review_for_different_tree_rejected(self) -> None:
        self.assertIn('REVIEW_NOT_BOUND_TO_SOURCE_TREE', self.decide(review={'tree': 'f' * 40, 'status': 'pass'}).reasons)
        self.assertIn('REVIEW_MISSING', self.decide(review=None).reasons)

    def test_required_skipped_job_rejected(self) -> None:
        for conclusion in ('skipped', 'cancelled', None, 'neutral'):
            checks = [CheckRun('linux', 'success', COMMIT), CheckRun('windows', conclusion, COMMIT)]
            with self.subTest(conclusion=conclusion):
                self.assertFalse(self.decide(checks=checks).allowed)

    def test_release_metadata_change_invalidates_approval(self) -> None:
        self.assertIn('SOURCE_CHANGED_AFTER_CHECKS', self.decide(metadata_tree_after_checks='9' * 40).reasons)

    def test_existing_tag_other_oid_rejected(self) -> None:
        self.assertIn('TAG_POINTS_TO_OTHER_SOURCE', self.decide(existing_tags={'v2.3.1': 'a' * 40}).reasons)
        self.assertTrue(self.decide(existing_tags={'v2.3.1': COMMIT}).allowed)


class ArtifactReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        state = parse_release_state(fixture())
        self.decision = decide_release(state, source_commit=COMMIT, source_tree=TREE, required_checks=REQUIRED,
                                       checks=[CheckRun(name, 'success', COMMIT) for name in REQUIRED],
                                       review={'tree': TREE, 'status': 'pass'}, existing_tags={})
        self.artifact = self.base / 'dist' / 'getzilla-2.3.1.zip'
        self.artifact.parent.mkdir()
        with zipfile.ZipFile(self.artifact, 'w') as archive:
            archive.writestr('VERSION', '2.3.1\n')

    def test_artifact_matches_selected_source(self) -> None:
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={'python': '3.12'})
        self.assertEqual(receipt.source_tree, TREE)
        with self.assertRaises(ReleaseStateError):
            artifact_receipt(self.decision, self.artifact, built_from_tree='9' * 40, toolchain={})

    def test_receipt_not_hashed_into_own_artifact(self) -> None:
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        before = self.artifact.read_bytes()
        path = record_artifact(self.base / 'receipts', receipt)
        self.assertEqual(self.artifact.read_bytes(), before)
        self.assertNotEqual(path.parent, self.artifact.parent)
        with zipfile.ZipFile(self.artifact) as archive:
            self.assertNotIn('release-2.3.1.json', archive.namelist())

    def test_same_release_different_digest_rejected(self) -> None:
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        record_artifact(self.base / 'receipts', receipt)
        record_artifact(self.base / 'receipts', receipt)  # idempotent repeat
        with zipfile.ZipFile(self.artifact, 'a') as archive:
            archive.writestr('extra.txt', 'x')
        other = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        with self.assertRaises(ReleaseStateError):
            record_artifact(self.base / 'receipts', other)

    def test_failed_publish_not_reported_published(self) -> None:
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        record_artifact(self.base / 'receipts', receipt)
        self.assertEqual(mark_publication(self.base / 'receipts', '2.3.1', published=False)['publication_status'], 'failed')

    def test_post_publish_state_does_not_rewrite_artifact(self) -> None:
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        location = record_artifact(self.base / 'receipts', receipt)
        original_receipt = location.read_bytes()
        before = self.artifact.read_bytes()
        responses = self.publication_responses(receipt)
        with patch.object(github_metadata, '_run_owned', side_effect=self.worker(responses)) as worker:
            if artifact_descriptor_available():
                result = mark_publication(self.base / 'receipts', '2.3.1', published=True, artifact=self.artifact)
                self.assertEqual(result['publication_status'], 'published')
                readback = result['details']['readback']
            else:
                # The provider contract is still exercised on Windows, but an
                # unavailable artifact descriptor must never publish a receipt.
                readback = self.observe_publication(receipt)
                worker.reset_mock()
                with self.assertRaises(ReleaseStateError):
                    mark_publication(self.base / 'receipts', '2.3.1', published=True, artifact=self.artifact)
                worker.assert_not_called()
                self.assertEqual(location.read_bytes(), original_receipt)
        self.assertEqual(readback['asset_id'], 77)
        self.assertEqual(readback['source_commit'], COMMIT)
        self.assertEqual(self.artifact.read_bytes(), before)

    def observe_publication(self, receipt):
        return observe_release(receipt.version, source_commit=receipt.source_commit,
                               source_tree=receipt.source_tree, artifact_name=receipt.artifact_name,
                               artifact_sha256=receipt.artifact_sha256, artifact_size=self.artifact.stat().st_size)

    def publication_attempt(self, receipt):
        if artifact_descriptor_available():
            return mark_publication(self.base / 'receipts', receipt.version, published=True, artifact=self.artifact)
        return self.observe_publication(receipt)

    def test_missing_nofollow_never_publishes_or_calls_provider(self):
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        location = record_artifact(self.base / 'receipts', receipt)
        before = location.read_bytes()
        nofollow = getattr(os, 'O_NOFOLLOW', None)
        had_nofollow = hasattr(os, 'O_NOFOLLOW')
        try:
            if had_nofollow:
                del os.O_NOFOLLOW
            with patch.object(github_metadata, '_run_owned') as worker:
                with self.assertRaises(ReleaseStateError):
                    mark_publication(self.base / 'receipts', receipt.version, published=True, artifact=self.artifact)
                worker.assert_not_called()
        finally:
            if had_nofollow:
                os.O_NOFOLLOW = nofollow
        self.assertEqual(location.read_bytes(), before)

    def publication_responses(self, receipt):
        asset = {'id': 77, 'name': self.artifact.name, 'state': 'uploaded',
                 'digest': 'sha256:' + receipt.artifact_sha256, 'size': self.artifact.stat().st_size}
        return {
            '/git/ref/tags/v2.3.1': {'ref': 'refs/tags/v2.3.1', 'object': {'type': 'tag', 'sha': 'a' * 40}},
            '/git/tags/' + 'a' * 40: {'sha': 'a' * 40, 'tag': 'v2.3.1',
                                    'object': {'type': 'commit', 'sha': COMMIT}},
            '/git/commits/' + COMMIT: {'sha': COMMIT, 'tree': {'sha': TREE}},
            '/releases/tags/v2.3.1': {'id': 88, 'tag_name': 'v2.3.1', 'draft': False, 'prerelease': False,
                                    'assets': [asset]},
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

    def test_boolean_only_and_changed_artifact_never_claim_publication(self):
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        location = record_artifact(self.base / 'receipts', receipt)
        before = location.read_bytes()
        with patch.object(github_metadata, '_run_owned') as worker:
            with self.assertRaises(ReleaseStateError):
                mark_publication(self.base / 'receipts', '2.3.1', published=True)
            self.artifact.write_bytes(b'changed')
            with self.assertRaises(ReleaseStateError):
                mark_publication(self.base / 'receipts', '2.3.1', published=True, artifact=self.artifact)
            worker.assert_not_called()
        self.assertEqual(location.read_bytes(), before)

    def test_published_receipt_cannot_be_forged_and_readback_must_remain_current(self):
        from dataclasses import replace

        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        location = record_artifact(self.base / 'receipts', receipt)
        before = location.read_bytes()
        with self.assertRaises(ReleaseStateError):
            record_artifact(self.base / 'receipts', replace(receipt, publication_status='published'))
        responses = self.publication_responses(receipt)
        worker = self.worker(responses)
        calls = 0

        def moved(payload, deadline):
            nonlocal calls
            url, _, _ = github_metadata._decode_request(payload)
            if url.endswith('/git/ref/tags/v2.3.1'):
                calls += 1
                if calls == 2:
                    responses['/git/ref/tags/v2.3.1']['object']['sha'] = 'b' * 40
            return worker(payload, deadline)

        with patch.object(github_metadata, '_run_owned', side_effect=moved):
            with self.assertRaises(ReleaseStateError):
                self.publication_attempt(receipt)
        self.assertEqual(calls, 2)
        self.assertEqual(location.read_bytes(), before)

    def test_unknown_draft_collision_and_missing_asset_digest_never_claim_publication(self):
        receipt = artifact_receipt(self.decision, self.artifact, built_from_tree=TREE, toolchain={})
        location = record_artifact(self.base / 'receipts', receipt)
        before = location.read_bytes()
        tag, release, asset = '/git/ref/tags/v2.3.1', '/releases/tags/v2.3.1', '/releases/assets/77'
        for endpoint, update in (
            (tag, {'object': {'type': 'commit', 'sha': 'b' * 40}}),
            ('/git/commits/' + COMMIT, {'tree': {'sha': 'b' * 40}}),
            (release, {'draft': True}), (release, {'id': True}),
            (asset, {'digest': None}), (asset, {'digest': 'sha256:' + 'b' * 64}),
            (asset, {'name': 'other.zip'}), (asset, {'state': 'starter'}),
        ):
            responses = self.publication_responses(receipt)
            responses[endpoint].update(update)
            with self.subTest(endpoint=endpoint, update=update), patch.object(
                    github_metadata, '_run_owned', side_effect=self.worker(responses)):
                with self.assertRaises(ReleaseStateError):
                    self.publication_attempt(receipt)
            self.assertEqual(location.read_bytes(), before)
        with patch.object(github_metadata, '_run_owned', return_value=b'unavailable'):
            with self.assertRaises(ReleaseStateError):
                self.publication_attempt(receipt)
        self.assertEqual(location.read_bytes(), before)

    def test_disallowed_decision_builds_no_receipt(self) -> None:
        state = parse_release_state(fixture())
        denied = decide_release(state, source_commit=COMMIT, source_tree=TREE, required_checks=REQUIRED, checks=[],
                                review=None, existing_tags={})
        with self.assertRaises(ReleaseStateError):
            artifact_receipt(denied, self.artifact, built_from_tree=TREE, toolchain={})


if __name__ == '__main__':
    unittest.main()
