"""Read-only qualification: actual Git ZIP and independently separated read ports."""

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from getzilla.release_state import ReleaseArtifactReceipt
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseTagObservation
from scripts import getzilla_factory_release_qualification as qualification
from scripts.getzilla_factory_release_ci_policy import _parse_policy
from scripts.getzilla_factory_release_ci_readback import JobObservation, ReleaseCIFacts, WorkflowObservation
from scripts.getzilla_factory_release_readback import ReleaseMergeSource
from scripts.getzilla_factory_release_review import ReleaseReviewFacts, ReviewComment
from factory.tests.test_release_ci_policy import selection
from factory.tests.test_release_source_readback import ReleaseSourceReadbackTests as GitFixture


class ReleaseQualificationTests(unittest.TestCase):
    def setUp(self):
        fixture = GitFixture(methodName="test_normal_merge_maps_distinct_commit_to_exact_reviewed_tree")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.git = fixture.git
        self.root, self.intent = fixture.root, fixture.intent
        self.artifact_root = self.root / ".git"
        self.artifact = self.artifact_root / self.intent.artifact_name
        self.receipt = self.artifact_root / f"release-{self.intent.version}.json"
        self.write_receipt()
        self.policy = _parse_policy(json.dumps(selection()).encode())
        source = self.source = ReleaseMergeSource("Dimkox/Getzilla", 17, fixture.merge, fixture.tree,
                                fixture.head, fixture.tree, fixture.base)
        workflows = tuple(WorkflowObservation(pin.workflow_id, pin.workflow_blob_sha, 7, 1, 8,
                           pin.producer_app_id, tuple(JobObservation(index, index+10, job, context)
                           for index, (job, context) in enumerate(pin.required, 1))) for pin in self.policy.required)
        self.ci = ReleaseCIFacts(source, self.policy.digest, workflows)
        self.review = ReleaseReviewFacts(source, self.policy.digest, self.policy.reviewer_app_id,
                          self.policy.reviewer_bot_id, ReviewComment(23, datetime.now(timezone.utc), "a"*64), ())
        self.tag = ReleaseTagObservation(source.repository, self.intent.tag, "b"*40, source.source_commit, source.source_tree)

    def write_receipt(self):
        value = self.intent
        receipt = ReleaseArtifactReceipt(value.version, value.source_commit, value.source_tree,
                            value.artifact_name, value.artifact_sha256, {})
        self.receipt.write_text(json.dumps(receipt.to_dict()))

    def qualify(self, *, ci=None, review=None, tag=True):
        with patch.object(qualification, "load_release_ci_policy", return_value=self.policy), patch.object(
                qualification, "observe_source_ci", return_value=self.ci if ci is None else ci), patch.object(
                qualification, "observe_release_review", return_value=self.review if review is None else review), patch.object(
                qualification, "observe_current_main_merge", return_value=self.source), patch.object(
                qualification, "observe_exact_tag", return_value=self.tag if tag is True else tag):
            # Credential is not called by these separately tested observer mocks.
            return qualification.qualify_release(self.root, self.artifact_root, self.intent, 17,
                                                   credential_provider=lambda: self.fail("unexpected credentials"))

    def test_exact_git_zip_decision_has_no_dispatch_authority(self):
        result = self.qualify()
        self.assertTrue(result.decision.allowed)
        self.assertEqual(result.artifact_sha256, self.intent.artifact_sha256)
        self.assertFalse(hasattr(result, "authority"))

    def test_unknown_tag_and_conflicting_review_fail_closed(self):
        with self.assertRaisesRegex(ReleaseDispatchError, "release_tag_state_unknown"):
            self.qualify(tag=None)
        with self.assertRaisesRegex(ReleaseDispatchError, "release_qualification_evidence_unavailable"):
            self.qualify(review=replace(self.review, policy_digest="f"*64))
        with self.assertRaisesRegex(ReleaseDispatchError, "release_qualification_evidence_conflict"):
            self.qualify(ci=replace(self.ci, workflows=()))

    def test_matching_receipt_cannot_lie_about_artifact_contents(self):
        with zipfile.ZipFile(self.artifact, "a") as archive:
            archive.writestr("foreign.txt", b"not from source")
        data = self.artifact.read_bytes()
        self.intent = replace(self.intent, artifact_sha256=hashlib.sha256(data).hexdigest(), artifact_size=len(data))
        self.write_receipt()
        with self.assertRaisesRegex(ReleaseDispatchError, "release_artifact_conflict"):
            self.qualify()

    def test_existing_version_collision_refuses_before_receipt_and_observers(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            # Current production RELEASE_STATE is not changed. Create an
            # isolated commit carrying its real old version/commit collision.
            source = Path(__file__).resolve().parents[2]
            self.git("checkout", "-qb", "existing-version")
            (self.root / "VERSION").write_bytes((source / "VERSION").read_bytes())
            (self.root / "RELEASE_STATE.json").write_bytes((source / "RELEASE_STATE.json").read_bytes())
            self.git("commit", "-qam", "already published version")
            version = (self.root / "VERSION").read_text().strip()
            self.intent = replace(self.intent, version=version, artifact_name=f"getzilla-v{version}.zip",
                              source_commit=self.git("rev-parse", "HEAD"), source_tree=self.git("rev-parse", "HEAD^{tree}"))
            with patch.object(qualification, "observe_source_ci") as observer, self.assertRaisesRegex(
                    ReleaseDispatchError, "VERSION_ALREADY_PUBLISHED_FROM_OTHER_SOURCE"):
                qualification.qualify_release(self.root, root, self.intent, 17, credential_provider=lambda: None)
            observer.assert_not_called()
