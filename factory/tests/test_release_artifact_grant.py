"""Read-only contract fixtures and actual Git ZIP; no approval creation."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import json
import unittest
from unittest.mock import patch

from getzilla import state
from getzilla.fsx import FileSnapshot
from getzilla.release_state import ReleaseArtifactReceipt
from scripts import getzilla_factory_release_artifact_grant as observer
from scripts.getzilla_factory_release_ci_policy import ReleaseCIPolicyError
from factory.tests.test_release_source_readback import ReleaseSourceReadbackTests as GitFixture


class ReleaseArtifactGrantTests(unittest.TestCase):
    def setUp(self):
        fixture = GitFixture(methodName="test_normal_merge_maps_distinct_commit_to_exact_reviewed_tree")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root, self.intent = fixture.root, fixture.intent
        self.artifact_root = self.root / ".git"
        self.receipt = self.artifact_root / f"release-{self.intent.version}.json"
        value = self.intent
        self.receipt.write_text(json.dumps(ReleaseArtifactReceipt(value.version, value.source_commit, value.source_tree,
                            value.artifact_name, value.artifact_sha256, {}).to_dict()))
        now = datetime.now(timezone.utc)
        # In-memory shape of Core reader output. No authorization is issued,
        # written to state, or passed to a dispatcher.
        self.route = dict(route_id="fixture-route", session_id="fixture-owner", authority_epoch=4,
                         logical_task_id="fixture-task")
        self.record = dict(schema_version=2, id="a"*16, authorization="delegated-local-grant", source="explicit-user-consent",
                           scope="production", actions=["git-push-tag"], resources=[value.tag], repository="dimkox/getzilla",
                           route_id="fixture-route", owner_session_id="fixture-owner", logical_task_id="fixture-task",
                           authority_epoch=4, git_head=value.source_commit, change_id=None, grant_binding_digest="b"*64,
                           created_at=(now-timedelta(seconds=1)).isoformat(), expires_at=(now+timedelta(minutes=5)).isoformat())
        self.document = dict(schema_version=1, issuer_role="operator", repository="Dimkox/Getzilla", repository_id=1404516308,
                        scope="production", stage="tag", action="git-push-tag", resource=value.tag,
                        baseline_grant_id=self.record["id"], baseline_grant_sha256=state._grant_digest(self.record),
                        route_id="fixture-route", logical_task_id="fixture-task", authority_epoch=4, owner_session_id="fixture-owner",
                        version=value.version, tag=value.tag, source_commit=value.source_commit, source_tree=value.source_tree,
                        artifact_name=value.artifact_name, artifact_sha256=value.artifact_sha256, artifact_size=value.artifact_size,
                        receipt_sha256=hashlib.sha256(self.receipt.read_bytes()).hexdigest(),
                        issued_at=now.isoformat(), expires_at=self.record["expires_at"], revoked=False)

    def observe(self, document=None, *, unavailable=False, stage="tag", rows=None, matches=True, session="fixture-owner"):
        raw = json.dumps(self.document if document is None else document).encode()
        with ExitStack() as stack:
            reader = stack.enter_context(patch.object(observer, "_read_root_policy", return_value=raw,
                         side_effect=ReleaseCIPolicyError("unavailable") if unavailable else None))
            snapshot = FileSnapshot(b"fixture-reader-snapshot", 0o600, ())
            for method, result in (("get_active_route", self.route), ("require_route_owner", self.route),
                                   ("current_session", session), ("_grant_repository_identity", "dimkox/getzilla"),
                                   ("_active_change_id", None), ("_read_approvals", (snapshot, rows if rows is not None else [self.record])),
                                   ("_approval_matches", matches)):
                stack.enter_context(patch.object(state, method, return_value=result))
            stack.enter_context(patch.object(observer, "task_identity", return_value="fixture-task"))
            stack.enter_context(patch.object(observer, "gate_block_reason", return_value=None))
            result = observer.observe_artifact_grant(self.root, self.artifact_root, self.intent, stage)
        self.assertTrue(all(call.args == (observer._GRANT_PATH,) for call in reader.call_args_list))
        return result

    def test_exact_contract_bound_to_named_core_reader_and_actual_git_zip(self):
        facts = self.observe()
        self.assertEqual((facts.baseline_grant_id, facts.intent.artifact_sha256, facts.receipt_sha256),
                         (self.record["id"], self.intent.artifact_sha256, self.document["receipt_sha256"]))
        self.assertFalse(hasattr(facts, "authority"))
        self.assertFalse(state.approvals_path(self.root).exists())
        self.assertIsNone(self.observe(stage="release"))
        self.assertIsNone(self.observe(unavailable=True))

    def test_exact_record_digest_owner_epoch_receipt_and_revocation(self):
        for variant in (dict(revoked=True), dict(issuer_role="writer"), dict(repository_id=7),
                        dict(artifact_sha256="f"*64), dict(artifact_size=self.intent.artifact_size+1),
                        dict(receipt_sha256="f"*64), dict(authority_epoch=5), dict(owner_session_id="other"),
                        dict(baseline_grant_sha256="f"*64), dict(baseline_grant_id="e"*16),
                        dict(expires_at="2000-01-01T00:00:00+00:00"), dict(unknown=True)):
            with self.subTest(variant=variant):
                self.assertIsNone(self.observe({**self.document, **variant}))
        self.assertIsNone(self.observe(session="other-owner"))
        self.assertIsNone(self.observe(matches=False))
        self.assertIsNone(self.observe(rows=[]))
        self.assertIsNone(self.observe(rows=[{**self.record, "id": "b"*16}]))
        self.assertIsNone(self.observe(rows=[{**self.record, "expires_at": self.record["created_at"]}]))
        self.receipt.write_bytes(self.receipt.read_bytes()+b"\n")
        self.assertIsNone(self.observe())
