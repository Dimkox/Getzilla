"""Guarded host identity matching and real negative reservation, no issued grants."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import os
import unittest
from unittest.mock import patch

from getzilla_factory.release_dispatch import ReleaseDispatchError
from scripts import getzilla_factory_release_guarded_host as host
from scripts.getzilla_factory_release_artifact_grant import ArtifactGrantObservation
from factory.tests.test_release_qualification import ReleaseQualificationTests as ZipFixture


def observations(fixture):
    intent = fixture.intent
    absent = fixture.qualify(tag=None, absence=fixture.absence)
    grant = ArtifactGrantObservation("tag", "git-push-tag", intent.tag, "a"*16, "b"*64,
                    "fixture-route", "fixture-task", 3, "fixture-owner", intent, absent.receipt_sha256,
                    "c"*64, datetime.now(timezone.utc)+timedelta(minutes=1))
    return absent, grant


class ReleaseGuardedHostTests(unittest.TestCase):
    def test_pure_typed_match_has_no_dispatch_side_effect(self):
        fixture = ZipFixture(methodName="test_fresh_exact_zip_and_absence_are_source_decision_not_dispatch_authority")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        absence, grant = observations(fixture)
        self.assertTrue(host._matches_qualification(fixture.intent, "tag", grant, absence))
        known = fixture.qualify()
        self.assertFalse(host._matches_qualification(fixture.intent, "tag", grant, known))
        release = replace(grant, stage="release", action="github-release", resource=f"dimkox/getzilla@{fixture.intent.tag}")
        self.assertTrue(host._matches_qualification(fixture.intent, "release", release, known))
        self.assertFalse(host._matches_qualification(fixture.intent, "release", release, absence))
        for bad in (None, True, replace(grant, receipt_sha256="f"*64), replace(grant, expires_at=datetime.now(timezone.utc))):
            self.assertFalse(host._matches_qualification(fixture.intent, "tag", bad, absence))
        self.assertFalse(host._matches_qualification(fixture.intent, "tag", grant, replace(absence, artifact_size=1)))


@unittest.skipUnless(os.getenv("FACTORY_TEST_DATABASE_URL"), "requires disposable Factory PostgreSQL")
class ReleaseGuardedHostPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_execution_persistence_postgres import ExecutionPersistencePostgresTests
        cls.fixture = ExecutionPersistencePostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def test_disabled_missing_expired_mismatched_unknown_observations_never_reserve(self):
        from factory.tests.test_release_dispatch import ACTOR
        fixture = ZipFixture(methodName="test_fresh_exact_zip_and_absence_are_source_decision_not_dispatch_authority")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        qualified, grant = observations(fixture)
        store = self.fixture.runtime_store()
        def credential():
            self.fail("No actual credential or provider call is permitted in contract tests")
        for enabled, operator, qualification in ((False, grant, qualified), (True, None, qualified),
              (True, replace(grant, expires_at=datetime.now(timezone.utc)), qualified),
              (True, replace(grant, intent=replace(fixture.intent, artifact_sha256="f"*64)), qualified),
              (True, grant, None), (True, grant, replace(qualified, receipt_sha256="f"*64))):
            with self.subTest(enabled=enabled, operator=operator is not None, qualification=qualification is not None):
                journal = host.build_guarded_release_journal(store, ACTOR, root=fixture.root, artifact_root=fixture.artifact_root,
                            pr_number=17, credential_provider=credential, enabled=enabled)
                with patch.object(host, "observe_artifact_grant", return_value=operator) as observed, patch.object(
                        host, "qualify_release", return_value=qualification) as qualify, self.assertRaisesRegex(
                            ReleaseDispatchError, "release_authority_refused"):
                    journal.reserve(fixture.intent, "tag")
                if not enabled:
                    observed.assert_not_called()
                    qualify.assert_not_called()
                if operator is None:
                    qualify.assert_not_called()
        with store._transaction() as cursor:
            cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                           (fixture.intent.key("tag"),))
            self.assertEqual(cursor.fetchone()[0], 0)
