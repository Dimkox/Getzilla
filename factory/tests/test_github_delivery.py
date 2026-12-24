"""T09 first slice: exact PR creation and readback after an unknown effect."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from factory.tests import test_postgres_integration as pg

from getzilla_factory.github_delivery import (
    DeliveryError, DeliverySubject, GitHubDelivery, ProposalObservation, PublicationSnapshot, VerifiedDeliveryAuthority,
)


def subject():
    return DeliverySubject("Dimkox/Getzilla", "task-01", "run-01", 2, "1" * 64,
        "2" * 64, "3" * 64, "a" * 40, "b" * 40, "main")


class MemoryJournal:
    def __init__(self):
        self.prepared = {}
        self.observed = {}

    def prepare(self, key, request):
        if key in self.prepared:
            assert self.prepared[key] == request
            return False
        self.prepared[key] = request
        return True

    def complete(self, key, request, observation):
        assert self.prepared[key] == request
        self.observed[key] = observation


class FakeTransport:
    def __init__(self, value):
        self.sub = value
        self.snapshot = PublicationSnapshot(value.repository_id, value.base_ref, value.base_sha,
            value.head_ref, value.head_sha, ())
        self.created = 0

    def observe(self, _subject):
        return self.snapshot

    @staticmethod
    def proposal(value, operation_key):
        return ProposalObservation(42, value.repository_id, value.base_ref, value.base_sha,
            value.head_ref, value.head_sha, operation_key, "OPEN", True)

    def create_draft(self, value, operation_key):
        self.created += 1
        self.snapshot = replace(self.snapshot, proposals=(self.proposal(value, operation_key),))
        raise TimeoutError("response lost after remote creation")


class GitHubDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.subject = subject()
        self.journal = MemoryJournal()
        self.transport = FakeTransport(self.subject)
        self.authority = Mock(return_value=True)
        self.delivery = GitHubDelivery(self.journal, self.transport)

    def test_unknown_pr_create_observes_existing_pr(self):
        first = self.delivery.advance(self.subject, authority=self.authority)
        self.assertEqual((first.state, first.proposal_number), ("proposal_observed", 42))
        restarted = GitHubDelivery(self.journal, self.transport)
        second = restarted.advance(self.subject, authority=self.authority)
        self.assertEqual(first, second)
        self.assertEqual(self.transport.created, 1)
        self.assertEqual(len(self.journal.observed), 1)

    def test_unknown_missing_readback_does_not_create_twice(self):
        self.transport.create_draft = Mock(side_effect=TimeoutError("unknown"))
        first = self.delivery.advance(self.subject, authority=self.authority)
        self.assertEqual(first.state, "unknown")
        restarted = GitHubDelivery(self.journal, self.transport)
        self.assertEqual(restarted.advance(self.subject, authority=self.authority).state, "unknown")
        self.transport.create_draft.assert_called_once()

    def test_changed_base_revalidates_candidate(self):
        self.transport.snapshot = replace(self.transport.snapshot, base_sha="c" * 40)
        result = self.delivery.advance(self.subject, authority=self.authority)
        self.assertEqual(result.state, "revalidate")
        self.assertFalse(self.journal.prepared)
        self.assertEqual(self.transport.created, 0)

    def test_unrelated_or_stale_proposal_is_not_accepted(self):
        existing = self.transport.proposal(self.subject, "f" * 64)
        self.transport.snapshot = replace(self.transport.snapshot, proposals=(existing,))
        result = self.delivery.advance(self.subject, authority=self.authority)
        self.assertEqual(result.state, "conflict")
        self.assertEqual(self.transport.created, 0)

    def test_authority_refusal_never_writes(self):
        self.authority.side_effect = DeliveryError("scope")
        with self.assertRaisesRegex(DeliveryError, "scope"):
            self.delivery.advance(self.subject, authority=self.authority)
        self.assertFalse(self.journal.prepared)
        self.assertEqual(self.transport.created, 0)


    def test_reconcile_missing_proposal_does_not_reserve_or_create(self):
        result = self.delivery.reconcile(self.subject, authority=self.authority)
        self.assertEqual(result.state, "unknown")
        self.assertFalse(self.journal.prepared)
        self.assertEqual(self.transport.created, 0)

    def test_base_changes_during_reservation(self):
        original = self.journal.prepare

        def reserve(key, request):
            value = original(key, request)
            self.transport.snapshot = replace(self.transport.snapshot, base_sha="c" * 40)
            return value

        self.journal.prepare = reserve
        self.assertEqual(self.delivery.advance(self.subject, authority=self.authority).state, "revalidate")
        self.assertEqual(self.transport.created, 0)


class VerifiedDeliverySubjectTests(unittest.TestCase):
    def test_exact_persisted_pass_required_and_grant_bound(self):
        from factory.tests.test_verification_runner import runner_fixture
        from getzilla_factory.verification_runner import VerificationCheckV1, VerificationRunner

        f = runner_fixture()
        runner = VerificationRunner(f.service, verifier=f.verifier, validator_actor=f.validator_actor,
            adjudicator_actor=f.adjudicator_actor, check_provider=lambda subject: tuple(
                VerificationCheckV1(item, "proven", evidence_refs=("check:independent",))
                for item in subject.requirements))
        verdict = runner.verify(f.result, f.specification, actor=f.coordinator_actor)
        self.assertEqual(verdict.decision, "pass")
        f.service.get_semantic_verdict = Mock(return_value={
            "verdict": verdict.to_dict(), "verdict_digest": verdict.digest})
        value = DeliverySubject.from_verified(f.service, f.result, verdict.subject_digest,
            base_ref="main", actor=f.coordinator_actor)
        external = Mock(return_value=True)
        authority = VerifiedDeliveryAuthority(f.service, f.result, f.coordinator_actor, external)
        self.assertTrue(authority(value, value.operation_key))
        external.assert_called_once_with(value, value.operation_key)
        with self.assertRaisesRegex(DeliveryError, "delivery_subject_stale"):
            authority(replace(value, head_sha="f" * 40), value.operation_key)
        with self.assertRaisesRegex(DeliveryError, "delivery_verified_candidate_required"):
            repair = replace(verdict, decision="repair")
            f.service.get_semantic_verdict.return_value = {
                "verdict": repair.to_dict(), "verdict_digest": repair.digest}
            authority(value, value.operation_key)
        external.assert_called_once()
        f.service.get_semantic_verdict.return_value = {"verdict": verdict.to_dict(), "verdict_digest": verdict.digest}
        self.assertTrue(authority(value, value.branch_operation_key))
        self.assertEqual(external.call_args.args, (value, value.branch_operation_key))


@unittest.skipUnless(pg.DATABASE_URL, "requires disposable PostgreSQL")
class PostgresDeliveryJournalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg.PostgresFactoryTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        pg.PostgresFactoryTests.tearDownClass()

    def test_concurrent_reservations_and_restarted_readback(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from getzilla_factory.github_delivery import PostgresDeliveryJournal
        from getzilla_factory.models import Actor
        from getzilla_factory.store import StoreError
        import uuid

        value = replace(subject(), task_id=str(uuid.uuid4()), run_id=str(uuid.uuid4()))
        actor = Actor("delivery-test", "operator", frozenset({"semantic:read"}),
            frozenset({value.repository_id}))
        key, request = value.operation_key, value.request()
        barrier = Barrier(2)

        def reserve():
            journal = PostgresDeliveryJournal(pg.PostgresFactoryTests.runtime_store(), actor)
            barrier.wait(timeout=5)
            return journal.prepare(key, request)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: reserve(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        journal = PostgresDeliveryJournal(pg.PostgresFactoryTests.runtime_store(), actor)
        pr = FakeTransport.proposal(value, key)
        journal.complete(key, request, pr)
        journal.complete(key, request, pr)
        with self.assertRaises(DeliveryError):
            journal.complete(key, request, replace(pr, head_sha="c" * 40))
        with self.assertRaises(StoreError):
            journal.complete(key, request, replace(pr, number=43))
        with pg.PostgresFactoryTests.runtime_store()._transaction() as cursor:
            cursor.execute("SELECT action, result FROM factory.command_results WHERE correlation_id=%s ORDER BY action", (key,))
            rows = cursor.fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual({action for action, _ in rows},
            {"github.delivery.prepare/v1", "github.delivery.observed/v1"})


    def test_branch_and_proposal_have_distinct_immutable_effects(self):
        from getzilla_factory.github_delivery import BranchObservation, PostgresDeliveryJournal
        from getzilla_factory.models import Actor
        import uuid

        value = replace(subject(), task_id=str(uuid.uuid4()), run_id=str(uuid.uuid4()))
        actor = Actor("delivery-test", "operator", frozenset({"semantic:read"}),
            frozenset({value.repository_id}))
        journal = PostgresDeliveryJournal(pg.PostgresFactoryTests.runtime_store(), actor)
        branch_key, branch_request = value.branch_operation_key, value.branch_request()
        self.assertNotEqual(branch_key, value.operation_key)
        self.assertTrue(journal.prepare(branch_key, branch_request))
        ref = BranchObservation(value.repository_id, value.base_ref, value.base_sha, value.head_ref, value.head_sha)
        journal.complete(branch_key, branch_request, ref)
        journal.complete(branch_key, branch_request, ref)
        self.assertFalse(journal.prepare(branch_key, branch_request))
        with self.assertRaises(DeliveryError):
            journal.complete(branch_key, branch_request, replace(ref, head_sha="c" * 40))
        self.assertTrue(journal.prepare(value.operation_key, value.request()))
        journal.complete(value.operation_key, value.request(), FakeTransport.proposal(value, value.operation_key))
        with pg.PostgresFactoryTests.runtime_store()._transaction() as cursor:
            cursor.execute("SELECT correlation_id, result->>'state' FROM factory.command_results WHERE correlation_id IN (%s,%s)", (branch_key, value.operation_key))
            rows = set(cursor.fetchall())
        self.assertEqual(rows, {(branch_key, "prepared"), (branch_key, "branch_observed"),
            (value.operation_key, "prepared"), (value.operation_key, "proposal_observed")})
