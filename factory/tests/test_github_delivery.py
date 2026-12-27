"""T09 first slice: exact PR creation and readback after an unknown effect."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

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
        self.transport.observe = Mock(wraps=self.transport.observe)
        first = self.delivery.advance(self.subject, authority=self.authority)
        self.assertEqual((first.state, first.proposal_number), ("proposal_observed", 42))
        self.assertEqual(self.transport.observe.call_count, 3)
        self.assertEqual(self.journal.observed[self.subject.operation_key],
                         self.transport.proposal(self.subject, self.subject.operation_key))
        restarted = GitHubDelivery(self.journal, self.transport)
        second = restarted.advance(self.subject, authority=self.authority)
        self.assertEqual(first, second)
        self.assertEqual(self.transport.created, 1)
        self.assertEqual(len(self.journal.observed), 1)

    def test_unknown_missing_readback_does_not_create_twice(self):
        self.transport.create_draft = Mock(side_effect=TimeoutError("unknown"))
        self.transport.observe = Mock(wraps=self.transport.observe)
        first = self.delivery.advance(self.subject, authority=self.authority)
        self.assertEqual(first.state, "unknown")
        self.assertEqual(self.transport.observe.call_count, 3)
        self.assertIn(self.subject.operation_key, self.journal.prepared)
        self.assertFalse(self.journal.observed)
        restarted = GitHubDelivery(self.journal, self.transport)
        self.assertEqual(restarted.advance(self.subject, authority=self.authority).state, "unknown")
        self.assertEqual(self.transport.observe.call_count, 4)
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
