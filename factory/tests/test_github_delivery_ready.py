"""T09 draft promotion must be exact and reconcile uncertain writes."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from factory.tests.test_github_delivery import MemoryJournal, FakeTransport, subject
from getzilla_factory.github_delivery import DeliveryError, GitHubDelivery


class ReadyJournal(MemoryJournal):
    def require_proposal(self, value, number):
        expected = FakeTransport.proposal(value, value.operation_key)
        if expected.number != number or self.observed.get(value.operation_key) != expected:
            raise DeliveryError('delivery_draft_unverified')
        return True


class ReadyTransport(FakeTransport):
    def __init__(self, value):
        super().__init__(value)
        self.promoted = 0

    def observe_ready(self, value, number):
        return self.observe(value)

    def mark_ready(self, value, number, operation_key):
        self.promoted += 1
        self.snapshot = replace(self.snapshot, proposals=(replace(self.snapshot.proposals[0], draft=False),))
        raise TimeoutError('response lost after ready mutation')


class ReadyTests(unittest.TestCase):
    def setUp(self):
        self.value = subject()
        self.journal = ReadyJournal()
        self.transport = ReadyTransport(self.value)
        self.authority = Mock(return_value=True)
        self.delivery = GitHubDelivery(self.journal, self.transport)

    def test_unknown_promotion_observes_ready_without_duplicate(self):
        self.assertEqual(self.delivery.advance(self.value, authority=self.authority).state, 'proposal_observed')
        first = self.delivery.promote(self.value, 42, authority=self.authority)
        self.assertEqual((first.state, first.proposal_number), ('ready_observed', 42))
        self.assertEqual(first, self.delivery.promote(self.value, 42, authority=self.authority))
        self.assertEqual(self.transport.promoted, 1)

    def test_missing_durable_draft_and_changed_base_cannot_promote(self):
        with self.assertRaisesRegex(DeliveryError, 'delivery_draft_unverified'):
            self.delivery.promote(self.value, 42, authority=self.authority)
        self.delivery.advance(self.value, authority=self.authority)
        self.transport.snapshot = replace(self.transport.snapshot, base_sha='c' * 40)
        self.assertEqual(self.delivery.promote(self.value, 42, authority=self.authority).state, 'revalidate')
        self.assertEqual(self.transport.promoted, 0)

    def test_unknown_effect_never_repeats_and_reconcile_never_reserves(self):
        self.delivery.advance(self.value, authority=self.authority)
        self.transport.mark_ready = Mock(side_effect=TimeoutError('unknown'))
        self.assertEqual(self.delivery.reconcile_ready(self.value, 42, authority=self.authority).state, 'unknown')
        self.assertEqual(len(self.journal.prepared), 1)
        self.assertEqual(self.delivery.promote(self.value, 42, authority=self.authority).state, 'unknown')
        self.assertEqual(self.delivery.promote(self.value, 42, authority=self.authority).state, 'unknown')
        self.transport.mark_ready.assert_called_once()


class ReadyTransportTests(unittest.TestCase):
    def setUp(self):
        from factory.tests.test_github_delivery_transport import GhTransportTests
        fixture = GhTransportTests('test_exact_draft_post_and_marker_only')
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.value, self.runner, self.transport = fixture.value, fixture.runner, fixture.transport
        self.row = dict(number=42, state='open', draft=True, node_id='PR_kwDO_example',
            body='<!-- getzilla-delivery:'+self.value.operation_key+' -->', maintainer_can_modify=False,
            head=dict(ref=self.value.head_ref, sha=self.value.head_sha, repo={'full_name': self.value.repository_id}),
            base=dict(ref=self.value.base_ref, sha=self.value.base_sha, repo={'full_name': self.value.repository_id}))
        self.runner.proposals = [self.row]
        self.runner.details = {42: self.row}

    def test_exact_ready_mutation_uses_provider_node_and_readback(self):
        self.assertTrue(self.transport.observe_ready(self.value, 42).proposals[0].draft)
        original = self.runner.run
        def run(**kwargs):
            result = original(**kwargs)
            if 'POST' in kwargs['argv'] and 'graphql' in kwargs['argv']:
                self.row['draft'] = False
            return result
        self.runner.run = run
        self.transport.mark_ready(self.value, 42, self.value.ready_operation_key(42))
        self.assertEqual(self.runner.post_count, 1)
        self.assertEqual(self.runner.posted['variables'], {'id': 'PR_kwDO_example'})
        self.assertFalse(self.transport.observe_ready(self.value, 42).proposals[0].draft)

    def test_ready_refuses_editable_or_foreign_duplicate_or_wrong_key(self):
        for change in ({'maintainer_can_modify': True}, {'node_id': 'bad node'},
                       {'base': dict(ref=self.value.base_ref, sha=self.value.base_sha,
                                     repo={'full_name': 'other/repository'})}):
            original = dict(self.row)
            self.row.update(change)
            with self.assertRaises(DeliveryError):
                self.transport.mark_ready(self.value, 42, self.value.ready_operation_key(42))
            self.row.clear()
            self.row.update(original)
        with self.assertRaises(DeliveryError):
            self.transport.mark_ready(self.value, 42, 'f' * 64)
        self.assertEqual(self.runner.post_count, 0)
