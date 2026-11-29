"""Recovery control using the supported signed approval and a disposable bare Git repo."""
import unittest
from unittest.mock import patch

from adaptive_trust_ci.public_merge import reconcile
import test_public_merge_git as local_git


class PublicMergeRecoveryTests(unittest.TestCase):
    def test_lost_response_recovers_committed_receipt_without_another_write(self):
        fixture = local_git.GitTransactionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.lost_result = True
        with patch.object(fixture, "commit_once", wraps=fixture.commit_once) as writer:
            outcome = fixture.run_once()
            self.assertEqual(outcome.state, "unknown")
            self.assertIsNotNone(outcome.ticket)
            writer.assert_called_once_with(outcome.ticket)
            self.assertEqual(fixture.ref("refs/heads/main"), fixture.merged)
            receipt_ref = "refs/receipts/" + outcome.ticket.key
            receipt_oid = fixture.ref(receipt_ref)
            self.assertEqual(fixture.lookup(outcome.ticket.key).merge_oid, fixture.merged)

            for attempt in (1, 2):
                with self.subTest(attempt=attempt):
                    result = reconcile(fixture, outcome.ticket)
                    self.assertEqual((result.state, result.reason), ("already-merged", "durable-receipt"))
                    self.assertEqual(fixture.ref("refs/heads/main"), fixture.merged)
                    self.assertEqual(fixture.ref(receipt_ref), receipt_oid)
                    writer.assert_called_once_with(outcome.ticket)
