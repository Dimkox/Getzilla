"""T01 public merge contract exercised against a disposable bare Git repository."""
import base64
from dataclasses import replace
from datetime import timedelta
import unittest

from adaptive_trust_ci.public_merge import SignedReview, reconcile, review_bytes
import test_public_merge_git as local_git


class PublicRoutineDelegationTests(unittest.TestCase):
    def setUp(self):
        fixture = local_git.GitTransactionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        # A synthetic operator signs a distinct machine delegation. Keep the real
        # owner-decision V1 domain separate from this proposed V2 contract.
        payload = {
            "kind": "getzilla-standing-delegation-v2",
            "policy_id": "local-routine-merge",
            "revision": 1,
            "principal": "fixture-controller",
            "action": "pull-request-merge",
            "target": fixture.review.payload["target"],
            "evidence_id": fixture.proof,
            "merge_oid": fixture.merged,
            "target_generation": 1,
            "issued_at": fixture.start.isoformat(),
            "expires_at": (fixture.start + timedelta(minutes=1)).isoformat(),
        }
        signature = fixture.private.sign(review_bytes(payload))
        delegation = SignedReview(payload, base64.b64encode(signature).decode("ascii"))
        # The operator's parent travels separately from per-change human reviews.
        snapshot = fixture.snapshot
        def authority_view(selector):
            current = replace(snapshot(selector), reviews=())
            return DelegatedSnapshot(current, delegation)
        fixture.snapshot = authority_view
        fixture.lost_result = True
        outcome = fixture.run_once()
        recovery = reconcile(fixture, outcome.ticket).state if outcome.ticket else None
        receipts = fixture.git("for-each-ref", "refs/receipts").stdout.splitlines()
        self.observation = (outcome.state, recovery, fixture.ref("refs/heads/main"), len(receipts))
        self.expected = ("unknown", "already-merged", fixture.merged, 1)

    @unittest.expectedFailure
    def test_delegated_merge_reconciles_one_effect_after_lost_response(self):
        self.assertEqual(self.observation, self.expected)


class DelegatedSnapshot:
    """An operator snapshot with a proposed V2 parent and no human decision."""

    def __init__(self, current, delegation):
        self.current = current
        self.standing_delegation = delegation

    def __getattr__(self, field):
        return getattr(self.current, field)
