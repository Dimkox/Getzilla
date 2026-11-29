"""Private T01 admission contracts with an operator-owned policy and offline worker."""
from datetime import timedelta
import unittest

from _support import now, policy_data, sha
from adaptive_trust_ci.models import JobRequest
from adaptive_trust_ci.policy import Policy
from adaptive_trust_ci.store import MemoryStore
import test_runner as runner_fixture


class RoutineJobFixture:
    def arrange(self, path, *, parent="active"):
        fixture = runner_fixture.RunnerTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        self.fixture = fixture
        raw = policy_data(holdout_path=str(fixture.holdout), holdout_digest=fixture.holdout_digest)
        raw["approval_rules"].append({
            "scope": "routine-doc-review",
            "globs": ["docs/**"],
            "authority_source": "operator-standing-delegation-v2",
        })
        raw["standing_delegations"] = [{
            "policy_id": "fixture-doc-review",
            "revision": 1,
            "principal": fixture.signer.key_id,
            "scope": "routine-doc-review",
            "repository": "Dimkox/Getzilla",
            "pr_number": 9,
            "base_sha": sha("a"),
            "head_sha": sha("b"),
            "action": "review",
            "expires_at": (now() + timedelta(minutes=5)).isoformat(),
        }]
        if parent == "missing":
            raw["standing_delegations"] = []
        elif parent == "expired":
            raw["standing_delegations"][0]["expires_at"] = (now() - timedelta(seconds=1)).isoformat()
        fixture.policy = Policy.from_dict(raw)
        fixture.store = MemoryStore()
        request = JobRequest(repository="Dimkox/Getzilla", pr_number=9, base_sha=sha("a"),
                             head_sha=sha("b"), head_ref="feature/docs", base_ref="main")
        fixture.store.enqueue(request, fixture.policy.digest, fixture.policy.max_attempts, now=now())
        self.job = fixture.store.claim("worker-1", fixture.policy.lease_seconds, now=now())
        self.assertIsNotNone(self.job)

        github = runner_fixture.FakeGitHub()
        runner, executor, _, _ = self.fixture.build_runner(changed_files=[path], github=github)
        outcome = runner.process(self.job, "worker-1")
        return outcome.status, bool(executor.calls), github.completed[-1][2]["conclusion"]

class RoutineDelegationAdmissionTests(RoutineJobFixture, unittest.TestCase):
    def test_governance_requires_human_approval(self):
        self.assertEqual(self.arrange("AGENTS.md"), ("needs_approval", False, "action_required"))

    def test_same_routine_job_needs_current_parent(self):
        for parent in ("missing", "expired"):
            with self.subTest(parent=parent):
                self.assertEqual(self.arrange("docs/example.md", parent=parent),
                                 ("needs_approval", False, "action_required"))

class ActiveRoutineDelegationTests(RoutineJobFixture, unittest.TestCase):
    def setUp(self):
        self.observed = self.arrange("docs/example.md")

    @unittest.expectedFailure
    def test_routine_review_runs_and_publishes_with_operator_delegation(self):
        self.assertEqual(self.observed, ("passed", True, "success"))
