"""Private T01 admission contracts with an operator-owned policy and offline worker."""
from datetime import timedelta
import unittest

from _support import now, policy_data, sha
from adaptive_trust_ci.models import JobRequest
from adaptive_trust_ci.policy import Policy
from adaptive_trust_ci.store import MemoryStore
import test_runner as runner_fixture


class RoutineDelegationAdmissionTests(unittest.TestCase):
    def setUp(self):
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
            "principal": "fixture-reviewer",
            "scope": "routine-doc-review",
            "repository": "Dimkox/Getzilla",
            "pr_number": 9,
            "base_sha": sha("a"),
            "head_sha": sha("b"),
            "action": "review",
            "expires_at": (now() + timedelta(minutes=5)).isoformat(),
        }]
        fixture.policy = Policy.from_dict(raw)
        fixture.store = MemoryStore()
        request = JobRequest(repository="Dimkox/Getzilla", pr_number=9, base_sha=sha("a"),
                             head_sha=sha("b"), head_ref="feature/docs", base_ref="main")
        fixture.store.enqueue(request, fixture.policy.digest, fixture.policy.max_attempts, now=now())
        self.job = fixture.store.claim("worker-1", fixture.policy.lease_seconds, now=now())
        self.assertIsNotNone(self.job)
        path = "AGENTS.md" if self._testMethodName == "test_governance_requires_human_approval" else "docs/example.md"
        self.observed = self.observe(path)

    def observe(self, path):
        github = runner_fixture.FakeGitHub()
        runner, executor, _, _ = self.fixture.build_runner(changed_files=[path], github=github)
        outcome = runner.process(self.job, "worker-1")
        return outcome.status, bool(executor.calls), github.completed[-1][2]["conclusion"]

    def test_governance_requires_human_approval(self):
        self.assertEqual(self.observed, ("needs_approval", False, "action_required"))

    @unittest.expectedFailure
    def test_routine_review_runs_and_publishes_with_operator_delegation(self):
        self.assertEqual(self.observed, ("passed", True, "success"))
