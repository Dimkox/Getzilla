"""Private T01 admission contracts with an operator-owned policy and offline worker."""
from datetime import timedelta
import unittest
from unittest.mock import patch

from _support import now, policy_data, sha
from adaptive_trust_ci.models import JobRequest
from adaptive_trust_ci.policy import Policy, PolicyCatalog
from adaptive_trust_ci.signing import verify_attestation
from adaptive_trust_ci.store import MemoryStore
import test_runner as runner_fixture


class RoutineJobFixture:
    def prepare(self, path, *, parent="active", binding=None, overlapping_human=False):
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
        if binding:
            raw["standing_delegations"][0].update(binding)
        if parent == "ambiguous":
            raw["standing_delegations"].append({
                **raw["standing_delegations"][0], "policy_id": "another-parent",
            })
        if overlapping_human:
            raw["approval_rules"].append({"scope": "routine-doc-review", "globs": ["docs/**"]})
        fixture.policy = Policy.from_dict(raw)
        fixture.store = MemoryStore()
        request = JobRequest(repository="Dimkox/Getzilla", pr_number=9, base_sha=sha("a"),
                             head_sha=sha("b"), head_ref="feature/docs", base_ref="main")
        fixture.store.enqueue(request, fixture.policy.digest, fixture.policy.max_attempts, now=now())
        self.job = fixture.store.claim("worker-1", fixture.policy.lease_seconds, now=now())
        self.assertIsNotNone(self.job)

        github = runner_fixture.FakeGitHub()
        runner, executor, _, _ = self.fixture.build_runner(changed_files=[path], github=github)
        runner.operator_catalog = lambda: PolicyCatalog.from_dict(raw)
        return runner, executor, github

    def arrange(self, path, **kwargs):
        runner, executor, github = self.prepare(path, **kwargs)
        outcome = runner.process(self.job, "worker-1")
        return outcome.status, bool(executor.calls), github.completed[-1][2]["conclusion"]


class RoutineDelegationAdmissionTests(RoutineJobFixture, unittest.TestCase):
    def test_governance_requires_human_approval(self):
        self.assertEqual(self.arrange("AGENTS.md"), ("needs_approval", False, "action_required"))

    def test_same_routine_job_needs_current_parent(self):
        for parent in ("missing", "expired", "ambiguous"):
            with self.subTest(parent=parent):
                self.assertEqual(self.arrange("docs/example.md", parent=parent),
                                 ("needs_approval", False, "action_required"))

    def test_exact_parent_identity_and_human_overlap(self):
        for binding in ({"principal": "a" * 16}, {"pr_number": 10},
                        {"base_sha": sha("c")}, {"head_sha": sha("c")}, {"scope": "other"}):
            with self.subTest(binding=binding):
                self.assertEqual(self.arrange("docs/example.md", binding=binding),
                                 ("needs_approval", False, "action_required"))
        self.assertEqual(self.arrange("docs/example.md", overlapping_human=True),
                         ("needs_approval", False, "action_required"))

    def test_revocation_or_unavailable_source_stops_before_next_command(self):
        for error in (OSError("lost policy"), ValueError("revoked policy")):
            with self.subTest(error=type(error)):
                runner, executor, github = self.prepare("docs/example.md")
                current = runner.operator_catalog

                def check():
                    if executor.calls:
                        raise error
                    return current()

                runner.operator_catalog = check
                self.assertEqual(runner.process(self.job, "worker-1").status, "needs_approval")
                self.assertEqual(len(executor.calls), 1)
                self.assertEqual(github.completed[-1][2]["conclusion"], "action_required")
                self.assertIsNone(self.fixture.store.get_attestation(self.job.job_id))

    def test_replay_refuses_replaced_parent(self):
        runner, _, github = self.prepare("docs/example.md")
        previous = self.job
        with patch.object(github, "complete_check_run", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                runner.process(previous, "worker-1")
        store = self.fixture.store
        self.assertIsNotNone(store.get_attestation(previous.job_id))
        store.retry(previous.job_id, "worker-1", "fixture", now=now())
        self.job = store.claim("worker-1", 60, now=now() + timedelta(minutes=1))
        runner.operator_catalog = lambda: PolicyCatalog.from_dict(policy_data())
        self.assertEqual(runner.process(self.job, "worker-1").status, "needs_approval")
        self.assertEqual(github.completed[-1][2]["conclusion"], "action_required")

    def test_unbound_static_policy_cannot_grant_review(self):
        runner, executor, github = self.prepare("docs/example.md")
        runner.operator_catalog = None
        self.assertEqual(runner.process(self.job, "worker-1").status, "needs_approval")
        self.assertEqual(executor.calls, [])
        self.assertEqual(github.completed[-1][2]["conclusion"], "action_required")

    def test_policy_change_while_recording_prevents_success_publication(self):
        runner, _, github = self.prepare("docs/example.md")
        store = self.fixture.store
        record = store.record_attestation

        def persist(*args):
            record(*args)
            runner.operator_catalog = lambda: PolicyCatalog.from_dict(policy_data())

        with patch.object(store, "record_attestation", side_effect=persist):
            self.assertEqual(runner.process(self.job, "worker-1").status, "needs_approval")
        self.assertEqual(github.completed[-1][2]["conclusion"], "action_required")


class ActiveRoutineDelegationTests(RoutineJobFixture, unittest.TestCase):
    def setUp(self):
        self.observed = self.arrange("docs/example.md")

    def test_routine_review_runs_and_publishes_with_operator_delegation(self):
        self.assertEqual(self.observed, ("passed", True, "success"))
        signed = verify_attestation(self.fixture.store.get_attestation(self.job.job_id),
                                    self.fixture.signer.public_key_pem())
        self.assertEqual(signed.approved_scopes, ())
        grant, = self.fixture.store.get_job(self.job.job_id).result["operator_review_grants"]
        self.assertEqual((grant["scope"], grant["principal"], grant["policy_digest"]),
                         ("routine-doc-review", signed.key_id, signed.policy_digest))
