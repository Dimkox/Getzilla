"""Approval-rule authority must reach the effective private policy identity."""
from copy import deepcopy
import unittest

from _support import now, policy_data, sha
from adaptive_trust_ci.models import JobRequest
from adaptive_trust_ci.policy import ApprovalRule, Policy, PolicyCatalog, PolicyError
from adaptive_trust_ci.store import MemoryStore
from test_policy import catalog_data


class PrivatePolicyIdentityTests(unittest.TestCase):
    def setUp(self):
        human = policy_data()
        routine = deepcopy(human)
        routine["approval_rules"][0]["authority_source"] = "operator-standing-delegation-v2"
        self.human_policy = Policy.from_dict(human)
        self.routine_policy = Policy.from_dict(routine)

    def test_machine_delegation_changes_effective_policy_identity(self):
        self.assertNotEqual(
            self.human_policy.digest,
            self.routine_policy.digest,
            "Private jobs must distinguish a machine-delegated rule from the historical human rule",
        )
        self.assertNotEqual(self.human_policy.check_name, self.routine_policy.check_name)
        self.assertEqual(
            self.routine_policy.approval_rules[0].to_dict()["authority_source"],
            "operator-standing-delegation-v2",
        )

    def test_explicit_human_authority_preserves_legacy_policy(self):
        data = policy_data()
        for rule in data["approval_rules"]:
            rule["authority_source"] = "human-signed-v1"
        explicit = Policy.from_dict(data)
        for policy in (self.human_policy, explicit):
            self.assertEqual(policy.digest, "198a4655a16ba7fb36cfe4729e110127860b97286a12aa43f41e91ecf7a7750d")
            for rule in policy.approval_rules:
                self.assertNotIn("authority_source", rule.to_dict())

    def test_catalog_selects_authority_bound_policy(self):
        data = catalog_data()
        repo = data["repository_profiles"][0]["repository"]
        previous = PolicyCatalog.from_dict(data).resolve_repository(repo)
        data["approval_rules"][0]["authority_source"] = "operator-standing-delegation-v2"
        catalog = PolicyCatalog.from_dict(data)
        selected = catalog.resolve_repository(repo)
        self.assertNotEqual(previous.check_name, selected.check_name)
        self.assertNotEqual(previous.digest, selected.digest)
        self.assertIs(catalog.resolve_bound(repo, selected.digest), selected)
        self.assertEqual(selected.required_scopes(["trust-ci/example.py"]), {"governance"})

    def test_invalid_source_fails_in_policy_catalog_and_direct_construction(self):
        invalid = (
            "operator-standing-delegation-v3", "human-signed-v1 ", "Human-signed-v1",
            "", None, False, True, 1, [], {},
        )
        for value in invalid:
            with self.subTest(path="policy", value=value), self.assertRaises(PolicyError):
                data = policy_data()
                data["approval_rules"][0]["authority_source"] = value
                Policy.from_dict(data)
            with self.subTest(path="catalog", value=value), self.assertRaises(PolicyError):
                data = catalog_data()
                data["approval_rules"][0]["authority_source"] = value
                PolicyCatalog.from_dict(data)
            with self.subTest(path="constructor", value=value), self.assertRaises(PolicyError):
                ApprovalRule("governance", ("trust-ci/**",), authority_source=value)

    def test_jobs_deduplicate_within_each_policy_authority(self):
        store = MemoryStore()
        request = JobRequest("Dimkox/Getzilla", 9, sha("a"), sha("b"), "feat/test", "main")
        ids = []
        for policy in (self.human_policy, self.routine_policy):
            first, created = store.enqueue(request, policy.digest, policy.max_attempts, now=now())
            self.assertTrue(created)
            replay, created = store.enqueue(request, policy.digest, policy.max_attempts, now=now())
            self.assertFalse(created)
            self.assertEqual(replay.job_id, first.job_id)
            ids.append(first.job_id)
        self.assertNotEqual(*ids)
        self.assertEqual(store.get_job(ids[0]).status, "queued")


if __name__ == "__main__":
    unittest.main()
