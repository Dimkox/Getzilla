"""Approval-rule authority must reach the effective private policy identity."""
from copy import deepcopy
from dataclasses import asdict
import unittest

from _support import now, policy_data, sha, standing_parent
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
        self.routine = routine

    def test_parent_identity_is_canonical_and_all_fields_are_retained(self):
        parent = standing_parent()
        other = {**parent, 'policy_id': 'another'}

        def parse(parents):
            return Policy.from_dict({**self.routine, 'standing_delegations': parents})

        policy = parse([parent, other])
        self.assertEqual([asdict(record) for record in policy.standing_delegations], [other, parent])
        equivalent = {**parent, 'expires_at': '2026-08-23T14:00:00+02:00'}
        self.assertEqual(policy.digest, parse([other, equivalent]).digest)
        self.assertEqual(parse([]).digest, self.routine_policy.digest)
        changes = {'policy_id': 'other', 'scope': 'docs', 'revision': 2, 'pr_number': 1,
                   'principal': 'f' * 16, 'base_sha': sha('c'), 'head_sha': sha('d'), 'expires_at': '2000-01-01T00:00:00Z'}
        for key, value in changes.items():
            with self.subTest(key=key):
                self.assertNotEqual(parse([parent]).digest, parse([{**parent, key: value}]).digest)
        self.assertNotEqual(parse([parent]).digest, parse([]).digest)

    def test_parent_bounds_are_inclusive(self):
        repo = 'x/' + 'y' * 254
        stamp = '2000-01-01T00:00:00.' + '0' * 38 + '+00:00'
        parent = dict(standing_parent(), repository=repo, revision=2**31 - 1, pr_number=2**31 - 1,
                      scope='s' * 128, expires_at=stamp)
        parents = [dict(parent, policy_id='p' * 126 + f'{i:02d}') for i in range(16)]
        data = {**self.routine, 'allowed_repositories': [repo], 'standing_delegations': parents}
        self.assertEqual(len(Policy.from_dict(data).standing_delegations), 16)
        parents[0]['expires_at'] = stamp.replace('T', '🕒')
        with self.assertRaises(PolicyError):
            Policy.from_dict(data)

    def test_invalid_parent_fields_and_ambiguous_lists_refuse(self):
        parent = standing_parent()
        invalid = [None, (), {}, [None], [dict(parent, extra=1)], [parent, dict(parent, revision=2)],
                   [dict(parent, policy_id=str(i)) for i in range(17)]]
        invalid.extend([{k: v for k, v in parent.items() if k != key}] for key in parent)
        fields = {
            'policy_id': ['', 'x' * 129, True], 'scope': ['*', 'ää', 'x '],
            'revision': [False, 1.0, '1', 0, 2**31], 'pr_number': [True, 2**31],
            'principal': ['F' * 16, 'f' * 15, 3], 'repository': ['Other/Repo', 'Dimkox/*', ' Dimkox/Getzilla'],
            'base_sha': ['A' * 40, 'a' * 39], 'head_sha': ['b' * 40 + ' ', 1],
            'action': ['Review', None], 'expires_at': [4, 'invalid', '2000-01-01', 'x' * 65],
        }
        for key, values in fields.items():
            invalid.extend([{**parent, key: value}] for value in values)
        for parents in invalid:
            with self.subTest(parents=parents), self.assertRaises(PolicyError):
                Policy.from_dict({**self.routine, 'standing_delegations': parents})

    def test_parent_requires_marked_single_exact_legacy_repository(self):
        parent = standing_parent()
        for repos in ([parent['repository']] * 2, ['Dimkox/*'], [' Org/Repo'], ['x/' + 'y' * 255], ['é/repo']):
            with self.subTest(repos=repos), self.assertRaises(PolicyError):
                Policy.from_dict({**self.routine, 'allowed_repositories': repos,
                                  'standing_delegations': [{**parent, 'repository': repos[0]}]})
        with self.assertRaises(PolicyError):
            Policy.from_dict({**policy_data(), 'standing_delegations': [parent]})
        catalog = {**catalog_data(), 'approval_rules': self.routine['approval_rules']}
        profile = catalog['repository_profiles'][0]
        owner = {'owner': 'Dimkox', 'commands': profile['commands'], 'holdout': profile['holdout']}
        with self.assertRaises(PolicyError):
            PolicyCatalog.from_dict({**catalog, 'repository_profiles': [], 'owner_profiles': [owner],
                                     'standing_delegations': [parent]})
        for parents in ([parent], None, (), {}):
            with self.subTest(parents=parents), self.assertRaises(PolicyError):
                PolicyCatalog.from_dict({**catalog, 'standing_delegations': parents})
        self.assertEqual(PolicyCatalog.from_dict({**catalog, 'standing_delegations': []}), PolicyCatalog.from_dict(catalog))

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
        for policy in (self.human_policy, explicit, Policy.from_dict({**data, 'standing_delegations': []})):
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
