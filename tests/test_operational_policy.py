"""OperationalPolicyV2 derives only exact grants accepted by the existing authorizer."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))

from getzilla.operational_policy import (  # noqa: E402
    OperationalContextV2,
    OperationalPolicyV2,
    OperationalRuleV2,
    derive_grant,
    materialize_grant,
)
from getzilla.router import build_route  # noqa: E402
from getzilla.state import add_approval, bind_session, get_active_route, has_valid_approval  # noqa: E402
from tests._support import activate_owned_route, project_copy  # noqa: E402

NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)


def policy(*rules: OperationalRuleV2) -> OperationalPolicyV2:
    return OperationalPolicyV2(
        schema_version=2,
        policy_id="owner-l5",
        revision=7,
        principal="factory-controller",
        repository="Dimkox/Getzilla",
        rules=rules,
        max_grant_ttl_seconds=900,
        expires_at=NOW + timedelta(hours=1),
        revocation_ref="operator://policies/owner-l5/revocations/7",
    )


def context(action: str, resource: str, *, revision: int = 7) -> OperationalContextV2:
    return OperationalContextV2(
        policy_revision=revision,
        principal="factory-controller",
        repository="Dimkox/Getzilla",
        scope="production",
        action=action,
        resource=resource,
        route_id="route-1",
        logical_task_id="task:1234567890abcdef1234567890abcdef",
        authority_epoch=3,
        intent_revision=5,
        artifact_sha="a" * 40,
        environment_id="github-public",
        requested_ttl_seconds=600,
    )


class OperationalPolicyTests(unittest.TestCase):
    def test_exact_rule_derives_getzilla_approve_compatible_grant(self) -> None:
        grant = derive_grant(
            policy(OperationalRuleV2("production", "git-push-branch", "feature/exact")),
            context("git-push-branch", "feature/exact"),
            now=NOW,
        )
        request = grant.approval_arguments()
        self.assertEqual(
            {key: request[key] for key in ("scope", "actions", "resources", "source", "ttl_minutes")},
            {
                "scope": "production",
                "actions": ["git-push-branch"],
                "resources": ["feature/exact"],
                "source": "standing-user-consent",
                "ttl_minutes": 10,
            },
        )
        self.assertEqual(request["expires_at"], grant.expires_at)
        self.assertEqual(request["operational_binding"]["policy_digest"], grant.policy_digest)
        self.assertEqual((grant.policy_id, grant.policy_revision), ("owner-l5", 7))
        self.assertEqual(grant.resource, "feature/exact")

    def test_rule_and_operation_refuse_wildcards_or_category_resources(self) -> None:
        for resource in ("*", "feature/*", "github-api", "owner/repo#"):
            with self.subTest(resource=resource), self.assertRaisesRegex(ValueError, "exact"):
                OperationalRuleV2("production", "git-push-branch", resource)
        with self.assertRaisesRegex(ValueError, "exact"):
            context("git-push-branch", "feature/*")

    def test_action_resource_principal_and_revision_must_match(self) -> None:
        source = policy(OperationalRuleV2("production", "git-push-branch", "feature/exact"))
        cases = (
            context("git-push-tag", "feature/exact"),
            context("git-push-branch", "feature/other"),
            context("git-push-branch", "feature/exact", revision=6),
        )
        for candidate in cases:
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, "not authorized"):
                derive_grant(source, candidate, now=NOW)

    def test_derived_request_uses_existing_exact_grant_consumer(self) -> None:
        with project_copy(git=True) as root:
            subprocess.run(
                ["git", "remote", "add", "origin", "git@github.com:Dimkox/Getzilla.git"],
                cwd=root,
                check=True,
            )
            activate_owned_route(root, build_route(root, "Publish exact branch", "s1").to_dict())
            bind_session("s1")
            self.addCleanup(bind_session, None)
            existing = add_approval(
                root,
                "production",
                "historical exact grant",
                15,
                actions=["git-push-branch"],
                resources=["feature/old"],
            )
            active = get_active_route(root)
            current = datetime.now(timezone.utc)
            source = OperationalPolicyV2(
                schema_version=2,
                policy_id="owner-l5",
                revision=7,
                principal="factory-controller",
                repository="Dimkox/Getzilla",
                rules=(OperationalRuleV2("production", "git-push-branch", "feature/exact"),),
                max_grant_ttl_seconds=900,
                expires_at=current + timedelta(minutes=15),
                revocation_ref="operator://policies/owner-l5/revocations/7",
            )
            grant = derive_grant(
                source,
                OperationalContextV2(
                    policy_revision=7,
                    principal="factory-controller",
                    repository="Dimkox/Getzilla",
                    scope="production",
                    action="git-push-branch",
                    resource="feature/exact",
                    route_id=active["route_id"],
                    logical_task_id=active["logical_task_id"],
                    authority_epoch=active["authority_epoch"],
                    intent_revision=active["context"]["revision"],
                    artifact_sha=subprocess.check_output(
                        ["git", "rev-parse", "HEAD"], cwd=root, text=True
                    ).strip(),
                    environment_id="github-public",
                    requested_ttl_seconds=600,
                ),
                now=current,
            )
            derived = materialize_grant(root, grant)
            self.assertEqual(existing["resources"], ["feature/old"])
            self.assertEqual(derived["resources"], ["feature/exact"])
            self.assertEqual(
                datetime.fromisoformat(derived["expires_at"]),
                grant.expires_at,
                "materialization must retain the parent's absolute expiry",
            )
            self.assertEqual(derived["operational_binding"]["policy_digest"], source.digest)
            for field, value in (
                ("scope", "external-write"),
                ("actions", ["git-push-tag"]),
                ("resources", ["feature/substituted"]),
            ):
                with self.subTest(substituted=field):
                    request = grant.approval_arguments()
                    request[field] = value
                    with self.assertRaises(ValueError):
                        add_approval(root, reason="substituted derived request", **request)
            self.assertTrue(
                has_valid_approval(
                    root,
                    "production",
                    action="git-push-branch",
                    resource="feature/exact",
                )
            )
            self.assertFalse(
                has_valid_approval(
                    root,
                    "production",
                    action="git-push-branch",
                    resource="feature/other",
                )
            )
            (root / "outside.txt").write_text("changed after derivation\n")
            subprocess.run(["git", "add", "outside.txt"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "change artifact"], cwd=root, check=True)
            with self.assertRaisesRegex(ValueError, "context changed"):
                materialize_grant(root, grant)


if __name__ == "__main__":
    unittest.main()
