"""Operational policy derivation never makes a draft usable by consumers."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))

from getzilla.operational_policy import (  # noqa: E402
    OperationalAuthority,
    OperationalContextV2,
    OperationalPolicyV2,
    OperationalRuleV2,
)

from getzilla.state import approval_record_kind  # noqa: E402

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
ROOT_TASK = "factory:root-task:01234567-89ab-cdef-0123-456789abcdef"


class OperationalPolicyTests(unittest.TestCase):
    def setUp(self):
        self.parent = OperationalPolicyV2(
            schema_version=2, policy_id="owner", revision=7, principal="controller",
            repository="Dimkox/Getzilla", environment_id="claw",
            rules=(OperationalRuleV2("external-write", "factory-product-transition", ROOT_TASK),),
            max_grant_ttl_seconds=900, expires_at=NOW + timedelta(hours=1),
            revocation_ref="operator/revocations/owner/7",
        )
        self.context = OperationalContextV2(
            policy_revision=7, principal="controller", repository="Dimkox/Getzilla",
            scope="external-write", action="factory-product-transition", resource=ROOT_TASK,
            route_id="route-1", logical_task_id="task:12345678", authority_epoch=3,
            intent_revision=5, artifact_sha="a" * 40, environment_id="claw",
            requested_ttl_seconds=600,
        )
        self.resolve = Mock(return_value=self.parent)
        self.authority = OperationalAuthority(self.resolve)

    def test_policy_facts_and_legacy_authority_share_exact_draft(self):
        from getzilla import operational_policy_facts as facts
        from getzilla.operational_admission import current_policy as legacy_reader
        from getzilla.operational_policy_reader import current_policy

        self.assertIs(facts.OperationalPolicyV2, OperationalPolicyV2)
        self.assertIs(facts.OperationalRuleV2, OperationalRuleV2)
        self.assertIs(facts.OperationalContextV2, OperationalContextV2)
        self.assertIs(legacy_reader, current_policy)
        pure = facts.derive_operational_grant("owner", self.context, self.parent, now=NOW)
        self.assertEqual(pure, self.authority.derive_grant("owner", self.context, now=NOW))
        self.assertEqual(pure.operational_binding(), self.authority.derive_grant(
            "owner", self.context, now=NOW).operational_binding())

    def test_resource_validation_reloads_the_exact_state_contract(self):
        from unittest.mock import patch
        from getzilla import state

        with patch.object(state, "_normalize_grant_resource", return_value="normalized") as normalize:
            normalized = OperationalRuleV2("external-write", "external-write", "original")
            normalize.assert_called_once_with("external-write", "original")
            self.assertEqual(normalized.resource, "normalized")
        with patch.object(state, "SCOPE_ACTIONS", {"external-write": set()}):
            with self.assertRaisesRegex(ValueError, "unsupported grant scope or action"):
                OperationalRuleV2("external-write", "external-write", "original")

    def test_derives_exact_draft_from_current_parent(self):
        grant = self.authority.derive_grant("owner", self.context, now=NOW)
        self.resolve.assert_called_once_with("owner")
        binding = grant.operational_binding()
        self.assertEqual(binding["policy_digest"], self.parent.digest)
        self.assertEqual(binding["expires_at"], (NOW + timedelta(seconds=600)).isoformat())
        for field in ("policy_revision", "principal", "repository", "scope", "action", "resource",
                      "route_id", "logical_task_id", "authority_epoch", "intent_revision",
                      "artifact_sha", "environment_id"):
            self.assertEqual(binding[field], getattr(self.context, field))
        self.assertNotIn("authorization", binding)
        self.assertNotIn("source", binding)
        with self.assertRaises(ValueError):
            approval_record_kind(binding)

    def test_refuses_missing_replaced_and_wrong_parent(self):
        for parent in (None, replace(self.parent, revision=8), replace(self.parent, policy_id="other")):
            with self.subTest(parent=parent), self.assertRaises(ValueError):
                self.resolve.return_value = parent
                self.authority.derive_grant("owner", self.context, now=NOW)
        self.resolve.side_effect = OSError("operator source unavailable")
        with self.assertRaises(OSError):
            self.authority.derive_grant("owner", self.context, now=NOW)

    def test_refuses_context_expansion(self):
        for changes in ({"principal": "other"}, {"repository": "Other/Getzilla"},
                        {"environment_id": "production"}, {"action": "external-write"},
                        {"resource": ROOT_TASK[:-1] + "0"}, {"requested_ttl_seconds": 960}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.authority.derive_grant("owner", replace(self.context, **changes), now=NOW)

    def test_refuses_expiry_and_wildcards(self):
        with self.assertRaises(ValueError):
            self.authority.derive_grant("owner", self.context, now=self.parent.expires_at)
        with self.assertRaises(ValueError):
            self.authority.derive_grant("owner", self.context, now=self.parent.expires_at - timedelta(seconds=1))
        for resource in ("*", "factory:root-task:*", "github-api", "owner/repo#"):
            with self.subTest(resource=resource), self.assertRaises(ValueError):
                OperationalRuleV2("external-write", "factory-product-transition", resource)
