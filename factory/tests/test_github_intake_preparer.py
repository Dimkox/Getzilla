from dataclasses import replace
import unittest
from unittest.mock import Mock

from factory.tests.test_contracts import valid_intake
from getzilla_factory.contracts import ArchitectureHandoffV1, GovernanceHandoffV1, TaskLimitsV1
from getzilla_factory.github_intake import GitHubIssueProjection, IssueRejected
from getzilla_factory.github_intake_preparer import IntakeContext, configure
from getzilla_factory.models import Actor
from getzilla_factory.service import AuthorizationError


class GitHubIntakePreparerTests(unittest.TestCase):
    def setUp(self):
        fixture = valid_intake()
        self.base = fixture["architecture"]["exact_base_sha"]
        self.context = IntakeContext(
            route_id=fixture["route_id"],
            change_id=fixture["change_id"],
            spec_digest=fixture["spec_digest"],
            architecture=ArchitectureHandoffV1.from_dict(fixture["architecture"]),
            governance=GovernanceHandoffV1.from_dict(fixture["governance"]),
            policy_digest=fixture["policy_digest"],
            limits=TaskLimitsV1.from_dict(fixture["limits"]),
        )
        self.projection = GitHubIssueProjection("dimkox/getzilla", 850, "a" * 64, Mock())
        self.actor = Actor("claw-operator", "operator", frozenset({"task:read", "task:submit"}),
                           frozenset({"Dimkox/Getzilla", "owner/repository"}))
        self.resolve = Mock(return_value=self.actor)
        self.source = Mock()
        self.source.verified_base.return_value = self.base
        self.source.build_context.return_value = self.context

    def test_existing_operator_is_narrowed_and_context_is_built_automatically(self):
        actor, prepare = configure(self.resolve, self.source)
        self.assertEqual(actor, replace(self.actor, scopes=frozenset({"task:submit"}),
                                        repositories=frozenset({"Dimkox/Getzilla"})))
        payload = prepare(self.projection)
        self.source.verified_base.assert_called_once_with("Dimkox/Getzilla")
        self.source.build_context.assert_called_once_with(self.projection, self.base)
        self.assertEqual(payload["exact_base_sha"], self.base)
        self.assertEqual(payload["contract_version"], 1)
        self.assertEqual(payload["repository_id"], "Dimkox/Getzilla")
        self.assertNotIn("m0_authority", payload)
        self.assertNotIn("source_digest", payload)

    def test_refuses_wrong_operator_scope_or_repository(self):
        for actor in (
            replace(self.actor, actor_id="claw-recovery"),
            replace(self.actor, kind="client"),
            replace(self.actor, scopes=frozenset({"task:read"})),
            replace(self.actor, repositories=frozenset({"*"})),
        ):
            with self.subTest(actor=actor), self.assertRaises(AuthorizationError):
                configure(Mock(return_value=actor), self.source)

    def test_refuses_missing_dependencies_or_revoked_operator(self):
        with self.assertRaises(ValueError):
            configure(self.resolve, None)
        with self.assertRaises(ValueError):
            configure(None, self.source)
        _, prepare = configure(self.resolve, self.source)
        self.resolve.return_value = replace(self.actor, scopes=frozenset({"task:read"}))
        with self.assertRaises(AuthorizationError):
            prepare(self.projection)
        self.source.build_context.assert_not_called()

    def test_refuses_projection_or_unverified_base_before_building_context(self):
        _, prepare = configure(self.resolve, self.source)
        for projection in (replace(self.projection, repository="other/repo"),
                           replace(self.projection, source_digest="invalid")):
            with self.subTest(projection=projection), self.assertRaises(IssueRejected):
                prepare(projection)
        self.source.verified_base.return_value = "main"
        with self.assertRaises(IssueRejected):
            prepare(self.projection)
        self.source.build_context.assert_not_called()

    def test_refuses_missing_or_mismatched_trusted_context(self):
        _, prepare = configure(self.resolve, self.source)
        for context in (
            None,
            replace(self.context, architecture=replace(self.context.architecture, exact_base_sha="f" * 40)),
            replace(self.context, governance=replace(self.context.governance, exact_head_sha="f" * 40)),
        ):
            with self.subTest(context=context), self.assertRaises(IssueRejected):
                self.source.build_context.return_value = context
                prepare(self.projection)
