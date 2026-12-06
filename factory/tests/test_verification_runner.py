"""Tests for the independent verification runner (T07, GZDEV-266).

The runner drives the existing semantic path -- publish the exact candidate,
assign an independent validator session, submit the session's evidence and
adjudicate deterministically -- so that a broken primary scenario is rejected
even when the deterministic unit suite is green, self-approval never satisfies
the independence requirement, a stale revision is refused, and the verifier
session cannot mutate the candidate.
"""

from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
import unittest

from getzilla_factory.contracts import ContractError
from getzilla_factory.models import Actor
from getzilla_factory.semantic_bridge import SemanticValidationInputsV1
from getzilla_factory.semantic_contracts import (
    RequirementRefV1,
    SemanticFindingV1,
    SemanticSubjectV1,
    SemanticVerdictV1,
    ValidatorIdentityV1,
)
from getzilla_factory.service import AuthorizationError, FactoryService
from getzilla_factory.verification_runner import (
    VerificationCheckV1,
    VerificationRunner,
    VerificationStaleError,
)
from .test_semantic_bridge import bridge_material
from .test_semantic_contracts import finding


TASK_ID = "task-001"
REPOSITORY_ID = "owner/repository"
ASSIGNMENT_DIGEST = "1" * 64
EVIDENCE_SET_DIGEST = "2" * 64
UNIT_SUITE_EVIDENCE = "check:unit-suite-green"
PRIMARY_SCENARIO_EVIDENCE = "scenario:primary-ui-flow"


class CoreStore:
    def get_task(self, task_id):
        if task_id != TASK_ID:
            raise KeyError(task_id)
        return SimpleNamespace(repository_id=REPOSITORY_ID)


class CoordinatorStore:
    """Subject-side coordinator capability bound to the exact fixture material."""

    def __init__(self, material):
        self.material = material
        self.published = None

    def execution_material(self, task_id, workspace_result_digest):
        self.material_read = (task_id, workspace_result_digest)
        return self.material

    def publish_subject(self, material, record, *, idempotency_key):
        self.publish_key = idempotency_key
        self.published = record
        return record

    def subject_by_digest(self, task_id, subject_digest):
        if self.published is None or subject_digest != self.published.subject.digest:
            raise KeyError(subject_digest)
        return self.published

    def create_assignment(self, root, proof, *, idempotency_key):
        self.assignment_call = (root, proof, idempotency_key)
        return {
            "assignment_digest": ASSIGNMENT_DIGEST,
            "subject_digest": root.digest,
            "validator_id": proof.validator_id,
        }


class ValidatorStore:
    def append_evidence(
        self, subject_digest, assignment_digest, findings, coverage_value, *, idempotency_key
    ):
        self.recorded_evidence = (findings, (coverage_value,))
        self.evidence_call = (
            subject_digest,
            assignment_digest,
            findings,
            coverage_value,
            idempotency_key,
        )
        return {
            "evidence_set_digest": EVIDENCE_SET_DIGEST,
            "subject_digest": subject_digest,
            "assignment_digest": assignment_digest,
            "finding_digests": [item.digest for item in findings],
            "coverage_digest": coverage_value.digest,
        }


class AdjudicatorStore:
    """Reads the evidence recorded by the validator store, as the real store does."""

    def __init__(self, coordinator, validator_store):
        self.coordinator = coordinator
        self.validator_store = validator_store
        self.verdict_call = None

    def adjudication_material(self, task_id, subject_digest):
        if (
            self.coordinator.published is None
            or subject_digest != self.coordinator.published.subject.digest
        ):
            raise KeyError(subject_digest)
        findings, coverages = self.validator_store.recorded_evidence
        return {
            "subject": self.coordinator.published.subject,
            "findings": findings,
            "coverages": coverages,
            "evidence_set_digest": EVIDENCE_SET_DIGEST,
        }

    def append_verdict(self, material, verdict, *, idempotency_key):
        self.verdict_call = (material, verdict, idempotency_key)
        return {
            "verdict_digest": verdict.digest,
            "evidence_set_digest": material["evidence_set_digest"],
            "subject_digest": verdict.subject_digest,
            "verdict": verdict.to_dict(),
        }


def verifier_identity(**changes):
    value = {
        "validator_id": "verifier-1",
        "role": "semantic_validator",
        "capabilities": ["repository_read", "semantic_validate"],
        "definition_digest": "b" * 64,
        "model_digest": "c" * 64,
        "context_digest": "e" * 64,
    }
    value.update(changes)
    return value


def runner_fixture():
    packet, manifest, snapshot, result, terminal, artifacts, attestations, inputs = bridge_material()
    material = {
        "packet": packet,
        "manifest": manifest,
        "snapshot": snapshot,
        "result": result,
        "terminal_proposal": terminal,
        "artifact_proposals": artifacts,
        "artifact_attestations": attestations,
    }
    coordinator = CoordinatorStore(material)
    validator_store = ValidatorStore()
    adjudicator_store = AdjudicatorStore(coordinator, validator_store)
    service = FactoryService(
        CoreStore(),
        semantic_store=coordinator,
        semantic_validator_store=validator_store,
        semantic_adjudicator_store=adjudicator_store,
    )
    verifier = ValidatorIdentityV1.from_dict(verifier_identity())
    return SimpleNamespace(
        service=service,
        coordinator=coordinator,
        validator_store=validator_store,
        adjudicator_store=adjudicator_store,
        result=result,
        specification=SemanticValidationInputsV1.from_dict(inputs),
        verifier=verifier,
        coordinator_actor=Actor(
            "verification-coordinator",
            "operator",
            frozenset({"semantic:publish", "semantic:assign", "semantic:read"}),
            frozenset({REPOSITORY_ID}),
        ),
        adjudicator_actor=Actor(
            "semantic-adjudicator",
            "adjudicator",
            frozenset({"semantic:adjudicate"}),
            frozenset({REPOSITORY_ID}),
        ),
    )


def requirement(kind, requirement_id):
    return RequirementRefV1.from_dict({"kind": kind, "requirement_id": requirement_id})


def verifier_checks(verifier, subject):
    """One verifier session: the primary scenario is broken, the unit suite is green."""
    broken_primary = SemanticFindingV1.from_dict(finding(subject.digest, validator=verifier.to_dict()))
    return (
        VerificationCheckV1(
            requirement=requirement("acceptance_criterion", "AC-001"),
            status="contradicted",
            evidence_refs=(PRIMARY_SCENARIO_EVIDENCE,),
            finding=broken_primary,
        ),
        VerificationCheckV1(
            requirement=requirement("acceptance_criterion", "AC-002"),
            status="proven",
            evidence_refs=(UNIT_SUITE_EVIDENCE,),
        ),
        VerificationCheckV1(
            requirement=requirement("invariant", "INV-001"),
            status="proven",
            evidence_refs=(UNIT_SUITE_EVIDENCE,),
        ),
    )


class VerificationRunnerTests(unittest.TestCase):
    def test_green_unit_suite_does_not_hide_broken_primary_scenario(self):
        fixture = runner_fixture()
        runner = VerificationRunner(
            fixture.service,
            verifier=fixture.verifier,
            check_provider=lambda subject: verifier_checks(fixture.verifier, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )

        verdict = runner.verify(
            fixture.result, fixture.specification, actor=fixture.coordinator_actor
        )

        self.assertIsInstance(verdict, SemanticVerdictV1)
        self.assertNotEqual(verdict.decision, "pass")
        self.assertEqual(verdict.decision, "needs_human")
        self.assertIn("acceptance_criterion:AC-001", verdict.contradicted_requirement_keys)
        # The green unit-suite entries must not wash out the broken scenario.
        self.assertEqual(verdict.unsupported_pass_requirement_keys, ())
        # The verdict must belong to the independent session, not the writer.
        self.assertEqual(fixture.coordinator.assignment_call[1].validator_id, "verifier-1")
        self.assertIsNotNone(fixture.validator_store.recorded_evidence)
        self.assertIsNotNone(fixture.adjudicator_store.verdict_call)

    def test_self_approval_does_not_satisfy_independence(self):
        fixture = runner_fixture()
        session_calls = []

        def writer_session(subject):
            session_calls.append(subject)
            return ()

        same_writer = VerificationRunner(
            fixture.service,
            verifier=ValidatorIdentityV1.from_dict(verifier_identity(validator_id="writer-01")),
            check_provider=writer_session,
            adjudicator_actor=fixture.adjudicator_actor,
        )

        with self.assertRaises(ContractError) as identity:
            same_writer.verify(fixture.result, fixture.specification, actor=fixture.coordinator_actor)
        self.assertEqual(identity.exception.code, "validator_is_original_writer")

        same_context = VerificationRunner(
            fixture.service,
            verifier=ValidatorIdentityV1.from_dict(verifier_identity(context_digest="d" * 64)),
            check_provider=writer_session,
            adjudicator_actor=fixture.adjudicator_actor,
        )

        with self.assertRaises(ContractError) as context:
            same_context.verify(fixture.result, fixture.specification, actor=fixture.coordinator_actor)
        self.assertEqual(context.exception.code, "validator_context_not_independent")

        self.assertEqual(session_calls, [])
        self.assertIsNone(getattr(fixture.validator_store, "recorded_evidence", None))
        self.assertIsNone(fixture.adjudicator_store.verdict_call)

    def test_old_sha_review_is_stale(self):
        fixture = runner_fixture()
        runner = VerificationRunner(
            fixture.service,
            verifier=fixture.verifier,
            check_provider=lambda subject: verifier_checks(fixture.verifier, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )
        # A result claimed from another revision: the candidate head moved on
        # while the caller still presents the old head SHA.
        old_result = replace(fixture.result, exact_head_sha="f" * 40)

        with self.assertRaises(VerificationStaleError) as stale:
            runner.verify(old_result, fixture.specification, actor=fixture.coordinator_actor)
        self.assertEqual(stale.exception.code, "verification_head_sha_stale")
        # No evidence and no verdict may exist for the stale revision.
        self.assertIsNone(getattr(fixture.validator_store, "recorded_evidence", None))
        self.assertIsNone(fixture.adjudicator_store.verdict_call)

    def test_reviewer_cannot_mutate_candidate(self):
        fixture = runner_fixture()

        def mutating_session(subject):
            # The verifier session rewrites the candidate before reporting.
            mutated = deepcopy(subject.to_dict())
            mutated["exact_head_sha"] = "f" * 40
            return verifier_checks(fixture.verifier, SemanticSubjectV1.from_dict(mutated))

        runner = VerificationRunner(
            fixture.service,
            verifier=fixture.verifier,
            check_provider=mutating_session,
            adjudicator_actor=fixture.adjudicator_actor,
        )

        with self.assertRaises(AuthorizationError) as rejected:
            runner.verify(fixture.result, fixture.specification, actor=fixture.coordinator_actor)
        self.assertEqual(str(rejected.exception), "semantic evidence identity mismatch")
        # The published candidate is unchanged and no verdict was recorded.
        published = fixture.coordinator.published.subject
        self.assertNotEqual(published.exact_head_sha, "f" * 40)
        self.assertEqual(
            fixture.coordinator.subject_by_digest(TASK_ID, published.digest).subject,
            published,
        )
        self.assertIsNone(fixture.adjudicator_store.verdict_call)


if __name__ == "__main__":
    unittest.main()
