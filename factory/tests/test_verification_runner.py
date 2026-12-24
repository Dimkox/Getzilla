"""Tests for the independent verification runner (T07, GZDEV-266).

The runner drives the existing semantic path -- publish the exact candidate,
assign an independent validator session, submit the session's evidence and
adjudicate deterministically -- so that a broken primary scenario is rejected
even when the deterministic unit suite is green, self-approval never satisfies
the independence requirement, a stale revision is refused, and the verifier
session cannot mutate the candidate. The verifier session actor is composed
outside the runner and session keys carry the verifier identity digest.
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
        self.publish_keys = []
        self.assignment_keys = []

    def execution_material(self, task_id, workspace_result_digest):
        self.material_read = (task_id, workspace_result_digest)
        return self.material

    def publish_subject(self, material, record, *, idempotency_key):
        self.publish_key = idempotency_key
        self.publish_keys.append(idempotency_key)
        self.published = record
        return record

    def subject_by_digest(self, task_id, subject_digest):
        if self.published is None or subject_digest != self.published.subject.digest:
            raise KeyError(subject_digest)
        return self.published

    def create_assignment(self, root, proof, *, idempotency_key):
        self.assignment_call = (root, proof, idempotency_key)
        self.assignment_keys.append(idempotency_key)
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
        self.evidence_keys = getattr(self, "evidence_keys", [])
        self.evidence_keys.append(idempotency_key)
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
        self.verdict_keys = []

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
        self.verdict_keys.append(idempotency_key)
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
        packet=packet,
        snapshot=snapshot,
        validator_store=validator_store,
        adjudicator_store=adjudicator_store,
        result=result,
        specification=SemanticValidationInputsV1.from_dict(inputs),
        verifier=verifier,
        validator_actor=Actor(
            "verifier-1",
            "validator",
            frozenset({"semantic:validate"}),
            frozenset({REPOSITORY_ID}),
        ),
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
            validator_actor=fixture.validator_actor,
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
            validator_actor=Actor(
                "writer-01",
                "validator",
                frozenset({"semantic:validate"}),
                frozenset({REPOSITORY_ID}),
            ),
            check_provider=writer_session,
            adjudicator_actor=fixture.adjudicator_actor,
        )

        with self.assertRaises(ContractError) as identity:
            same_writer.verify(fixture.result, fixture.specification, actor=fixture.coordinator_actor)
        self.assertEqual(identity.exception.code, "validator_is_original_writer")

        same_context = VerificationRunner(
            fixture.service,
            verifier=ValidatorIdentityV1.from_dict(verifier_identity(context_digest="d" * 64)),
            validator_actor=fixture.validator_actor,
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
            validator_actor=fixture.validator_actor,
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

    def test_stale_revision_is_refused_before_publication(self):
        fixture = runner_fixture()
        runner = VerificationRunner(
            fixture.service,
            verifier=fixture.verifier,
            validator_actor=fixture.validator_actor,
            check_provider=lambda subject: verifier_checks(fixture.verifier, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )
        # The candidate head moved on while the caller still presents the old
        # revision. The refusal must be decided before anything is written:
        # the runner reads the candidate head read-only and never publishes a
        # subject for a stale request (review 10940, owner task 07.12.2026).
        old_result = replace(fixture.result, exact_head_sha="f" * 40)

        with self.assertRaises(VerificationStaleError) as stale:
            runner.verify(old_result, fixture.specification, actor=fixture.coordinator_actor)
        self.assertEqual(stale.exception.code, "verification_head_sha_stale")
        self.assertIsNone(fixture.coordinator.published)
        self.assertEqual(fixture.coordinator.publish_keys, [])
        self.assertEqual(fixture.coordinator.assignment_keys, [])
        self.assertIsNone(getattr(fixture.validator_store, "recorded_evidence", None))
        self.assertIsNone(fixture.adjudicator_store.verdict_call)

    def test_stale_refusal_names_exact_revisions(self):
        fixture = runner_fixture()
        runner = VerificationRunner(
            fixture.service,
            verifier=fixture.verifier,
            validator_actor=fixture.validator_actor,
            check_provider=lambda subject: verifier_checks(fixture.verifier, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )
        old_result = replace(fixture.result, exact_head_sha="f" * 40)

        with self.assertRaises(VerificationStaleError) as stale:
            runner.verify(old_result, fixture.specification, actor=fixture.coordinator_actor)

        # The refusal names every revision it decided on: the head the caller
        # presented, the candidate head it refused to publish, and the
        # candidate's bound base and input (graph) heads.
        self.assertEqual(stale.exception.presented_head_sha, "f" * 40)
        self.assertEqual(stale.exception.candidate_head_sha, fixture.result.exact_head_sha)
        self.assertEqual(
            stale.exception.candidate_base_sha, fixture.packet.authority.exact_base_sha
        )
        self.assertEqual(
            stale.exception.candidate_input_head_sha, fixture.snapshot.input_head_sha
        )
        self.assertIn("f" * 40, str(stale.exception))
        self.assertIn(fixture.result.exact_head_sha, str(stale.exception))

    def test_unauthorized_actor_is_refused_before_stale_revisions(self):
        fixture = runner_fixture()
        runner = VerificationRunner(
            fixture.service,
            verifier=fixture.verifier,
            validator_actor=fixture.validator_actor,
            check_provider=lambda subject: verifier_checks(fixture.verifier, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )
        # A coordinator actor without the publication authority: the
        # authorization refusal must precede the stale-revision decision,
        # so no candidate revision is named and no material is read
        # (review 10996: least privilege orders the checks).
        unauthorized = Actor(
            "verification-coordinator",
            "operator",
            frozenset({"semantic:read"}),
            frozenset({REPOSITORY_ID}),
        )
        old_result = replace(fixture.result, exact_head_sha="f" * 40)

        with self.assertRaises(AuthorizationError) as denied:
            runner.verify(old_result, fixture.specification, actor=unauthorized)

        self.assertNotIn("f" * 40, str(denied.exception))
        self.assertNotIn(fixture.result.exact_head_sha, str(denied.exception))
        # The refusal precedes the read: the coordinator store was never asked.
        self.assertIsNone(getattr(fixture.coordinator, "material_read", None))
        self.assertIsNone(fixture.coordinator.published)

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
            validator_actor=fixture.validator_actor,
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


class VerifierCompositionTests(unittest.TestCase):
    """The verifier session actor is composed outside the runner (review 10940)."""

    def composed(self, fixture, validator_actor, verifier=None, adjudicator_actor=None):
        return VerificationRunner(
            fixture.service,
            verifier=verifier if verifier is not None else fixture.verifier,
            validator_actor=validator_actor,
            check_provider=lambda subject: (),
            adjudicator_actor=(
                adjudicator_actor if adjudicator_actor is not None else fixture.adjudicator_actor
            ),
        )

    def test_verifier_actor_identity_is_exact(self):
        fixture = runner_fixture()

        with self.assertRaises(ContractError) as identity:
            self.composed(
                fixture,
                Actor(
                    "verifier-impostor",
                    "validator",
                    frozenset({"semantic:validate"}),
                    frozenset({REPOSITORY_ID}),
                ),
            )

        self.assertEqual(identity.exception.code, "verification_validator_actor_identity")
        self.assertIsNone(fixture.coordinator.published)

    def test_verifier_actor_needs_validate_scope(self):
        fixture = runner_fixture()

        with self.assertRaises(ContractError) as capability:
            self.composed(
                fixture,
                Actor(
                    "verifier-1",
                    "validator",
                    frozenset({"semantic:read"}),
                    frozenset({REPOSITORY_ID}),
                ),
            )

        self.assertEqual(capability.exception.code, "verification_validator_actor_capability")
        self.assertIsNone(fixture.coordinator.published)

    def test_verifier_actor_holds_only_the_validation_capability(self):
        # Review 10948: the contract says the actor holds ONLY the validation
        # capability, so an actor that carries an extra authority is refused.
        fixture = runner_fixture()

        with self.assertRaises(ContractError) as least_privilege:
            self.composed(
                fixture,
                Actor(
                    "verifier-1",
                    "validator",
                    frozenset({"semantic:validate", "semantic:publish"}),
                    frozenset({REPOSITORY_ID}),
                ),
            )

        self.assertEqual(least_privilege.exception.code, "verification_validator_actor_capability")
        self.assertIsNone(fixture.coordinator.published)

    def test_verifier_actor_is_not_coordinator_or_adjudicator(self):
        fixture = runner_fixture()
        same_person_validator = Actor(
            "verifier-1",
            "validator",
            frozenset({"semantic:validate"}),
            frozenset({REPOSITORY_ID}),
        )
        runner = self.composed(fixture, same_person_validator)
        same_person_coordinator = Actor(
            "verifier-1",
            "operator",
            frozenset({"semantic:publish", "semantic:assign", "semantic:read"}),
            frozenset({REPOSITORY_ID}),
        )

        with self.assertRaises(ContractError) as coordinator_conflict:
            runner.verify(fixture.result, fixture.specification, actor=same_person_coordinator)
        self.assertEqual(coordinator_conflict.exception.code, "verification_validator_actor_conflict")
        self.assertIsNone(fixture.coordinator.published)

        with self.assertRaises(ContractError) as adjudicator_conflict:
            self.composed(
                fixture,
                same_person_validator,
                verifier=ValidatorIdentityV1.from_dict(
                    verifier_identity(validator_id="verifier-1", context_digest="1" * 64)
                ),
                adjudicator_actor=Actor(
                    "verifier-1",
                    "adjudicator",
                    frozenset({"semantic:adjudicate"}),
                    frozenset({REPOSITORY_ID}),
                ),
            )
        self.assertEqual(adjudicator_conflict.exception.code, "verification_validator_actor_conflict")


class TwoVerifierTests(unittest.TestCase):
    """A second verifier on the same result must not reuse the first session keys."""

    def test_two_verifiers_do_not_conflict_on_one_result(self):
        fixture = runner_fixture()
        verifier_a = fixture.verifier
        verifier_b = ValidatorIdentityV1.from_dict(
            verifier_identity(validator_id="verifier-2", context_digest="1" * 64)
        )
        runner_a = VerificationRunner(
            fixture.service,
            verifier=verifier_a,
            validator_actor=fixture.validator_actor,
            check_provider=lambda subject: verifier_checks(verifier_a, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )
        verdict_a = runner_a.verify(
            fixture.result, fixture.specification, actor=fixture.coordinator_actor
        )
        runner_b = VerificationRunner(
            fixture.service,
            verifier=verifier_b,
            validator_actor=Actor(
                "verifier-2",
                "validator",
                frozenset({"semantic:validate"}),
                frozenset({REPOSITORY_ID}),
            ),
            check_provider=lambda subject: verifier_checks(verifier_b, subject),
            adjudicator_actor=fixture.adjudicator_actor,
        )
        verdict_b = runner_b.verify(
            fixture.result, fixture.specification, actor=fixture.coordinator_actor
        )

        self.assertIsInstance(verdict_a, SemanticVerdictV1)
        self.assertIsInstance(verdict_b, SemanticVerdictV1)
        self.assertEqual(len(fixture.coordinator.assignment_keys), 2)
        self.assertNotEqual(
            fixture.coordinator.assignment_keys[0], fixture.coordinator.assignment_keys[1]
        )
        self.assertNotEqual(
            fixture.validator_store.evidence_keys[0], fixture.validator_store.evidence_keys[1]
        )
        self.assertNotEqual(
            fixture.adjudicator_store.verdict_keys[0], fixture.adjudicator_store.verdict_keys[1]
        )
        # The subject itself does not depend on the verifier.
        self.assertEqual(fixture.coordinator.publish_keys[0], fixture.coordinator.publish_keys[1])


if __name__ == "__main__":
    unittest.main()


class NativeRepairTriggerTests(unittest.TestCase):
    def ready(self):
        from unittest.mock import Mock
        from getzilla_factory.native_verification import request_native_repair
        fixture = runner_fixture()
        coordinator = replace(fixture.coordinator_actor,
            scopes=fixture.coordinator_actor.scopes | {"semantic:repair"})
        runner = VerificationRunner(fixture.service, verifier=fixture.verifier,
            validator_actor=fixture.validator_actor, adjudicator_actor=fixture.adjudicator_actor,
            check_provider=lambda subject: tuple(VerificationCheckV1(item,
                "unproven" if item.requirement_id == "AC-001" else "proven",
                evidence_refs=("check:independent-holdout",)) for item in subject.requirements))
        verdict = runner.verify(fixture.result, replace(fixture.specification, risk_level="medium"),
            actor=coordinator)
        self.assertEqual(verdict.decision, "repair")
        fixture.service.request_semantic_repair = Mock(return_value="stored-repair")
        return fixture, coordinator, verdict, request_native_repair

    def test_exact_subject_result_and_repeat_reuse_same_request(self):
        fixture, actor, verdict, trigger = self.ready()
        first = trigger(fixture.service, fixture.result, verdict, actor=actor)
        second = trigger(fixture.service, fixture.result, verdict, actor=actor)
        self.assertEqual(first, second)
        service = fixture.service.request_semantic_repair
        self.assertEqual(service.call_count, 2)
        self.assertEqual(service.call_args_list[0], service.call_args_list[1])
        task, request = service.call_args.args
        self.assertEqual(task, fixture.result.task_id)
        self.assertEqual(request.expected_workspace_result_digest, fixture.result.workspace_result_digest)
        self.assertEqual(request.expected_fence, fixture.coordinator.published.binding.fence)
        self.assertEqual(request.expected_head_sha, fixture.result.exact_head_sha)
        self.assertEqual(request.verdict_digest, verdict.digest)
        self.assertEqual(request.requested_cycle, 1)
        self.assertIsNone(request.previous_child_proposal_digest)

    def test_stale_result_never_requests_repair(self):
        fixture, actor, verdict, trigger = self.ready()
        result = replace(fixture.result, exact_head_sha="f" * 40)
        with self.assertRaisesRegex(ContractError, "native_repair_result_mismatch"):
            trigger(fixture.service, result, verdict, actor=actor)
        fixture.service.request_semantic_repair.assert_not_called()

    def test_nonrepair_verdict_does_not_dispatch(self):
        fixture, actor, verdict, trigger = self.ready()
        for decision in ("pass", "needs_human"):
            self.assertIsNone(trigger(fixture.service, fixture.result,
                replace(verdict, decision=decision), actor=actor))
        fixture.service.request_semantic_repair.assert_not_called()
