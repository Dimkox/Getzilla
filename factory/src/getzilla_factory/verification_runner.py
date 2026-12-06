"""Independent verification runner over the existing semantic path (T07).

Drives the existing semantic subject flow -- publish the exact candidate,
assign an independent validator session, submit the session's evidence and
adjudicate deterministically -- so a broken primary scenario is rejected even
when the deterministic unit suite is green, and self-approval never satisfies
independence. The verifier session cannot mutate the candidate: evidence is
bound to the exact published subject digest by the existing semantic path.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Sequence

from .contracts import ContractError, canonical_digest
from .execution_contracts import WorkspaceResultV1
from .models import Actor
from .semantic_bridge import SemanticValidationInputsV1
from .semantic_contracts import (
    RequirementRefV1,
    SemanticCoverageV1,
    SemanticFindingV1,
    SemanticSubjectV1,
    SemanticVerdictV1,
    ValidatorIdentityV1,
)


CHECK_STATUSES = frozenset({"proven", "unproven", "contradicted"})


class VerificationStaleError(ContractError):
    """The requested revision does not match the exact published candidate."""


@dataclass(frozen=True)
class VerificationCheckV1:
    """One applicable check result observed by the independent verifier session."""

    requirement: RequirementRefV1
    status: str
    evidence_refs: tuple[str, ...] = ()
    finding: SemanticFindingV1 | None = None

    def __post_init__(self) -> None:
        if self.status not in CHECK_STATUSES:
            raise ContractError("verification_check_status")
        if self.status == "contradicted" and self.finding is None:
            raise ContractError("verification_check_finding_missing")


CheckProvider = Callable[[SemanticSubjectV1], Sequence[VerificationCheckV1]]


def _run_key(workspace_result_digest: str, validation_inputs_digest: str, stage: str) -> str:
    # Deterministic idempotency keys: retrying the same verification run must
    # not create duplicate subjects, assignments, evidence sets or verdicts.
    return canonical_digest(
        {
            "contract": f"adaptive-factory.verification-{stage}/v1",
            "workspace_result_digest": workspace_result_digest,
            "validation_inputs_digest": validation_inputs_digest,
        }
    )


class VerificationRunner:
    """Chooses applicable checks by the original criteria and adjudicates them.

    The runner drives the coordinator, validator and adjudicator commands of
    the existing semantic path; the verifier session is a separate actor with
    the minimal capability set, never the original writer.
    """

    def __init__(
        self,
        service,
        *,
        verifier: ValidatorIdentityV1,
        check_provider: CheckProvider,
        adjudicator_actor: Actor,
    ) -> None:
        verifier_value = (
            verifier
            if isinstance(verifier, ValidatorIdentityV1)
            else ValidatorIdentityV1.from_dict(verifier)
        )
        if not isinstance(adjudicator_actor, Actor):
            raise ContractError("verification_adjudicator_actor_invalid")
        self.service = service
        self.verifier = verifier_value
        self.check_provider = check_provider
        self.adjudicator_actor = adjudicator_actor

    def verify(self, execution_result, specification, *, actor: Actor) -> SemanticVerdictV1:
        if not isinstance(execution_result, WorkspaceResultV1):
            raise ContractError("verification_result_type")
        inputs = (
            specification
            if isinstance(specification, SemanticValidationInputsV1)
            else SemanticValidationInputsV1.from_dict(specification)
        )
        if inputs.workspace_result_digest != execution_result.workspace_result_digest:
            raise ContractError("verification_result_digest_mismatch")
        task_id = execution_result.task_id
        record = self.service.publish_semantic_subject(
            task_id,
            execution_result.workspace_result_digest,
            inputs,
            actor=actor,
            idempotency_key=_run_key(
                execution_result.workspace_result_digest, inputs.digest, "run"
            ),
        )
        subject = record.subject
        # A result claimed from another revision is stale: the runner refuses
        # it before any evidence or verdict exists.
        if subject.exact_head_sha != execution_result.exact_head_sha:
            raise VerificationStaleError("verification_head_sha_stale")
        assignment = self.service.create_semantic_assignment(
            task_id,
            subject.digest,
            self.verifier,
            actor=actor,
            idempotency_key=_run_key(
                execution_result.workspace_result_digest, inputs.digest, "assignment"
            ),
        )
        validator_actor = Actor(
            self.verifier.validator_id,
            "validator",
            frozenset({"semantic:validate"}),
            actor.repositories,
        )
        checks = self._session_checks(subject)
        coverage = self._coverage(subject, checks)
        findings = tuple(check.finding for check in checks if check.finding is not None)
        self.service.submit_semantic_evidence(
            task_id,
            subject.digest,
            assignment["assignment_digest"],
            findings,
            coverage,
            actor=validator_actor,
            idempotency_key=_run_key(
                execution_result.workspace_result_digest, inputs.digest, "evidence"
            ),
        )
        verdict_record = self.service.adjudicate_semantic_subject(
            task_id,
            subject.digest,
            actor=self.adjudicator_actor,
            idempotency_key=_run_key(
                execution_result.workspace_result_digest, inputs.digest, "adjudication"
            ),
        )
        verdict = SemanticVerdictV1.from_dict(verdict_record["verdict"])
        verdict.validate_for(subject)
        return verdict

    def _session_checks(self, subject: SemanticSubjectV1) -> tuple[VerificationCheckV1, ...]:
        # The verifier session receives the original criteria and the exact
        # candidate (the published subject) in its own context.
        observed = tuple(self.check_provider(subject))
        applicable: dict[str, VerificationCheckV1] = {}
        for check in observed:
            if not isinstance(check, VerificationCheckV1):
                raise ContractError("verification_check_type")
            if check.requirement not in subject.requirements:
                raise ContractError("verification_check_outside_specification")
            if check.requirement.key in applicable:
                raise ContractError("verification_check_duplicate_requirement")
            applicable[check.requirement.key] = check
        return tuple(
            applicable[requirement.key]
            for requirement in subject.requirements
            if requirement.key in applicable
        )

    def _coverage(
        self, subject: SemanticSubjectV1, checks: tuple[VerificationCheckV1, ...]
    ) -> SemanticCoverageV1:
        # Every original criterion gets exactly one entry; a criterion without
        # an applicable check result stays unproven and blocks a pass.
        by_key = {check.requirement.key: check for check in checks}
        entries = []
        for requirement in subject.requirements:
            check = by_key.get(requirement.key)
            if check is None:
                entries.append(
                    {"requirement": requirement.to_dict(), "status": "unproven", "evidence_refs": []}
                )
            else:
                entries.append(
                    {
                        "requirement": requirement.to_dict(),
                        "status": check.status,
                        "evidence_refs": list(check.evidence_refs),
                    }
                )
        return SemanticCoverageV1.from_dict(
            {
                "schema_version": 1,
                "subject_digest": subject.digest,
                "validator": self.verifier.to_dict(),
                "entries": entries,
                "coverage_millionths": 1_000_000,
            }
        )
