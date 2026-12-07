"""Independent verification runner over the existing semantic path (T07).

Drives the existing semantic subject flow -- publish the exact candidate,
assign an independent validator session, submit the session's evidence and
adjudicate deterministically -- so a broken primary scenario is rejected even
when the deterministic unit suite is green, and self-approval never satisfies
independence. The verifier session actor arrives from composition with its own
authorities; the runner never mints it. Evidence is bound to the exact
published subject digest, so the verifier session cannot mutate the candidate,
and session keys carry the verifier identity digest, so a second verifier on
the same result neither collides with nor replays the first session. Staleness
is decided before publication: the candidate material is read without writing,
and the refusal names the exact revisions it decided on.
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
VALIDATOR_SCOPE = "semantic:validate"


class VerificationStaleError(ContractError):
    """The requested revision does not match the exact published candidate.

    The refusal carries the exact revisions it decided on: the head the caller
    presented, the candidate head, and the candidate's bound base and input
    (graph) heads.
    """

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        presented_head_sha: str | None = None,
        candidate_head_sha: str | None = None,
        candidate_base_sha: str | None = None,
        candidate_input_head_sha: str | None = None,
    ) -> None:
        super().__init__(code, detail)
        self.presented_head_sha = presented_head_sha
        self.candidate_head_sha = candidate_head_sha
        self.candidate_base_sha = candidate_base_sha
        self.candidate_input_head_sha = candidate_input_head_sha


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


def _publication_key(workspace_result_digest: str, validation_inputs_digest: str) -> str:
    # The subject does not depend on the verifier, so its publication key stays
    # keyed by the candidate and the specification only; retrying the same run
    # must not create duplicate subjects.
    return canonical_digest(
        {
            "contract": "adaptive-factory.verification-run/v1",
            "workspace_result_digest": workspace_result_digest,
            "validation_inputs_digest": validation_inputs_digest,
        }
    )


def _session_key(
    workspace_result_digest: str,
    validation_inputs_digest: str,
    verifier_digest: str,
    stage: str,
) -> str:
    # Assignment, evidence and adjudication keys include the verifier identity
    # digest: a second verifier on the same result must not collide with, or
    # replay, the first verifier's session keys.
    return canonical_digest(
        {
            "contract": f"adaptive-factory.verification-{stage}/v1",
            "workspace_result_digest": workspace_result_digest,
            "validation_inputs_digest": validation_inputs_digest,
            "verifier": verifier_digest,
        }
    )


class VerificationRunner:
    """Chooses applicable checks by the original criteria and adjudicates them.

    The runner drives the coordinator, validator and adjudicator commands of
    the existing semantic path. The verifier session is composed externally:
    its actor must carry the verifier identity, hold only the validation
    capability, and be distinct from both the coordinator and the adjudicator.
    """

    def __init__(
        self,
        service,
        *,
        verifier: ValidatorIdentityV1,
        validator_actor: Actor,
        check_provider: CheckProvider,
        adjudicator_actor: Actor,
    ) -> None:
        verifier_value = (
            verifier
            if isinstance(verifier, ValidatorIdentityV1)
            else ValidatorIdentityV1.from_dict(verifier)
        )
        if not isinstance(validator_actor, Actor):
            raise ContractError("verification_validator_actor_type")
        if not isinstance(adjudicator_actor, Actor):
            raise ContractError("verification_adjudicator_actor_invalid")
        if validator_actor.actor_id != verifier_value.validator_id:
            raise ContractError("verification_validator_actor_identity")
        # The verifier session actor holds exactly the validation capability
        # (review 10948): the runner refuses an actor that carries anything
        # beyond it, so the composed session stays least-privilege.
        if validator_actor.scopes != frozenset({VALIDATOR_SCOPE}):
            raise ContractError("verification_validator_actor_capability")
        if validator_actor.actor_id == adjudicator_actor.actor_id:
            raise ContractError("verification_validator_actor_conflict")
        self.service = service
        self.verifier = verifier_value
        self.validator_actor = validator_actor
        self.check_provider = check_provider
        self.adjudicator_actor = adjudicator_actor

    def verify(self, execution_result, specification, *, actor: Actor) -> SemanticVerdictV1:
        if self.validator_actor.actor_id == actor.actor_id:
            raise ContractError("verification_validator_actor_conflict")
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
        # Staleness is decided before anything is written: the service reads
        # the finalized execution material under the coordinator authority of
        # the publication this decision precedes, so an unauthorized actor is
        # refused first and a result claimed from another revision is refused
        # without publishing a subject, naming the exact revisions.
        candidate = self._candidate_material(execution_result, actor=actor)
        candidate_head = candidate["result"].exact_head_sha
        if candidate_head != execution_result.exact_head_sha:
            raise VerificationStaleError(
                "verification_head_sha_stale",
                (
                    f"presented head {execution_result.exact_head_sha}, "
                    f"candidate head {candidate_head}, "
                    f"candidate base {candidate['packet'].authority.exact_base_sha}, "
                    f"candidate input head {candidate['snapshot'].input_head_sha}"
                ),
                presented_head_sha=execution_result.exact_head_sha,
                candidate_head_sha=candidate_head,
                candidate_base_sha=candidate["packet"].authority.exact_base_sha,
                candidate_input_head_sha=candidate["snapshot"].input_head_sha,
            )
        record = self.service.publish_semantic_subject(
            task_id,
            execution_result.workspace_result_digest,
            inputs,
            actor=actor,
            idempotency_key=_publication_key(
                execution_result.workspace_result_digest, inputs.digest
            ),
        )
        subject = record.subject
        # Defense in depth against a publication between the read and the
        # write: the published subject must carry the presented head.
        if subject.exact_head_sha != execution_result.exact_head_sha:
            raise VerificationStaleError(
                "verification_head_sha_stale",
                (
                    f"presented head {execution_result.exact_head_sha}, "
                    f"published head {subject.exact_head_sha}"
                ),
                presented_head_sha=execution_result.exact_head_sha,
                candidate_head_sha=subject.exact_head_sha,
            )
        assignment = self.service.create_semantic_assignment(
            task_id,
            subject.digest,
            self.verifier,
            actor=actor,
            idempotency_key=_session_key(
                execution_result.workspace_result_digest,
                inputs.digest,
                self.verifier.digest,
                "assignment",
            ),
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
            actor=self.validator_actor,
            idempotency_key=_session_key(
                execution_result.workspace_result_digest,
                inputs.digest,
                self.verifier.digest,
                "evidence",
            ),
        )
        verdict_record = self.service.adjudicate_semantic_subject(
            task_id,
            subject.digest,
            actor=self.adjudicator_actor,
            idempotency_key=_session_key(
                execution_result.workspace_result_digest,
                inputs.digest,
                self.verifier.digest,
                "adjudication",
            ),
        )
        verdict = SemanticVerdictV1.from_dict(verdict_record["verdict"])
        verdict.validate_for(subject)
        return verdict

    def _candidate_material(self, execution_result: WorkspaceResultV1, *, actor: Actor) -> dict:
        # The service reads the candidate with the coordinator authority of
        # the publication this decision precedes; the runner never reaches
        # into the store behind the service's authorization.
        material = self.service.semantic_candidate(
            execution_result.task_id,
            execution_result.workspace_result_digest,
            actor=actor,
        )
        if not isinstance(material, dict) or not isinstance(
            material.get("result"), WorkspaceResultV1
        ):
            raise ContractError("verification_candidate_unreadable")
        if material.get("packet") is None or material.get("snapshot") is None:
            raise ContractError("verification_candidate_unreadable")
        return material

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
