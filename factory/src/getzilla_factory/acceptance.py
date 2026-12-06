"""Manual acceptance of one workflow node through the semantic path.

Until T07 one person accepts a node through three actors. The coordinator publishes the subject of the
finished run and assigns a validator. The validator states the coverage of every requirement. The
adjudicator folds the verdict. The graph accepts the node only on a verdict ``pass`` of the deterministic
adjudicator, and only then does a dependent node become ready. The independence of the acceptance is the
task of T07 (GZDEV-266): this module holds one person and three tokens, not three people.
"""
from __future__ import annotations

from collections.abc import Callable
import hashlib

REQUIREMENT_KINDS = {"AC": "acceptance_criterion", "INV": "invariant", "FORBID": "forbidden_outcome"}
VALIDATOR_CAPABILITIES = ["repository_read", "semantic_validate"]
DECISIONS = ("pass", "fail")
# The adjudicator reads a covered requirement as proven only with a reference; a reference names what the
# person saw. The reference of a manual acceptance is the result digest of the run.
EVIDENCE_PREFIX = "manual-acceptance:"
DEFINITION = "validator: manual acceptance of a workflow node by one person, before the independent check of T07"
ROLES = ("coordinator", "validator", "adjudicator")


class AcceptanceError(RuntimeError):
    """The node cannot be accepted: the server refused a step, or there is no finished result."""


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def requirement_ref(requirement_id: str) -> dict[str, str]:
    kind, separator, number = requirement_id.partition("-")
    if kind not in REQUIREMENT_KINDS or not separator or not number:
        raise AcceptanceError(f"requirement identifier is not AC-, INV- or FORBID- with a number: {requirement_id}")
    return {"kind": REQUIREMENT_KINDS[kind], "requirement_id": requirement_id}


def completed_result(results: list[dict]) -> dict:
    """The finished result of the last run: a task without a lease has its result in the highest fence."""
    finished = [item for item in results if item.get("terminal_stage") == "completed"
                and item.get("workspace_result_digest")]
    if not finished:
        raise AcceptanceError("the task has no finished result to accept")
    return max(finished, key=lambda item: item["fence"])


def validator_identity(validator_id: str, note: str) -> dict[str, str]:
    """The validator is the person behind the validator actor: the digests bind the definition and the note."""
    return {"validator_id": validator_id, "role": "semantic_validator", "capabilities": list(VALIDATOR_CAPABILITIES),
            "definition_digest": _digest(DEFINITION), "model_digest": _digest("model: none, a person"),
            "context_digest": _digest("context: " + note)}


def accept_node(
    call: Callable[[str, str, str, dict | None, str], dict],
    *,
    task_id: str,
    results: list[dict],
    note: str,
    validator_id: str,
    decision: str = "pass",
) -> dict:
    """Accept the node of one task, or record that its requirements are not met.

    ``call(role, method, path, body, step)`` sends one request with the token of the role and returns the
    decoded answer; it raises :class:`AcceptanceError` when the server refuses. A repeat sends the same
    steps under the same idempotency keys and reads the same verdict.
    """
    if decision not in DECISIONS:
        raise AcceptanceError("decision must be pass or fail")
    if not note.strip():
        raise AcceptanceError("an acceptance note is required")
    result = completed_result(results)
    result_digest = result["workspace_result_digest"]
    requirements = sorted(
        (requirement_ref(value) for value in result.get("acceptance_ids") or []),
        key=lambda item: f"{item['kind']}:{item['requirement_id']}",
    )
    if not requirements:
        raise AcceptanceError("the result names no requirement")
    status = "proven" if decision == "pass" else "unproven"
    inputs = {
        "schema_version": 1,
        "workspace_result_digest": result_digest,
        "requirements": requirements,
        # The run of a local writer without a model has no holdout and no review: the person reads the result.
        "holdout_evidence_digest": _digest("holdout: none, manual acceptance"),
        "review_evidence_digest": _digest("review: " + note),
        "original_writer_context_digest": _digest("writer: local writer without model"),
        "risk_level": "medium",
        "diff_limit": 1_000_000,
    }
    subject = call("coordinator", "POST", "/v1/semantic/subjects",
                   {"task_id": task_id, "workspace_result_digest": result_digest, "validation_inputs": inputs},
                   "subject")["subject_digest"]
    identity = validator_identity(validator_id, note)
    assignment = call("coordinator", "POST", f"/v1/semantic/subjects/{subject}/assignments",
                      {"task_id": task_id, "validator": identity}, "assignment")["assignment_digest"]
    evidence = "manual-acceptance:" + result_digest
    call("validator", "POST", f"/v1/semantic/assignments/{assignment}/evidence",
         {"task_id": task_id, "subject_digest": subject, "findings": [],
          "coverage": {"schema_version": 1, "subject_digest": subject, "validator": identity,
                       "entries": [{"requirement": item, "status": status, "evidence_refs": [evidence]}
                                   for item in requirements],
                       "coverage_millionths": 1_000_000}},
         "evidence")
    adjudication = call("adjudicator", "POST", f"/v1/semantic/subjects/{subject}/adjudications",
                        {"task_id": task_id}, "adjudication")
    verdict = adjudication["verdict"]["decision"]
    return {"task_id": task_id, "subject_digest": subject, "verdict_digest": adjudication["verdict_digest"],
            "decision": verdict, "result_digest": result_digest, "run_id": result["run_id"]}
