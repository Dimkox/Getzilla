"""The manual acceptance of a workflow node: the command, the read of the result, the three actors."""
from datetime import datetime, timezone
import hashlib
from types import SimpleNamespace
import unittest
from unittest import mock
from uuid import uuid4

from fastapi.testclient import TestClient

from getzilla_factory import cli
from getzilla_factory.acceptance import AcceptanceError, accept_node, completed_result, requirement_ref
from getzilla_factory.api import Authenticator, create_app
from getzilla_factory.models import Actor
from getzilla_factory.semantic_contracts import SemanticSubjectV1
from getzilla_factory.service import FactoryService
from factory.tests.test_semantic_contracts import subject


TASK = str(uuid4())
RUN = str(uuid4())
RESULT_DIGEST = "a" * 64
ASSIGNMENT = "1" * 64
EVIDENCE = "2" * 64
REPOSITORY = frozenset({"owner/repository"})
ACTORS = {
    "coordinator": Actor("coordinator", "operator", frozenset({"task:read", "semantic:publish", "semantic:assign"}), REPOSITORY),
    "validator": Actor("human-validator", "validator", frozenset({"task:read", "semantic:validate"}), REPOSITORY),
    "adjudicator": Actor("adjudicator", "adjudicator", frozenset({"task:read", "semantic:adjudicate"}), REPOSITORY),
}


class CoreStore:
    def __init__(self, results):
        self.results = results

    def get_task(self, task_id):
        if task_id != TASK:
            raise KeyError(task_id)
        return SimpleNamespace(repository_id="owner/repository")

    def task_results(self, task_id):
        return [dict(item) for item in self.results]


class SemanticStores:
    """The three stores of the semantic path, with the material that the adjudicator reads from the evidence."""

    def __init__(self, root):
        self.root = root
        self.calls = []
        self.findings = ()
        self.coverage = None

    def subject_by_digest(self, task_id, subject_digest):
        if subject_digest != self.root.digest:
            raise KeyError(subject_digest)
        return SimpleNamespace(subject=self.root)

    def create_assignment(self, root, proof, *, idempotency_key):
        self.calls.append(("assignment", proof.validator_id, idempotency_key))
        return {"assignment_digest": ASSIGNMENT, "subject_digest": root.digest, "validator_id": proof.validator_id}

    def append_evidence(self, subject_digest, assignment_digest, findings, coverage_value, *, idempotency_key):
        self.calls.append(("evidence", assignment_digest, idempotency_key))
        self.findings, self.coverage = tuple(findings), coverage_value
        return {"evidence_set_digest": EVIDENCE, "subject_digest": subject_digest,
                "assignment_digest": assignment_digest, "finding_digests": [item.digest for item in findings],
                "coverage_digest": coverage_value.digest}

    def adjudication_material(self, task_id, subject_digest):
        self.calls.append(("adjudication", task_id))
        return {"subject": self.root, "findings": self.findings, "coverages": (self.coverage,),
                "evidence_set_digest": EVIDENCE}

    def append_verdict(self, material, verdict, *, idempotency_key):
        return {"verdict_digest": verdict.digest, "evidence_set_digest": EVIDENCE,
                "subject_digest": verdict.subject_digest, "verdict": verdict.to_dict()}


def result(stage="completed", fence=1):
    return {"run_id": RUN, "fence": fence, "workspace_result_digest": RESULT_DIGEST, "terminal_stage": stage,
            "exact_head_sha": "2" * 40, "created_at": datetime.now(timezone.utc), "acceptance_ids": ["AC-001"]}


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.root = SemanticSubjectV1.from_dict(subject(
            requirements=[{"kind": "acceptance_criterion", "requirement_id": "AC-001"}]))
        self.stores = SemanticStores(self.root)
        self.service = FactoryService(
            CoreStore([result()]), semantic_store=self.stores, semantic_validator_store=self.stores,
            semantic_adjudicator_store=self.stores)
        self.service.publish_semantic_subject = mock.Mock(return_value=SimpleNamespace(
            envelope_digest="3" * 64, binding=SimpleNamespace(digest="4" * 64),
            validation_inputs=SimpleNamespace(digest="5" * 64), subject_digest=self.root.digest,
            subject=self.root))
        self.client = TestClient(create_app(
            self.service, Authenticator({role: actor for role, actor in ACTORS.items()})))
        self.keys = []

    def call(self, role, method, path, body, step):
        headers = {"Authorization": f"Bearer {role}", "X-Correlation-ID": "test"}
        if body is not None:
            headers["Idempotency-Key"] = hashlib.sha256(step.encode()).hexdigest()
            self.keys.append(step)
        response = self.client.request(method, path, json=body, headers=headers)
        if not response.is_success:
            raise AcceptanceError(f"{response.status_code} {response.text}")
        return response.json()

    def test_the_operator_reads_the_result_of_the_task(self):
        response = self.client.get(f"/v1/tasks/{TASK}/results", headers={"Authorization": "Bearer coordinator"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()[0]["workspace_result_digest"], RESULT_DIGEST)
        self.assertEqual(self.client.get(f"/v1/tasks/{TASK}/results").status_code, 401)
        self.assertEqual(self.client.get(f"/v1/tasks/{uuid4()}/results",
                                         headers={"Authorization": "Bearer coordinator"}).status_code, 404)

    def test_one_person_accepts_the_node_through_three_actors(self):
        outcome = accept_node(self.call, task_id=TASK, results=self.service.store.task_results(TASK),
                              note="The result holds the change of the node; the checks passed.",
                              validator_id="human-validator")
        self.assertEqual(outcome["decision"], "pass")
        self.assertEqual(outcome["subject_digest"], self.root.digest)
        self.assertEqual(outcome["result_digest"], RESULT_DIGEST)
        self.assertEqual([name for name, *_ in self.stores.calls], ["assignment", "evidence", "adjudication"])
        self.assertEqual(self.stores.calls[0][1], "human-validator")
        self.assertEqual(self.keys, ["subject", "assignment", "evidence", "adjudication"])
        publish = self.service.publish_semantic_subject.call_args
        self.assertEqual(publish.args[0], TASK)
        self.assertEqual(publish.args[2]["requirements"], [{"kind": "acceptance_criterion", "requirement_id": "AC-001"}])

    def test_a_failed_acceptance_states_every_requirement_as_unproven(self):
        outcome = accept_node(self.call, task_id=TASK, results=[result()], note="The result misses the change.",
                              validator_id="human-validator", decision="fail")
        self.assertEqual(outcome["decision"], "repair")
        self.assertEqual([entry.status for entry in self.stores.coverage.entries], ["unproven"])

    def test_requirements_are_sorted_in_contract_order(self):
        calls = []

        def call(role, method, path, body, step):
            calls.append(body)
            return {"subject_digest": self.root.digest, "assignment_digest": ASSIGNMENT,
                    "verdict": {"decision": "pass"}, "verdict_digest": "3" * 64}

        accept_node(call, task_id=TASK, results=[{**result(), "acceptance_ids": ["INV-1", "AC-2", "AC-1"]}],
                    note="Reviewed.", validator_id="human-validator")
        expected = [requirement_ref(item) for item in ("AC-1", "AC-2", "INV-1")]
        self.assertEqual(calls[0]["validation_inputs"]["requirements"], expected)
        self.assertEqual([entry["requirement"] for entry in calls[2]["coverage"]["entries"]], expected)

    def test_a_repeat_reads_the_same_verdict_under_the_same_keys(self):
        options = dict(task_id=TASK, results=[result()], note="Reviewed.", validator_id="human-validator")
        first = accept_node(self.call, **options)
        self.service.publish_semantic_subject.return_value.subject_digest = self.root.digest
        self.assertEqual(accept_node(self.call, **options), first)

    def test_a_refused_step_stops_the_acceptance(self):
        self.service.publish_semantic_subject.side_effect = KeyError("no result")
        with self.assertRaises(AcceptanceError):
            accept_node(self.call, task_id=TASK, results=[result()], note="Reviewed.", validator_id="human-validator")
        self.assertEqual(self.stores.calls, [])

    def test_a_task_without_a_finished_result_is_refused(self):
        with self.assertRaisesRegex(AcceptanceError, "no finished result"):
            accept_node(self.call, task_id=TASK, results=[result(stage="failed")], note="Reviewed.",
                        validator_id="human-validator")
        with self.assertRaises(AcceptanceError):
            accept_node(self.call, task_id=TASK, results=[result()], note="   ", validator_id="human-validator")

    def test_the_result_of_the_last_run_is_the_one_to_accept(self):
        self.assertEqual(completed_result([result(fence=3), result(stage="failed", fence=4)])["fence"], 3)

    def test_requirement_kinds_follow_the_identifier_prefix(self):
        self.assertEqual(requirement_ref("INV-012"), {"kind": "invariant", "requirement_id": "INV-012"})
        self.assertEqual(requirement_ref("FORBID-3")["kind"], "forbidden_outcome")
        with self.assertRaises(AcceptanceError):
            requirement_ref("AC1")
        with self.assertRaises(AcceptanceError):
            requirement_ref("REQ-1")

    def test_the_command_needs_three_tokens_a_validator_and_a_note(self):
        base = ["accept-node", TASK, "--note-file", "note.txt"]
        with self.assertRaises(SystemExit):
            cli.main(base)
        with self.assertRaises(SystemExit):
            cli.main(base + ["--coordinator-token-file", "c", "--validator-token-file", "v",
                             "--adjudicator-token-file", "a"])


if __name__ == "__main__":
    unittest.main()
