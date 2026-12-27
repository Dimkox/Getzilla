from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace
import unittest

from getzilla_factory.execution_contracts import ExecutionContractError
from getzilla_factory.models import Actor
from getzilla_factory.service import FactoryService
from getzilla_factory.store import PostgresFactoryStore
from getzilla_factory.workflow import NativeWorkflowBoundary
from .test_semantic_bridge import bridge_material


class ProbeStore(PostgresFactoryStore):
    def __init__(self, packet, state, native=True):
        self.packet = packet
        self.workflow_boundary = None
        if native:
            boundary = object.__new__(NativeWorkflowBoundary)
            boundary.repository_id = packet.repository_id
            boundary._load_current = lambda cursor: deepcopy(state)
            boundary.locked = nullcontext
            self.workflow_boundary = boundary

    def _transaction(self):
        return nullcontext(object())

    def get_task(self, task_id):
        assert task_id == self.packet.task_id
        return SimpleNamespace(repository_id=self.packet.repository_id)


class Coordinator:
    def __init__(self, material):
        self.material = material
        self.published = []

    def execution_material(self, task_id, digest):
        return self.material

    def publish_subject(self, material, record, *, idempotency_key):
        self.published.append(record)
        return record


class NativeSemanticRequirementsTests(unittest.TestCase):
    def setUp(self):
        packet, manifest, snapshot, result, terminal, artifacts, attestations, inputs = bridge_material()
        self.packet = packet
        self.inputs = deepcopy(inputs)
        self.inputs["requirements"].append({"kind": "forbidden_outcome", "requirement_id": "FORBID-001"})
        self.inputs["requirements"].sort(key=lambda ref: (ref["kind"], ref["requirement_id"]))
        self.state = {
            "graph_digest": "1" * 64, "authority_digest": "2" * 64, "owner": packet.owner,
            "permission": "allow", "source_current": True, "convergence": "pass",
            "nodes": [{"key": "node-a", "depends_on": [], "covers": list(packet.acceptance_ids)}],
            "bindings": {"node-a": packet.task_id}, "accepted": {},
            "context": {
                "goal": "test", "specification": "source", "decisions": [],
                "requirements": {key: {"id": key} for key in (*packet.acceptance_ids, "INV-001", "FORBID-001", "AC-999")},
                "base_sha": {"node-a": packet.authority.exact_base_sha},
                "head_sha": packet.authority.exact_head_sha, "verification": ["test"],
                "limits": {"node-a": 1}, "intent_digests": {"node-a": packet.legacy_intent_digest},
            },
        }
        self.coordinator = Coordinator(dict(packet=packet, manifest=manifest, snapshot=snapshot, result=result,
            terminal_proposal=terminal, artifact_proposals=artifacts, artifact_attestations=attestations))
        self.actor = Actor("coordinator", "operator", frozenset({"semantic:publish"}),
                           frozenset({packet.repository_id}))

    def publish(self, inputs, native=True):
        service = FactoryService(ProbeStore(self.packet, self.state, native), semantic_store=self.coordinator)
        return service.publish_semantic_subject(self.packet.task_id, inputs["workspace_result_digest"],
            inputs, actor=self.actor, idempotency_key="a" * 64)

    def test_native_readback_returns_only_bound_canonical_records_without_publication(self):
        for ref, record in self.state["context"]["requirements"].items():
            record["statement"] = "original " + ref
        service = FactoryService(ProbeStore(self.packet, self.state), semantic_store=self.coordinator)
        material, source = service.native_verification_source(self.packet.task_id,
            self.inputs["workspace_result_digest"], actor=self.actor)
        self.assertEqual(material["packet"], self.packet)
        self.assertNotIn("acceptance_criterion:AC-999", source)
        self.assertEqual(source["invariant:INV-001"], {"id": "INV-001", "statement": "original INV-001"})
        self.assertEqual(source["forbidden_outcome:FORBID-001"], {"id": "FORBID-001", "statement": "original FORBID-001"})
        source["invariant:INV-001"]["statement"] = "caller edit"
        _, reread = service.native_verification_source(self.packet.task_id,
            self.inputs["workspace_result_digest"], actor=self.actor)
        self.assertEqual(reread["invariant:INV-001"]["statement"], "original INV-001")
        with self.assertRaisesRegex(ExecutionContractError, "semantic_native_binding_mismatch"):
            service.native_verification_source(self.packet.task_id, "f" * 64, actor=self.actor)
        self.assertEqual(self.coordinator.published, [])

    def test_native_source_readback_refuses_incomplete_or_stale_record(self):
        service = FactoryService(ProbeStore(self.packet, self.state), semantic_store=self.coordinator)
        with self.assertRaisesRegex(ExecutionContractError, "semantic_native_binding_mismatch"):
            service.native_verification_source(self.packet.task_id, self.inputs["workspace_result_digest"], actor=self.actor)
        for ref, record in self.state["context"]["requirements"].items():
            record["statement"] = "original " + ref
        self.state["context"]["requirements"]["INV-001"]["id"] = "FORBID-001"
        with self.assertRaisesRegex(ExecutionContractError, "semantic_native_binding_mismatch"):
            service.native_verification_source(self.packet.task_id, self.inputs["workspace_result_digest"], actor=self.actor)
        self.assertEqual(self.coordinator.published, [])

    def test_native_missing_global_invariant_or_forbid_is_refused_before_publish(self):
        for kind in ("invariant", "forbidden_outcome"):
            with self.subTest(kind=kind):
                inputs = deepcopy(self.inputs)
                inputs["requirements"] = [ref for ref in inputs["requirements"] if ref["kind"] != kind]
                with self.assertRaisesRegex(ExecutionContractError, "semantic_native_requirement_set_mismatch"):
                    self.publish(inputs)
        self.assertEqual(self.coordinator.published, [])

    def test_native_original_requirements_pass(self):
        self.publish(self.inputs)
        self.assertEqual(len(self.coordinator.published), 1)

    def test_stale_native_binding_refused_before_publish(self):
        for key, value in (("intent_digests", {"node-a": "f" * 64}),
                           ("base_sha", {"node-a": "f" * 40}), ("head_sha", "f" * 40)):
            with self.subTest(key=key):
                old = self.state["context"][key]
                self.state["context"][key] = value
                with self.assertRaisesRegex(ExecutionContractError, "semantic_native_binding_mismatch"):
                    self.publish(self.inputs)
                self.state["context"][key] = old
        self.assertEqual(self.coordinator.published, [])

    def test_ordinary_semantic_publication_unchanged(self):
        inputs = deepcopy(self.inputs)
        inputs["requirements"] = [ref for ref in inputs["requirements"] if ref["kind"] == "acceptance_criterion"]
        self.publish(inputs, native=False)
        self.assertEqual(len(self.coordinator.published), 1)
