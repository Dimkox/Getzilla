"""Real Git/bwrap probes drive the existing independent semantic runner."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys
import unittest

from getzilla_factory.contracts import ContractError, canonical_digest
from getzilla_factory.launcher import anchor_result
from getzilla_factory.models import Actor
from getzilla_factory.native_verification import NativeBehaviorProbe, NativeProbeBinding, verify_native_result
from getzilla_factory.semantic_contracts import RequirementRefV1, ValidatorIdentityV1
from getzilla_factory.service import FactoryService
from .test_execution_contracts import valid_packet
from .test_native_semantic_requirements import ProbeStore
from .test_semantic_bridge import bridge_material
from .test_verification_runner import CoordinatorStore, ValidatorStore, AdjudicatorStore, verifier_identity


@unittest.skipUnless(sys.platform == "linux", "native read-only Bubblewrap holdout is Linux-only")
class NativeDriverTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()
        git("init", "-q")
        git("config", "user.name", "test")
        git("config", "user.email", "test@example.invalid")
        for value in (0, 42):
            (self.repo / "answer.py").write_text(f"def answer():\n    return {value}\n")
            git("add", "answer.py")
            git("commit", "-qm", "result")
            if value == 0:
                base = git("rev-parse", "HEAD")
        head = git("rev-parse", "HEAD")
        data = valid_packet()
        data["authority"].update(exact_base_sha=base, exact_head_sha=base)
        packet, manifest, snapshot, result, terminal, artifacts, attestations, _ = bridge_material(data, head)
        self.result = result
        anchor_result(self.repo, result.task_id, result.run_id, head)
        definitions = [
            ("acceptance_criterion", "AC-001", "answer is 42", "42"),
            ("acceptance_criterion", "AC-002", "answer is positive", "42"),
            ("invariant", "INV-001", "answer is an integer", "42"),
            ("forbidden_outcome", "FORBID-001", "answer is never zero", "42"),
        ]
        requirements = {key: {"id": key, "statement": statement} for _, key, statement, _ in definitions}
        self.state = {
            "graph_digest": "1" * 64, "authority_digest": "2" * 64, "owner": packet.owner,
            "permission": "allow", "source_current": True, "convergence": "pass",
            "nodes": [{"key": "node-a", "depends_on": [], "covers": list(packet.acceptance_ids)}],
            "bindings": {"node-a": packet.task_id}, "accepted": {},
            "context": {"goal": "test", "specification": "source", "decisions": [],
                        "requirements": requirements, "base_sha": {"node-a": base},
                        "head_sha": base, "verification": ["test"], "limits": {"node-a": 1},
                        "intent_digests": {"node-a": packet.legacy_intent_digest}},
        }
        self.plan = tuple(NativeProbeBinding(RequirementRefV1(kind, key),
            canonical_digest(requirements[key]), NativeBehaviorProbe(key.replace("-", "_"), "answer", "answer", "[]", code))
            for kind, key, _, code in definitions)
        self.coordinator = CoordinatorStore(dict(packet=packet, manifest=manifest, snapshot=snapshot,
            result=result, terminal_proposal=terminal, artifact_proposals=artifacts, artifact_attestations=attestations))
        self.validator_store = ValidatorStore()
        self.service = FactoryService(ProbeStore(packet, self.state), semantic_store=self.coordinator,
            semantic_validator_store=self.validator_store,
            semantic_adjudicator_store=AdjudicatorStore(self.coordinator, self.validator_store))
        self.verifier = ValidatorIdentityV1.from_dict(verifier_identity())
        self.validator = Actor("verifier-1", "validator", frozenset({"semantic:validate"}), frozenset({packet.repository_id}))
        self.actor = Actor("coordinator", "operator", frozenset({"semantic:publish", "semantic:assign", "semantic:read"}),
                           frozenset({packet.repository_id}))
        self.adjudicator = Actor("adjudicator", "adjudicator", frozenset({"semantic:adjudicate"}),
                                 frozenset({packet.repository_id}))

    def verify(self, plan):
        return verify_native_result(self.service, self.result, self.repo, self.scratch, plan,
            verifier=self.verifier, validator_actor=self.validator, adjudicator_actor=self.adjudicator,
            actor=self.actor, risk_level="high", diff_limit=100)

    def test_actual_independent_probes_cover_the_original_source(self):
        verdict = self.verify(self.plan)
        self.assertEqual(verdict.decision, "pass")
        self.assertEqual(len(self.coordinator.published.subject.requirements), 4)
        findings, coverage = self.validator_store.recorded_evidence
        self.assertFalse(findings)
        self.assertTrue(all(entry.status == "proven" and entry.evidence_refs for entry in coverage[0].entries))

    def test_original_source_changed_during_probe_cannot_publish(self):
        from unittest.mock import patch
        material, source = self.service.native_verification_source(
            self.result.task_id, self.result.workspace_result_digest, actor=self.actor)
        changed = dict(source)
        key = self.plan[0].requirement.key
        changed[key] = {**source[key], "statement": "changed original requirement"}
        with patch.object(self.service, "native_verification_source",
                          side_effect=[(material, source), (material, changed)]):
            with self.assertRaisesRegex(ContractError, "native_verification_source_stale"):
                self.verify(self.plan)
        self.assertIsNone(self.coordinator.published)

    def test_writer_context_cannot_be_replaced_by_driver(self):
        writer_context = self.coordinator.material["packet"].authority.prompt_template_digest
        self.verifier = replace(self.verifier, context_digest=writer_context)
        with self.assertRaisesRegex(ContractError, "validator_context_not_independent"):
            self.verify(self.plan)

    def test_missing_original_probe_cannot_pass(self):
        verdict = self.verify(self.plan[:-1])
        self.assertEqual(verdict.decision, "repair")
        self.assertEqual(len(self.coordinator.published.subject.requirements), 4)

    def test_plan_cannot_substitute_reduced_statement(self):
        changed = replace(self.plan[0], source_digest="f" * 64)
        with self.assertRaisesRegex(ContractError, "native_verification_source_mismatch"):
            self.verify((changed, *self.plan[1:]))
        self.assertIsNone(self.coordinator.published)

    def test_green_writer_but_broken_holdout_requires_repair(self):
        broken = replace(self.plan[0], probe=NativeBehaviorProbe("expected_43", "answer", "answer", "[]", "43"))
        verdict = self.verify((broken, *self.plan[1:]))
        self.assertEqual(verdict.decision, "repair")
