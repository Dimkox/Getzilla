"""Product workspace preparation over the native adoption journal."""
import hashlib
from pathlib import Path
import sys
from unittest import mock

from tests.test_zero_git_adoption import _Case, git
from tests.test_existing_git_ingestion import tree_digest

ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, "path", [str(ROOT / "factory" / "src"), *sys.path]):
    from getzilla_factory.contracts import ContractError
    from getzilla_factory.product_bootstrap import WorkspaceAdoption, prepare_product_workspace
    from getzilla_factory.product_intake import normalize_product_intent

from getzilla import project_adoption
from getzilla.adoption_state import operation_id_for
from getzilla.project_ingestion import inspect_git_input
from getzilla.source_admission import plan_source
from getzilla.source_models import IngestPolicy


class ProductBootstrapTests(_Case):
    def setUp(self):
        super().setUp()
        content = "Retain the product sources.\n"
        self.intent = normalize_product_intent(
            {"goal": "retain sources", "documents": [{
                "id": "requirements", "version": "rev-1", "content": content,
                "sha256": hashlib.sha256(content.encode()).hexdigest(),
            }], "facts": [{"id": "AC-001", "document_id": "requirements", "locator": "L1"}]},
            {"outcome": "source workspace available", "users": ["operator"],
             "scenarios": [{"id": "import", "statement": "Open the workspace."}],
             "delivery_target": self.target.name, "assumptions": []},
        )
        self.policy = IngestPolicy()
        self.adoption = WorkspaceAdoption(
            plan_source, project_adoption.run_adoption, project_adoption.resume_adoption,
            project_adoption.get_adoption_status, inspect_git_input,
        )

    def prepare(self, **kwargs):
        return prepare_product_workspace(
            self.intent, self.target, source=self.source, policy=self.policy, adoption=self.adoption,
            home=ROOT, state_root=self.state, quiesced=True, **kwargs,
        )

    def test_empty_target_requires_approved_plan_then_resumes_same_operation(self):
        plan = self.prepare()
        self.assertEqual(plan.status, "PLAN_READY")
        self.assertFalse(self.target.exists())
        with self.assertRaisesRegex(ContractError, "workspace_plan_mismatch"):
            self.prepare(expected_digest="0" * 64)
        operation_id = operation_id_for(plan.plan_id)
        with mock.patch.object(project_adoption, "rename_noreplace", side_effect=RuntimeError("interrupted")):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                self.prepare(expected_digest=plan.plan_id)
        self.assertFalse(self.target.exists())
        same_operation = plan.plan_id[:32] + ("0" if plan.plan_id[32] != "0" else "1") + plan.plan_id[33:]
        with self.assertRaisesRegex(ContractError, "workspace_operation_mismatch"):
            self.prepare(expected_digest=same_operation, operation_id=operation_id)
        self.assertFalse(self.target.exists())
        resumed = self.prepare(expected_digest=plan.plan_id, operation_id=operation_id)
        self.assertEqual(resumed["operation_id"], operation_id)
        self.assertEqual(git(self.target, "rev-parse", "HEAD").strip(), resumed["managed_commit"])
        self.assertEqual(self.prepare(expected_digest=plan.plan_id, operation_id=operation_id), resumed)

    def test_resume_uses_published_target_after_checkpoint_interruption(self):
        plan = self.prepare()
        operation_id = operation_id_for(plan.plan_id)
        rename = project_adoption.rename_noreplace

        def interrupt_after_rename(staging, target):
            rename(staging, target)
            raise RuntimeError("interrupted after rename")

        with mock.patch.object(project_adoption, "rename_noreplace", side_effect=interrupt_after_rename):
            with self.assertRaisesRegex(RuntimeError, "interrupted after rename"):
                self.prepare(expected_digest=plan.plan_id)
        before = self.target.stat()
        committed = git(self.target, "rev-parse", "HEAD").strip()
        receipt = self.prepare(expected_digest=plan.plan_id, operation_id=operation_id)
        after = self.target.stat()
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(receipt["managed_commit"], committed)
        self.assertEqual(receipt["integrity_status"], "verified")

    def test_existing_repository_preserves_index_worktree_and_untracked_files(self):
        self.target.mkdir()
        git(self.target, "init", "-q")
        (self.target / "file.txt").write_text("committed\n")
        git(self.target, "add", "file.txt")
        git(self.target, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "base")
        (self.target / "file.txt").write_text("staged\n")
        git(self.target, "add", "file.txt")
        (self.target / "file.txt").write_text("unstaged\n")
        (self.target / "untracked.txt").write_text("untracked\n")
        before = tree_digest(self.target)
        baseline = self.prepare(existing_repository=self.target)
        self.assertEqual(baseline.state, "dirty")
        self.assertEqual(tree_digest(self.target), before)


    def test_adopted_workspace_runs_verified_native_publication_and_delivery_graph(self):
        from tests.test_intake_publication import PublicationTests

        requirements = "Retain records for seven days.\nPreserve the record identity.\nNever restore a deleted record.\n"
        source_path = self.source / "product-requirements.txt"
        source_path.write_bytes(requirements.encode())
        plan = self.prepare()
        self.assertFalse(self.target.exists())
        receipt = self.prepare(expected_digest=plan.plan_id)
        self.assertEqual(receipt["integrity_status"], "verified")
        adopted = self.target / source_path.name
        self.assertEqual(adopted.read_bytes(), requirements.encode())
        PublicationTests().exercise_verified_text_product_intake(self.target, adopted_requirements=adopted)
        self.assertEqual(source_path.read_bytes(), requirements.encode())
