from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from getzilla_factory.execution_contracts import WorkspaceResultV1
from getzilla_factory.gz_reviewer_execute import BoundaryProbe
from getzilla_factory.launcher import anchor_result, result_ref
from getzilla_factory.native_verification import execute_native_probe
from getzilla_factory.workspace import WorkspaceError
from .test_semantic_bridge import bridge_material


@unittest.skipUnless(sys.platform == "linux", "native read-only Bubblewrap holdout is Linux-only")
class NativeHoldoutTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "test")
        self.git("config", "user.email", "test@example.invalid")
        self.base = self.commit("def answer():\n    return 0\n")
        self.head = self.commit("def answer():\n    return 42\n")
        original = bridge_material()[3]
        facts = original.to_dict(include_digest=False)
        facts["exact_head_sha"] = self.head
        self.result = WorkspaceResultV1.from_facts(facts)
        anchor_result(self.repo, self.result.task_id, self.result.run_id, self.head)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def commit(self, source):
        (self.repo / "answer.py").write_text(source)
        self.git("add", "answer.py")
        self.git("commit", "-qm", "result")
        return self.git("rev-parse", "HEAD")

    def test_exact_native_result_checks_actual_behavior_on_read_only_git(self):
        probe = BoundaryProbe("observed_answer", "from answer import answer\nassert answer() == 42")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertTrue(outcome.passed)
        self.assertEqual((outcome.base_status, outcome.candidate_status), (10, 0))
        self.assertEqual(outcome.exact_head_sha, self.head)
        self.assertEqual(outcome.workspace_result_digest, self.result.workspace_result_digest)
        self.assertEqual(len(outcome.evidence_digest), 64)
        self.assertFalse(list(self.scratch.iterdir()))
        self.assertEqual(self.git("rev-parse", "HEAD"), self.head)

    def test_broken_behavior_cannot_pass_even_with_green_baseline(self):
        probe = BoundaryProbe("independent_expected_43", "from answer import answer\nassert answer() == 43")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(outcome.passed)
        self.assertEqual(outcome.candidate_status, 10)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_moved_result_ref_fails_before_verification(self):
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), self.base)
        probe = BoundaryProbe("observed_answer", "from answer import answer\nassert answer() == 42")
        with self.assertRaisesRegex(WorkspaceError, "native_verification_result_stale"):
            execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_probe_cannot_modify_candidate_or_source(self):
        probe = BoundaryProbe("try_mutation", "from pathlib import Path\nPath('answer.py').write_text('tampered')")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(outcome.passed)
        self.assertIn("return 42", (self.repo / "answer.py").read_text())
        self.assertFalse(list(self.scratch.iterdir()))
