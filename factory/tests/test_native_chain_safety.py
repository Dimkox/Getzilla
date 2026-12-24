"""Pure lab harness guards: no real /run, database, or native writer."""
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

from factory.tests import native_writer_chain_case as chain


@unittest.skipUnless(sys.platform == "linux", "native lab mount and symlink semantics are Linux-only")
class NativeChainSafetyTest(unittest.TestCase):
    def test_independent_plan_is_bound_to_original_obligations(self):
        from getzilla_factory.contracts import canonical_digest, ContractError
        from factory.tests.product_workflow_fixture import FACTS

        kinds = {"acceptance_criteria": "acceptance_criterion", "invariants": "invariant",
                 "forbidden_outcomes": "forbidden_outcome"}
        source = {f"{kinds[group]}:{key}": {"id": key, "statement": statement}
                  for key, group, statement, _ in FACTS if key != "AC-002"}
        plan = chain.independent_holdout_plan(source, disjoint=False)
        self.assertEqual({item.requirement.key for item in plan}, set(source))
        self.assertTrue(all(item.source_digest == canonical_digest(source[item.requirement.key])
                            for item in plan))
        source["invariant:INV-001"]["statement"] = "Discard record identity."
        with self.assertRaisesRegex(ContractError, "native_lab_source_mismatch"):
            chain.independent_holdout_plan(source, disjoint=False)

    def test_lab_holdouts_execute_actual_identity_and_deletion_behavior(self):
        import subprocess
        from factory.tests.product_workflow_fixture import FACTS
        from factory.tests.test_semantic_bridge import bridge_material
        from getzilla_factory.execution_contracts import WorkspaceResultV1
        from getzilla_factory.launcher import anchor_result
        from getzilla_factory.native_verification import execute_native_probe

        kinds = {"acceptance_criteria": "acceptance_criterion", "invariants": "invariant",
                 "forbidden_outcomes": "forbidden_outcome"}
        source = {f"{kinds[group]}:{key}": {"id": key, "statement": statement}
                  for key, group, statement, _ in FACTS if key != "AC-002"}
        plan = chain.independent_holdout_plan(source, disjoint=False)
        with TemporaryDirectory() as work:
            root = Path(work).resolve()
            repo, scratch = root / "repo", root / "scratch"
            repo.mkdir()
            scratch.mkdir()
            (repo / "src").mkdir()

            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

            def commit(text):
                (repo / "src/retention.py").write_text(text)
                git("add", "src/retention.py")
                git("commit", "-qm", "result")
                return git("rev-parse", "HEAD")

            def anchored(head):
                facts = bridge_material()[3].to_dict(include_digest=False)
                facts["exact_head_sha"] = head
                result = WorkspaceResultV1.from_facts(facts)
                anchor_result(repo, result.task_id, result.run_id, head)
                return result

            git("init", "-q")
            git("config", "user.name", "test")
            git("config", "user.email", "test@example.invalid")
            base = commit(chain.BASE_SOURCE)
            good = anchored(commit(chain.A_SOURCE))
            observed = {item.requirement.requirement_id:
                        execute_native_probe(repo, scratch, good, base, item.probe)
                        for item in plan}
            self.assertTrue(all(value.passed for value in observed.values()))
            self.assertEqual(observed["AC-001"].base_status, 10)
            broken = anchored(commit(chain.A_SOURCE.replace("return None", "return record")))
            violation = next(item.probe for item in plan if item.requirement.requirement_id == "FORBID-001")
            self.assertFalse(execute_native_probe(repo, scratch, broken, base, violation).passed)

    def test_invalid_lab_never_constructs_database_fixture(self):
        class Probe(chain.NativeWriterChain):
            pass

        try:
            with mock.patch.dict(os.environ, {"GETZILLA_NATIVE_CHAIN_LAB": "0"}), mock.patch.object(
                    chain.postgres, "ExecutionPersistencePostgresTests") as database:
                with self.assertRaises(RuntimeError):
                    Probe.setUpClass()
                database.assert_not_called()
        finally:
            Probe.doClassCleanups()

    def test_existing_unrelated_symlink_is_never_removed(self):
        with TemporaryDirectory() as work:
            parent = Path(work) / "proxy"
            parent.symlink_to("unrelated")
            with self.assertRaises(FileExistsError):
                chain.create_lab_proxy_link(parent, Path(work) / "own")
            self.assertEqual(os.readlink(parent), "unrelated")
            parent.unlink()
            parent.write_text("unrelated")
            with self.assertRaises(FileExistsError):
                chain.create_lab_proxy_link(parent, Path(work) / "own")
            self.assertEqual(parent.read_text(), "unrelated")

    def test_cleanup_removes_only_own_unchanged_link(self):
        with TemporaryDirectory() as work:
            parent = Path(work) / "proxy"
            target = Path(work) / "own"
            cleanup = chain.create_lab_proxy_link(parent, target)
            self.assertEqual(os.readlink(parent), str(target))
            cleanup()
            self.assertFalse(os.path.lexists(parent))
            cleanup = chain.create_lab_proxy_link(parent, target)
            parent.unlink()
            parent.symlink_to("replacement")
            cleanup()
            self.assertEqual(os.readlink(parent), "replacement")
            parent.unlink()
            cleanup = chain.create_lab_proxy_link(parent, target)
            parent.unlink()
            parent.symlink_to(target)
            cleanup()
            self.assertEqual(os.readlink(parent), str(target))

    def test_private_run_preflight_rejects_host_shared_or_root(self):
        private = "42 1 0:42 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n"
        own = SimpleNamespace(st_uid=1234, st_mode=stat.S_IFDIR | 0o700, st_dev=os.makedev(0, 42))
        chain.validate_lab_run(private, own, 1234, True)
        for mountinfo, run_stat, uid, explicit in (
                (private, own, 1234, False),
                (private, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755, st_dev=os.makedev(0, 42)), 1234, True),
                (private.replace(" - ", " shared:2 - "), own, 1234, True),
                (private.replace("tmpfs tmpfs", "ext4 /dev/x"), own, 1234, True),
                (private, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700, st_dev=os.makedev(0, 42)), 0, True)):
            with self.subTest(mountinfo=mountinfo, uid=uid, explicit=explicit):
                with self.assertRaises(RuntimeError):
                    chain.validate_lab_run(mountinfo, run_stat, uid, explicit)
