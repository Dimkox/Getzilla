"""Actual PostgreSQL claim and Git preflight for an observed integration."""
import json
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from factory.tests import test_root_workflow_publish as t10
from factory.tests.test_execution_contracts import valid_packet
from getzilla_factory.execution_contracts import TaskPacketV1, native_writer_scope
from getzilla_factory.launcher import LauncherError, LocalWriterDispatch, anchor_result
from getzilla_factory.local_writer import LocalWriter
from getzilla_factory.service import FactoryService


class FirstMergeWriterPreflightTests(t10.FirstMergePostgresTests):
    def test_real_postgres_rebind_rolls_back_replays_and_exposes_only_successor(self):
        original = FactoryService.claim
        checked = []

        def claim(service, **kwargs):
            lease = original(service, **kwargs)
            candidate = kwargs.get("workflow_candidate")
            if candidate is None:
                return lease
            context = service.store.workflow_context(lease)
            parents = service.store.execution_parent_results(lease)
            self.assertEqual(len(parents), 1)
            a = parents[0]
            accepted = service.store.task_results(a['task_id'])[0]
            root = service.store.workflow_boundary.root
            anchor_result(root, a['task_id'], a['run_id'], accepted['exact_head_sha'])
            material = service.store.execution_material(lease, workflow_candidate=candidate)
            scope = native_writer_scope(context, lease.task_id, "b", material["exact_base_sha"],
                material["exact_head_sha"], material["acceptance_ids"], ("b.py",))
            data = valid_packet()
            data.update(task_id=lease.task_id, run_id=lease.run_id, owner=lease.owner,
                        fence=lease.fence, repository_id=material["repository_id"],
                        legacy_intent_digest=material["legacy_intent_digest"],
                        acceptance_ids=material["acceptance_ids"], limits=material["limits"])
            for name in ("exact_base_sha", "exact_head_sha", "route_id", "change_id", "spec_digest",
                         "architecture_digest", "governance_digest", "policy_digest"):
                data["authority"][name] = material[name]
            data["authority"]["prompt_template_digest"] = scope.digest
            data["capability_policy"]["allowed_paths"] = list(scope.files)
            data["provider"]["adapter_id"] = "getzilla-native"
            for stage in data["plan"]["stages"]:
                stage["wall_seconds"] = 1
            packet = TaskPacketV1.from_dict(data)
            dispatch = object.__new__(LocalWriterDispatch)
            dispatch.service = service
            dispatch.profile = SimpleNamespace(repository_root=root)
            starts, proof = dispatch._native_parent_dispatch(packet, context, parents)
            self.assertEqual(starts, (accepted['exact_head_sha'],))
            self.assertNotEqual(proof.parent_sha, proof.merge_sha)
            self.assertEqual(proof.merge_sha, context['head_sha'])
            wrong = replace(packet, authority=replace(packet.authority, exact_base_sha=proof.old_base_sha))
            with self.assertRaises(LauncherError):
                dispatch._native_parent_dispatch(wrong, context, parents)
            with self.assertRaises(LauncherError):
                dispatch._native_parent_dispatch(replace(packet, legacy_intent_digest='f' * 64), context, parents)
            with self.assertRaises(LauncherError):
                dispatch._native_parent_dispatch(packet, context, (dict(a, result_digest='f' * 64),))
            foreign = dict(context, factory_bindings=dict(context['factory_bindings'], a='another-task'))
            with self.assertRaises(LauncherError):
                dispatch._native_parent_dispatch(packet, foreign, parents)
            # Actual writer process on the detached, exact integrated Git tree.
            # The command is a deterministic lab fixture, not a model response.
            with TemporaryDirectory(prefix="t10-writer-") as directory:
                lab = Path(directory)
                command = lab / "writer.py"
                command.write_text("import json,sys\nfrom pathlib import Path\n"
                    "task=json.load(sys.stdin)\n"
                    "assert task['parent_results'][0]['task_id'] == " + repr(a["task_id"]) + "\n"
                    "assert Path('payload.txt').read_text() == 'head'\n"
                    "Path('b.py').write_text('def answer():\\n    return 42\\n')\n")
                writer = LocalWriter(root, lab / "runs", (sys.executable, str(command)),
                                     (scope.red, scope.green), native_regression=True)
                result = writer.run(packet, scope.prompt, parent_results=parents, parent_starts=starts,
                                    integrated_parent=proof)
                self.assertEqual(result.status, "checks_passed", result.report.read_text())
                self.assertEqual(dispatch._verified_parent_starts(parents), starts)
                self.assertEqual(writer._git(root, "rev-parse", result.result_head_sha + "^").decode().strip(),
                                 proof.merge_sha)
                self.assertIn(b"b.py", result.patch.read_bytes())
                self.assertNotIn(b"payload.txt", result.patch.read_bytes())
                facts = json.loads(result.report.read_text())
                self.assertEqual([item["returncode"] for item in facts["checks"]], [1, 0])
                self.assertEqual(writer.run(packet, scope.prompt, parent_results=parents, parent_starts=starts,
                                            integrated_parent=proof).result_head_sha, result.result_head_sha)
                writer._git(root, "worktree", "remove", str(result.workspace))
            checked.append(proof)
            return lease

        with patch.object(FactoryService, 'claim', new=claim):
            super().test_real_postgres_rebind_rolls_back_replays_and_exposes_only_successor()
        self.assertEqual(len(checked), 1)


class IntegratedParentGitPreflightTests(unittest.TestCase):
    def test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow(self):
        # Compose the existing exact transaction fixture without inheriting and
        # rediscovering its six unrelated test cases as undeclared duplicates.
        scenario = t10.FirstMergeTransactionTests("test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow")
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        scenario.test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow()
        state, _ = scenario.boundary._snapshot(scenario.cursor)
        context = state['context']
        parents = scenario.boundary.parent_results(scenario.cursor, scenario.new_b, 'worker')
        a = parents[0]
        root = scenario.boundary.root
        head = scenario.fixture.value.head_sha
        anchor_result(root, a['task_id'], a['run_id'], head)
        dispatch = object.__new__(LocalWriterDispatch)
        dispatch.service = SimpleNamespace(store=SimpleNamespace(task_results=lambda _: [
            dict(run_id=a['run_id'], fence=a['fence'], workspace_result_digest=a['result_digest'],
                 terminal_stage='completed', exact_head_sha=head)]))
        dispatch.profile = SimpleNamespace(repository_root=root)
        data = valid_packet()
        data.update(task_id=scenario.new_b, legacy_intent_digest=context['intent_digests']['b'])
        data['authority'].update(exact_head_sha=context['head_sha'], exact_base_sha=context['base_sha']['b'])
        packet = TaskPacketV1.from_dict(data)
        starts, proof = dispatch._native_parent_dispatch(packet, context, parents)
        self.assertEqual(starts, (head,))
        self.assertEqual(proof.merge_sha, scenario.fixture.expectation.merge_sha)
        self.assertEqual(proof.merge_tree, scenario.fixture.expectation.merge_tree)
        wrong = replace(packet, authority=replace(packet.authority, exact_base_sha=proof.old_base_sha))
        with self.assertRaises(LauncherError):
            dispatch._native_parent_dispatch(wrong, context, parents)
        with self.assertRaises(LauncherError):
            dispatch._native_parent_dispatch(packet, context, (dict(a, result_digest='f' * 64),))
        with self.assertRaises(LauncherError):
            dispatch._native_parent_dispatch(packet, context, ())
        foreign = dict(context, factory_bindings=dict(context['factory_bindings'], a='another-task'))
        with self.assertRaises(LauncherError):
            dispatch._native_parent_dispatch(packet, foreign, parents)
