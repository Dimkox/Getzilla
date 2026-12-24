"""Actual PostgreSQL claim and Git preflight for an observed integration."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from factory.tests import test_root_workflow_publish as t10
from factory.tests.test_execution_contracts import valid_packet
from getzilla_factory.execution_contracts import TaskPacketV1
from getzilla_factory.launcher import LauncherError, LocalWriterDispatch, anchor_result
from getzilla_factory.service import FactoryService


class FirstMergeWriterPreflightTests(t10.FirstMergePostgresTests):
    def test_real_postgres_rebind_rolls_back_replays_and_exposes_only_successor(self):
        original = FactoryService.claim
        checked = []

        def claim(service, **kwargs):
            lease = original(service, **kwargs)
            context = service.store.workflow_context(lease)
            parents = service.store.execution_parent_results(lease)
            self.assertEqual(len(parents), 1)
            a = parents[0]
            accepted = service.store.task_results(a['task_id'])[0]
            root = service.store.workflow_boundary.root
            anchor_result(root, a['task_id'], a['run_id'], accepted['exact_head_sha'])
            data = valid_packet()
            data.update(task_id=lease.task_id, run_id=lease.run_id, owner=lease.owner,
                        fence=lease.fence, legacy_intent_digest=context['intent_digests']['b'])
            data['authority'].update(exact_head_sha=context['head_sha'], exact_base_sha=context['base_sha']['b'])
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
            checked.append(proof)
            return lease

        with patch.object(FactoryService, 'claim', new=claim):
            super().test_real_postgres_rebind_rolls_back_replays_and_exposes_only_successor()
        self.assertEqual(len(checked), 1)


class IntegratedParentGitPreflightTests(t10.FirstMergeTransactionTests):
    def test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow(self):
        super().test_exact_merge_rebinds_unspent_successor_and_unlocks_same_workflow()
        state, _ = self.boundary._snapshot(self.cursor)
        context = state['context']
        parents = self.boundary.parent_results(self.cursor, self.new_b, 'worker')
        a = parents[0]
        root = self.boundary.root
        head = self.fixture.value.head_sha
        anchor_result(root, a['task_id'], a['run_id'], head)
        dispatch = object.__new__(LocalWriterDispatch)
        dispatch.service = SimpleNamespace(store=SimpleNamespace(task_results=lambda _: [
            dict(run_id=a['run_id'], fence=a['fence'], workspace_result_digest=a['result_digest'],
                 terminal_stage='completed', exact_head_sha=head)]))
        dispatch.profile = SimpleNamespace(repository_root=root)
        data = valid_packet()
        data.update(task_id=self.new_b, legacy_intent_digest=context['intent_digests']['b'])
        data['authority'].update(exact_head_sha=context['head_sha'], exact_base_sha=context['base_sha']['b'])
        packet = TaskPacketV1.from_dict(data)
        starts, proof = dispatch._native_parent_dispatch(packet, context, parents)
        self.assertEqual(starts, (head,))
        self.assertEqual(proof.merge_sha, self.fixture.expectation.merge_sha)
        self.assertEqual(proof.merge_tree, self.fixture.expectation.merge_tree)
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
