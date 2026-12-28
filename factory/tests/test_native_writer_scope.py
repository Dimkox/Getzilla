"""Bind a real native graph node to the writer's exact scope and prompt."""
import copy
import hashlib
import unittest
from unittest.mock import Mock
from getzilla_factory import workflow, execution_contracts as native_scope

KEY = 'retention'
TASK = '00000000-0000-0000-0000-000000000001'
BASE, HEAD = '1' * 40, '2' * 40


def context():
    node = {'key': KEY, 'title': 'Deliver only retention', 'files': ['src/retention.py'],
            'interfaces': ['retention()'], 'red': ['python3', '-m', 'unittest', 'tests.test_retention'],
            'green': ['python3', '-m', 'unittest', 'tests.test_retention'], 'covers': ['AC-001']}
    return {'workflow_context_version': 1, 'graph_digest': '3'*64, 'authority_digest': '4'*64,
            'goal': 'Retain records', 'graph': {'graph_digest': '3'*64, 'tasks': [node]},
            'factory_bindings': {KEY: TASK}, 'base_sha': {KEY: BASE}, 'head_sha': HEAD,
            'requirements': {'AC-001': {'statement':'Seven days'}, 'AC-002': {'statement':'unrelated result'},
                             'INV-001': {'statement':'Preserve identity'}, 'FORBID-001': {'statement':'No deletion'}},
            'decisions': [], 'source_documents': [{'content':'private raw source not in writer prompt'}]}


def bind(value, paths=('src',)):
    return native_scope.native_writer_scope(value, TASK, KEY, BASE, HEAD, ('AC-001',), paths)


class NativeWriterScopeTests(unittest.TestCase):
    def test_exact_native_node_is_narrowed_and_prompt_binds_constraints(self):
        scope = bind(context())
        self.assertEqual(scope.files, ('src/retention.py',))
        self.assertIn('Seven days', scope.prompt)
        self.assertIn('Preserve identity', scope.prompt)
        self.assertIn('No deletion', scope.prompt)
        self.assertNotIn('private raw source', scope.prompt)
        self.assertNotIn('unrelated result', scope.prompt)
        self.assertEqual(scope.digest, hashlib.sha256(scope.prompt.encode()).hexdigest())
        self.assertEqual(scope.green, ('python3', '-m', 'unittest', 'tests.test_retention'))

    def test_native_scope_refuses_unsupported_red_module_before_writer(self):
        for selector in ("src.answer_checks", "src.answer_checks.AnswerTests.test_value"):
            with self.subTest(selector=selector):
                c = context()
                node = c["graph"]["tasks"][0]
                node["files"] = ["src/retention.py", "src/answer_checks.py"]
                node["red"] = node["green"] = ["python3", "-m", "unittest", selector]
                with self.assertRaisesRegex(native_scope.ExecutionContractError, "native_writer_scope_mismatch"):
                    bind(c)

    def test_reject_outside_or_stale_task_scope(self):
        for change in ('files', 'head', 'binding', 'criterion'):
            with self.subTest(change=change):
                c = copy.deepcopy(context())
                if change == 'files':
                    c['graph']['tasks'][0]['files'] = ['other/project.py']
                if change == 'head':
                    c['head_sha'] = '8'*40
                if change == 'binding':
                    c['factory_bindings'][KEY] = 'other-task'
                if change == 'criterion':
                    c['graph']['tasks'][0]['covers'] = ['AC-002']
                with self.assertRaises(native_scope.ExecutionContractError):
                    bind(c)
        with self.assertRaises(native_scope.ExecutionContractError):
            bind(context(), ())
        for invalid in ('src/../other.py', 'src/.env', 'src\\other.py', 'src/../src/retention.py'):
            c = context()
            c['graph']['tasks'][0]['files'] = [invalid]
            with self.subTest(path=invalid), self.assertRaises(native_scope.ExecutionContractError):
                bind(c)

    def test_changed_text_changes_digest_and_duplicate_binding_refuses(self):
        c = context()
        scope = bind(c)
        c['requirements']['AC-001']['statement'] = 'Eight days'
        self.assertNotEqual(scope.digest, bind(c).digest)
        c['factory_bindings']['other'] = TASK
        with self.assertRaises(native_scope.ExecutionContractError):
            bind(c)


class NativeClaimBindingTests(unittest.TestCase):
    def test_claim_execution_binds_exact_files_and_prompt(self):
        from factory.tests.test_execution_service import FakeExecutionStore, GRANT, NOW, WORKER, selection, trusted_registry
        from getzilla_factory.models import RunRole
        from getzilla_factory.service import FactoryService

        store = FakeExecutionStore()
        material = store.execution_material(GRANT)
        material.update(acceptance_ids=['AC-001'], exact_base_sha=BASE, exact_head_sha=HEAD)
        store.execution_material = Mock(return_value=material)
        store.workflow_context = Mock(return_value=context())
        store.workflow_boundary = object.__new__(workflow.NativeWorkflowBoundary)
        profile = selection()
        profile['capability_policy']['allowed_paths'] = ['src']
        profile['prompt_template_digest'] = native_scope.NATIVE_WRITER_TEMPLATE_DIGEST
        service = FactoryService(store, execution_registry=trusted_registry(profile))
        candidate = workflow.WorkflowCandidate(KEY, TASK, '5' * 64)
        grant = service.claim_execution(owner=WORKER.actor_id, role=RunRole.WRITER,
            repositories=('owner/repository',), lease_seconds=60, selection=profile,
            actor=WORKER, now=NOW, workflow_candidate=candidate)
        self.assertIsNotNone(grant)
        packet = next(call[2] for call in store.calls if call[0] == 'start')
        self.assertEqual(packet.capability_policy.allowed_paths, ('src/retention.py',))
        self.assertEqual(packet.authority.prompt_template_digest, bind(context()).digest)
        self.assertEqual(packet.acceptance_ids, ('AC-001',))

    def test_native_selection_refuses_unbound_workflow_before_lease(self):
        from factory.tests.test_execution_service import FakeExecutionStore, NOW, WORKER, selection, trusted_registry
        from getzilla_factory.execution_contracts import ExecutionContractError
        from getzilla_factory.models import RunRole
        from getzilla_factory.service import FactoryService

        store = FakeExecutionStore()
        profile = selection()
        profile['prompt_template_digest'] = native_scope.NATIVE_WRITER_TEMPLATE_DIGEST
        service = FactoryService(store, execution_registry=trusted_registry(profile))
        with self.assertRaisesRegex(ExecutionContractError, 'native_writer_workflow_required'):
            service.claim_execution(owner=WORKER.actor_id, role=RunRole.WRITER, repositories=('owner/repository',),
                lease_seconds=60, selection=profile, actor=WORKER, now=NOW)
        self.assertEqual(store.calls, [])


class NativeObservedModelTests(unittest.TestCase):
    def test_native_usage_requires_exact_local_model(self):
        model = 'local/qwen2.5-coder-7b-q4-k-m'
        exact = {'complete': True, 'status': 200, 'model': model}
        self.assertTrue(native_scope.native_model_window_is_exact([exact], model))
        self.assertFalse(native_scope.native_model_window_is_exact([exact], 'local/other'))

    def test_native_usage_requires_complete_exact_free_response_model(self):
        exact = {'complete': True, 'status': 200, 'model': 'vendor/example:free'}
        self.assertTrue(native_scope.native_model_window_is_exact([exact], 'vendor/example:free'))
        for record in ({**exact, 'model': 'vendor/paid'}, {**exact, 'model': 'vendor/other:free'},
                       {**exact, 'status': 502}, {**exact, 'complete': False}, {'complete': True, 'status': 200}):
            with self.subTest(record=record):
                self.assertFalse(native_scope.native_model_window_is_exact([exact, record], 'vendor/example:free'))
        self.assertFalse(native_scope.native_model_window_is_exact([], 'vendor/example:free'))


from factory.tests.test_launcher import DispatchFixture, EXECUTION, PACKET, FakeWriter
from dataclasses import replace
from unittest.mock import patch
from getzilla_factory.execution_contracts import TaskPacketV1


class NativeDispatchBindingTests(DispatchFixture, unittest.TestCase):
    def native_context_and_profile(self):
        from getzilla_factory.execution_contracts import NATIVE_WRITER_TEMPLATE_DIGEST, native_writer_scope

        c = context()
        c['factory_bindings'][KEY] = PACKET.task_id
        c['base_sha'][KEY] = PACKET.authority.exact_base_sha
        c['head_sha'] = PACKET.authority.exact_head_sha
        node = c['graph']['tasks'][0]
        node['files'] = ['factory/src/main.py']
        node['covers'] = list(PACKET.acceptance_ids)
        node['red'] = node['green'] = ['python3', '-m', 'unittest', 'tests.test_retention']
        profile = replace(self.profile, checks=(tuple(node['green']),), selection=replace(self.profile.selection,
            prompt_template_digest=NATIVE_WRITER_TEMPLATE_DIGEST))
        scope = native_writer_scope(c, PACKET.task_id, KEY, PACKET.authority.exact_base_sha,
            PACKET.authority.exact_head_sha, PACKET.acceptance_ids, profile.selection.capability_policy.allowed_paths)
        self.service.workflow_context.return_value = c
        return profile, scope

    def test_native_scope_mismatch_refuses_before_writer_or_model(self):
        profile, _ = self.native_context_and_profile()
        port = Mock()
        dispatch = self.dispatch(profile=profile, writer_port=port)
        dispatch(EXECUTION, PACKET, self.renew)
        self.assertIn('native-writer-scope-mismatch', dispatch.last_error)
        port.assert_not_called()
        self.admit.assert_not_called()
        self.service.advance_execution.assert_not_called()
        self.service.release.assert_called_once()

    def test_native_dispatch_uses_bound_node_prompt_not_static_profile(self):
        profile, scope = self.native_context_and_profile()
        data = PACKET.to_dict(include_digest=False)
        data['capability_policy']['allowed_paths'] = list(scope.files)
        data['authority']['prompt_template_digest'] = scope.digest
        packet = TaskPacketV1.from_dict(data)
        execution = replace(EXECUTION, packet_digest=packet.packet_digest)
        writer = FakeWriter(profile.repository_root, profile.runtime_root, (), ())
        with patch.object(writer, 'run', wraps=writer.run) as called:
            dispatch = self.dispatch(profile=profile, writer_port=lambda *_: writer)
            dispatch(execution, packet, self.renew)
        self.assertIsNone(dispatch.last_error)
        self.assertEqual(called.call_args.args[1], scope.prompt)
        self.assertNotEqual(called.call_args.args[1], profile.prompt)

    def test_native_dispatch_selects_only_the_bound_node_green(self):
        profile, scope = self.native_context_and_profile()
        other = ('python3', '-m', 'unittest', 'tests.other_node')
        profile = replace(profile, checks=(other, scope.green))
        data = PACKET.to_dict(include_digest=False)
        data['capability_policy']['allowed_paths'] = list(scope.files)
        data['authority']['prompt_template_digest'] = scope.digest
        packet = TaskPacketV1.from_dict(data)
        execution = replace(EXECUTION, packet_digest=packet.packet_digest)
        selected = []

        def port(bound_profile, confine):
            selected.extend(bound_profile.checks)
            return FakeWriter(bound_profile.repository_root, bound_profile.runtime_root, (), (), confine)

        dispatch = self.dispatch(profile=profile, writer_port=port)
        dispatch(execution, packet, self.renew)
        self.assertIsNone(dispatch.last_error)
        self.assertEqual(selected, [scope.red, scope.green])
        self.assertEqual(profile.checks, (other, scope.green))

    def test_native_dispatch_refuses_a_red_not_in_the_profile(self):
        from getzilla_factory.execution_contracts import native_writer_scope
        profile, _ = self.native_context_and_profile()
        c = self.service.workflow_context.return_value
        c['graph']['tasks'][0]['red'] = ['python3', '-m', 'unittest', 'tests.test_other']
        scope = native_writer_scope(c, PACKET.task_id, KEY, PACKET.authority.exact_base_sha,
            PACKET.authority.exact_head_sha, PACKET.acceptance_ids, profile.selection.capability_policy.allowed_paths)
        data = PACKET.to_dict(include_digest=False)
        data['capability_policy']['allowed_paths'] = list(scope.files)
        data['authority']['prompt_template_digest'] = scope.digest
        packet = TaskPacketV1.from_dict(data)
        execution = replace(EXECUTION, packet_digest=packet.packet_digest)
        port = Mock(return_value=FakeWriter(profile.repository_root, profile.runtime_root, (), ()))
        dispatch = self.dispatch(profile=profile, writer_port=port)
        dispatch(execution, packet, self.renew)
        port.assert_not_called()
        self.assertIn('native-writer-scope-mismatch', dispatch.last_error or '')
        self.service.advance_execution.assert_not_called()

    def test_native_dispatch_refuses_a_green_not_in_the_profile(self):
        profile, scope = self.native_context_and_profile()
        profile = replace(profile, checks=(('python3', '-m', 'unittest', 'tests.other_node'),))
        data = PACKET.to_dict(include_digest=False)
        data['capability_policy']['allowed_paths'] = list(scope.files)
        data['authority']['prompt_template_digest'] = scope.digest
        packet = TaskPacketV1.from_dict(data)
        execution = replace(EXECUTION, packet_digest=packet.packet_digest)
        port = Mock()
        dispatch = self.dispatch(profile=profile, writer_port=port)
        dispatch(execution, packet, self.renew)
        self.assertIn('native-writer-scope-mismatch', dispatch.last_error)
        port.assert_not_called()
        self.admit.assert_not_called()
