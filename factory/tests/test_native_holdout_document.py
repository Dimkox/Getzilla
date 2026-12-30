"""Read-only holdout document custody; never an acceptance authority."""
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from getzilla_factory import native_holdout_document as holdout
from getzilla_factory.contracts import ContractError, canonical_digest


def holdout_data():
    record = {'id': 'AC-001', 'statement': 'independent fixture expectation'}
    item = {'requirement': {'kind': 'acceptance_criterion', 'requirement_id': 'AC-001'},
            'source_digest': canonical_digest(record),
            'probe': {'name':'scenario', 'module':'demo', 'function':'run',
                      'arguments_json':'[]', 'expected_json':'42'}}
    return dict(schema_version=1, repository_id='owner/repository', task_id='task',
                intent_digest='2'*64, input_head_sha='4'*40,
                bindings=[item], risk_level='low', diff_limit=10)


class NativeHoldoutDocumentTests(unittest.TestCase):
    def test_explicit_disabled_before_custody_read(self):
        with patch.object(holdout, '_read') as read:
            with self.assertRaisesRegex(ContractError, 'native_holdout_read_disabled'):
                holdout.read_pinned_native_holdout(None, None)
            read.assert_not_called()

    def test_absent_and_untrusted_file_refused(self):
        with TemporaryDirectory() as temp:
            path = Path(temp).resolve() / 'plan.json'
            raw = json.dumps(holdout_data()).encode()
            digest = sha256(raw).hexdigest()
            with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                holdout.read_pinned_native_holdout(path, digest, enabled=True)
            path.write_bytes(raw)
            path.chmod(0o666)
            with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                holdout.read_pinned_native_holdout(path, digest, enabled=True)

    def test_exact_pinned_bytes_and_mode_in_explicit_custody_fixture(self):
        raw = json.dumps(holdout_data()).encode()
        digest = sha256(raw).hexdigest()
        with TemporaryDirectory() as temp:
            path = Path(temp).resolve() / 'plan.json'
            path.write_bytes(raw)
            # Synthetic stat/custody only; not a claim of actual root ownership.
            with patch.object(holdout, '_verify_directory'), patch.object(holdout, '_read') as read:
                read.return_value = (raw, SimpleNamespace(st_uid=0, st_mode=0o100644))
                document = holdout.read_pinned_native_holdout(path, digest, enabled=True)
                self.assertEqual(document.document_digest, digest)
                with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                    holdout.read_pinned_native_holdout(path, 'a'*64, enabled=True)
                read.return_value = (raw, SimpleNamespace(st_uid=1000, st_mode=0o100644))
                with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                    holdout.read_pinned_native_holdout(path, digest, enabled=True)
                link = path.with_name('link.json')
                link.symlink_to(path)
                with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
                    holdout.read_pinned_native_holdout(link, digest, enabled=True)

    def test_closed_digest_and_exact_source_validation(self):
        data = holdout_data()
        raw = json.dumps(data).encode()
        document = holdout._parse_document(raw, sha256(raw).hexdigest())
        self.assertEqual(document.intent_digest, data['intent_digest'])
        self.assertNotIn('expected_json', repr(document))
        typed = holdout_data()
        typed["bindings"][0]["probe"].update(arguments_json='[{"$utc":"2026-12-25T00:00:00+00:00"}]',
            expected_json="null", utc_datetime_args=True, expected_value_error_sha256="e"*64)
        raw_typed = json.dumps(typed).encode()
        parsed = holdout._parse_document(raw_typed, sha256(raw_typed).hexdigest())
        self.assertTrue(parsed.bindings[0].probe.utc_datetime_args)
        self.assertEqual(parsed.bindings[0].probe.expected_value_error_sha256, "e"*64)

        holdout.match_original_source_records(document, {'acceptance_criterion:AC-001': {
            'id': 'AC-001', 'statement': 'independent fixture expectation'}})
        with self.assertRaisesRegex(ContractError, 'native_holdout_source_mismatch'):
            holdout.match_original_source_records(document, {'acceptance_criterion:AC-001': {
                'id': 'AC-001', 'statement': 'substituted'}})
        with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
            holdout._parse_document(raw, '9'*64)
        data['approved'] = True
        invalid = json.dumps(data).encode()
        with self.assertRaisesRegex(ContractError, 'native_holdout_document_invalid'):
            holdout._parse_document(invalid, sha256(invalid).hexdigest())


def plan_data():
    first = holdout_data()['bindings'][0]
    second = {'requirement': {'kind': 'acceptance_criterion', 'requirement_id': 'AC-002'},
              'source_digest': canonical_digest({'id': 'AC-002', 'statement': 'successor expectation'}),
              'probe': {'name':'successor', 'module':'demo', 'function':'run',
                        'arguments_json':'[]', 'expected_json':'43'}}
    return {'schema_version': 2, 'repository_id': 'owner/repository',
            'product_root': '11111111-1111-4111-8111-111111111111', 'graph_digest': '1'*64,
            'nodes': [{'node_key':'first', 'risk_level':'low', 'diff_limit':10, 'bindings':[first]},
                      {'node_key':'second', 'risk_level':'medium', 'diff_limit':20, 'bindings':[second]}]}


def plan_snapshot(*, continued=False):
    nodes = {'first': {'key':'first','depends_on':[],'covers':['AC-001']},
             'second': {'key':'second','depends_on':['first'],'covers':['AC-002']}}
    head = ('8' if continued else '4')*40
    context = {'head_sha':head, 'base_sha':{'first':'4'*40,'second':head},
               'intent_digests':{'first':'2'*64,'second':('9' if continued else '3')*64},
               'requirements':{'AC-001':{'id':'AC-001','statement':'independent fixture expectation'},
                               'AC-002':{'id':'AC-002','statement':'successor expectation'}}}
    accepted = {}
    if continued:
        context['observed_integration'] = {'merged_node':'first','operation_key':'d'*64,'current_head_sha':head}
        accepted['first'] = {'historical_integration':'d'*64}
    return {'graph_digest':'1'*64,'permission':'allow','source_current':True,'convergence':'pass',
            'bindings':{'first':'task-1','second':'rebound-task-2' if continued else 'old-task-2'},
            'accepted':accepted,'context':context},nodes


class NativeHoldoutPlanTests(unittest.TestCase):
    def plan(self, data=None):
        raw = json.dumps(plan_data() if data is None else data).encode()
        return holdout._parse_document(raw, sha256(raw).hexdigest())

    def test_selects_fresh_successor_only_after_exact_continuation(self):
        plan = self.plan()
        first = holdout._document_for_snapshot(plan,*plan_snapshot())
        self.assertEqual((first.task_id, first.intent_digest, first.input_head_sha), ('task-1','2'*64,'4'*40))
        self.assertEqual(first.bindings[0].probe.expected_json, '42')
        second = holdout._document_for_snapshot(plan,*plan_snapshot(continued=True))
        self.assertEqual((second.task_id, second.intent_digest, second.input_head_sha), ('rebound-task-2','9'*64,'8'*40))
        self.assertEqual(second.bindings[0].probe.expected_json, '43')
        self.assertNotEqual(first.document_digest, second.document_digest)
        self.assertEqual(second, holdout._document_for_snapshot(plan,*plan_snapshot(continued=True)))

    def test_plan_cannot_supply_dynamic_authority_or_change_source(self):
        data = plan_data()
        data['nodes'][1]['task_id'] = 'worker-chosen-task'
        with self.assertRaises(ContractError):
            self.plan(data)
        plan = self.plan()
        snapshot,nodes = plan_snapshot(continued=True)
        snapshot['context']['requirements']['AC-002']['statement'] = 'model substituted requirement'
        with self.assertRaises(ContractError):
            holdout._document_for_snapshot(plan,snapshot,nodes)
        snapshot,nodes = plan_snapshot(continued=True)
        snapshot['context']['observed_integration']['merged_node'] = 'second'
        with self.assertRaises(ContractError):
            holdout._document_for_snapshot(plan,snapshot,nodes)

    def test_second_node_without_integration_or_binding_is_not_selected(self):
        plan = self.plan()
        snapshot,nodes = plan_snapshot()
        snapshot['context']['intent_digests']['second'] = '9'*64
        snapshot['bindings']['second'] = 'rebound-task-2'
        self.assertEqual(holdout._document_for_snapshot(plan,snapshot,nodes).task_id, 'task-1')
        snapshot,nodes = plan_snapshot(continued=True)
        del snapshot['accepted']['first']
        with self.assertRaises(ContractError):
            holdout._document_for_snapshot(plan,snapshot,nodes)

    def test_closed_recovery_uses_original_published_first_identity_only(self):
        from datetime import datetime, timezone
        from unittest.mock import Mock
        from getzilla_factory.models import Actor
        from getzilla_factory.contracts import TaskIntakeV1
        from getzilla_factory.workflow import NativeWorkflowBoundary, predecessor_workflow_inputs, build_root_workflow_intakes
        from factory.tests.test_contracts import valid_intake

        plan=self.plan()
        now=datetime.now(timezone.utc)
        payload=valid_intake()
        payload['exact_base_sha']='4'*40
        payload['m0_authority'].update(observed_at=now.isoformat(),exact_head_sha='4'*40)
        for name in ('architecture','governance'):
            payload[name].update(exact_base_sha='4'*40,exact_head_sha='4'*40)
        root=TaskIntakeV1.from_dict(payload,now=now)
        actor=Actor('operator','operator',frozenset({'task:read','semantic:publish'}),frozenset({plan.repository_id}))
        current={'head':'8'*40,'route':{'session_id':'owner'},'authority':{'head_sha':'8'*40,'spec_digest':root.spec_digest},
                 'graph':{'graph_digest':plan.graph_digest,'tasks':[
                     {'key':'first','task_id':'native-1','depends_on':[],'covers':['AC-001']},
                     {'key':'second','task_id':'native-2','depends_on':['native-1'],'covers':['AC-002']}]},
                 'native':{'acceptance_criteria':list(plan_snapshot()[0]['context']['requirements'].values())}}
        previous=predecessor_workflow_inputs(current,'4'*40)
        publication={'root_task_id':plan.product_root,'graph_digest':plan.graph_digest,'authority_digest':previous['authority_digest'],
                     'nodes':{'first':'task-1','second':'old-task-2'}}
        nodes=[dict(node_key=key,repository_id=root.repository_id,source_type='api',
                    source_id=NativeWorkflowBoundary.source_id(root.change_id,key,plan.product_root),
                    source_digest=NativeWorkflowBoundary.intent_source_digest(plan.graph_digest,previous['authority_digest'],key),
                    route_id=root.route_id,change_id=root.change_id,exact_head_sha='4'*40,spec_digest=root.spec_digest,
                    acceptance_ids=[criterion]) for key,criterion in [('first','AC-001'),('second','AC-002')]]
        intake=dict(build_root_workflow_intakes(root,plan.product_root,{'nodes':nodes,'graph_digest':plan.graph_digest,
            'authority_digest':previous['authority_digest']},payload['m0_authority'],now=now))['first']
        port=Mock(root=Path.cwd())
        port.owner.return_value='owner'
        boundary=NativeWorkflowBoundary(Path.cwd(),plan.repository_id,verify_authority=lambda *_:False,
                                        product_root=plan.product_root,native_port=port)
        boundary._native_inputs=Mock(return_value=current)
        boundary.admitted_root=Mock(return_value=root)
        cursor=Mock()
        cursor.fetchone.side_effect=[None,(publication,),(intake.to_dict(),now)]
        recovered=holdout._closed_recovery_document(plan,boundary,cursor,actor)
        snapshot,graph=plan_snapshot()
        snapshot['context']['intent_digests']['first']=intake.intent_digest
        self.assertEqual(recovered,holdout._document_for_snapshot(plan,snapshot,graph))
        boundary.admitted_root.assert_called_once_with(cursor,previous,actor=actor,live=False,verify=False)
        cursor.fetchone.side_effect=[(True,)]
        with self.assertRaises(ContractError):
            holdout._closed_recovery_document(plan,boundary,cursor,actor)

    def test_resolver_requires_trusted_current_product_root_and_owner(self):
        from contextlib import nullcontext
        from unittest.mock import Mock
        from getzilla_factory.models import Actor
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import PostgresFactoryStore,PostgresSemanticCoordinatorStore
        from getzilla_factory.workflow import NativeWorkflowBoundary

        plan=self.plan()
        port=Mock(root=Path.cwd())
        port.owner.return_value='owner'
        port.locked.side_effect=nullcontext
        boundary=NativeWorkflowBoundary(Path.cwd(),plan.repository_id,verify_authority=lambda *_:False,
                                        product_root=plan.product_root,native_port=port)
        store=object.__new__(PostgresFactoryStore)
        store.workflow_boundary=boundary
        store._transaction=lambda:nullcontext(Mock())
        service=FactoryService(store,semantic_store=object.__new__(PostgresSemanticCoordinatorStore))
        actor=Actor('operator','operator',frozenset({'task:read','semantic:publish'}),frozenset({plan.repository_id}))
        snapshot,nodes=plan_snapshot()
        snapshot['owner']='owner'
        boundary._snapshot=Mock(return_value=(snapshot,nodes))
        first,recovery=holdout.resolve_native_holdout(service,plan,actor=actor)
        self.assertEqual(first.task_id,'task-1')
        self.assertFalse(recovery)
        snapshot,nodes=plan_snapshot(continued=True)
        snapshot['owner']='owner'
        boundary._snapshot.return_value=(snapshot,nodes)
        boundary._satisfied_dependency=Mock(return_value=True)
        second,recovery=holdout.resolve_native_holdout(service,plan,actor=actor)
        self.assertEqual(second.task_id,'rebound-task-2')
        self.assertFalse(recovery)
        boundary._satisfied_dependency.return_value=False
        with self.assertRaises(ContractError):
            holdout.resolve_native_holdout(service,plan,actor=actor)
        boundary._satisfied_dependency.return_value=True
        port.owner.return_value='different-owner'
        with self.assertRaises(ContractError):
            holdout.resolve_native_holdout(service,plan,actor=actor)
