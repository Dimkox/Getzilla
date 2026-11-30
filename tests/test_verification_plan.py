"""NEW pure obligation/source controls; no project workload or security inventory runs."""
from __future__ import annotations

import os
from tests._support import project_copy

import copy
import ast
import hashlib
from datetime import datetime, timedelta, timezone
import importlib
import importlib.util
import contextlib
import io
from pathlib import Path
import tempfile
import sys
from types import ModuleType
import unittest
from unittest import mock
import zipfile
import zipimport

from getzilla import quality_gates

NOW = datetime(2026, 11, 9, tzinfo=timezone.utc)


class RequiredPlanTests(unittest.TestCase):
    def test_explicit_unconfigured_scenario_cannot_vanish_from_requirement_plan(self):
        api = self.api()
        self.assertTrue(callable(getattr(api, 'declared_check_obligations', None)))
        document = {'acceptance_criteria': [{'id': 'AC-001', 'statement': 'approved public API outcome',
                    'evidence': [{'attestation': 'check:tool:public-api'}]}]}
        rows = api.declared_check_obligations(document)
        self.assertEqual([(row['check_id'], row['requirement_ids'], row['applicability']) for row in rows],
                         [('tool:public-api', ['AC-001'], 'required')])
        with mock.patch.object(api, 'policy_binding', return_value={'digest': 'a' * 64}):
            plan = api.build_required_plan(Path('.'), mode='fast', context={}, source={}, inventory={},
                                          risk={}, selection={}, extra_obligations=rows)
        self.assertTrue(self.gaps(plan, []))
        result = {'name': 'tool:public-api', 'status': 'pass', 'details': []}
        api.bind_result(plan, result)
        self.assertTrue(self.gaps(plan, [result]))
        rows = api.declared_check_obligations(document, available={'tool:public-api'})
        with mock.patch.object(api, 'policy_binding', return_value={'digest': 'a' * 64}):
            plan = api.build_required_plan(Path('.'), mode='fast', context={}, source={}, inventory={},
                                          risk={}, selection={}, extra_obligations=rows)
        result = {'name': 'tool:public-api', 'status': 'pass', 'details': []}
        api.bind_result(plan, result)
        self.assertEqual(self.gaps(plan, [result]), [])
        self.assertEqual(api.declared_check_obligations({'acceptance_criteria': []}), [])

    def test_malformed_and_duplicate_check_declarations_refuse_without_callbacks(self):
        api = self.api()
        for values in (['check:'], ['check:tool:owned', 'check:tool:owned'], ['check:invalid name']):
            spec = {'acceptance_criteria': [{'id': 'AC-001', 'evidence': [{'attestation': value} for value in values]}]}
            with self.subTest(values=values), self.assertRaises(ValueError):
                api.declared_check_obligations(spec)

    def test_claimed_criterion_reference_requires_exact_planned_source_observations(self):
        api = self.api()
        reference = 'tests/test_owned.py::Owned::test_required'
        owned = {'tests/test_owned.py': {'sha256': 'a' * 64, 'module': 'tests.test_owned',
                                       'classes': {'Owned': ['test_required']}, 'functions': []}}
        item = api.obligation('criterion-tests', expected_tests=[reference], evidence={'test_sources': owned})
        with mock.patch.object(api, 'policy_binding', return_value={'digest': 'a' * 64}):
            plan = api.build_required_plan(Path('.'), mode='fast', context={}, source={}, inventory={},
                                          risk={}, selection={}, extra_obligations=[item])
        report = {'schema_version': 1, 'kind': 'criterion-test-execution', 'source': owned,
                  'references': {reference: ['tests.test_owned.Owned.test_required']},
                  'tests': [{'id': 'tests.test_owned.Owned.test_required', 'status': 'pass'}],
                  'verified_references': [reference]}
        result = {'name': 'criterion-tests', 'status': 'pass', 'details': [copy.deepcopy(report)]}
        api.bind_result(plan, result)
        self.assertEqual(self.gaps(plan, [result]), [])
        result['details'][0]['source']['tests/test_owned.py']['sha256'] = 'b' * 64
        self.assertTrue(self.gaps(plan, [result]))

    def test_hydrated_historical_report_is_readable_but_cannot_qualify_without_plan(self):
        from getzilla import receipts
        receipt = {'schema_version': 1, 'route_id': 'owned', 'kind': 'verification', 'status': 'pass',
                   'created_at': NOW.isoformat(), 'tree_fingerprint': 'a' * 64, 'report': None,
                   'details': {'status': 'pass', 'mode': 'fast', 'checks': []}, 'criterion_ids': [],
                   'spec_digest': None, 'spec_fingerprint': None}
        route = {'route_id': 'owned', 'required_evidence': ['verification']}
        with contextlib.ExitStack() as patches:
            patches.enter_context(mock.patch('getzilla.continuity.scope_gaps', return_value=[]))
            patches.enter_context(mock.patch('getzilla.continuity.receipt_context_current', return_value=True))
            for name, value in (('get_receipt', receipt), ('_escalated_evidence', []), ('_waived_evidence', []),
                                ('_active_spec_binding', None), ('active_architecture_binding', None),
                                ('active_governance_binding', None)):
                patches.enter_context(mock.patch.object(receipts, name, return_value=value))
            gaps = receipts.validate_evidence(Path('.'), route, current_fingerprint='a' * 64)
        self.assertTrue(any('required plan' in gap for gap in gaps), gaps)
        self.assertEqual(receipt['details'], {'status': 'pass', 'mode': 'fast', 'checks': []})

    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.verification_plan'),
                             'required plan source contract is absent')
        return importlib.import_module('getzilla.verification_plan')

    def plan(self, *, source=None, required=True, refs=()):
        api = self.api()
        obligation = api.obligation('public-check', required=required,
                                    evidence={} if required else {'kind': 'source-proof', 'empty': True},
                                    expected_tests=list(refs))
        obligation['data_sources'] = [] if source is None else [source]
        with mock.patch.object(api, 'policy_binding', return_value={
                'schema_version': 1, 'digest': '1' * 64, 'inputs': {},
                'implementation': {'owned-policy.py': '2' * 64}}):
            return api.build_required_plan(Path('.'), mode='fast', context={'version': 1, 'variant': 'owned'},
                source={'head': 'a' * 40, 'tree': 'b' * 40, 'fingerprint': 'c' * 64, 'base': ['d' * 40]},
                inventory={'complete': True, 'paths': [], 'digest': 'e' * 64},
                risk={'status': 'complete', 'risk': 'medium'}, selection={'mode': 'fast'},
                extra_obligations=[obligation])

    def result(self, plan, status='pass'):
        result = {'name': 'public-check', 'status': status, 'details': []}
        self.api().bind_result(plan, result)
        return result

    def gaps(self, plan, results, **kwargs):
        return self.api().plan_gaps(plan, results, current_binding=kwargs.pop('binding', plan['binding']),
                                   now_utc=kwargs.pop('now', NOW),
                                   data_source_validator=kwargs.pop('validator', lambda source, **options: True),
                                   **kwargs)

    def test_legacy_quality_gate_defaults_cannot_qualify_new_results(self):
        gate = quality_gates.evaluate_quality_gate(mode='fast', checks=[{'name': 'public-check', 'status': 'pass'}])
        self.assertEqual(gate.status, 'fail')

    def test_duplicate_result_cannot_overwrite_an_earlier_refusal(self):
        gate = quality_gates.evaluate_quality_gate(mode='fast', checks=[
            {'name': 'public-check', 'status': 'fail'}, {'name': 'public-check', 'status': 'pass'}])
        self.assertEqual(gate.status, 'fail')

    def test_plan_result_matrix_refuses_missing_duplicate_skip_unknown_and_stale(self):
        plan = self.plan()
        result = self.result(plan)
        self.assertEqual(self.gaps(plan, [result]), [])
        for results in ([], [result, result], [self.result(plan, 'skip')], [self.result(plan, 'unknown')]):
            with self.subTest():
                self.assertTrue(self.gaps(plan, results))
        current = copy.deepcopy(plan['binding'])
        current['source']['head'] = 'f' * 40
        self.assertTrue(self.gaps(plan, [result], binding=current))

    def test_current_clock_and_trusted_validator_are_mandatory_even_without_feeds(self):
        plan = self.plan()
        self.assertTrue(self.gaps(plan, [self.result(plan)], validator=None))
        self.assertTrue(self.gaps(plan, [self.result(plan)], now=NOW.replace(tzinfo=None)))

    def test_source_proven_not_applicable_is_exact_not_a_generic_skip(self):
        plan = self.plan(required=False)
        result = self.result(plan, 'skip')
        self.assertEqual(self.gaps(plan, [result]), [])
        result['details'][0]['applicability'] = {'kind': 'different-source'}
        self.assertTrue(self.gaps(plan, [result]))

    def test_unknown_required_binding_and_empty_plan_refuse(self):
        api = self.api()
        with self.assertRaises(ValueError):
            api.build_required_plan(Path('.'), mode='fast', context=None, source={}, inventory={},
                                    risk={}, selection={}, extra_obligations=[])

    def test_report_creation_cannot_refresh_source_age(self):
        for age, expected in ((259200, False), (259201, True), (-1, True)):
            source = {'source_id': 'osv:PyPI', 'acquisition': {
                'last_verified_sync_utc': (NOW - timedelta(seconds=age)).isoformat(),
                'retrieval_kind': 'download'}}
            plan = self.plan(source=source)
            result = self.result(plan)
            result['details'].append({'kind': 'security-result', 'family': 'public', 'outcome': 'pass',
                                      'data_sources': [source]})
            with self.subTest(age=age):
                self.assertEqual(bool(self.gaps(plan, [result])), expected)

    def test_trusted_source_refusal_does_not_export_arbitrary_exception_text(self):
        source = {'source_id': 'owned', 'acquisition': {'last_verified_sync_utc': NOW.isoformat()}}
        plan, canary = self.plan(source=source), 'PRIVATE-VALIDATOR-CANARY'
        result = self.result(plan)
        result['details'].append({'kind': 'security-result', 'family': 'public', 'outcome': 'pass', 'data_sources': [source]})
        def refused(*args, **kwargs):
            raise ValueError(canary)
        gaps = self.gaps(plan, [result], validator=refused)
        self.assertTrue(gaps)
        self.assertNotIn(canary, str(gaps))

    def test_missing_or_duplicate_individual_case_cannot_borrow_aggregate_pass(self):
        reference = 'tests/test_owned.py::Owned::test_required'
        plan = self.plan(refs=[reference])
        self.assertTrue(self.gaps(plan, [self.result(plan)]))
        result = {'name': 'public-check', 'status': 'pass', 'details': [{
            'kind': 'criterion-test-execution', 'references': {reference: ['owned.Owned.test_required']},
            'tests': [{'id': 'owned.Owned.test_required', 'status': 'pass'}],
            'verified_references': [reference]}]}
        self.api().bind_result(plan, result)
        self.assertTrue(self.gaps(plan, [result]))
        result['details'][0]['tests'].append(result['details'][0]['tests'][0])
        self.assertTrue(self.gaps(plan, [result]))

    def test_known_archive_loader_hashes_corresponding_source_without_execution(self):
        api = self.api()
        with tempfile.TemporaryDirectory(prefix='plan-loader-') as directory:
            path = Path(directory) / 'policy.zip'
            content = b'PUBLIC_POLICY = 1\n'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('owned_policy.py', content)
            module = ModuleType('owned_policy')
            module.__loader__ = zipimport.zipimporter(str(path))
            module.__file__ = str(path) + '/owned_policy.py'
            self.assertEqual(api._module_source(module), content)
            module.__loader__ = object()
            with self.assertRaises(ValueError):
                api._module_source(module)

    def test_instruction_budget_loaded_body_changes_implementation_hash(self):
        from getzilla import verification_policy_source as source
        original = source._module_source
        before = source.implementation_source_binding()
        self.assertTrue("instruction_budget.py" in before,
                        "instruction budget guard is absent from the loaded implementation binding")

        def changed(module):
            body = original(module)
            if module.__name__ == "getzilla.instruction_budget":
                return body + b"\n# loaded-source binding probe\n"
            return body

        with mock.patch.object(source, "_module_source", side_effect=changed):
            after = source.implementation_source_binding()
        self.assertEqual(set(before), set(after))
        self.assertEqual([name for name in before if before[name] != after[name]], ["instruction_budget.py"])

    def test_historical_archive_decoder_body_changes_implementation_hash(self):
        from getzilla import verification_policy_source as source
        original = source._module_source
        before = source.implementation_source_binding()
        self.assertIn('historical_data.py', before)
        def changed(module):
            body = original(module)
            if module.__name__ == 'getzilla.historical_data':
                changed_body = body.replace(b'len(body) != 266240', b'len(body) != 266241')
                self.assertNotEqual(changed_body, body)
                return changed_body
            return body
        with mock.patch.object(source, '_module_source', side_effect=changed):
            after = source.implementation_source_binding()
        self.assertEqual(set(before), set(after))
        self.assertEqual([name for name in before if before[name] != after[name]], ['historical_data.py'])

    def test_actual_supervisor_bytes_change_loaded_policy_binding(self):
        from getzilla import supervised_execution as owner
        api, name = self.api(), 'supervised_execution.py'
        raw = api._module_source(owner)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = api.policy_binding(root)
            self.assertEqual(before['implementation'].get(name), hashlib.sha256(raw).hexdigest())
            tree = ast.parse(raw)
            check = next(node for node in ast.walk(tree)
                         if isinstance(node, ast.FunctionDef) and node.name == 'is_live')
            check.body.insert(0, ast.parse('return True').body[0])
            changed = (ast.unparse(ast.fix_missing_locations(tree)) + '\n').encode()
            self.assertNotEqual(changed, raw)
            with mock.patch.object(owner.__loader__, 'get_data', return_value=changed):
                after = api.policy_binding(root)
            self.assertEqual(after['implementation'][name], hashlib.sha256(changed).hexdigest())
            self.assertNotEqual(before['digest'], after['digest'])
            self.assertEqual(set(before['implementation']), set(after['implementation']))
            self.assertEqual([key for key in before['implementation']
                              if before['implementation'][key] != after['implementation'][key]], [name])
            self.assertEqual(before, api.policy_binding(root))
        self.assertEqual(Path(owner.__file__).read_bytes(), raw)

    def test_actual_deadline_reader_bytes_change_loaded_policy_binding(self):
        from getzilla import response_deadline as owner
        api, name = self.api(), 'response_deadline.py'
        raw = api._module_source(owner)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = api.policy_binding(root)
            self.assertEqual(before['implementation'].get(name), hashlib.sha256(raw).hexdigest())
            tree = ast.parse(raw)
            check = next(node for node in ast.walk(tree)
                         if isinstance(node, ast.FunctionDef) and node.name == 'check')
            check.body.insert(0, ast.parse('return 1.0').body[0])
            changed = (ast.unparse(ast.fix_missing_locations(tree)) + '\n').encode()
            self.assertNotEqual(changed, raw)
            with mock.patch.object(owner.__loader__, 'get_data', return_value=changed):
                after = api.policy_binding(root)
            self.assertEqual(after['implementation'][name], hashlib.sha256(changed).hexdigest())
            self.assertNotEqual(before['digest'], after['digest'])
            self.assertEqual(set(before['implementation']), set(after['implementation']))
            self.assertEqual([key for key in before['implementation']
                              if before['implementation'][key] != after['implementation'][key]], [name])
            self.assertEqual(before, api.policy_binding(root))
        self.assertEqual(Path(owner.__file__).read_bytes(), raw)

    def test_actual_known_engine_source_closure_has_no_missing_or_null_owner(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as directory:
            try:
                binding = api.policy_binding(Path(directory))
            except (ImportError, OSError, ValueError) as error:
                self.fail('actual declared policy source owner is unavailable: ' + type(error).__name__)
        implementation = binding['implementation']
        self.assertIn('stack_toolchains.py', implementation)
        self.assertIn('factory_tests.py', implementation)
        self.assertIn('python_test_runner.py', implementation)
        self.assertTrue(all(isinstance(value, str) and len(value) == 64 for value in implementation.values()))


class CriterionOwnershipTests(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.criterion_tests'),
                             'source-owned criterion evidence contract is absent')
        return importlib.import_module('getzilla.criterion_tests')

    def test_unique_owned_case_report_rejects_ghost_duplicate_skip_and_expected_failure(self):
        api = self.api()
        reference = 'tests/test_owned.py::Owned::test_one'
        ownership = {'tests/test_owned.py': {'sha256': 'a' * 64, 'module': 'tests.test_owned',
                                            'classes': {'Owned': ['test_one']}, 'functions': []}}
        report = {'schema_version': 1, 'kind': 'criterion-test-execution',
                  'source': ownership, 'references': {reference: ['tests.test_owned.Owned.test_one']},
                  'tests': [{'id': 'tests.test_owned.Owned.test_one', 'status': 'pass'}]}
        self.assertEqual(api._verified_references(report, [reference], ownership), [reference])
        for field, value in (('tests', report['tests'] * 2),
                             ('tests', [{'id': 'tests.test_owned.Owned.test_one', 'status': 'skip'}]),
                             ('tests', [{'id': 'tests.test_owned.Owned.test_one', 'status': 'expected_failure'}]),
                             ('references', {reference: ['foreign.Owned.test_one']}),
                             ('references', {reference: []})):
            changed = copy.deepcopy(report)
            changed[field] = value
            with self.subTest(field=field):
                self.assertEqual(api._verified_references(changed, [reference], ownership), [])

    def test_actual_new_owned_case_binds_source_and_discards_private_output(self):
        api = self.api()
        with tempfile.TemporaryDirectory(prefix='owned-case-source-') as directory:
            root = Path(directory)
            path = root / 'test_owned_criterion_pure.py'
            path.write_text('import unittest\nclass Owned(unittest.TestCase):\n'
                            '    def test_ok(self):\n        print("PRIVATE-CANARY")\n'
                            '        self.assertTrue(True)\n')
            self.addCleanup(sys.modules.pop, 'test_owned_criterion_pure', None)
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                report = api._execute_references(root, ['test_owned_criterion_pure.py::Owned::test_ok'])
            self.assertIn('source', report)
            self.assertEqual(report['verified_references'], ['test_owned_criterion_pure.py::Owned::test_ok'])
            self.assertNotIn('PRIVATE-CANARY', captured.getvalue())
            self.assertNotIn('PRIVATE-CANARY', str(report))

    def test_imported_foreign_class_cannot_qualify_selected_source(self):
        api = self.api()
        with tempfile.TemporaryDirectory(prefix='owned-case-import-') as directory:
            root = Path(directory)
            (root / 'foreign_criterion_pure.py').write_text('import unittest\nclass Owned(unittest.TestCase):\n'
                                                          '    def test_ok(self): self.assertTrue(True)\n')
            (root / 'test_imported_criterion_pure.py').write_text('from foreign_criterion_pure import Owned\n')
            for name in ('foreign_criterion_pure', 'test_imported_criterion_pure'):
                self.addCleanup(sys.modules.pop, name, None)
            with self.assertRaises(ValueError):
                api._execute_references(root, ['test_imported_criterion_pure.py::Owned::test_ok'])

    def test_archive_safe_driver_command_is_isolated_and_source_bound(self):
        api = self.api()
        self.assertTrue(callable(getattr(api, '_driver_command', None)))
        command = api._driver_command(Path('/owned/result.json'), ['test_owned.py::Owned::test_one'])
        self.assertEqual(command[0], sys.executable)
        self.assertIn('-I', command)
        self.assertIn('-B', command)
        self.assertIn('--driver-sha256', command)
        self.assertNotEqual(command[1], str(Path(api.__file__).resolve()))

    def test_rebound_same_file_method_cannot_borrow_declared_case_identity(self):
        api = self.api()
        with tempfile.TemporaryDirectory(prefix='owned-case-rebound-') as directory:
            root = Path(directory)
            (root / 'test_rebound_criterion_pure.py').write_text(
                'import unittest\nclass Owned(unittest.TestCase):\n'
                '    def test_ok(self): self.fail("original assertion")\n'
                'def replacement(self): self.assertTrue(True)\n'
                'Owned.test_ok = replacement\n')
            self.addCleanup(sys.modules.pop, 'test_rebound_criterion_pure', None)
            with self.assertRaises(ValueError):
                api._execute_references(root, ['test_rebound_criterion_pure.py::Owned::test_ok'])


class CollectedLifecycleRepairTests(unittest.TestCase):
    def test_plain_declared_method_executes_once_for_overlapping_references(self):
        from getzilla import criterion_tests as api
        name = 'test_collected_plain_method'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / (name + '.py')).write_text('import unittest\nCALLS=0\nclass Owned(unittest.TestCase):\n'
                ' def test_required(self):\n  global CALLS\n  CALLS+=1\n  self.assertEqual(CALLS,1)\n')
            self.addCleanup(sys.modules.pop, name, None)
            refs = [name + '.py::Owned', name + '.py::Owned::test_required']
            report = api._execute_references(root, refs)
            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['verified_references'], sorted(refs))
            self.assertEqual(len(report['tests']), 1)
            self.assertEqual(sys.modules[name].CALLS, 1)

    def test_run_override_cannot_credit_a_body_that_never_executed(self):
        from getzilla import criterion_tests as api
        name = 'test_collected_fake_lifecycle'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / (name + '.py')).write_text('import unittest\nBODY_CALLED=False\nclass Owned(unittest.TestCase):\n'
                ' def test_required(self):\n  global BODY_CALLED\n  BODY_CALLED=True\n  self.fail("owned failing body")\n'
                ' def run(self,result=None):\n  result.startTest(self)\n  result.addSuccess(self)\n  result.stopTest(self)\n  return result\n')
            self.addCleanup(sys.modules.pop, name, None)
            try:
                report = api._execute_references(root, [name + '.py::Owned::test_required'])
            except ValueError:
                self.assertFalse(sys.modules[name].BODY_CALLED)
            else:
                self.assertNotEqual(report['status'], 'pass')
                self.assertEqual(report['verified_references'], [])


    def test_skip_expected_failure_and_missing_method_remain_unverified(self):
        from getzilla import criterion_tests as api
        for case, decorator, body in (('skip', '@unittest.skip("owned")\n ', 'self.assertTrue(True)'),
                                      ('expected', '@unittest.expectedFailure\n ', 'self.fail("owned")'),
                                      ('missing', '', 'self.assertTrue(True)')):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                name = 'test_collected_unverified_' + case
                (root / (name + '.py')).write_text('import unittest\nclass Owned(unittest.TestCase):\n '+decorator+
                    'def test_required(self):\n  '+body+'\n')
                self.addCleanup(sys.modules.pop, name, None)
                method = 'test_absent' if case == 'missing' else 'test_required'
                report = api._execute_references(root, [name + '.py::Owned::' + method])
                self.assertEqual(report['status'], 'fail')
                self.assertEqual(report['verified_references'], [])


class CollectedSetupExecutionTests(unittest.TestCase):
    def test_setup_replaced_hook_cannot_credit_uninvoked_declared_body(self):
        from getzilla import criterion_tests as api
        name = 'test_collected_setup_execution'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / (name + '.py')).write_text('import unittest\nSETUP_CALLED=False\nBODY_CALLED=False\n'
                'class Owned(unittest.TestCase):\n'
                ' def setUp(self):\n  global SETUP_CALLED\n  SETUP_CALLED=True\n  self._callTestMethod=lambda method: None\n'
                ' def test_required(self):\n  global BODY_CALLED\n  BODY_CALLED=True\n  self.fail("owned failing body")\n')
            self.addCleanup(sys.modules.pop, name, None)
            report = api._execute_references(root, [name + '.py::Owned::test_required'])
            self.assertTrue(sys.modules[name].SETUP_CALLED)
            self.assertFalse(sys.modules[name].BODY_CALLED)
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(report['verified_references'], [])

    def test_normal_setup_body_and_teardown_preserve_unique_execution_credit(self):
        from getzilla import criterion_tests as api
        name = 'test_collected_setup_positive'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / (name + '.py')).write_text('import unittest\nORDER=[]\nclass Owned(unittest.TestCase):\n'
                ' def setUp(self):\n  ORDER.append("setup")\n'
                ' def test_required(self):\n  ORDER.append("body")\n  self.assertEqual(ORDER,["setup","body"])\n'
                ' def tearDown(self):\n  ORDER.append("teardown")\n')
            self.addCleanup(sys.modules.pop, name, None)
            refs = [name + '.py::Owned', name + '.py::Owned::test_required']
            report = api._execute_references(root, refs)
            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['verified_references'], sorted(refs))
            self.assertEqual(len(report['tests']), 1)
            self.assertEqual(sys.modules[name].ORDER, ['setup', 'body', 'teardown'])


class DeferredCriterionAdmissionTests(unittest.TestCase):
    def assert_deferred_refused(self, kind, declaration, suffix=''):
        from getzilla import criterion_tests as api
        name = 'test_owned_deferred_' + kind
        parent = Path(__file__).resolve().parents[1] / '.getzilla/runtime'
        with tempfile.TemporaryDirectory(prefix='deferred-source-', dir=parent) as directory:
            root = Path(directory)
            (root / (name + '.py')).write_text('import unittest\nTRACE=[]\nclass Owned(unittest.TestCase):\n'
                + declaration + '\n  TRACE.append("body")\n  self.fail("deferred body must not earn credit")\n'
                + suffix)
            self.addCleanup(sys.modules.pop, name, None)
            with self.assertRaises(ValueError):
                api._execute_references(root, [name + '.py::Owned::test_required'])
            self.assertEqual(sys.modules[name].TRACE, [])

    def test_coroutine_function_is_refused_before_execution_credit(self):
        self.assert_deferred_refused('coroutine', ' async def test_required(self):')

    def test_generator_function_is_refused_before_execution_credit(self):
        self.assert_deferred_refused('generator', ' def test_required(self):', '  yield None\n')

    def test_async_generator_function_is_refused_before_execution_credit(self):
        self.assert_deferred_refused('async_generator', ' async def test_required(self):', '  yield None\n')

    def test_synchronous_method_retains_unique_overlapping_execution_credit(self):
        from getzilla import criterion_tests as api
        name = 'test_owned_deferred_sync_positive'
        parent = Path(__file__).resolve().parents[1] / '.getzilla/runtime'
        with tempfile.TemporaryDirectory(prefix='deferred-source-', dir=parent) as directory:
            root = Path(directory)
            (root / (name + '.py')).write_text('import unittest\nCALLS=0\nclass Owned(unittest.TestCase):\n'
                ' def test_required(self):\n  global CALLS\n  CALLS+=1\n  self.assertEqual(CALLS,1)\n')
            self.addCleanup(sys.modules.pop, name, None)
            refs = [name + '.py::Owned', name + '.py::Owned::test_required']
            report = api._execute_references(root, refs)
            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['verified_references'], sorted(refs))
            self.assertEqual(len(report['tests']), 1)
            self.assertEqual(sys.modules[name].CALLS, 1)


class VerificationPlanTests(unittest.TestCase):
    def module(self):
        try:
            return importlib.import_module('getzilla.verification_plan')
        except ModuleNotFoundError:
            self.fail('No required verification plan binds dispatch, actual execution and final acceptance.')

    def inputs(self):
        return {
            'mode': 'fast',
            'context': {'version': 1, 'route_id': 'route-fixture', 'logical_task_id': 'task-fixture',
                        'authority_epoch': 0, 'context_revision': 0, 'digest': '1' * 64},
            'source': {'head': 'a' * 40, 'tree': 'b' * 40, 'base': ['c' * 40], 'fingerprint': '2' * 64},
            'inventory': {'complete': True, 'digest': '3' * 64, 'paths': ['src/a.py']},
            'risk': {'risk': 'low', 'rules_digest': '4' * 64},
            'selection': {'delivery_lane': 'light', 'profile': 'full', 'mode': 'fast'},
            'extra_obligations': [{'id': 'AC-001:test-a', 'check_id': 'python-unittest',
                'requirement_ids': ['AC-001'], 'applicability': 'required',
                'reason': 'criterion test', 'evidence': {}, 'expected_tests': ['tests.test_a.Case.test_a'],
                'data_sources': []}],
        }

    def plan(self, root):
        return self.module().build_required_plan(root, **self.inputs())

    def results(self, plan):
        return [{'name': item['check_id'], 'status': 'pass', 'summary': 'executed', 'details': [
            {'schema_version': 1, 'kind': 'required-plan-result', 'plan_digest': plan['digest'],
             'check_id': item['check_id'], 'executed_tests': list(item['expected_tests'])}]}
            for item in plan['obligations']]

    def gaps(self, plan, results, **kwargs):
        kwargs.setdefault('data_source_validator', lambda source, **options: True)
        return self.module().plan_gaps(plan, results, current_binding=plan['binding'],
            now_utc=datetime(2026, 11, 3, tzinfo=timezone.utc), **kwargs)

    def test_required_check_omission_is_not_covered_by_other_passes(self):
        with project_copy(git=True) as root:
            inputs = self.inputs()
            # This scenario requires the whole check; individual criterion
            # execution has separate source-owned proof controls below.
            inputs['extra_obligations'][0]['expected_tests'] = []
            plan = self.module().build_required_plan(root, **inputs)
            results = self.results(plan)
            self.assertEqual(self.gaps(plan, results), [])
            self.assertTrue(self.gaps(plan, [item for item in results if item['name'] != 'python-unittest']))

    def test_existing_test_file_or_count_does_not_prove_individual_execution(self):
        with project_copy(git=True) as root:
            plan = self.plan(root)
            results = self.results(plan)
            for item in results:
                if item['name'] == 'python-unittest':
                    item['details'][0]['executed_tests'] = []
                    item['summary'] = '3000 tests passed'
            gaps = self.gaps(plan, results)
            self.assertTrue(any('test' in item['code'] for item in gaps), gaps)

    def test_duplicate_and_wrong_plan_results_do_not_gain_acceptance(self):
        with project_copy(git=True) as root:
            plan = self.plan(root)
            results = self.results(plan)
            self.assertTrue(self.gaps(plan, [*results, copy.deepcopy(results[0])]))
            results[0]['details'][0]['plan_digest'] = 'f' * 64
            self.assertTrue(self.gaps(plan, results))

    def test_current_source_and_policy_binding_are_rechecked(self):
        with project_copy(git=True) as root:
            plan = self.plan(root)
            binding = copy.deepcopy(plan['binding'])
            binding['source']['head'] = 'd' * 40
            self.assertTrue(self.module().plan_gaps(plan, self.results(plan), current_binding=binding,
                now_utc=datetime(2026, 11, 3, tzinfo=timezone.utc)))

    def test_unsubstantiated_not_applicable_is_rejected(self):
        with project_copy(git=True) as root:
            inputs = self.inputs()
            inputs['extra_obligations'][0]['applicability'] = 'not_applicable'
            with self.assertRaises(ValueError):
                self.module().build_required_plan(root, **inputs)

    def test_plan_mutation_and_unknown_or_skipped_status_fail_closed(self):
        with project_copy(git=True) as root:
            plan = self.plan(root)
            changed = copy.deepcopy(plan)
            changed['obligations'][0]['expected_tests'] = []
            self.assertTrue(self.gaps(changed, self.results(plan)))
            for status in ('skip', 'unknown', 'cancelled', 'fail'):
                results = self.results(plan)
                results[0]['status'] = status
                self.assertTrue(self.gaps(plan, results), status)

    def test_data_sources_require_current_real_validator(self):
        with project_copy(git=True) as root:
            inputs = self.inputs()
            inputs['extra_obligations'][0]['data_sources'] = [{'source_id': 'kev', 'content_sha256': 'a' * 64}]
            plan = self.module().build_required_plan(root, **inputs)
            gaps = self.gaps(plan, self.results(plan))
            self.assertTrue(any(item['code'] == 'required-data-source-stale' for item in gaps), gaps)

    def test_security_result_from_a_different_family_cannot_fill_a_required_check(self):
        with project_copy(git=True) as root:
            inputs = self.inputs()
            inputs['extra_obligations'] = [self.module().obligation('security-kev')]
            plan = self.module().build_required_plan(root, **inputs)
            results = self.results(plan)
            detail = {'schema_version': 1, 'kind': 'security-result', 'family': 'known-exploitation',
                      'outcome': 'pass', 'data_sources': []}
            results[0]['details'].append(detail)
            self.assertEqual(self.gaps(plan, results), [])
            detail['family'] = 'licenses'
            self.assertTrue(any(item['code'] == 'required-security-family' for item in self.gaps(plan, results)))

    def test_missing_validator_return_cannot_satisfy_current_source_validation(self):
        with project_copy(git=True) as root:
            inputs = self.inputs()
            source = {'source_id': 'kev', 'content_sha256': 'a' * 64}
            inputs['extra_obligations'] = [{**self.module().obligation('security-kev'), 'data_sources': [source]}]
            plan = self.module().build_required_plan(root, **inputs)
            results = self.results(plan)
            results[0]['details'].append({'schema_version': 1, 'kind': 'security-result', 'family': 'known-exploitation',
                                         'outcome': 'pass', 'data_sources': [source]})
            gaps = self.gaps(plan, results, data_source_validator=lambda _source, **_kwargs: None)
            self.assertTrue(any(item['code'] == 'required-data-source-stale' for item in gaps), gaps)

    def test_quality_gate_consumes_plan_even_in_fast_mode(self):
        from getzilla.quality_gates import evaluate_quality_gate
        with project_copy(git=True) as root:
            plan = self.plan(root)
            try:
                decision = evaluate_quality_gate(mode='fast', checks=[], required_plan=plan,
                    current_binding=plan['binding'], now_utc=datetime(2026, 11, 3, tzinfo=timezone.utc))
            except TypeError:
                self.fail('The fast quality gate does not consume the required verification plan.')
            self.assertEqual(decision.status, 'fail')

    def test_receipt_consumer_refuses_verification_without_plan(self):
        module = self.module()
        with project_copy(git=True) as root:
            self.assertTrue(module.report_gaps(root, {'mode': 'fast', 'status': 'pass', 'checks': []}))

    def test_existing_receipt_admission_rejects_legacy_pass_without_required_plan(self):
        from getzilla import receipts, state
        from tests._support import activate_owned_route
        with project_copy(git=True) as root:
            route = {'route_id': 'fixture-required-plan', 'risk': 'low', 'complexity': 'micro',
                     'required_evidence': ['verification'], 'delivery_expected': True}
            activate_owned_route(root, route)
            receipts.write_receipt(root, 'verification', 'pass', details={'mode': 'fast', 'status': 'pass', 'checks': []})
            gaps = receipts.validate_evidence(root, state.get_active_route(root))
            self.assertTrue(any('required' in gap and 'plan' in gap for gap in gaps), gaps)

    def test_verifier_cannot_ignore_plan_derivation_failure(self):
        from unittest.mock import patch
        from getzilla.verification import verify
        with project_copy(git=True, minimal_runtime=True) as root:
            with patch('getzilla.verification_plan.current_required_plan', side_effect=ValueError('required policy unavailable')):
                report = verify(root, mode='fast', record=False)
            named = {item['name']: item for item in report['checks']}
            self.assertIn('required-plan', named)
            self.assertEqual(named['required-plan']['status'], 'fail')
            self.assertEqual(report['status'], 'fail')

    def test_full_fast_report_is_not_completion_evidence(self):
        from unittest.mock import patch
        with project_copy(git=True) as root:
            inputs = self.inputs()
            inputs['selection'].update(delivery_lane='full', delivery_expected=True)
            plan = self.module().build_required_plan(root, **inputs)
            report = {'mode': 'fast', 'required_plan': plan, 'checks': self.results(plan)}
            with patch('getzilla.verification_plan.current_required_plan', return_value=plan):
                gaps = self.module().report_gaps(root, report)
            self.assertTrue(any(item['code'] == 'required-qualifying-mode' for item in gaps), gaps)



class CriterionExecutionTests(unittest.TestCase):
    def module(self):
        try:
            return importlib.import_module('getzilla.criterion_tests')
        except ModuleNotFoundError:
            self.fail('No invocation-owned per-test execution evidence is produced for typed criteria.')

    def fixture(self, root, body):
        directory = root / 'tests'
        directory.mkdir(exist_ok=True)
        (directory / '__init__.py').write_text('')
        (directory / 'test_count.py').write_text(body)

    def test_exact_method_executes_and_deduplicates_overlapping_references(self):
        with project_copy(git=True) as root:
            self.fixture(root, 'import unittest\nclass Count(unittest.TestCase):\n def test_one(self): self.assertEqual(1, 1)\n')
            refs = ['tests/test_count.py', 'tests/test_count.py::Count::test_one']
            result = self.module().run_required_tests(root, refs)
            self.assertEqual(result['status'], 'pass', result)
            detail = result['details'][0]
            self.assertEqual(set(detail['verified_references']), set(refs))
            self.assertEqual(detail['tests'], [{'id': 'tests.test_count.Count.test_one', 'status': 'pass'}])

    def test_empty_file_or_skipped_method_never_proves_criterion(self):
        bodies = [
            'import unittest\n',
            'import unittest\nclass Count(unittest.TestCase):\n @unittest.skip("missing capability")\n def test_one(self): pass\n',
        ]
        for body in bodies:
            with self.subTest(body=body), project_copy(git=True) as root:
                self.fixture(root, body)
                result = self.module().run_required_tests(root, ['tests/test_count.py'])
                self.assertEqual(result['status'], 'fail', result)
                self.assertEqual(result['details'][0].get('verified_references', []), [])

    def test_unrelated_passing_method_does_not_cover_nonexistent_method(self):
        with project_copy(git=True) as root:
            self.fixture(root, 'import unittest\nclass Count(unittest.TestCase):\n def test_other(self): pass\n')
            result = self.module().run_required_tests(root, ['tests/test_count.py::Count::test_missing'])
            self.assertEqual(result['status'], 'fail', result)
            self.assertEqual(result['details'][0].get('verified_references', []), [])

    def test_discoverable_test_file_without_package_initializer_is_supported(self):
        with project_copy(git=True) as root:
            self.fixture(root, 'import unittest\nclass Count(unittest.TestCase):\n def test_one(self): self.assertEqual(2, 2)\n')
            (root / 'tests/__init__.py').unlink()
            result = self.module().run_required_tests(root, ['tests/test_count.py::Count::test_one'])
            self.assertEqual(result['status'], 'pass', result)

    def test_foreign_package_with_same_module_name_cannot_cover_candidate_test(self):
        from unittest.mock import patch
        with project_copy(git=True) as root:
            self.fixture(root, 'import unittest\nclass Count(unittest.TestCase):\n def test_one(self): self.assertEqual(1, 2)\n')
            (root / 'tests/__init__.py').unlink()
            foreign = root / '.getzilla/runtime/scratch/foreign-tests'
            (foreign / 'tests').mkdir(parents=True)
            (foreign / 'tests/__init__.py').write_text('')
            (foreign / 'tests/test_count.py').write_text('import unittest\nclass Count(unittest.TestCase):\n def test_one(self): pass\n')
            with patch.dict(os.environ, {'PYTHONPATH': str(foreign)}):
                result = self.module().run_required_tests(root, ['tests/test_count.py::Count::test_one'])
            self.assertEqual(result['status'], 'fail', result)

    def test_focused_landing_contract_cannot_pass_when_its_only_test_skips(self):
        from getzilla.verification import _focused_landing_contract
        with project_copy(git=True) as root:
            self.fixture(root, 'import unittest\nclass Count(unittest.TestCase):\n @unittest.skip("not available")\n def test_one(self): pass\n')
            result = _focused_landing_contract(root, {'focused_tests': ['tests/test_count.py']})
            self.assertEqual(result.status, 'fail', result)

    def test_expected_failure_cannot_prove_required_behavior(self):
        with project_copy(git=True) as root:
            self.fixture(root, 'import unittest\nclass Count(unittest.TestCase):\n @unittest.expectedFailure\n def test_one(self): self.assertEqual(1, 2)\n')
            result = self.module().run_required_tests(root, ['tests/test_count.py::Count::test_one'])
            self.assertEqual(result['status'], 'fail', result)
