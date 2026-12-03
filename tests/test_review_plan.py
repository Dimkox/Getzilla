"""Committed source, rather than task prose, selects independent audit authority."""
from __future__ import annotations
import json
import sys
import tempfile
import unittest
from pathlib import Path
from tests.branch_support import git

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))


class ReviewPlanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        git(self.root, 'init', '-q', '-b', 'work')
        self.write('.gitignore', '.getzilla/runtime/\n')
        for name in ('diff-risk-rules.json', 'routing.json'):
            self.write('.getzilla/config/' + name, (ROOT / '.getzilla/config' / name).read_text())
        self.write('app.py', 'value = 1\n')
        self.commit()
        self.base = git(self.root, 'rev-parse', 'HEAD')
        git(self.root, 'update-ref', 'refs/remotes/origin/main', self.base)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        git(self.root, 'add', '.')
        git(self.root, 'commit', '-qm', 'fixture')

    def route(self, prompt='Implement a large ordinary feature'):
        from getzilla.router import build_route
        from tests._support import activate_owned_route
        route = build_route(self.root, prompt).to_dict()
        route['base_commit'] = self.base
        activate_owned_route(self.root, route)
        return route

    def reconcile(self):
        from getzilla.review_plan import reconcile_route
        return reconcile_route(self.root)

    def assess(self):
        from getzilla.git_ranges import GitRangeBase, GitRangeSelection
        from getzilla.review_plan import assess

        selection = GitRangeSelection(bases=[GitRangeBase('route', 'fixture', self.base, self.base)])
        return assess(self.root, None, selection)

    def test_exact_diff_plan_is_invariant_under_prompt_language_and_risk_words(self):
        self.write('app.py', 'value = 2\n' * 60)
        self.commit()
        plans = []
        for prompt in ('Implement ordinary feature', 'Implement security payment migration incident archives', 'Реализуй журнал ошибок авторизации'):
            self.route(prompt)
            result = self.reconcile()
            self.assertEqual(result['risk'], 'low')
            self.assertEqual(result['review_agents'], ['code_reviewer'])
            self.assertEqual(result['required_evidence'], ['verification', 'code_review'])
            self.assertEqual(result['risk_assessment']['status'], 'complete')
            plans.append(result['review_plan']['digest'])
        self.assertEqual(len(set(plans)), 1)

    def test_category_and_threshold_select_only_relevant_dispatchable_audit(self):
        from getzilla.agent_lifecycle import start_agent, stop_agent
        for path, expected in [('auth/login.py', 'security_reviewer'), ('migrations/001.sql', 'data_reviewer'),
                               ('.github/workflows/ci.yml', 'release_reviewer')]:
            with self.subTest(path=path):
                self.write(path, 'value = 1\n')
                self.commit()
                old = self.route()
                current = self.reconcile()
                self.assertEqual(current['review_agents'], ['code_reviewer', expected])
                self.assertEqual(current['write_agent'], old['write_agent'])
                self.assertEqual(current['analysis_agents'], old['analysis_agents'])
                self.assertEqual(current['human_gates'], old['human_gates'])
                worker = start_agent(self.root, expected, expected)
                self.assertEqual(worker['lifecycle'], 'running')
                self.assertTrue(stop_agent(self.root, expected, expected, generation=worker['generation'], final=True))
                self.base = git(self.root, 'rev-parse', 'HEAD')
                git(self.root, 'update-ref', 'refs/remotes/origin/main', self.base)

    def test_license_policy_only_change_requires_security_review(self):
        path = '.getzilla/config/license-policy.json'
        self.write(path, '{}\n')
        self.commit()
        self.advance_base()
        self.write(path, '{"fixture": true}\n')
        self.commit()
        self.route()
        result = self.reconcile()
        assessment = result['risk_assessment']
        self.assertEqual(assessment['status'], 'complete')
        self.assertEqual(assessment['risk'], 'medium')
        self.assertIn({'rule': 'SUPPLY_CHAIN', 'path': path, 'risk': 'medium'}, assessment['reasons'])
        self.assertEqual(result['review_agents'], ['code_reviewer', 'security_reviewer'])

    def test_matrix_paths_select_exact_risk_and_security_audit(self):
        zones = {
            'ADMISSION': (
                'GRANT_record.py',
                'adaptive-trust-ci/service/admission_check.py',
                'native_access.go',
                'scripts/getzilla_protected_write.py',
                'nested/workspace_lease.py',
                'nested/operational_policy.py',
                'nested/local_grant_identity.py',
                'nested/lease_recovery.py',
            ),
            'SPEND': (
                '.getzilla/getzilla/cost_guard.py',
                'scripts/getzilla_task_budget.py',
                'nested/getzilla_economics_snapshot.py',
                '.getzilla/config/cost-providers.json',
            ),
            'GATE': (
                '.getzilla/getzilla/verification.py',
                '.getzilla/getzilla/verification_scope.py',
                '.getzilla/getzilla/light_lane.py',
                '.getzilla/getzilla/router.py',
                '.getzilla/getzilla/receipts.py',
                '.getzilla/getzilla/quality_gates.py',
                '.getzilla/getzilla/ci_gate.py',
                '.getzilla/getzilla/human_gates.py',
                '.getzilla/getzilla/git_ranges.py',
                '.getzilla/getzilla/git_binding_guard.py',
                '.getzilla/getzilla/python_test_runner.py',
                '.getzilla/config/quality-profiles/custom.json',
                '.getzilla/sast/README.md',
                '.getzilla/sast/rule.yml',
                'scripts/getzilla_verify.py',
                'scripts/getzilla_gate.py',
                'scripts/getzilla_route.py',
                'scripts/getzilla_approve.py',
            ),
            'CONTROL_PLANE': (
                'AGENTS.md', 'nested/agents.MD', 'nested/CLAUDE.md', 'nested/GEMINI.md',
                'nested/QWEN.md', 'nested/SKILL.md',
                '.agents/rule.txt', '.claude/rule.txt', '.codex/rule.txt', '.gemini/rule.txt',
                '.grok/rule.txt', '.qwen/rule.txt', '.cursor/rule.txt',
                '.getzilla/agents/rule.txt', '.getzilla/cursor-rules/rule.txt',
                '.getzilla/hooks/rule.py', '.getzilla/config/hooks.json', '.getzilla/config/codex-hooks.json',
            ),
            'RISK_POLICY': ('.getzilla/config/risk-terms/synonyms.json',),
        }
        for rule, paths in zones.items():
            severity = 'medium' if rule == 'CONTROL_PLANE' else 'high'
            profile = 'standard' if severity == 'medium' else 'full'
            for path in paths:
                with self.subTest(path=path):
                    self.write(path, 'value = 1\n')
                    self.commit()
                    assessment = self.assess()['risk_assessment']
                    self.assertEqual(assessment['status'], 'complete', assessment['gaps'])
                    self.assertIn({'rule': rule, 'path': path, 'risk': severity}, assessment['reasons'])
                    self.assertEqual((assessment['risk'], assessment['profile_candidate']), (severity, profile))
                    self.assertEqual(assessment['categories'], ['security'])
                self.advance_base()

    def advance_base(self):
        self.base = git(self.root, 'rev-parse', 'HEAD')
        git(self.root, 'update-ref', 'refs/remotes/origin/main', self.base)

    def test_installed_policy_leaves_unrelated_harness_low(self):
        harmless = (
            '.getzilla/getzilla/route_display.py', '.getzilla/getzilla/retained_grant_log.py',
            '.getzilla/getzilla/admit_text.py', '.getzilla/getzilla/economics.py',
            '.getzilla/config/cost-provider.json',
        )
        for path in harmless:
            self.write(path, 'value = 1\n')
        self.commit()
        assessment = self.assess()['risk_assessment']
        self.assertEqual(assessment['status'], 'complete', assessment['gaps'])
        self.assertEqual((assessment['risk'], assessment['profile_candidate']), ('low', 'standard'))
        self.assertEqual((assessment['reasons'], assessment['categories']), ([], []))

    def test_installed_policy_protects_helpers_used_by_high_risk_callers(self):
        helper = 'fixture_helper.py'
        self.write(helper, 'def sample():\n    return 1\n')
        for rule, caller in (('ADMISSION', 'scripts/getzilla_protected_write.py'),
                             ('SPEND', 'scripts/getzilla_task_budget.py')):
            with self.subTest(rule=rule):
                self.write(caller, 'from fixture_helper import sample\nvalue = sample()\n')
                self.commit()
                self.advance_base()
                self.write(helper, 'def sample():\n    return 2\n')
                self.commit()
                assessment = self.assess()['risk_assessment']
                self.assertEqual(assessment['status'], 'complete')
                self.assertEqual(assessment['risk'], 'medium')
                self.assertEqual(assessment['reasons'], [
                    {'rule': f'DEPENDENT_IN_HIGH_RISK_PATH:{rule}:{caller}', 'path': helper, 'risk': 'medium'},
                ])
                self.assertEqual(assessment['categories'], ['security'])
            git(self.root, 'rm', '-q', caller)
            self.write(helper, 'def sample():\n    return 1\n')
            self.commit()
            self.advance_base()

    def test_configured_and_default_audit_mappings_match_the_approved_categories(self):
        from getzilla.review_plan import _audits

        expected = {
            'security': {'minimum_risk': 'medium', 'rules': [
                'AUTH_PATH', 'MONEY_PATH', 'SECRET_PATH', 'ARCHITECTURE_SECRET_NODE',
                'ADMISSION', 'SPEND', 'GATE', 'CONTROL_PLANE', 'RISK_POLICY',
                'SUPPLY_CHAIN', 'ISOLATION', 'POLICY_SOURCE',
            ]},
            'data': {'minimum_risk': 'medium', 'rules': [
                'DATA_MIGRATION', 'DATA_SCHEMA', 'ARCHITECTURE_RESTRICTED_NODE', 'DATA_STORE',
            ]},
            'release': {'minimum_risk': 'medium', 'rules': ['DEPENDENCY_OR_CI', 'RELEASE_PATH']},
        }
        configured = json.loads((self.root / '.getzilla/config/diff-risk-rules.json').read_text())
        for policy in (_audits(configured), _audits({})):
            self.assertEqual(set(policy), set(expected))
            for category, contract in expected.items():
                with self.subTest(category=category):
                    self.assertEqual(policy[category]['minimum_risk'], contract['minimum_risk'])
                    self.assertCountEqual(policy[category]['rules'], contract['rules'])

    def test_installed_baseline_keeps_protection_when_candidate_deletes_rule(self):
        from getzilla.review_plan import RULE_PATH

        protected = 'nested/grant_ledger.py'
        self.write(protected, 'value = 1\n')
        self.commit()
        self.advance_base()
        rules = json.loads((self.root / RULE_PATH).read_text())
        rules['rules'] = [rule for rule in rules['rules'] if rule['id'] not in {'RISK_POLICY', 'ADMISSION'}]
        rules['audits']['security']['rules'] = ['AUTH_PATH']
        self.write(RULE_PATH, json.dumps(rules))
        self.write(protected, 'value = 2\n')
        self.commit()
        self.route()
        result = self.reconcile()
        assessment = result['risk_assessment']
        self.assertEqual((assessment['status'], result['risk'], assessment['profile_candidate']),
                         ('complete', 'high', 'full'))
        self.assertIn({'rule': 'RISK_POLICY', 'path': RULE_PATH, 'risk': 'high'}, assessment['reasons'])
        self.assertIn({'rule': 'ADMISSION', 'path': protected, 'risk': 'high'}, assessment['reasons'])
        self.assertEqual(assessment['categories'], ['security'])
        self.assertEqual(result['review_agents'], ['code_reviewer', 'security_reviewer'])

    def test_parse_gap_and_invalid_committed_policy_assess_high_and_incomplete(self):
        from getzilla.review_plan import RULE_PATH

        self.write('.getzilla/getzilla/fixture.py', 'def broken(:\n')
        self.commit()
        self.route()
        assessment = self.reconcile()['risk_assessment']
        self.assertEqual((assessment['status'], assessment['risk']), ('incomplete', 'high'))
        self.assertIn('PARSE_INCOMPLETE:.getzilla/getzilla/fixture.py', assessment['gaps'])
        self.write('.getzilla/getzilla/fixture.py', 'value = 1\n')
        self.write(RULE_PATH, '{')
        self.commit()
        assessment = self.reconcile()['risk_assessment']
        self.assertEqual((assessment['status'], assessment['risk']), ('incomplete', 'high'))
        self.assertTrue(any(gap.startswith('ASSESSMENT_UNAVAILABLE:') for gap in assessment['gaps']))

    def test_dirty_binary_and_policy_weakening_do_not_prove_low_risk(self):
        self.route()
        self.write('app.py', 'value = 2\n')
        self.assertEqual(self.reconcile()['risk_assessment']['status'], 'incomplete')
        self.commit()
        rules = json.loads((self.root / '.getzilla/config/diff-risk-rules.json').read_text())
        rules['rules'] = []
        self.write('.getzilla/config/diff-risk-rules.json', json.dumps(rules))
        self.write('auth/login.py', 'value = 1\n')
        self.commit()
        current = self.reconcile()
        self.assertEqual(current['risk'], 'high')
        self.assertIn('security_reviewer', current['review_agents'])
        # A Git-identified binary asset takes the full profile instead of blocking delivery (#209).
        (self.root / 'assets').mkdir()
        (self.root / 'assets/logo.png').write_bytes(b'\x89PNG\0binary')
        self.commit()
        binary = self.reconcile()
        self.assertEqual(binary['risk_assessment']['status'], 'complete', binary['risk_assessment']['gaps'])
        self.assertEqual(binary['risk'], 'high')
        self.assertEqual(binary['risk_assessment']['profile_candidate'], 'full')
        self.assertIn({'rule': 'BINARY_FILE', 'path': 'assets/logo.png', 'risk': 'high'}, binary['risk_assessment']['reasons'])
        # An executable or archive binary stays blocked: it runs or unpacks into code.
        (self.root / 'assets/native.so').write_bytes(b'\x7fELF\0binary')
        self.commit()
        self.assertEqual(self.reconcile()['risk_assessment']['status'], 'incomplete')
        git(self.root, 'rm', '-q', 'assets/native.so')
        self.commit()
        # A binary without an extension may be a program even with mode 100644 (#215).
        (self.root / 'assets/tool').write_bytes(b'\x7fELF\0binary')
        self.commit()
        self.assertEqual(self.reconcile()['risk_assessment']['status'], 'incomplete')
        git(self.root, 'rm', '-q', 'assets/tool')
        self.commit()
        # Source code that turned binary still cannot be read, so it stays incomplete.
        (self.root / 'app.py').write_bytes(b'\0binary')
        self.commit()
        self.assertEqual(self.reconcile()['risk_assessment']['status'], 'incomplete')

    def test_stale_source_or_tampered_plan_binding_is_rejected(self):
        from getzilla.review_plan import validate_review_plan
        self.route()
        self.write('app.py', 'value = 2\n')
        self.commit()
        route = self.reconcile()
        self.assertEqual(validate_review_plan(self.root, route), [])
        route['review_agents'] = []
        self.assertTrue(validate_review_plan(self.root, route))
        self.write('app.py', 'value = 3\n')
        self.commit()
        self.assertTrue(validate_review_plan(self.root, route))

    def test_secret_node_selects_security_audit_even_when_candidate_removes_secrets(self):
        for remove in (False, True):
            with self.subTest(remove=remove):
                system = {'nodes': [{'id': 'worker', 'repository_paths': ['src'],
                                     'data_classification': 'public', 'secrets': ['token']}]}
                self.write('architecture/system.yaml', json.dumps(system))
                self.write('architecture/rules.yaml', '{}')
                self.write('src/service.py', 'value = 1\n')
                self.commit()
                self.base = git(self.root, 'rev-parse', 'HEAD')
                git(self.root, 'update-ref', 'refs/remotes/origin/main', self.base)
                if remove:
                    system['nodes'][0]['secrets'] = []
                    self.write('architecture/system.yaml', json.dumps(system))
                self.write('src/service.py', 'value = 2\n')
                self.commit()
                self.route()
                current = self.reconcile()
                self.assertEqual(current['risk_assessment']['status'], 'complete')
                self.assertEqual(current['risk'], 'high')
                self.assertIn('security_reviewer', current['review_agents'])
                self.assertIn('security_reviewer', current['allowed_agents'])
                self.assertIn('security_review', current['required_evidence'])

    def test_restricted_data_node_keeps_data_audit(self):
        self.write('architecture/system.yaml', json.dumps({'nodes': [
            {'id': 'worker', 'repository_paths': ['src'], 'data_classification': 'private'}]}))
        self.write('architecture/rules.yaml', json.dumps({'tenant_authorization_policies': [
            {'data_classifications': ['private']}]}))
        self.write('src/service.py', 'value = 1\n')
        self.commit()
        self.base = git(self.root, 'rev-parse', 'HEAD')
        git(self.root, 'update-ref', 'refs/remotes/origin/main', self.base)
        self.write('src/service.py', 'value = 2\n')
        self.commit()
        self.route()
        current = self.reconcile()
        self.assertIn('data_reviewer', current['review_agents'])

    def test_modern_receipt_validation_rejects_missing_or_stale_review_plan(self):
        from getzilla.receipts import validate_evidence, write_receipt
        self.write('app.py', 'value = 2\n')
        self.commit()
        self.route()
        from tests._support import synchronize_fixture_scope
        synchronize_fixture_scope(self.root)
        current = self.reconcile()
        from tests._support import observed_context
        write_receipt(self.root, 'verification', 'pass', expected_context=observed_context(self.root))
        self.assertFalse(any('review plan' in gap for gap in validate_evidence(self.root, current)))
        missing = dict(current)
        missing.pop('review_plan')
        self.assertTrue(any('review plan' in gap for gap in validate_evidence(self.root, missing)))
        self.write('app.py', 'value = 3\n')
        self.commit()
        self.assertTrue(any('review plan' in gap for gap in validate_evidence(self.root, current)))

    def test_configured_review_floor_survives_reconciliation_and_candidate_removal(self):
        cases = [('baseline', 'security_reviewer', False), ('candidate', 'test_reviewer', False),
                 ('baseline', 'test_reviewer', True)]
        for side, reviewer, remove in cases:
            with self.subTest(side=side, reviewer=reviewer, remove=remove):
                policy = json.loads((ROOT / '.getzilla/config/routing.json').read_text())
                policy['review_floors']['delivery'] = ['code_reviewer', reviewer] if side == 'baseline' else ['code_reviewer']
                self.write('.getzilla/config/routing.json', json.dumps(policy))
                self.write('app.py', 'value = ' + repr((side, reviewer, remove)) + '\n')
                self.commit()
                self.base = git(self.root, 'rev-parse', 'HEAD')
                git(self.root, 'update-ref', 'refs/remotes/origin/main', self.base)
                if side == 'candidate' or remove:
                    policy['review_floors']['delivery'] = ['code_reviewer'] if remove else ['code_reviewer', reviewer]
                    self.write('.getzilla/config/routing.json', json.dumps(policy))
                self.write('app.py', 'value = 2\n' * 60)
                self.commit()
                initial = self.route()
                if side == 'baseline' and not remove:
                    self.assertIn(reviewer, initial['review_agents'])
                current = self.reconcile()
                self.assertEqual(current['risk_assessment']['status'], 'complete')
                self.assertIn(reviewer, current['review_agents'])
                self.assertIn(reviewer, current['allowed_agents'])

    def test_legacy_explicit_reviews_remain_selected_and_incident_archive_is_not_outage(self):
        from getzilla.state import update_route
        route = self.route('Implement dated incidents and recurring lessons')
        self.assertNotEqual(route['intent'], 'incident')
        update_route(self.root, explicit_review_agents=['test_reviewer', 'security_reviewer', 'release_reviewer'])
        self.write('app.py', 'value = 2\n')
        self.commit()
        self.assertEqual(self.reconcile()['review_agents'], ['code_reviewer', 'test_reviewer', 'security_reviewer', 'release_reviewer'])

    def test_explicit_additional_reviewers_are_persisted_and_authorized(self):
        from getzilla.review_plan import reconcile_route, validate_review_plan
        from getzilla.agent_lifecycle import start_agent
        self.route()
        self.write('app.py', 'value = 2\n')
        self.commit()
        route = reconcile_route(self.root, additional_reviewers=('test_reviewer', 'release_reviewer'))
        self.assertEqual(route['review_agents'], ['code_reviewer', 'test_reviewer', 'release_reviewer'])
        self.assertEqual(validate_review_plan(self.root, route), [])
        self.assertEqual(start_agent(self.root, 'extra-review', 'test_reviewer')['lifecycle'], 'running')
        self.assertEqual(self.reconcile()['review_agents'], route['review_agents'])
        with self.assertRaisesRegex(ValueError, 'unknown explicit reviewer'):
            reconcile_route(self.root, additional_reviewers=('writer',))

    def test_accepted_target_head_or_descendant_preserves_qualified_plan(self):
        from getzilla.review_plan import validate_review_plan
        policy = json.loads((self.root / '.getzilla/config/routing.json').read_text())
        policy['review_floors']['delivery'] = ['code_reviewer', 'test_reviewer']
        self.write('.getzilla/config/routing.json', json.dumps(policy))
        self.write('app.py', 'value = 2\n')
        self.commit()
        head = git(self.root, 'rev-parse', 'HEAD')
        self.route()
        qualified = self.reconcile()
        self.assertIn('test_reviewer', qualified['review_agents'])
        descendant = git(self.root, 'commit-tree', head + '^{tree}', '-p', head, '-m', 'accepted target')
        for target in (head, descendant):
            with self.subTest(target=target):
                git(self.root, 'update-ref', 'refs/remotes/origin/main', target)
                self.assertEqual(git(self.root, 'rev-parse', 'HEAD'), head)
                self.assertEqual(validate_review_plan(self.root, qualified), [])

    def test_changed_route_head_base_cannot_borrow_the_target_base(self):
        from getzilla.review_plan import validate_review_plan
        self.write('app.py', 'value = 2\n')
        self.commit()
        self.route()
        qualified = self.reconcile()
        changed = dict(qualified, base_commit=git(self.root, 'rev-parse', 'HEAD'))
        self.assertTrue(validate_review_plan(self.root, changed))

    def test_acceptance_cannot_discard_a_previously_required_non_head_base(self):
        from getzilla.review_plan import validate_review_plan
        self.write('app.py', 'value = 2\n')
        self.commit()
        target = git(self.root, 'rev-parse', 'HEAD')
        self.write('app.py', 'value = 3\n')
        self.commit()
        self.route()
        initial = self.reconcile()
        git(self.root, 'update-ref', 'refs/remotes/origin/main', target)
        self.assertTrue(validate_review_plan(self.root, initial))
        qualified = self.reconcile()
        self.assertEqual(set(qualified['risk_assessment']['bases']), {self.base, target})
        git(self.root, 'update-ref', 'refs/remotes/origin/main', git(self.root, 'rev-parse', 'HEAD'))
        self.assertTrue(validate_review_plan(self.root, qualified))

    def test_distinct_non_head_base_with_equal_tree_is_still_required(self):
        self.write('app.py', 'value = 2\n')
        self.commit()
        target = git(self.root, 'rev-parse', 'HEAD')
        git(self.root, 'update-ref', 'refs/remotes/origin/main', target)
        git(self.root, 'commit', '--allow-empty', '-qm', 'same tree distinct source identity')
        self.route()
        qualified = self.reconcile()
        self.assertNotEqual(target, git(self.root, 'rev-parse', 'HEAD'))
        self.assertEqual(git(self.root, 'rev-parse', target + '^{tree}'), git(self.root, 'rev-parse', 'HEAD^{tree}'))
        self.assertEqual(set(qualified['risk_assessment']['bases']), {self.base, target})

    def test_empty_head_comparison_does_not_hide_findings_or_remove_the_only_base(self):
        from getzilla.review_plan import assess
        from getzilla.git_ranges import GitRangeBase, GitRangeSelection
        self.write('app.py', 'value = 2\n')
        self.commit()
        route = self.route()
        head = git(self.root, 'rev-parse', 'HEAD')
        route_base = GitRangeBase('route', 'route.base_commit', self.base, self.base)
        target = GitRangeBase('pr-target', 'refs/remotes/origin/main', head, head)
        finding = {'severity': 'error', 'code': 'pr-base-unavailable', 'path': 'git-refs', 'message': 'fixture'}
        incomplete = assess(self.root, route, GitRangeSelection([route_base, target], [finding]))
        self.assertEqual(incomplete['risk_assessment']['status'], 'incomplete')
        self.assertIn('pr-base-unavailable', incomplete['risk_assessment']['gaps'])
        self.assertEqual(set(incomplete['risk_assessment']['bases']), {self.base, head})
        for kind in ('route', 'unclassified'):
            with self.subTest(retained_kind=kind):
                entries = [route_base, GitRangeBase(kind, 'fixture', head, head)]
                selection = GitRangeSelection(entries)
                retained = assess(self.root, route, selection)
                self.assertEqual(set(retained['risk_assessment']['bases']), {self.base, head})
                self.assertEqual(selection.bases, entries)
        for kind in ('route', 'pr-target'):
            with self.subTest(kind=kind):
                only = assess(self.root, route, GitRangeSelection([GitRangeBase(kind, 'fixture', head, head)]))
                self.assertEqual(only['risk_assessment']['status'], 'complete')
                self.assertEqual(only['risk_assessment']['bases'], [head])

    def test_accepted_target_keeps_exact_role_policy_and_source_freshness(self):
        import copy
        from getzilla.review_plan import validate_review_plan
        self.write('app.py', 'value = 2\n')
        self.commit()
        self.route()
        qualified = self.reconcile()
        git(self.root, 'update-ref', 'refs/remotes/origin/main', git(self.root, 'rev-parse', 'HEAD'))
        self.assertEqual(validate_review_plan(self.root, qualified), [])
        changes = {'risk': 'high' if qualified['risk'] == 'low' else 'low',
                   'risk_assessment': {**qualified['risk_assessment'], 'bases': []},
                   'review_plan': {**qualified['review_plan'], 'digest': '0' * 64},
                   'review_agents': [], 'required_evidence': [], 'allowed_agents': []}
        for field, value in changes.items():
            with self.subTest(field=field):
                changed = copy.deepcopy(qualified)
                changed[field] = value
                self.assertTrue(validate_review_plan(self.root, changed))
        self.write('app.py', 'value = 3\n')
        self.assertTrue(validate_review_plan(self.root, qualified))
        self.commit()
        self.assertTrue(validate_review_plan(self.root, qualified))

    def test_accepted_target_does_not_supply_missing_receipt_evidence(self):
        from getzilla.receipts import validate_evidence
        self.write('app.py', 'value = 2\n')
        self.commit()
        self.route()
        qualified = self.reconcile()
        git(self.root, 'update-ref', 'refs/remotes/origin/main', git(self.root, 'rev-parse', 'HEAD'))
        gaps = validate_evidence(self.root, qualified)
        self.assertFalse(any('review plan' in gap for gap in gaps))
        self.assertIn('verification: missing receipt', gaps)
        self.assertIn('code_review: missing receipt', gaps)
