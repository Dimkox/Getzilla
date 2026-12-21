from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
import unittest

from getzilla_factory.gz_reviewer import DiffEvidence, ReviewRequest
from getzilla_factory.gz_reviewer_execute import BoundaryProbe, ExecutionPlan, PlannedTests


HEAD = "a" * 40
BASE = "b" * 40
PATH = "factory/src/getzilla_factory/example.py"
TEST = "factory.tests.test_example"
PROBES = tuple(BoundaryProbe(f"probe_{i}", "assert True  # probe " + str(i)) for i in range(3))


class PlannedTestsTests(unittest.TestCase):
    def setUp(self):
        class Git:
            @contextmanager
            def review_checkouts(self, request, diff):
                yield (SimpleNamespace(workspace=Path("/fixture/head")),
                       SimpleNamespace(workspace=Path("/fixture/base")))

        self.git = Git()
        self.calls = []
        self.base_result = (10, b"")
        self.request = ReviewRequest(42, HEAD, "fixture")
        self.plan = ExecutionPlan(("factory/src/getzilla_factory/",), (TEST,), PROBES)

    def run_test(self, cwd, command, env):
        self.calls.append((cwd.name, command, env))
        if command[-1] == TEST:
            return 0, b"Ran 2 tests in 0.1s\n\nOK\ngetzilla-review-check-complete\n"
        return self.base_result if cwd.name == "base" else (0, b"getzilla-review-check-complete\n")

    def execute(self, paths=(PATH,), **diff_options):
        runner = PlannedTests(
            self.git, (self.plan,), confine=SimpleNamespace(command=lambda spec: ("sandbox",)),
            run=self.run_test,
        )
        return runner.execute(self.request, DiffEvidence(HEAD, BASE, paths, True, True, **diff_options))

    def test_runs_mapped_tests_and_probes_with_clean_child_environment(self):
        result = self.execute()
        self.assertTrue(result.passed)
        self.assertTrue(result.baseline_failure)
        self.assertEqual((result.head, result.base), (HEAD, BASE))
        self.assertEqual(result.boundary_checks, ("probe_0", "probe_1", "probe_2"))
        self.assertEqual((result.passed_cases, result.failed_cases), (4, 0))
        self.assertEqual(len(result.log_sha256), 64)
        self.assertEqual(len(self.calls), 7)
        for _, command, env in self.calls:
            self.assertEqual(command[:5], ("sandbox", "/usr/bin/python3", "-I", "-S", "-B"))
            self.assertEqual(set(env), {"PATH", "LANG"})

    def test_unmapped_and_sensitive_changes_do_not_execute(self):
        for paths, options in [
            ((PATH, "docs/example.md"), {}),
            (("factory/src/getzilla_factory_extra/example.py",), {}),
            ((PATH,), {"sensitive_content": True}),
        ]:
            with self.subTest(paths=paths):
                self.assertFalse(self.execute(paths, **options).passed)
                self.assertEqual(self.calls, [])

    def test_unexpected_baseline_failure_is_not_a_valid_regression(self):
        self.base_result = (2, b"unexpected failure")
        self.assertFalse(self.execute().baseline_failure)

    def test_plan_rejects_malformed_mapping_duplicate_probes_and_bad_test_id(self):
        for args in [
            (("../unsafe",), (TEST,), PROBES),
            ((PATH,), (TEST,), (PROBES[0],) * 3),
            ((PATH,), ("--help",), PROBES),
        ]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                ExecutionPlan(*args)

    def test_partial_or_ambiguous_plan_never_runs(self):
        runner = PlannedTests(self.git, (self.plan, self.plan), run=self.run_test)
        result = runner.execute(self.request, DiffEvidence(HEAD, BASE, (PATH,), True, True))
        self.assertFalse(result.passed)
        self.assertEqual(self.calls, [])

    def test_candidate_early_success_without_completion_marker_fails(self):
        def early_exit(cwd, command, env):
            return 0, b""
        runner = PlannedTests(
            self.git, (self.plan,), confine=SimpleNamespace(command=lambda spec: ("sandbox",)),
            run=early_exit,
        )
        result = runner.execute(self.request, DiffEvidence(HEAD, BASE, (PATH,), True, True))
        self.assertEqual(result.failed_cases, 4)
        self.assertFalse(result.baseline_failure)

    def test_runtime_uses_operator_plan_instead_of_builtin_fallback(self):
        from unittest.mock import Mock, patch
        from getzilla_factory.gz_reviewer_runtime import ConfiguredReview

        runner = SimpleNamespace(
            trusted_authors={"owner"}, allowed_models={"example/free:free"},
            proxy_lock=Mock(), invoke_model=Mock(), execution_plans=(self.plan,),
        )
        with patch("getzilla_factory.gz_reviewer_execute.PlannedTests") as execute:
            configured = ConfiguredReview(Mock(), Mock(), runner)
            diff = DiffEvidence(HEAD, BASE, (PATH,), True, True)
            self.assertIs(configured.execute(self.request, diff), execute.return_value.execute.return_value)
            execute.return_value.execute.assert_called_once_with(self.request, diff)
