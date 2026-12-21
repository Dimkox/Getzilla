"""PYTEST_DONT_REWRITE: this module uses unittest assertions exclusively."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))

from getzilla import python_test_runner
from getzilla.python_test_runner import RunnerError, core_test_timeout, execute


class CoreTestTimeoutSelectionTests(unittest.TestCase):
    def _select(self, value):
        environment = {key: item for key, item in os.environ.items() if key != 'GETZILLA_TEST_TIMEOUT'}
        if value is not None:
            environment['GETZILLA_TEST_TIMEOUT'] = value
        with patch.dict(os.environ, environment, clear=True):
            return core_test_timeout()

    def test_default_budget_stays_900_seconds(self):
        self.assertEqual(self._select(None), 900)
        self.assertEqual(python_test_runner.TIMEOUT, 900)

    def test_explicit_seconds_replace_the_default_budget(self):
        self.assertEqual(self._select('1800'), 1800)
        self.assertEqual(self._select('86400'), 86400)

    def test_explicit_unlimited_removes_the_deadline(self):
        self.assertIsNone(self._select('unlimited'))

    def test_malformed_or_out_of_range_values_are_refused(self):
        for value in ('', '0', '-5', '1.5', 'abc', 'none', ' 900', '900 ', '86401', '９００', 'Unlimited'):
            with self.subTest(value=value), self.assertRaises(RunnerError):
                self._select(value)


class UnboundedExecutionTests(unittest.TestCase):
    def test_no_deadline_lets_the_owned_command_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            result = execute([sys.executable, '-c', 'import time; time.sleep(1.5); print("done")'],
                             Path(directory), dict(os.environ), timeout=None)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.terminal_state, 'completed')
        self.assertIn('done', result.stdout)

    def test_a_finite_deadline_still_stops_the_command(self):
        with tempfile.TemporaryDirectory() as directory:
            result = execute([sys.executable, '-c', 'import time; time.sleep(30)'],
                             Path(directory), dict(os.environ), timeout=1)
        self.assertEqual(result.terminal_state, 'timeout')
        self.assertNotEqual(result.returncode, 0)


class FactoryLiveSuiteTimeoutTests(unittest.TestCase):
    def _runner(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "disposable_exit_suite_timeout", Path(__file__).resolve().parents[1] / "factory/tests/run_disposable_exit.py")
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        return runner

    def _select(self, value):
        runner = self._runner()
        environment = {key: item for key, item in os.environ.items() if key != 'GETZILLA_TEST_TIMEOUT'}
        if value is not None:
            environment['GETZILLA_TEST_TIMEOUT'] = value
        with patch.dict(os.environ, environment, clear=True):
            return runner._suite_timeout()

    def test_default_live_suite_budget_stays_720_seconds(self):
        self.assertEqual(self._select(None), 720)

    def test_operator_override_reaches_the_live_suite(self):
        self.assertEqual(self._select('1400'), 1400)
        self.assertIsNone(self._select('unlimited'))

    def test_malformed_override_is_refused_for_the_live_suite(self):
        with self.assertRaises(RunnerError):
            self._select('0')


if __name__ == '__main__':
    unittest.main()
