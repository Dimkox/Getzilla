"""Source-bound module costs from parent reports, including real xdist forwarding."""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(importlib.util.find_spec('pytest') and importlib.util.find_spec('xdist')
                     and shutil.which('git'), 'requires pytest, pytest-xdist and Git')
class ModuleTimingsTests(unittest.TestCase):
    def setUp(self):
        self.plugin = importlib.import_module('scripts.pytest_module_timings')
        import pytest
        self.pytest = pytest
        temporary = tempfile.TemporaryDirectory(prefix='public-module-timings-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / 'project'
        (self.root / 'tests').mkdir(parents=True)
        for name in ('test_a.py', 'test_b.py', 'test_empty.py'):
            (self.root / 'tests' / name).write_text('# Public timing fixture.\n', encoding='utf-8')
        self.git('init', '--quiet')
        self.commit()
        self.head = self.git('rev-parse', 'HEAD')
        self.environment = {'GETZILLA_EXPECTED_HEAD': self.head, 'GITHUB_RUN_ID': '17',
            'GITHUB_RUN_ATTEMPT': '2', 'GITHUB_JOB': 'linux-core-tests',
            'GITHUB_REPOSITORY': 'example/project', 'SHARD_INDEX': '0', 'SHARD_COUNT': '4'}
        environment = patch.dict(os.environ, self.environment)
        environment.start()
        self.addCleanup(environment.stop)
        self.modules = ['tests/test_a.py', 'tests/test_b.py', 'tests/test_empty.py']
        self.node = SimpleNamespace(gateway=SimpleNamespace(id='gw0'))
        self.ids = ['tests/test_a.py::test_case[PRIVATE_PARAMETER]', 'tests/test_b.py::test_skip']

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.root, text=True, capture_output=True,
                              check=True, timeout=10).stdout.strip()

    def commit(self):
        self.git('add', '.')
        self.git('-c', 'user.name=Public Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '--quiet', '-m', 'Public fixture')

    def collector(self, name='timings'):
        collector = self.plugin.ModuleTimings(self.root, self.modules, self.directory / f'{name}.json')
        collector.pytest_xdist_node_collection_finished(self.node, self.ids)
        return collector

    def report(self, nodeid, when, duration, outcome='passed', worker='gw0'):
        return self.pytest.TestReport(nodeid=nodeid, location=(nodeid.split('::')[0], 0, 'public'),
            keywords={}, outcome=outcome, longrepr=None, when=when, duration=duration,
            start=0, stop=duration, worker_id=worker)

    def complete(self, collector, call_duration=5.0, call_worker='gw0'):
        for phase, duration in (('setup', 1.0), ('call', call_duration), ('teardown', 0.5)):
            worker = call_worker if phase == 'call' else 'gw0'
            collector.pytest_runtest_logreport(self.report(self.ids[0], phase, duration, worker=worker))
        collector.pytest_runtest_logreport(self.report(self.ids[1], 'setup', 0.25, 'skipped'))
        collector.pytest_runtest_logreport(self.report(self.ids[1], 'teardown', 0.25))

    def result(self, collector, name='timings', exitstatus=0):
        collector.pytest_sessionfinish(None, exitstatus)
        return json.loads((self.directory / f'{name}.json').read_text(encoding='utf-8'))

    def test_parent_phases_include_setup_skips_and_exclude_overlapping_subtests(self):
        from _pytest.subtests import SubtestContext, SubtestReport
        collector = self.collector()
        self.complete(collector)
        subtest = SubtestReport._new(self.report(self.ids[0], 'call', 2.0),
            SubtestContext(msg=None, kwargs={'private': 'PRIVATE_PARAMETER'}), None, None)
        collector.pytest_runtest_logreport(subtest)
        data = self.result(collector)
        self.assertTrue(data['complete'], data['errors'])
        self.assertEqual(data['modules']['tests/test_a.py']['seconds'], 6.5)
        self.assertEqual(data['modules']['tests/test_b.py']['seconds'], 0.5)
        self.assertEqual(data['modules']['tests/test_empty.py']['seconds'], 0.0)
        self.assertEqual(data['parent_tests'], {'collected': 2, 'completed': 2})
        self.assertEqual(data['excluded_subtests'], 1)
        self.assertEqual(data['source']['head'], self.head)
        self.assertEqual(data['source']['tree'], self.git('rev-parse', 'HEAD^{tree}'))
        self.assertEqual(data['ci']['run_id'], '17')
        self.assertEqual(data['ci']['run_attempt'], '2')
        self.assertEqual(data['ci']['shard_index'], 0)
        self.assertNotIn('PRIVATE_PARAMETER', json.dumps(data))

    def test_incomplete_or_duplicate_reports_and_worker_failures_are_not_weights(self):
        for index, failure in enumerate(('missing', 'duplicate', 'collection', 'duration', 'worker', 'moved')):
            with self.subTest(failure=failure):
                name = f'incomplete-{index}'
                collector = self.collector(name)
                if failure == 'missing':
                    collector.pytest_runtest_logreport(self.report(self.ids[0], 'teardown', 1.0))
                elif failure == 'duration':
                    self.complete(collector, call_duration=float('nan'))
                elif failure == 'moved':
                    collector.pytest_xdist_node_collection_finished(
                        SimpleNamespace(gateway=SimpleNamespace(id='gw1')), self.ids)
                    self.complete(collector, call_worker='gw1')
                else:
                    self.complete(collector)
                if failure == 'duplicate':
                    collector.pytest_runtest_logreport(self.report(self.ids[0], 'call', 9.0))
                elif failure == 'collection':
                    collector.pytest_xdist_node_collection_finished(self.node, list(reversed(self.ids)))
                elif failure == 'worker':
                    collector.pytest_testnodedown(self.node, 'public worker failure')
                data = self.result(collector, name)
                self.assertFalse(data['complete'])
                self.assertTrue(data['errors'])
                self.assertLessEqual(data['modules']['tests/test_a.py']['seconds'], 6.5)

    def test_failed_tests_wrong_head_and_changed_source_remain_incomplete(self):
        failed = self.collector('failed')
        self.complete(failed)
        self.assertFalse(self.result(failed, 'failed', 1)['complete'])
        with patch.dict(os.environ, {'GETZILLA_EXPECTED_HEAD': '0' * 40}):
            wrong = self.collector('wrong')
            self.complete(wrong)
            self.assertFalse(self.result(wrong, 'wrong')['complete'])
        changed = self.collector('changed')
        self.complete(changed)
        (self.root / 'tests/test_a.py').write_text('# Changed source.\n', encoding='utf-8')
        self.assertFalse(self.result(changed, 'changed')['complete'])

    def test_real_xdist_collects_once_without_journal_and_preserves_failure_exit(self):
        (self.root / 'tests/test_a.py').write_text('''import os
import unittest

def test_nested(subtests):
    for value in range(3):
        with subtests.test(value=value):
            assert value >= 0

class TestPublic(unittest.TestCase):
    def test_unittest(self):
        for value in range(2):
            with self.subTest(value=value):
                self.assertGreaterEqual(value, 0)

def test_outcome():
    assert os.environ.get('PUBLIC_FAIL') != '1'
''', encoding='utf-8')
        self.commit()
        head = self.git('rev-parse', 'HEAD')
        environment = {**os.environ, **self.environment, 'GETZILLA_EXPECTED_HEAD': head,
            'PYTHONPATH': str(ROOT), 'PYTHONDONTWRITEBYTECODE': '1', 'PYTEST_ADDOPTS': ''}
        for key in tuple(environment):
            # The nested run must load the real xdist plugin by itself, also when the verify runner
            # that hosts this test has disabled plugin autoload for its own explicit plugin list.
            if key.startswith('GETZILLA_JOURNAL') or key == 'PYTEST_DISABLE_PLUGIN_AUTOLOAD':
                del environment[key]
        command = [sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider',
                   '-p', 'scripts.pytest_module_timings', '-n', '1', '--max-worker-restart=0',
                   '--rootdir', str(self.root), 'tests/test_a.py']
        for enabled, failure in ((False, False), (True, False), (True, True)):
            with self.subTest(enabled=enabled, failure=failure):
                output = self.directory / f'xdist-{enabled}-{failure}.json'
                arguments = [*command, '--getzilla-module-timings', str(output)] if enabled else command
                result = subprocess.run(arguments, cwd=self.root, env={**environment, 'PUBLIC_FAIL': str(int(failure))},
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, int(failure), result.stdout + result.stderr)
                self.assertEqual(output.exists(), enabled)
                if enabled:
                    data = json.loads(output.read_text(encoding='utf-8'))
                    self.assertEqual(data['complete'], not failure, data['errors'])
                    self.assertEqual(data['parent_tests'], {'collected': 3, 'completed': 3})
                    self.assertEqual(data['excluded_subtests'], 5)
                    self.assertEqual(data['workers'], 1)
                    self.assertEqual(data['source']['head'], head)
                    self.assertGreater(data['modules']['tests/test_a.py']['seconds'], 0)


if __name__ == '__main__':
    unittest.main()
