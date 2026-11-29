"""Opt-in module timing observations from the existing pytest run.

Load with ``-p scripts.pytest_module_timings --getzilla-module-timings PATH``.
Seconds sum parent setup/call/teardown reports, excluding collection and worker
startup. Completeness describes this observation, not final process or CI success;
consumers must also check the exact run's exit status and clean-source gate.
"""
from __future__ import annotations

import hashlib
from importlib.metadata import version
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import subprocess
import sys
import time

import pytest
from _pytest.subtests import SubtestReport


def source_identity(root):
    def git(*args):
        return subprocess.run(['git', *args], cwd=root, check=True, capture_output=True,
                              text=True, encoding='utf-8', timeout=10).stdout.strip()
    head, tree = git('rev-parse', 'HEAD', 'HEAD^{tree}').splitlines()
    return {'head': head, 'tree': tree, 'clean': not git('status', '--porcelain', '--untracked-files=all')}


class ModuleTimings:
    def __init__(self, root, modules, output):
        self.root, self.output = Path(root), Path(output)
        self.modules = sorted(modules)
        if not self.modules or len(self.modules) != len(set(self.modules)) or any(
                PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts
                or PurePosixPath(path).as_posix() != path or not path.endswith('.py')
                for path in self.modules):
            raise pytest.UsageError('module timings require unique relative Python module paths')
        self.source = source_identity(self.root)
        self.expected_head = os.environ.get('GETZILLA_EXPECTED_HEAD')
        self.ci = {key: os.environ.get(variable) for key, variable in (
            ('repository', 'GITHUB_REPOSITORY'), ('run_id', 'GITHUB_RUN_ID'),
            ('run_attempt', 'GITHUB_RUN_ATTEMPT'), ('job', 'GITHUB_JOB'))}
        self.errors, self.workers, self.collection_skipped = set(), set(), set()
        try:
            self.ci.update(shard_index=int(os.environ['SHARD_INDEX']), shard_count=int(os.environ['SHARD_COUNT']))
            if (not all(self.ci.values()) and self.ci['shard_index'] != 0
                    or not self.ci['repository'] or not self.ci['job']
                    or int(self.ci['run_id']) <= 0 or int(self.ci['run_attempt']) <= 0
                    or not 0 <= self.ci['shard_index'] < self.ci['shard_count']):
                raise ValueError('invalid CI identity')
        except (KeyError, TypeError, ValueError):
            self.errors.add('invalid_ci_identity')
        self.ids, self.reports, self.excluded_subtests = None, {}, 0
        self.started = time.monotonic()

    def collection(self, ids):
        ids = tuple(ids)
        if len(ids) != len(set(ids)):
            self.errors.add('duplicate_collected_id')
        if self.ids is not None and ids != self.ids:
            self.errors.add('inconsistent_collection')
        else:
            self.ids = ids

    @pytest.hookimpl(optionalhook=True)
    def pytest_xdist_node_collection_finished(self, node, ids):
        self.workers.add(node.gateway.id)
        self.collection(ids)

    def pytest_collection_finish(self, session):
        if session.items:
            self.collection(item.nodeid for item in session.items)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node, error):
        if error is not None:
            self.errors.add('worker_failure')

    def pytest_collectreport(self, report):
        if report.failed:
            self.errors.add('collection_failure')
        if report.skipped:
            self.collection_skipped.add(report.nodeid.split('::', 1)[0])

    def pytest_runtest_logreport(self, report):
        # Subtests overlap the parent call and retain their type through xdist.
        if isinstance(report, SubtestReport):
            self.excluded_subtests += 1
            return
        duration = report.duration
        key = (report.nodeid, report.when)
        if (report.when not in {'setup', 'call', 'teardown'} or key in self.reports
                or report.nodeid not in (self.ids or ()) or report.outcome not in {'passed', 'failed', 'skipped'}
                or type(duration) not in (int, float) or not math.isfinite(duration) or duration < 0):
            self.errors.add('invalid_or_duplicate_report')
            return
        self.reports[key] = (duration, report.outcome, getattr(report, 'worker_id', 'controller'))
        if report.failed:
            self.errors.add('failed_parent')

    def pytest_sessionfinish(self, session, exitstatus):
        modules = {path: {'seconds': 0.0, 'collected': 0, 'completed': 0,
                         'collection_skipped': path in self.collection_skipped} for path in self.modules}
        for nodeid in self.ids or ():
            module = nodeid.split('::', 1)[0]
            if module not in modules:
                self.errors.add('unselected_module')
                continue
            result = modules[module]
            result['collected'] += 1
            phases = {phase: self.reports[(nodeid, phase)] for phase in ('setup', 'call', 'teardown')
                      if (nodeid, phase) in self.reports}
            result['seconds'] += sum(value[0] for value in phases.values())
            required = {'setup', 'teardown'}
            if phases.get('setup', (0, None))[1] == 'passed':
                required.add('call')
            if set(phases) != required or len({value[2] for value in phases.values()}) != 1:
                self.errors.add('incomplete_parent')
            else:
                result['completed'] += 1
        after = source_identity(self.root)
        if not self.source['clean'] or after != self.source or self.source['head'] != self.expected_head:
            self.errors.add('source_mismatch')
        if exitstatus != 0:
            self.errors.add('pytest_unsuccessful')
        if not self.ids:
            self.errors.add('no_collected_tests')
        for result in modules.values():
            result['seconds'] = round(result['seconds'], 6)
        data = {'schema_version': 1, 'metric': 'sum-parent-setup-call-teardown-seconds',
            'source': {**self.source, 'expected_head': self.expected_head}, 'source_after': after, 'ci': self.ci,
            'platform': sys.platform, 'python': platform.python_version(), 'pytest': pytest.__version__,
            'xdist': version('pytest-xdist'), 'workers': len(self.workers),
            'selected_modules_sha256': hashlib.sha256(('\n'.join(self.modules) + '\n').encode()).hexdigest(),
            'modules': modules, 'parent_tests': {'collected': len(self.ids or ()),
                'completed': sum(item['completed'] for item in modules.values())},
            'excluded_subtests': self.excluded_subtests, 'pytest_exitstatus': int(exitstatus),
            'elapsed_seconds': round(time.monotonic() - self.started, 6),
            'complete': not self.errors, 'errors': sorted(self.errors)}
        # Exclusive creation prevents a competing worker or stale artifact from being overwritten.
        with self.output.open('x', encoding='utf-8') as stream:
            json.dump(data, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write('\n')


def pytest_addoption(parser):
    parser.addoption('--getzilla-module-timings', metavar='PATH', help='Write source-bound parent module costs')


def pytest_configure(config):
    output = config.getoption('getzilla_module_timings')
    if output and not hasattr(config, 'workerinput'):
        config.pluginmanager.register(ModuleTimings(config.rootpath, config.args, output), 'getzilla-module-timings')
