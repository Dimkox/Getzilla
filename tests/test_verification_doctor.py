from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla.util import find_tool
from getzilla.python_test_runner import WorkerSelection
from getzilla.doctor import run_doctor
from getzilla import architecture as architecture_module
from getzilla import receipts as receipts_module
from getzilla import util as util_module
from getzilla import verification as verification_module
from getzilla.change import start_change
from getzilla.router import build_route
from getzilla.spec import dump_canonical_spec
from getzilla.state import get_active_change
from tests._support import activate_owned_route, synchronize_fixture_scope
from getzilla.verification import (
    CheckResult,
    GitRangeSelection,
    _git_diff_check,
    _change_specs,
    _contracts,
    _governance_check,
    _workflow_artifacts_check,
    _node,
    _python,
    _secret_scan,
    _sql_safety,
    verify,
)
from tests._support import project_copy as full_project_copy


def project_copy(*, git: bool = False, verification_fixture: bool = False):
    # Verifier fixtures exercise synthetic projects, not another copy of the
    # complete runtime's scanner results. Full-source coverage stays explicit.
    return full_project_copy(git=git, minimal_runtime=True, verification_fixture=verification_fixture)


@contextlib.contextmanager
def _installed_linters():
    """A host without ruff or bandit refuses PR mode first; tests that pin later checks stub them (#198)."""
    with patch.object(verification_module, '_ruff', return_value=CheckResult('ruff', 'pass', 'stub')), \
            patch.object(verification_module, '_bandit', return_value=CheckResult('bandit', 'pass', 'stub')):
        yield


@contextlib.contextmanager
def _architecture_fixture_factory_boundary():
    """Architecture/adoption fixture does not execute the unrelated Factory suite."""
    with patch.object(verification_module, '_factory_unit', side_effect=lambda _root: [
            CheckResult('factory-unit', 'skip', 'outside architecture/adoption fixture')]):
        yield


class ArchitectureFixtureBoundaryTests(unittest.TestCase):
    def test_only_unrelated_factory_callback_is_scoped_and_restored(self):
        original_factory = verification_module._factory_unit
        real_guards = (verification_module.verify, verification_module._architecture_preflight_check,
                       verification_module._architecture_check, VerificationTests._adopt_architecture)
        with tempfile.TemporaryDirectory(dir=ROOT / '.getzilla/runtime') as raw:
            root = Path(raw)
            (root / 'factory').mkdir()
            (root / 'factory/pyproject.toml').write_text('# genuinely owned dispatcher fixture\n')
            with patch.object(verification_module, '_factory_unit',
                              side_effect=RuntimeError('irrelevant owned Factory callback')) as sentinel:
                results = []
                with _architecture_fixture_factory_boundary():
                    dispatch = verification_module._CheckDispatch(results, 'fast')
                    try:
                        verification_module._dispatch_factory_unit(root, dispatch)
                        outcome = 'isolated'
                    except RuntimeError:
                        outcome = 'unrelated-callback-executed'
                    self.assertEqual(outcome, 'isolated')
                    self.assertEqual([(item.name, item.status) for item in results], [('factory-unit', 'skip')])
                    self.assertEqual(real_guards, (verification_module.verify,
                        verification_module._architecture_preflight_check, verification_module._architecture_check,
                        VerificationTests._adopt_architecture))
                    sentinel.assert_not_called()
                self.assertIs(verification_module._factory_unit, sentinel)
        self.assertIs(verification_module._factory_unit, original_factory)
        with self.assertRaisesRegex(ValueError, 'owned context exit'):
            with _architecture_fixture_factory_boundary():
                raise ValueError('owned context exit')
        self.assertIs(verification_module._factory_unit, original_factory)

    def test_copied_models_do_not_claim_the_original_repository_resource_profile(self):
        policy = ROOT / 'architecture/queue-analysis-profile.json'
        original_policy = policy.read_bytes()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            VerificationTests._adopt_architecture(root)
            self.assertFalse((root / 'architecture/queue-analysis-profile.json').exists())
            for relative in ('architecture/system.yaml', 'architecture/rules.yaml',
                             'schemas/architecture-system.schema.json', 'schemas/architecture-rules.schema.json'):
                self.assertEqual((root / relative).read_bytes(), (ROOT / relative).read_bytes())
        self.assertEqual(policy.read_bytes(), original_policy)

    def test_metadata_fixture_never_starts_the_unrelated_factory_suite(self):
        # Execute the real metadata fixture under a tripwire; a Factory subprocess
        # here used to recursively rerun its full suite inside Core discovery.
        with patch.object(verification_module, '_factory_unit',
                          side_effect=AssertionError('unrelated Factory suite reached')) as factory:
            result = unittest.TestResult()
            case = VerificationTests('test_verify_reports_architecture_metadata_without_exact_worktree_sha')
            case.run(result)
            self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
            factory.assert_not_called()
            self.assertIs(verification_module._factory_unit, factory)


_PASSING_UNITTEST = (
    'import unittest\n'
    '\n'
    'class OkTests(unittest.TestCase):\n'
    '    def test_ok(self) -> None:\n'
    '        self.assertTrue(True)\n'
)

_FAILING_UNITTEST = (
    'import unittest\n'
    '\n'
    'class FailTests(unittest.TestCase):\n'
    '    def test_fail(self) -> None:\n'
    '        self.fail("expected failure")\n'
)

_ADOPTION_MARKER = '''{
  "architecture_id": "ARCH-ADAPTIVE-GROK-M2",
  "schema_version": 1,
  "state": "adopted"
}
'''


@contextlib.contextmanager
def _divergent_pr_graph(route_files: dict[str, str]):
    """Create clean divergent route and local PR target histories."""
    with project_copy(git=True) as root:
        common = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
        ).strip()
        source_branch = subprocess.check_output(
            ['git', 'branch', '--show-current'], cwd=root, text=True, encoding='utf-8'
        ).strip()
        for rel, content in route_files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
        subprocess.run(['git', 'add', '.'], cwd=root, check=True)
        subprocess.run(['git', 'commit', '-qm', 'route base'], cwd=root, check=True)
        route_base = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
        ).strip()
        (root / 'feature.txt').write_text('feature\n', encoding='utf-8')
        subprocess.run(['git', 'add', 'feature.txt'], cwd=root, check=True)
        subprocess.run(['git', 'commit', '-qm', 'feature'], cwd=root, check=True)

        subprocess.run(['git', 'checkout', '-qb', 'pr-target', common], cwd=root, check=True)
        (root / 'target.txt').write_text('target\n', encoding='utf-8')
        subprocess.run(['git', 'add', 'target.txt'], cwd=root, check=True)
        subprocess.run(['git', 'commit', '-qm', 'target'], cwd=root, check=True)
        target = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
        ).strip()
        subprocess.run(
            ['git', 'update-ref', 'refs/remotes/origin/main', target],
            cwd=root,
            check=True,
        )
        subprocess.run(['git', 'checkout', '-q', source_branch], cwd=root, check=True)
        yield root, route_base, target, common


@contextlib.contextmanager
def _criss_cross_pr_graph():
    """Create two heads with two distinct best common ancestors."""
    with project_copy(git=True) as root:
        common = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
        ).strip()
        tree = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD^{tree}'], cwd=root, text=True, encoding='utf-8'
        ).strip()

        def commit(message: str, *parents: str) -> str:
            command = ['git', 'commit-tree', tree]
            for parent in parents:
                command.extend(['-p', parent])
            return subprocess.check_output(
                command,
                cwd=root,
                input=message + '\n',
                text=True,
                encoding='utf-8',
            ).strip()

        left = commit('left', common)
        right = commit('right', common)
        source = commit('source merge', left, right)
        target = commit('target merge', right, left)
        source_branch = subprocess.check_output(
            ['git', 'branch', '--show-current'], cwd=root, text=True, encoding='utf-8'
        ).strip()
        subprocess.run(
            ['git', 'update-ref', f'refs/heads/{source_branch}', source], cwd=root, check=True
        )
        subprocess.run(
            ['git', 'update-ref', 'refs/remotes/origin/main', target], cwd=root, check=True
        )
        subprocess.run(
            ['git', 'symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main'],
            cwd=root,
            check=True,
        )
        yield root, left, right, target


def _check(report: dict, name: str) -> dict | None:
    for item in report.get('checks', []):
        if item.get('name') == name:
            return item
    return None


def _names(items) -> list[str]:
    return [item.name if hasattr(item, 'name') else item.get('name') for item in items]


def _valid_change_spec(change_id: str) -> dict:
    return {
        'schema_version': 2, 'change_id': change_id,
        'objective': {'id': 'OBJ-001', 'statement': 'verify selection', 'success_metric': 'selected', 'target': 'all'},
        'risk': {'tier': 'green', 'domains': []},
        'acceptance_criteria': [{'id': 'AC-001', 'statement': 'selected', 'evidence': [{'receipt': 'verification'}]}],
        'invariants': [], 'forbidden_outcomes': [],
        'contracts': {'openapi': [], 'json_schema': [], 'events': []},
        'observability': [], 'rollback': {'strategy': 'forward_fix', 'maximum_steps': 1},
        'approvals': {'required_scopes': []},
    }


def _which_except(*blocked: str):
    def exists(name: str) -> bool:
        if name in blocked:
            return False
        return shutil.which(name) is not None

    return exists


def _which_only(*allowed: str):
    def exists(name: str) -> bool:
        if name in allowed:
            return True
        if name in {'ruff', 'bandit', 'coverage', 'semgrep', 'trivy', 'pytest', 'npm'}:
            return False
        return shutil.which(name) is not None

    return exists


_FAKE_RUFF = '''#!/usr/bin/env python3
import sys
from pathlib import Path

needle = "import unused_module"
fail = False
args = [a for a in sys.argv[1:] if a != "check" and not a.startswith("-")]
for raw in args:
    path = Path(raw)
    files = [path] if path.is_file() else list(path.rglob("*.py")) if path.exists() else []
    for item in files:
        try:
            text = item.read_text(encoding="utf-8")
        except OSError:
            continue
        if needle in text:
            print(f"{item}: F401 unused import")
            fail = True
sys.exit(1 if fail else 0)
'''

_FAKE_BANDIT = '''#!/usr/bin/env python3
import sys
from pathlib import Path

args = sys.argv[1:]
paths = []
i = 0
while i < len(args):
    if args[i] in {"-c", "--config"}:
        i += 2
        continue
    if args[i] in {"-q", "-r", "--quiet", "--recursive"}:
        i += 1
        continue
    if args[i].startswith("-"):
        i += 1
        continue
    paths.append(args[i])
    i += 1
fail = False
for raw in paths:
    path = Path(raw)
    files = [path] if path.is_file() else list(path.rglob("*.py")) if path.exists() else []
    for item in files:
        try:
            text = item.read_text(encoding="utf-8")
        except OSError:
            continue
        if "eval(" in text:
            print(f"{item}: B307 use of eval")
            fail = True
sys.exit(1 if fail else 0)
'''

_FAKE_COVERAGE_FAIL_REPORT = '''#!/usr/bin/env python3
import os
import sys
if len(sys.argv) > 1 and sys.argv[1] == "run":
    rest = sys.argv[2:]
    if "--rcfile" in rest:
        idx = rest.index("--rcfile")
        del rest[idx:idx + 2]
    else:
        rest = [item for item in rest if not item.startswith("--rcfile=")]
    os.execv(sys.executable, [sys.executable, *rest])
if len(sys.argv) > 1 and sys.argv[1] == "report":
    print("TOTAL 0 0 0%")
    sys.exit(1)
sys.exit(0)
'''


def _install_tool(bindir: Path, name: str, body: str) -> None:
    path = bindir / (name + '.py' if os.name == 'nt' else name)
    path.write_text(body, encoding='utf-8', newline='\n')
    if os.name == 'nt':
        (bindir / (name + '.cmd')).write_text(
            f'@"{sys.executable}" "{path}" %*\r\n', encoding='utf-8', newline='')
    else:
        path.chmod(path.stat().st_mode | stat.S_IEXEC)

class _PathTools:
    def __init__(self, tools: dict[str, str]) -> None:
        self.tools = tools
        self._scope = None

    def __enter__(self) -> Path:
        with contextlib.ExitStack() as scope:
            bindir = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix='getzilla-tools-')))
            for name, body in self.tools.items():
                _install_tool(bindir, name, body)
            # Keep unrelated installed tools, but let this fixture's explicit tools win.
            original_search_path = util_module.tool_search_path()
            scope.enter_context(patch.object(util_module, 'environment_scripts_dir', return_value=None))
            scope.enter_context(patch.object(util_module, 'user_tool_dirs', return_value=[]))
            scope.enter_context(patch.dict(os.environ, {'PATH': f'{bindir}{os.pathsep}{original_search_path}'}))
            self._scope = scope.pop_all()
            return bindir

    def __exit__(self, *exc) -> None:
        if self._scope is not None:
            self._scope.close()


class VerificationTests(unittest.TestCase):
    def _public_core_cleanup_checks(self, exitcode: int, *, backend: str = 'pytest-xdist',
                                    cleanup_target: str = 'tests', cleanup_fails: bool = True):
        from getzilla import python_test_runner as runner
        from getzilla.python_test_runner import CoreTestRun, ProcessResult

        class PublicManager:
            def __enter__(self):
                return object()

            def __exit__(self, *args):
                if cleanup_fails:
                    raise OSError('SYNTHETIC_CLEANUP_VALUE\n' + '\x1b[31mPUBLIC_VALUE' * 80)

        class PublicCancellation:
            result = None

            def check(self, result):
                self.result = result

        process = ProcessResult(['public-pytest-metadata'], exitcode,
                                stdout='SYNTHETIC_STDOUT', stderr='SYNTHETIC_STDERR')
        coverage = ProcessResult(['public-coverage-metadata'], 0)
        target = process if cleanup_target == 'tests' else coverage
        cancellation = PublicCancellation()
        with runner._output_resource(PublicManager(), {'result': target}, 'public capture', cancellation):
            pass
        self.assertIs(cancellation.result, target)
        self.assertEqual(process.returncode, exitcode)
        if cleanup_fails:
            self.assertIn('SYNTHETIC_CLEANUP_VALUE', target.cleanup_error)
        else:
            self.assertEqual(target.cleanup_error, '')
        workers = 2 if backend == 'pytest-xdist' else 0
        core = CoreTestRun(process, coverage, workers, {'engine': backend}, {})

        def blocked(*args, **kwargs):
            raise AssertionError('actual test backend is forbidden in this public metadata fixture')

        with contextlib.ExitStack() as stack:
            guards = [
                stack.enter_context(patch.object(verification_module, 'execute', side_effect=blocked)),
                stack.enter_context(patch.object(verification_module, 'run_named_tests', side_effect=blocked)),
                stack.enter_context(patch.object(verification_module, '_command_check', side_effect=blocked)),
                stack.enter_context(patch.object(runner, 'execute', side_effect=blocked)),
                stack.enter_context(patch.object(runner, 'run_core_tests', side_effect=blocked)),
                stack.enter_context(patch.object(runner, 'run_named_tests', side_effect=blocked)),
            ]
            stack.enter_context(patch.object(verification_module, 'core_worker_selection',
                                            return_value=WorkerSelection(workers, 'configuration')))
            stack.enter_context(patch.object(verification_module, '_trusted_pytest_metadata', return_value={}))
            port = stack.enter_context(patch.object(verification_module, 'run_core_tests', return_value=core))
            checks = verification_module._core_python_checks(ROOT, 'pr', False, keep_going=True)
            port.assert_called_once_with(ROOT, 'pr', workers)
            for guard in guards:
                guard.assert_not_called()
        return process, checks

    def test_producer_cleanup_effective_pytest_failures_sanitize_both_streams(self) -> None:
        for exitcode in (0, 1):
            with self.subTest(exitcode=exitcode):
                process, checks = self._public_core_cleanup_checks(exitcode)
                self.assertEqual(process.returncode, exitcode)
                self.assertEqual([item.status for item in checks], ['fail', 'pass'])
                self.assertIn(f'exit={exitcode}', checks[0].summary)
                self.assertIn('test_timeout=900s', checks[0].summary)
                self.assertFalse('SYNTHETIC' in checks[0].stdout + checks[0].stderr,
                                 'producer cleanup failure must not publish fixture values')
                self.assertFalse(any(value in checks[0].stderr for value in ('PUBLIC_VALUE', '\x1b')),
                                 'cleanup exception text and controls must remain private')
                self.assertIn('pytest_failure_ids=null', checks[0].stdout)
                self.assertIn('pytest_failure_ids=null', checks[0].stderr)
                self.assertIn('cleanup failed:', checks[0].stderr)
                self.assertLessEqual(len(checks[0].stderr), 12000)

    def test_core_cleanup_details_disclose_missing_provenance_without_private_values(self) -> None:
        process, checks = self._public_core_cleanup_checks(0)
        self.assertIn('SYNTHETIC_CLEANUP_VALUE', process.cleanup_error)
        metadata = checks[0].details[0].get('cleanup')
        self.assertIsNotNone(metadata, 'Core must disclose cleanup provenance availability')
        self.assertEqual(metadata['status'], 'unavailable')
        self.assertNotIn('SYNTHETIC_CLEANUP_VALUE', json.dumps(metadata))

    def test_handled_runner_cleanup_sidecar_keeps_exception_private(self) -> None:
        from getzilla import python_test_runner as runner
        primary = runner.RunnerError('PRIVATE_PRIMARY_CANARY')
        runner._retain_cleanup(primary, runner._cleanup_failure(
            'stdout_capture_file', PermissionError(13, 'PRIVATE_CLEANUP_CANARY')))

        def blocked(*args, **kwargs):
            raise AssertionError('actual backend forbidden')

        with patch.object(verification_module, 'core_worker_selection',
                          return_value=WorkerSelection(0, 'configuration')), \
                patch.object(verification_module, 'run_core_tests', side_effect=primary), \
                patch.object(verification_module, 'execute', side_effect=blocked), \
                patch.object(verification_module, 'run_named_tests', side_effect=blocked), \
                patch.object(verification_module, '_command_check', side_effect=blocked):
            checks = verification_module._core_python_checks(ROOT, 'pr', False, keep_going=True)
        self.assertEqual(primary.args, ('PRIVATE_PRIMARY_CANARY',))
        self.assertEqual([item.status for item in checks], ['fail', 'fail'])
        self.assertEqual(checks[0].details[0]['cleanup']['facts'][0]['category'], 'permission')
        self.assertNotIn('PRIVATE_', json.dumps([item.to_dict() for item in checks]))

    def test_producer_cleanup_keeps_clean_and_nonpytest_stream_contracts(self) -> None:
        process, clean = self._public_core_cleanup_checks(0, cleanup_fails=False)
        self.assertEqual(process.returncode, 0)
        self.assertEqual([item.status for item in clean], ['pass', 'pass'])
        self.assertIn('SYNTHETIC_STDOUT', clean[0].stdout)
        self.assertIn('SYNTHETIC_STDERR', clean[0].stderr)
        _, legacy = self._public_core_cleanup_checks(0, backend='unittest')
        self.assertEqual([item.status for item in legacy], ['fail', 'pass'])
        self.assertIn('SYNTHETIC_STDOUT', legacy[0].stdout)
        self.assertIn('SYNTHETIC_STDERR', legacy[0].stderr)
        self.assertFalse(any(value in legacy[0].stderr for value in
                             ('SYNTHETIC_CLEANUP_VALUE', 'PUBLIC_VALUE', '\x1b')),
                         'legacy stream compatibility must not append cleanup exception values')
        self.assertIn('cleanup failed:', legacy[0].stderr)

    def test_producer_coverage_cleanup_preserves_status_without_exception_values(self) -> None:
        process, checks = self._public_core_cleanup_checks(0, cleanup_target='coverage')
        self.assertEqual(process.returncode, 0)
        self.assertEqual([item.status for item in checks], ['pass', 'fail'])
        self.assertIn('SYNTHETIC_STDOUT', checks[0].stdout)
        self.assertIn('exit=0', checks[1].summary)
        self.assertIn('cleanup failed:', checks[1].stderr)
        self.assertFalse(any(value in checks[1].stderr for value in
                             ('SYNTHETIC_CLEANUP_VALUE', 'PUBLIC_VALUE', '\x1b')),
                         'coverage cleanup metadata must not publish exception values')
        self.assertLessEqual(len(checks[1].stderr), 12000)







    def test_known_pytest_caller_sanitizes_both_streams_without_changing_result(self) -> None:
        from getzilla.python_test_runner import CoreTestRun, ProcessResult
        core = CoreTestRun(ProcessResult(['pytest'], 1, stdout='SYNTHETIC_STDOUT', stderr='SYNTHETIC_STDERR'),
                           ProcessResult(['coverage'], 1), 2, {'engine': 'pytest-xdist'}, {})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tests').mkdir()
            with patch.object(verification_module, '_trusted_pytest_metadata', return_value={}), \
                    patch.object(verification_module, 'core_worker_selection', return_value=WorkerSelection(2, 'configuration')), \
                    patch.object(verification_module, 'run_core_tests', return_value=core):
                checks = verification_module._core_python_checks(root, 'pr', False, keep_going=True)
        self.assertEqual([item.status for item in checks], ['fail', 'fail'])
        self.assertNotIn('SYNTHETIC', checks[0].stdout + checks[0].stderr)
        self.assertIn('workers=2 exit=1', checks[0].summary)
        self.assertIn('test_timeout=900s', checks[0].summary)







    def test_core_result_records_sanitized_failure_location_before_coverage(self) -> None:
        from getzilla.python_test_runner import CoreTestRun, ProcessResult
        output = ('==== FAILURES ====\ntests/test_peer.py:174: AssertionError: secret-token-123\n' +
                  'coverage rows\n' * 2000 + 'FAILED tests/test_peer.py::test_close - secret-token-123\n')
        core = CoreTestRun(ProcessResult(['pytest'], 1, stdout=output), None, 8, {'engine': 'pytest-xdist'}, {})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tests').mkdir()
            with patch.object(verification_module, '_trusted_pytest_metadata', return_value={'tests/test_peer.py': (200, {'test_close'})}), \
                    patch.object(verification_module, 'core_worker_selection', return_value=WorkerSelection(8, 'configuration')), \
                    patch.object(verification_module, 'run_core_tests', return_value=core):
                checks = verification_module._core_python_checks(root, 'pr', False, keep_going=True)
        result = next(check for check in checks if check.name == 'python-unittest')
        self.assertEqual(result.status, 'fail')
        self.assertIn('tests/test_peer.py:174: AssertionError', result.stdout)
        self.assertIn('FAILED tests/test_peer.py::test_close', result.stdout)
        self.assertNotIn('secret-token-123', result.stdout)

    def test_core_result_normalizes_windows_paths_before_real_metadata_binding(self) -> None:
        from getzilla.python_test_runner import CoreTestRun, ProcessResult
        path = 'tests/test_verification_doctor.py'
        node = 'VerificationTests::test_pytest_metadata_only_trusts_tracked_source_names'
        for separator in ('/', '\\'):
            with self.subTest(separator=separator):
                reported_path = path.replace('/', separator)
                output = (f'==== FAILURES ====\r\n{reported_path}:320: AssertionError: PRIVATE_VALUE\r\n'
                          f'FAILED {reported_path}::{node} - PRIVATE_VALUE\r\n'
                          f'FAILED tests{separator}untracked_private.py::test_secret\r\n')
                core = CoreTestRun(ProcessResult(['pytest'], 1, stdout=output), None, 2, {'engine': 'pytest-xdist'}, {})
                with patch.object(verification_module, 'core_worker_selection', return_value=WorkerSelection(2, 'configuration')), \
                        patch.object(verification_module, 'run_core_tests', return_value=core):
                    checks = verification_module._core_python_checks(ROOT, 'pr', False, keep_going=True)
                result = next(check for check in checks if check.name == 'python-unittest')
                self.assertEqual(result.status, 'fail')
                self.assertIn(path + ':320: AssertionError', result.stdout)
                self.assertIn('FAILED ' + path + '::' + node, result.stdout)
                self.assertNotIn('PRIVATE_VALUE', result.stdout)
                self.assertNotIn('untracked_private', result.stdout)


    def test_pytest_metadata_only_trusts_tracked_source_names(self) -> None:
        path = 'tests/test_verification_doctor.py'
        output = ('==== FAILURES ====\n' + path + ':320: AssertionError\n'
                  'FAILED ' + path + '::VerificationTests::test_scanner_fixture_keeps_real_checks_and_full_source_negative_control\n'
                  'FAILED tests/untracked_secret.py::test_private\n')
        trusted = verification_module._trusted_pytest_metadata(ROOT, output)
        self.assertIn(path, trusted)
        self.assertNotIn('tests/untracked_secret.py', trusted)
        self.assertIn('VerificationTests::test_scanner_fixture_keeps_real_checks_and_full_source_negative_control', trusted[path][1])

    def test_pytest_runner_suppresses_captured_test_output(self) -> None:
        from getzilla import python_test_runner
        with patch.object(python_test_runner, '_parallel_process_cleanup_supported', return_value=True):
            command = python_test_runner._pytest_command(2, 'worksteal')
        self.assertIn('--show-capture=no', command)

    @unittest.skipUnless(os.name == 'posix', 'fixture executables use POSIX shebangs')
    def test_fixture_tools_override_virtualenv_tools_and_restore_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ambient = Path(tmp)
            _install_tool(ambient, 'bandit', '#!/usr/bin/env python3\nprint("ambient")\n')
            _install_tool(ambient, 'fixture-ambient-tool', '#!/usr/bin/env python3\nprint("kept")\n')
            original_path = os.environ.get('PATH')
            with patch.object(util_module, 'environment_scripts_dir', return_value=ambient), \
                    patch.object(util_module, 'user_tool_dirs', return_value=[]):
                with _PathTools({'bandit': '#!/usr/bin/env python3\nprint("fixture")\n'}) as fixture:
                    self.assertEqual(Path(find_tool('bandit')), fixture / 'bandit')
                    result = subprocess.run([find_tool('bandit')], capture_output=True, text=True, check=True)
                    self.assertEqual(result.stdout.strip(), 'fixture')
                    self.assertEqual(Path(find_tool('fixture-ambient-tool')), ambient / 'fixture-ambient-tool')
                self.assertEqual(Path(find_tool('bandit')), ambient / 'bandit')
            self.assertEqual(os.environ.get('PATH'), original_path)

    def test_synthetic_fixture_owns_scanner_inputs_and_restores_outer_environment(self) -> None:
        from getzilla.known_vulns import scan
        from getzilla.verification import _opengrep
        ambient = {'GETZILLA_OSV_ONLINE': '1', 'GETZILLA_OSV_DB': '/ambient-osv-mirror'}
        with patch.dict(os.environ, ambient):
            with project_copy() as root:
                self.assertFalse('GETZILLA_OSV_ONLINE' in os.environ)
                self.assertFalse('GETZILLA_OSV_DB' in os.environ)
                self.assertFalse((root / '.getzilla/sast/rules').exists())
                result = _opengrep(root)
                self.assertEqual((result.status, result.summary), ('skip', 'no OpenGrep rules installed'))
                (root / 'requirements.txt').write_text('fixture-package==1.0\n', encoding='utf-8')
                self.assertEqual(scan(root)['status'], 'skip')
                # A test can still opt in explicitly and use the real OSV query pipeline.
                os.environ['GETZILLA_OSV_ONLINE'] = '1'
                requests = []

                from getzilla.security_acquisition import refresh_query
                from getzilla.security_osv_query import QueryResponse
                database = root / '.getzilla/runtime/fixture-osv'
                os.environ['GETZILLA_OSV_DB'] = str(database)

                def transport(method, url, body, deadline, remaining):
                    query = json.loads(body)
                    requests.append((url, query))
                    answer = json.dumps({'results': [{} for _ in query['queries']]}).encode()
                    return QueryResponse(method, url, body, answer, 200, url)

                self.assertEqual(refresh_query(root, database, transport=transport)['status'], 'pass')
                self.assertEqual(scan(root)['status'], 'pass')
                self.assertEqual(len(requests), 1)
                self.assertIn('fixture-package', {
                    query['package']['name'] for query in requests[0][1]['queries']
                })
            for key, value in ambient.items():
                self.assertEqual(os.environ[key], value)
            with full_project_copy() as root:
                self.assertTrue((root / '.getzilla/sast/rules').is_dir())
                for key in ambient:
                    self.assertNotIn(key, os.environ)
            for key, value in ambient.items():
                self.assertEqual(os.environ[key], value)

    def test_scanner_fixture_keeps_real_checks_and_full_source_negative_control(self) -> None:
        from getzilla.verification import _bandit, _ruff
        with project_copy() as root:
            self.assertTrue((root / '.getzilla/getzilla/__init__.py').is_file())
            self.assertFalse((root / '.getzilla/getzilla/verification.py').exists())
            for check in (_ruff(root), _bandit(root)):
                self.assertEqual(check.status, 'pass' if find_tool(check.name) else 'skip')
        with full_project_copy() as root:
            source = root / '.getzilla/getzilla/verification.py'
            self.assertEqual(source.read_bytes(), (ROOT / '.getzilla/getzilla/verification.py').read_bytes())
            if find_tool('bandit'):
                self.assertEqual(_bandit(root).status, 'pass')
                (root / '.getzilla/getzilla/_unsafe_probe.py').write_text('value = eval("1 + 1")\n', encoding='utf-8')
                self.assertEqual(_bandit(root).status, 'fail')

    @staticmethod
    def _adopt_architecture(root: Path) -> None:
        for rel in (
            'architecture',
            'schemas',
            'engineering/contracts',
            'factory',
            'pilot/contracts',
        ):
            source = ROOT / rel
            target = root / rel
            if target.exists():
                shutil.rmtree(target)
            # This fresh fixture has independent Git history. The self-source
            # resource profile is repository authority, not portable model data.
            ignored = shutil.ignore_patterns('queue-analysis-profile.json') if rel == 'architecture' else None
            shutil.copytree(source, target, ignore=ignored)
        (root / 'architecture/adoption.json').write_text(_ADOPTION_MARKER, encoding='utf-8')

    @staticmethod
    def _adopt_governance(root: Path) -> None:
        shutil.copytree(ROOT / 'governance', root / 'governance')
        for name in (
            'canonical-example.schema.json',
            'debt-entry.schema.json',
            'governance-handoff-v1.schema.json',
            'governance-rule.schema.json',
        ):
            shutil.copy2(ROOT / 'schemas' / name, root / 'schemas' / name)

    def _landing_scope(self, files: list[object], **kwargs):
        selector = getattr(verification_module, 'select_static_seo_landing_scope', None)
        self.assertIsNotNone(selector, 'focused static SEO landing selector is missing')
        return selector(files, **kwargs)

    def test_static_landing_scope_accepts_one_explicit_focused_contract(self) -> None:
        scope = self._landing_scope([
            'side-projects/seo-landings/winston-wolfe/index.html',
            'side-projects/seo-landings/winston-wolfe/robots.txt',
            'tests/test_winston_wolfe_seo_landing.py',
        ])

        self.assertTrue(scope['eligible'])
        self.assertEqual(scope['profile'], 'static-seo-landing')
        self.assertEqual(scope['focused_tests'], ['tests/test_winston_wolfe_seo_landing.py'])
        self.assertEqual(scope['rejected_files'], [])

    def test_static_landing_scope_accepts_runtime_and_legacy_change_packages(self) -> None:
        files = [
            'side-projects/seo-landings/winston-wolfe/index.html',
            'tests/test_winston_wolfe_seo_landing.py',
        ]
        for package in ('.getzilla/runtime/changes/20261026-landing', 'engineering/changes/20261026-landing'):
            with self.subTest(package=package):
                self.assertTrue(self._landing_scope(files, change_package=package)['eligible'])
        for package in ('.getzilla/runtime/receipts/20261026-landing', 'tmp/changes/20261026-landing',
                        '.getzilla/runtime/changes/../x'):
            with self.subTest(package=package):
                scope = self._landing_scope(files, change_package=package)
                self.assertFalse(scope['eligible'])
                self.assertIn('change-package path is invalid', scope['reason'])

    def test_static_landing_scope_rejects_mixed_product_paths(self) -> None:
        scope = self._landing_scope([
            'side-projects/seo-landings/winston-wolfe/index.html',
            'tests/test_winston_wolfe_seo_landing.py',
            'factory/src/getzilla_factory/landing_renderer.py',
        ])

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['profile'], 'full-pr')
        self.assertIn('factory/src/getzilla_factory/landing_renderer.py', scope['rejected_files'])
        self.assertIn('out-of-scope', scope['reason'])

    def test_static_landing_scope_keeps_showcase_skill_and_broad_test_on_full_path(self) -> None:
        for excluded in (
            'side-projects/seo-landing-showcase/index.html',
            '.agents/skills/seo-landing/SKILL.md',
            'tests/test_seo_landing_side_project.py',
        ):
            with self.subTest(excluded=excluded):
                scope = self._landing_scope([excluded])
                self.assertFalse(scope['eligible'])
                self.assertEqual(scope['profile'], 'full-pr')
                self.assertIn(excluded, scope['rejected_files'])

    def test_static_landing_scope_fails_closed_for_missing_ambiguous_and_invalid_inventory(self) -> None:
        landing = 'side-projects/seo-landings/winston-wolfe/index.html'
        missing = self._landing_scope([landing])
        self.assertFalse(missing['eligible'])
        self.assertIn('focused test', missing['reason'])

        ambiguous = self._landing_scope([
            landing,
            'tests/test_winston_wolfe_seo_landing.py',
            'tests/test_other_seo_landing.py',
        ])
        self.assertFalse(ambiguous['eligible'])
        self.assertIn('ambiguous', ambiguous['reason'])

        malformed = self._landing_scope([
            '../side-projects/seo-landings/winston-wolfe/index.html',
            'tests/test_winston_wolfe_seo_landing.py',
        ])
        self.assertFalse(malformed['eligible'])
        self.assertIn('invalid', malformed['reason'])

        incomplete = self._landing_scope([
            landing,
            'tests/test_winston_wolfe_seo_landing.py',
        ], range_findings=[{'code': 'pr-base-ambiguous'}], range_base_count=0)
        self.assertFalse(incomplete['eligible'])
        self.assertIn('comparison inventory', incomplete['reason'])

    def test_static_landing_scope_rejects_multiple_landing_directories(self) -> None:
        scope = self._landing_scope([
            'side-projects/seo-landings/winston-wolfe/index.html',
            'side-projects/seo-landings/other-landing/index.html',
            'tests/test_winston_wolfe_seo_landing.py',
        ])

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['profile'], 'full-pr')
        self.assertIn('multiple static SEO landing directories', scope['reason'])
        self.assertEqual(
            scope['landing_directories'],
            ['other-landing', 'winston-wolfe'],
        )

    def test_static_landing_scope_rejects_mismatched_focused_test(self) -> None:
        scope = self._landing_scope([
            'side-projects/seo-landings/winston-wolfe/index.html',
            'tests/test_other_landing_seo_landing.py',
        ])

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['reason_code'], 'focused-test-landing-mismatch')
        self.assertEqual(scope['rejection']['landing_directory'], 'winston-wolfe')
        self.assertEqual(scope['rejection']['focused_test_landing'], 'other_landing')

    def test_static_landing_scope_rejects_non_string_and_non_hashable_values(self) -> None:
        scope = self._landing_scope([
            ['side-projects/seo-landings/winston-wolfe/index.html'],
            {'path': 'tests/test_winston_wolfe_seo_landing.py'},
            'side-projects/seo-landings/winston-wolfe/index.html',
            'tests/test_winston_wolfe_seo_landing.py',
        ])

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['reason_code'], 'out-of-scope-or-invalid-paths')
        self.assertIn("['side-projects/seo-landings/winston-wolfe/index.html']", scope['rejected_files'])
        self.assertIn("{'path': 'tests/test_winston_wolfe_seo_landing.py'}", scope['rejected_files'])

    def test_static_landing_scope_rejects_deleted_landing_path_before_contract(self) -> None:
        scope = self._landing_scope(
            [
                'side-projects/seo-landings/winston-wolfe/index.html',
                'tests/test_winston_wolfe_seo_landing.py',
            ],
            file_statuses=[{
                'status': 'D',
                'path': 'side-projects/seo-landings/winston-wolfe/index.html',
            }],
            status_inventory_trusted=True,
        )

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['reason_code'], 'unsafe-file-status')
        self.assertEqual(scope['unsafe_file_statuses'][0]['status'], 'D')

    def test_static_landing_scope_rejects_renamed_landing_path_before_contract(self) -> None:
        scope = self._landing_scope(
            [
                'side-projects/seo-landings/winston-wolfe/renamed.html',
                'tests/test_winston_wolfe_seo_landing.py',
            ],
            file_statuses=[{
                'status': 'R100',
                'original_path': 'side-projects/seo-landings/winston-wolfe/index.html',
                'path': 'side-projects/seo-landings/winston-wolfe/renamed.html',
            }],
            status_inventory_trusted=True,
        )

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['reason_code'], 'unsafe-file-status')
        self.assertEqual(scope['unsafe_file_statuses'][0]['status'], 'R100')
        self.assertEqual(
            scope['unsafe_file_statuses'][0]['original_path'],
            'side-projects/seo-landings/winston-wolfe/index.html',
        )

    def test_static_landing_scope_rejects_copied_test_path_before_contract(self) -> None:
        scope = self._landing_scope(
            [
                'side-projects/seo-landings/winston-wolfe/index.html',
                'tests/test_winston_wolfe_seo_landing.py',
                'tests/test_winston_wolfe_seo_landing_copy.py',
            ],
            file_statuses=[{
                'status': 'C100',
                'original_path': 'tests/test_winston_wolfe_seo_landing.py',
                'path': 'tests/test_winston_wolfe_seo_landing_copy.py',
            }],
            status_inventory_trusted=True,
        )

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['reason_code'], 'unsafe-file-status')
        self.assertEqual(scope['unsafe_file_statuses'][0]['status'], 'C100')

    def test_static_landing_scope_rejects_ambiguous_file_status_metadata(self) -> None:
        scope = self._landing_scope(
            [
                'side-projects/seo-landings/winston-wolfe/index.html',
                'tests/test_winston_wolfe_seo_landing.py',
            ],
            file_statuses=[{
                'path': 'side-projects/seo-landings/winston-wolfe/index.html',
            }],
            status_inventory_trusted=True,
        )

        self.assertFalse(scope['eligible'])
        self.assertEqual(scope['reason_code'], 'file-status-ambiguous')

    def test_static_landing_scope_rejects_traversal_and_control_paths_with_exact_code(self) -> None:
        valid_files = [
            'side-projects/seo-landings/winston-wolfe/index.html',
            'tests/test_winston_wolfe_seo_landing.py',
        ]
        for malformed in (
            '../side-projects/seo-landings/winston-wolfe/index.html',
            '/side-projects/seo-landings/winston-wolfe/index.html',
            'side-projects/seo-landings/winston-wolfe/../index.html',
            'side-projects/seo-landings/winston-wolfe/index\x00.html',
            'tests/test_winston_wolfe_seo_landing.py\n',
            'tests/test_winston_wolfe_seo_landing.py\t',
        ):
            with self.subTest(malformed=repr(malformed)):
                scope = self._landing_scope([*valid_files, malformed])
                self.assertFalse(scope['eligible'])
                self.assertEqual(scope['reason_code'], 'out-of-scope-or-invalid-paths')
                self.assertIn(repr(malformed), scope['rejected_files'])

    def test_focused_verification_runs_only_landing_contract_and_reports_scope(self) -> None:
        with project_copy(git=True, verification_fixture=True) as root:
            base = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            activate_owned_route(root, {
                'route_id': 'focused-static-landing',
                'base_commit': base,
                'quality_profiles': ['base', 'contracts'],
                'delivery_expected': False,
            })
            landing = root / 'side-projects/seo-landings/winston-wolfe/index.html'
            landing.parent.mkdir(parents=True)
            landing.write_text('<!doctype html>\n', encoding='utf-8')
            focused_test = root / 'tests/test_winston_wolfe_seo_landing.py'
            focused_test.parent.mkdir(parents=True, exist_ok=True)
            focused_test.write_text(
                'import unittest\n'
                '\n'
                'class LandingContract(unittest.TestCase):\n'
                '    def test_contract(self):\n'
                '        self.assertTrue(True)\n'
                '\n'
                'if __name__ == "__main__":\n'
                '    unittest.main()\n',
                encoding='utf-8',
            )

            report = verify(root, mode='focused-static-seo-landing', record=False)

            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['verification_scope']['profile'], 'static-seo-landing')
            self.assertEqual(
                report['verification_scope']['focused_tests'],
                ['tests/test_winston_wolfe_seo_landing.py'],
            )
            self.assertEqual(
                {item['name'] for item in report['checks']},
                {'required-plan', 'git-diff-check', 'scope-selection', 'static-seo-landing-contract', 'source-stability', 'task-context', 'quality-gate', 'secret-scan', 'known-vulnerabilities', 'opengrep', 'bandit', 'security-inventory', 'security-kev', 'security-epss', 'security-malicious-packages', 'security-licenses', 'security-container-images'},
            )

    def test_pr_mode_keeps_eligible_landing_inventory_on_full_path(self) -> None:
        with project_copy(git=True) as root:
            base = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            activate_owned_route(root, {
                'route_id': 'full-pr-no-downgrade',
                'base_commit': base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            landing = root / 'side-projects/seo-landings/winston-wolfe/index.html'
            landing.parent.mkdir(parents=True)
            landing.write_text('<!doctype html>\n', encoding='utf-8')
            focused_test = root / 'tests/test_winston_wolfe_seo_landing.py'
            focused_test.parent.mkdir(parents=True, exist_ok=True)
            focused_test.write_text(_PASSING_UNITTEST, encoding='utf-8')

            with (
                patch.object(verification_module, '_verify_focused_static_seo_landing') as focused_verify,
                patch.object(verification_module, '_focused_landing_contract') as focused_contract,
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            self.assertEqual(report['mode'], 'pr')
            self.assertNotIn('verification_scope', report)
            focused_verify.assert_not_called()
            focused_contract.assert_not_called()

    def test_rejected_focused_scope_does_not_execute_contract_subprocess(self) -> None:
        with project_copy(git=True) as root:
            base = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            activate_owned_route(root, {
                'route_id': 'focused-rejected-no-contract',
                'base_commit': base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            landing = root / 'side-projects/seo-landings/winston-wolfe/index.html'
            landing.parent.mkdir(parents=True)
            landing.write_text('<!doctype html>\n', encoding='utf-8')
            focused_test = root / 'tests/test_winston_wolfe_seo_landing.py'
            focused_test.parent.mkdir(parents=True, exist_ok=True)
            focused_test.write_text(_PASSING_UNITTEST, encoding='utf-8')
            rejected = root / 'runtime/changed.py'
            rejected.parent.mkdir(parents=True)
            rejected.write_text('changed = True\n', encoding='utf-8')

            with (
                patch.object(verification_module, '_focused_landing_contract') as focused_contract,
                patch.object(verification_module, '_command_check') as command_check,
            ):
                report = verify(root, mode='focused-static-seo-landing', record=False)

            self.assertEqual(report['status'], 'fail')
            scope = report['verification_scope']
            self.assertEqual(scope['reason_code'], 'out-of-scope-or-invalid-paths')
            focused_contract.assert_not_called()
            command_check.assert_not_called()

    def test_focused_landing_contract_rejects_empty_file_before_discovery(self) -> None:
        with project_copy(git=True) as root:
            focused_test = root / 'tests/test_winston_wolfe_seo_landing.py'
            focused_test.parent.mkdir(parents=True, exist_ok=True)
            focused_test.write_text('', encoding='utf-8')
            with patch('getzilla.verification._command_check') as command_check:
                result = verification_module._focused_landing_contract(
                    root,
                    {'focused_tests': ['tests/test_winston_wolfe_seo_landing.py']},
                )

            self.assertEqual(result.status, 'fail')
            self.assertIn('contract file is empty', result.summary)
            self.assertEqual(result.details[0]['code'], 'focused-test-not-unittest-contract')
            command_check.assert_not_called()

    def test_focused_landing_contract_rejects_non_unittest_file_before_discovery(self) -> None:
        with project_copy(git=True) as root:
            focused_test = root / 'tests/test_winston_wolfe_seo_landing.py'
            focused_test.parent.mkdir(parents=True, exist_ok=True)
            focused_test.write_text(
                'class NotAContract:\n'
                '    def test_something(self):\n'
                '        pass\n',
                encoding='utf-8',
            )
            with patch('getzilla.verification._command_check') as command_check:
                result = verification_module._focused_landing_contract(
                    root,
                    {'focused_tests': ['tests/test_winston_wolfe_seo_landing.py']},
                )

            self.assertEqual(result.status, 'fail')
            self.assertIn('unittest.TestCase subclass', result.summary)
            self.assertEqual(result.details[0]['code'], 'focused-test-not-unittest-contract')
            command_check.assert_not_called()

    def test_pr_git_diff_check_rejects_whitespace_only_visible_from_local_target(self) -> None:
        with _divergent_pr_graph({'legacy.md': 'legacy  \n'}) as (
            root, route_base, target, merge_base
        ):
            activate_owned_route(root, {
                'route_id': 'committed-pr-whitespace',
                'base_commit': route_base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            route_range = subprocess.run(
                ['git', 'diff', '--check', f'{route_base}..HEAD'],
                cwd=root,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(route_range.returncode, 0)

            with patch(
                'getzilla.verification.command_exists',
                side_effect=_which_only('git'),
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            check = _check(report, 'git-diff-check')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'fail')
            self.assertIn('legacy.md:1: trailing whitespace', check['stdout'])
            checked = {
                (item.get('kind'), item.get('base'), item.get('target'))
                for item in check['details']
                if item.get('code') == 'checked-range'
            }
            self.assertIn(('route', route_base, route_base), checked)
            self.assertIn(('pr-target', merge_base, target), checked)

    def test_diff_check_keeps_non_utf8_filename_failure_serializable(self) -> None:
        if os.name != 'posix':
            self.skipTest('raw-byte POSIX filenames are required')
        with project_copy(git=True) as root:
            raw_path = os.fsencode(root) + b'/invalid-\xff-name.txt'
            try:
                descriptor = os.open(
                    raw_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except (OSError, ValueError) as exc:
                self.skipTest(f'filesystem cannot represent an invalid UTF-8 filename: {exc}')
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(b'trailing whitespace  \n')
            subprocess.run(['git', 'config', 'core.quotePath', 'false'], cwd=root, check=True)
            subprocess.run(['git', 'add', '--all'], cwd=root, check=True)

            check = _git_diff_check(root, 'fast', GitRangeSelection())
            serialized = json.dumps(check.to_dict(), ensure_ascii=True)

            self.assertEqual(check.status, 'fail')
            self.assertIn('diff-check-failed', serialized)
            failure = next(item for item in check.details if item.get('code') == 'diff-check-failed')
            self.assertRegex(failure['message'], r'exit=[1-9][0-9]*:')
            self.assertIn(r'\xff', check.stdout + check.stderr)
            self.assertNotIn('\\udcff', serialized.lower())

    def test_run_decode_opt_in_preserves_strict_default_and_timeout_contract(self) -> None:
        completed = subprocess.CompletedProcess(['cmd'], 0, 'ordinary output', '')
        with patch.object(util_module.subprocess, 'run', return_value=completed) as invoke:
            default_result = util_module.run(['cmd'], cwd=ROOT)
        self.assertEqual(default_result.stdout, 'ordinary output')
        # Strict by default; Windows names UTF-8 because its default is the ANSI code page.
        self.assertEqual(invoke.call_args.kwargs.get('encoding'), 'utf-8' if os.name == 'nt' else None)
        self.assertNotIn('errors', invoke.call_args.kwargs)

        timeout = subprocess.TimeoutExpired(['cmd'], 1, output=b'partial-\xff', stderr=b'err-\xfe')
        with patch.object(util_module.subprocess, 'run', side_effect=timeout):
            timed_out = util_module.run(
                ['cmd'], cwd=ROOT, encoding='utf-8', errors='backslashreplace'
            )
        self.assertEqual(timed_out.returncode, 124)
        self.assertEqual(timed_out.stdout, r'partial-\xff')
        self.assertEqual(timed_out.stderr, r'err-\xfe')

        with patch.object(util_module.subprocess, 'run', side_effect=FileNotFoundError):
            missing = util_module.run(['missing'], cwd=ROOT, encoding='utf-8', errors='backslashreplace')
        self.assertEqual(missing.returncode, 127)
        self.assertEqual(missing.stderr, 'command not found: missing')

    def test_pr_changed_file_inventory_unions_route_and_local_target_ranges(self) -> None:
        contract = 'engineering/contracts/schemas/pr-only.schema.json'
        with _divergent_pr_graph({contract: '{\n'}) as (
            root, route_base, target, merge_base
        ):
            activate_owned_route(root, {
                'route_id': 'pr-range-inventory',
                'base_commit': route_base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            self.assertNotIn(contract, subprocess.check_output(
                ['git', 'diff', '--name-only', f'{route_base}...HEAD'],
                cwd=root,
                text=True,
                encoding='utf-8',
            ).splitlines())

            with patch(
                'getzilla.verification.command_exists',
                side_effect=_which_only('git'),
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            self.assertIn(contract, report['changed_files'])
            inventory = report['changed_file_inventory']
            self.assertEqual(inventory['union_count'], len(report['changed_files']))
            bases = {
                (item['kind'], item['base'], item['count'])
                for item in inventory['bases']
            }
            self.assertTrue(any(kind == 'route' and base == route_base for kind, base, _ in bases))
            self.assertTrue(any(
                kind == 'pr-target' and base == merge_base for kind, base, _ in bases
            ))
            self.assertTrue(any(
                item['kind'] == 'pr-target' and item['target'] == target
                for item in inventory['bases']
            ))
            contracts = _check(report, 'contract-structure')
            self.assertIsNotNone(contracts)
            self.assertEqual(contracts['status'], 'fail')
            self.assertTrue(any(item['path'] == contract for item in contracts['details']))

    def test_remote_target_outranks_a_local_branch_named_by_init_default_branch(self) -> None:
        # Git for Windows sets init.defaultBranch=master system wide; origin/main still wins.
        with _divergent_pr_graph({'legacy.md': 'legacy\n'}) as (root, _route_base, target, _merge_base):
            current = subprocess.check_output(['git', 'branch', '--show-current'], cwd=root,
                                              text=True, encoding='utf-8').strip()
            subprocess.run(['git', 'config', 'init.defaultBranch', current], cwd=root, check=True)
            self.assertEqual(verification_module._select_local_pr_target(root),
                             ('refs/remotes/origin/main', target))

    def test_pr_git_diff_check_accepts_clean_distinct_committed_ranges(self) -> None:
        with _divergent_pr_graph({'legacy.md': 'legacy\n'}) as (
            root, route_base, target, merge_base
        ):
            activate_owned_route(root, {
                'route_id': 'clean-pr-ranges',
                'base_commit': route_base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            with patch(
                'getzilla.verification.command_exists',
                side_effect=_which_only('git'),
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            check = _check(report, 'git-diff-check')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'pass')
            self.assertIn(route_base, check['summary'])
            self.assertIn(merge_base, check['summary'])
            self.assertTrue(any(
                item.get('kind') == 'pr-target'
                and item.get('base') == merge_base
                and item.get('target') == target
                for item in check['details']
            ))

    def test_pr_git_diff_check_rejects_staged_whitespace(self) -> None:
        with project_copy(git=True) as root:
            base = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            activate_owned_route(root, {
                'route_id': 'staged-whitespace',
                'base_commit': base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            (root / 'staged.txt').write_text('staged  \n', encoding='utf-8')
            subprocess.run(['git', 'add', 'staged.txt'], cwd=root, check=True)
            with patch(
                'getzilla.verification.command_exists',
                side_effect=_which_only('git'),
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            check = _check(report, 'git-diff-check')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'fail')
            self.assertIn('staged.txt:1: trailing whitespace', check['stdout'])

    def test_pr_git_diff_check_fails_closed_for_invalid_route_bases(self) -> None:
        for case in ('malformed', 'non-ancestor'):
            with self.subTest(case=case), project_copy(git=True) as root:
                head_branch = subprocess.check_output(
                    ['git', 'branch', '--show-current'],
                    cwd=root,
                    text=True,
                    encoding='utf-8',
                ).strip()
                common = subprocess.check_output(
                    ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
                ).strip()
                if case == 'malformed':
                    route_base = 'not-an-exact-sha'
                    expected_code = 'route-base-malformed'
                else:
                    subprocess.run(
                        ['git', 'checkout', '-qb', 'unrelated-route', common],
                        cwd=root,
                        check=True,
                    )
                    (root / 'unrelated.txt').write_text('unrelated\n', encoding='utf-8')
                    subprocess.run(['git', 'add', 'unrelated.txt'], cwd=root, check=True)
                    subprocess.run(['git', 'commit', '-qm', 'unrelated route'], cwd=root, check=True)
                    route_base = subprocess.check_output(
                        ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
                    ).strip()
                    subprocess.run(['git', 'checkout', '-q', head_branch], cwd=root, check=True)
                    (root / 'head.txt').write_text('head\n', encoding='utf-8')
                    subprocess.run(['git', 'add', 'head.txt'], cwd=root, check=True)
                    subprocess.run(['git', 'commit', '-qm', 'head'], cwd=root, check=True)
                    expected_code = 'route-base-non-ancestor'
                activate_owned_route(root, {
                    'route_id': f'invalid-route-{case}',
                    'base_commit': route_base,
                    'quality_profiles': ['base'],
                    'delivery_expected': False,
                })
                with patch(
                    'getzilla.verification.command_exists',
                    side_effect=_which_only('git'),
                ):
                    report = verify(root, mode='pr', record=False, keep_going=True)

                check = _check(report, 'git-diff-check')
                self.assertIsNotNone(check)
                self.assertEqual(check['status'], 'fail')
                self.assertTrue(any(
                    item.get('code') == expected_code for item in check['details']
                ))

    def test_pr_git_diff_check_fails_closed_for_ambiguous_local_targets(self) -> None:
        with project_copy(git=True) as root:
            route_base = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            subprocess.run(
                ['git', 'config', 'init.defaultBranch', 'topic'], cwd=root, check=True
            )
            subprocess.run(
                ['git', 'update-ref', 'refs/remotes/origin/main', route_base],
                cwd=root,
                check=True,
            )
            (root / 'other.txt').write_text('other\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'other.txt'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'other target'], cwd=root, check=True)
            other = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            subprocess.run(
                ['git', 'update-ref', 'refs/remotes/origin/master', other],
                cwd=root,
                check=True,
            )
            activate_owned_route(root, {
                'route_id': 'ambiguous-pr-target',
                'base_commit': route_base,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })

            with patch(
                'getzilla.verification.command_exists',
                side_effect=_which_only('git'),
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            check = _check(report, 'git-diff-check')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'fail')
            self.assertTrue(any(
                item.get('code') == 'pr-base-ambiguous' for item in check['details']
            ))

    def test_pr_git_diff_check_fails_closed_for_multiple_best_merge_bases(self) -> None:
        with _criss_cross_pr_graph() as (root, left, right, target):
            activate_owned_route(root, {
                'route_id': 'criss-cross-pr-target',
                'base_commit': left,
                'quality_profiles': ['base'],
                'delivery_expected': False,
            })
            observed = set(subprocess.check_output(
                ['git', 'merge-base', '--all', target, 'HEAD'],
                cwd=root,
                text=True,
                encoding='utf-8',
            ).splitlines())
            self.assertEqual(observed, {left, right})

            with patch(
                'getzilla.verification.command_exists',
                side_effect=_which_only('git'),
            ):
                report = verify(root, mode='pr', record=False, keep_going=True)

            check = _check(report, 'git-diff-check')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'fail')
            self.assertTrue(any(
                item.get('code') == 'pr-base-no-merge-base' for item in check['details']
            ))

    def test_pr_base_unavailable_fails_only_for_delivery_expected_routes(self) -> None:
        for delivery_expected, expected_status in ((True, 'fail'), (False, 'pass')):
            with self.subTest(delivery_expected=delivery_expected), project_copy(git=True) as root:
                subprocess.run(['git', 'branch', '-m', 'topic'], cwd=root, check=True)
                subprocess.run(
                    ['git', 'config', 'init.defaultBranch', 'trunk'], cwd=root, check=True
                )
                route_base = subprocess.check_output(
                    ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
                ).strip()
                activate_owned_route(root, {
                    'route_id': f'topic-only-{delivery_expected}',
                    'base_commit': route_base,
                    'quality_profiles': ['base'],
                    'delivery_expected': delivery_expected,
                })

                with patch(
                    'getzilla.verification.command_exists',
                    side_effect=_which_only('git'),
                ):
                    report = verify(root, mode='pr', record=False, keep_going=True)

                check = _check(report, 'git-diff-check')
                self.assertIsNotNone(check)
                self.assertEqual(check['status'], expected_status)
                unavailable = [
                    item for item in check['details']
                    if item.get('code') == 'pr-base-unavailable'
                ]
                self.assertEqual(bool(unavailable), delivery_expected)

    def test_invalid_json_contract_fails(self) -> None:
        with project_copy() as root:
            path = root / 'engineering/contracts/schemas/bad.schema.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{')
            result = _contracts(root, ['engineering/contracts/schemas/bad.schema.json'])
            self.assertEqual(result.status, 'fail')

    def test_invalid_openapi_structure_fails(self) -> None:
        with project_copy() as root:
            path = root / 'engineering/contracts/openapi/test.yaml'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('openapi: 3.1.0\ninfo: {}\n')
            result = _contracts(root, ['engineering/contracts/openapi/test.yaml'])
            self.assertEqual(result.status, 'fail')
            self.assertTrue(any(item['code'] == 'openapi-paths' for item in result.details))

    def test_unsafe_sql_fails(self) -> None:
        with project_copy() as root:
            path = root / 'migrations/001.sql'
            path.parent.mkdir()
            path.write_text('TRUNCATE TABLE users;')
            result = _sql_safety(root, ['migrations/001.sql'])
            self.assertEqual(result.status, 'fail')

    def test_secret_scan_detects_key(self) -> None:
        with project_copy() as root:
            path = root / 'config.php'
            fake_secret = "abcde" * 5
            path.write_text("<?php $" + "api_key = '" + fake_secret + "';")
            result = _secret_scan(root, ['config.php'])
            self.assertEqual(result.status, 'fail')

    def test_verify_records_receipt_for_active_route(self) -> None:
        with project_copy(git=True, verification_fixture=True) as root:
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            synchronize_fixture_scope(root)
            report = verify(root, mode='fast', record=True)
            self.assertEqual(report['status'], 'pass', report)
            receipt = root / f".getzilla/runtime/receipts/{route['route_id']}/verification.json"
            self.assertTrue(receipt.is_file())

    @_architecture_fixture_factory_boundary()
    def test_governance_runs_after_spec_and_architecture_and_failure_is_not_receipted(self) -> None:
        with project_copy(git=True) as root:
            self._adopt_architecture(root)
            self._adopt_governance(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt governance'], cwd=root, check=True)
            # The reviewed change corrupts one rule index in an already governed project.
            route = build_route(root, 'Review governed architecture', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            (root / 'governance/rules/index.json').write_text('{', encoding='utf-8')

            report = verify(root, mode='fast', record=True)
            self.assertEqual(report['changed_files'], ['governance/rules/index.json'])
            names = [item['name'] for item in report['checks']]
            self.assertLess(names.index('change-spec'), names.index('architecture'))
            self.assertLess(names.index('architecture'), names.index('governance'))
            governance = _check(report, 'governance')
            self.assertIsNotNone(governance)
            self.assertEqual(governance['status'], 'fail')
            self.assertIn('governance/rules/index.json: invalid canonical JSON', governance['summary'])
            self.assertEqual(report['governance']['status'], 'fail')
            receipt = root / f".getzilla/runtime/receipts/{route['route_id']}/verification.json"
            self.assertFalse(receipt.exists())

    def test_governance_rejects_a_different_architecture_snapshot(self) -> None:
        with project_copy(git=True) as root:
            self._adopt_architecture(root)
            self._adopt_governance(root)
            route = build_route(root, 'Review governed architecture', 's1').to_dict()
            activate_owned_route(root, route)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt governance'], cwd=root, check=True)
            checked = receipts_module.active_architecture_binding(root, route)
            self.assertIsNotNone(checked)
            assert checked is not None
            architecture = {
                'configured': True,
                'status': 'pass',
                'architecture_digest': checked['architecture_digest'],
                'architecture_base_sha': checked['architecture_base_sha'],
                'architecture_head_commit': checked['architecture_head_commit'],
            }

            system_path = root / 'architecture/system.yaml'
            system = json.loads(system_path.read_text(encoding='utf-8'))
            system['nodes'][0]['owner'] = 'architecture state B'
            system_path.write_text(
                json.dumps(system, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
                encoding='utf-8',
            )

            result, metadata = _governance_check(root, route, architecture)
            self.assertEqual(result.status, 'fail')
            self.assertEqual(metadata['status'], 'fail')
            self.assertIn('architecture', result.summary)

    def test_verify_does_not_receipt_checks_from_an_older_fingerprint(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)

            def mutate_after_governance(*args, **kwargs):
                result = _governance_check(*args, **kwargs)
                (root / 'changed-during-verification.txt').write_text(
                    'changed\n', encoding='utf-8'
                )
                return result

            with patch(
                'getzilla.verification._governance_check',
                side_effect=mutate_after_governance,
            ):
                report = verify(root, mode='fast', record=True)

            self.assertEqual(report['status'], 'fail')
            stability = _check(report, 'source-stability')
            self.assertIsNotNone(stability)
            self.assertEqual(stability['status'], 'fail')
            receipt = (
                root
                / '.getzilla/runtime/receipts'
                / route['route_id']
                / 'verification.json'
            )
            self.assertFalse(receipt.exists())

    @_architecture_fixture_factory_boundary()
    def test_verify_reports_architecture_metadata_without_exact_worktree_sha(self) -> None:
        with project_copy(git=True) as root:
            self._adopt_architecture(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
            route = build_route(root, 'Review current architecture', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            report = verify(root, mode='fast', record=False)
            metadata = report['architecture']
            self.assertEqual(metadata['head_kind'], 'worktree')
            self.assertNotIn('exact_head_sha', metadata)
            for key in ('schema_digest', 'system_digest', 'rules_digest', 'architecture_digest', 'architecture_evidence_digest'):
                self.assertRegex(metadata[key], r'^[0-9a-f]{64}$')
            self.assertEqual(len(metadata['generated_artifact_digests']), 5)

    def test_architecture_report_retains_individual_failed_fitness_results(self) -> None:
        from getzilla.architecture_fitness import ApplicabilityEvidence, FitnessReport, FitnessResult

        failed = FitnessResult(
            category='code_budget', status='fail', rule_ids=('RULE-BUDGET-001',),
            findings=('owned source exceeds the rule budget',),
            applicability=ApplicabilityEvidence(
                predicate='owned source changed', scanned_scope=('factory/src/service.py',),
                reason_code='changed-owned-source', inventory_digest='c' * 64,
            ),
        )
        fitness = FitnessReport(
            results=(failed,), status='fail', pre_risk='green', escalation='none', post_risk='green',
            triggers=(), exemption_state='none', required_scopes=(), evidence_digest='f' * 64,
        )
        with project_copy(git=True) as root:
            self._adopt_architecture(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
            route = build_route(root, 'Review current architecture', 's1').to_dict()
            # This tests the verifier's evidence boundary, not the fitness scanner.
            with patch.object(verification_module, 'evaluate_fitness', return_value=fitness):
                result, evidence = verification_module._architecture_check(root, route)

        self.assertEqual(result.status, 'fail', result.summary)
        self.assertEqual(evidence['fitness_status'], 'fail')
        retained = json.loads(json.dumps(evidence.get('fitness_results')))
        self.assertEqual(retained, [{
            'category': 'code_budget', 'status': 'fail', 'rule_ids': ['RULE-BUDGET-001'],
            'findings': ['owned source exceeds the rule budget'],
            'applicability': {'predicate': 'owned source changed',
                              'scanned_scope': ['factory/src/service.py'],
                              'reason_code': 'changed-owned-source', 'inventory_digest': 'c' * 64},
        }])
        self.assertTrue(any(item.get('code') == 'architecture-fitness' for item in result.details))

    @_architecture_fixture_factory_boundary()
    def test_verify_unconfigured_is_compatible_but_adopted_deletion_fails(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            self.assertEqual(verify(root, mode='fast', record=False)['architecture']['status'], 'not_configured')
            self._adopt_architecture(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
            (root / 'architecture/system.yaml').unlink()
            report = verify(root, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(_check(report, 'architecture')['status'], 'fail')

    @_architecture_fixture_factory_boundary()
    def test_verify_fails_after_committed_deletion_of_both_adopted_models(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current architecture', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            self._adopt_architecture(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
            (root / 'architecture/system.yaml').unlink()
            (root / 'architecture/rules.yaml').unlink()
            subprocess.run(['git', 'add', '-u'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'delete architecture'], cwd=root, check=True)

            report = verify(root, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(report['architecture']['status'], 'fail')
            architecture = _check(report, 'architecture')
            self.assertIsNotNone(architecture)
            self.assertEqual(architecture['status'], 'fail')
            self.assertIn('missing', architecture['summary'])

    def test_missing_adoption_marker_cannot_disable_architecture_checks(self) -> None:
        with _architecture_fixture_factory_boundary():
            for delete_models, committed in ((False, False), (True, False), (False, True), (True, True)):
                with self.subTest(delete_models=delete_models, committed=committed), project_copy(git=True) as root:
                    route = build_route(root, 'Review current architecture', 's1').to_dict()
                    route['quality_profiles'] = ['base']
                    activate_owned_route(root, route)
                    self._adopt_architecture(root)
                    subprocess.run(['git', 'add', '.'], cwd=root, check=True)
                    subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
                    (root / 'architecture/adoption.json').unlink()
                    if delete_models:
                        (root / 'architecture/system.yaml').unlink()
                        (root / 'architecture/rules.yaml').unlink()
                    if committed:
                        subprocess.run(['git', 'add', '-u'], cwd=root, check=True)
                        subprocess.run(['git', 'commit', '-qm', 'delete architecture authority'], cwd=root, check=True)
                    report = verify(root, mode='fast', record=False)
                    self.assertEqual(report['status'], 'fail')
                    self.assertEqual(_check(report, 'architecture')['status'], 'fail')
                    self.assertIn('missing', _check(report, 'architecture')['summary'])

    @_architecture_fixture_factory_boundary()
    def test_adopted_deletion_remains_invalid_after_unrelated_descendants(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current architecture', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            self._adopt_architecture(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
            (root / 'architecture/adoption.json').unlink()
            (root / 'architecture/system.yaml').unlink()
            (root / 'architecture/rules.yaml').unlink()
            subprocess.run(['git', 'add', '-u'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'delete architecture'], cwd=root, check=True)
            for index in range(3):
                (root / 'unrelated.txt').write_text(f'{index}\n', encoding='utf-8')
                subprocess.run(['git', 'add', 'unrelated.txt'], cwd=root, check=True)
                subprocess.run(
                    ['git', 'commit', '-qm', f'unrelated descendant {index}'],
                    cwd=root,
                    check=True,
                )

            report = verify(root, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertIn('missing', _check(report, 'architecture')['summary'])

    def test_abandoned_unmarked_model_draft_does_not_establish_adoption(self) -> None:
        with project_copy(git=True, verification_fixture=True) as root:
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            synchronize_fixture_scope(root)
            architecture = root / 'architecture'
            architecture.mkdir(exist_ok=True)
            for name in ('system.yaml', 'rules.yaml'):
                (architecture / name).write_bytes((ROOT / 'architecture' / name).read_bytes())
            subprocess.run(['git', 'add', 'architecture'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'unadopted architecture draft'], cwd=root, check=True)
            (architecture / 'system.yaml').unlink()
            (architecture / 'rules.yaml').unlink()
            subprocess.run(['git', 'add', '-u'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'abandon architecture draft'], cwd=root, check=True)
            (root / 'unrelated.txt').write_text('later\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'unrelated.txt'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'later descendant'], cwd=root, check=True)

            report = verify(root, mode='fast', record=False)
            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['architecture']['status'], 'not_configured')

    @unittest.skipUnless(os.name == 'posix', 'POSIX without O_NOFOLLOW; Windows reads through the fsx engine')
    @_architecture_fixture_factory_boundary()
    def test_adoption_marker_read_fails_when_nofollow_is_unavailable(self) -> None:
        with project_copy(git=True) as root:
            self._adopt_architecture(root)
            route = build_route(root, 'Review current architecture', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with patch.object(architecture_module.os, 'O_NOFOLLOW', 0):
                report = verify(root, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertIn('no-follow', _check(report, 'architecture')['summary'])

    @unittest.skipUnless(os.name == 'posix', 'POSIX without O_NOFOLLOW; Windows reads through the fsx engine')
    def test_clean_legacy_repository_remains_unconfigured_without_nofollow(self) -> None:
        with project_copy(git=False) as root:
            (root / 'architecture').mkdir(exist_ok=True)
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with patch.object(architecture_module.os, 'O_NOFOLLOW', 0):
                report = verify(root, mode='fast', record=False)
            self.assertEqual(report['architecture']['status'], 'not_configured')

    @unittest.skipUnless(os.name == 'posix', 'POSIX without O_NOFOLLOW; Windows reads through the fsx engine')
    def test_clean_legacy_without_architecture_avoids_descriptor_only_metadata(self) -> None:
        with project_copy(git=False) as root:
            architecture = root / 'architecture'
            if architecture.exists():
                shutil.rmtree(architecture)
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            real_stat = receipts_module.os.stat
            real_open = receipts_module.os.open

            def legacy_stat(path, *args, **kwargs):
                if kwargs.get('dir_fd') is not None:
                    raise NotImplementedError('dir_fd unavailable')
                return real_stat(path, *args, **kwargs)

            def legacy_open(path, flags, *args, **kwargs):
                if Path(path) == root and flags & getattr(os, 'O_DIRECTORY', 0):
                    raise NotImplementedError('descriptor directory open unavailable')
                if kwargs.get('dir_fd') is not None:
                    raise NotImplementedError('descriptor-relative open unavailable')
                return real_open(path, flags, *args, **kwargs)

            with (
                patch.object(architecture_module.os, 'O_NOFOLLOW', 0),
                patch.object(receipts_module.os, 'stat', side_effect=legacy_stat),
                patch.object(receipts_module.os, 'open', side_effect=legacy_open),
            ):
                try:
                    binding = receipts_module.active_architecture_binding(root, route)
                except NotImplementedError as exc:
                    self.fail(f'legacy absence leaked unsupported metadata primitive: {exc}')
            self.assertIsNone(binding)

    def test_legacy_absence_cannot_hide_authority_created_during_probe(self) -> None:
        with project_copy(git=False) as root:
            architecture = root / 'architecture'
            if architecture.exists():
                shutil.rmtree(architecture)
            real_lstat = receipts_module.os.lstat
            created = False

            def create_after_missing(path):
                nonlocal created
                try:
                    return real_lstat(path)
                except FileNotFoundError as exc:
                    if Path(path) == architecture and not created:
                        created = True
                        self._adopt_architecture(root)
                    raise exc

            with patch.object(receipts_module.os, 'lstat', side_effect=create_after_missing):
                with self.assertRaises((architecture_module.ArchitectureError, RuntimeError)):
                    receipts_module.active_architecture_binding(root, {})
            self.assertTrue(created)
            self.assertTrue((architecture / 'adoption.json').is_file())

    @_architecture_fixture_factory_boundary()
    def test_marker_backed_merge_deletion_fails_without_history_inference(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current architecture', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            legacy = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            main_branch = subprocess.check_output(
                ['git', 'branch', '--show-current'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            self._adopt_architecture(root)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=root, check=True)
            subprocess.run(['git', 'checkout', '-qb', 'legacy-side', legacy], cwd=root, check=True)
            (root / 'side.txt').write_text('side\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'side.txt'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'legacy side'], cwd=root, check=True)
            subprocess.run(['git', 'checkout', '-q', main_branch], cwd=root, check=True)
            subprocess.run(['git', 'merge', '--no-commit', '--no-ff', 'legacy-side'], cwd=root, check=True)
            (root / 'architecture/adoption.json').unlink()
            (root / 'architecture/system.yaml').unlink()
            (root / 'architecture/rules.yaml').unlink()
            subprocess.run(['git', 'add', '-u'], cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'merge with architecture deletion'], cwd=root, check=True)

            report = verify(root, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertIn('missing', _check(report, 'architecture')['summary'])

    @_architecture_fixture_factory_boundary()
    def test_marker_backed_shallow_deletion_fails_at_depth_one(self) -> None:
        with project_copy(git=True) as source, tempfile.TemporaryDirectory() as tmp:
            self._adopt_architecture(source)
            subprocess.run(['git', 'add', '.'], cwd=source, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=source, check=True)
            adopted = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=source, text=True, encoding='utf-8'
            ).strip()
            (source / 'architecture/adoption.json').unlink()
            (source / 'architecture/system.yaml').unlink()
            (source / 'architecture/rules.yaml').unlink()
            subprocess.run(['git', 'add', '-u'], cwd=source, check=True)
            subprocess.run(['git', 'commit', '-qm', 'delete architecture'], cwd=source, check=True)
            clone = Path(tmp) / 'shallow'
            subprocess.run(
                ['git', 'clone', '-q', '--depth=1', f'file://{source}', str(clone)],
                check=True,
            )
            subprocess.run(
                ['git', 'fetch', '-q', '--depth=1', 'origin', f'{adopted}:refs/architecture/adoption-base'],
                cwd=clone,
                check=True,
            )
            activate_owned_route(clone, {
                'base_commit': adopted,
                'quality_profiles': ['base'],
                'route_id': 'shallow-adoption-deletion',
            })

            report = verify(clone, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertIn('missing', _check(report, 'architecture')['summary'])

    @_architecture_fixture_factory_boundary()
    def test_shallow_descendant_cannot_hide_prior_adoption_from_legacy_route(self) -> None:
        with project_copy(git=True) as source, tempfile.TemporaryDirectory() as tmp:
            legacy = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=source, text=True, encoding='utf-8'
            ).strip()
            self._adopt_architecture(source)
            subprocess.run(['git', 'add', '.'], cwd=source, check=True)
            subprocess.run(['git', 'commit', '-qm', 'adopt architecture'], cwd=source, check=True)
            for name in ('adoption.json', 'system.yaml', 'rules.yaml'):
                (source / 'architecture' / name).unlink()
            subprocess.run(['git', 'add', '-u'], cwd=source, check=True)
            subprocess.run(['git', 'commit', '-qm', 'delete architecture'], cwd=source, check=True)
            (source / 'unrelated.txt').write_text('later\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'unrelated.txt'], cwd=source, check=True)
            subprocess.run(['git', 'commit', '-qm', 'later descendant'], cwd=source, check=True)

            clone = Path(tmp) / 'shallow'
            subprocess.run(
                ['git', 'clone', '-q', '--depth=1', f'file://{source}', str(clone)],
                check=True,
            )
            subprocess.run(
                ['git', 'fetch', '-q', '--depth=1', 'origin', f'{legacy}:refs/architecture/route-base'],
                cwd=clone,
                check=True,
            )
            activate_owned_route(clone, {
                'base_commit': legacy,
                'quality_profiles': ['base'],
                'route_id': 'shallow-legacy-route-after-deletion',
            })
            report = verify(clone, mode='fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertIn('history', _check(report, 'architecture')['summary'])

    def test_malformed_adoption_marker_fails_closed(self) -> None:
        malformed = (
            '{}\n',
            '{"architecture_id":"ARCH-ADAPTIVE-GROK-M2","schema_version":1,"state":"adopted"}\n',
        )
        for marker in malformed:
            with self.subTest(marker=marker), project_copy(git=True) as root:
                path = root / 'architecture/adoption.json'
                path.parent.mkdir(parents=True)
                path.write_text(marker, encoding='utf-8')
                report = verify(root, mode='fast', record=False)
                self.assertEqual(report['status'], 'fail')
                self.assertEqual(_check(report, 'architecture')['status'], 'fail')

    def test_python_runs_unittest_without_project_marker(self) -> None:
        with project_copy(git=True) as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            report = verify(root, mode='fast', record=True)
            check = _check(report, 'python-unittest')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'pass')

    def test_python_unittest_failure_is_a_failed_check(self) -> None:
        with project_copy(git=True) as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_fail.py').write_text(_FAILING_UNITTEST, encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            report = verify(root, mode='fast', record=True)
            self.assertEqual(report['status'], 'fail')
            check = _check(report, 'python-unittest')
            self.assertIsNotNone(check)
            self.assertEqual(check['status'], 'fail')

    def test_python_skips_without_tests_or_project_marker(self) -> None:
        with project_copy() as root:
            self.assertFalse((root / 'tests').exists())
            names = _names(_python(root))
            self.assertNotIn('python-unittest', names)
            self.assertNotIn('pytest', names)

    def test_python_runs_dependency_free_factory_unit_contracts(self) -> None:
        with project_copy() as root:
            package = root / 'factory' / 'tests'
            package.mkdir(parents=True)
            (root / 'factory' / 'pyproject.toml').write_text('[project]\nname="factory"\n', encoding='utf-8')
            (root / 'factory' / '__init__.py').write_text('', encoding='utf-8')
            (package / '__init__.py').write_text('', encoding='utf-8')
            (package / 'test_contracts.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            checks = _python(root, mode='fast')
            factory = next((item for item in checks if item.name == 'factory-unit'), None)
            self.assertIsNotNone(factory)
            self.assertEqual(factory.status, 'pass')

    def test_python_discovers_pilot_tests_and_propagates_failure(self) -> None:
        for source, expected in ((_PASSING_UNITTEST, 'pass'), (_FAILING_UNITTEST, 'fail')):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                package = root / 'pilot' / 'tests'
                package.mkdir(parents=True)
                (root / 'pilot' / '__init__.py').write_text('', encoding='utf-8')
                (package / '__init__.py').write_text('', encoding='utf-8')
                (package / 'test_probe.py').write_text(source, encoding='utf-8')
                results = _python(root, mode='pr')
                pilot = next((item for item in results if item.name == 'pilot-unittest'), None)
                self.assertIsNotNone(pilot)
                self.assertEqual(pilot.status, expected)
                self.assertEqual(pilot.command, [sys.executable, '-m', 'unittest',
                                                'discover', '-s', 'pilot/tests', '-t', '.', '-v'])

    def test_python_pr_requires_factory_postgres_api_and_restart_exit_runner(self) -> None:
        with project_copy() as root:
            package = root / 'factory' / 'tests'
            package.mkdir(parents=True)
            (root / 'factory' / 'pyproject.toml').write_text('[project]\nname="factory"\n', encoding='utf-8')
            (root / 'factory' / '__init__.py').write_text('', encoding='utf-8')
            (package / '__init__.py').write_text('', encoding='utf-8')
            (package / 'test_contracts.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            (package / 'run_disposable_exit.py').write_text('print("postgres api restart exit")\n', encoding='utf-8')
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('GETZILLA_VERIFY_CAPABILITY', None)
                with _installed_linters():
                    checks = _python(root, mode='pr')
            postgres = next((item for item in checks if item.name == 'factory-postgres-exit'), None)
            self.assertIsNotNone(postgres)
            self.assertEqual(postgres.status, 'pass')

    def test_factory_postgres_exit_outer_timeout_exceeds_bounded_inner_timeout(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "disposable_exit_verifier_timeout_contract",
            ROOT / "factory/tests/run_disposable_exit.py",
        )
        runner = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner)

        outer = verification_module._FACTORY_POSTGRES_EXIT_TIMEOUT_SECONDS
        self.assertEqual(720, runner._FULL_SUITE_TIMEOUT_SECONDS)
        self.assertEqual(900, outer)
        self.assertGreater(outer, runner._FULL_SUITE_TIMEOUT_SECONDS)
        self.assertLessEqual(outer, 15 * 60)

    def test_python_pr_skips_factory_postgres_exit_only_in_repository_sandbox(self) -> None:
        with project_copy() as root:
            package = root / 'factory' / 'tests'
            package.mkdir(parents=True)
            (root / 'factory' / 'pyproject.toml').write_text('[project]\nname="factory"\n', encoding='utf-8')
            (root / 'factory' / '__init__.py').write_text('', encoding='utf-8')
            (package / '__init__.py').write_text('', encoding='utf-8')
            (package / 'test_contracts.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            (package / 'run_disposable_exit.py').write_text('raise SystemExit(9)\n', encoding='utf-8')
            with patch.dict(os.environ, {'GETZILLA_VERIFY_CAPABILITY': 'repository-sandbox'}):
                with _installed_linters():
                    checks = _python(root, mode='pr')
            postgres = next((item for item in checks if item.name == 'factory-postgres-exit'), None)
            self.assertIsNotNone(postgres)
            self.assertEqual(postgres.status, 'skip')
            self.assertIn('no nested-container/database capability', postgres.summary)

    def test_python_pr_propagates_local_factory_postgres_exit_failure(self) -> None:
        with project_copy() as root:
            package = root / 'factory' / 'tests'
            package.mkdir(parents=True)
            (root / 'factory' / 'pyproject.toml').write_text('[project]\nname="factory"\n', encoding='utf-8')
            (root / 'factory' / '__init__.py').write_text('', encoding='utf-8')
            (package / '__init__.py').write_text('', encoding='utf-8')
            (package / 'test_contracts.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            (package / 'run_disposable_exit.py').write_text('raise SystemExit(9)\n', encoding='utf-8')
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('GETZILLA_VERIFY_CAPABILITY', None)
                with _installed_linters():
                    checks = _python(root, mode='pr')
            postgres = next((item for item in checks if item.name == 'factory-postgres-exit'), None)
            self.assertIsNotNone(postgres)
            self.assertEqual(postgres.status, 'fail')

    def test_python_pr_does_not_trust_arbitrary_verifier_capability(self) -> None:
        with project_copy() as root:
            package = root / 'factory' / 'tests'
            package.mkdir(parents=True)
            (root / 'factory' / 'pyproject.toml').write_text('[project]\nname="factory"\n', encoding='utf-8')
            (root / 'factory' / '__init__.py').write_text('', encoding='utf-8')
            (package / '__init__.py').write_text('', encoding='utf-8')
            (package / 'test_contracts.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            (package / 'run_disposable_exit.py').write_text('raise SystemExit(9)\n', encoding='utf-8')
            with patch.dict(os.environ, {'GETZILLA_VERIFY_CAPABILITY': 'repository-sandbox-extra'}):
                with _installed_linters():
                    checks = _python(root, mode='pr')
            postgres = next((item for item in checks if item.name == 'factory-postgres-exit'), None)
            self.assertIsNotNone(postgres)
            self.assertEqual(postgres.status, 'fail')

    def test_python_ignores_non_python_tests_directory(self) -> None:
        with project_copy() as root:
            path = root / 'tests' / 'Unit' / 'GreetingServiceTest.php'
            path.parent.mkdir(parents=True)
            path.write_text('<?php class GreetingServiceTest {}\n', encoding='utf-8')
            names = _names(_python(root))
            self.assertNotIn('python-unittest', names)
            self.assertNotIn('pytest', names)

    def test_python_ignores_nested_unittest_without_top_level(self) -> None:
        with project_copy() as root:
            nested = root / 'tests' / 'nested'
            nested.mkdir(parents=True)
            (nested / 'test_x.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            names = _names(_python(root))
            self.assertNotIn('python-unittest', names)
            self.assertNotIn('pytest', names)

    def test_python_pytest_wins_when_project_marker_present(self) -> None:
        with project_copy() as root:
            (root / 'pyproject.toml').write_text('[project]\nname = "demo"\n', encoding='utf-8')
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')

            def fake_exists(name: str) -> bool:
                return name == 'pytest'

            with patch('getzilla.verification.command_exists', side_effect=fake_exists), patch(
                'getzilla.verification._command_check',
                return_value=CheckResult('pytest', 'pass', 'ok'),
            ):
                results = _python(root)
            names = _names(results)
            self.assertIn('pytest', names)
            self.assertNotIn('python-unittest', names)


    def test_parent_contract_focused_verification_runs_only_landing_contract_and_reports_scope(self) -> None:
        with project_copy(git=True, verification_fixture=True) as root:
            base = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=root, text=True, encoding='utf-8'
            ).strip()
            activate_owned_route(root, {
                'route_id': 'focused-static-landing',
                'base_commit': base,
                'quality_profiles': ['base', 'contracts'],
                'delivery_expected': False,
            })
            landing = root / 'side-projects/seo-landings/winston-wolfe/index.html'
            landing.parent.mkdir(parents=True)
            landing.write_text('<!doctype html>\n', encoding='utf-8')
            focused_test = root / 'tests/test_winston_wolfe_seo_landing.py'
            focused_test.parent.mkdir(parents=True, exist_ok=True)
            focused_test.write_text(
                'import unittest\n'
                '\n'
                'class LandingContract(unittest.TestCase):\n'
                '    def test_contract(self):\n'
                '        self.assertTrue(True)\n'
                '\n'
                'if __name__ == "__main__":\n'
                '    unittest.main()\n',
                encoding='utf-8',
            )

            report = verify(root, mode='focused-static-seo-landing', record=False)

            self.assertEqual(report['status'], 'pass')
            self.assertEqual(report['verification_scope']['profile'], 'static-seo-landing')
            self.assertEqual(
                report['verification_scope']['focused_tests'],
                ['tests/test_winston_wolfe_seo_landing.py'],
            )
            self.assertEqual(
                {item['name'] for item in report['checks']},
                {'required-plan', 'git-diff-check', 'scope-selection', 'static-seo-landing-contract', 'source-stability', 'task-context', 'quality-gate', 'secret-scan', 'known-vulnerabilities', 'opengrep', 'bandit', 'security-inventory', 'security-kev', 'security-epss', 'security-malicious-packages', 'security-licenses', 'security-container-images'},
            )


    def test_parent_contract_verify_records_receipt_for_active_route(self) -> None:
        with full_project_copy(git=True, source_only_runtime=True) as root:
            (root/'owned_receipt_app.py').write_text('VALUE = 7\n', encoding='utf-8', newline='\n')
            (root/'tests').mkdir(exist_ok=True)
            (root/'tests/__init__.py').write_text('', encoding='utf-8', newline='\n')
            (root/'tests/test_receipt_app.py').write_text(
                'import unittest\nimport owned_receipt_app\nclass OwnedReceipt(unittest.TestCase):\n'
                ' def test_value(self): self.assertEqual(owned_receipt_app.VALUE, 7)\n',
                encoding='utf-8', newline='\n')
            (root/'.coveragerc').write_text('[run]\nbranch=True\nsource=owned_receipt_app\n[report]\nfail_under=100\n',
                                           encoding='utf-8', newline='\n')
            subprocess.run(['git','add','.'], cwd=root, check=True)
            subprocess.run(['git','commit','-qm','owned receipt application'], cwd=root, check=True)
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            synchronize_fixture_scope(root)
            with patch.dict(os.environ, {'GETZILLA_TEST_WORKERS':'1'}):
                report = verify(root, mode='pr', record=True)
            self.assertEqual(report['status'], 'pass', report)
            receipt = root / f".getzilla/runtime/receipts/{route['route_id']}/verification.json"
            self.assertTrue(receipt.is_file())
            from getzilla.verification_plan import report_gaps
            self.assertEqual(report_gaps(root, report), [])
            previous_receipt = receipt.read_bytes()
            fast = verify(root, mode='fast', record=False)
            self.assertIsInstance(fast['required_plan'], dict)
            self.assertEqual(fast['mode'], 'fast')
            # A fast observation can pass; it cannot qualify this full task.
            self.assertEqual({item['code'] for item in report_gaps(root, fast)}, {'required-qualifying-mode'})
            self.assertEqual(receipt.read_bytes(), previous_receipt)



    def test_parent_contract_factory_postgres_exit_outer_timeout_exceeds_bounded_inner_timeout(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "disposable_exit_verifier_timeout_contract",
            ROOT / "factory/tests/run_disposable_exit.py",
        )
        runner = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner)

        outer = verification_module._LIVE_FACTORY_OUTER_TIMEOUT_SECONDS
        self.assertEqual(720, runner._FULL_SUITE_TIMEOUT_SECONDS)
        with patch.object(verification_module, '_command_check', return_value=CheckResult(
                'factory-postgres-exit', 'fail', 'bounded command observation')) as command:
            verification_module._live_cell(ROOT, 'factory', 1500)
        actual_command = command.call_args
        self.assertEqual(actual_command.args[3], outer)
        self.assertEqual(actual_command.args[2][-2:], ['--timeout-seconds', '1500'])
        self.assertEqual(actual_command.kwargs['termination_grace'], 180)
        self.assertLess(runner._FULL_SUITE_TIMEOUT_SECONDS, 1500)
        self.assertGreaterEqual(outer, 1500 + actual_command.kwargs['termination_grace'])
        self.assertLessEqual(outer, 30 * 60)



class DeletedHistoricalSpecTests(unittest.TestCase):
    REL = 'engineering/changes/20260826-old/change-spec.yaml'

    @contextlib.contextmanager
    def _tracked_spec(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            subprocess.run(['git', 'init', '-q', '--initial-branch=main'], cwd=root, check=True)
            spec = root / self.REL
            spec.parent.mkdir(parents=True)
            spec.write_text('schema_version: 1\nchange_id: 20260826-old\n')
            subprocess.run(['git', 'add', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'historical package'], cwd=root, check=True)
            base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            subprocess.run(['git', 'checkout', '-qb', 'candidate'], cwd=root, check=True)
            route = {'base_commit': base, 'delivery_expected': True,
                     'risk': 'low', 'complexity': 'micro', 'light_diff': {'admitted': True}}
            yield root, route

    @staticmethod
    def _codes(check):
        return {item['code'] for item in check.details}

    def test_staged_and_committed_deletions_are_not_missing_specs(self):
        for committed in (False, True):
            with self.subTest(committed=committed), self._tracked_spec() as (root, route):
                subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
                if committed:
                    subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                                    'commit', '-qm', 'remove historical package'], cwd=root, check=True)
                ranges = verification_module._git_range_selection(root, route, 'pr')
                check, metadata = _change_specs(root, [self.REL], route, 'pr', ranges=ranges)
                self.assertNotIn('spec-missing', self._codes(check), check.details)
                self.assertEqual(metadata['deleted_historical_specs'], [self.REL])
                self.assertEqual(metadata['specs'], [])

    def test_unstaged_or_unknown_absence_stays_a_missing_spec(self):
        with self._tracked_spec() as (root, route):
            (root / self.REL).unlink()
            check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])
        with self._tracked_spec() as (root, route):
            unknown = 'engineering/changes/20260826-never/change-spec.yaml'
            check, metadata = _change_specs(root, [unknown], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_active_spec_is_never_retired(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            active = {'path': Path(self.REL).parent.as_posix(), 'change_id': '20260826-old'}
            with patch.object(verification_module, 'get_active_change', return_value=active):
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_a_path_present_in_the_worktree_is_not_retired(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', '--cached', self.REL], cwd=root, check=True)
            _, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertEqual(metadata['deleted_historical_specs'], [])
            self.assertEqual([item['path'] for item in metadata['specs']], [self.REL])
        if os.name != 'nt':
            with self._tracked_spec() as (root, route):
                subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
                (root / self.REL).parent.mkdir(parents=True, exist_ok=True)
                (root / self.REL).symlink_to(root / 'absent-target.yaml')
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
                self.assertIn('spec-missing', self._codes(check))
                self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_unavailable_index_inventory_fails_closed(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            actual = verification_module._git

            def no_index(selected_root, arguments, **kwargs):
                if arguments[:1] == ['ls-files']:
                    return None
                return actual(selected_root, arguments, **kwargs)

            with patch.object(verification_module, '_git', side_effect=no_index):
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])

            def git_error(selected_root, arguments, **kwargs):
                if arguments[:1] == ['ls-tree']:
                    raise architecture_module.ArchitectureError('Git object operation is unavailable', code='git')
                return actual(selected_root, arguments, **kwargs)

            with patch.object(verification_module, '_git', side_effect=git_error):
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertTrue({'deleted-spec-inventory-unavailable', 'spec-missing'} <= self._codes(check), check.details)
            self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_head_or_route_base_alone_is_evidence(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            # Staged deletion: only HEAD holds the path.
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, None, None), {self.REL})
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            # Committed deletion without comparison ranges: only the route base holds the path.
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, route, None), {self.REL})
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, None, None), set())

    def test_route_base_must_be_an_exact_known_commit(self):
        with self._tracked_spec() as (root, route):
            unknown = 'engineering/changes/20260826-never/change-spec.yaml'
            absent_base = {**route, 'base_commit': '0' * 40}
            check, metadata = _change_specs(root, [unknown], absent_base, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            # A revision expression is not an exact base, so only HEAD is evidence here.
            expression = {**route, 'base_commit': 'HEAD~1'}
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, expression, None), set())

    def test_untrusted_comparison_base_is_not_evidence(self):
        with self._tracked_spec() as (root, route):
            tracked_base = route['base_commit']
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            # Only the untrusted range base holds the path; HEAD and the route base do not.
            route = {**route, 'base_commit': head}
            untrusted = verification_module.GitRangeSelection(
                bases=[verification_module.GitRangeBase('route', 'route.base_commit', head, tracked_base)],
                findings=[{'severity': 'error', 'code': 'range-untrusted', 'path': 'git', 'message': 'fixture'}],
                head_sha=head)
            deleted = verification_module._deleted_historical_specs(root, {self.REL}, route, untrusted)
            self.assertEqual(deleted, set())
            trusted = verification_module.GitRangeSelection(bases=untrusted.bases, head_sha=head)
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, route, trusted), {self.REL})


class TrustedHistoricalRangeTests(unittest.TestCase):
    @contextlib.contextmanager
    def _history(self):
        # A tiny real history owns its origin and archive; no project copy or
        # mocked range/manifest producer can stand in for comparison evidence.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            subprocess.run(['git', 'init', '-q', '--initial-branch=main'], cwd=root, check=True)
            origin = 'engineering/changes/20260826-origin/change-spec.yaml'
            original = root / origin
            original.parent.mkdir(parents=True)
            original.write_text('schema_version: 1\nchange_id: 20260826-origin\n')
            subprocess.run(['git', 'add', origin], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'historical source'], cwd=root, check=True)
            base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            blob = subprocess.check_output(['git', 'rev-parse', f'{base}:{origin}'], cwd=root, text=True).strip()
            subprocess.run(['git', 'checkout', '-qb', 'candidate'], cwd=root, check=True)
            target = 'engineering/changes/20260826-archive/historical-spec.yaml'
            archived = root / target
            archived.parent.mkdir(parents=True)
            archived.write_text('schema_version: 1\nchange_id: 20260826-archive\n')
            original.unlink()
            manifest = {'schema_version': 1, 'source_base': base, 'entries': [{
                'kind': 'legacy_archive', 'original_blob': blob, 'target': target,
                'sha256': hashlib.sha256(archived.read_bytes()).hexdigest()}]}
            (root / 'engineering/archived-change-specs.json').write_text(json.dumps(manifest))
            route = {'base_commit': base, 'delivery_expected': True,
                     'risk': 'low', 'complexity': 'micro', 'light_diff': {'admitted': True}}
            ranges = verification_module._git_range_selection(root, route, 'pr')
            self.assertEqual(ranges.findings, [])
            self.assertTrue(ranges.bases)
            yield root, origin, target, route, ranges

    def test_fast_preserves_established_historical_comparison_ranges(self):
        with self._history() as (root, origin, target, route, ranges):
            check, metadata = _change_specs(root, [origin, target], route, 'fast', ranges=ranges)
            self.assertEqual(check.status, 'skip', check.details)
            self.assertEqual(metadata['specs'], [])
            self.assertEqual(len(metadata['historical_migrations']), 1)
            migration = metadata['historical_migrations'][0]
            self.assertEqual(migration['source_base'], route['base_commit'])
            self.assertEqual(migration['evidence_kind'], 'historical_archival')

    def test_fast_pipeline_keeps_historical_comparison_evidence(self):
        from getzilla.continuity import submit
        from tests._support import _session_environment

        class HistoricalBoundaryReached(Exception):
            pass

        with self._history() as (root, _origin, _target, _route, _ranges), _session_environment():
            route = submit(root, 'Fix the small historical typo.', 'fixture-fast-historical')
            self.assertEqual(route['delivery_lane'], 'light')
            actual_change_specs = verification_module._change_specs
            observed = {}

            def finish_at_historical_boundary(*args, **kwargs):
                observed['check'], observed['metadata'] = actual_change_specs(*args, **kwargs)
                # The real pipeline, Git comparison selection and archival
                # validator ran. Stop before unrelated checks or external work.
                raise HistoricalBoundaryReached

            with patch.object(verification_module, '_change_specs', side_effect=finish_at_historical_boundary), \
                 self.assertRaises(HistoricalBoundaryReached):
                verify(root, 'fast', record=False)
            self.assertEqual(observed['check'].status, 'pass', observed['check'].details)
            self.assertEqual(observed['metadata']['specs'], [])
            migrations = observed['metadata']['historical_migrations']
            self.assertEqual(len(migrations), 1)
            self.assertEqual(migrations[0]['source_base'], route['base_commit'])
            self.assertEqual(migrations[0]['evidence_kind'], 'historical_archival')

    def test_explicit_empty_or_failed_ranges_never_fall_back(self):
        with self._history() as (root, origin, target, route, ranges):
            invalid = (GitRangeSelection(), GitRangeSelection(bases=ranges.bases, findings=[{
                'severity': 'error', 'code': 'fixture-range-failed', 'message': 'untrusted comparison'}]))
            for supplied in invalid:
                with self.subTest(findings=supplied.findings):
                    check, _ = _change_specs(root, [origin, target], route, 'pr', ranges=supplied)
                    self.assertEqual(check.status, 'fail')
                    self.assertIn('historical-spec-migration-invalid', {row['code'] for row in check.details})

    def test_trusted_ranges_still_reject_tampered_archive(self):
        with self._history() as (root, origin, target, route, ranges):
            (root / target).write_text('schema_version: 1\nchange_id: tampered\n')
            check, _ = _change_specs(root, [origin, target], route, 'fast', ranges=ranges)
            self.assertEqual(check.status, 'fail')
            self.assertTrue(any('digest mismatch' in row['message'] for row in check.details))

    def test_legacy_callers_still_resolve_their_pr_ranges(self):
        with self._history() as (root, origin, target, route, _ranges):
            check, metadata = _change_specs(root, [origin, target], route, 'pr')
            self.assertEqual(check.status, 'skip', check.details)
            self.assertEqual(len(metadata['historical_migrations']), 1)

    def test_fast_without_established_ranges_cannot_invent_a_base(self):
        with self._history() as (root, origin, target, route, _ranges):
            check, _ = _change_specs(root, [origin, target], route, 'fast')
            self.assertEqual(check.status, 'fail')
            self.assertTrue(any('trusted comparison ranges' in row['message'] for row in check.details))


class TypedSpecVerificationTests(unittest.TestCase):
    def _migration_fixture(self, root: Path, *, version: int = 1, kind: str = 'legacy_archive'):
        origin = 'engineering/changes/20260826-origin/change-spec.yaml'
        source = root / origin
        source.parent.mkdir(parents=True)
        content = 'schema_version: 1\nchange_id: 20260826-origin\n' if version == 1 else dump_canonical_spec(_valid_change_spec('20260826-origin'))
        source.write_text(content, encoding='utf-8')
        subprocess.run(['git', 'add', origin], cwd=root, check=True)
        subprocess.run(['git', 'commit', '-qm', 'historical source'], cwd=root, check=True)
        base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        blob = subprocess.check_output(['git', 'rev-parse', f'{base}:{origin}'], cwd=root, text=True).strip()
        subprocess.run(['git', 'update-ref', 'refs/heads/main', base], cwd=root, check=True)
        route = build_route(root, 'Review relocation', 's1').to_dict()
        route['delivery_expected'] = False
        target = 'engineering/changes/20260826-archive/' + ('historical-spec.yaml' if kind == 'legacy_archive' else 'change-spec.yaml')
        destination = root / target
        destination.parent.mkdir(parents=True)
        destination.write_text(content.replace('20260826-origin', '20260826-archive'), encoding='utf-8')
        source.unlink()
        manifest = {'schema_version': 1, 'source_base': base, 'entries': [{'kind': kind, 'original_blob': blob, 'target': target, 'sha256': hashlib.sha256(destination.read_bytes()).hexdigest()}]}
        (root / 'engineering/archived-change-specs.json').write_text(json.dumps(manifest), encoding='utf-8')
        return origin, target, route

    def test_proven_v1_retirement_is_disclosed_without_current_gate_evidence(self) -> None:
        with project_copy(git=True) as root:
            origin, target, route = self._migration_fixture(root)
            alias = str(Path(target).parent / 'change-spec.yaml')
            check, metadata = _change_specs(root, [origin, alias, target], route, 'pr')
            self.assertEqual(check.status, 'pass', check.details)
            self.assertEqual(metadata['specs'], [])
            self.assertEqual(metadata['historical_migrations'][0]['evidence_kind'], 'historical_archival')

    def test_retirement_rejects_tampered_missing_active_current_and_unknown_specs(self) -> None:
        for mutation in ('tampered', 'missing', 'active', 'current', 'unknown'):
            with self.subTest(mutation=mutation), project_copy(git=True) as root:
                origin, target, route = self._migration_fixture(root)
                files = [origin, target]
                if mutation == 'tampered':
                    (root / target).write_text('schema_version: 1\n', encoding='utf-8')
                elif mutation == 'missing':
                    (root / target).unlink()
                elif mutation == 'current':
                    (root / origin).write_text('schema_version: 1\nchange_id: 20260826-origin\n', encoding='utf-8')
                elif mutation == 'unknown':
                    files.append('engineering/changes/unknown/change-spec.yaml')
                with patch.object(verification_module, 'get_active_change', return_value={'path': str(Path(origin).parent)} if mutation == 'active' else None):
                    check, _ = _change_specs(root, files, route, 'pr')
                self.assertEqual(check.status, 'fail', check.details)

    def test_archive_digest_rejects_valid_yaml_comment_tampering(self) -> None:
        with project_copy(git=True) as root:
            origin, target, route = self._migration_fixture(root)
            payload = (root / target).read_text(encoding='utf-8')
            (root / target).write_text(payload + '# Valid historical YAML; bytes changed.\n', encoding='utf-8')
            self.assertEqual(verification_module.load_spec(root / target)['schema_version'], 1)
            check, _ = _change_specs(root, [origin, target], route, 'pr')
            self.assertEqual(check.status, 'fail')
            self.assertTrue(any(item['code'] == 'historical-spec-migration-invalid' and 'digest mismatch' in item['message'] for item in check.details), check.details)

    def test_v2_cannot_be_archived_and_relocation_keeps_strict_gate(self) -> None:
        with project_copy(git=True) as root:
            origin, target, route = self._migration_fixture(root, version=2)
            check, _ = _change_specs(root, [origin, target], route, 'pr')
            self.assertEqual(check.status, 'fail')
        with project_copy(git=True) as root:
            origin, target, route = self._migration_fixture(root, version=2, kind='v2_relocation')
            check, metadata = _change_specs(root, [origin, target], route, 'pr')
            self.assertEqual(check.status, 'pass', check.details)
            self.assertEqual(metadata['specs'][0]['profile'], 'gate')
            self.assertEqual(metadata['historical_migrations'][0]['evidence_kind'], 'strict_v2_relocation')
            spec = json.loads((root / target).read_text())
            spec['objective']['target'] = 'UNKNOWN'
            (root / target).write_text(dump_canonical_spec(spec), encoding='utf-8')
            manifest_path = root / 'engineering/archived-change-specs.json'
            manifest = json.loads(manifest_path.read_text())
            manifest['entries'][0]['sha256'] = hashlib.sha256((root / target).read_bytes()).hexdigest()
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            check, _ = _change_specs(root, [origin, target], route, 'pr')
            self.assertEqual(check.status, 'fail')
            self.assertTrue(any(item['code'] == 'change-spec-invalid' for item in check.details))

    def test_gate_fails_unmapped_non_ac_criteria_and_keeps_coverage(self) -> None:
        for category, criterion_id, finding in (
            ('invariants', 'INV-001', 'unmapped invariants criteria: INV-001'),
            ('forbidden_outcomes', 'FORBID-001', 'unmapped forbidden_outcomes criteria: FORBID-001'),
        ):
            with self.subTest(category=category), project_copy(git=True) as root:
                route = build_route(root, 'Добавить функцию', 's1').to_dict()
                activate_owned_route(root, route)
                start_change(root)
                active = get_active_change(root) or {}
                rel = f"{active['path']}/change-spec.yaml"
                spec = _valid_change_spec(active['change_id'])
                spec[category] = [{'id': criterion_id, 'statement': 'criterion', 'evidence': []}]
                (root / rel).write_text(dump_canonical_spec(spec), encoding='utf-8')

                check, metadata = _change_specs(root, [], route, 'pr')
                self.assertEqual(check.status, 'fail')
                record = next(item for item in metadata['specs'] if item['path'] == rel)
                self.assertFalse(record['valid'])
                self.assertEqual(record['coverage']['categories'][category]['unmapped_ids'], [criterion_id])
                self.assertTrue(any(finding in item['message'] for item in check.details))

    def test_pr_selects_active_and_every_changed_spec(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Добавить функцию', 's1').to_dict()
            activate_owned_route(root, route)
            start_change(root)
            active = get_active_change(root) or {}
            active_rel = f"{active['path']}/change-spec.yaml"
            (root / active_rel).write_text(dump_canonical_spec(_valid_change_spec(active['change_id'])), encoding='utf-8')
            other_rel = 'engineering/changes/20260826-other/change-spec.yaml'
            other = root / other_rel
            other.parent.mkdir(parents=True)
            other.write_text(dump_canonical_spec(_valid_change_spec('20260826-other')), encoding='utf-8')
            check, metadata = _change_specs(root, [other_rel], route, 'pr')
            self.assertEqual(check.status, 'pass')
            self.assertEqual([item['path'] for item in metadata['specs']], sorted([active_rel, other_rel]))

    def test_changed_v1_and_missing_selected_spec_fail(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Добавить функцию', 's1').to_dict()
            activate_owned_route(root, route)
            start_change(root)
            active = get_active_change(root) or {}
            active_path = root / str(active['path']) / 'change-spec.yaml'
            active_path.write_text(dump_canonical_spec(_valid_change_spec(active['change_id'])), encoding='utf-8')
            legacy_rel = 'engineering/changes/20260826-legacy/change-spec.yaml'
            legacy = root / legacy_rel
            legacy.parent.mkdir(parents=True)
            legacy.write_text('schema_version: 1\nchange_id: 20260826-legacy\n', encoding='utf-8')
            check, _ = _change_specs(root, [legacy_rel], route, 'pr')
            self.assertEqual(check.status, 'fail')
            missing_rel = 'engineering/changes/20260826-missing/change-spec.yaml'
            check, _ = _change_specs(root, [missing_rel], route, 'pr')
            self.assertEqual(check.status, 'fail')
            self.assertTrue(any(item['code'] == 'spec-missing' for item in check.details))

    def test_fast_is_draft_but_pr_is_gate(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Добавить функцию', 's1').to_dict()
            activate_owned_route(root, route)
            start_change(root)
            active = get_active_change(root) or {}
            rel = f"{active['path']}/change-spec.yaml"
            draft = _valid_change_spec(active['change_id'])
            draft['objective']['success_metric'] = 'UNKNOWN'
            draft['objective']['target'] = 'UNKNOWN'
            draft['acceptance_criteria'][0]['evidence'] = []
            (root / rel).write_text(dump_canonical_spec(draft), encoding='utf-8')
            fast, fast_metadata = _change_specs(root, [], route, 'fast')
            gate, gate_metadata = _change_specs(root, [], route, 'pr')
            self.assertEqual(fast.status, 'pass', fast.details)
            self.assertEqual(fast_metadata['specs'][0]['profile'], 'draft')
            self.assertEqual(gate.status, 'fail')
            self.assertEqual(gate_metadata['specs'][0]['profile'], 'gate')

    def test_docs_micro_exemption_is_exact(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Исправить документацию', 's1').to_dict()
            route.update({'complexity': 'micro', 'risk': 'low', 'delivery_expected': True})
            docs_check, docs_metadata = _change_specs(root, ['docs/x.md'], route, 'pr')
            code_check, code_metadata = _change_specs(root, ['src/x.py'], route, 'pr')
            self.assertEqual(docs_check.status, 'skip')
            self.assertTrue(docs_metadata['exempt'])
            self.assertEqual(code_check.status, 'fail')
            self.assertFalse(code_metadata['exempt'])


class QualityContourTests(unittest.TestCase):
    def test_fixture_tools_override_venv_and_restore_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / 'scripts'
            scripts.mkdir()
            (scripts / 'app.py').write_text('value = 1\n', encoding='utf-8', newline='\n')
            competing = root / 'other-environment-bin'
            competing.mkdir()
            for name in ('bandit', 'ruff'):
                _install_tool(competing, name, '#!/usr/bin/env python3\nfrom pathlib import Path\n'
                              f'Path({str(root / (name + "-competitor-ran"))!r}).touch()\n'
                              'raise SystemExit(9)\n')
            bandit = ('#!/usr/bin/env python3\nimport json, sys\nfrom pathlib import Path\n'
                      f'Path({str(root / "bandit-fixture-ran")!r}).touch()\n'
                      'report = Path(sys.argv[sys.argv.index("-o") + 1])\n'
                      'report.write_text(json.dumps({"results": [], "metrics": {"_totals": {"loc": 0}}}), encoding="utf-8")\n')
            ruff = ('#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n'
                    f'Path({str(root / "ruff-fixture-ran")!r}).touch()\n'
                    'print("warning: No Python files found under the given path(s)", file=sys.stderr)\n')
            original_resolver = util_module.environment_scripts_dir
            original_path = os.environ.get('PATH')
            with patch.object(sys, 'prefix', str(root / 'other-environment')), \
                    patch.object(util_module.sysconfig, 'get_path', return_value=str(competing)):
                for name in ('bandit', 'ruff'):
                    self.assertEqual(Path(find_tool(name)).parent, competing)
                with self.assertRaisesRegex(RuntimeError, '^fixture cleanup$'):
                    with _PathTools({'bandit': bandit, 'ruff': ruff}) as bindir:
                        for name in ('bandit', 'ruff'):
                            self.assertEqual(Path(find_tool(name)).parent, bindir)
                        bandit_result = verification_module._bandit(root)
                        ruff_result = verification_module._ruff(root)
                        self.assertEqual(bandit_result.status, 'skip', bandit_result.summary)
                        self.assertIn('0 lines', bandit_result.summary)
                        self.assertEqual(ruff_result.status, 'skip', ruff_result.summary)
                        self.assertIn('0 files', ruff_result.summary)
                        for name in ('bandit', 'ruff'):
                            self.assertTrue((root / (name + '-fixture-ran')).is_file())
                            self.assertFalse((root / (name + '-competitor-ran')).exists())
                        raise RuntimeError('fixture cleanup')
                self.assertFalse(bindir.exists())
                self.assertEqual(os.environ.get('PATH'), original_path)
                self.assertIs(util_module.environment_scripts_dir, original_resolver)
                for name in ('bandit', 'ruff'):
                    self.assertEqual(Path(find_tool(name)).parent, competing)

    def test_unmarked_tree_with_ruff_still_runs_unittest(self) -> None:
        with project_copy(git=True) as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            recorded: list[str] = []
            real_check = verification_module._command_check

            def fake_exists(name: str) -> bool:
                if name == 'ruff':
                    return True
                if name in {'pytest', 'bandit', 'coverage', 'semgrep', 'trivy'}:
                    return False
                return shutil.which(name) is not None

            def fake_check(root_path, name, command, timeout=300):
                recorded.append(name)
                if name == 'ruff':
                    return CheckResult('ruff', 'pass', 'ok', command=command)
                return real_check(root_path, name, command, timeout)

            with patch('getzilla.verification.command_exists', side_effect=fake_exists), patch(
                'getzilla.verification._command_check',
                side_effect=fake_check,
            ):
                report = verify(root, mode='fast', record=False)
            self.assertIsNotNone(_check(report, 'ruff'))
            unittest_check = _check(report, 'python-unittest')
            self.assertIsNotNone(unittest_check)
            self.assertEqual(unittest_check['status'], 'pass')
            self.assertIsNone(_check(report, 'pytest'))

    def test_missing_ruff_is_skip_not_fail(self) -> None:
        with project_copy() as root:
            with patch('getzilla.verification.command_exists', side_effect=_which_except('ruff')):
                results = _python(root)
            ruff = next((item for item in results if item.name == 'ruff'), None)
            self.assertIsNotNone(ruff)
            self.assertEqual(ruff.status, 'skip')
            self.assertNotEqual(ruff.status, 'fail')

    def test_unused_import_in_quality_path_fails_ruff(self) -> None:
        with project_copy() as root:
            planted = root / '.getzilla/getzilla/_planted_unused.py'
            planted.write_text('import unused_module\n', encoding='utf-8')
            with _PathTools({'ruff': _FAKE_RUFF}):
                results = _python(root, mode='fast')
            ruff = next((item for item in results if item.name == 'ruff'), None)
            self.assertIsNotNone(ruff)
            self.assertEqual(ruff.status, 'fail')

    def test_pytest_wins_but_ruff_and_bandit_run_first(self) -> None:
        with project_copy() as root:
            (root / 'pyproject.toml').write_text('[project]\nname = "demo"\n', encoding='utf-8')
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            order: list[str] = []

            def fake_exists(name: str) -> bool:
                return name in {'pytest', 'ruff', 'bandit'}

            def fake_check(root_path, name, command, timeout=300):
                order.append(name)
                return CheckResult(name, 'pass', 'ok', command=command)

            with patch('getzilla.verification.command_exists', side_effect=fake_exists), patch(
                'getzilla.verification._command_check',
                side_effect=fake_check,
            ):
                results = _python(root)
            names = _names(results)
            self.assertIn('ruff', names)
            self.assertIn('bandit', names)
            self.assertIn('pytest', names)
            self.assertNotIn('python-unittest', names)
            self.assertLess(names.index('ruff'), names.index('pytest'))
            self.assertLess(names.index('bandit'), names.index('pytest'))
            self.assertLess(order.index('ruff'), order.index('pytest'))
            self.assertLess(order.index('bandit'), order.index('pytest'))

    def test_missing_bandit_is_skip_and_secret_scan_remains(self) -> None:
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with patch('getzilla.verification.command_exists', side_effect=_which_except('bandit')):
                report = verify(root, mode='fast', record=False)
            bandit = _check(report, 'bandit')
            self.assertIsNotNone(bandit)
            self.assertEqual(bandit['status'], 'skip')
            self.assertIsNotNone(_check(report, 'secret-scan'))

    def test_eval_in_product_path_fails_bandit(self) -> None:
        with project_copy() as root:
            planted = root / '.getzilla/getzilla/_planted_eval.py'
            planted.write_text('value = eval("1 + 1")\n', encoding='utf-8')
            with _PathTools({'bandit': _FAKE_BANDIT}):
                results = _python(root, mode='fast')
            bandit = next((item for item in results if item.name == 'bandit'), None)
            self.assertIsNotNone(bandit)
            self.assertEqual(bandit.status, 'fail')

    def test_eval_only_in_tests_does_not_fail_bandit(self) -> None:
        with project_copy() as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_eval_plant.py').write_text(
                'import unittest\nvalue = eval("1 + 1")\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n',
                encoding='utf-8',
            )
            with _PathTools({'bandit': _FAKE_BANDIT}):
                results = _python(root, mode='fast')
            bandit = next((item for item in results if item.name == 'bandit'), None)
            self.assertIsNotNone(bandit)
            self.assertNotEqual(bandit.status, 'fail')

    def test_lint_targets_include_the_project_python_outside_getzilla_paths(self) -> None:
        from getzilla.verification import _existing_quality_paths
        with project_copy(git=True) as root:
            for rel in ('packages/core/src/core/app.py', '.claude/hooks/mirror.py', 'manage.py'):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text('x = 1\n', encoding='utf-8')
            (root / '--exit-zero').mkdir()
            (root / '--exit-zero/opt.py').write_text('x = 1\n', encoding='utf-8')
            subprocess.run(['git', 'add', '--', '--exit-zero'], cwd=root, check=True)
            (root / 'untracked').mkdir()
            (root / 'untracked/loose.py').write_text('x = 1\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'packages', '.claude', 'manage.py'], cwd=root, check=True)
            paths = _existing_quality_paths(root)
            self.assertIn('.getzilla/getzilla', paths)
            self.assertIn('packages', paths)
            self.assertIn('manage.py', paths)
            self.assertNotIn('.claude', paths)
            self.assertNotIn('untracked', paths)
            self.assertNotIn('--exit-zero', paths)
            with _PathTools({'bandit': _FAKE_BANDIT}):
                (root / 'packages/core/src/core/unsafe.py').write_text('value = eval("1 + 1")\n', encoding='utf-8')
                subprocess.run(['git', 'add', 'packages'], cwd=root, check=True)
                bandit = next(item for item in _python(root, mode='fast') if item.name == 'bandit')
            self.assertEqual(bandit.status, 'fail')

    def test_a_scan_that_reads_no_project_code_is_not_a_pass(self) -> None:
        from getzilla.verification import _bandit, _ruff
        report = '''#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
out = args[args.index("-o") + 1]
loc = int(%r)
metrics = {"_totals": {"loc": loc}}
if loc:
    metrics["scripts/tool.py"] = {"loc": loc}
json.dump({"results": [], "metrics": metrics}, open(out, "w"))
'''
        empty_ruff = '#!/usr/bin/env python3\nimport sys\nprint("warning: No Python files found under the given path(s)", file=sys.stderr)\n'
        with project_copy(git=True) as root:
            (root / 'packages/core').mkdir(parents=True)
            (root / 'packages/core/app.py').write_text('x = 1\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'packages'], cwd=root, check=True)
            with _PathTools({'bandit': report % '0', 'ruff': empty_ruff}):
                self.assertEqual(_bandit(root).status, 'skip')
                self.assertIn('0 lines', _bandit(root).summary)
                self.assertEqual(_ruff(root).status, 'skip')
            with _PathTools({'bandit': report % '0' + 'sys.exit(2)\n'}):
                self.assertEqual(_bandit(root).status, 'fail', 'a failed run with 0 lines is not a skip')
            with _PathTools({'bandit': report % '12'}):
                partial = _bandit(root)
            self.assertEqual(partial.status, 'pass')
            self.assertIn('not scanned', partial.summary)
            self.assertIn('packages', partial.summary)

    def test_secret_scan_still_fails_when_bandit_present(self) -> None:
        with project_copy(git=True) as root:
            fake_secret = 'abcde' * 5
            (root / 'config.php').write_text("<?php $" + "api_key = '" + fake_secret + "';", encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with _PathTools({'bandit': _FAKE_BANDIT}):
                report = verify(root, mode='fast', record=False)
            secret = _check(report, 'secret-scan')
            self.assertIsNotNone(secret)
            self.assertEqual(secret['status'], 'fail')
            self.assertIsNotNone(_check(report, 'bandit'))

    def test_coverage_module_failure_is_not_skipped_when_executable_is_missing_in_pr_mode(self) -> None:
        with project_copy(git=True) as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with patch('getzilla.verification.command_exists', side_effect=_which_except('coverage', 'ruff', 'bandit', 'pytest')):
                report = verify(root, mode='pr', record=False, keep_going=True)
            coverage = _check(report, 'coverage')
            self.assertIsNotNone(coverage)
            self.assertEqual(coverage['status'], 'fail')
            self.assertIn('coverage', coverage['stderr'])
            self.assertIn('fresh invocation-owned coverage', coverage['details'][0]['message'])
            unittest_check = _check(report, 'python-unittest')
            self.assertIsNotNone(unittest_check)
            self.assertIn(unittest_check['status'], {'pass', 'fail'})
            self.assertIn('fresh invocation-owned coverage', unittest_check['details'][0]['message'])

    def test_fast_mode_does_not_fail_closed_on_coverage(self) -> None:
        with project_copy(git=True) as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            (root / '.coveragerc').write_text('[report]\nfail_under = 100\n', encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with _PathTools({'coverage': _FAKE_COVERAGE_FAIL_REPORT}):
                report = verify(root, mode='fast', record=False)
            unittest_check = _check(report, 'python-unittest')
            self.assertIsNotNone(unittest_check)
            self.assertEqual(unittest_check['status'], 'pass')
            coverage = _check(report, 'coverage')
            if coverage is not None:
                self.assertNotEqual(coverage['status'], 'fail')

    def test_coverage_executable_shim_does_not_replace_invocation_owned_module(self) -> None:
        with project_copy(git=True) as root:
            tests_dir = root / 'tests'
            tests_dir.mkdir()
            (tests_dir / 'test_ok.py').write_text(_PASSING_UNITTEST, encoding='utf-8')
            (root / '.coveragerc').write_text('[report]\nfail_under = 100\n', encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with _PathTools({'coverage': _FAKE_COVERAGE_FAIL_REPORT}):
                report = verify(root, mode='pr', record=False, keep_going=True)
            coverage = _check(report, 'coverage')
            self.assertIsNotNone(coverage)
            self.assertEqual(coverage['status'], 'pass')
            self.assertIn('fresh invocation-owned coverage', coverage['details'][0]['message'])

    def test_this_repo_shaped_tree_omits_bucket_b(self) -> None:
        with project_copy(git=True) as root:
            self.assertFalse((root / 'package.json').exists())
            self.assertFalse((root / 'Dockerfile').exists())
            self.assertFalse((root / 'semgrep.yaml').exists())
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            report = verify(root, mode='fast', record=False)
            names = [item['name'] for item in report['checks']]
            self.assertNotIn('semgrep', names)
            self.assertNotIn('trivy-config', names)
            self.assertFalse(any(name.startswith('npm-') for name in names))

    def test_semgrep_signal_without_binary_is_skip(self) -> None:
        with project_copy(git=True) as root:
            (root / 'semgrep.yaml').write_text('rules: []\n', encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with patch('getzilla.verification.command_exists', side_effect=_which_except('semgrep')):
                report = verify(root, mode='fast', record=False)
            semgrep = _check(report, 'semgrep')
            self.assertIsNotNone(semgrep)
            self.assertEqual(semgrep['status'], 'skip')

    def test_trivy_signal_without_binary_is_skip(self) -> None:
        with project_copy(git=True) as root:
            (root / 'Dockerfile').write_text('FROM scratch\n', encoding='utf-8')
            route = build_route(root, 'Review current code', 's1').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            with patch('getzilla.verification.command_exists', side_effect=_which_except('trivy')):
                report = verify(root, mode='fast', record=False)
            trivy = _check(report, 'trivy-config')
            self.assertIsNotNone(trivy)
            self.assertEqual(trivy['status'], 'skip')

    def test_npm_prettier_emitted_when_script_present(self) -> None:
        with project_copy() as root:
            (root / 'package.json').write_text(
                json.dumps({'scripts': {'prettier': 'prettier --check .'}}),
                encoding='utf-8',
            )
            with patch('getzilla.verification.command_exists', side_effect=_which_only('npm')), patch(
                'getzilla.verification._command_check',
                side_effect=lambda root_path, name, command, timeout=300: CheckResult(name, 'pass', 'ok', command=command),
            ):
                results = _node(root, 'fast')
            self.assertIn('npm-prettier', _names(results))


class FailFastVerificationTests(unittest.TestCase):
    @contextlib.contextmanager
    def routed_tree(self):
        with project_copy(git=True) as root:
            route = build_route(root, 'Review current code', 'fail-fast').to_dict()
            route['quality_profiles'] = ['base']
            activate_owned_route(root, route)
            start_change(root)
            active = get_active_change(root)
            (root / active['path'] / 'change-spec.yaml').write_text(dump_canonical_spec(_valid_change_spec(active['change_id'])))
            synchronize_fixture_scope(root)
            yield root, route

    def test_unallowed_skip_and_unknown_status_block_actual_python_dispatch(self):
        for status in ('skip', 'unknown'):
            with self.subTest(status=status), self.python_tree() as root, \
                 patch.object(verification_module, '_ruff', return_value=CheckResult('ruff', status, 'ruff not available')), \
                 patch.object(verification_module, '_bandit', side_effect=AssertionError('bandit dispatched')), \
                 patch.object(verification_module, '_command_check', side_effect=AssertionError('subprocess dispatched')):
                checks = {item.name: item for item in _python(root, 'pr')}
                self.assertEqual(checks['ruff'].status, status)
                self.assertEqual(checks['factory-postgres-exit'].details[0]['blocked_by'], 'ruff')

    def test_architecture_preflight_stays_closed_in_keep_going_diagnostics(self):
        with self.routed_tree() as (root, route), \
             patch.object(verification_module, '_architecture_preflight_check', return_value=CheckResult('architecture-inputs', 'fail', 'invalid authority')), \
             patch.object(verification_module, '_architecture_check', side_effect=AssertionError('unsafe architecture consumer')), \
             patch.object(verification_module, '_ruff', side_effect=AssertionError('unsafe test dispatch')):
            report = verify(root, 'pr', keep_going=True)
            checks = {item['name']: item for item in report['checks']}
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(report['evidence_status'], 'not_recorded')
            self.assertEqual(checks['source-stability']['status'], 'pass')
            self.assertEqual(checks['quality-gate']['status'], 'fail')
            self.assertFalse((root / '.getzilla/runtime/receipts' / route['route_id'] / 'verification.json').exists())

    def test_fast_authority_refusal_keeps_repository_diagnostics_compatible(self):
        with self.routed_tree() as (root, route), \
             patch.object(verification_module, '_architecture_preflight_check', return_value=CheckResult('architecture-inputs', 'fail', 'invalid authority')), \
             patch.object(verification_module, '_ruff', side_effect=AssertionError('unsafe discovery')):
            report = verify(root, 'fast', record=False)
            self.assertEqual(_check(report, 'contract-structure')['status'], 'pass')
            self.assertEqual(_check(report, 'sql-safety')['status'], 'pass')
            self.assertEqual(_check(report, 'python-unittest')['status'], 'skip')

    def test_default_optional_skip_keeps_successful_python_inventory(self):
        with self.python_tree() as root:
            executed = []
            def command(project, name, args, timeout=300, **kwargs):
                executed.append(name)
                return CheckResult(name, 'pass', 'actual success', command=args)
            with patch.object(verification_module, '_command_check', side_effect=command):
                checks = _python(root, 'pr')
            self.assertEqual(executed, ['pilot-unittest', 'python-unittest', 'coverage', 'factory-unit', 'factory-postgres-exit'])
            self.assertEqual([item.name for item in checks], ['ruff', 'bandit', 'pilot-unittest', 'python-unittest', 'coverage', 'factory-unit', 'factory-postgres-exit'])
            self.assertTrue(all(item.status == 'pass' or (item.name == 'bandit' and item.status == 'skip') for item in checks))

    def test_dispatch_fixture_isolates_and_restores_inherited_sandbox_capability(self):
        with patch.dict(os.environ, {'GETZILLA_VERIFY_CAPABILITY': 'repository-sandbox'}):
            with self.python_tree() as root:
                def command(project, name, args, timeout=300, **kwargs):
                    return CheckResult(name, 'pass', 'actual success', command=args)
                with patch.object(verification_module, '_command_check', side_effect=command):
                    checks = {item.name: item for item in _python(root, 'pr')}
                self.assertEqual(checks['factory-postgres-exit'].status, 'pass')
                self.assertIsNotNone(checks['factory-postgres-exit'].command)
            self.assertEqual(os.environ.get('GETZILLA_VERIFY_CAPABILITY'), 'repository-sandbox')

    def test_missing_or_altered_factory_report_blocks_postgres_dispatch(self):
        for mutation in ('missing', 'altered'):
            def corrupt(report):
                if mutation == 'missing':
                    report.unlink()
                else:
                    document = json.loads(report.read_text(encoding='utf-8'))
                    document['executed'] = []
                    report.write_text(json.dumps(document), encoding='utf-8')

            with self.subTest(mutation=mutation), self.python_tree(factory_report_mutator=corrupt) as root:
                executed = []

                def command(project, name, args, timeout=300, **kwargs):
                    executed.append(name)
                    return CheckResult(name, 'pass', 'dispatch fixture', command=args)

                with patch.object(verification_module, '_command_check', side_effect=command):
                    checks = {item.name: item for item in _python(root, 'pr')}
                self.assertEqual(checks['factory-unit'].status, 'fail')
                self.assertNotIn('factory-postgres-exit', executed)
                self.assertEqual(checks['factory-postgres-exit'].status, 'skip')
                self.assertEqual(checks['factory-postgres-exit'].details[0]['blocked_by'], 'factory-unit')
                self.assertEqual(checks['factory-postgres-exit'].details[0]['execution'], 'not_executed')

    def test_early_refusal_still_detects_mutation_and_refuses_receipt(self):
        with self.routed_tree() as (root, route):
            def refusal(project, files):
                (project / 'changed.txt').write_text('changed')
                return CheckResult('secret-scan', 'fail', 'actual refusal')
            with patch.object(verification_module, '_secret_scan', side_effect=refusal):
                report = verify(root, 'pr')
            self.assertEqual(_check(report, 'source-stability')['status'], 'fail')
            self.assertEqual(report['evidence_status'], 'not_recorded')
            self.assertFalse((root / '.getzilla/runtime/receipts' / route['route_id'] / 'verification.json').exists())

    def test_optional_configuration_disappearing_still_reaches_source_finalization(self):
        with self.routed_tree() as (root, route):
            config = root / 'semgrep.yaml'
            config.write_text('# configured\n')
            def disappear(project):
                config.unlink()
                return None
            with patch.object(verification_module, '_semgrep', side_effect=disappear):
                report = verify(root, 'fast', record=False)
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(_check(report, 'source-stability')['status'], 'fail')
            self.assertEqual(report['terminal_state'], 'completed')

    def test_keep_going_retains_primary_failure_and_executes_repository_diagnostics(self):
        with self.routed_tree() as (root, route), \
             patch.object(verification_module, '_secret_scan', return_value=CheckResult('secret-scan', 'fail', 'primary failure')):
            report = verify(root, 'release', keep_going=True)
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(_check(report, 'contract-structure')['status'], 'pass')
            self.assertEqual(_check(report, 'sql-safety')['status'], 'pass')
            self.assertEqual(_check(report, 'source-stability')['status'], 'pass')

    def test_node_and_composer_refusals_stop_later_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'package.json').write_text(json.dumps({'scripts': {'lint': 'lint', 'test': 'test', 'build': 'build'}}))
            (root / 'composer.json').write_text('{}')
            (root / 'package-lock.json').write_text('{}')  # pr refuses a Node project without a lockfile first
            (root / 'vendor/bin').mkdir(parents=True)
            (root / 'vendor/bin/phpunit').write_text('fixture')
            for invoke in (lambda: _node(root, 'pr'), lambda: verification_module._composer(root, 'pr')):
                executed = []
                def command(project, name, args, timeout=300, **kwargs):
                    executed.append(name)
                    return CheckResult(name, 'fail', 'specific failure', command=args)
                with patch.object(verification_module, 'command_exists', return_value=True), \
                     patch.object(verification_module, '_command_check', side_effect=command):
                    checks = invoke()
                self.assertEqual(len(executed), 1)
                self.assertEqual(checks[0].status, 'fail')
                self.assertTrue(all(item.status == 'skip' and item.command is None for item in checks[1:]))

    @contextlib.contextmanager
    def python_tree(self, *, factory_report_mutator=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for rel in ('tests', 'pilot/tests', 'factory/tests'):
                (root / rel).mkdir(parents=True)
            for rel in ('tests/test_ok.py', 'pilot/tests/test_ok.py', 'factory/tests/test_contracts.py',
                        'factory/tests/run_disposable_exit.py', 'factory/pyproject.toml'):
                (root / rel).write_text('# dispatch fixture\n')
            for rel in ('factory/__init__.py', 'factory/tests/__init__.py'):
                (root / rel).write_text('')
            (root / 'factory/tests/test_contracts.py').write_text(_PASSING_UNITTEST)
            factory_unit = verification_module._factory_unit
            actual_command = verification_module._command_check

            def bound_factory_unit(project):
                dispatch_command = verification_module._command_check

                def command(project, name, args, timeout=300, **kwargs):
                    selected = dispatch_command(project, name, args, timeout, **kwargs)
                    # Dispatch tests stub command outcomes. A successful Factory
                    # child must still produce its real source-bound report.
                    if selected.status != 'pass':
                        return selected
                    result = actual_command(project, name, args, timeout, **kwargs)
                    if factory_report_mutator is not None:
                        factory_report_mutator(Path(args[args.index('--report') + 1]))
                    return result

                with patch.object(verification_module, '_command_check', side_effect=command):
                    return factory_unit(project)

            with patch.object(verification_module, '_ruff', return_value=CheckResult('ruff', 'pass', 'ok')), \
                 patch.object(verification_module, '_bandit', return_value=CheckResult('bandit', 'skip', 'no non-test python paths')), \
                 patch.object(verification_module, 'core_worker_selection', return_value=WorkerSelection(None, 'consumer')), \
                 patch.object(verification_module, 'run_core_tests', return_value=None), \
                 patch.object(verification_module, '_factory_unit', side_effect=bound_factory_unit), \
                 patch.object(verification_module, 'command_exists', side_effect=lambda name: name == 'coverage'), \
                 patch.dict(os.environ, {}, clear=False):
                # The fake dispatcher models a local runner, not the outer CI sandbox.
                os.environ.pop('GETZILLA_VERIFY_CAPABILITY', None)
                yield root

    def test_python_refusal_prevents_later_subprocess_dispatch(self):
        for failed in ('ruff', 'bandit', 'pilot-unittest', 'python-unittest', 'factory-unit'):
            with self.subTest(failed=failed), self.python_tree() as root:
                executed = []
                def command(project, name, args, timeout=300, **kwargs):
                    executed.append(name)
                    return CheckResult(name, 'fail' if name == failed else 'pass', 'actual result',
                                       command=args, stdout='retained output')
                with patch.object(verification_module, '_command_check', side_effect=command), \
                     patch.object(verification_module, '_ruff', return_value=CheckResult('ruff', 'fail' if failed == 'ruff' else 'pass', 'actual result')), \
                     patch.object(verification_module, '_bandit', return_value=CheckResult('bandit', 'fail' if failed == 'bandit' else 'pass', 'actual result')):
                    checks = {item.name: item for item in _python(root, 'pr')}
                order = ['ruff', 'bandit', 'pilot-unittest', 'python-unittest', 'factory-unit', 'factory-postgres-exit']
                for name in order[order.index(failed) + 1:]:
                    self.assertNotIn(name, executed)
                    self.assertEqual(checks[name].status, 'skip')
                    self.assertIsNone(checks[name].command)
                    self.assertEqual(checks[name].stdout, '')
                    self.assertEqual(checks[name].details[0]['blocked_by'], failed)
                    self.assertEqual(checks[name].details[0]['execution'], 'not_executed')

    def test_optional_skips_keep_success_inventory_and_keep_going_collects_failures(self):
        with self.python_tree() as root:
            executed = []
            def command(project, name, args, timeout=300, **kwargs):
                executed.append(name)
                return CheckResult(name, 'fail' if name == 'pilot-unittest' else 'pass', 'actual', command=args)
            with patch.object(verification_module, '_command_check', side_effect=command):
                checks = _python(root, 'release', keep_going=True)
            self.assertEqual(executed, ['pilot-unittest', 'python-unittest', 'coverage', 'factory-unit', 'factory-postgres-exit'])
            self.assertEqual([item.name for item in checks], ['ruff', 'bandit', 'pilot-unittest', 'python-unittest', 'coverage', 'factory-unit', 'factory-postgres-exit'])

    def test_focused_failure_blocks_factory_without_forging_discovery(self):
        for failed in ('pilot-unittest', 'python-focused-unittest'):
            with self.subTest(failed=failed), self.python_tree() as root:
                scope = {'eligible': True, 'focused_tests': ['tests.test_ok'],
                         'skipped_checks': ['python-unittest', 'coverage', 'factory-postgres-exit']}
                executed = []
                def command(project, name, args, timeout=300, **kwargs):
                    executed.append(name)
                    return CheckResult(name, 'fail' if name == failed else 'pass', 'actual focused failure', command=args)
                with patch.object(verification_module, '_command_check', side_effect=command):
                    checks = {item.name: item for item in _python(root, 'pr', scope)}
                self.assertEqual(executed, ['pilot-unittest'] if failed == 'pilot-unittest' else ['pilot-unittest', 'python-focused-unittest'])
                self.assertEqual(checks['python-focused-unittest'].status, 'skip' if failed == 'pilot-unittest' else 'fail')
                self.assertEqual(checks['factory-unit'].details[0]['blocked_by'], failed)

    def test_repository_refusal_finalizes_fail_receipt_and_stability(self):
        with self.routed_tree() as (root, route):
            with patch.object(verification_module, '_secret_scan', return_value=CheckResult('secret-scan', 'fail', 'primary failure', stdout='actual output')), \
                 patch.object(verification_module, '_contracts', side_effect=AssertionError('later contracts dispatched')), \
                 patch.object(verification_module, '_ruff', side_effect=AssertionError('later Python dispatched')):
                report = verify(root, 'pr')
            checks = {item['name']: item for item in report['checks']}
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(report['terminal_state'], 'completed')
            self.assertEqual(checks['secret-scan']['stdout'], 'actual output')
            self.assertEqual(checks['source-stability']['status'], 'pass')
            self.assertEqual(checks['quality-gate']['status'], 'fail')
            self.assertEqual(checks['contract-structure']['details'][0]['blocked_by'], 'secret-scan')
            self.assertEqual(report['evidence_status'], 'recorded')
            receipt = root / '.getzilla/runtime/receipts' / route['route_id'] / 'verification.json'
            self.assertEqual(json.loads(receipt.read_text())['status'], 'fail')

    def test_required_refusal_prevents_optional_tool_execution(self):
        from getzilla import verification_tools
        with self.routed_tree() as (root, route):
            (root / verification_tools.CONFIG).write_text(json.dumps({'schema_version': 1, 'checks': [
                {'id': 'optional', 'tool': 'hypothesis', 'commands': [['must-not-execute']]}]}),
                encoding='utf-8', newline='\n')
            with patch.object(verification_module, '_architecture_preflight_check', return_value=CheckResult('architecture-inputs', 'fail', 'primary failure')), \
                 patch.object(verification_tools, 'run_check', side_effect=AssertionError('optional tool dispatched')):
                report = verify(root, 'pr', record=False)
            optional = _check(report, 'tool:optional')
            self.assertEqual(optional['status'], 'skip')
            self.assertEqual(optional['details'][0]['blocked_by'], 'architecture-inputs')
            self.assertEqual(_check(report, 'source-stability')['status'], 'pass')


class DoctorTests(unittest.TestCase):
    def test_project_doctor_has_no_failures(self) -> None:
        items = run_doctor(ROOT)
        failures = [item for item in items if item.status == 'fail']
        self.assertEqual(failures, [], [(item.name, item.message) for item in failures])

    def test_routing_self_test_allows_project_review_floors_and_names_the_field(self) -> None:
        real = build_route(ROOT, 'Исправить ошибку в обработчике события Битрикс D7 и добавить PHPUnit тест', 'doctor')
        extra = replace(real, review_agents=['code_reviewer', 'test_reviewer'])
        with patch('getzilla.doctor.build_route', return_value=extra):
            item, = [item for item in run_doctor(ROOT) if item.name == 'adaptive-routing']
        self.assertEqual(item.status, 'pass', item.message)
        wrong = replace(real, write_agent='general_implementer')
        with patch('getzilla.doctor.build_route', return_value=wrong):
            item, = [item for item in run_doctor(ROOT) if item.name == 'adaptive-routing']
        self.assertEqual(item.status, 'fail')
        self.assertEqual(item.message, "write_agent: expected 'bitrix_implementer', got 'general_implementer'")

    def test_unmanaged_agent_does_not_break_harness_doctor(self) -> None:
        with project_copy() as root:
            custom = root / '.getzilla/agents/custom-user-agent.toml'
            custom.write_text('this is not adaptive grok managed config', encoding='utf-8')
            items = run_doctor(root)
            failures = [item for item in items if item.status == 'fail']
            self.assertEqual(failures, [], [(item.name, item.message) for item in failures])
            self.assertTrue(any(item.name == 'unmanaged-agents' for item in items))


class WorkflowArtifactsVerificationTests(unittest.TestCase):
    def test_historical_change_without_manifest_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            change = root / "engineering/changes/change"
            change.mkdir(parents=True)
            result, metadata = _workflow_artifacts_check(
                root, {"route_id": "r"}, {"change_id": "change", "path": "engineering/changes/change"}, "a" * 64
            )
            self.assertEqual(result.status, "skip")
            self.assertFalse(metadata["configured"])

    def test_opted_in_missing_graph_fails_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflow = root / "engineering/changes/change/workflow"
            workflow.mkdir(parents=True)
            (workflow / "manifest.json").write_text('{"schema_version":1,"sources":[]}', encoding="utf-8")
            before = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
            result, metadata = _workflow_artifacts_check(
                root, {"route_id": "r"}, {"change_id": "change", "path": "engineering/changes/change"}, "a" * 64
            )
            after = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
            self.assertEqual(result.status, "fail")
            self.assertEqual(metadata["status"], "fail")
            self.assertEqual(before, after)

class Low336ScannerOwnershipTests(unittest.TestCase):
    def test_full_and_minimal_copies_own_both_selectors_and_restore_outer_values(self):
        ambient = {'GETZILLA_OSV_DB': '/public-fixture-ambient', 'GETZILLA_OSV_ONLINE': '1'}
        for minimal in (False, True):
            with self.subTest(minimal=minimal), patch.dict(os.environ, ambient):
                with full_project_copy(minimal_runtime=minimal) as root:
                    for key in ambient:
                        self.assertNotIn(key, os.environ)
                    runtime = root / '.getzilla/getzilla/verification.py'
                    rules = root / '.getzilla/sast/rules'
                    self.assertEqual(runtime.is_file(), not minimal)
                    self.assertEqual(rules.is_dir(), not minimal)
                    if not minimal:
                        self.assertEqual(runtime.read_bytes(), (ROOT / '.getzilla/getzilla/verification.py').read_bytes())
                    os.environ.update({key: 'owned-inner-value' for key in ambient})
                self.assertEqual({key: os.environ.get(key) for key in ambient}, ambient)

    def test_nested_normal_and_exceptional_exits_restore_the_immediate_environment(self):
        from tests._support import _scanner_environment

        keys = ('GETZILLA_OSV_DB', 'GETZILLA_OSV_ONLINE')
        for present in (False, True):
            for outer_minimal in (False, True):
                for inner_minimal in (False, True):
                    with self.subTest(present=present, outer=outer_minimal, inner=inner_minimal):
                        with patch.dict(os.environ):
                            for key in keys:
                                os.environ.pop(key, None)
                            original = {key: 'owned-outer-value' for key in keys} if present else {}
                            os.environ.update(original)
                            with self.assertRaisesRegex(RuntimeError, 'owned exceptional exit'):
                                with _scanner_environment(outer_minimal):
                                    self.assertTrue(all(key not in os.environ for key in keys))
                                    inner_values = {key: 'owned-middle-value' for key in keys}
                                    os.environ.update(inner_values)
                                    with self.assertRaisesRegex(RuntimeError, 'owned inner exit'):
                                        with _scanner_environment(inner_minimal):
                                            self.assertTrue(all(key not in os.environ for key in keys))
                                            os.environ.update({key: 'owned-deep-value' for key in keys})
                                            raise RuntimeError('owned inner exit')
                                    self.assertEqual({key: os.environ.get(key) for key in keys}, inner_values)
                                    with _scanner_environment(inner_minimal):
                                        self.assertTrue(all(key not in os.environ for key in keys))
                                        os.environ.update({key: 'owned-normal-inner' for key in keys})
                                    self.assertEqual({key: os.environ.get(key) for key in keys}, inner_values)
                                    raise RuntimeError('owned exceptional exit')
                            self.assertEqual({key: os.environ[key] for key in keys if key in os.environ}, original)

    def test_default_scan_cannot_borrow_ambient_but_inner_owned_sources_work(self):
        import zipfile
        from getzilla import known_vulns, security_acquisition, security_osv_query
        from tests.test_known_vulns import _mirror

        for minimal in (False, True):
            with self.subTest(minimal=minimal), tempfile.TemporaryDirectory() as directory:
                ambient_mirror = Path(directory) / 'ambient'
                (ambient_mirror / 'PyPI').mkdir(parents=True)
                with zipfile.ZipFile(ambient_mirror / 'PyPI/all.zip', 'w'):
                    pass
                ambient = {'GETZILLA_OSV_DB': str(ambient_mirror), 'GETZILLA_OSV_ONLINE': '1'}
                with patch.dict(os.environ, ambient):
                    with full_project_copy(git=True, minimal_runtime=minimal, source_only_runtime=True) as root:
                        (root / 'requirements.txt').write_text('owned-fixture==1.0\n', encoding='utf-8')
                        with patch.object(known_vulns, 'query_offline', wraps=known_vulns.query_offline) as offline, \
                                patch.object(known_vulns, 'query_online', wraps=known_vulns.query_online) as online:
                            def forbidden_fetch(_url, _body):
                                self.fail('default synthetic scan attempted online access')

                            report = known_vulns.scan(root, fetch=forbidden_fetch)
                            self.assertEqual((report['status'], report['dependencies']), ('skip', 1))
                            offline.assert_not_called()
                            online.assert_not_called()
                            owned_mirror = Path(directory) / 'owned-mirror'
                            record = {'id': 'OWNED-2026-1', 'aliases': [], 'affected': [{
                                'package': {'ecosystem': 'PyPI', 'name': 'owned-fixture'}, 'versions': ['1.0']}]}
                            _mirror(owned_mirror, 'PyPI', [record])
                            os.environ['GETZILLA_OSV_DB'] = str(owned_mirror)
                            report = known_vulns.scan(root, fetch=forbidden_fetch)
                            self.assertEqual(report['status'], 'fail')
                            self.assertEqual([item['id'] for item in report['findings']], ['OWNED-2026-1'])
                            offline.assert_called_once()
                            self.assertEqual(offline.call_args.args[1], owned_mirror)
                            online.assert_not_called()
                            os.environ['GETZILLA_OSV_ONLINE'] = '1'
                            requests = []

                            def transport(method, url, body, deadline, maximum):
                                requests.append(json.loads(body))
                                response = json.dumps({'results': [{}]}).encode()
                                return security_osv_query.QueryResponse(method, url, body, response, 200, url)

                            refreshed = security_acquisition.refresh_query(root, owned_mirror, transport=transport)
                            self.assertEqual(refreshed['status'], 'pass', refreshed)
                            self.assertEqual(known_vulns.scan(root, fetch=forbidden_fetch)['status'], 'pass')
                            online.assert_not_called()
                            self.assertEqual(len(requests), 1)
                            self.assertEqual(requests[0]['queries'][0]['package']['name'], 'owned-fixture')
                    self.assertEqual({key: os.environ.get(key) for key in ambient}, ambient)


if __name__ == '__main__':
    unittest.main()
