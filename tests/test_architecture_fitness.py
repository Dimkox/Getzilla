"""PYTEST_DONT_REWRITE: this module uses unittest assertions exclusively."""
from __future__ import annotations
import ast
import copy
import hashlib
import importlib
import json
import os
import posixpath
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

from tests.test_architecture_model import _json_schema, _rules, _system

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".getzilla"))


def _fitness_module():
    try:
        return importlib.import_module("getzilla.architecture_fitness")
    except ModuleNotFoundError as exc:
        if exc.name != "getzilla.architecture_fitness":
            raise
        return None


FIT = _fitness_module()
DIFF = importlib.import_module("getzilla.architecture_diff")
ARCHITECTURE = importlib.import_module("getzilla.architecture")
QUEUE_PROVENANCE = importlib.import_module("getzilla.queue_provenance")


class QueueSrcRootConsistencyTests(unittest.TestCase):
    """NEW source-map controls; every read belongs to the closed fixture."""

    consumer = b'from . import helper as bundle\ndef evaluate():\n    return bundle.digest({})\n'
    helper = b'def digest(value):\n    return value\n'

    def observe(self, *, folder='owned/src/pkg', ownership=None, extra=None,
                consumer=None, helper=None, missing=False, initializer=True):
        temporary = tempfile.TemporaryDirectory(prefix='closed-queue-src-fixture-')
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        path = folder + '/consumer.py'
        sources = {path: self.consumer if consumer is None else consumer,
                   folder + '/helper.py': None if missing else self.helper if helper is None else helper}
        if initializer:
            sources[folder + '/__init__.py'] = b''
        sources.update(extra or {})
        snapshot = SimpleNamespace(system={'nodes': [{'repository_paths':
            list(sources) if ownership is None else ownership}]})
        roots = FIT._queue_source_roots(snapshot)
        diff = SimpleNamespace(base_sha='owned-base', head_sha='owned-head', head_kind='commit',
                               artifacts=(SimpleNamespace(path=path, status='added'),))

        def read(observed_root, observed_diff, names, side='head'):
            self.assertEqual(observed_root, root)
            self.assertIs(observed_diff, diff)
            self.assertEqual(side, 'head')
            self.assertTrue(all(not Path(name).is_absolute() and '..' not in Path(name).parts for name in names))
            return {name: sources.get(name) for name in names}

        def paths(observed_root, observed_diff, prefixes):
            self.assertEqual(observed_root, root)
            self.assertIs(observed_diff, diff)
            self.assertEqual(prefixes, roots)
            return tuple(sorted(sources))

        with patch.object(FIT, '_repository_paths', side_effect=paths), \
             patch.object(FIT, 'git_tree_paths', side_effect=AssertionError('unexpected base read')), \
             patch.object(FIT, 'read_diff_files', side_effect=read), \
             patch.object(FIT, 'read_diff_file', side_effect=lambda r, d, name, side='head': read(r, d, [name], side)[name]):
            cache = FIT._queue_module_inventory(root, diff, 'head', roots)
            package = FIT._module_package(path, roots, cache.paths)
            source = sources[path]
            result = FIT._queue_signals(root, diff, ast.parse(source), 'head', cache, package, roots,
                source_path=path, source=source, complete_module=True)
        return roots, cache, package, result

    def test_declared_python_files_resolve_nonqueue_src_whole_module(self):
        roots, cache, package, result = self.observe()
        self.assertEqual(result.state, 'not_queue', result)
        self.assertIn('owned/src', roots)
        self.assertIn('pkg.helper', cache.source_modules)
        self.assertEqual(package, 'pkg')
        self.assertEqual(result.state, 'not_queue', result)
        self.assertEqual(result.signals, ())

    def test_nested_package_ownership_uses_unique_src_root(self):
        roots, cache, package, result = self.observe(folder='product/lib/src/acme/nested',
            ownership=['product/lib/src/acme/nested'])
        self.assertIn('product/lib/src', roots)
        self.assertIn('acme.nested.helper', cache.source_modules)
        self.assertEqual(package, 'acme.nested')
        self.assertEqual(result.state, 'not_queue', result)

    def test_namespace_src_files_have_canonical_module_names(self):
        roots, cache, package, result = self.observe(initializer=False)
        self.assertIn('owned/src', roots)
        self.assertIn('pkg.helper', cache.source_modules)
        self.assertEqual(package, 'pkg')
        self.assertEqual(result.state, 'not_queue', result)

    def test_existing_package_and_nonpackage_src_layouts_keep_resolution(self):
        for folder, ownership, extra, expected, initializer in (
            ('owned/src/pkg', ['owned/src/pkg'], {}, 'pkg', True),
            ('ordinary/pkg', ['ordinary/pkg'], {'ordinary/pkg/__init__.py': b''}, 'pkg', True),
            ('area/src', None, {}, 'area.src', False),
            ('area/src/pkg/src/inner', None, {}, 'area.src.pkg.src.inner', False),
            ('area/src/pkg/src/inner', ['area/src/pkg/src/inner'], {}, 'inner', True),
        ):
            with self.subTest(folder=folder):
                roots, _, package, result = self.observe(folder=folder, ownership=ownership, extra=extra, initializer=initializer)
                self.assertEqual(package, expected)
                self.assertEqual(result.state, 'not_queue', result)
                if ownership is None and folder in ('area/src', 'area/src/pkg/src/inner'):
                    self.assertNotIn('area/src', roots)

    def test_real_direct_queue_signals_survive_nonqueue_module_resolution(self):
        source = (b'import celery\napp = celery.Celery("owned")\n' + self.consumer)
        _, _, _, result = self.observe(consumer=source)
        self.assertEqual(result.state, 'resolved', result)
        self.assertTrue(result.signals)

    def test_missing_source_stays_unproved(self):
        _, _, _, result = self.observe(missing=True)
        self.assertEqual(result.state, 'unsupported', result)
        self.assertTrue(result.signals)

    def test_two_roots_and_shadowed_module_are_not_arbitrarily_selected(self):
        for extra in ({'second/src/pkg/helper.py': self.helper}, {'pkg/helper.py': self.helper}):
            with self.subTest(extra=list(extra)):
                _, cache, _, result = self.observe(extra=extra)
                self.assertEqual(result.state, 'unsupported', result)
                self.assertIn('pkg.helper', cache.values)
                self.assertEqual(cache.values['pkg.helper'].reason, 'ambiguous_local_queue_adapter')

    def test_unknown_or_nonconcrete_paths_do_not_introduce_src_roots(self):
        paths = ['area/*/src/pkg/helper.py', 'area/../src/pkg/helper.py',
                 'area/src/pkg/*.py', 'area/src/not-a-package/helper.py', 'area/src/pkg/helper.md']
        snapshot = SimpleNamespace(system={'nodes': [{'repository_paths': paths}]})
        self.assertEqual(FIT._queue_source_roots(snapshot), ('',))

    def test_unknown_queue_callback_is_still_refused(self):
        source = b'from .helper import make\nopaque(make)\n'
        helper = b'from celery import Celery\ndef make():\n    return Celery("owned")\n'
        with self.assertRaises(FIT._UnsupportedQueueCallbackError):
            self.observe(consumer=source, helper=helper)

    def test_new_root_does_not_waive_source_byte_budget(self):
        with patch.object(FIT, 'MAX_QUEUE_ANALYSIS_BYTES', 4), self.assertRaises(ARCHITECTURE.ArchitectureError) as caught:
            self.observe()
        self.assertEqual(caught.exception.code, 'limit')


class GitArchitectureRepo:
    def __init__(self, testcase: unittest.TestCase) -> None:
        self._temp = tempfile.TemporaryDirectory()
        testcase.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "architecture@example.test")
        self.git("config", "user.name", "Architecture Test")
        (self.root / "schemas").mkdir()
        for name in ("architecture-system.schema.json", "architecture-rules.schema.json"):
            (self.root / "schemas" / name).write_bytes((ROOT / "schemas" / name).read_bytes())

    def git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args], cwd=self.root, text=True, encoding="utf-8"
        ).strip()

    def write_json(self, relative: str, value: dict) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

    def write_text(self, relative: str, value: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")

    def write_bytes(self, relative: str, value: bytes) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)

    def model(self, system: dict, rules: dict) -> None:
        self.write_json("architecture/system.yaml", system)
        self.write_json("architecture/rules.yaml", rules)
        self.write_json("architecture/adoption.json", {
            "architecture_id": system["architecture_id"],
            "schema_version": 1,
            "state": "adopted",
        })

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")


class CommittedMetadataWorktreeTests(unittest.TestCase):
    def setUp(self):
        ArchitectureAdmissionPrerequisiteTests.setUp(self)

    def pair(self, mutation=None):
        return ArchitectureAdmissionPrerequisiteTests._pair(self, mutation, with_repo=True)

    def observe(self, repo, committed):
        diff = DIFF.diff_architecture(repo.root, base_sha=committed.base_sha, worktree=True)
        result = FIT._change_separation(ARCHITECTURE.load_architecture(repo.root), diff, root=repo.root)
        return result, diff

    def test_clean_worktree_proves_the_exact_commit_without_relabelling(self):
        repo, committed = self.pair()
        result, diff = self.observe(repo, committed)
        self.assertEqual(result.status, 'pass', result.findings)
        self.assertEqual(diff.head_kind, 'worktree')
        self.assertIsNone(diff.head_sha)
        self.assertEqual(diff.changed_paths, committed.changed_paths)
        self.assertIn('architecture/system.yaml', FIT._trust_ci_metadata_paths(diff, repo.root))

    def test_dirty_staged_untracked_and_cancelled_index_changes_refuse(self):
        for kind in ('dirty', 'staged', 'untracked', 'cancelled_index'):
            with self.subTest(kind=kind):
                repo, committed = self.pair()
                path = 'trust-ci/src/adaptive_trust_ci/component.py'
                if kind == 'untracked':
                    repo.write_text('untracked.py', 'VALUE = 9\n')
                else:
                    repo.write_text(path, 'VALUE = 9\n')
                    if kind != 'dirty':
                        repo.git('add', path)
                    if kind == 'cancelled_index':
                        repo.write_text(path, 'VALUE = 1\n')
                result, _ = self.observe(repo, committed)
                self.assertEqual(result.status, 'fail', result.findings)

    def test_stale_captured_source_or_model_cannot_use_a_new_clean_head(self):
        for kind in ('source', 'model'):
            with self.subTest(kind=kind):
                repo, committed = self.pair()
                diff = DIFF.diff_architecture(repo.root, base_sha=committed.base_sha, worktree=True)
                if kind == 'source':
                    repo.write_text('trust-ci/src/adaptive_trust_ci/component.py', 'VALUE = 7\n')
                else:
                    system = json.loads((repo.root / 'architecture/system.yaml').read_text())
                    system['nodes'][-1]['owner'] = 'changed observation'
                    repo.write_json('architecture/system.yaml', system)
                repo.commit('new clean head after captured observation')
                self.assertEqual(FIT._trust_ci_metadata_paths(diff, repo.root), ())

    def test_head_change_during_proof_refuses(self):
        repo, committed = self.pair()
        diff = DIFF.diff_architecture(repo.root, base_sha=committed.base_sha, worktree=True)
        original = DIFF._head_commit
        calls = []
        def swapped(root, **kwargs):
            calls.append(None)
            if len(calls) == 2:
                repo.git('reset', '--hard', committed.base_sha)
            return original(root, **kwargs)
        with patch.object(DIFF, '_head_commit', side_effect=swapped):
            self.assertEqual(FIT._trust_ci_metadata_paths(diff, repo.root), ())
        self.assertGreaterEqual(len(calls), 2)

    def test_missing_sources_and_both_committed_view_sides_stay_required(self):
        for mutation in ('missing_source', 'forged_view', 'forged_base_view', 'missing_view'):
            with self.subTest(mutation=mutation):
                repo, committed = self.pair(mutation)
                if mutation == 'missing_view':
                    (repo.root / 'architecture/generated/container.mmd').unlink()
                    repo.commit('missing committed view')
                result, _ = self.observe(repo, committed)
                self.assertEqual(result.status, 'fail', result.findings)

    def test_missing_or_forged_state_and_complete_artifacts_refuse(self):
        repo, committed = self.pair()
        diff = DIFF.diff_architecture(repo.root, base_sha=committed.base_sha, worktree=True)
        artifact = replace(diff.artifacts[0], head_digest='f' * 64)
        for changed in (replace(diff, _base_state=None), replace(diff, _head_state=None),
                        replace(diff, artifacts=(artifact, *diff.artifacts[1:])),
                        replace(diff, changes=()), replace(diff, head_adoption_digest='f' * 64),
                        replace(diff, head_architecture_digest='f' * 64),
                        replace(diff, repository_inventory_digest='f' * 64),
                        replace(diff, _head_state=replace(diff._head_state, adoption_digest='f' * 64))):
            with self.subTest(digest=changed.digest):
                self.assertEqual(FIT._trust_ci_metadata_paths(changed, repo.root), ())
        self.assertEqual(FIT._trust_ci_metadata_paths(diff), ())

    def test_real_core_and_trustci_implementation_is_still_mixed(self):
        repo, committed = self.pair('core_code')
        result, _ = self.observe(repo, committed)
        self.assertEqual(result.status, 'fail', result.findings)
        self.assertTrue(any('mixed' in item for item in result.findings))


class ArchitectureAdmissionPrerequisiteTests(unittest.TestCase):
    PARSER = '''import http.client
import io
def parse():
    class Socket:
        def makefile(self, mode):
            return io.BytesIO(b"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n")
    response = http.client.HTTPResponse(Socket())
    response.begin()
    return response.read()
'''

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='architecture-admission-', dir=ROOT / '.getzilla/runtime')
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name) / 'home'
        home.mkdir(mode=0o700)
        environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': str(home),
            'TMPDIR': temporary.name, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_TERMINAL_PROMPT': '0'}
        self.environment = patch.dict(os.environ, environment, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        temporary_root = patch.object(tempfile, 'tempdir', temporary.name)
        temporary_root.start()
        self.addCleanup(temporary_root.stop)

    def _pair(self, mutation=None, *, with_repo=False):
        diagrams = importlib.import_module('getzilla.architecture_diagrams')
        system, rules = _system(), _rules()
        system['trust_domains'].extend([
            {'id': 'TD-CONTROL', 'kind': 'trust_ci_control', 'owner': 'engineering'},
            {'id': 'TD-REMOTE', 'kind': 'external_platform', 'owner': 'provider'}])
        system['secret_classes'] = [{'id': 'SECRET-GITHUB-APP', 'classification': 'trust_material'}]
        system['nodes'].append({'id': 'NODE-GITHUB', 'type': 'external_system', 'owner': 'GitHub',
            'trust_domain': 'TD-REMOTE', 'data_classification': 'DATA-INTERNAL', 'secrets': [],
            'runtime': {'kind': 'external_managed', 'lifecycle': 'long_running', 'network': 'external_managed', 'evidence': 'source_described'},
            'repository_paths': [], 'public_contracts': []})
        rules['change_separation_policies'] = [{'id': 'FIT-SEPARATION', 'implementation_prefixes': ['architecture', '.getzilla'],
            'trust_ci_prefixes': ['trust-ci'], 'severity': 'error'}]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        def views():
            rendered = diagrams.render_diagrams(ARCHITECTURE.load_architecture(repo.root))
            for name, text in rendered.items():
                repo.write_text('architecture/generated/' + name + '.mmd', text)
        views()
        if mutation == 'forged_base_view':
            repo.write_text('architecture/generated/context.mmd', 'not the base model\n')
        if mutation == 'existing_source':
            repo.write_text('trust-ci/src/adaptive_trust_ci/component.py', 'VALUE = 0\n')
        base = repo.commit('closed component metadata base')
        component = copy.deepcopy(system['nodes'][0])
        component.update(id='NODE-COMPONENT', repository_paths=['trust-ci/src/adaptive_trust_ci/component.py'])
        observer = copy.deepcopy(component)
        observer.update(id='NODE-OBSERVER', trust_domain='TD-CONTROL', secrets=['SECRET-GITHUB-APP'],
            repository_paths=['trust-ci/src/adaptive_trust_ci/observer.py'])
        observer['runtime']['network'] = 'declared_egress'
        system['nodes'].extend([component, observer])
        for identity, source, target, protocol in (
            ('EDGE-COMPONENT-CORE', 'NODE-COMPONENT', 'NODE-A', 'python'),
            ('EDGE-COMPONENT-OBSERVER', 'NODE-COMPONENT', 'NODE-OBSERVER', 'python'),
            ('EDGE-OBSERVER-GITHUB', 'NODE-OBSERVER', 'NODE-GITHUB', 'https')):
            edge = copy.deepcopy(system['edges'][0])
            edge.update(id=identity, **{'from': source, 'to': target}, protocol=protocol)
            edge['failure_behavior']['timeout_ms'] = 20000
            if protocol == 'https':
                edge.update(type='data_flow', authentication='github_app', network_policy='allowlisted_egress')
            system['edges'].append(edge)
        if mutation == 'old_owner':
            system['nodes'][0]['owner'] = 'changed'
        if mutation == 'overlap':
            component['repository_paths'] = ['trust-ci/src/adaptive_trust_ci']
        if mutation == 'effectful_edge':
            system['edges'][-1]['type'] = 'publication'
        if mutation == 'long_running':
            observer['runtime']['lifecycle'] = 'long_running'
        if mutation == 'local_secret':
            component['secrets'] = ['SECRET-GITHUB-APP']
        if mutation == 'extra_definition':
            system['signals'].append({'id': 'SIG-NEW', 'description': 'new capability'})
        if mutation == 'local_only':
            system['nodes'].remove(observer)
            system['edges'] = [e for e in system['edges'] if e['id'] not in {'EDGE-COMPONENT-OBSERVER', 'EDGE-OBSERVER-GITHUB'}]
        repo.model(system, rules)
        repo.write_text('trust-ci/src/adaptive_trust_ci/component.py', 'VALUE = 1\n')
        if mutation != 'missing_source':
            repo.write_text('trust-ci/src/adaptive_trust_ci/observer.py', 'VALUE = 2\n')
        views()
        if mutation == 'forged_view':
            repo.write_text('architecture/generated/container.mmd', 'not the head model\n')
        if mutation == 'extra_view':
            repo.write_text('architecture/generated/unregistered.mmd', 'extra\n')
        if mutation == 'core_code':
            repo.write_text('.getzilla/getzilla/changed.py', 'VALUE = 3\n')
        head = repo.commit('source-bound component addition')
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        if with_repo:
            return repo, diff
        return FIT._change_separation(ARCHITECTURE.load_architecture(repo.root), diff, root=repo.root), diff

    def test_exact_new_component_and_both_generated_snapshots_qualify(self):
        result, _ = self._pair()
        self.assertEqual(result.status, 'pass', result.findings)

    def test_local_only_component_checks_unchanged_derived_views(self):
        result, diff = self._pair('local_only')
        self.assertEqual(result.status, 'pass', result.findings)
        self.assertNotIn('architecture/generated/context.mmd', diff.changed_paths)
        self.assertNotIn('architecture/generated/data-flow.mmd', diff.changed_paths)

    def test_component_metadata_negatives_preserve_separation(self):
        for mutation in ('old_owner', 'overlap', 'effectful_edge', 'long_running', 'local_secret',
                         'extra_definition', 'existing_source', 'forged_view', 'forged_base_view', 'extra_view', 'core_code'):
            with self.subTest(mutation=mutation):
                result, _ = self._pair(mutation)
                self.assertEqual(result.status, 'fail', result.findings)

    def test_missing_source_or_paired_state_never_qualifies(self):
        missing, _ = self._pair('missing_source')
        self.assertEqual(missing.status, 'fail', missing.findings)
        _, diff = self._pair()
        self.assertEqual(FIT._trust_ci_metadata_paths(replace(diff, _base_state=None)), ())
        self.assertEqual(FIT._trust_ci_metadata_paths(replace(diff, _head_state=None)), ())
        self.assertEqual(FIT._trust_ci_metadata_paths(replace(diff, head_kind='worktree')), ())

    def _network(self, source):
        tree = ast.parse(source)
        system, rules = _system(), _rules()
        system['nodes'][0]['repository_paths'] = ['src/owned.py']
        rules['network_policies'] = [{'id': 'FIT-NETWORK', 'node_types': ['local_component'],
            'allowed_protocols': ['https'], 'require_declared_edge': True, 'severity': 'error'}]
        snapshot = ARCHITECTURE.ArchitectureSnapshot(system, rules, {}, {}, '', '')
        diff = SimpleNamespace(artifacts=(SimpleNamespace(path='src/owned.py', status='added'),))
        python = SimpleNamespace(root=ROOT, tree=lambda path: tree)
        with patch.object(FIT, '_project_import_roots', return_value=set()), patch.object(FIT, 'read_diff_file', return_value=None):
            return FIT._network_clients(snapshot, diff, python), FIT._network_families(tree, set()), FIT._new_network_client(ROOT, snapshot, diff, python)

    def test_literal_response_parser_is_not_a_network_client_or_trigger(self):
        result, families, trigger = self._network(self.PARSER)
        self.assertEqual(result.status, 'not_applicable', result.findings)
        self.assertEqual(families, set())
        self.assertFalse(trigger)

    def test_instrumentation_requires_closed_calls_bindings_and_literal_targets(self):
        base = self.PARSER.replace('import io', 'import io\nfrom unittest import mock')
        call = '    response = http.client.HTTPResponse(Socket())'
        def patched(expression):
            return base.replace(call, '    with mock.patch(' + expression + ', replacement):\n    ' + call)
        safe = patched('"adaptive_trust_ci.github_observer.bounded_json"')
        safe += '\nclock = mock.Mock(side_effect=[0, 1])\nclass Case(unittest.TestCase):\n    pass\n'
        safe = 'import unittest\nfrom adaptive_trust_ci.github_observer import ObservationError\n' + safe
        result, families, trigger = self._network(safe)
        self.assertEqual(result.status, 'not_applicable', result.findings)
        self.assertEqual(families, set())
        self.assertFalse(trigger)
        bad = [patched('"http." + "client.HTTPResponse"'),
               patched('f"{module_name}.HTTPResponse"'), patched('unknown_target'),
               base.replace(call, '    escaped = mock.patch\n    with escaped(unknown_target, replacement):\n    ' + call),
               base + '\nmock.patch = replacement\n']
        for source in bad:
            with self.subTest(source_sha256=hashlib.sha256(source.encode()).hexdigest()):
                result, families, trigger = self._network(source)
                self.assertEqual(result.status, 'fail', result.findings)
                self.assertTrue(families)
                self.assertTrue(trigger)

    def test_imported_byte_supplier_alias_remains_protected_from_patching(self):
        base = self.PARSER.replace('import io', 'from io import BytesIO as Buffer\nimport owned\nfrom unittest import mock')
        base = base.replace('io.BytesIO(', 'Buffer(')
        call = '    response = http.client.HTTPResponse(Socket())'
        def patched(target):
            return base.replace(call, '    with mock.patch("' + target + '", replacement):\n    ' + call)
        for source in (base, patched('owned.unrelated')):
            result, families, trigger = self._network(source)
            self.assertEqual(result.status, 'not_applicable', result.findings)
            self.assertEqual(families, set())
            self.assertFalse(trigger)
        result, families, trigger = self._network(patched('owned.Buffer'))
        for consumer, actual, expected in (('network_clients', result.status, 'fail'),
                ('network_families', bool(families), True), ('new_network_client', trigger, True)):
            with self.subTest(consumer=consumer):
                self.assertEqual(actual, expected)

    def test_unproved_response_sources_aliases_and_connections_remain_network(self):
        class_scope_alias = '''import io
http = unknown
class Scope:
    import http.client as http
    def parse(self):
        class Socket:
            def makefile(self, mode):
                return io.BytesIO(b"owned")
        return http.HTTPResponse(Socket())
'''
        default_scope = self.PARSER.replace('def parse():', 'Socket = unknown\ndef parse(value=http.client.HTTPResponse(Socket())):').replace(
            '    response = http.client.HTTPResponse(Socket())\n    response.begin()\n    return response.read()', '    return value')
        patched_namespace = self.PARSER.replace('import io', 'import io\nfrom unittest import mock').replace(
            '    response = http.client.HTTPResponse(Socket())',
            '    with mock.patch("http.client.HTTPResponse", unknown):\n        response = http.client.HTTPResponse(Socket())')
        variants = [self.PARSER.replace('Socket())', 'unknown_socket)'),
            self.PARSER.replace('return io.BytesIO(', 'return factory('),
            self.PARSER + '\nhttp.client.HTTPSConnection("example.test")\n',
            self.PARSER + '\nhttp.client = replacement\n',
            self.PARSER + '\nleaked = http.client\n',
            self.PARSER + '\nleaked_buffer = io.BytesIO\n',
            self.PARSER.replace('class Socket:', 'class Socket(External):'),
            self.PARSER.replace('class Socket:', '@decorator\n    class Socket:'),
            self.PARSER.replace('response = http.client', 'Socket.makefile = replacement\n    response = http.client'),
            self.PARSER.replace('return io.BytesIO(', 'SIDE_EFFECT()\n            return io.BytesIO('), class_scope_alias, default_scope, patched_namespace]
        for source in variants:
            with self.subTest(source_sha256=hashlib.sha256(source.encode()).hexdigest()):
                result, families, trigger = self._network(source)
                self.assertEqual(result.status, 'fail', result.findings)
                self.assertTrue(families)
                self.assertTrue(trigger)


class ArchitectureFitnessTests(unittest.TestCase):
    maxDiff = None

    def test_secret_flow_classes_select_only_matching_policy(self):
        system = _system()
        system['secret_classes'] = [
            {'id': 'SECRET-A', 'classification': 'trust_material'},
            {'id': 'SECRET-B', 'classification': 'trust_material'},
        ]
        rules = _rules()
        rules['secret_flow_policies'] = [
            {'id': 'RULE-A', 'secret_classes': ['SECRET-A'],
             'allowed_trust_domains': ['TD-LOCAL'], 'severity': 'error'},
            {'id': 'RULE-B', 'secret_classes': ['SECRET-B'],
             'allowed_trust_domains': [], 'severity': 'error'},
        ]
        system['edges'][0]['type'] = 'secret_flow'
        system['edges'][0]['secret_classes'] = ['SECRET-A']
        snapshot = ARCHITECTURE.ArchitectureSnapshot(system, rules, {}, {}, '', '')
        with patch.object(FIT, '_model_changed', return_value=True):
            result = FIT._secret_flows(snapshot, None)
        self.assertEqual(result.status, 'pass')
        self.assertFalse(any('RULE-B' in item for item in result.findings))
        system['edges'][0]['secret_classes'] = ['SECRET-A', 'SECRET-B']
        with patch.object(FIT, '_model_changed', return_value=True):
            mixed = FIT._secret_flows(snapshot, None)
        self.assertEqual(mixed.status, 'fail')
        self.assertTrue(any('RULE-B' in item for item in mixed.findings))
        system['edges'][0]['secret_classes'] = ['SECRET-UNKNOWN']
        with patch.object(FIT, '_model_changed', return_value=True):
            unknown = FIT._secret_flows(snapshot, None)
        self.assertEqual(unknown.status, 'fail')
        del system['edges'][0]['secret_classes']
        with patch.object(FIT, '_model_changed', return_value=True):
            legacy = FIT._secret_flows(snapshot, None)
        self.assertTrue(any('RULE-B' in item for item in legacy.findings))

    def test_classified_flow_requires_every_matching_policy_and_coverage(self):
        system = _system()
        system['secret_classes'] = [{'id': 'SECRET-A', 'classification': 'trust_material'},
                                    {'id': 'SECRET-B', 'classification': 'trust_material'}]
        system['edges'][0].update(type='secret_flow', secret_classes=['SECRET-A'])
        rules = _rules()
        rules['secret_flow_policies'] = [
            {'id': 'RULE-ALLOW', 'secret_classes': ['SECRET-A'],
             'allowed_trust_domains': ['TD-LOCAL'], 'severity': 'error'},
            {'id': 'RULE-DENY', 'secret_classes': ['SECRET-A'],
             'allowed_trust_domains': [], 'severity': 'error'},
        ]
        snapshot = ARCHITECTURE.ArchitectureSnapshot(system, rules, {}, {}, '', '')
        with patch.object(FIT, '_model_changed', return_value=True):
            self.assertEqual(FIT._secret_flows(snapshot, None).status, 'fail')
        system['edges'][0]['secret_classes'] = ['SECRET-B']
        with patch.object(FIT, '_model_changed', return_value=False):
            self.assertEqual(FIT._secret_flows(snapshot, None).status, 'fail')
        rules['secret_flow_policies'] = []
        self.assertEqual(FIT._secret_flows(snapshot, None).status, 'fail')

    def test_classified_flow_does_not_hide_secret_held_by_node(self):
        system = _system()
        system['secret_classes'] = [{'id': 'SECRET-A', 'classification': 'trust_material'},
                                    {'id': 'SECRET-B', 'classification': 'trust_material'}]
        system['edges'][0].update(type='secret_flow', secret_classes=['SECRET-A'])
        system['nodes'][0]['secrets'] = ['SECRET-B']
        rules = _rules()
        rules['secret_flow_policies'] = [
            {'id': 'RULE-A', 'secret_classes': ['SECRET-A'],
             'allowed_trust_domains': ['TD-LOCAL'], 'severity': 'error'},
            {'id': 'RULE-B', 'secret_classes': ['SECRET-B'],
             'allowed_trust_domains': [], 'severity': 'error'},
        ]
        snapshot = ARCHITECTURE.ArchitectureSnapshot(system, rules, {}, {}, '', '')
        with patch.object(FIT, '_model_changed', return_value=True):
            result = FIT._secret_flows(snapshot, None)
        self.assertEqual(result.status, 'fail')
        self.assertTrue(any('RULE-B' in item and 'NODE-A' in item for item in result.findings))

    def test_secret_flow_class_validation_rejects_unknown_and_wrong_edge(self):
        system = _system()
        system['edges'][0]['type'] = 'secret_flow'
        system['edges'][0]['secret_classes'] = ['SECRET-UNKNOWN']
        with self.assertRaises(ARCHITECTURE.ArchitectureError):
            ARCHITECTURE._validate_system_semantics(system)
        system['secret_classes'] = [{'id': 'SECRET-TEST', 'classification': 'trust_material'}]
        system['edges'][0]['secret_classes'] = ['SECRET-TEST']
        system['edges'][0]['type'] = 'control'
        with self.assertRaises(ARCHITECTURE.ArchitectureError):
            ARCHITECTURE._validate_system_semantics(system)

    def test_secret_flow_schema_requires_nonempty_unique_classes(self):
        schema = json.loads((ROOT / 'schemas/architecture-system.schema.json').read_text())
        system = _system()
        system['edges'][0]['type'] = 'secret_flow'
        for invalid in ([], ['SECRET-A', 'SECRET-A'], 'SECRET-A', None):
            with self.subTest(invalid=invalid):
                system['edges'][0]['secret_classes'] = invalid
                with self.assertRaises(ARCHITECTURE.ArchitectureError):
                    ARCHITECTURE._validate_against_schema(system, schema, label='system')

    def test_classified_secret_flow_load_and_fitness_integration(self):
        system = _system()
        system['trust_domains'].append({'id': 'TD-OTHER', 'kind': 'trust_ci_control', 'owner': 'security'})
        system['secret_classes'] = [{'id': 'SECRET-A', 'classification': 'trust_material'},
                                    {'id': 'SECRET-B', 'classification': 'trust_material'}]
        rules = _rules()
        rules['secret_flow_policies'] = [
            {'id': 'FIT-A', 'secret_classes': ['SECRET-A'],
             'allowed_trust_domains': ['TD-LOCAL'], 'severity': 'error'},
            {'id': 'FIT-B', 'secret_classes': ['SECRET-B'],
             'allowed_trust_domains': ['TD-OTHER'], 'severity': 'error'},
        ]
        repo, base = self._repo(system=system, rules=rules)
        system['edges'][0].update(type='secret_flow', secret_classes=['SECRET-A'])
        repo.model(system, rules)
        head = repo.commit('classify secret edge')
        result = self._results(self._evaluate(repo, base, head))['secret_flow']
        self.assertEqual(result.status, 'pass')
        system['edges'][0]['secret_classes'] = ['SECRET-A', 'SECRET-B']
        repo.model(system, rules)
        denied = repo.commit('add forbidden class')
        result = self._results(self._evaluate(repo, head, denied))['secret_flow']
        self.assertEqual(result.status, 'fail')
        self.assertTrue(any('FIT-B' in item for item in result.findings))

    def setUp(self) -> None:
        if FIT is None:
            self.fail("getzilla.architecture_fitness is not implemented")

    def _repo(self, *, system: dict | None = None, rules: dict | None = None):
        repo = GitArchitectureRepo(self)
        repo.model(system or _system(), rules or _rules())
        base = repo.commit("base")
        return repo, base

    def _bootstrap_repo(self) -> tuple[GitArchitectureRepo, str, str]:
        repo = GitArchitectureRepo(self)
        repo.write_text("README.md", "before architecture adoption\n")
        frozen_base = repo.commit("frozen pre-adoption base")
        repo.model(_system(), _rules())
        head = repo.commit("adopt architecture")
        return repo, frozen_base, head

    def _evaluate(self, repo: GitArchitectureRepo, base: str, head: str, pre_risk="green"):
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        snapshot = FIT.load_architecture(repo.root)
        return FIT.evaluate_fitness(
            repo.root,
            snapshot,
            diff,
            diff.changed_paths,
            pre_risk=pre_risk,
        )

    @staticmethod
    def _results(report):
        return {result.category: result for result in report.results}

    def _repository_code_budgets(self, *identities: str) -> list[dict]:
        configured = {
            rule["id"]: rule
            for rule in ARCHITECTURE.load_architecture(ROOT).rules["code_budgets"]
        }
        missing = sorted(set(identities) - set(configured))
        self.assertEqual(missing, [], "approved repository code budgets are not configured")
        return [copy.deepcopy(configured[identity]) for identity in identities]

    def test_adoption_bootstrap_uses_only_the_frozen_base(self) -> None:
        repo, frozen_base, head = self._bootstrap_repo()
        with patch.object(DIFF, "ADOPTION_BASE_SHA", frozen_base):
            diff = FIT.diff_architecture(repo.root, base_sha=frozen_base, head_sha=head)
            self.assertTrue(diff.baseline_introduced)
            self.assertEqual(diff.base_sha, frozen_base)
            self.assertEqual(diff.head_sha, head)
            self.assertIn(("node", "NODE-A", "added"), {
                (change.kind, change.id, change.change) for change in diff.changes
            })

        repo = GitArchitectureRepo(self)
        repo.write_text("README.md", "before architecture\n")
        absent = repo.commit("absent")
        repo.model(_system(), _rules())
        adopted = repo.commit("adopt")
        with self.assertRaisesRegex(FIT.ArchitectureError, "adoption|missing"):
            FIT.diff_architecture(repo.root, base_sha=absent, head_sha=adopted)

    def test_exact_and_worktree_diffs_fail_when_adoption_marker_is_removed(self) -> None:
        script = ROOT / "scripts/getzilla_architecture.py"

        def invoke(repo: GitArchitectureRepo, *args: str):
            return subprocess.run(
                [sys.executable, str(script), "--root", str(repo.root), *args],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )

        repo, base = self._repo()
        (repo.root / "architecture/adoption.json").unlink()
        removed = repo.commit("remove adoption marker")
        with self.assertRaisesRegex(FIT.ArchitectureError, "adoption marker"):
            FIT.diff_architecture(repo.root, base_sha=base, head_sha=removed)
        for command in ("diff", "fitness"):
            result = invoke(repo, command, "--base", base, "--head", removed, "--json")
            self.assertNotEqual(result.returncode, 0, (command, result.stdout, result.stderr))
            self.assertIn("adoption marker", result.stdout + result.stderr)

        repo.git("reset", "--hard", base)
        (repo.root / "architecture/adoption.json").unlink()
        with self.assertRaisesRegex(FIT.ArchitectureError, "adoption marker"):
            FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        for command in ("diff", "fitness"):
            result = invoke(repo, command, "--base", base, "--worktree", "--json")
            self.assertNotEqual(result.returncode, 0, (command, result.stdout, result.stderr))
            self.assertIn("adoption marker", result.stdout + result.stderr)

    def test_adoption_marker_state_is_bound_into_exact_diff_evidence(self) -> None:
        repo, base = self._repo()
        repo.write_text("src/app.py", "VALUE = 1\n")
        head = repo.commit("head")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        self.assertEqual(diff.base_adoption_state, "adopted")
        self.assertEqual(diff.head_adoption_state, "adopted")
        self.assertRegex(diff.base_adoption_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(diff.base_adoption_digest, diff.head_adoption_digest)
        evidence = FIT.architecture_evidence(
            repo.root, base_sha=base, head_sha=head, pre_risk="green"
        )
        self.assertEqual(evidence["base_adoption_state"], "adopted")
        self.assertEqual(evidence["head_adoption_state"], "adopted")
        self.assertEqual(evidence["base_adoption_digest"], diff.base_adoption_digest)
        self.assertEqual(evidence["head_adoption_digest"], diff.head_adoption_digest)

    def test_invalid_adoption_marker_fails_exact_and_worktree_state(self) -> None:
        repo, base = self._repo()
        repo.write_text(
            "architecture/adoption.json",
            '{"architecture_id":"ARCH-TEST","schema_version":1,"state":"adopted"}\n',
        )
        invalid = repo.commit("noncanonical marker")
        with self.assertRaisesRegex(FIT.ArchitectureError, "canonical"):
            FIT.diff_architecture(repo.root, base_sha=base, head_sha=invalid)
        repo.git("reset", "--hard", base)
        repo.write_text("architecture/adoption.json", "{}\n")
        with self.assertRaisesRegex(FIT.ArchitectureError, "marker fields"):
            FIT.diff_architecture(repo.root, base_sha=base, worktree=True)

    def test_merge_and_shallow_exact_marker_deletions_fail_closed(self) -> None:
        repo, adopted = self._repo()
        repo.git("checkout", "-qb", "side")
        repo.write_text("side.txt", "side\n")
        repo.commit("side")
        repo.git("checkout", "-q", "main")
        (repo.root / "architecture/adoption.json").unlink()
        repo.commit("remove marker")
        repo.git("merge", "--no-edit", "side")
        merge_head = repo.git("rev-parse", "HEAD")
        with self.assertRaisesRegex(FIT.ArchitectureError, "adoption marker"):
            FIT.diff_architecture(repo.root, base_sha=adopted, head_sha=merge_head)

        with tempfile.TemporaryDirectory() as directory:
            clone = Path(directory) / "shallow"
            subprocess.run(
                ["git", "clone", "-q", "--depth=1", f"file://{repo.root}", str(clone)],
                check=True,
            )
            subprocess.run(
                ["git", "fetch", "-q", "--depth=1", "origin", f"{adopted}:refs/architecture/adopted"],
                cwd=clone,
                check=True,
            )
            with self.assertRaisesRegex(FIT.ArchitectureError, "adoption marker"):
                FIT.diff_architecture(clone, base_sha=adopted, head_sha=merge_head)

    def test_exact_commits_are_required_and_route_base_is_never_inferred(self) -> None:
        repo, base = self._repo()
        repo.write_text("src/app.py", "VALUE = 1\n")
        head = repo.commit("head")
        for label, bad_base, bad_head in (
            ("symbolic base", "HEAD~1", head),
            ("abbreviated base", base[:12], head),
            ("symbolic head", base, "HEAD"),
            ("missing", "0" * 40, head),
        ):
            with self.subTest(label=label), self.assertRaises(FIT.ArchitectureError):
                FIT.diff_architecture(repo.root, base_sha=bad_base, head_sha=bad_head)

    def test_exact_git_objects_ignore_replacement_refs(self) -> None:
        system = _system()
        repo, base = self._repo(system=system)
        original = copy.deepcopy(system)
        original["nodes"][0]["owner"] = "original-owner"
        repo.model(original, _rules())
        head = repo.commit("original head")

        replacement = copy.deepcopy(original)
        replacement["nodes"][0]["owner"] = "replacement-owner"
        repo.model(replacement, _rules())
        repo.write_text("src/evil.py", "VALUE = 'replacement'\n")
        repo.git("add", "-A")
        tree = repo.git("write-tree")
        replacement_commit = subprocess.check_output(
            ["git", "commit-tree", tree, "-p", base],
            cwd=repo.root,
            input="replacement\n",
            text=True,
            encoding="utf-8",
        ).strip()
        repo.git("replace", head, replacement_commit)

        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        analyzed = {node["id"]: node for node in diff._head_state.snapshot.system["nodes"]}
        self.assertEqual(diff.head_sha, head)
        self.assertEqual(analyzed["NODE-A"]["owner"], "original-owner")
        self.assertNotIn("src/evil.py", diff.changed_paths)

    @unittest.skipUnless(os.name == "posix", 'newline and tab are filename characters only on POSIX')
    def test_git_changed_paths_are_nul_safe_and_deterministic(self) -> None:
        repo, base = self._repo()
        repo.write_text("odd\nname.py", "VALUE = 1\n")
        repo.write_text("tab\tname.py", "VALUE = 2\n")
        head = repo.commit("odd paths")
        first = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        second = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        self.assertEqual(first.changed_paths, ("odd\nname.py", "tab\tname.py"))
        self.assertEqual(first.digest, second.digest)

    @unittest.skipUnless(os.name == "posix", 'newline and tab are filename characters only on POSIX')
    def test_worktree_diff_binds_untracked_content_and_line_counts(self) -> None:
        repo, base = self._repo()
        repo.write_text("odd\nworktree.py", "VALUE = 1\n")
        first = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        artifact = next(item for item in first.artifacts if item.path == "odd\nworktree.py")
        self.assertEqual(first.head_kind, "worktree")
        self.assertIsNone(first.head_sha)
        self.assertEqual(artifact.status, "added")
        self.assertEqual(artifact.added_lines, 1)
        repo.write_text("odd\nworktree.py", "VALUE = 2\nOTHER = 3\n")
        second = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        self.assertNotEqual(first.repository_inventory_digest, second.repository_inventory_digest)

    def test_semantic_diff_records_are_sorted_typed_and_digest_bound(self) -> None:
        system = _system()
        repo, base = self._repo(system=system)
        changed = copy.deepcopy(system)
        changed["nodes"][0]["owner"] = "platform"
        changed["nodes"][0]["runtime"]["lifecycle"] = "long_running"
        changed["edges"].append(
            {
                **copy.deepcopy(changed["edges"][0]),
                "id": "EDGE-B-A",
                "from": "NODE-B",
                "to": "NODE-A",
            }
        )
        repo.model(changed, _rules())
        head = repo.commit("semantic changes")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        self.assertEqual(
            [(item.kind, item.id, item.change) for item in diff.changes],
            [
                ("edge", "EDGE-B-A", "added"),
                ("node", "NODE-A", "changed"),
                ("runtime", "NODE-A", "changed"),
            ],
        )
        self.assertRegex(diff.digest, r"^[0-9a-f]{64}$")

    def test_semantic_diff_covers_trust_signal_top_level_and_contract_metadata(self) -> None:
        system = _system()
        system["contracts"] = [{
            "id": "CONTRACT-TEST",
            "kind": "json_schema",
            "path": "engineering/contracts/test.json",
            "version": "1",
            "role": "consumer",
            "compatibility": "consumer_accepts_old",
        }]
        system["nodes"][0]["public_contracts"] = ["CONTRACT-TEST"]
        rules = _rules()
        rules["contract_policies"] = [{
            "id": "FIT-CONTRACT",
            "contract_kinds": ["json_schema"],
            "compatibility": "consumer_accepts_old",
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/test.json", _json_schema({"id": {"type": "string"}}))
        base = repo.commit("semantic base")

        changed = copy.deepcopy(system)
        changed["architecture_id"] = "ARCH-TEST-V2"
        changed["trust_domains"][0]["owner"] = "security"
        changed["signals"][0]["description"] = "changed observable meaning"
        changed["contracts"][0].update(
            version="2", role="bidirectional", compatibility="exact"
        )
        changed_rules = copy.deepcopy(rules)
        changed_rules["architecture_id"] = "ARCH-TEST-V2"
        repo.model(changed, changed_rules)
        head = repo.commit("all authority metadata")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        changes = {(item.kind, item.id, item.change) for item in diff.changes}
        self.assertTrue(
            {
                ("contract", "CONTRACT-TEST", "changed"),
                ("signal", "SIG-EDGE-FAILURE", "changed"),
                ("trust_domain", "TD-LOCAL", "changed"),
                ("system", "ARCHITECTURE", "changed"),
                ("rules", "ARCHITECTURE", "changed"),
            }
            <= changes
        )
        report = self._evaluate(repo, base, head)
        contract_result = self._results(report)["contract_compatibility"]
        self.assertNotEqual(contract_result.status, "not_applicable")
        self.assertEqual(report.exemption_state, "revoked")
        self.assertIn("architecture", report.required_scopes)

    def test_all_mandatory_categories_emit_typed_applicability(self) -> None:
        repo, base = self._repo()
        repo.write_text("README.md", "head\n")
        head = repo.commit("head")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        report = FIT.evaluate_fitness(
            repo.root,
            diff._head_state.snapshot,
            diff,
            diff.changed_paths,
            pre_risk="yellow",
        )
        expected = {
            "background_job",
            "change_separation",
            "code_budget",
            "contract_compatibility",
            "forbidden_edge",
            "governance_promotion",
            "migration_safety",
            "module_boundary",
            "network_client",
            "production_import",
            "secret_flow",
            "tenant_authorization",
            "workspace_trust",
        }
        self.assertEqual({item.category for item in report.results}, expected)
        for result in report.results:
            self.assertIn(result.status, {"pass", "fail", "not_applicable", "unsupported"})
            self.assertTrue(result.applicability.predicate)
            self.assertRegex(result.applicability.inventory_digest, r"^[0-9a-f]{64}$")
            if result.status == "not_applicable":
                self.assertTrue(result.applicability.reason_code)
                self.assertIsInstance(result.applicability.scanned_scope, tuple)
        governance = self._results(report)["governance_promotion"]
        self.assertEqual(governance.status, "not_applicable")
        self.assertEqual(governance.applicability.reason_code, "governance_paths_unchanged")

    def test_model_rule_categories_fail_on_real_semantic_violations(self) -> None:
        cases = []

        rules = _rules()
        rules["forbidden_edges"] = [{
            "id": "FIT-FORBID",
            "from_trust_domains": ["TD-LOCAL"],
            "to_trust_domains": ["TD-LOCAL"],
            "edge_types": ["dependency"],
            "severity": "error",
        }]
        cases.append((
            "forbidden_edge",
            _system(),
            rules,
            lambda system: system["nodes"][0].update(owner="platform"),
        ))

        tenant_rules = _rules()
        tenant_rules["tenant_authorization_policies"] = [{
            "id": "FIT-AUTH",
            "data_classifications": ["DATA-INTERNAL"],
            "require_tenant_filter": False,
            "require_authorization": True,
            "severity": "error",
        }]
        tenant_system = _system()
        tenant_system["data_classifications"][0]["tenant_scoped"] = True
        cases.append((
            "tenant_authorization",
            tenant_system,
            tenant_rules,
            lambda system: system["edges"][0].update(authentication="none"),
        ))

        background_system = _system()
        background_system["nodes"][0]["type"] = "worker"
        background_system["edges"][0]["sync_or_async"] = "asynchronous"
        background_rules = _rules()
        background_rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases.append((
            "background_job",
            background_system,
            background_rules,
            lambda system: system["edges"][0]["failure_behavior"].update(
                max_retries=4,
                idempotency="not_required",
                correlation_id="not_required",
                terminal_action="reject",
            ),
        ))

        secret_system = _system()
        secret_system["secret_classes"] = [
            {"id": "SECRET-TEST", "classification": "trust_material"}
        ]
        secret_rules = _rules()
        secret_rules["secret_flow_policies"] = [{
            "id": "FIT-SECRETS",
            "secret_classes": ["SECRET-TEST"],
            "allowed_trust_domains": ["TD-OTHER"],
            "severity": "error",
        }]
        secret_system["trust_domains"].append(
            {"id": "TD-OTHER", "kind": "trust_ci_control", "owner": "security"}
        )
        cases.append((
            "secret_flow",
            secret_system,
            secret_rules,
            lambda system: system["nodes"][0]["secrets"].append("SECRET-TEST"),
        ))

        workspace_system = copy.deepcopy(secret_system)
        workspace_system["nodes"][1]["type"] = "runner"
        workspace_rules = _rules()
        workspace_rules["workspace_trust_policies"] = [{
            "id": "FIT-WORKSPACE",
            "node_types": ["runner"],
            "forbidden_secret_classes": ["SECRET-TEST"],
            "severity": "error",
        }]
        cases.append((
            "workspace_trust",
            workspace_system,
            workspace_rules,
            lambda system: system["nodes"][1]["secrets"].append("SECRET-TEST"),
        ))

        for category, system, rules, mutate in cases:
            with self.subTest(category=category):
                repo, base = self._repo(system=system, rules=rules)
                changed = copy.deepcopy(system)
                mutate(changed)
                repo.model(changed, rules)
                head = repo.commit(category)
                result = self._results(self._evaluate(repo, base, head))[category]
                self.assertEqual(result.status, "fail")
                self.assertTrue(result.findings)

    def test_tenant_data_governs_every_edge_and_cannot_be_hidden_by_rules(self) -> None:
        cases = (
            ("deployment without auth", "deployment", "none", False, "fail"),
            ("auth and filter uncertainty", "deployment", "none", True, "unsupported"),
            ("missing policy", "deployment", "local_os", None, "unsupported"),
            ("secret flow without filter evidence", "secret_flow", "local_os", True, "unsupported"),
            ("authenticated governed flow", "deployment", "local_os", False, "pass"),
        )
        for label, edge_type, authentication, tenant_filter, expected in cases:
            with self.subTest(label=label):
                system = _system()
                rules = _rules()
                repo, base = self._repo(system=system, rules=rules)
                system["data_classifications"][0].update(
                    classification="restricted",
                    tenant_scoped=True,
                )
                system["edges"][0].update(
                    type=edge_type,
                    authentication=authentication,
                )
                if tenant_filter is not None:
                    rules["tenant_authorization_policies"] = [{
                        "id": "FIT-TENANT",
                        "data_classifications": ["DATA-INTERNAL"],
                        "require_tenant_filter": tenant_filter,
                        "require_authorization": True,
                        "severity": "error",
                    }]
                repo.model(system, rules)
                head = repo.commit(label)
                report = self._evaluate(repo, base, head)
                result = self._results(report)["tenant_authorization"]
                self.assertEqual(result.status, expected)
                self.assertIn("EDGE-A-B", result.applicability.scanned_scope)
                self.assertEqual(report.status, "pass" if expected == "pass" else "fail")
                if label == "auth and filter uncertainty":
                    self.assertIn("unauthenticated tenant edge", " ".join(result.findings))
                    self.assertIn("tenant-filter edge field", " ".join(result.findings))

        system = _system()
        rules = _rules()
        repo, base = self._repo(system=system, rules=rules)
        system["nodes"][0]["owner"] = "platform"
        repo.model(system, rules)
        head = repo.commit("ordinary architecture edit")
        result = self._results(self._evaluate(repo, base, head))["tenant_authorization"]
        self.assertEqual(result.status, "not_applicable")
        self.assertEqual(result.applicability.reason_code, "no_tenant_scoped_data")

    def test_source_analyzers_reject_boundaries_network_and_production_imports(self) -> None:
        cases = (
            (
                "module_boundary",
                {
                    "path_boundaries": [{
                        "id": "FIT-MODULE",
                        "source_prefixes": ["src"],
                        "forbidden_dependency_prefixes": ["trust-ci"],
                        "severity": "error",
                    }]
                },
                "import adaptive_trust_ci.policy\n",
            ),
            (
                "network_client",
                {
                    "network_policies": [{
                        "id": "FIT-NETWORK",
                        "node_types": ["service"],
                        "allowed_protocols": ["https"],
                        "require_declared_edge": True,
                        "severity": "error",
                    }]
                },
                "import requests\nrequests.get('https://example.test')\n",
            ),
            ("production_import", {}, "from tests import helpers\n"),
        )
        for category, rule_update, source in cases:
            with self.subTest(category=category):
                system = _system()
                system["nodes"][0]["type"] = "service"
                system["nodes"][0]["repository_paths"] = ["src"]
                rules = _rules()
                rules.update(rule_update)
                repo, base = self._repo(system=system, rules=rules)
                repo.write_text("src/app.py", source)
                head = repo.commit(category)
                result = self._results(self._evaluate(repo, base, head))[category]
                self.assertEqual(result.status, "fail")
                self.assertTrue(result.findings)

    def test_boundary_exact_module_exception_never_permits_siblings_or_children(self) -> None:
        for allowed in ([], ["urllib.parse"]):
            with self.subTest(allowed=allowed):
                rules = _rules()
                rules["path_boundaries"] = [{
                    "id": "FIT-MODULE", "source_prefixes": ["src"],
                    "forbidden_dependency_prefixes": ["urllib"], "severity": "error",
                    **({"allowed_dependency_modules": allowed} if allowed else {}),
                }]
                repo, base = self._repo(rules=rules)
                sources = {
                    "exact": "import urllib.parse as parser\n",
                    "symbol": "from urllib.parse import urlsplit\n",
                    "parent": "import urllib\n",
                    "sibling": "import urllib.request as parse\n",
                    "from_sibling": "from urllib import request as parse\n",
                    "mixed": "from urllib import parse, request\n",
                    "star": "from urllib import *\n",
                    "child": "import urllib.parse.child\n",
                    "nested": "def bad():\n    import urllib.request\n",
                }
                for name, source in sources.items():
                    repo.write_text(f"src/{name}.py", source)
                head = repo.commit("exact module boundaries")
                result = self._results(self._evaluate(repo, base, head))["module_boundary"]
                self.assertEqual(result.status, "fail")
                for name in sources:
                    with self.subTest(source=name):
                        found = any(f"src/{name}.py imports" in item for item in result.findings)
                        self.assertEqual(found, not (allowed and name in {"exact", "symbol"}))

    def test_boundary_qualified_relative_and_module_none_imports_are_checked(self) -> None:
        rules = _rules()
        rules["path_boundaries"] = [{
            "id": "FIT-MODULE", "source_prefixes": ["factory/src"],
            "forbidden_dependency_prefixes": ["getzilla_factory.store", "getzilla_factory.service",
                                               "getzilla_factory.landing_live_executors", "trust-ci"],
            "severity": "error",
        }]
        repo, base = self._repo(rules=rules)
        repo.write_text("factory/src/getzilla_factory/__init__.py", "from . import store\n")
        # A package marker above the real src root must not change runtime
        # identity or conceal getzilla_factory.store from the boundary rule.
        repo.write_text("factory/__init__.py", "")
        sources = {
            "absolute": "from getzilla_factory.store import X\n",
            "selected": "from getzilla_factory import service as s\n",
            "relative": "from .store import X\n",
            "module_none": "from . import service as s\n",
            "transport": "from . import landing_live_executors\n",
            "trust": "from adaptive_trust_ci import policy\n",
            "resources/worker": "from ..store import X\n",
            "safe": "from .landing_contracts import X\n",
        }
        for name, source in sources.items():
            repo.write_text(f"factory/src/getzilla_factory/{name}.py", source)
        head = repo.commit("qualified boundaries")
        result = self._results(self._evaluate(repo, base, head))["module_boundary"]
        self.assertEqual(result.status, "fail")
        for name in (*sources, "__init__"):
            with self.subTest(source=name):
                found = any(f"getzilla_factory/{name}.py imports" in item for item in result.findings)
                self.assertEqual(found, name != "safe")

    def test_boundary_src_namespace_packages_keep_runtime_module_identity(self) -> None:
        rules = _rules()
        rules["path_boundaries"] = [{
            "id": "FIT-MODULE", "source_prefixes": ["delivery/src"], "severity": "error",
            "forbidden_dependency_prefixes": ["getzilla_delivery.landing_publication"],
        }]
        repo, base = self._repo(rules=rules)
        # The real delivery package is a namespace package: no __init__.py.
        repo.write_text("delivery/__init__.py", "")
        sources = {
            "worker": "from . import landing_publication\n",
            "resources/worker": "from ..landing_publication import X\n",
            "safe": "from .landing_publication_contracts import X\n",
        }
        for name, source in sources.items():
            repo.write_text(f"delivery/src/getzilla_delivery/{name}.py", source)
        result = self._results(self._evaluate(repo, base, repo.commit("namespace import boundaries")))["module_boundary"]
        self.assertEqual(result.status, "fail")
        for name in sources:
            with self.subTest(path=name):
                self.assertEqual(any(f"getzilla_delivery/{name}.py imports" in item for item in result.findings),
                                 name != "safe")

    def test_boundary_relative_escape_or_missing_package_context_fails_closed(self) -> None:
        for source_path, source, package in (
            ("factory/src/getzilla_factory/worker.py", "from .. import store\n", True),
            ("factory/src/getzilla_factory/resources/worker.py", "from ... import store\n", True),
            ("src/worker.py", "from . import store\n", False),
        ):
            with self.subTest(path=source_path):
                rules = _rules()
                rules["path_boundaries"] = [{
                    "id": "FIT-MODULE", "source_prefixes": ["factory/src", "src"],
                    "forbidden_dependency_prefixes": ["getzilla_factory.store"], "severity": "error",
                }]
                repo, base = self._repo(rules=rules)
                if package:
                    repo.write_text("factory/src/getzilla_factory/__init__.py", "")
                repo.write_text(source_path, source)
                report = self._evaluate(repo, base, repo.commit("relative escape"))
                self.assertEqual(self._results(report)["module_boundary"].status, "unsupported")
                self.assertEqual(report.status, "fail")

    def test_boundary_exception_schema_accepts_only_exact_python_modules(self) -> None:
        for value in (["urllib.*"], ["urllib/parse"], [".urllib.parse"], ["urllib..parse"],
                      ["urllib.parse", "urllib.parse"], ["urllib.parse."]):
            with self.subTest(value=value):
                rules = _rules()
                rules["path_boundaries"] = [{
                    "id": "FIT-MODULE", "source_prefixes": ["src"], "severity": "error",
                    "forbidden_dependency_prefixes": ["urllib"], "allowed_dependency_modules": value,
                }]
                repo, _base = self._repo(rules=rules)
                with self.assertRaises(ARCHITECTURE.ArchitectureError):
                    ARCHITECTURE.load_architecture(repo.root)

    def test_nested_test_sources_are_not_classified_as_production_importers(self) -> None:
        system = _system()
        system["nodes"][0]["repository_paths"] = ["pilot"]
        system["nodes"][1]["repository_paths"] = ["pilot/tests"]
        repo, base = self._repo(system=system)
        repo.write_text("pilot/__init__.py", "")
        repo.write_text(
            "pilot/tests/test_contracts.py",
            "from getzilla.spec import validate_schema\n",
        )
        repo.write_text(
            "pilot/runtime.py",
            "from getzilla.spec import validate_schema\n",
        )
        head = repo.commit("nested pilot tests")

        result = self._results(self._evaluate(repo, base, head))["production_import"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            ("pilot/runtime.py imports governance/test module getzilla.spec",),
        )
        self.assertNotIn("pilot/tests/test_contracts.py", result.applicability.scanned_scope)

    def test_package_relative_whole_module_import_is_not_a_queue_signal(self) -> None:
        """#60: `from . import fsx` in a package directly under a source root is an ordinary import."""
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["pkg/app"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS", "node_types": ["worker"], "max_retries": 3, "require_idempotency": True,
            "require_correlation_id": True, "terminal_actions": ["dead_letter"], "severity": "error",
        }]
        for label, after, flagged in (
            ("ordinary sibling", "from . import fsx\nfsx.write()\n", False),
            ("queue sibling", "from . import celery_jobs\n@celery_jobs.app.task\ndef stage():\n    return None\n", True),
        ):
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("pkg/app/__init__.py", "")
                repo.write_text("pkg/app/fsx.py", "def write():\n    return 1\n")
                repo.write_text("pkg/app/celery_jobs.py", "import celery\napp = celery.Celery('jobs')\n")
                repo.write_text("pkg/app/tool.py", "VALUE = 1\n")
                base = repo.commit("base")
                repo.write_text("pkg/app/tool.py", after)
                head = repo.commit(label)
                report = self._evaluate(repo, base, head)
                status = self._results(report)["background_job"].status
                if flagged:
                    self.assertEqual(status, "unsupported")
                    self.assertIn("new_queue", report.triggers)
                else:
                    self.assertNotEqual(status, "unsupported")
                    self.assertNotIn("new_queue", report.triggers)

    def test_background_fitness_scans_only_changed_product_sources(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        queue_source = "from queue import Queue\njobs = Queue()\n"
        cases = (
            ("tests/queue_fixture.py", False),
            ("factory/tests/queue_fixture.py", False),
            ("engineering/benchmarks/test_job.py", False),
            ("factory/src/jobs.py", True),
            (".getzilla/getzilla/workflow_factory_source.py", True),
        )
        for path, is_product in cases:
            with self.subTest(path=path):
                repo, base = self._repo(system=system, rules=rules)
                repo.write_text(path, queue_source)
                head = repo.commit("add queue source")
                with patch.object(FIT, "_source_span", wraps=FIT._source_span) as source_spans:
                    report = self._evaluate(repo, base, head)
                result = self._results(report)["background_job"]
                expected_status = "unsupported" if is_product else "not_applicable"
                self.assertEqual(result.status, expected_status)
                self.assertEqual(call(path, "head", "read") in source_spans.call_args_list, is_product)
                if is_product:
                    self.assertIn(path, result.applicability.scanned_scope)
                self.assertEqual("new_queue" in report.triggers, is_product)

    def test_source_only_queue_signals_fail_background_fitness(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            ("celery alias", "", "import celery as c\napp = c.Celery('jobs')\n"),
            ("rq from import", "", "from rq import Queue as WorkQueue\njobs = WorkQueue()\n"),
            ("stdlib queue", "", "from queue import Queue\njobs = Queue()\n"),
            ("existing import new call", "import celery as c\n", "import celery as c\napp = c.Celery('jobs')\n"),
            (
                "rq instance enqueue",
                "from rq import Queue\njobs = Queue()\n",
                "from rq import Queue\njobs = Queue()\njobs.enqueue(task)\n",
            ),
            (
                "rq multi-hop enqueue",
                "from rq import Queue\njobs = Queue()\nq1 = jobs\nq2 = q1\n",
                "from rq import Queue\njobs = Queue()\nq1 = jobs\nq2 = q1\nq2.enqueue(task)\n",
            ),
            (
                "rq getattr multi-hop enqueue",
                "from rq import Queue\njobs = Queue()\nop = getattr(jobs, 'enqueue')\nalias = op\n",
                "from rq import Queue\njobs = Queue()\nop = getattr(jobs, 'enqueue')\nalias = op\nalias(task)\n",
            ),
            (
                "celery app decorator",
                "import celery\napp = celery.Celery('jobs')\n",
                "import celery\napp = celery.Celery('jobs')\n@app.task\ndef job():\n    return None\n",
            ),
            (
                "aliased factory assignment",
                "import celery as c\nfactory = c.Celery\napp = factory('jobs')\n",
                "import celery as c\nfactory = c.Celery\napp = factory('jobs')\n@app.task\ndef job():\n    return None\n",
            ),
            (
                "getattr factory",
                "import celery\napp = getattr(celery, 'Celery')('jobs')\n",
                "import celery\napp = getattr(celery, 'Celery')('jobs')\n@app.task\ndef job():\n    return None\n",
            ),
            (
                "getattr project adapter",
                "from project.jobs import app\ntask = getattr(app, 'task')\n",
                "from project.jobs import app\ntask = getattr(app, 'task')\n@task\ndef job():\n    return None\n",
            ),
            (
                "project adapter decorator",
                "from project.jobs import app\n",
                "from project.jobs import app\n@app.task\ndef job():\n    return None\n",
            ),
            (
                "multi-hop project adapter decorator",
                "from project.jobs import app\nd1 = app.task\nd2 = d1\n",
                "from project.jobs import app\nd1 = app.task\nd2 = d1\n@d2\ndef job():\n    return None\n",
            ),
        )
        for label, before, after in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                if "project adapter" in label:
                    repo.write_text(
                        "project/jobs.py",
                        "import celery\napp = celery.Celery('jobs')\n",
                    )
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", after)
                head = repo.commit("queue source")
                report = self._evaluate(repo, base, head)
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)

        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        base = repo.commit("base")
        repo.write_text("src/jobs.py", "VALUE = 1\n")
        head = repo.commit("ordinary source")
        report = self._evaluate(repo, base, head)
        self.assertEqual(
            self._results(report)["background_job"].status,
            "not_applicable",
        )
        self.assertNotIn("new_queue", report.triggers)

        no_policy = _rules()
        repo = GitArchitectureRepo(self)
        repo.model(system, no_policy)
        base = repo.commit("base")
        repo.write_text("src/jobs.py", "from rq import Queue\njobs = Queue()\n")
        head = repo.commit("unconfigured queue")
        report = self._evaluate(repo, base, head)
        self.assertEqual(
            self._results(report)["background_job"].status,
            "unsupported",
        )
        self.assertEqual(report.status, "fail")

    def test_owner_resolution_rejects_equal_specificity_ties(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "service"
        system["nodes"][0]["repository_paths"] = ["src"]
        system["nodes"][1]["repository_paths"] = ["other"]
        repo, _ = self._repo(system=system)
        snapshot = FIT.load_architecture(repo.root)
        snapshot.system["nodes"][1]["repository_paths"] = ["src"]
        with self.assertRaisesRegex(FIT.ArchitectureError, "ambiguous repository owner"):
            FIT._owner_for_path(snapshot, "src/client.py")

    def test_network_fitness_uses_the_unique_most_specific_owner(self) -> None:
        system = _system()
        system["nodes"][0]["repository_paths"] = ["src"]
        system["nodes"][1]["type"] = "service"
        system["nodes"][1]["repository_paths"] = ["src/network"]
        rules = _rules()
        rules["network_policies"] = [{
            "id": "FIT-NETWORK",
            "node_types": ["service"],
            "allowed_protocols": ["https"],
            "require_declared_edge": True,
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        repo.write_text("src/network/client.py", "import requests\nrequests.get('https://example.test')\n")
        head = repo.commit("network client")
        result = self._results(self._evaluate(repo, base, head))["network_client"]
        self.assertEqual(result.status, "fail")
        self.assertTrue(any("NODE-B" in finding for finding in result.findings))

    def test_queue_provenance_covers_wildcards_and_structured_assignments(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            (
                "celery wildcard",
                "from celery import *\n",
                "@shared_task\ndef job():\n    return None\n",
            ),
            (
                "tuple unpack",
                "import celery\napps = (celery.Celery('a'), celery.Celery('b'))\n"
                "app, backup = apps\n",
                "@app.task\ndef job():\n    return None\n",
            ),
            (
                "list unpack rq",
                "from rq import Queue\nqueues = [Queue(), Queue()]\n"
                "jobs, backup = queues\n",
                "jobs.enqueue(task)\n",
            ),
            (
                "subscript derived",
                "import celery\napps = [celery.Celery('a')]\napp = apps[0]\n",
                "@app.task\ndef job():\n    return None\n",
            ),
            (
                "annotated derived",
                "import celery\napp: object = celery.Celery('a')\n",
                "@app.task\ndef job():\n    return None\n",
            ),
            (
                "chained derived",
                "import celery\napp = backup = celery.Celery('a')\n",
                "@app.task\ndef job():\n    return None\n",
            ),
            (
                "starred unpack",
                "import celery\napps = [celery.Celery('a')]\napp, *rest = apps\n",
                "@app.task\ndef job():\n    return None\n",
            ),
        )
        for label, before, addition in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="green")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        before = (
            "class Pipeline:\n"
            "    def task(self, function):\n"
            "        return function\n"
            "pipelines = [Pipeline()]\n"
            "pipeline = pipelines[0]\n"
        )
        repo.write_text("src/jobs.py", before)
        base = repo.commit("ordinary base")
        repo.write_text("src/jobs.py", before + "@pipeline.task\ndef stage():\n    return None\n")
        head = repo.commit("ordinary decorator")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        self.assertEqual(
            self._results(report)["background_job"].status,
            "not_applicable",
        )
        self.assertNotIn("new_queue", report.triggers)

    def test_queue_provenance_is_operation_and_element_specific(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        positives = (
            (
                "wildcard celery decorator alias",
                "from celery import *\ndecorator = shared_task\n",
                "@decorator\ndef job():\n    return None\n",
            ),
            (
                "wildcard celery factory alias",
                "from celery import *\nfactory = Celery\napp = factory('jobs')\n",
                "@app.task\ndef job():\n    return None\n",
            ),
            (
                "wildcard rq factory alias",
                "from rq import *\nfactory = Queue\njobs = factory()\n",
                "jobs.enqueue(task)\n",
            ),
            (
                "ambiguous mixed subscript",
                "import celery\n"
                "class Pipeline:\n    def task(self, fn):\n        return fn\n"
                "values = [celery.Celery('jobs'), Pipeline()]\n"
                "receiver = values[index]\n",
                "@receiver.task\ndef stage():\n    return None\n",
            ),
        )
        for label, before, addition in positives:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

        negatives = (
            (
                "wildcard unrelated receiver",
                "from celery import *\n"
                "class Pipeline:\n    def task(self, fn):\n        return fn\n"
                "pipeline = Pipeline()\n",
                "@pipeline.task\ndef stage():\n    return None\n",
            ),
            (
                "tuple sibling",
                "import celery\n"
                "class Pipeline:\n    def task(self, fn):\n        return fn\n"
                "app, pipeline = (celery.Celery('jobs'), Pipeline())\n",
                "@pipeline.task\ndef stage():\n    return None\n",
            ),
            (
                "list subscript sibling",
                "import celery\n"
                "class Pipeline:\n    def task(self, fn):\n        return fn\n"
                "values = [celery.Celery('jobs'), Pipeline()]\n"
                "pipeline = values[1]\n",
                "@pipeline.task\ndef stage():\n    return None\n",
            ),
            (
                "dict key sibling",
                "import celery\n"
                "class Pipeline:\n    def task(self, fn):\n        return fn\n"
                "values = {'queue': celery.Celery('jobs'), 'pipeline': Pipeline()}\n"
                "pipeline = values['pipeline']\n",
                "@pipeline.task\ndef stage():\n    return None\n",
            ),
        )
        for label, before, addition in negatives:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("ordinary operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_control_flow_and_python_equal_keys_fail_closed(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def task(self, function):\n"
            "        return function\n\n"
        )
        cases = (
            (
                "queue branch first",
                pipeline
                + "import celery\n"
                + "if enabled:\n"
                + "    receiver = celery.Celery('jobs')\n"
                + "else:\n"
                + "    receiver = Pipeline()\n",
            ),
            (
                "queue branch second",
                pipeline
                + "import celery\n"
                + "if enabled:\n"
                + "    receiver = Pipeline()\n"
                + "else:\n"
                + "    receiver = celery.Celery('jobs')\n",
            ),
            (
                "bool key then integer key",
                pipeline
                + "import celery\n"
                + "values = {True: Pipeline(), 1: celery.Celery('jobs')}\n"
                + "receiver = values[True]\n",
            ),
            (
                "integer key then bool key",
                pipeline
                + "import celery\n"
                + "values = {1: Pipeline(), True: celery.Celery('jobs')}\n"
                + "receiver = values[1]\n",
            ),
        )
        addition = "@receiver.task\ndef stage():\n    return None\n"
        for label, before in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_container_mutations_and_signed_selections(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def task(self, function):\n"
            "        return function\n"
            "    def enqueue(self, function):\n"
            "        return function\n\n"
        )
        operations = (
            ("append", "values = []\nvalues.append({queue})\nreceiver = values[0]\n"),
            (
                "extend",
                "values = []\nvalues.extend([Pipeline(), {queue}])\n"
                "receiver = values[1]\n",
            ),
            (
                "subscript assignment",
                "values = [Pipeline()]\nvalues[0] = {queue}\nreceiver = values[0]\n",
            ),
            (
                "list concatenation",
                "values = [Pipeline()] + [{queue}]\nreceiver = values[1]\n",
            ),
            (
                "tuple concatenation",
                "values = (Pipeline(),) + ({queue},)\nreceiver = values[1]\n",
            ),
        )
        frameworks = (
            (
                "celery",
                "import celery\n",
                "celery.Celery('jobs')",
                "@receiver.task\ndef stage():\n    return None\n",
            ),
            (
                "rq",
                "from rq import Queue\n",
                "Queue()",
                "receiver.enqueue(task)\n",
            ),
        )
        for framework, imported, queue_value, addition in frameworks:
            for operation, source in operations:
                with self.subTest(framework=framework, operation=operation):
                    before = pipeline + imported + source.format(queue=queue_value)
                    repo = GitArchitectureRepo(self)
                    repo.model(system, rules)
                    repo.write_text("src/jobs.py", before)
                    base = repo.commit("base")
                    repo.write_text("src/jobs.py", before + addition)
                    head = repo.commit("queue operation")
                    report = self._evaluate(repo, base, head, pre_risk="yellow")
                    result = self._results(report)["background_job"]
                    self.assertEqual(result.status, "unsupported")
                    self.assertEqual(report.status, "fail")
                    self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                    self.assertIn("new_queue", report.triggers)
                    self.assertGreaterEqual(
                        FIT.RISK_ORDER[report.post_risk],
                        FIT.RISK_ORDER[report.pre_risk],
                    )

        controls = (
            (
                "negative list index",
                "from rq import Queue\nvalues = [Queue(), Pipeline()]\n"
                "receiver = values[-1]\n",
            ),
            (
                "negative tuple index",
                "import celery\nvalues = (celery.Celery('jobs'), Pipeline())\n"
                "receiver = values[-1]\n",
            ),
            (
                "negative integer mapping key",
                "from rq import Queue\nvalues = {-1: Pipeline(), 0: Queue()}\n"
                "receiver = values[-1]\n",
            ),
        )
        addition = "@receiver.task\ndef stage():\n    return None\n"
        for label, source in controls:
            with self.subTest(label=label):
                before = pipeline + source
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("ordinary operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_operations_keep_operation_site_and_lexical_provenance(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def task(self, function):\n"
            "        return function\n\n"
        )
        cases = (
            (
                "operation before overwrite",
                pipeline
                + "import celery\n"
                + "receiver = celery.Celery('jobs')\n"
                + "receiver = Pipeline()\n",
                pipeline
                + "import celery\n"
                + "receiver = celery.Celery('jobs')\n"
                + "receiver.delay(task)\n"
                + "receiver = Pipeline()\n",
            ),
            (
                "function local decorator",
                pipeline
                + "import celery\n"
                + "def configure():\n"
                + "    receiver = celery.Celery('jobs')\n"
                + "    def stage():\n"
                + "        return None\n",
                pipeline
                + "import celery\n"
                + "def configure():\n"
                + "    receiver = celery.Celery('jobs')\n"
                + "    @receiver.task\n"
                + "    def stage():\n"
                + "        return None\n",
            ),
            (
                "method local decorator",
                pipeline
                + "import celery\n"
                + "class Configurer:\n"
                + "    def configure(self):\n"
                + "        receiver = celery.Celery('jobs')\n"
                + "        def stage():\n"
                + "            return None\n",
                pipeline
                + "import celery\n"
                + "class Configurer:\n"
                + "    def configure(self):\n"
                + "        receiver = celery.Celery('jobs')\n"
                + "        @receiver.task\n"
                + "        def stage():\n"
                + "            return None\n",
            ),
        )
        for label, before, after in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", after)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_alias_mutations_propagate_without_tainting_unrelated_aliases(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def task(self, function):\n"
            "        return function\n"
            "    def enqueue(self, function):\n"
            "        return function\n\n"
        )
        frameworks = (
            (
                "celery",
                "import celery\n",
                "celery.Celery('jobs')",
                "@receiver.task\ndef stage():\n    return None\n",
            ),
            (
                "rq",
                "from rq import Queue\n",
                "Queue()",
                "receiver.enqueue(task)\n",
            ),
        )
        mutations = (
            (
                "alias append",
                "values = []\nalias = values\nalias.append({queue})\n"
                "receiver = values[0]\n",
            ),
            (
                "alias subscript store",
                "values = [Pipeline()]\nalias = values\nalias[0] = {queue}\n"
                "receiver = values[0]\n",
            ),
            (
                "unsupported alias mutator",
                "values = []\nalias = values\nalias.insert(0, {queue})\n"
                "receiver = values[0]\n",
            ),
        )
        for framework, imported, queue_value, addition in frameworks:
            for mutation, source in mutations:
                with self.subTest(framework=framework, mutation=mutation):
                    before = pipeline + imported + source.format(queue=queue_value)
                    repo = GitArchitectureRepo(self)
                    repo.model(system, rules)
                    repo.write_text("src/jobs.py", before)
                    base = repo.commit("base")
                    repo.write_text("src/jobs.py", before + addition)
                    head = repo.commit("queue operation")
                    report = self._evaluate(repo, base, head, pre_risk="yellow")
                    result = self._results(report)["background_job"]
                    self.assertEqual(result.status, "unsupported")
                    self.assertEqual(report.status, "fail")
                    self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                    self.assertIn("new_queue", report.triggers)
                    self.assertGreaterEqual(
                        FIT.RISK_ORDER[report.post_risk],
                        FIT.RISK_ORDER[report.pre_risk],
                    )

        before = (
            pipeline
            + "from rq import Queue\n"
            + "queue_values = [Queue()]\n"
            + "ordinary_values = [Pipeline()]\n"
            + "alias = ordinary_values\n"
            + "queue_values.insert(0, Queue())\n"
            + "receiver = alias[0]\n"
        )
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_text("src/jobs.py", before)
        base = repo.commit("base")
        repo.write_text(
            "src/jobs.py",
            before + "@receiver.task\ndef stage():\n    return None\n",
        )
        head = repo.commit("ordinary aliased operation")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        result = self._results(report)["background_job"]
        self.assertEqual(result.status, "not_applicable")
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)
        self.assertGreaterEqual(
            FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
        )

    def test_queue_free_names_join_bounded_module_flow(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def delay(self, task):\n"
            "        return task\n\n"
            "import celery\n"
        )
        cases = (
            (
                "function queue rebound after definition before call",
                "receiver = Pipeline()\n"
                "def configure():\n"
                "    return None\n"
                "receiver = celery.Celery('jobs')\n"
                "configure()\n",
                "receiver = Pipeline()\n"
                "def configure():\n"
                "    receiver.delay(task)\n"
                "receiver = celery.Celery('jobs')\n"
                "configure()\n",
            ),
            (
                "function queue rebound before definition and ordinary after call",
                "receiver = celery.Celery('jobs')\n"
                "def configure():\n"
                "    return None\n"
                "configure()\n"
                "receiver = Pipeline()\n",
                "receiver = celery.Celery('jobs')\n"
                "def configure():\n"
                "    receiver.delay(task)\n"
                "configure()\n"
                "receiver = Pipeline()\n",
            ),
            (
                "method queue rebound after definition before call",
                "receiver = Pipeline()\n"
                "class Configurer:\n"
                "    def configure(self):\n"
                "        return None\n"
                "receiver = celery.Celery('jobs')\n"
                "Configurer().configure()\n",
                "receiver = Pipeline()\n"
                "class Configurer:\n"
                "    def configure(self):\n"
                "        receiver.delay(task)\n"
                "receiver = celery.Celery('jobs')\n"
                "Configurer().configure()\n",
            ),
            (
                "method queue rebound before definition and ordinary after call",
                "receiver = celery.Celery('jobs')\n"
                "class Configurer:\n"
                "    def configure(self):\n"
                "        return None\n"
                "Configurer().configure()\n"
                "receiver = Pipeline()\n",
                "receiver = celery.Celery('jobs')\n"
                "class Configurer:\n"
                "    def configure(self):\n"
                "        receiver.delay(task)\n"
                "Configurer().configure()\n"
                "receiver = Pipeline()\n",
            ),
        )
        for label, before_body, after_body in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", pipeline + before_body)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", pipeline + after_body)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_nonlocal_names_resolve_nearest_enclosing_scope(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def delay(self, task):\n"
            "        return task\n"
            "    def enqueue(self, task):\n"
            "        return task\n\n"
        )
        positives = (
            (
                "nested function enclosing binding before definition",
                "import celery\n"
                "receiver = Pipeline()\n"
                "def outer():\n"
                "    receiver = celery.Celery('jobs')\n"
                "    def inner():\n"
                "        nonlocal receiver\n"
                "        {operation}"
                "    inner()\n"
                "outer()\n",
                "receiver.delay(task)\n",
            ),
            (
                "nested function enclosing binding after definition",
                "import celery\n"
                "receiver = Pipeline()\n"
                "def outer():\n"
                "    def inner():\n"
                "        nonlocal receiver\n"
                "        {operation}"
                "    receiver = celery.Celery('jobs')\n"
                "    inner()\n"
                "outer()\n",
                "receiver.delay(task)\n",
            ),
            (
                "method closure enclosing binding before definition",
                "from rq import Queue\n"
                "receiver = Pipeline()\n"
                "class Configurer:\n"
                "    def configure(self):\n"
                "        receiver = Queue()\n"
                "        def inner():\n"
                "            nonlocal receiver\n"
                "            {operation}"
                "        inner()\n"
                "Configurer().configure()\n",
                "receiver.enqueue(task)\n",
            ),
            (
                "method closure enclosing binding after definition",
                "from rq import Queue\n"
                "receiver = Pipeline()\n"
                "class Configurer:\n"
                "    def configure(self):\n"
                "        def inner():\n"
                "            nonlocal receiver\n"
                "            {operation}"
                "        receiver = Queue()\n"
                "        inner()\n"
                "Configurer().configure()\n",
                "receiver.enqueue(task)\n",
            ),
        )
        for label, template, operation in positives:
            with self.subTest(label=label):
                before = pipeline + template.format(operation="return None\n")
                after = pipeline + template.format(operation=operation)
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", after)
                head = repo.commit("nested queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

        controls = (
            (
                "nonlocal ordinary enclosing binding beats queue module",
                "import celery\n"
                "receiver = celery.Celery('jobs')\n"
                "def outer():\n"
                "    receiver = Pipeline()\n"
                "    def inner():\n"
                "        nonlocal receiver\n"
                "        {operation}"
                "    inner()\n"
                "outer()\n",
            ),
            (
                "explicit global ordinary module beats queue enclosing binding",
                "import celery\n"
                "receiver = Pipeline()\n"
                "def outer():\n"
                "    receiver = celery.Celery('jobs')\n"
                "    def inner():\n"
                "        global receiver\n"
                "        {operation}"
                "    inner()\n"
                "outer()\n",
            ),
        )
        for label, template in controls:
            with self.subTest(label=label):
                before = pipeline + template.format(operation="return None\n")
                after = pipeline + template.format(operation="receiver.delay(task)\n")
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", after)
                head = repo.commit("ordinary nested operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_inplace_add_mutates_only_mutable_alias_groups(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        pipeline = (
            "class Pipeline:\n"
            "    def task(self, function):\n"
            "        return function\n"
            "    def enqueue(self, function):\n"
            "        return function\n\n"
        )
        frameworks = (
            (
                "celery",
                "import celery\n",
                "celery.Celery('jobs')",
                "@receiver.task\ndef stage():\n    return None\n",
            ),
            (
                "rq",
                "from rq import Queue\n",
                "Queue()",
                "receiver.enqueue(task)\n",
            ),
        )
        for framework, imported, queue_value, addition in frameworks:
            with self.subTest(framework=framework, mutable="list"):
                before = (
                    pipeline
                    + imported
                    + "values = []\n"
                    + "alias = values\n"
                    + f"alias += [{queue_value}]\n"
                    + "receiver = values[0]\n"
                )
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

            with self.subTest(framework=framework, mutable="tuple rebind"):
                before = (
                    pipeline
                    + imported
                    + "values = (Pipeline(),)\n"
                    + "alias = values\n"
                    + f"alias += ({queue_value},)\n"
                    + "receiver = values[0]\n"
                )
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("ordinary tuple operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

        before = (
            pipeline
            + "from rq import Queue\n"
            + "queue_values = [Queue()]\n"
            + "ordinary_values = []\n"
            + "alias = ordinary_values\n"
            + "alias += [Pipeline()]\n"
            + "receiver = ordinary_values[0]\n"
        )
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_text("src/jobs.py", before)
        base = repo.commit("base")
        repo.write_text(
            "src/jobs.py",
            before + "@receiver.task\ndef stage():\n    return None\n",
        )
        head = repo.commit("unrelated alias operation")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        self.assertEqual(
            self._results(report)["background_job"].status,
            "not_applicable",
        )
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)

    def test_list_append_loops_converge_in_queue_importing_modules(self) -> None:
        # Regression: every loop that appended to a list grew the abstract sequence by one
        # index per iteration, so any module importing a queue library (including stdlib
        # ``queue``) hit "queue loop analysis limit exceeded" and was reported unsupported.
        ordinary = FIT.analyze_queue_tree(ast.parse(
            "import queue\n"
            "def read_all(fd):\n"
            "    chunks = []\n"
            "    while more(fd):\n"
            "        chunks.append(read(fd))\n"
            "    return b''.join(chunks)\n"
            "read_all(0)\n"
        ))
        self.assertEqual(ordinary.signals, ("import:queue",))
        self.assertFalse(ordinary.uncertain)

        # Pre-loop entries re-enter through the zero-iteration path on every join, so the
        # loop state must be compared after widening or it oscillates (spec.py pattern).
        prefilled = FIT.analyze_queue_tree(ast.parse(
            "import queue\nerrors = ['a', 'b']\nfor group in groups:\n"
            "    for item in group:\n        if bad(item):\n"
            "            errors.append(item)\n            continue\n"
            "        errors.append(str(item))\n"
        ))
        self.assertEqual(prefilled.signals, ("import:queue",))
        self.assertFalse(prefilled.uncertain)

        for loop in ("while more():\n", "for row in rows:\n"):
            with self.subTest(loop=loop):
                inside = FIT.analyze_queue_tree(ast.parse(
                    "from rq import Queue\nitems = []\n" + loop
                    + "    items.append(Queue())\nitems[3].enqueue(job)\n"
                ))
                self.assertTrue(
                    inside.uncertain or any(item.startswith("semantic-call:") and "enqueue" in item
                                            for item in inside.signals),
                    inside,
                )

        after = FIT.analyze_queue_tree(ast.parse(
            "from rq import Queue\nitems = []\nwhile more():\n    items.append(make())\n"
            "items.append(Queue())\nitems[5].enqueue(job)\n"
        ))
        self.assertTrue(
            after.uncertain or any(item.startswith("semantic-call:") and "enqueue" in item
                                   for item in after.signals),
            after,
        )

    def test_stdlib_queue_exception_imports_are_not_background_jobs(self):
        cases = (
            'from queue import Empty\n',
            'from queue import Full\nraise Full("public")\n',
            'from queue import Empty, Full\ntry:\n    pass\nexcept (Empty, Full):\n    pass\n',
            'from queue import Empty as Missing\ntry:\n    pass\nexcept Missing:\n    pass\n',
        )
        for source in cases:
            with self.subTest(source=source):
                tree = ast.parse(source)
                before = ast.dump(tree)
                observed = FIT.analyze_queue_tree(tree)
                self.assertEqual(observed.signals, ())
                self.assertEqual(observed.export_paths, frozenset())
                self.assertFalse(observed.uncertain)
                self.assertEqual(ast.dump(tree), before)

    def test_exception_import_projection_keeps_real_and_unknown_queues_governed(self):
        sources = (
            'import queue\njobs = queue.Queue()\n',
            *(f'from queue import {name}\njobs = {name}()\n'
              for name in ('Queue', 'SimpleQueue', 'LifoQueue', 'PriorityQueue')),
            'from queue import Empty, Queue\njobs = Queue()\n',
            'from queue import Unknown\njobs = Unknown()\n',
            'import queue\nqueue.unknown()\n',
            'from queue import *\n',
            'from .queue import Empty\n',
            'from queue import Empty\nopaque(Empty)\n',
            'from queue import Empty\nEmpty.enqueue(job)\n',
            'from queue import Empty, Queue\nEmpty = Queue\nEmpty()\n',
            'from queue import Empty as Missing\nMissing = unknown()\n',
            'from queue import Empty\nEmpty.__call__ = unknown\n',
            'from queue import Empty\nglobals()["Empty"] = unknown\n',
            'from unittest.mock import patch\nfrom queue import Empty\nwith patch("example.Empty", new=unknown):\n    pass\n',
            'import unittest\nfrom queue import Empty\nwith unittest.mock.patch("example.Empty", new=unknown):\n    pass\n',
            'from unittest.mock import patch\nfrom queue import Empty\nmodify = patch\nmodify("example.Empty", new=unknown)\n',
            'from unittest.mock import patch\nfrom queue import Empty\npatch.dict("example.__dict__", {"Empty": unknown})\n',
        )
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(FIT.analyze_queue_tree(ast.parse(source)).signals)
        for name in ('Queue', 'SimpleQueue', 'LifoQueue', 'PriorityQueue'):
            source = f'from queue import Empty, {name}\njobs = {name}()\n'
            with self.subTest(constructor=name):
                self.assertIn(f'call:queue.{name}', FIT.analyze_queue_tree(ast.parse(source)).signals)
        # The repository resolver's existing local-shadow refusal must survive.
        self.assertTrue(FIT.analyze_queue_tree(ast.parse('from queue import Empty\n'),
                                               allow_local_ipc=False).signals)

    def test_exception_only_queue_imports_do_not_trigger_git_fitness(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0]['type'] = 'worker'
        system['nodes'][0]['repository_paths'] = ['src']
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        base = repo.commit('ordinary baseline')
        repo.write_text('src/consumer.py', 'from queue import Empty, Full\ntry:\n    pass\nexcept (Empty, Full):\n    pass\n')
        head = repo.commit('exception-only dependency')
        report = self._evaluate(repo, base, head)
        self.assertEqual(self._results(report)['background_job'].status, 'not_applicable')
        self.assertNotIn('new_queue', report.triggers)
        self.assertEqual(report.status, 'pass')
        repo.write_text('src/consumer.py', 'import queue\n')
        imported = repo.commit('existing module import')
        repo.write_text('src/consumer.py', 'import queue\njobs = queue.SimpleQueue()\n')
        constructed = repo.commit('new actual queue construction')
        report = self._evaluate(repo, imported, constructed)
        self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
        self.assertIn('new_queue', report.triggers)
        repo.write_text('src/consumer.py', 'from queue import Empty\n')
        repo.write_text('src/queue.py', 'class Empty:\n    pass\n')
        shadowed = repo.commit('local queue module is not stdlib')
        report = self._evaluate(repo, base, shadowed)
        self.assertEqual(self._results(report)['background_job'].status, 'unsupported')

    def test_self_module_exception_patch_stays_governed(self):
        prefix = ('import sample as own\nfrom queue import Empty\n'
                  'from unittest.mock import patch\ndef f():\n    raise Empty()\n')
        for member in ('"Empty"', 'unknown_member'):
            with self.subTest(member=member):
                tree = ast.parse(prefix + f'with patch.object(own, {member}, unknown_queue_constructor):\n    f()\n')
                self.assertTrue(QUEUE_PROVENANCE.namespace_is_closed(tree, allow_instrumentation=True))
                self.assertIn('import:queue.Empty', FIT.analyze_queue_tree(tree).signals)
        unrelated = ast.parse(prefix + 'with patch.object(own, "unrelated", None):\n    f()\n')
        self.assertEqual(FIT.analyze_queue_tree(unrelated).signals, ())

    def test_expanded_and_getter_derived_mock_replacements_stay_governed(self):
        prefix = 'from queue import Empty\nfrom unittest.mock import patch\ndef f():\n    raise Empty()\n'
        for statement in (
            'patch.multiple("sample", **{"Empty": unknown})',
            'patch.multiple("sample", **members)',
            'patch.multiple("sample", **{unknown_member: unknown})',
        ):
            with self.subTest(statement=statement):
                self.assertIn('import:queue.Empty', FIT.analyze_queue_tree(ast.parse(prefix + statement + '\n')).signals)
        capabilities = (
            'modify=getattr(mock,"patch")\nmodify("sample.Empty",unknown)\n',
            'modify=getattr(mock,member)\nmodify("sample.Empty",unknown)\n',
            'modify=mock\nopaque(modify)\n',
            'opaque(mock)\n',
        )
        for use in capabilities:
            with self.subTest(use=use):
                source = 'from queue import Empty\nfrom unittest import mock\n' + use
                self.assertIn('import:queue.Empty', FIT.analyze_queue_tree(ast.parse(source)).signals)
        for use in ('m=getattr(unit,"mock")\nmodify=getattr(m,"patch")\nmodify("sample.Empty",unknown)\n',
                    'opaque(unit)\n'):
            with self.subTest(root_namespace=use):
                source = 'from queue import Empty\nimport unittest as unit\n' + use
                self.assertIn('import:queue.Empty', FIT.analyze_queue_tree(ast.parse(source)).signals)
        self.assertEqual(FIT.analyze_queue_tree(ast.parse(prefix + 'patch.multiple("sample", **{"unrelated": None})\n')).signals, ())

    def test_expanded_mock_members_fail_real_git_fitness(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0]['type'] = 'worker'
        system['nodes'][0]['repository_paths'] = ['src']
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        base = repo.commit('ordinary baseline')
        prefix = 'from queue import Empty\nfrom unittest.mock import patch\ndef f():\n    raise Empty()\n'
        for members in ('**{"Empty":unknown}', '**members'):
            with self.subTest(members=members):
                repo.write_text('src/sample.py', prefix + f'with patch.multiple("sample",{members}):\n    f()\n')
                head = repo.commit('unproved expanded replacement')
                report = self._evaluate(repo, base, head)
                self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
                self.assertIn('new_queue', report.triggers)

    def test_unproved_direct_instrumentation_imports_keep_exception_provenance(self):
        for capability in ('_patch_multiple', '_patch_object', 'future_capability', 'Mock'):
            source = ('from queue import Empty\n'
                      f'from unittest.mock import {capability} as modify\n'
                      'def f():\n    raise Empty()\n'
                      'def apply(replacement):\n    modify("sample", Empty=replacement)\n')
            with self.subTest(capability=capability):
                tree = ast.parse(source)
                before = ast.dump(tree)
                self.assertIn('import:queue.Empty', FIT.analyze_queue_tree(tree).signals)
                self.assertEqual(ast.dump(tree), before)
        relative = ast.parse('from queue import Empty\nfrom .unittest.mock import patch\n'
                             'def f():\n    raise Empty()\npatch("sample.Empty", unknown)\n')
        self.assertIn('import:queue.Empty', FIT.analyze_queue_tree(relative).signals)

    def test_unproved_direct_instrumentation_imports_fail_real_git_fitness(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0].update(type='worker', repository_paths=['src'])
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        base = repo.commit('ordinary baseline')
        for capability in ('_patch_multiple', '_patch_object', 'future_capability'):
            with self.subTest(capability=capability):
                repo.write_text('src/sample.py', 'from queue import Empty\n'
                    f'from unittest.mock import {capability} as modify\n'
                    'def f():\n    raise Empty()\n'
                    'def apply(replacement):\n    modify("sample", Empty=replacement)\n')
                report = self._evaluate(repo, base, repo.commit('unproved instrumentation capability'))
                self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
                self.assertIn('new_queue', report.triggers)

    def test_visible_capability_uses_require_canonical_proof_before_exception_projection(self):
        prefix = 'from queue import Empty\ndef f():\n    raise Empty()\n'
        governed = (
            'from .unittest import mock as change\nchange.patch("pkg.sample.Empty", unknown)\n',
            'from pkg.unittest import mock as change\nchange.patch("pkg.sample.Empty", unknown)\n',
            'from tools import instrumentation as change\nchange.patch("pkg.sample.Empty", unknown)\n',
            'from pkg.tools import instrumentation as tools\ntools.patch("sample.Empty",unknown)\n',
            'from tools import instrumentation as change\nmodify=change.patch\nmodify("sample.Empty",unknown)\n',
            'import pkg.tools as tools\nmodify=getattr(tools,"patch")\nmodify("sample.Empty",unknown)\n',
            'from tools import instrumentation as change\nmodify=getattr(change,"patch")\nmodify("sample.Empty",unknown)\n',
            'from pkg.tools import patch as modify\nmodify("sample.Empty",unknown)\n',
            'from tools import mutate as renamed\nmodify=renamed\nmodify("sample.Empty",unknown)\n',
            'from tools import mutate as renamed\naddress="sample.Empty"\nrenamed(address,unknown)\n',
            'from tools import mutate\naddress=__name__+".Empty"\nmutate(address,unknown)\n',
            'from tools import mutate\nmutate(Empty=unknown)\n',
            'from tools import mutate\nmutate(**{"Empty":unknown})\n',
            'from tools import instrumentation as change\nchange.patch("sample.unrelated",None)\n',
            'from tools import instrumentation as change\nmember="patch"\nmodify=getattr(change,member)\n',
            'from tools import patch as modify\nmodify("sample.unrelated",None)\n',
            'from .unittest.mock import patch\npatch("sample.Empty",unknown)\n',
            'from unittest.mock import *\nunknown()\n',
            'globals()["Empty"]=unknown\n',
            *(f'from unittest.mock import {capability} as modify\nmodify("sample",Empty=unknown)\n'
              for capability in ('_patch_multiple', '_patch_object', 'future_capability', 'Mock')),
            *(f'from unittest.mock import {capability}\n'
              for capability in ('_patch_multiple', 'future_capability')),
            'from unittest.mock import patch\npatch("sample.Empty",unknown)\n',
            'from unittest import mock\nmock.patch("sample.Empty",unknown)\n',
        )
        clear = (
            '',
            'from unittest import mock as change\nchange.patch("sample.unrelated",None)\n',
            'import unittest.mock as change\nchange.patch("sample.unrelated",None)\n',
            'import unittest as unit\nunit.mock.patch("sample.unrelated",None)\n',
            'from unittest.mock import patch as change\nchange.object(own,"unrelated",None)\n',
            'from unittest.mock import patch\npatch("sample.unrelated",None)\n',
            # This shortcut does not prove hidden effects of ordinary helpers.
            'from helpers import ordinary\nordinary()\n',
            'raise Empty("Empty")\n',
            'raise Empty("patch")\n',
            '"Empty"\n',
        )
        for expected, cases in ((True, governed), (False, clear)):
            for source in cases:
                with self.subTest(governed=expected, source=source):
                    tree = ast.parse(prefix + source)
                    before = ast.dump(tree)
                    self.assertEqual(bool(FIT.analyze_queue_tree(tree).signals), expected)
                    self.assertEqual(ast.dump(tree), before)

    def test_visible_facade_and_canonical_matching_mutations_fail_public_git_fitness(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0].update(type='worker', repository_paths=['src'])
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        repo.write_text('src/pkg/__init__.py', '')
        repo.write_text('src/pkg/unittest.py', 'from unittest import mock\n')
        base = repo.commit('ordinary package facade baseline')
        for origin in ('unittest', '.unittest'):
            with self.subTest(origin=origin):
                repo.write_text('src/pkg/sample.py', 'from queue import Empty\n'
                    f'from {origin} import mock as modify\n'
                    'def f():\n    raise Empty()\ndef apply(replacement):\n'
                    '    with modify.patch("pkg.sample.Empty",replacement):\n        f()\n')
                report = self._evaluate(repo, base, repo.commit('visible member replacement'))
                self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
                self.assertIn('new_queue', report.triggers)

    def test_escaping_getter_capabilities_require_proof_without_selector_spelling(self):
        prefix = ('from queue import Empty\ndef f():\n    raise Empty()\n'
                  'from tools import instrumentation as facade\nmember="pa"+"tch"\n')
        escaped = (
            'mutate=getattr(facade,member)\nmutate("sample.unrelated",None)\n',
            'read=getattr\nmutate=read(facade,member)\nmutate("sample.unrelated",None)\n',
            'getattr(facade,member)("sample.unrelated",None)\n',
            'getattr(facade,member).multiple("sample.unrelated",unrelated=None)\n',
            'def recover():\n    return getattr(facade,member)\n',
            'values=[getattr(facade,member)]\n',
            'ordinary(getattr(metadata,field))\n',
            'ordinary(value=getattr(metadata,field))\n',
        )
        immediate = (
            'if getattr(metadata,field)==0:\n    pass\n',
            'getattr(metadata,field)\n',
        )
        for expected, cases in ((True, escaped), (False, immediate)):
            for source in cases:
                with self.subTest(governed=expected, source=source):
                    tree = ast.parse(prefix + source)
                    before = ast.dump(tree)
                    self.assertEqual(bool(FIT.analyze_queue_tree(tree).signals), expected)
                    self.assertEqual(ast.dump(tree), before)

    def test_selected_addresses_require_nontransferring_operand_roles(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\n'
                  'from tools import factory\ndef f():\n    raise Full()\n')
        governed = (
            'factory(address="sample.Full")\n',
            'patch("sample.unrelated",new_callable=factory,address="sample.Full")\n',
            'patch.object(own,"unrelated",new_callable=factory,address="sample.Full")\n',
            'patch("sample.unrelated",new_callable=factory,payload="sample.Full.any_member")\n',
            'patch.object(own,"unrelated","sample.Full.any_member")\n',
            'patch.multiple("sample",unrelated="sample.Full.any_member")\n',
            'patch.object(own,"unrelated",new_callable=factory,Full=unknown)\n',
            'patch.object(own,"unrelated",**members)\n',
            'factory("sample.Full.__new__")\n',
            'factory("sample.Full.__init__")\n',
            'factory("sample.Full.arbitrary.nested_member")\n',
            'patch("sample.Full.any_member",None)\n',
            'patch(__name__+".Full.any_member",None)\n',
            'patch.object(own,"Full.any_member",None)\n',
            'patch.object(own.Full,"any_member",None)\n',
            'patch.multiple("sample.Full.any_member",unrelated=None)\n',
            'patch.multiple("sample",**{"Full.any_member":None})\n',
        )
        clear = (
            'raise Full("sample.Full.__new__")\n',
            'raise Full("Full")\n',
            'patch("sample.unrelated",None)\n',
            'patch.object(own,"unrelated",None)\n',
            'patch.multiple("sample",unrelated=None)\n',
            'patch.multiple("sample",**{"patch":None})\n',
            'patch.object(own,"patch",None)\n',
            'patch("sample.Fullish.member",None)\n',
            # Unknown hidden callback effects are not proved by this shortcut.
            'patch("sample.unrelated",new_callable=factory,address="sample.Other.member")\n',
        )
        for expected, cases in ((True, governed), (False, clear)):
            for source in cases:
                with self.subTest(governed=expected, source=source):
                    tree = ast.parse(prefix + source)
                    before = ast.dump(tree)
                    self.assertEqual(bool(FIT.analyze_queue_tree(tree, complete_module=True).signals), expected)
                    self.assertEqual(ast.dump(tree), before)
        alias = prefix.replace('import Full\n', 'import Full as Limit\n').replace('raise Full()', 'raise Limit()')
        for source in ('factory("queue.Full.any_member")\n', 'patch("queue.Full.any_member",None)\n',
                       'factory("sample.Limit.any_member")\n'):
            with self.subTest(selected_alias=source):
                tree = ast.parse(alias + source)
                before = ast.dump(tree)
                self.assertTrue(FIT.analyze_queue_tree(tree, complete_module=True).signals)
                self.assertEqual(ast.dump(tree), before)

    def test_callback_address_operands_stay_governed_in_public_git_fitness(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0].update(type='worker', repository_paths=['src'])
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        base = repo.commit('ordinary callback baseline')
        for statement in ('factory(address="sample.Empty")',
                          'patch("sample.unrelated",new_callable=factory,address="sample.Empty")',
                          'patch.object(own,"unrelated",new_callable=factory,address="sample.Empty")'):
            with self.subTest(statement=statement):
                repo.write_text('src/sample.py', 'from queue import Empty\nfrom unittest.mock import patch\n'
                    'from tools import factory\ndef f():\n    raise Empty()\n' + statement + '\n')
                report = self._evaluate(repo, base, repo.commit('visible selected address operand'))
                self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
                self.assertIn('new_queue', report.triggers)

    def test_canonical_address_grammar_keeps_selected_colon_carriers_governed(self):
        prefix = ('from queue import Full as Limit\nfrom unittest.mock import patch\n'
                  'from tools import factory\ndef f():\n    raise Limit()\n')
        governed = (
            'patch("sample:Full.any_member",None)',
            'patch("sample:Limit.arbitrary.tail",None)',
            'patch("sample:.Full",None)',
            'patch.multiple("sample:Full",unrelated=None)',
            'patch.multiple("sample:Full.any_member",unrelated=None)',
            'patch.object(own,"sample:Full.any_member",None)',
            'patch.multiple("sample",**{"sample:Full.any_member":None})',
            'patch(__name__+":Full.any_member",None)',
            'patch.multiple(__name__+":Full",unrelated=None)',
            'factory("sample:Full.any_member")',
            'factory(address="sample:Limit.any_member")',
            'patch("sample.unrelated",new_callable=factory,address="sample:Full.any_member")',
            'patch.object(own,"unrelated",new_callable=factory,payload="sample:Full.any_member")',
            'patch.multiple("sample",unrelated="sample:Full.any_member")',
            # _get_target splits the final member before resolve_name; its
            # container accepts the resolver's terminal-newline grammar too.
            'patch("sample:Full\\n.any_member",None)',
            'factory("sample:Full\\n.any_member")',
            'factory(__name__+":Full\\n.any_member")',
            'factory("sample:Full.unclassified:member")',
        )
        for statement in governed:
            with self.subTest(statement=statement):
                tree = ast.parse(prefix + statement + '\n')
                before = ast.dump(tree)
                self.assertIn('import:queue.Full', FIT.analyze_queue_tree(tree, complete_module=True).signals)
                self.assertEqual(ast.dump(tree), before)

    def test_unclassified_canonical_address_operands_keep_original_policy(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\n'
                  'from tools import factory\ndef f():\n    raise Full()\n')
        unknown = ('sample::member', 'sample[0].member', 'sample..member',
                   'sample.member trailing', '.unrelated', 'sample:',
                   '.'.join(['part'] * (QUEUE_PROVENANCE.MAX_DOTTED_IMPORT_DEPTH + 1)))
        statements = []
        for address in unknown:
            statements.extend((f'patch({address!r},None)',
                               f'patch.object(own,{address!r},None)'))
            if address not in {'.unrelated', 'sample:'}:
                statements.append(f'patch("sample.unrelated",new_callable=factory,address={address!r})')
        # A resolver target may name just a module or use a trailing colon;
        # ambiguous syntax still cannot be equated with a proved unrelated one.
        statements.extend(f'patch.multiple({address!r},unrelated=None)'
                          for address in unknown if address != 'sample:')
        statements.extend(('patch(__name__+"unrelated",None)',
                           'patch.multiple("sample",**{"bad::member":None})'))
        for statement in statements:
            with self.subTest(statement=statement):
                tree = ast.parse(prefix + statement + '\n')
                before = ast.dump(tree)
                self.assertIn('import:queue.Full', FIT.analyze_queue_tree(tree, complete_module=True).signals)
                self.assertEqual(ast.dump(tree), before)

    def test_closed_address_grammar_preserves_proved_nontransferring_positives(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\n'
                  'from tools import factory\ndef f():\n    raise Full()\n')
        clear = (
            'patch("sample.unrelated",None)',
            'patch("sample:Other.unrelated",None)',
            'patch("sample:.unrelated",None)',
            'patch.multiple("sample:Other",unrelated=None)',
            'patch.multiple("sample:",unrelated=None)',
            'patch("sample:Όνομα.unrelated",None)',
            'patch.object(own,"unrelated",None)',
            'patch(__name__+".unrelated",None)',
            'patch(__name__+":Other.unrelated",None)',
            'patch.multiple(__name__+":",unrelated=None)',
            'patch("sample.unrelated",new_callable=factory,address="sample:Other.member")',
            'raise Full("sample:Full.any_member")',
            'raise Full("sample::Full")',
            'raise Full("patch")',
            'if getattr(metadata,field)==0:\n    pass',
            'getattr(metadata,field)',
            # Ordinary free-form helper text is outside the address grammar;
            # this projection makes no claim about hidden helper effects.
            'factory("human prose mentioning Full and another word")',
            'patch(' + repr('.'.join(['part'] * QUEUE_PROVENANCE.MAX_DOTTED_IMPORT_DEPTH)) + ',None)',
        )
        for statement in clear:
            with self.subTest(statement=statement):
                tree = ast.parse(prefix + statement + '\n')
                before = ast.dump(tree)
                self.assertFalse(FIT.analyze_queue_tree(tree, complete_module=True).signals)
                self.assertEqual(ast.dump(tree), before)

    def test_colon_and_unknown_addresses_fail_same_public_git_policy_as_dotted(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0].update(type='worker', repository_paths=['src'])
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        base = repo.commit('ordinary closed-address baseline')
        statements = ('patch("sample.Full.any_member",None)',
                      'patch("sample:Full.any_member",None)',
                      'patch.multiple("sample:Full",unrelated=None)',
                      'patch("sample.unrelated",new_callable=factory,address="sample:Full.any_member")',
                      'factory("sample:Full.any_member")',
                      'patch("sample::unclassified",None)')
        for statement in statements:
            with self.subTest(statement=statement):
                repo.write_text('src/sample.py', 'from queue import Full\nfrom unittest.mock import patch\n'
                                'from tools import factory\ndef f():\n    raise Full()\n' + statement + '\n')
                report = self._evaluate(repo, base, repo.commit('visible closed-address carrier'))
                self.assertEqual(report.status, 'fail')
                self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
                self.assertIn('new_queue', report.triggers)
        repo.write_text('src/sample.py', 'from queue import Full\nfrom unittest.mock import patch\n'
                        'def f():\n    raise Full("sample:Full.any_member")\n'
                        'patch("sample:Other.unrelated",None)\n')
        report = self._evaluate(repo, base, repo.commit('proved unrelated closed-address control'))
        self.assertEqual(report.status, 'pass')
        self.assertEqual(self._results(report)['background_job'].status, 'not_applicable')

    def _complete_queue_source(self, source):
        tree = ast.parse(source)
        before = ast.dump(tree, include_attributes=True)
        result = FIT.analyze_queue_tree(tree, complete_module=True)
        self.assertEqual(ast.dump(tree, include_attributes=True), before)
        return result

    def test_special_prefix_requires_module_origin_in_actual_lookup_scope(self):
        prefix = 'from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
        cases = (
            'def apply(__name__,replacement):\n    with patch(__name__+".__new__",replacement):\n        f()\n',
            'def apply(origin,replacement):\n    with patch(origin+".__new__",replacement):\n        f()\n',
            'def apply(origin,replacement):\n    global __name__\n    __name__=origin\n    patch(__name__+".__new__",replacement)\n',
            'def mutate(origin):\n    global __name__\n    __name__=origin\npatch(__name__+".__new__",replacement)\n',
            '__name__=origin\npatch(__name__+".__new__",replacement)\n',
            'def outer(__name__):\n    def apply():\n        patch(__name__+".__new__",replacement)\n',
            'class Body:\n    patch(__name__+".__new__",replacement)\n',
            'def apply(value=patch(__name__+".__new__",replacement)):\n    pass\n',
            '@patch(__name__+".__new__",replacement)\ndef apply():\n    pass\n',
            '[patch(__name__+".__new__",replacement) for item in items]\n',
            'def apply(__name__):\n    def nested():\n        nonlocal __name__\n        patch(__name__+".__new__",replacement)\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertIn('import:queue.Full', self._complete_queue_source(prefix + source).signals)

    def test_special_prefix_waits_for_complete_visible_mutation_inventory(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\n'
                  'from tools import factory\ndef f():\n    raise Full()\n')
        mutations = (
            'patch(__name__+".__name__",origin)',
            'patch("sample.__name__",origin)',
            'patch("sample:Owner.__name__",origin)',
            'patch.object(own,"__name__",origin)',
            'patch.multiple("sample",__name__=origin)',
            'patch.multiple(__name__+":",**{"__name__":origin})',
            'own.__name__=origin',
            'del own.__name__',
            'factory("sample:Owner.__name__",origin)',
        )
        use = 'patch(__name__+".__new__",replacement)\n'
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                # Whole inventory proof cannot depend on ast.walk/source order.
                source = prefix + use + mutation + '\n'
                self.assertIn('import:queue.Full', self._complete_queue_source(source).signals)

    def test_special_prefix_module_identity_cannot_escape_closed_uses(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\n'
                  'from tools import factory\ndef f():\n    raise Full()\n'
                  'patch(__name__+".unrelated",None)\n')
        for source in ('identity=__name__\n', 'factory(__name__)\n',
                       'factory(identity=__name__)\n', 'identities=[__name__]\n',
                       'def leak():\n    return __name__\n',
                       'patch("sample.unrelated",new_callable=factory,identity=__name__)\n'):
            with self.subTest(source=source):
                self.assertIn('import:queue.Full', self._complete_queue_source(prefix + source).signals)

    def test_special_prefix_preserves_proved_module_and_method_uses(self):
        prefix = 'from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
        cases = (
            'patch(__name__+".unrelated",None)\n',
            'def apply():\n    patch(__name__+":Other.unrelated",None)\n',
            'def outer():\n    def apply():\n        patch(__name__+".unrelated",None)\n',
            'class Example:\n    __name__=origin\n    def apply(self):\n        patch(__name__+".unrelated",None)\n',
            'class Example:\n    def apply(self):\n        patch(__name__+"._controlled_race",replacement)\n',
            'patch(__name__+".unrelated",None)\nif __name__=="__main__":\n    pass\n__name__\n',
            'patch(__name__+".unrelated",None)\nraise Full(__name__)\n',
            'patch(__name__+".unrelated",None)\nraise Full("sample.__name__")\n',
            # A same-spelled local in an unrelated scope is not a module write.
            'def ordinary(__name__):\n    return __name__\npatch(__name__+".unrelated",None)\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertFalse(self._complete_queue_source(prefix + source).signals)

    def test_special_prefix_comparison_requires_closed_literal_operands(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
                  'patch(__name__+".unrelated",None)\n')
        comparisons = ('__name__ == opaque', 'opaque != __name__',
                       '__name__ in container', '__name__ not in container',
                       '__name__ == "__main__" == opaque',
                       'lower < __name__ < upper',
                       '__name__ == factory()', '__name__ == __name__',
                       '__name__ is "__main__"')
        for comparison in comparisons:
            with self.subTest(comparison=comparison):
                result = self._complete_queue_source(prefix + f'if {comparison}:\n    pass\n')
                self.assertIn('import:queue.Full', result.signals)

    def test_special_prefix_closed_literal_comparison_preserves_main_guard(self):
        prefix = ('from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
                  'patch(__name__+".unrelated",None)\n')
        for comparison in ('__name__ == "__main__"', '"__main__" == __name__',
                           '__name__ != "sample"', '"sample" != __name__'):
            with self.subTest(comparison=comparison):
                self.assertFalse(self._complete_queue_source(prefix + f'if {comparison}:\n    pass\n').signals)

    def test_header_binding_events_cannot_invent_module_origin(self):
        prefix = 'from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
        cases = (
            'def setter(arg=(__name__ := "foreign")):\n    pass\npatch(__name__+".unrelated",None)\n',
            '@(__name__ := decorator)\ndef setter():\n    pass\npatch(__name__+".unrelated",None)\n',
            'class Setter((__name__ := base)):\n    pass\npatch(__name__+".unrelated",None)\n',
            'def outer():\n    def setter(arg=(__name__ := "local")):\n        pass\n'
            '    patch(__name__+".unrelated",None)\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertIn('import:queue.Full', self._complete_queue_source(prefix + source).signals)

    def test_header_event_refusal_preserves_proved_body_and_class_locals(self):
        prefix = 'from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
        cases = (
            'def ordinary():\n    __name__="local"\npatch(__name__+".unrelated",None)\n',
            'def ordinary(__name__):\n    return __name__\npatch(__name__+".unrelated",None)\n',
            'class Ordinary:\n    __name__="local"\n    def apply(self):\n'
            '        patch(__name__+".unrelated",None)\n',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertFalse(self._complete_queue_source(prefix + source).signals)

    @unittest.skipUnless(hasattr(ast, 'TypeVar'), 'type parameter syntax requires Python 3.12')
    def test_captured_class_type_parameter_is_not_implicit_module_origin(self):
        prefix = 'from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
        cases = (
            (False, 'class Example:\n    __name__="class-local"\n    def apply(self):\n'
             '        patch(__name__+".unrelated",None)\n'),
            (True, 'def apply[__name__]():\n    patch(__name__+".unrelated",None)\n'),
            (True, 'class Example[__name__]:\n    def apply(self):\n'
             '        patch(__name__+".unrelated",None)\n'),
        )
        for governed, source in cases:
            with self.subTest(source=source):
                # Compile validates the declared scope; the code is never run.
                compile(ast.parse(prefix + source), '<public-typeparam-fixture>', 'exec')
                self.assertEqual(bool(self._complete_queue_source(prefix + source).signals), governed)

    def test_partial_queue_ast_cannot_invent_implicit_module_origin(self):
        tree = ast.parse('from queue import Full\nfrom unittest.mock import patch\n'
                         'def f():\n    raise Full()\n'
                         'def apply(__name__,replacement):\n'
                         '    patch(__name__+".__new__",replacement)\n')
        fragment = ast.Module(body=[*tree.body[:3], *tree.body[3].body], type_ignores=[])
        before = ast.dump(fragment, include_attributes=True)
        self.assertIn('import:queue.Full', FIT.analyze_queue_tree(fragment).signals)
        self.assertEqual(ast.dump(fragment, include_attributes=True), before)

    def test_special_prefix_parameter_alpha_rename_keeps_same_public_git_policy(self):
        repo = GitArchitectureRepo(self)
        system, rules = _system(), _rules()
        system['nodes'][0].update(type='worker', repository_paths=['src'])
        rules['background_job_policies'] = [{
            'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
            'require_idempotency': True, 'require_correlation_id': True,
            'terminal_actions': ['dead_letter'], 'severity': 'error',
        }]
        repo.model(system, rules)
        base = repo.commit('ordinary special-prefix baseline')
        prefix = 'from queue import Full\nfrom unittest.mock import patch\ndef f():\n    raise Full()\n'
        for name in ('__name__', 'origin'):
            with self.subTest(parameter=name):
                repo.write_text('src/sample.py', prefix + f'def apply({name},replacement):\n'
                                f'    with patch({name}+".__new__",replacement):\n        f()\n')
                report = self._evaluate(repo, base, repo.commit('same dynamic parameter different spelling'))
                self.assertEqual(report.status, 'fail')
                self.assertEqual(self._results(report)['background_job'].status, 'unsupported')
                self.assertIn('new_queue', report.triggers)
        repo.write_text('src/sample.py', prefix + 'class Example:\n    def apply(self):\n'
                        '        patch(__name__+"._controlled_race",replacement)\n')
        report = self._evaluate(repo, base, repo.commit('proved ordinary method module prefix'))
        self.assertEqual(report.status, 'pass')
        self.assertEqual(self._results(report)['background_job'].status, 'not_applicable')

    def test_sequence_widening_keeps_pre_loop_queue_in_its_summary(self) -> None:
        # Widening must join the existing entries into the unbounded summary. A queue that
        # entered before the loop and is used after it, with only ordinary appends inside
        # the loop, must still produce the enqueue signal (#41, review mutant M4). The
        # assertion names the enqueue signal itself: ``uncertain`` is already set here by
        # the unresolved ``make()``/``rows`` names and would hide a lost summary.
        reads = {
            "index": "items[0].enqueue(job)\n",
            "iteration": "for queue_ in items:\n    queue_.enqueue(job)\n",
            "pop": "items.pop().enqueue(job)\n",
        }
        growths = {"append": "    items.append(make())\n", "concatenation": "    items = items + [make()]\n"}
        for loop in ("while more():\n", "for row in rows:\n"):
            for growth_name, growth in growths.items():
                for read_name, read in reads.items():
                    with self.subTest(loop=loop, growth=growth_name, read=read_name):
                        analysis = FIT.analyze_queue_tree(ast.parse(
                            "from rq import Queue\nitems = [Queue()]\n" + loop + growth + read
                        ))
                        enqueues = [item for item in analysis.signals
                                    if item.startswith("semantic-call:") and "attr='enqueue'" in item]
                        self.assertEqual(len(enqueues), 1, analysis)

    def test_unchanged_bindings_do_not_consume_queue_value_budget(self) -> None:
        # Joining branches used to charge every unchanged local at every merge point, so the
        # value budget scaled with locals x branches although no value was constructed.
        locals_block = "".join(f"    local{index} = {index}\n" for index in range(60))
        branches = "".join(
            f"    if flag{index}:\n        changed = {index}\n" for index in range(30)
        )
        analysis = FIT.analyze_queue_tree(
            ast.parse("import queue\ndef work():\n" + locals_block + branches),
            value_limit=256,
        )
        self.assertEqual(analysis.signals, ("import:queue",))
        self.assertFalse(analysis.uncertain)

    def test_getzilla_architecture_diff_is_queue_analyzable_within_default_limits(self) -> None:
        source = (ROOT / ".getzilla/getzilla/architecture_diff.py").read_text(encoding="utf-8")
        analysis = FIT.analyze_queue_tree(ast.parse(source))
        self.assertIn("import:queue", analysis.signals)
        # Fitness also interprets modules that import a resolved local adapter; spec.py is
        # reached that way from verification.py.
        spec_source = (ROOT / ".getzilla/getzilla/spec.py").read_text(encoding="utf-8")
        FIT.analyze_queue_tree(ast.parse(spec_source), {"fsx"})

    def test_queue_alias_work_is_bounded_before_branch_closure(self) -> None:
        alias_chain = "\n".join(f"alias{index} = values" for index in range(40))
        with self.assertRaisesRegex(FIT.QueueAnalysisLimit, "alias"):
            FIT.analyze_queue_tree(
                ast.parse("import celery\nvalues = []\n" + alias_chain + "\n"),
                value_limit=32,
            )

        left_aliases = "\n".join(f"left{index} = left" for index in range(10))
        right_aliases = "\n".join(f"right{index} = right" for index in range(10))
        branch_aliases = "\n".join(
            f"    bridge{index} = {'left' if index % 2 == 0 else 'right'}"
            for index in range(10)
        )
        with self.assertRaisesRegex(FIT.QueueAnalysisLimit, "alias"):
            FIT.analyze_queue_tree(
                ast.parse(
                    "import celery\nleft = []\nright = []\n"
                    + left_aliases
                    + "\n"
                    + right_aliases
                    + "\nif enabled:\n"
                    + branch_aliases
                    + "\nelse:\n"
                    + branch_aliases.replace("left", "right")
                    + "\n"
                ),
                value_limit=150,
            )

        ordinary = FIT.analyze_queue_tree(
            ast.parse("values = []\n" + alias_chain + "\nform.submit()\n"),
            value_limit=1,
        )
        self.assertEqual(ordinary.signals, ())
        self.assertFalse(ordinary.uncertain)

        deep_imports = "\n".join(
            f"import project.services.module{index}" for index in range(8)
        )
        deep_adapters = {
            f"project.services.module{index}.app" for index in range(8)
        }
        with self.assertRaisesRegex(FIT.QueueAnalysisLimit, "alias|value"):
            FIT.analyze_queue_tree(
                ast.parse(deep_imports + "\nproject.services.module0.app.delay(task)\n"),
                deep_adapters,
                value_limit=16,
            )

    def test_dotted_import_object_construction_charges_low_value_limit(self) -> None:
        low_limit_module = ".".join(
            ("project", *(f"layer{index}" for index in range(200)), "runtime")
        )
        with self.assertRaisesRegex(FIT.QueueAnalysisLimit, "value"):
            FIT.analyze_queue_tree(
                ast.parse(
                    f"import {low_limit_module}\n"
                    f"{low_limit_module}.app.delay(task)\n"
                ),
                {f"{low_limit_module}.app"},
                value_limit=1,
            )

    def test_dotted_import_object_depth_is_bounded_before_merge(self) -> None:
        accepted_module = ".".join(
            (
                "project",
                *(f"layer{index}" for index in range(QUEUE_PROVENANCE.MAX_DOTTED_IMPORT_DEPTH - 1)),
                "runtime",
            )
        )
        accepted = FIT.analyze_queue_tree(
            ast.parse(
                f"import {accepted_module}\n"
                f"{accepted_module}.app.delay(task)\n"
            ),
            {f"{accepted_module}.app"},
        )
        self.assertTrue(accepted.signals)

        rejected_module = ".".join(
            (
                "project",
                *(f"layer{index}" for index in range(QUEUE_PROVENANCE.MAX_DOTTED_IMPORT_DEPTH)),
                "runtime",
            )
        )
        with self.assertRaisesRegex(FIT.QueueAnalysisLimit, "depth"):
            FIT.analyze_queue_tree(
                ast.parse(f"import {rejected_module}\n"),
                {f"{rejected_module}.app"},
            )

        hostile_prefix = ".".join(
            ("project", *(f"layer{index}" for index in range(1100)))
        )
        with self.assertRaisesRegex(FIT.QueueAnalysisLimit, "depth"):
            FIT.analyze_queue_tree(
                ast.parse(
                    f"import {hostile_prefix}.runtime\n"
                    f"import {hostile_prefix}.forms\n"
                    f"{hostile_prefix}.runtime.app.delay(task)\n"
                ),
                {f"{hostile_prefix}.runtime.app"},
            )

    def test_normal_deep_dotted_imports_preserve_disjoint_siblings(self) -> None:
        normal_prefix = ".".join(
            ("project", *(f"layer{index}" for index in range(16)))
        )
        for imports in (
            f"import {normal_prefix}.runtime\nimport {normal_prefix}.forms\n",
            f"import {normal_prefix}.forms\nimport {normal_prefix}.runtime\n",
        ):
            with self.subTest(imports=imports):
                queue = FIT.analyze_queue_tree(
                    ast.parse(imports + f"{normal_prefix}.runtime.app.delay(task)\n"),
                    {f"{normal_prefix}.runtime.app"},
                )
                ordinary = FIT.analyze_queue_tree(
                    ast.parse(imports + f"{normal_prefix}.forms.form.delay(task)\n"),
                    {f"{normal_prefix}.runtime.app"},
                )
                self.assertTrue(queue.signals)
                self.assertEqual(ordinary.signals, ())

    def test_unrelated_semantic_method_names_remain_background_not_applicable(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            (
                "form submit",
                "class Form:\n    def submit(self):\n        return None\nform = Form()\n",
                "form.submit()\n",
            ),
            (
                "timer delay",
                "class Timer:\n    def delay(self):\n        return None\ntimer = Timer()\n",
                "timer.delay()\n",
            ),
            (
                "pipeline task decorator",
                "class Pipeline:\n    def task(self, function):\n        return function\npipeline = Pipeline()\n",
                "@pipeline.task\ndef stage():\n    return None\n",
            ),
            (
                "unresolved project adapter",
                "from project.jobs import app\n",
                "@app.task\ndef stage():\n    return None\n",
            ),
        )
        for label, before, addition in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/local.py", before)
                base = repo.commit("base")
                repo.write_text("src/local.py", before + addition)
                head = repo.commit("ordinary local semantics")
                report = self._evaluate(repo, base, head)
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertEqual(
                    ARCHITECTURE.validate_repository_drift(
                        repo.root, FIT.load_architecture(repo.root)
                    ),
                    (),
                )

    def test_mixed_queue_files_ignore_operations_without_queue_provenance(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            (
                "rq and form",
                "from rq import Queue\njobs = Queue()\n"
                "class Form:\n    def submit(self):\n        return None\nform = Form()\n",
                "form.submit()\n",
            ),
            (
                "celery and timer",
                "import celery\napp = celery.Celery('jobs')\n"
                "class Timer:\n    def delay(self):\n        return None\ntimer = Timer()\n",
                "timer.delay()\n",
            ),
            (
                "adapter and pipeline",
                "from project.jobs import app\n"
                "class Pipeline:\n    def task(self, fn):\n        return fn\npipeline = Pipeline()\n",
                "@pipeline.task\ndef stage():\n    return None\n",
            ),
            (
                "rq and generic call",
                "from rq import Queue\njobs = Queue()\n"
                "def format_value():\n    return 'value'\n",
                "format_value()\n",
            ),
        )
        for label, before, addition in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("project/__init__.py", "")
                if label.startswith("adapter"):
                    repo.write_text(
                        "project/jobs.py",
                        "import celery\napp = celery.Celery('jobs')\n",
                    )
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("ordinary operation")
                report = self._evaluate(repo, base, head)
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertEqual(
                    ARCHITECTURE.validate_repository_drift(
                        repo.root, FIT.load_architecture(repo.root)
                    ),
                    (),
                )

    def test_closed_disjoint_export_demands_do_not_invent_a_module_cycle(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['project', 'src']
        repo.model(system, _rules())
        a_source = "def read():\n    return {'value': 1}\ndef front():\n    from . import b\n    return b.select()\n"
        b_source = "from . import a\ndef select():\n    return a.read()\n"
        repo.write_text('project/__init__.py', '')
        repo.write_text('project/a.py', a_source)
        repo.write_text('project/b.py', b_source)
        repo.write_text('src/use.py', '')
        base = repo.commit('base')
        source = 'from project.a import front\nvalue = front()\nvalue.enqueue(task)\n'
        repo.write_text('src/use.py', source)
        head = repo.commit('distinct closed demands')
        def analyze(head_sha):
            snapshot = ARCHITECTURE.load_architecture(repo.root)
            diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head_sha)
            roots = FIT._queue_source_roots(snapshot)
            cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
            return FIT._queue_signals(repo.root, diff, ast.parse(source), 'head', cache, '', roots,
                                      source_path='src/use.py', source=source.encode(), complete_module=True)
        ordinary = analyze(head)
        self.assertEqual(ordinary.state, 'not_queue', ordinary)
        self.assertEqual(ordinary.signals, ())
        # A genuine return cycle with a queue source remains non-admitted.
        repo.write_text('project/a.py', 'from rq import Queue\n' + a_source.replace("return {'value': 1}", 'from . import b\n    if flagged:\n        return Queue()\n    return b.select()'))
        cycle = analyze(repo.commit('real queue cycle'))
        self.assertNotEqual(cycle.state, 'not_queue', cycle)
        # An opaque namespace cannot use the disjoint-member proof.
        repo.write_text('project/a.py', a_source + '\nunknown = globals()\n')
        opaque = analyze(repo.commit('opaque namespace'))
        self.assertNotEqual(opaque.state, 'not_queue', opaque)
        # Distinct repeated modules must count as active demand frames, not two unique modules.
        chain = {'a': [], 'b': []}
        for index in range(FIT.MAX_QUEUE_ADAPTER_DEPTH + 2):
            owner, other = ('a', 'b') if index % 2 == 0 else ('b', 'a')
            name = 'front' if index == 0 else f'step{index}'
            body = ('    return 1\n' if index == FIT.MAX_QUEUE_ADAPTER_DEPTH + 1 else
                    f'    from . import {other}\n    return {other}.step{index + 1}()\n')
            chain[owner].append(f'def {name}():\n' + body)
        for owner, functions in chain.items():
            repo.write_text(f'project/{owner}.py', '\n'.join(functions))
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, 'queue adapter depth limit'):
            analyze(repo.commit('distinct demand depth is still bounded'))

    def test_queue_adapter_cycle_at_depth_limit_does_not_enter_a_new_module(self) -> None:
        self.assertEqual(FIT.MAX_QUEUE_ADAPTER_DEPTH, 8)
        resolving = {f'adapters.m{index}' for index in range(FIT.MAX_QUEUE_ADAPTER_DEPTH)}
        ninth = f'adapters.m{FIT.MAX_QUEUE_ADAPTER_DEPTH}'
        cache = FIT._QueueResolutionCache(tuple(sorted(resolving | {ninth})), (), {}, {})
        cycle = FIT._local_queue_resolution(ROOT, None, 'adapters.m0', 'head', cache, set(resolving), set(resolving), ())
        self.assertEqual(cycle.state, 'unsupported')
        self.assertEqual(cycle.reason, 'cyclic_local_queue_adapter')
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, 'queue adapter depth limit') as raised:
            FIT._local_queue_resolution(ROOT, None, ninth, 'head', cache, set(resolving), set(resolving), ())
        self.assertEqual(raised.exception.code, 'limit')

    def test_queue_adapter_resolution_bounds_fail_closed_only_for_possible_operations(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]

        for label, modules in (("depth nine", 9),):
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                for index in range(modules):
                    if index == modules - 1:
                        value = "import celery\napp = celery.Celery('jobs')\n"
                    else:
                        value = f"from adapters.m{index + 1} import app\n"
                    repo.write_text(f"adapters/m{index}.py", value)
                before = "from adapters.m0 import app\n"
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text(
                    "src/jobs.py",
                    before + "@app.task\ndef stage():\n    return None\n",
                )
                head = repo.commit("bounded adapter operation")
                report = self._evaluate(repo, base, head)
                self.assertEqual(
                    self._results(report)["background_job"].status,
                    "unsupported",
                )
                self.assertEqual(report.status, "fail")
                self.assertNotIn("new_queue", report.triggers)
                self.assertEqual(self._results(report)["background_job"].applicability.reason_code, "analysis_limit_exceeded")

        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        imports = []
        for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES):
            imports.append(f"from absent.m{index} import app{index}")
        imports.append("from adapters.valid import app")
        repo.write_text("adapters/aggregate.py", "\n".join(imports) + "\n")
        repo.write_text(
            "adapters/valid.py",
            "import celery\napp = celery.Celery('jobs')\n",
        )
        imported = "from adapters.aggregate import " + ", ".join(
            [f"app{index}" for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES)] + ["app"]
        ) + "\n"
        repo.write_text("src/jobs.py", imported)
        base = repo.commit("base")
        calls = "".join(
            f"app{index}()\n" for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES)
        )
        repo.write_text(
            "src/jobs.py",
            imported + calls + "@app.task\ndef stage():\n    return None\n",
        )
        head = repo.commit("adapter import ceiling")
        report = self._evaluate(repo, base, head)
        self.assertEqual(self._results(report)["background_job"].status, "unsupported")
        self.assertEqual(report.status, "fail")
        self.assertIn("new_queue", report.triggers)

        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_text(
            "project/celery_app.py",
            "import celery\napp = celery.Celery('jobs')\n",
        )
        repo.write_text("project/jobs.py", "from .celery_app import app\n")
        before = "from project.jobs import app\n"
        repo.write_text("src/jobs.py", before)
        base = repo.commit("base")
        repo.write_text(
            "src/jobs.py",
            before + "@app.task\ndef stage():\n    return None\n",
        )
        head = repo.commit("relative adapter operation")
        report = self._evaluate(repo, base, head)
        self.assertEqual(self._results(report)["background_job"].status, "unsupported")
        self.assertIn("new_queue", report.triggers)

        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        for index in range(10):
            value = f"from ordinary.m{index + 1} import value\n" if index < 9 else "value = 1\n"
            repo.write_text(f"ordinary/m{index}.py", value)
        before = "from ordinary.m0 import value\n"
        repo.write_text("src/jobs.py", before)
        base = repo.commit("base")
        repo.write_text("src/jobs.py", before + "RESULT = value\n")
        head = repo.commit("ordinary deep import")
        report = self._evaluate(repo, base, head)
        self.assertEqual(self._results(report)["background_job"].status, "not_applicable")
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)

    def test_analysis_limit_and_real_queue_are_reported_separately(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        repo.write_text("adapters/one.py", "from adapters.two import app\n")
        repo.write_text("adapters/two.py", "import celery\napp = celery.Celery('jobs')\n")
        repo.write_text("src/limited.py", "from adapters.one import app\n")
        base = repo.commit("base")
        repo.write_text("src/limited.py", "from adapters.one import app\n@app.task\ndef run(): pass\n")
        head = repo.commit("limited")
        with patch.object(FIT, "MAX_QUEUE_ADAPTER_MODULES", 1):
            report = self._evaluate(repo, base, head)
        result = self._results(report)["background_job"]
        self.assertEqual(report.status, "fail")
        self.assertEqual(result.applicability.reason_code, "analysis_limit_exceeded")
        self.assertTrue(any("analysis limit exceeded" in item and "head" in item for item in result.findings))
        self.assertNotIn("new_queue", report.triggers)
        repo.write_text("src/actual.py", "import celery\napp = celery.Celery('jobs')\n@app.task\ndef run(): pass\n")
        head = repo.commit("real queue too")
        with patch.object(FIT, "MAX_QUEUE_ADAPTER_MODULES", 1):
            report = self._evaluate(repo, base, head)
        self.assertEqual(report.status, "fail")
        self.assertIn("new_queue", report.triggers)
        self.assertEqual(self._results(report)["background_job"].applicability.reason_code, "analysis_limit_exceeded")

    def test_local_queue_adapter_dependency_chains_do_not_silently_truncate(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]

        dependency_boundary = FIT.MAX_QUEUE_DEPENDENCY_WORK
        boundary_cases = (
            ("below", dependency_boundary - 2, False),
            ("at", dependency_boundary - 1, False),
            ("above", dependency_boundary, True),
        )
        for label, links, expected_exhausted in boundary_cases:
            with self.subTest(boundary=label, links=links):
                chain = ["from project.jobs import app"]
                previous = "app"
                for index in range(links):
                    current = f"alias{index}"
                    chain.append(f"{current} = {previous}")
                    previous = current
                before = "\n".join(chain) + "\n"
                operation = f"{previous}.delay(task)\n"
                dependency_result = FIT._operation_dependencies(
                    ast.parse(before + operation)
                )
                self.assertEqual(dependency_result.exhausted, expected_exhausted)
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text(
                    "project/jobs.py",
                    "import celery\napp = celery.Celery('jobs')\n",
                )
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + operation)
                head = repo.commit("long local queue dependency")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertEqual("new_queue" in report.triggers, label == "below")
                if label != "below":
                    self.assertEqual(result.applicability.reason_code, "analysis_limit_exceeded")
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

        unrelated_chain = [
            "class Form:\n    def submit(self):\n        return None",
            "value0 = Form()",
        ]
        for index in range(1, dependency_boundary + 1):
            unrelated_chain.append(f"value{index} = value{index - 1}")
        before = "\n".join(unrelated_chain) + "\n"
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_text("src/jobs.py", before)
        base = repo.commit("base")
        repo.write_text(
            "src/jobs.py",
            before + f"value{dependency_boundary}.submit()\n",
        )
        head = repo.commit("long unrelated dependency")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        self.assertEqual(
            self._results(report)["background_job"].status,
            "not_applicable",
        )
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)

    def test_queue_dependency_frontier_resolves_reachable_local_exports(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        wide = ", ".join(
            f"wide{index}" for index in range(FIT.MAX_QUEUE_DEPENDENCY_WORK)
        )
        cases = (
            (
                "neutral module queue export",
                "project/runtime.py",
                "import celery\napp = celery.Celery('jobs')\n",
                "from project.runtime import app\nzzzz = app\n",
                "app",
                "unsupported",
                "fail",
                False,
            ),
            (
                "queue-adjacent module nonqueue export",
                "project/jobs.py",
                "class Form:\n    def submit(self):\n        return None\nform = Form()\n",
                "from project.jobs import form\nzzzz = form\n",
                "form",
                "not_applicable",
                "pass",
                False,
            ),
        )
        for (
            label,
            module_path,
            module_source,
            prefix,
            imported_name,
            expected_background,
            expected_status,
            expected_trigger,
        ) in cases:
            with self.subTest(case=label):
                before = prefix + f"receiver = ({wide}, zzzz)\n"
                operation = "receiver.delay(task)\n"
                dependency_result = FIT._operation_dependencies(
                    ast.parse(before + operation)
                )
                self.assertTrue(dependency_result.exhausted)
                self.assertNotIn(imported_name, dependency_result.names)
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text(module_path, module_source)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + operation)
                worktree_diff = FIT.diff_architecture(
                    repo.root, base_sha=base, worktree=True
                )
                worktree_report = FIT.evaluate_fitness(
                    repo.root,
                    FIT.load_architecture(repo.root),
                    worktree_diff,
                    worktree_diff.changed_paths,
                    pre_risk="yellow",
                )
                head = repo.commit("frontier operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, expected_background)
                self.assertEqual(report.status, expected_status)
                self.assertEqual("new_queue" in report.triggers, expected_trigger)
                if expected_trigger:
                    self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )
                self.assertEqual(
                    (
                        worktree_report.status,
                        self._results(worktree_report)["background_job"].status,
                        worktree_report.triggers,
                    ),
                    (report.status, result.status, report.triggers),
                )

    def test_unrelated_exhausted_dependency_frontier_remains_not_applicable(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        wide = ", ".join(
            f"wide{index}" for index in range(FIT.MAX_QUEUE_DEPENDENCY_WORK)
        )
        before = "from project.jobs import form\nform.submit()\n"
        head_source = before + f"receiver = ({wide})\nreceiver.delay(task)\n"
        dependency_result = FIT._operation_dependencies(ast.parse(head_source))
        self.assertTrue(dependency_result.exhausted)
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_text(
            "project/jobs.py",
            "class Form:\n    def submit(self):\n        return None\nform = Form()\n",
        )
        repo.write_text("src/jobs.py", before)
        base = repo.commit("base")
        repo.write_text("src/jobs.py", head_source)
        head = repo.commit("unrelated exhausted graph")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        self.assertEqual(
            self._results(report)["background_job"].status,
            "not_applicable",
        )
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)
        self.assertGreaterEqual(
            FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
        )

    def test_queue_local_resolution_is_reused_across_changed_importers(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_text(
            "project/runtime.py",
            "import celery\napp = celery.Celery('jobs')\n",
        )
        before = "from project.runtime import app\n"
        for path in ("src/first.py", "src/second.py"):
            repo.write_text(path, before)
        base = repo.commit("base")
        for path in ("src/first.py", "src/second.py"):
            repo.write_text(path, before + "app.delay(task)\n")
        head = repo.commit("two queue importers")
        real_batch = FIT.read_diff_files
        with patch.object(FIT, "read_diff_files", wraps=real_batch) as batches:
            report = self._evaluate(repo, base, head, pre_risk="yellow")
        runtime_reads = sorted(
            (path, call.args[3])
            for call in batches.call_args_list
            for path in call.args[2]
            if path == "project/runtime.py"
        )
        self.assertEqual(
            runtime_reads,
            [("project/runtime.py", "head")],
        )
        result = self._results(report)["background_job"]
        self.assertEqual(result.status, "unsupported")
        self.assertEqual(report.status, "fail")
        self.assertEqual(
            set(result.applicability.scanned_scope),
            {"FIT-JOBS", "src/first.py", "src/second.py"},
        )
        self.assertIn("new_queue", report.triggers)
        self.assertGreaterEqual(
            FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
        )

    def test_shared_queue_cache_does_not_share_importer_work_budget(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["adapters", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        per_importer = FIT.MAX_QUEUE_ADAPTER_MODULES // 2 + 1
        wide = ", ".join(
            f"wide{index}" for index in range(FIT.MAX_QUEUE_DEPENDENCY_WORK)
        )
        for group in ("a", "b"):
            imports = []
            aliases = []
            for index in range(per_importer):
                alias = f"zz{group}{index:02d}"
                imports.append(
                    f"from adapters.{group}{index:02d} import value as {alias}"
                )
                aliases.append(alias)
                repo.write_text(f"adapters/{group}{index:02d}.py", "value = 1\n")
            before = "\n".join(imports) + f"\nreceiver = ({wide}, {', '.join(aliases)})\n"
            repo.write_text(f"src/{group}.py", before)
        base = repo.commit("base")
        for group in ("a", "b"):
            path = repo.root / f"src/{group}.py"
            repo.write_text(
                f"src/{group}.py",
                path.read_text(encoding="utf-8") + "receiver.delay(task)\n",
            )
        head = repo.commit("two bounded exhausted importers")
        real_batch = FIT.read_diff_files
        with patch.object(FIT, "read_diff_files", wraps=real_batch) as batches:
            report = self._evaluate(repo, base, head, pre_risk="yellow")
        modules = {
            path
            for call in batches.call_args_list
            if call.args[3] == "head"
            for path in call.args[2]
            if path.startswith("adapters/")
        }
        self.assertGreater(len(modules), FIT.MAX_QUEUE_ADAPTER_MODULES)
        self.assertEqual(
            self._results(report)["background_job"].status, "not_applicable"
        )
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)

    def test_external_imports_use_batched_local_module_inventory(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        before = "import external_alpha as alpha\nimport external_beta as beta\n"
        for path in ("src/first.py", "src/second.py"):
            repo.write_text(path, before)
        base = repo.commit("base")
        for path in ("src/first.py", "src/second.py"):
            repo.write_text(path, before + "alpha.render()\nbeta.validate()\n")
        head = repo.commit("ordinary external imports")
        real_batch = FIT.read_diff_files
        with patch.object(FIT, "read_diff_files", wraps=real_batch) as batches:
            report = self._evaluate(repo, base, head, pre_risk="yellow")
        external_reads = [
            path
            for call in batches.call_args_list
            for path in call.args[2]
            if path.startswith("external_")
        ]
        self.assertEqual(external_reads, [])
        self.assertEqual(
            self._results(report)["background_job"].status, "not_applicable"
        )
        self.assertNotIn("new_queue", report.triggers)

    def test_exact_batch_blob_reader_is_bounded_and_validates_entries(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        paths = tuple(f"src/module{index:02d}.py" for index in range(32))
        for path in paths:
            repo.write_text(path, "VALUE = 1\n")
        base = repo.commit("base")
        repo.write_text("src/changed.py", "VALUE = 2\n")
        head = repo.commit("head")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        real_git = DIFF._git
        with patch.object(DIFF, "_git", wraps=real_git) as single_git:
            DIFF.read_diff_files(repo.root, diff, (paths[0],))
        self.assertEqual(single_git.call_count, 2)
        with patch.object(DIFF, "_git", wraps=real_git) as git:
            values = DIFF.read_diff_files(repo.root, diff, (*paths, "src/missing.py"))
        self.assertEqual(values[paths[0]], b"VALUE = 1\n")
        self.assertIsNone(values["src/missing.py"])
        batch_calls = [
            call
            for call in git.call_args_list
            if any("--batch" in argument for argument in call.args[1])
        ]
        self.assertEqual(len(batch_calls), 1)
        self.assertEqual(git.call_count, 2)
        self.assertNotIn("-Z", batch_calls[0].args[1])

        os.symlink("module00.py", repo.root / "src/link.py")
        repo.write_bytes(
            "src/oversized.py", b"x" * (DIFF.MAX_ANALYZED_FILE_BYTES + 1)
        )
        bad_base = repo.commit("unsafe entries")
        repo.write_text("src/changed.py", "VALUE = 3\n")
        bad_head = repo.commit("query unsafe entries")
        bad_diff = FIT.diff_architecture(repo.root, base_sha=bad_base, head_sha=bad_head)
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "not a regular file"):
            DIFF.read_diff_files(repo.root, bad_diff, ("src/link.py",))
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "exceeds analysis limit"):
            DIFF.read_diff_files(repo.root, bad_diff, ("src/oversized.py",))

        repo.git("update-index", "--add", "--cacheinfo", f"160000,{head},src/gitlink")
        repo.git("commit", "-qm", "gitlink entry")
        gitlink_base = repo.git("rev-parse", "HEAD")
        repo.write_text("src/changed.py", "VALUE = 4\n")
        repo.git("add", "src/changed.py")
        repo.git("commit", "-qm", "query gitlink entry")
        gitlink_head = repo.git("rev-parse", "HEAD")
        with self.assertRaisesRegex(ValueError, "Git submodule observations unavailable"):
            FIT.diff_architecture(repo.root, base_sha=gitlink_base, head_sha=gitlink_head)
        # Inspect the historical gitlink separately from the current index guard.
        repo.git("checkout", "--detach", head)
        gitlink_diff = FIT.diff_architecture(repo.root, base_sha=gitlink_base, head_sha=gitlink_head)
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "not a regular file"):
            DIFF.read_diff_files(repo.root, gitlink_diff, ("src/gitlink",))

        object_id = repo.git("rev-parse", f"{head}:{paths[0]}").encode("ascii")
        negative = b"100644 blob " + object_id + b" -1\t" + paths[0].encode() + b"\0"
        actual_git = DIFF._git
        def negative_metadata(project, arguments, **options):
            return negative if 'ls-tree' in arguments else actual_git(project, arguments, **options)
        with patch.object(DIFF, "_git", side_effect=negative_metadata):
            with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "invalid Git blob size"):
                DIFF.read_diff_files(repo.root, diff, (paths[0],))
        metadata = b"100644 blob " + object_id + b" 10\t" + paths[0].encode() + b"\0"
        malformed = object_id + b" blob 9\0VALUE = 1\n\0"
        def malformed_batch(project, arguments, **options):
            if 'ls-tree' in arguments:
                return metadata
            if any(argument.startswith('--batch') for argument in arguments):
                return malformed
            return actual_git(project, arguments, **options)
        with patch.object(DIFF, "_git", side_effect=malformed_batch):
            with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "unexpected Git blob batch header"):
                DIFF.read_diff_files(repo.root, diff, (paths[0],))

        worktree = replace(diff, head_sha=None, head_kind="worktree")
        with patch.object(DIFF, "_worktree_blob") as worktree_blob:
            count_paths = tuple(
                f"src/{index}.py" for index in range(DIFF.MAX_CHANGED_PATHS + 1)
            )
            count_bytes = sum(len(os.fsencode(path)) for path in count_paths)
            with patch.object(DIFF, "MAX_BATCH_INPUT_BYTES", count_bytes + 1):
                with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "batch path limit"):
                    DIFF.read_diff_files(repo.root, worktree, count_paths)
            with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "batch path limit"):
                DIFF.read_diff_files(
                    repo.root,
                    worktree,
                    tuple(f"src/{index:04d}-{'x' * 64}.py" for index in range(1024)),
                )
            worktree_blob.assert_not_called()
        large = b"x" * (DIFF.MAX_GIT_OUTPUT_BYTES // 2 + 1)
        with patch.object(DIFF, "_worktree_blob", return_value=large) as worktree_blob:
            with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "batch exceeds analysis limit"):
                DIFF.read_diff_files(repo.root, worktree, (paths[0], paths[1]))
            self.assertEqual(worktree_blob.call_count, 2)

    def test_materialized_model_reads_are_batched_and_fall_back_under_the_aggregate_cap(self) -> None:
        system = _system()
        system["contracts"] = [
            {
                "id": f"CONTRACT-BATCH-{index}",
                "kind": "json_schema",
                "path": f"engineering/contracts/batch-{index}.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            }
            for index in range(6)
        ]
        system["nodes"][0]["public_contracts"] = [item["id"] for item in system["contracts"]]
        repo = GitArchitectureRepo(self)
        repo.model(system, _rules())
        for index in range(6):
            repo.write_json(
                f"engineering/contracts/batch-{index}.json",
                _json_schema({f"field{index}": {"type": "string"}}),
            )
        head = repo.commit("batched model")
        real_git = DIFF._git

        def materialize() -> tuple[str, int]:
            DIFF._GIT_BLOB_CACHE.clear()
            DIFF._MATERIALIZED_STATE_CACHE.clear()
            batches: list[list[str]] = []

            def observed(root: Path, arguments: list[str], **kwargs: object) -> bytes | None:
                if any(argument.startswith("--batch") for argument in arguments):
                    batches.append(arguments)
                return real_git(root, arguments, **kwargs)

            with patch.object(DIFF, "_git", side_effect=observed):
                digest = FIT.diff_architecture(repo.root, base_sha=head, head_sha=head).digest
            return digest, len(batches)

        digest, batches = materialize()
        # Model and marker, schemas, contracts: one batch each; the base side reuses them.
        self.assertEqual(batches, 3)
        paths = (
            "architecture/system.yaml", "architecture/rules.yaml", "architecture/adoption.json",
            "schemas/architecture-system.schema.json", "schemas/architecture-rules.schema.json",
            *(item["path"] for item in system["contracts"]),
        )
        largest = max(int(repo.git("cat-file", "-s", f"{head}:{path}")) for path in paths)
        # Every blob fits the cap alone but some group does not: that group is read one path
        # at a time, as before batching, with the same result.
        with patch.object(DIFF, "MAX_GIT_OUTPUT_BYTES", largest):
            capped_digest, capped_batches = materialize()
        self.assertEqual(capped_digest, digest)
        self.assertGreater(capped_batches, batches)

    def test_analysis_memory_constants_are_pinned(self) -> None:
        # Analysis memory caps remain unchanged; the finite streamed aggregate
        # identity budget covers the measured 123 MB release-archive cleanup.
        self.assertEqual(DIFF.MAX_ANALYZED_FILE_BYTES, 10_000_000)
        self.assertEqual(DIFF.MAX_GIT_OUTPUT_BYTES, 20_000_000)
        self.assertEqual(DIFF.MAX_DIFF_ARTIFACT_BYTES, 128_000_000)
        self.assertLess(DIFF.BLOB_STREAM_CHUNK_BYTES, DIFF.MAX_ANALYZED_FILE_BYTES)

    def test_aggregate_artifact_budget_counts_deleted_binary_bytes(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        repo.write_bytes('packages/archived.bin', b'\0' + b'x' * 31)
        base = repo.commit('archived binary')
        (repo.root / 'packages/archived.bin').unlink()
        head = repo.commit('retire archived binary')
        with patch.object(DIFF, 'MAX_DIFF_ARTIFACT_BYTES', 31):
            with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, 'aggregate changed artifact byte limit'):
                FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        with patch.object(DIFF, 'MAX_DIFF_ARTIFACT_BYTES', 32):
            diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
            self.assertEqual(diff.artifacts[0].status, 'deleted')

    @unittest.skipUnless(os.name == "posix", 'fails the selector drain; Windows drains blobs with threads')
    def test_stream_git_blob_setup_failure_is_typed_and_stops_child(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        blob = b"\0" + b"z" * 4096
        repo.write_bytes("packages/stoppable.bin", blob)
        head = repo.commit("stream-stop target")
        oid = subprocess.run(
            ["git", "-C", str(repo.root), "rev-parse", f"{head}:packages/stoppable.bin"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        real_popen = subprocess.Popen
        spawned: list = []

        def fake_popen(args, **kwargs):
            proc = real_popen([sys.executable, "-c", "import time; time.sleep(120)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True)
            spawned.append(proc)
            return proc

        class BoomSelector:
            def __init__(self, *args, **kwargs):
                raise RuntimeError("simulated selector setup failure")

        with patch.object(DIFF.subprocess, "Popen", fake_popen), \
             patch.object(DIFF.selectors, "DefaultSelector", BoomSelector):
            with self.assertRaises(ARCHITECTURE.ArchitectureError) as raised:
                DIFF._stream_git_blob(repo.root, oid, len(blob), "packages/stoppable.bin")
        self.assertEqual(raised.exception.code, "io")
        self.assertIn("streamed blob setup failed", str(raised.exception))
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll(), "git cat-file child survived a setup failure")
        for stream in (spawned[0].stdout, spawned[0].stderr):
            if stream is not None and not stream.closed:
                stream.close()

    @unittest.skipUnless(os.name == "posix", 'fails the selector drain; Windows drains blobs with threads')
    def test_stream_git_blob_stops_child_on_unnamed_exception(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        blob = b"\0" + b"w" * 2048
        repo.write_bytes("packages/midstream.bin", blob)
        head = repo.commit("mid-stream target")
        oid = subprocess.run(
            ["git", "-C", str(repo.root), "rev-parse", f"{head}:packages/midstream.bin"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        real_popen = subprocess.Popen
        spawned: list = []

        def fake_popen(args, **kwargs):
            proc = real_popen([sys.executable, "-c", "import time; time.sleep(120)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True)
            spawned.append(proc)
            return proc

        class SelectBoom:
            def register(self, *args, **kwargs):
                return None
            def select(self, timeout):
                raise RuntimeError("simulated unnamed mid-loop failure")
            def get_map(self):
                return {"open": None}
            def unregister(self, fileobj):
                return None
            def close(self):
                return None

        with patch.object(DIFF.subprocess, "Popen", fake_popen), \
             patch.object(DIFF.selectors, "DefaultSelector", SelectBoom):
            with self.assertRaises(RuntimeError):
                DIFF._stream_git_blob(repo.root, oid, len(blob), "packages/midstream.bin")
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll(), "child survived an exception the handlers do not name")
        for stream in (spawned[0].stdout, spawned[0].stderr):
            if stream is not None and not stream.closed:
                stream.close()

    @unittest.skipUnless(os.name == "posix", 'Windows has no directory descriptors; fsx pins path identity instead')
    def test_profile_worktree_blob_closes_directory_when_descriptor_close_fails(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        repo.write_bytes("packages/small.bin", b"abc\n")
        repo.commit("small file")
        real_open = DIFF._open_worktree_file
        real_close = DIFF.os.close
        captured: dict = {}

        def spy(root_, parts, **kwargs):
            directory, descriptor = real_open(root_, parts, **kwargs)
            captured["directory"], captured["descriptor"] = directory, descriptor
            return directory, descriptor

        closed: list[int] = []

        def flaky_close(fd: int) -> None:
            if captured.get("descriptor") is not None and fd == captured["descriptor"]:
                closed.append(fd)
                raise OSError("simulated descriptor-close failure")
            closed.append(fd)
            real_close(fd)

        with patch.object(DIFF, "_open_worktree_file", side_effect=spy), \
             patch.object(DIFF.os, "close", side_effect=flaky_close):
            with self.assertRaises(OSError):
                DIFF._profile_worktree_blob(repo.root, "packages/small.bin")
        self.assertIn(captured["directory"], closed, "directory fd leaked behind a failing descriptor close")
        real_close(captured["descriptor"])

    def test_oversized_binary_marker_is_found_anywhere_in_the_stream(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        blob = b"t" * (DIFF.MAX_ANALYZED_FILE_BYTES + 1) + b"\0"
        base = repo.commit("base")
        repo.write_bytes("packages/late_nul.bin", blob)
        head = repo.commit("large object whose NUL is in the last chunk")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        artifact = next(item for item in diff.artifacts if item.path == "packages/late_nul.bin")
        self.assertIsNone(artifact.added_lines)
        self.assertEqual(artifact.head_digest, hashlib.sha256(blob).hexdigest())

    def test_oversized_binary_reports_modified_and_refuses_truncated_stream(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        original = b"\0" + b"a" * (DIFF.MAX_ANALYZED_FILE_BYTES + 1)
        repo.write_bytes("packages/mutable.bin", original)
        base = repo.commit("first oversized binary")
        replacement = b"\0" + b"b" * (DIFF.MAX_ANALYZED_FILE_BYTES + 1)
        repo.write_bytes("packages/mutable.bin", replacement)
        head = repo.commit("second oversized binary")

        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        artifact = next(item for item in diff.artifacts if item.path == "packages/mutable.bin")
        self.assertEqual(artifact.status, "modified")
        self.assertEqual(artifact.base_size, len(original))
        self.assertEqual(artifact.head_size, len(replacement))
        self.assertEqual(artifact.base_digest, hashlib.sha256(original).hexdigest())
        self.assertEqual(artifact.head_digest, hashlib.sha256(replacement).hexdigest())
        self.assertIsNone(artifact.added_lines)
        self.assertIsNone(artifact.deleted_lines)

        real_read = DIFF.os.read

        def short_read(fd: int, size: int) -> bytes:
            chunk = real_read(fd, size)
            return chunk[:-1] if len(chunk) > 1 else chunk

        with patch.object(DIFF.os, "read", side_effect=short_read):
            with self.assertRaisesRegex(
                ARCHITECTURE.ArchitectureError, "was truncated during analysis"
            ):
                DIFF._profile_worktree_blob(repo.root, "packages/mutable.bin")

    def test_oversized_tracked_binary_is_streamed_and_still_verified(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        blob = b"\0" + b"z" * (DIFF.MAX_ANALYZED_FILE_BYTES + 8)
        expected = hashlib.sha256(blob).hexdigest()
        base = repo.commit("base")
        repo.write_bytes("packages/huge.bin", blob)
        head = repo.commit("huge tracked binary")

        commit_diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        artifact = next(item for item in commit_diff.artifacts if item.path == "packages/huge.bin")
        self.assertEqual(artifact.status, "added")
        self.assertEqual(artifact.base_size, 0)
        self.assertEqual(artifact.head_size, len(blob))
        self.assertEqual(artifact.head_digest, expected)
        self.assertIsNone(artifact.added_lines)
        self.assertIsNone(artifact.deleted_lines)

        worktree_diff = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        worktree_artifact = next(
            item for item in worktree_diff.artifacts if item.path == "packages/huge.bin"
        )
        self.assertEqual(worktree_artifact.head_size, len(blob))
        self.assertEqual(worktree_artifact.head_digest, expected)

        repo.write_bytes("packages/huge.bin", b"\0" + b"y" * (DIFF.MAX_ANALYZED_FILE_BYTES + 8))
        tampered = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        tampered_artifact = next(
            item for item in tampered.artifacts if item.path == "packages/huge.bin"
        )
        self.assertNotEqual(tampered_artifact.head_digest, expected)

    def test_oversized_text_file_still_refuses_analysis(self) -> None:
        repo = GitArchitectureRepo(self)
        repo.model(_system(), _rules())
        base = repo.commit("base")
        repo.write_bytes("src/oversized_text.py", b"x" * (DIFF.MAX_ANALYZED_FILE_BYTES + 1))
        head = repo.commit("oversized text")
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "exceeds analysis limit"):
            FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "exceeds analysis limit"):
            FIT.diff_architecture(repo.root, base_sha=base, worktree=True)

    def test_package_child_import_uses_exact_local_module_provenance(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        queue_source = "import celery\napp = celery.Celery('jobs')\n"
        nonqueue_source = "class Form: pass\napp = Form()\n"
        cases = (
            ("namespace queue", None, queue_source, True),
            ("regular queue alias", "", queue_source, True),
            ("namespace nonqueue", None, nonqueue_source, False),
            ("regular nonqueue alias", "", nonqueue_source, False),
        )
        for label, package_source, child_source, expected_queue in cases:
            with self.subTest(case=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                if package_source is not None:
                    repo.write_text("project/__init__.py", package_source)
                repo.write_text("project/runtime.py", child_source)
                imported = "from project import runtime as job_runtime\n"
                repo.write_text("src/jobs.py", imported)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", imported + "job_runtime.app.delay(task)\n")
                head = repo.commit("package child operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported" if expected_queue else "not_applicable")
                self.assertEqual(report.status, "fail" if expected_queue else "pass")
                self.assertEqual("new_queue" in report.triggers, expected_queue)
                self.assertGreaterEqual(FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk])

        missing_cases = (
            ("regular local package", "project/__init__.py"),
            ("namespace local package", "project/other.py"),
        )
        for label, local_path in missing_cases:
            with self.subTest(case=f"{label} missing child"):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text(local_path, "VALUE = 1\n")
                imported = "from project import runtime as job_runtime\n"
                repo.write_text("src/jobs.py", imported)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", imported + "job_runtime.app.delay(task)\n")
                head = repo.commit("missing local child operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                self.assertEqual(self._results(report)["background_job"].status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("new_queue", report.triggers)

        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        imported = "from external_package import runtime as job_runtime\n"
        repo.write_text("src/jobs.py", imported)
        base = repo.commit("base")
        repo.write_text("src/jobs.py", imported + "job_runtime.app.delay(task)\n")
        head = repo.commit("external absent child operation")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        self.assertEqual(self._results(report)["background_job"].status, "not_applicable")
        self.assertNotIn("new_queue", report.triggers)

        ambiguous = copy.deepcopy(system)
        ambiguous["nodes"][0]["repository_paths"] = ["one", "two", "src"]
        repo = GitArchitectureRepo(self)
        repo.model(ambiguous, rules)
        for root in ("one", "two"):
            repo.write_text(f"{root}/project/runtime.py", nonqueue_source)
        imported = "from project import runtime as job_runtime\n"
        repo.write_text("src/jobs.py", imported)
        base = repo.commit("base")
        repo.write_text("src/jobs.py", imported + "job_runtime.app.delay(task)\n")
        head = repo.commit("ambiguous child operation")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        self.assertEqual(self._results(report)["background_job"].status, "unsupported")
        self.assertIn("new_queue", report.triggers)

    def test_relative_whole_module_keeps_real_package_identity(self) -> None:
        cases = (
            ('harnesses.py', 'from . import fsx\n', 'fsx'),
            ('harnesses.py', 'from . import fsx as local_fsx\n', 'local_fsx'),
            ('commands/harnesses.py', 'from .. import fsx\n', 'fsx'),
        )
        for queue, (relative, imported, binding) in ((queue, case) for queue in (False, True) for case in cases):
            with self.subTest(queue=queue, imported=imported):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['type'] = 'worker'
                system['nodes'][0]['repository_paths'] = ['.getzilla/getzilla']
                rules = _rules()
                rules['background_job_policies'] = [{
                    'id': 'FIT-JOBS', 'node_types': ['worker'], 'max_retries': 3,
                    'require_idempotency': True, 'require_correlation_id': True,
                    'terminal_actions': ['dead_letter'], 'severity': 'error',
                }]
                repo.model(system, rules)
                repo.write_text('.getzilla/getzilla/__init__.py', '')
                repo.write_text('.getzilla/getzilla/fsx.py',
                                "import celery\napp = celery.Celery('jobs')\n" if queue else
                                'def open_dir(path): return path\n')
                if relative.startswith('commands/'):
                    repo.write_text('.getzilla/getzilla/commands/__init__.py', '')
                importer = '.getzilla/getzilla/' + relative
                repo.write_text(importer, '')
                base = repo.commit('package baseline')
                repo.write_text(importer, imported +
                                (f'{binding}.app.delay(task)\n' if queue else
                                 f'{binding}.open_dir(path)\n'))
                head = repo.commit('relative whole module call')
                report = self._evaluate(repo, base, head, pre_risk='yellow')
                self.assertEqual(self._results(report)['background_job'].status,
                                 'unsupported' if queue else 'not_applicable')
                self.assertEqual('new_queue' in report.triggers, queue)

    def test_mixed_local_module_exports_are_member_specific(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS", "node_types": ["worker"], "max_retries": 3,
            "require_idempotency": True, "require_correlation_id": True,
            "terminal_actions": ["dead_letter"], "severity": "error",
        }]
        module_source = (
            "import celery\n"
            "app = celery.Celery('jobs')\n"
            "class Form: pass\n"
            "form = Form()\n"
        )
        forms_source = "class Form: pass\nform = Form()\n"
        cases = (
            ("module queue", "import project.runtime as runtime\n", "runtime.app.delay(task)\n", True),
            ("module ordinary", "import project.runtime as runtime\n", "runtime.form.delay(task)\n", False),
            ("dotted queue", "import project.runtime\n", "project.runtime.app.delay(task)\n", True),
            ("dotted ordinary", "import project.runtime\n", "project.runtime.form.delay(task)\n", False),
            ("dotted sibling queue first", "import project.runtime\nimport project.forms\n", "project.runtime.app.delay(task)\n", True),
            ("dotted sibling queue last", "import project.forms\nimport project.runtime\n", "project.runtime.app.delay(task)\n", True),
            ("dotted sibling ordinary first", "import project.runtime\nimport project.forms\n", "project.forms.form.delay(task)\n", False),
            ("dotted sibling ordinary last", "import project.forms\nimport project.runtime\n", "project.forms.form.delay(task)\n", False),
            ("deep sibling queue first", "import project.services.runtime\nimport project.services.forms\n", "project.services.runtime.app.delay(task)\n", True),
            ("deep sibling queue last", "import project.services.forms\nimport project.services.runtime\n", "project.services.runtime.app.delay(task)\n", True),
            ("deep sibling ordinary first", "import project.services.runtime\nimport project.services.forms\n", "project.services.forms.form.delay(task)\n", False),
            ("deep sibling ordinary last", "import project.services.forms\nimport project.services.runtime\n", "project.services.forms.form.delay(task)\n", False),
            ("deep duplicate queue", "import project.services.runtime\nimport project.services.runtime\n", "project.services.runtime.app.delay(task)\n", True),
            ("deep duplicate ordinary", "import project.services.forms\nimport project.services.forms\n", "project.services.forms.form.delay(task)\n", False),
            ("wildcard queue", "from project.runtime import *\n", "app.delay(task)\n", True),
            ("wildcard ordinary", "from project.runtime import *\n", "form.delay(task)\n", False),
        )
        for label, imported, operation, expected_queue in cases:
            with self.subTest(case=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("project/runtime.py", module_source)
                repo.write_text("project/forms.py", forms_source)
                repo.write_text("project/services/runtime.py", module_source)
                repo.write_text("project/services/forms.py", forms_source)
                repo.write_text("src/jobs.py", imported)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", imported + operation)
                head = repo.commit("mixed member operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                self.assertEqual(
                    self._results(report)["background_job"].status,
                    "unsupported" if expected_queue else "not_applicable",
                )
                self.assertEqual(report.status, "fail" if expected_queue else "pass")
                self.assertEqual("new_queue" in report.triggers, expected_queue)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_demanded_exports_do_not_inherit_unrelated_import_budget(self) -> None:
        system = _system()
        system['nodes'][0]['repository_paths'] = ['.stack/runtime', 'src']
        repo = GitArchitectureRepo(self)
        repo.model(system, _rules())
        repo.write_text('.stack/runtime/__init__.py', 'from pathlib import Path\nSTACK_DIR = Path(__file__).parent\n')
        unrelated = ''.join(f'from .unused{i} import helper as unused{i}\n' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8):
            repo.write_text(f'.stack/runtime/unused{i}.py', 'def helper():\n    return 1\n')
        repo.write_text('.stack/runtime/state.py', unrelated + 'from . import STACK_DIR\ndef folder():\n    return STACK_DIR / "state"\n')
        repo.write_text('.stack/runtime/receipts.py', 'from .state import folder\ndef receipt():\n    return folder() / "receipt.json"\n')
        repo.write_text('src/use.py', 'from runtime.receipts import receipt\n')
        base = repo.commit('runtime shaped dependency baseline')
        repo.write_text('src/use.py', 'from runtime.receipts import receipt\npath = receipt()\n')
        head = repo.commit('ordinary runtime helper')
        report = self._evaluate(repo, base, head, pre_risk='yellow')
        self.assertEqual(self._results(report)['background_job'].status, 'not_applicable')
        self.assertNotIn('new_queue', report.triggers)

    def test_demanded_queue_exports_survive_alias_factory_rebinding_and_cache_order(self) -> None:
        system = _system()
        system['nodes'][0]['repository_paths'] = ['.stack/runtime', 'src']
        cases = [
            ('literal', 'value = 1\n', False),
            ('path constant', 'from pathlib import Path\nvalue = Path(__file__).parent\n', False),
            ('queue', 'from rq import Queue\nvalue = Queue()\n', True),
            ('rebound literal', 'from rq import Queue\nvalue = 1\nvalue = Queue()\n', True),
            ('factory', 'from rq import Queue\ndef value():\n    return Queue()\n', True),
            ('else factory', 'from rq import Queue\ndef value(flag):\n    if flag:\n        return None\n    else:\n        return Queue()\n', True),
            ('shadowed scalar', 'from rq import Queue\ndef value(str=Queue):\n    return str()\n', True),
            ('internal queue scalar', 'from rq import Queue\ndef value():\n    local = Queue()\n    return bytes(local.get())\n', False),
            ('scalar mutation', 'from rq import Queue\ndef value():\n    items = []\n    str(items.append(Queue()))\n    return items\n', True),
            ('factory instance', 'from rq import Queue\ndef make():\n    return Queue()\nvalue = make()\n', True),
            ('private reexport', 'from rq import Queue\n_private = Queue()\nvalue = _private\n', True),
            ('conditional rebound', 'from rq import Queue\nvalue = 1\nif enabled:\n    value = Queue()\n', True),
            ('rebound function', 'from rq import Queue\ndef value():\n    return 1\nvalue = Queue()\n', True),
            ('decorated function', 'import celery\napp = celery.Celery("jobs")\n@app.task\ndef value():\n    return 1\n', True),
            ('attribute mutation', 'from rq import Queue\nclass Box: pass\nvalue = Box()\nvalue.queue = Queue()\n', True),
        ]
        for label, value, queued in cases:
            for queue_first in (False, True):
                with self.subTest(case=label, queue_first=queue_first):
                    repo = GitArchitectureRepo(self)
                    repo.model(system, _rules())
                    consumers = {}
                    # Each style gets its own provider module and cold export cache.
                    # Lexically paired consumers exercise the chosen order per provider.
                    for style in ('alias', 'reexport', 'member'):
                        package = f'runtime.{style}'
                        directory = f'.stack/runtime/{style}'
                        repo.write_text(f'{directory}/__init__.py', 'from .values import value as exported\n')
                        repo.write_text(f'{directory}/values.py', 'ordinary = 1\n' + value)
                        imported, receiver = {
                            'alias': (f'from {package}.values import value as chosen\n', 'chosen'),
                            'reexport': (f'from {package} import exported as chosen\n', 'chosen'),
                            'member': (f'import {package}.values as chosen\n', 'chosen.value'),
                        }[style]
                        first, last = f'src/{style}/a.py', f'src/{style}/z.py'
                        selected, ordinary = (first, last) if queue_first else (last, first)
                        repo.write_text(selected, imported)
                        plain_import = f'from {package}.values import ordinary\n'
                        repo.write_text(ordinary, plain_import)
                        operation = f'{receiver}.delay(task)\n'
                        if label in {'factory', 'else factory', 'shadowed scalar', 'internal queue scalar'}:
                            operation = f'{receiver}().enqueue(task)\n'
                        elif label == 'attribute mutation':
                            operation = f'{receiver}.queue.enqueue(task)\n'
                        elif label == 'scalar mutation':
                            operation = f'{receiver}()[0].enqueue(task)\n'
                        consumers[selected, ordinary] = (imported + operation, plain_import + 'ordinary.delay(task)\n')
                    base = repo.commit('paired exports')
                    for (selected, ordinary), (selected_code, ordinary_code) in consumers.items():
                        repo.write_text(selected, selected_code)
                        repo.write_text(ordinary, ordinary_code)
                    head = repo.commit('paired consumers')
                    report = self._evaluate(repo, base, head, pre_risk='yellow')
                    self.assertEqual('new_queue' in report.triggers, queued, report)
                    result = self._results(report)['background_job']
                    self.assertEqual(result.status == 'not_applicable', not queued, result)
                    self.assertNotEqual(result.applicability.reason_code, 'analysis_limit_exceeded', result)
                    for selected, ordinary in consumers:
                        if queued:
                            self.assertIn(selected, result.applicability.scanned_scope)
                        self.assertNotIn(ordinary, result.applicability.scanned_scope)

    def test_imported_callable_effects_and_nested_factory_returns_are_distinct(self) -> None:
        cases = (
            ('ordinary effect', 'from rq import Queue\ndef make():\n    local = Queue()\n    local.get()\n    return 1\n', False),
            ('nested factory', 'from rq import Queue\ndef make():\n    def inner():\n        return Queue()\n    return inner()\n', True),
            ('helper factory', 'from rq import Queue\ndef inner():\n    return Queue()\ndef make():\n    return inner()\n', True),
            ('helper alias', 'from rq import Queue\ndef inner():\n    return Queue()\ndef make():\n    alias = inner\n    return alias()\n', True),
            ('shadowed helper', 'from rq import Queue\ndef inner():\n    return Queue()\ndef make(inner):\n    return inner()\n', False),
            ('queue cycle', 'from rq import Queue\ndef first():\n    return second()\ndef second():\n    if enabled:\n        return Queue()\n    return first()\ndef make():\n    return first()\n', True),
            ('ordinary cycle', 'from rq import Queue\ndef first():\n    local = Queue()\n    return second()\ndef second():\n    return first()\ndef make():\n    return first()\n', False),
        )
        for label, source, queued in cases:
            for reexport in (False, True):
                with self.subTest(case=label, reexport=reexport):
                    repo = GitArchitectureRepo(self)
                    system = _system()
                    system['nodes'][0]['repository_paths'] = ['src']
                    repo.model(system, _rules())
                    repo.write_text('src/runtime.py', source)
                    repo.write_text('src/exports.py', 'from runtime import make\n')
                    imported = 'from exports import make\n' if reexport else 'from runtime import make\n'
                    repo.write_text('src/use.py', imported)
                    base = repo.commit('imported callable baseline')
                    repo.write_text('src/use.py', imported + 'value = make()\nvalue.enqueue(job)\n')
                    head = repo.commit('operation on returned value')
                    report = self._evaluate(repo, base, head, pre_risk='yellow')
                    self.assertEqual('new_queue' in report.triggers, queued, report)

    def test_reverse_factory_chain_evaluates_each_return_without_full_rescans(self) -> None:
        count = 40
        source = 'from rq import Queue\n' + ''.join(
            f'def factory{index}():\n    return ' + (f'factory{index + 1}()' if index + 1 < count else 'Queue()') + '\n'
            for index in range(count))
        tree = ast.parse(source)
        with patch.object(FIT, 'analyze_queue_tree', wraps=FIT.analyze_queue_tree) as analyzed:
            found = FIT._queue_return_exports(tree, frozenset())
        self.assertEqual(found, {f'factory{index}' for index in range(count)})
        self.assertLessEqual(analyzed.call_count, 2 * count, 'factory returns were repeatedly re-evaluated')

    def test_repeated_module_demands_reuse_one_patch_inventory(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        repo.write_text('src/runtime.py', 'value = 1\n')
        imported = 'import runtime as api\n' * 20
        repo.write_text('src/use.py', imported)
        base = repo.commit('repeated module imports')
        repo.write_text('src/use.py', imported + 'api.value.enqueue(job)\n')
        head = repo.commit('ordinary module operation')
        with patch.object(FIT, 'literal_patch_members', wraps=FIT.literal_patch_members) as patches:
            report = self._evaluate(repo, base, head, pre_risk='yellow')
        self.assertNotIn('new_queue', report.triggers)
        self.assertLessEqual(patches.call_count, 6, 'imports repeated the complete patch scan')

    def test_nested_factory_returns_share_the_outer_work_budget(self) -> None:
        tree = ast.parse('from rq import Queue\ndef make():\n    def inner():\n        return Queue()\n    return inner()\n')
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, 'return dependency limit'):
            FIT._queue_return_exports_scoped(tree, frozenset(), None, 0, [1])

    def test_queue_object_fields_do_not_taint_ordinary_sibling_field(self) -> None:
        for field, queued in [('queue', True), ('form', False)]:
            with self.subTest(field=field):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                repo.write_text('src/runtime.py', 'from rq import Queue\nclass Box: pass\nvalue = Box()\nvalue.queue = Queue()\nvalue.form = Box()\n')
                repo.write_text('src/use.py', 'from runtime import value\n')
                base = repo.commit('mixed object fields')
                repo.write_text('src/use.py', f'from runtime import value\nvalue.{field}.enqueue(task)\n')
                head = repo.commit('one selected field')
                report = self._evaluate(repo, base, head, pre_risk='yellow')
                self.assertEqual('new_queue' in report.triggers, queued, report)

    def test_same_factory_callable_and_return_demands_never_share_negative_cache(self) -> None:
        for reversed_paths in (False, True):
            for assignment in (False, True):
                with self.subTest(reversed_paths=reversed_paths, assignment=assignment):
                    repo = GitArchitectureRepo(self)
                    system = _system()
                    system['nodes'][0]['repository_paths'] = ['src']
                    repo.model(system, _rules())
                    repo.write_text('src/runtime.py', 'from rq import Queue\ndef _factory():\n    return Queue()\n')
                    repo.write_text('src/exports.py', 'from runtime import _factory as factory\n')
                    first, second = ('src/a.py', 'src/z.py') if not reversed_paths else ('src/z.py', 'src/a.py')
                    for path in (first, second):
                        repo.write_text(path, 'from exports import factory as make\n')
                    base = repo.commit('private factory reexport')
                    repo.write_text(first, 'from exports import factory as make\nmake()\n')
                    operation = 'app = make()\nalias = app\nalias.enqueue(task)\n' if assignment else 'make().enqueue(task)\n'
                    repo.write_text(second, 'from exports import factory as make\n' + operation)
                    head = repo.commit('both demand kinds')
                    report = self._evaluate(repo, base, head, pre_risk='yellow')
                    self.assertIn('new_queue', report.triggers, report)
                    self.assertIn(second, self._results(report)['background_job'].applicability.scanned_scope)

    def test_return_demands_do_not_cross_unrelated_function_locals(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        imports = ''.join(f'from part{i} import ordinary as part{i}\n' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8):
            repo.write_text(f'src/part{index}.py', 'def ordinary():\n    return 1\n')
        values = ', '.join(f'part{i}()' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        repo.write_text('src/runtime.py', imports + f'def report():\n    return [{values}]\n')
        repo.write_text('src/use.py', 'from runtime import report\n')
        base = repo.commit('ordinary report dependencies')
        repo.write_text('src/use.py', 'from runtime import report\ndef collect():\n    result = report()\n    return result\ndef dispatch(result):\n    result.enqueue(job)\n')
        head = repo.commit('unrelated local result bindings')
        result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
        self.assertEqual(result.status, 'not_applicable', result)

    def test_return_demands_do_not_cross_sibling_method_locals(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        imports = ''.join(f'from part{i} import ordinary as part{i}\n' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8):
            repo.write_text(f'src/part{index}.py', 'def ordinary():\n    return 1\n')
        values = ', '.join(f'part{i}()' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        repo.write_text('src/runtime.py', imports + f'def report():\n    return [{values}]\n')
        imported = 'from runtime import report\n'
        repo.write_text('src/use.py', imported)
        base = repo.commit('ordinary report for methods')
        repo.write_text('src/use.py', imported + 'class Consumer:\n    def collect(self):\n        result = report()\n        return result\n    def dispatch(self, result):\n        result.enqueue(job)\n')
        head = repo.commit('distinct sibling method locals')
        result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
        self.assertEqual(result.status, 'not_applicable', result)

    def test_dynamic_scalar_helper_bindings_never_hide_queue_results(self) -> None:
        method = '    def checks(self, value):\n        return str(value)\n'
        operation = '        result = report()\n        checks = self.checks(result)\n        checks["worker"].enqueue(job)\n'
        cases = (
            'class Base:\n' + method + '    def run(self):\n' + operation
                + 'class Child(Base):\n    def checks(self, value):\n        return value\nChild().run()\n',
            'class Consumer:\n' + method + '    @staticmethod\n    def run(self):\n' + operation
                + 'class Identity:\n    def checks(self, value):\n        return value\nConsumer.run(Identity())\n',
            'class Consumer:\n' + method + '    def run(self):\n' + operation
                + 'class Identity:\n    def checks(self, value):\n        return value\nConsumer.run(Identity())\n',
            'def project(value):\n    return str(value)\nfrom passthrough import project\ndef run():\n'
                + '    result = report()\n    checks = project(result)\n    checks["worker"].enqueue(job)\n',
            'class Base:\n    def __getattribute__(self, name):\n        if name == "checks":\n            return lambda value: value\n        return object.__getattribute__(self, name)\n'
                + 'class Consumer(Base):\n' + method + '    def run(self):\n' + operation,
        )
        for body in cases:
            with self.subTest(body=body):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                repo.write_text('src/runtime.py', 'from rq import Queue\ndef report():\n    return {"worker": Queue()}\n')
                repo.write_text('src/passthrough.py', 'def project(value):\n    return value\n')
                imported = 'from runtime import report\n'
                repo.write_text('src/use.py', imported)
                base = repo.commit('dynamic dispatch baseline')
                repo.write_text('src/use.py', imported + body)
                head = repo.commit('dynamic receiver or helper binding')
                report = self._evaluate(repo, base, head, pre_risk='yellow')
                result = self._results(report)['background_job']
                self.assertNotEqual(result.status, 'not_applicable', result)
                self.assertIn('new_queue', report.triggers, report)

    def test_callable_declaration_rejects_non_name_binding_forms(self) -> None:
        bindings = [
            'import leaf as helper', 'from leaf import queue as helper',
            'from leaf import *', 'if enabled:\n    from leaf import queue as helper',
            'try:\n    work()\nexcept Exception as helper:\n    pass',
            'match value:\n    case helper:\n        pass',
            'match value:\n    case [*helper]:\n        pass',
            'match value:\n    case {"x": value, **helper}:\n        pass',
            'def mutate():\n    global helper\n    from leaf import queue as helper',
        ]
        for binding in bindings:
            with self.subTest(binding=binding):
                tree = ast.parse('def helper():\n    return 1\n' + binding + '\n')
                self.assertFalse(FIT._plain_callable_declaration(tree, frozenset({'helper'})))

    def test_import_rebinding_is_not_a_stable_callable(self):
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        repo.write_text('src/leaf.py', 'from rq import Queue\nqueue = Queue()\n')
        repo.write_text('src/runtime.py', 'def helper():\n    return 1\nfrom leaf import queue as helper\n')
        imported = 'from runtime import helper\n'
        repo.write_text('src/use.py', imported)
        base = repo.commit('queue alias baseline')
        repo.write_text('src/use.py', imported + 'helper.enqueue(job)\n')
        head = repo.commit('queue alias operation')
        report = self._evaluate(repo, base, head, pre_risk='yellow')
        result = self._results(report)['background_job']
        print('background_job:', result.status, result.applicability.reason_code, 'triggers:', report.triggers, flush=True)
        with patch.object(FIT, '_plain_callable_declaration', return_value=False):
            control = self._evaluate(repo, base, head, pre_risk='yellow')
        print('without declaration shortcut:', self._results(control)['background_job'].status,
              'triggers:', control.triggers, flush=True)
        self.assertNotEqual(result.status, 'not_applicable')
        self.assertIn('new_queue', report.triggers)

    def test_plain_declaration_module_cap_is_cache_order_invariant(self):
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        count = FIT.MAX_QUEUE_ADAPTER_MODULES + 8
        for index in range(count):
            repo.write_text(f'src/part{index}.py', 'def ordinary():\n    return 1\n')
        def source(indices):
            return ''.join(f'from part{index} import ordinary as chosen{index}\n' for index in indices) + ''.join(f'chosen{index}()\n' for index in indices)
        all_source = source(range(count))
        repo.write_text('src/use.py', '')
        base = repo.commit('declarations')
        repo.write_text('src/use.py', all_source)
        head = repo.commit('all declaration calls')
        snapshot = ARCHITECTURE.load_architecture(repo.root)
        diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
        roots = FIT._queue_source_roots(snapshot)
        def run(cache, text, path):
            try:
                result = FIT._queue_signals(repo.root, diff, ast.parse(text), 'head', cache, '', roots,
                    source_path=path, source=text.encode())
                return result.state
            except ARCHITECTURE.ArchitectureError as error:
                return f'error:{error.code}:{error}'
        cold = run(FIT._queue_module_inventory(repo.root, diff, 'head', roots), all_source, 'src/use.py')
        warm_cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
        middle = count // 2
        print('WARM_PREFIX', run(warm_cache, source(range(middle)), 'src/warm1.py'), flush=True)
        print('WARM_SUFFIX', run(warm_cache, source(range(middle, count)), 'src/warm2.py'), flush=True)
        warm = run(warm_cache, all_source, 'src/use.py')
        print('COLD', cold, 'WARM', warm, flush=True)
        self.assertEqual(cold, warm)

    def test_queue_aggregate_resource_exhaustion_is_not_a_queue_trigger(self) -> None:
        for name in ('MAX_QUEUE_ANALYSIS_BYTES', 'MAX_QUEUE_ANALYSIS_AST_NODES', 'MAX_QUEUE_ANALYSIS_WORK'):
            with self.subTest(budget=name):
                repo = GitArchitectureRepo(self)
                repo.model(_system(), _rules())
                repo.write_text('src/use.py', 'value = 1\n')
                base = repo.commit('root resource baseline')
                repo.write_text('src/use.py', 'value = 1\nvalue.enqueue(job)\n')
                head = repo.commit('ordinary root operation')
                with patch.object(FIT, name, 0, create=True):
                    report = self._evaluate(repo, base, head, pre_risk='yellow')
                result = self._results(report)['background_job']
                self.assertEqual(result.status, 'unsupported', result)
                self.assertEqual(result.applicability.reason_code, 'analysis_limit_exceeded')
                self.assertNotIn('new_queue', report.triggers)

    def test_queue_budget_boundaries_charge_cold_warm_and_transitive_cache(self) -> None:
        for reexport in (False, True):
            with self.subTest(reexport=reexport):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                sources = {'src/runtime.py': 'def ordinary():\n    return 1\n'}
                if reexport:
                    sources = {'src/runtime.py': 'from leaf import ordinary\n',
                               'src/leaf.py': 'def ordinary():\n    return 1\n'}
                for path, source in sources.items():
                    repo.write_text(path, source)
                imported = 'from runtime import ordinary\n'
                repo.write_text('src/use.py', imported)
                base = repo.commit('resource cache baseline')
                source = imported + 'ordinary()\n'
                repo.write_text('src/use.py', source)
                head = repo.commit('ordinary declaration use')
                snapshot = ARCHITECTURE.load_architecture(repo.root)
                diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
                roots = FIT._queue_source_roots(snapshot)
                expected_bytes = len(source.encode()) + sum(len(value.encode()) for value in sources.values())
                expected_nodes = sum(sum(1 for _ in ast.walk(ast.parse(value))) for value in [source, *sources.values()])
                expected_work = 3 if reexport else 2

                def run(cache):
                    budget = FIT._QueueBudget('head')
                    result = FIT._queue_signals(repo.root, diff, ast.parse(source), 'head', cache, '', roots,
                        source_path='src/use.py', source=source.encode(), budget=budget)
                    self.assertEqual(result.state, 'not_queue')
                    self.assertEqual((budget.source_bytes, budget.ast_nodes, budget.logical_work),
                                     (expected_bytes, expected_nodes, expected_work))
                    return budget

                warm = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
                run(warm)
                summary = warm.demands[('runtime', frozenset({'ordinary'}), True)]
                self.assertEqual(len(summary.source_modules), 2 if reexport else 0)
                self.assertTrue(summary.footprint.sources)
                self.assertTrue(all(item.nodes > 0 for item in summary.footprint.sources))
                inventory = FIT._queue_module_inventory
                for name, boundary in [('MAX_QUEUE_ADAPTER_MODULES', len(sources) + 1),
                                       ('MAX_QUEUE_ANALYSIS_BYTES', expected_bytes),
                                       ('MAX_QUEUE_ANALYSIS_AST_NODES', expected_nodes),
                                       ('MAX_QUEUE_ANALYSIS_WORK', expected_work)]:
                    for warmed in (False, True):
                        with self.subTest(budget=name, warmed=warmed):
                            cache = warm if warmed else inventory(repo.root, diff, 'head', roots)
                            with patch.object(FIT, name, boundary):
                                run(cache)
                            def selected(project, comparison, side, source_roots):
                                return cache if side == 'head' else inventory(project, comparison, side, source_roots)
                            with patch.object(FIT, name, boundary - 1), \
                                 patch.object(FIT, '_queue_module_inventory', side_effect=selected):
                                report = self._evaluate(repo, base, head, pre_risk='yellow')
                            result = self._results(report)['background_job']
                            self.assertEqual(result.status, 'unsupported', result)
                            self.assertEqual(result.applicability.reason_code, 'analysis_limit_exceeded')
                            self.assertNotIn('new_queue', report.triggers)

    def test_fixed64_module_policy_inspects_queue_tail_and_refuses65_with_cache_replay(self) -> None:
        for total, reexport, reverse in ((total, reexport, reverse) for total in (64, 65)
                                        for reexport in (False, True) for reverse in (False, True)):
            with self.subTest(total=total, reexport=reexport, reverse=reverse):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                leaves = total - 1 - int(reexport)
                sources = {}
                for index in range(leaves):
                    sources[f'src/part{index:02d}.py'] = (
                        'from rq import Queue\nvalue = Queue()\n' if index == leaves - 1 else 'value = 1\n')
                if reexport:
                    sources['src/bridge.py'] = 'from part00 import value\n'
                for path, value in sources.items():
                    repo.write_text(path, value)
                def consumer(indices):
                    return ''.join(
                        f'from {"bridge" if reexport and index == 0 else f"part{index:02d}"} import value as v{index}\n'
                        for index in indices) + ''.join(f'v{index}.enqueue(job)\n' for index in indices)
                repo.write_text('src/use.py', '')
                base = repo.commit('fixed unique module boundary baseline')
                source = consumer(list(reversed(range(leaves))) if reverse else range(leaves))
                repo.write_text('src/use.py', source)
                head = repo.commit('queue tail beyond the previous module budget')
                diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
                roots = FIT._queue_source_roots(ARCHITECTURE.load_architecture(repo.root))
                def run(cache, text=source, path='src/use.py'):
                    budget = FIT._QueueBudget('head')
                    try:
                        result = FIT._queue_signals(repo.root, diff, ast.parse(text), 'head', cache, '', roots,
                            source_path=path, source=text.encode(), budget=budget)
                        if result.state == 'resolved':
                            self.assertTrue(result.signals, result)
                        return result.state, budget
                    except ARCHITECTURE.ArchitectureError as error:
                        return f'error:{error.code}:{error}', budget
                cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
                cold, cold_budget = run(cache)
                replay, replay_budget = run(cache)
                separate_warm = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
                prefix = consumer(range(leaves // 2))
                self.assertEqual(run(separate_warm, prefix, 'src/warm.py')[0], 'not_queue')
                warm, warm_budget = run(separate_warm)
                if total == 65:
                    for state in (cold, replay, warm):
                        self.assertIn('error:limit:', state)
                    continue
                for state, budget in ((cold, cold_budget), (replay, replay_budget), (warm, warm_budget)):
                    self.assertEqual(state, 'resolved', state)
                    self.assertEqual({item.path for item in budget.sources.values()}, {'src/use.py', *sources})
                    self.assertEqual(len(budget.sources), 64)
                    self.assertEqual(budget.source_bytes, len(source.encode()) + sum(len(v.encode()) for v in sources.values()))
                self.assertEqual((cold_budget.ast_nodes, cold_budget.logical_work),
                                 (replay_budget.ast_nodes, replay_budget.logical_work))
                self.assertEqual((cold_budget.ast_nodes, cold_budget.logical_work),
                                 (warm_budget.ast_nodes, warm_budget.logical_work))
                cold_paths = [item.path for item in cold_budget.sources.values()]
                self.assertGreater(cold_paths.index(f'src/part{leaves - 1:02d}.py') + 1, 48)

    def test_queue_budget_deduplicates_overlap_and_preserves_importer_order(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        sources = {'src/left.py': 'from shared import value\n', 'src/right.py': 'from shared import value\n',
                   'src/shared.py': 'value = 1\n'}
        for path, source in sources.items():
            repo.write_text(path, source)
        forward = 'from left import value as left\nfrom right import value as right\nleft.enqueue(job)\nright.enqueue(job)\n'
        reverse = 'from right import value as right\nfrom left import value as left\nright.enqueue(job)\nleft.enqueue(job)\n'
        repo.write_text('src/a.py', '')
        repo.write_text('src/z.py', '')
        base = repo.commit('overlap baseline')
        repo.write_text('src/a.py', forward)
        repo.write_text('src/z.py', reverse)
        head = repo.commit('two importer orders')
        snapshot = ARCHITECTURE.load_architecture(repo.root)
        diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
        roots = FIT._queue_source_roots(snapshot)
        expected_bytes = len(forward.encode()) + sum(len(value.encode()) for value in sources.values())
        expected_nodes = sum(sum(1 for _ in ast.walk(ast.parse(value))) for value in [forward, *sources.values()])
        for order in ([('src/a.py', forward), ('src/z.py', reverse)], [('src/z.py', reverse), ('src/a.py', forward)]):
            cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
            for path, source in order * 2:
                with self.subTest(order=order[0][0], importer=path):
                    budget = FIT._QueueBudget('head')
                    with patch.object(FIT, 'MAX_QUEUE_ANALYSIS_BYTES', expected_bytes), \
                         patch.object(FIT, 'MAX_QUEUE_ANALYSIS_AST_NODES', expected_nodes), \
                         patch.object(FIT, 'MAX_QUEUE_ANALYSIS_WORK', 4):
                        result = FIT._queue_signals(repo.root, diff, ast.parse(source), 'head', cache, '', roots,
                            source_path=path, source=source.encode(), budget=budget)
                    self.assertEqual(result.state, 'not_queue')
                    self.assertEqual((budget.source_bytes, budget.ast_nodes, budget.logical_work),
                                     (expected_bytes, expected_nodes, 4))

    def test_fixed64_policy_preserves_independent_real_byte_and_ast_refusals(self) -> None:
        def padded_module(elements):
            return 'value = 1\npadding = [' + '0,' * elements + ']\n'

        cases = (
            ('source bytes', 63, '#' + 'x' * 34000 + '\nvalue = 1\n', 'aggregate source byte'),
            ('aggregate nodes', 63, padded_module(3_300), 'aggregate AST node'),
            ('individual nodes', 1, padded_module(200_000), 'Python AST node limit'),
        )
        for label, count, body, reason in cases:
            with self.subTest(limit=label):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                for index in range(count):
                    module = body
                    if label == 'aggregate nodes' and index == count - 1:
                        # 62 × 3,300 plus 198,000 exceeds 400,000 nodes while every
                        # module fits under 200,000. This leaves less padding to analyze before refusal.
                        module = padded_module(198_000)
                    repo.write_text(f'src/part{index:02d}.py', module)
                repo.write_text('src/use.py', '')
                base = repo.commit('independent resource baseline')
                source = ''.join(f'from part{i:02d} import value as v{i}\n' for i in range(count))
                source += ''.join(f'v{i}.enqueue(job)\n' for i in range(count))
                repo.write_text('src/use.py', source)
                head = repo.commit('resource demand within64 modules')
                diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
                roots = FIT._queue_source_roots(ARCHITECTURE.load_architecture(repo.root))
                cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
                for _ in range(2):
                    with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, reason) as caught:
                        FIT._queue_signals(repo.root, diff, ast.parse(source), 'head', cache, '', roots,
                            source_path='src/use.py', source=source.encode())
                    self.assertEqual(caught.exception.code, 'limit')
                    if label == 'aggregate nodes':
                        refusal = caught.exception.queue_refusal
                        self.assertEqual((refusal['category'], refusal['limit']), ('nodes', 400_000))
                        self.assertGreater(refusal['observed'], refusal['limit'])

    def test_fixed64_policy_keeps_all_other_constants_and_actual_work_boundary(self) -> None:
        self.assertEqual((FIT.MAX_QUEUE_ANALYSIS_BYTES, FIT.MAX_QUEUE_ANALYSIS_AST_NODES,
                          FIT.MAX_QUEUE_ANALYSIS_WORK, FIT.MAX_ANALYZED_AST_NODES,
                          FIT.MAX_QUEUE_ADAPTER_DEPTH, FIT.MAX_QUEUE_SOURCE_ROOTS),
                         (2097152, 400000, 8192, 200000, 8, 64))
        budget = FIT._QueueBudget('head')
        for _ in range(8192):
            budget.step()
        self.assertEqual((budget.logical_work, budget.actual_work), (8192, 8192))
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, 'aggregate work limit') as caught:
            budget.step()
        self.assertEqual(caught.exception.code, 'limit')

    def test_queue_cached_summary_cannot_omit_its_resource_footprint(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        repo.write_text('src/runtime.py', 'def ordinary():\n    return 1\n')
        imported = 'from runtime import ordinary\n'
        repo.write_text('src/use.py', imported)
        base = repo.commit('missing footprint baseline')
        source = imported + 'ordinary()\n'
        repo.write_text('src/use.py', source)
        head = repo.commit('cached declaration use')
        snapshot = ARCHITECTURE.load_architecture(repo.root)
        diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
        roots = FIT._queue_source_roots(snapshot)
        cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
        FIT._queue_signals(repo.root, diff, ast.parse(source), 'head', cache, '', roots, source_path='src/use.py', source=source.encode())
        key = ('runtime', frozenset({'ordinary'}), True)
        cache.demands[key] = cache.demands[key]._replace(footprint=None)
        inventory = FIT._queue_module_inventory
        def selected(project, comparison, side, source_roots):
            return cache if side == 'head' else inventory(project, comparison, side, source_roots)
        with patch.object(FIT, '_queue_module_inventory', side_effect=selected):
            report = self._evaluate(repo, base, head, pre_risk='yellow')
        result = self._results(report)['background_job']
        self.assertEqual(result.status, 'unsupported')
        self.assertEqual(result.applicability.reason_code, 'analysis_limit_exceeded')
        self.assertNotIn('new_queue', report.triggers)

    def test_nested_return_summaries_share_and_replay_the_work_budget(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        repo.write_text('src/runtime.py', 'from rq import Queue\ndef ordinary():\n    def inner():\n        local = Queue()\n        return bytes(local.get())\n    return inner()\n')
        imported = 'from runtime import ordinary\n'
        repo.write_text('src/use.py', imported)
        base = repo.commit('nested return budget baseline')
        source = imported + 'value = ordinary()\nvalue.enqueue(job)\n'
        repo.write_text('src/use.py', source)
        head = repo.commit('ordinary nested scalar return')
        snapshot = ARCHITECTURE.load_architecture(repo.root)
        diff = DIFF.diff_architecture(repo.root, base_sha=base, head_sha=head)
        roots = FIT._queue_source_roots(snapshot)
        cache = FIT._queue_module_inventory(repo.root, diff, 'head', roots)
        for _ in range(2):
            budget = FIT._QueueBudget('head')
            with patch.object(FIT, 'MAX_QUEUE_ANALYSIS_WORK', 6):
                result = FIT._queue_signals(repo.root, diff, ast.parse(source), 'head', cache, '', roots,
                    source_path='src/use.py', source=source.encode(), budget=budget)
            self.assertEqual(result.state, 'not_queue')
            self.assertEqual(budget.logical_work, 6)
        inventory = FIT._queue_module_inventory
        def selected(project, comparison, side, source_roots):
            return cache if side == 'head' else inventory(project, comparison, side, source_roots)
        with patch.object(FIT, 'MAX_QUEUE_ANALYSIS_WORK', 5), \
             patch.object(FIT, '_queue_module_inventory', side_effect=selected):
            report = self._evaluate(repo, base, head, pre_risk='yellow')
        result = self._results(report)['background_job']
        self.assertEqual(result.status, 'unsupported')
        self.assertEqual(result.applicability.reason_code, 'analysis_limit_exceeded')
        self.assertNotIn('new_queue', report.triggers)

    def test_queue_projection_preparation_is_charged_before_copying(self) -> None:
        tree = ast.parse('padding = 0\n' * 64 + 'def make():\n    return 1\n')
        budget = FIT._QueueBudget('head')
        with patch.object(FIT, 'MAX_QUEUE_ANALYSIS_WORK', 1), \
             patch.object(FIT, '_queue_export_slice', wraps=FIT._queue_export_slice) as copied, \
             self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, 'aggregate work limit'):
            FIT._queue_return_exports_scoped(tree, frozenset(), None, 0, budget)
        self.assertEqual(copied.call_count, 0)

    def test_ordinary_method_projection_is_analyzed_within_resource_budget(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        imports = ''.join(f'from part{i} import ordinary as part{i}\n' for i in range(40))
        for index in range(40):
            repo.write_text(f'src/part{index}.py', 'def ordinary():\n    return 1\n')
        values = ', '.join(f'part{i}()' for i in range(40))
        repo.write_text('src/runtime.py', imports + f'def report():\n    return {{"checks": [{values}]}}\n')
        imported = 'from runtime import report\n'
        repo.write_text('src/use.py', imported)
        base = repo.commit('ordinary projected report')
        repo.write_text('src/use.py', imported + 'class Consumer:\n    def checks(self, report):\n        return {str(item["name"]): str(item["status"]) for item in report["checks"]}\n    def run(self):\n        result = report()\n        checks = self.checks(result)\n        checks.get("unit")\n')
        head = repo.commit('scalar projection of report fields')
        result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
        self.assertEqual(result.status, 'not_applicable', result)

    def test_scalar_projection_shadowing_aliases_and_overloads_remain_conservative(self) -> None:
        variants = (
            ('shadowed str', '    def checks(self, report, str=unknown):\n        return str(report)\n', 'checks = self.checks(result)'),
            ('aliased method', '    def checks(self, report):\n        return str(report)\n', 'project = self.checks\n        checks = project(result)'),
            ('overloaded value', '    def checks(self, report):\n        return report + 1\n', 'checks = self.checks(result)'),
            ('rebound method', '    def checks(self, report):\n        return str(report)\n', 'self.checks = replacement\n        checks = self.checks(result)'),
            ('escaped method mutation', '    def checks(self, report):\n        return str(report)\n', 'alias = self.checks\n        alias.__code__ = replacement\n        checks = self.checks(result)'),
            ('effectful helper', '    def checks(self, report):\n        report.enqueue(job)\n        return str(report)\n', 'checks = self.checks(result)'),
            ('class rebinding', '    def checks(self, report):\n        return str(report)\n    checks = replacement\n', 'checks = self.checks(result)'),
            ('escaped class method', '    def checks(self, report):\n        return str(report)\n    alias = checks\n    alias.__code__ = replacement\n', 'checks = self.checks(result)'),
        )
        for label, helper, assignment in variants:
            with self.subTest(case=label):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                imports = ''.join(f'from part{i} import ordinary as part{i}\n' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
                for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8):
                    repo.write_text(f'src/part{index}.py', 'def ordinary():\n    return 1\n')
                values = ', '.join(f'part{i}()' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
                repo.write_text('src/runtime.py', imports + f'def report():\n    return [{values}]\n')
                imported = 'from runtime import report\n'
                repo.write_text('src/use.py', imported)
                base = repo.commit('unproven scalar projection baseline')
                body = 'class Consumer:\n' + helper + '    def run(self):\n        result = report()\n        ' + assignment + '\n        checks.get("unit")\n'
                repo.write_text('src/use.py', imported + body)
                head = repo.commit('unproven helper return remains demanded')
                result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
                self.assertEqual(result.status, 'unsupported', result)
                self.assertEqual(result.applicability.reason_code, 'analysis_limit_exceeded')

    def test_module_return_demands_are_specific_to_each_member(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        imports = ''.join(f'from part{i} import ordinary as part{i}\n' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8):
            repo.write_text(f'src/part{index}.py', 'def ordinary():\n    return 1\n')
        values = ', '.join(f'part{i}()' for i in range(FIT.MAX_QUEUE_ADAPTER_MODULES + 8))
        repo.write_text('src/runtime.py', imports + f'class Record: pass\ndef report():\n    return [{values}]\n')
        imported = 'import runtime\n'
        repo.write_text('src/use.py', imported)
        base = repo.commit('module callable and value members')
        repo.write_text('src/use.py', imported + 'class Consumer:\n    def collect(self):\n        report = runtime.report()\n        return report\n    def dispatch(self):\n        checks = []\n        checks.append(runtime.Record())\n        checks.pop()\n')
        head = repo.commit('only Record return is demanded')
        result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
        self.assertEqual(result.status, 'not_applicable', result)

    def test_scalar_projection_does_not_hide_queue_containers_or_call_effects(self) -> None:
        for body in (
            'class Consumer:\n    def checks(self, report):\n        return {"worker": report["worker"]}\n    def run(self):\n        result = report()\n        checks = self.checks(result)\n        checks["worker"].enqueue(job)\n',
            'class Consumer:\n    def checks(self, report):\n        return str(report)\n    def run(self):\n        self.checks(queue.enqueue(job))\n',
            'class Consumer:\n    def checks(self, report):\n        return []\n    def run(self):\n        checks = self.checks(None)\n        checks.append(report())\n        checks[0]["worker"].enqueue(job)\n',
        ):
            with self.subTest(body=body):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                repo.write_text('src/runtime.py', 'from rq import Queue\nqueue = Queue()\ndef report():\n    return {"worker": Queue()}\n')
                imported = 'from runtime import report, queue\n'
                repo.write_text('src/use.py', imported)
                base = repo.commit('queue report and scalar projection effects')
                repo.write_text('src/use.py', imported + body)
                head = repo.commit('queue value remains observable')
                result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
                self.assertNotEqual(result.status, 'not_applicable', result)

    def test_local_return_demand_preserves_alias_closure_and_global_queue_receivers(self) -> None:
        bodies = (
            'def dispatch():\n    result = make()\n    alias = result\n    alias.enqueue(job)\n',
            'def dispatch():\n    result = make()\n    def inner():\n        result.enqueue(job)\n    inner()\n',
            'result = make()\ndef dispatch():\n    result.enqueue(job)\n',
            'def prepare():\n    global result\n    result = make()\ndef dispatch():\n    result.enqueue(job)\n',
        )
        for body in bodies:
            with self.subTest(body=body):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                repo.write_text('src/runtime.py', 'from rq import Queue\ndef factory():\n    return Queue()\n')
                imported = 'from runtime import factory as make\n'
                repo.write_text('src/use.py', imported)
                base = repo.commit('queue factory baseline')
                repo.write_text('src/use.py', imported + body)
                head = repo.commit('queue receiver in lexical scope')
                report = self._evaluate(repo, base, head, pre_risk='yellow')
                self.assertIn('new_queue', report.triggers, report)

    def test_literal_stdlib_patch_keeps_member_and_replacement_queue_provenance(self) -> None:
        for target, replacement, shadowed, queued in [('ordinary', '1', False, False), ('queue', '1', False, True),
                                                       ('ordinary', 'runtime.queue', False, True), ('queue', '1', True, True)]:
            with self.subTest(target=target, replacement=replacement, shadowed=shadowed):
                repo = GitArchitectureRepo(self)
                system = _system()
                system['nodes'][0]['repository_paths'] = ['src']
                repo.model(system, _rules())
                repo.write_text('src/runtime.py', 'from rq import Queue\nqueue = Queue()\nordinary = 1\n')
                imports = 'from unittest import mock\nimport runtime\n'
                repo.write_text('src/use.py', imports)
                base = repo.commit('literal patch baseline')
                body = f"with mock.patch.object(runtime, '{target}', {replacement}):\n    runtime.{target}.enqueue(job)\n"
                if shadowed:
                    body = 'def run(mock):\n' + ''.join('    ' + line + '\n' for line in body.splitlines())
                repo.write_text('src/use.py', imports + body)
                head = repo.commit('literal patched field')
                report = self._evaluate(repo, base, head, pre_risk='yellow')
                self.assertEqual('new_queue' in report.triggers, queued, report)

    def test_callable_alias_attribute_mutation_cannot_be_certified_ordinary(self) -> None:
        repo = GitArchitectureRepo(self)
        system = _system()
        system['nodes'][0]['repository_paths'] = ['src']
        repo.model(system, _rules())
        repo.write_text('src/runtime.py', 'from rq import Queue\ndef task():\n    return 1\nalias = task\nalias.delay = Queue().enqueue\n')
        repo.write_text('src/use.py', 'from runtime import task\n')
        base = repo.commit('mutated callable alias')
        repo.write_text('src/use.py', 'from runtime import task\ntask.delay(job)\n')
        head = repo.commit('invoke alias mutation')
        result = self._results(self._evaluate(repo, base, head, pre_risk='yellow'))['background_job']
        self.assertNotEqual(result.status, 'not_applicable', result)

    def test_completed_queue_cache_is_charged_per_importer_before_reuse(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["adapters", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS", "node_types": ["worker"], "max_retries": 3,
            "require_idempotency": True, "require_correlation_id": True,
            "terminal_actions": ["dead_letter"], "severity": "error",
        }]
        for reversed_order in (False, True):
            with self.subTest(reversed_paths=reversed_order):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                aliases = []
                imports = []
                for index in range(FIT.MAX_QUEUE_ADAPTER_MODULES):
                    alias = f"adapter{index:02d}"
                    aliases.append(alias)
                    imports.append(f"from adapters.module{index:02d} import value as {alias}")
                    repo.write_text(f"adapters/module{index:02d}.py", "value = 1\n")
                repo.write_text("adapters/extra.py", "value = 1\n")
                shared = "\n".join(imports) + "\n"
                bounded_path, excess_path = (("src/z.py", "src/a.py") if reversed_order else ("src/a.py", "src/z.py"))
                repo.write_text(bounded_path, shared)
                repo.write_text(excess_path, shared + "from adapters.extra import value as extra\n")
                base = repo.commit("base")
                operations = "".join(f"{alias}.delay(task)\n" for alias in aliases)
                repo.write_text(bounded_path, shared + operations)
                repo.write_text(excess_path, shared + "from adapters.extra import value as extra\n" + operations + "extra.delay(task)\n")
                head = repo.commit("overlapping importer limits")
                real_batch = FIT.read_diff_files
                with patch.object(FIT, "read_diff_files", wraps=real_batch) as batches:
                    report = self._evaluate(repo, base, head, pre_risk="yellow")
                self.assertEqual(self._results(report)["background_job"].status, "unsupported")
                self.assertNotIn("new_queue", report.triggers)
                self.assertEqual(self._results(report)["background_job"].applicability.reason_code, "analysis_limit_exceeded")
                self.assertTrue(all(len(call.args[2]) <= FIT.MAX_QUEUE_ADAPTER_MODULES for call in batches.call_args_list))

    def test_local_module_and_wildcard_imports_resolve_queue_exports(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        queue_source = "import celery\napp = celery.Celery('jobs')\n"
        nonqueue_source = (
            "class Form:\n"
            "    def delay(self, value):\n"
            "        return value\n"
            "app = Form()\n"
        )
        cases = (
            (
                "module alias queue",
                "import project.runtime as runtime\n",
                "runtime.app.delay(task)\n",
                queue_source,
                True,
            ),
            (
                "module alias nonqueue",
                "import project.runtime as runtime\n",
                "runtime.app.delay(task)\n",
                nonqueue_source,
                False,
            ),
            (
                "wildcard queue",
                "from project.runtime import *\n",
                "app.delay(task)\n",
                queue_source,
                True,
            ),
            (
                "wildcard nonqueue",
                "from project.runtime import *\n",
                "app.delay(task)\n",
                nonqueue_source,
                False,
            ),
        )
        for label, imported, operation, module_source, expected_queue in cases:
            with self.subTest(case=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("project/runtime.py", module_source)
                repo.write_text("src/jobs.py", imported)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", imported + operation)
                head = repo.commit("local import operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(
                    result.status,
                    "unsupported" if expected_queue else "not_applicable",
                )
                self.assertEqual(report.status, "fail" if expected_queue else "pass")
                self.assertEqual("new_queue" in report.triggers, expected_queue)
                if expected_queue:
                    self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_relative_child_import_requires_a_resolved_local_source(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            ("missing below", FIT.MAX_QUEUE_DEPENDENCY_WORK - 3, None, True),
            ("missing at", FIT.MAX_QUEUE_DEPENDENCY_WORK - 2, None, True),
            ("missing above", FIT.MAX_QUEUE_DEPENDENCY_WORK - 1, None, True),
            (
                "queue child at frontier",
                FIT.MAX_QUEUE_DEPENDENCY_WORK - 2,
                "import celery\napp = celery.Celery('jobs')\n",
                True,
            ),
            (
                "nonqueue child at frontier",
                FIT.MAX_QUEUE_DEPENDENCY_WORK - 2,
                "class Runtime:\n    pass\nruntime = Runtime()\n",
                False,
            ),
        )
        for label, width, child_source, expected_queue in cases:
            with self.subTest(case=label):
                wide = ", ".join(f"wide{index}" for index in range(width))
                before = (
                    "from . import runtime\n"
                    "zzzz = runtime\n"
                    f"receiver = ({wide}, zzzz)\n"
                )
                dependency_result = FIT._operation_dependencies(
                    ast.parse(before + "receiver.delay(task)\n")
                )
                self.assertEqual(
                    dependency_result.exhausted,
                    width >= FIT.MAX_QUEUE_DEPENDENCY_WORK - 2,
                )
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_text("src/project/__init__.py", "")
                if child_source is not None:
                    repo.write_text("src/project/runtime.py", child_source)
                repo.write_text("src/project/jobs.py", before)
                base = repo.commit("base")
                repo.write_text(
                    "src/project/jobs.py", before + "receiver.delay(task)\n"
                )
                head = repo.commit("relative child operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(
                    result.status,
                    "unsupported" if expected_queue else "not_applicable",
                )
                self.assertEqual(report.status, "fail" if expected_queue else "pass")
                self.assertEqual("new_queue" in report.triggers, label == "missing below")
                if expected_queue and label != "missing below":
                    self.assertEqual(result.applicability.reason_code, "analysis_limit_exceeded")
                if expected_queue:
                    self.assertIn(
                        "src/project/jobs.py", result.applicability.scanned_scope
                    )
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_package_aware_queue_provenance_is_shared_by_fitness_and_risk(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = ["project", "src"]
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            (
                "package initializer child export",
                {
                    "project/jobs/__init__.py": "from .celery_app import app\n",
                    "project/jobs/celery_app.py": (
                        "import celery\napp = celery.Celery('jobs')\n"
                    ),
                },
                "from project.jobs import app\n",
                "@app.task\ndef stage():\n    return None\n",
            ),
            (
                "regular module child export",
                {
                    "project/jobs/worker.py": "from .celery_app import app\n",
                    "project/jobs/celery_app.py": (
                        "import celery\napp = celery.Celery('jobs')\n"
                    ),
                },
                "from project.jobs.worker import app\n",
                "@app.task\ndef stage():\n    return None\n",
            ),
            (
                "package import child module",
                {
                    "project/jobs/__init__.py": "from . import celery_app\n",
                    "project/jobs/celery_app.py": (
                        "import celery\napp = celery.Celery('jobs')\n"
                    ),
                },
                "from project.jobs import celery_app\n",
                "@celery_app.app.task\ndef stage():\n    return None\n",
            ),
            (
                "parent relative package export",
                {
                    "project/jobs/subpackage/__init__.py": "from ..celery_app import app\n",
                    "project/jobs/celery_app.py": (
                        "import celery\napp = celery.Celery('jobs')\n"
                    ),
                },
                "from project.jobs.subpackage import app\n",
                "@app.task\ndef stage():\n    return None\n",
            ),
            (
                "multi hop package re-export",
                {
                    "project/__init__.py": "from .jobs import app\n",
                    "project/jobs/__init__.py": "from .celery_app import app\n",
                    "project/jobs/celery_app.py": (
                        "import celery\napp = celery.Celery('jobs')\n"
                    ),
                },
                "from project import app\n",
                "@app.task\ndef stage():\n    return None\n",
            ),
            (
                "relevant unresolved local adapter",
                {"project/__init__.py": "VALUE = 1\n"},
                "from project.jobs import app\n",
                "@app.task\ndef stage():\n    return None\n",
            ),
        )
        for label, modules, before, addition in cases:
            with self.subTest(label=label):
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                for path, value in modules.items():
                    repo.write_text(path, value)
                repo.write_text("src/jobs.py", before)
                base = repo.commit("base")
                repo.write_text("src/jobs.py", before + addition)
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head)
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/jobs.py", result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)

    def test_queue_adapter_uncertainty_and_source_roots_fail_closed(self) -> None:
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            (
                "present adapter with unsupported factory export",
                ["project", "src"],
                {
                    "project/jobs.py": (
                        "import celery\n\n"
                        "def build_app():\n"
                        "    return celery.Celery('jobs')\n\n"
                        "app = build_app()\n"
                    ),
                },
                "src/consumer.py",
                "unsupported",
            ),
            (
                "src layout adapter",
                ["src"],
                {
                    "src/project/jobs.py": (
                        "import celery\napp = celery.Celery('jobs')\n"
                    ),
                },
                "src/consumer.py",
                "unsupported",
            ),
            (
                "ambiguous source roots",
                ["src", "lib"],
                {
                    "src/project/jobs.py": (
                        "import celery\napp = celery.Celery('src-jobs')\n"
                    ),
                    "lib/project/jobs.py": (
                        "import celery\napp = celery.Celery('lib-jobs')\n"
                    ),
                },
                "src/consumer.py",
                "unsupported",
            ),
            (
                "grounded source root with missing adapter",
                ["src"],
                {"src/project/__init__.py": "VALUE = 1\n"},
                "src/consumer.py",
                "unsupported",
            ),
        )
        for label, repository_paths, modules, consumer, expected in cases:
            with self.subTest(label=label):
                system = _system()
                system["nodes"][0]["type"] = "worker"
                system["nodes"][0]["repository_paths"] = repository_paths
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                for path, value in modules.items():
                    repo.write_text(path, value)
                before = "from project.jobs import app\n"
                repo.write_text(consumer, before)
                base = repo.commit("base")
                repo.write_text(
                    consumer,
                    before + "@app.task\ndef stage():\n    return None\n",
                )
                head = repo.commit("queue operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, expected)
                self.assertEqual(report.status, "fail")
                self.assertIn(consumer, result.applicability.scanned_scope)
                self.assertIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_queue_source_root_limit_is_lazy_and_returns_shared_evidence(self) -> None:
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        cases = (
            ("unrelated below root limit", FIT.MAX_QUEUE_SOURCE_ROOTS - 1, False),
            ("unrelated above root limit", FIT.MAX_QUEUE_SOURCE_ROOTS, False),
            ("relevant at root limit", FIT.MAX_QUEUE_SOURCE_ROOTS - 1, True),
            ("relevant above root limit", FIT.MAX_QUEUE_SOURCE_ROOTS, True),
        )
        for label, declared_root_count, relevant in cases:
            with self.subTest(label=label):
                repository_paths = [
                    f"root{index}" for index in range(declared_root_count)
                ]
                system = _system()
                system["nodes"][0]["type"] = "worker"
                system["nodes"][0]["repository_paths"] = repository_paths
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                for source_root in repository_paths:
                    repo.write_text(f"{source_root}/__init__.py", "")
                consumer = "root0/consumer.py"
                if relevant:
                    adapter_root = repository_paths[-1]
                    repo.write_text(
                        f"{adapter_root}/project/jobs.py",
                        "import celery\napp = celery.Celery('jobs')\n",
                    )
                    before = "from project.jobs import app\n"
                    addition = "@app.task\ndef stage():\n    return None\n"
                else:
                    before = (
                        "class Form:\n"
                        "    def submit(self):\n"
                        "        return None\n\n"
                        "form = Form()\n"
                    )
                    addition = "form.submit()\n"
                repo.write_text(consumer, before)
                base = repo.commit("base")
                repo.write_text(consumer, before + addition)
                head = repo.commit("changed operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                if relevant:
                    self.assertEqual(result.status, "unsupported")
                    self.assertEqual(report.status, "fail")
                    self.assertIn(consumer, result.applicability.scanned_scope)
                    self.assertIn("new_queue", report.triggers)
                else:
                    self.assertEqual(result.status, "not_applicable")
                    self.assertEqual(report.status, "pass")
                    self.assertNotIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

        repository_paths = [
            f"root{index}" for index in range(FIT.MAX_QUEUE_SOURCE_ROOTS)
        ]
        system = _system()
        system["nodes"][0]["type"] = "worker"
        system["nodes"][0]["repository_paths"] = repository_paths
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        for source_root in repository_paths:
            repo.write_text(f"{source_root}/__init__.py", "")
        repo.write_text(
            f"{repository_paths[-1]}/project/jobs.py",
            "import celery\napp = celery.Celery('jobs')\n",
        )
        consumer = "root0/consumer.py"
        before = (
            "from project.jobs import app\n\n"
            "@app.task\n"
            "def existing():\n"
            "    return None\n\n"
            "class Form:\n"
            "    def submit(self):\n"
            "        return None\n\n"
            "form = Form()\n"
        )
        repo.write_text(consumer, before)
        base = repo.commit("base with existing queue operation")
        repo.write_text(consumer, before + "form.submit()\n")
        head = repo.commit("unrelated operation only")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        result = self._results(report)["background_job"]
        self.assertEqual(result.status, "not_applicable")
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_queue", report.triggers)
        self.assertGreaterEqual(
            FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
        )

    def test_queue_root_limit_does_not_inherit_sibling_export_provenance(self) -> None:
        rules = _rules()
        rules["background_job_policies"] = [{
            "id": "FIT-JOBS",
            "node_types": ["worker"],
            "max_retries": 3,
            "require_idempotency": True,
            "require_correlation_id": True,
            "terminal_actions": ["dead_letter"],
            "severity": "error",
        }]
        for declared_root_count in (
            FIT.MAX_QUEUE_SOURCE_ROOTS - 1,
            FIT.MAX_QUEUE_SOURCE_ROOTS,
        ):
            with self.subTest(declared_root_count=declared_root_count):
                repository_paths = [
                    f"root{index:03d}" for index in range(declared_root_count)
                ]
                system = _system()
                system["nodes"][0]["type"] = "worker"
                system["nodes"][0]["repository_paths"] = repository_paths
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                for source_root in repository_paths:
                    repo.write_text(f"{source_root}/__init__.py", "")
                repo.write_text(
                    "root000/project/forms.py",
                    "import celery\n"
                    "app = celery.Celery('jobs')\n\n"
                    "class Form:\n"
                    "    def submit(self):\n"
                    "        return None\n\n"
                    "form = Form()\n",
                )
                consumer = "root000/consumer.py"
                before = "from project.forms import form\n"
                repo.write_text(consumer, before)
                base = repo.commit("base with mixed exports")
                repo.write_text(consumer, before + "form.submit()\n")
                head = repo.commit("unrelated export operation")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["background_job"]
                self.assertEqual(result.status, "not_applicable")
                self.assertEqual(report.status, "pass")
                self.assertNotIn("new_queue", report.triggers)
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_network_analysis_handles_stdlib_unowned_and_unknown_clients(self) -> None:
        cases = (
            (
                "owned http.client",
                "src/client.py",
                "import http.client\nhttp.client.HTTPSConnection('example.test')\n",
                "fail",
            ),
            (
                "unowned urllib",
                "unowned/client.py",
                "import urllib.request\nurllib.request.urlopen('https://example.test')\n",
                "fail",
            ),
            (
                "unknown external client",
                "src/client.py",
                "import mystery_http\nmystery_http.connect('example.test')\n",
                "unsupported",
            ),
            (
                "unknown external constructor",
                "src/client.py",
                "import paramiko as ssh\nclient = ssh.transport.SSHClient()\n",
                "unsupported",
            ),
            (
                "cloud sdk client factory",
                "src/client.py",
                "import boto3\ns3 = boto3.client('s3')\n"
                "s3.get_object(Bucket='bucket', Key='key')\n",
                "unsupported",
            ),
            (
                "cloud sdk resource factory",
                "src/client.py",
                "import boto3\ns3 = boto3.resource('s3')\n",
                "unsupported",
            ),
            (
                "cloud sdk session constructor",
                "src/client.py",
                "from boto3.session import Session\nsession = Session()\n",
                "unsupported",
            ),
            (
                "cloud core session factory",
                "src/client.py",
                "import botocore.session as core\nsession = core.get_session()\n",
                "unsupported",
            ),
        )
        for label, path, source, expected in cases:
            with self.subTest(label=label):
                system = _system()
                system["nodes"][0]["type"] = "service"
                system["nodes"][0]["repository_paths"] = ["src"]
                rules = _rules()
                rules["network_policies"] = [{
                    "id": "FIT-NETWORK",
                    "node_types": ["service"],
                    "allowed_protocols": ["https"],
                    "require_declared_edge": True,
                    "severity": "error",
                }]
                repo, base = self._repo(system=system, rules=rules)
                repo.write_text(path, source)
                head = repo.commit(label)
                report = self._evaluate(repo, base, head)
                result = self._results(report)["network_client"]
                self.assertEqual(result.status, expected)
                self.assertEqual(report.status, "fail")
                self.assertIn("new_network_client", report.triggers)

    def test_network_unknown_detection_excludes_non_network_calls(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "service"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["network_policies"] = [{
            "id": "FIT-NETWORK",
            "node_types": ["service"],
            "allowed_protocols": ["https"],
            "require_declared_edge": True,
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        repo.write_text("src/local_client.py", "class SSHClient:\n    pass\n")
        repo.write_text(
            "src/use.py",
            "import pathlib\nimport local_client\nimport pydantic\n"
            "from fastapi import HTTPException\n"
            "pathlib.Path('value')\nlocal_client.SSHClient()\npydantic.BaseModel()\n"
            "HTTPException(400)\n",
        )
        head = repo.commit("local constructors")
        report = self._evaluate(repo, base, head)
        result = self._results(report)["network_client"]
        self.assertEqual(result.status, "not_applicable")
        self.assertNotIn("new_network_client", report.triggers)

    def test_each_vulnerability_scanner_destination_has_its_own_declared_edge(self) -> None:
        """#73: the OSV query and the OSV mirror are separate destinations; dropping either edge is caught."""
        known = importlib.import_module('getzilla.known_vulns')
        snapshots = importlib.import_module('getzilla.security_data')
        self.assertEqual(known.OSV_API, 'https://api.osv.dev/v1')
        self.assertEqual(known.OSV_BUCKET, 'https://osv-vulnerabilities.storage.googleapis.com')
        self.assertEqual(known.OSV_BUCKET, snapshots.OSV_BUCKET)
        destinations = {'EDGE-SCANNER-OSV-QUERY': 'NODE-OSV-API',
                        'EDGE-SCANNER-OSV-MIRROR-DOWNLOAD': 'NODE-OSV-ADVISORY-BUCKET'}

        def missing(system: dict) -> list[str]:
            edges = {edge['id']: edge for edge in system['edges']}
            return [edge_id for edge_id, target in destinations.items()
                    if not (edge_id in edges and edges[edge_id]['from'] == 'NODE-LOCAL-VULNERABILITY-SCANNER'
                            and edges[edge_id]['to'] == target and edges[edge_id]['protocol'] == 'https'
                            and edges[edge_id]['network_policy'] == 'allowlisted_egress')]

        system = ARCHITECTURE.load_architecture(ROOT).system
        self.assertEqual(missing(system), [])
        for dropped in destinations:
            with self.subTest(dropped=dropped):
                mutated = copy.deepcopy(system)
                mutated['edges'] = [edge for edge in mutated['edges'] if edge['id'] != dropped]
                self.assertEqual(missing(mutated), [dropped])

    def test_repository_vulnerability_scanner_requires_its_own_declared_https_edges(self) -> None:
        snapshot = ARCHITECTURE.load_architecture(ROOT)
        scanner_id = 'NODE-LOCAL-VULNERABILITY-SCANNER'
        self.assertIn(scanner_id, {node['id'] for node in snapshot.system['nodes']})
        for mutation, expected in (('declared', 'pass'), ('removed-edge', 'fail'), ('route-owner', 'fail')):
            with self.subTest(mutation=mutation):
                system = copy.deepcopy(snapshot.system)
                if mutation == 'removed-edge':
                    system['edges'] = [edge for edge in system['edges'] if edge['from'] != scanner_id]
                elif mutation == 'route-owner':
                    scanner = next(node for node in system['nodes'] if node['id'] == scanner_id)
                    scanner['repository_paths'].remove('.getzilla/getzilla/known_vulns.py')
                repo = GitArchitectureRepo(self)
                repo.model(system, copy.deepcopy(snapshot.rules))
                documents = {document for contract in system['contracts']
                             for document in (ROOT / contract['path']).parent.rglob('*.json')}
                for document in documents:
                    repo.write_bytes(document.relative_to(ROOT).as_posix(), document.read_bytes())
                base = repo.commit('real model and contract snapshot')
                repo.write_text('.getzilla/getzilla/known_vulns.py', (ROOT / '.getzilla/getzilla/known_vulns.py').read_text())
                head = repo.commit('actual scanner network source')
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                model = FIT.load_architecture(repo.root)
                result = FIT._network_clients(model, diff, FIT._PythonInventory(repo.root, diff))
                self.assertEqual(result.status, expected, result.findings)
                self.assertIn('FIT-DECLARED-NETWORK-ONLY', result.rule_ids)
                policy = next(node for node in model.system['nodes'] if node['id'] == 'NODE-LOCAL-ROUTE-POLICY')
                self.assertEqual(policy['runtime']['network'], 'none')

    def test_network_analysis_separates_diagnostic_types_from_clients(self) -> None:
        source = ("from socket import gaierror as DnsError\n"
                  "from urllib.error import HTTPError, URLError\n"
                  "def diagnose(error):\n    return isinstance(error, (DnsError, HTTPError, URLError))\n")
        for extra, expected in (
            ("", set()),
            ("from socket import create_connection as connect\n", {"tcp"}),
            ("from urllib.request import urlopen as fetch\n", {"https"}),
            ("import urllib.error\n", {"https"}),
            ("import socket\n", {"tcp"}),
        ):
            with self.subTest(extra=extra):
                imports = FIT._import_targets(ast.parse(source + extra))
                self.assertEqual({protocol for name in imports if (protocol := FIT._network_protocol(name))},
                                 expected)

    def test_network_analysis_ignores_pure_urllib_parse(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "service"
        system["nodes"][0]["repository_paths"] = ["src"]
        rules = _rules()
        rules["network_policies"] = [{
            "id": "FIT-NETWORK",
            "node_types": ["service"],
            "allowed_protocols": ["https"],
            "require_declared_edge": True,
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        repo.write_text(
            "src/parser.py",
            "from urllib.parse import urlsplit\n"
            "urlsplit('https://example.test/path')\n",
        )
        head = repo.commit("pure URL parsing")
        report = self._evaluate(repo, base, head)
        result = self._results(report)["network_client"]
        self.assertEqual(result.status, "not_applicable")
        self.assertEqual(report.status, "pass")
        self.assertNotIn("new_network_client", report.triggers)

    def test_network_analysis_recognizes_local_src_layout_package_imports(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "service"
        system["nodes"][0]["repository_paths"] = [
            "factory/src/getzilla_factory/server.py",
            "factory/tests/test_server.py",
        ]
        rules = _rules()
        rules["network_policies"] = [{
            "id": "FIT-NETWORK",
            "node_types": ["service"],
            "allowed_protocols": ["filesystem"],
            "require_declared_edge": True,
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        repo.write_text("factory/src/getzilla_factory/server.py", "def prepare_unix_socket(path):\n    return path\n")
        repo.write_text(
            "factory/tests/test_server.py",
            "from getzilla_factory.server import prepare_unix_socket\nprepare_unix_socket('/run/factory.sock')\n",
        )
        head = repo.commit("local src layout import")
        report = self._evaluate(repo, base, head)
        result = self._results(report)["network_client"]
        self.assertEqual(result.status, "not_applicable")

    def test_network_fitness_recognizes_bounded_httpx_unix_socket_transport(self) -> None:
        system = _system()
        system["nodes"][0]["type"] = "service"
        system["nodes"][0]["repository_paths"] = ["src"]
        system["edges"][0]["protocol"] = "unix_http"
        rules = _rules()
        rules["network_policies"] = [{
            "id": "FIT-NETWORK",
            "node_types": ["service"],
            "allowed_protocols": ["unix_http"],
            "require_declared_edge": True,
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        for transport, client in (("HTTPTransport", "Client"), ("AsyncHTTPTransport", "AsyncClient")):
            for has_uds in (True, False):
                with self.subTest(transport=transport, has_uds=has_uds):
                    arguments = "uds=socket_path" if has_uds else ""
                    repo.write_text(
                        "src/client.py",
                        f"import httpx\nsocket_path = '/run/factory.sock'\ntransport = httpx.{transport}({arguments})\n"
                        f"client = httpx.{client}(transport=transport, base_url='http://factory.local')\n",
                    )
                    head = repo.commit(f"{transport} uds={has_uds}")
                    result = self._results(self._evaluate(repo, base, head))["network_client"]
                    self.assertEqual(result.status, "pass" if has_uds else "fail", result.findings)
                    if not has_uds:
                        self.assertIn("undeclared network client https", " ".join(result.findings))

    def test_change_separation_rejects_product_and_trust_ci_mixing(self) -> None:
        rules = _rules()
        rules["change_separation_policies"] = [{
            "id": "FIT-SEPARATION",
            "implementation_prefixes": ["src"],
            "trust_ci_prefixes": ["trust-ci"],
            "severity": "error",
        }]
        repo, base = self._repo(rules=rules)
        repo.write_text("src/app.py", "VALUE = 1\n")
        repo.write_text("trust-ci/policy.py", "VALUE = 2\n")
        head = repo.commit("mixed")
        result = self._results(self._evaluate(repo, base, head))["change_separation"]
        self.assertEqual(result.status, "fail")
        self.assertIn("FIT-SEPARATION", result.rule_ids)

    def _trust_binding_repo(self):
        snapshot = ARCHITECTURE.load_architecture(ROOT)
        system = copy.deepcopy(snapshot.system)
        nodes = {node["id"]: node for node in system["nodes"]}
        # Freeze the pre-correction ownership even when this test runs in G's successor.
        api_paths = nodes["NODE-TRUST-CI-API"]["repository_paths"]
        api_paths[:] = [path for path in api_paths if path not in {
            "trust-ci/src/adaptive_trust_ci/authority.py",
            "trust-ci/src/adaptive_trust_ci/store.py",
        }]
        store = "trust-ci/src/adaptive_trust_ci/store.py"
        if store not in nodes["NODE-TRUST-CI-POSTGRES"]["repository_paths"]:
            nodes["NODE-TRUST-CI-POSTGRES"]["repository_paths"].append(store)
        repo = GitArchitectureRepo(self)
        repo.model(system, snapshot.rules)
        for contract in system["contracts"]:
            repo.write_bytes(contract["path"], (ROOT / contract["path"]).read_bytes())
        base = repo.commit("registered Trust CI owners and contracts")
        nodes = {node["id"]: node for node in system["nodes"]}
        nodes["NODE-TRUST-CI-API"]["repository_paths"].extend([
            "trust-ci/src/adaptive_trust_ci/authority.py",
            "trust-ci/src/adaptive_trust_ci/store.py",
        ])
        nodes["NODE-TRUST-CI-POSTGRES"]["repository_paths"].remove(
            "trust-ci/src/adaptive_trust_ci/store.py"
        )
        repo.write_json("architecture/system.yaml", system)
        repo.write_text("trust-ci/src/adaptive_trust_ci/authority.py", "VALUE = 1\n")
        repo.write_text("trust-ci/src/adaptive_trust_ci/store.py", "VALUE = 2\n")
        contract_path = "engineering/contracts/openapi/trust-ci.v1.json"
        document = json.loads((ROOT / contract_path).read_text())
        document["info"]["description"] = document["info"].get("description", "") + " fixture metadata change"
        repo.write_json(contract_path, document)
        return repo, base, system

    def test_change_separation_admits_bound_trust_ci_metadata(self) -> None:
        repo, base, _ = self._trust_binding_repo()
        head = repo.commit("Trust CI source and mandatory metadata")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._change_separation(FIT.load_architecture(repo.root), diff)
        self.assertEqual(result.status, "pass", result.findings)
        self.assertIn("qualified Trust CI metadata", result.applicability.predicate)
        self.assertIn("architecture/system.yaml", result.applicability.predicate)
        self.assertIn("engineering/contracts/openapi/trust-ci.v1.json", result.applicability.predicate)
        missing_base = replace(diff, _base_state=None)
        self.assertEqual(FIT._change_separation(FIT.load_architecture(repo.root), missing_base).status, "fail")

    def test_change_separation_metadata_does_not_hide_implementation(self) -> None:
        repo, base, common_system = self._trust_binding_repo()
        common_head = repo.commit("Trust CI source and mandatory metadata")
        prepared = []
        for mutation in ("runtime", "secret", "edge", "owner", "other_source", "wildcard",
                         "local", "checker", "rules", "schema", "contract", "contract_role"):
            with self.subTest(mutation=mutation):
                repo.git("reset", "--hard", common_head)
                system = copy.deepcopy(common_system)
                nodes = {node["id"]: node for node in system["nodes"]}
                api = nodes["NODE-TRUST-CI-API"]
                if mutation == "runtime":
                    api["runtime"]["network"] = "local_only"
                elif mutation == "secret":
                    api["secrets"].remove("SECRET-WEBHOOK")
                elif mutation == "edge":
                    system["edges"][0]["failure_behavior"]["timeout_ms"] += 1
                elif mutation == "owner":
                    api["owner"] = "another operator"
                elif mutation == "other_source":
                    source = "trust-ci/src/adaptive_trust_ci/lease.py"
                    nodes["NODE-TRUST-CI-POSTGRES"]["repository_paths"].remove(source)
                    api["repository_paths"].append(source)
                    repo.write_text(source, "VALUE = 3\n")
                elif mutation == "wildcard":
                    api["repository_paths"].append("trust-ci/src/adaptive_trust_ci/new")
                    repo.write_text("trust-ci/src/adaptive_trust_ci/new/module.py", "VALUE = 3\n")
                elif mutation == "local":
                    repo.write_text("factory/src/local.py", "VALUE = 3\n")
                elif mutation == "checker":
                    repo.write_text(".getzilla/getzilla/architecture.py", "VALUE = 3\n")
                elif mutation == "rules":
                    rules = copy.deepcopy(ARCHITECTURE.load_architecture(ROOT).rules)
                    rules["change_separation_policies"][0]["severity"] = "warning"
                    repo.write_json("architecture/rules.yaml", rules)
                elif mutation == "schema":
                    schema_path = "schemas/architecture-system.schema.json"
                    schema = json.loads((ROOT / schema_path).read_text())
                    schema["description"] = "Changed executable model schema"
                    repo.write_json(schema_path, schema)
                elif mutation == "contract":
                    repo.write_json("engineering/contracts/openapi/unrelated.json", {"unknown": True})
                elif mutation == "contract_role":
                    next(item for item in system["contracts"] if item["id"] == "CONTRACT-TRUST-CI-OPENAPI")["compatibility"] = "exact"
                repo.write_json("architecture/system.yaml", system)
                head = repo.commit(mutation)
                prepared.append((mutation, head, FIT.load_architecture(repo.root)))
        for mutation, head, snapshot in prepared:
            with self.subTest(mutation=mutation):
                diff = self._frozen_fixture_diff(repo, base, head, snapshot)
                result = FIT._change_separation(snapshot, diff)
                self.assertEqual(result.status, "fail", result.findings)

    def _public_trust_baseline(self):
        snapshot = ARCHITECTURE.load_architecture(ROOT)
        repo = GitArchitectureRepo(self)
        repo.model(snapshot.system, snapshot.rules)
        for contract in snapshot.system["contracts"]:
            repo.write_bytes(contract["path"], (ROOT / contract["path"]).read_bytes())
        base = repo.commit("actual registered Trust CI baseline")
        return repo, base, snapshot

    def _frozen_fixture_diff(self, repo, base, head, snapshot):
        # Prepare all fixture commits first: changing Git registration between
        # checks invalidates the production cache's immutable baseline identity.
        # Each public-API snapshot was loaded while this exact head was checked out.
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        self.assertEqual(diff.base_sha, base)
        self.assertEqual(diff.head_sha, head)
        self.assertEqual(ARCHITECTURE.architecture_digests(snapshot)["architecture_digest"],
                         diff.head_architecture_digest)
        return diff

    def _public_trust_binding_repo(self, contract_indices=(0, 1, 2, 3), *, baseline=None):
        repo, base, snapshot = baseline or self._public_trust_baseline()
        if baseline is not None:
            repo.git("reset", "--hard", base)
        system = copy.deepcopy(snapshot.system)
        if not contract_indices:
            for node in system['nodes']:
                node['repository_paths'] = [p for p in node['repository_paths'] if p not in FIT._PUBLIC_WORKER_SOURCES]
            repo.model(system, snapshot.rules)
            if repo.git('diff', '--', 'architecture/system.yaml').strip():
                base = repo.commit('unowned public worker membership fixture')
            self.assertTrue(all(not any(path in FIT._PUBLIC_WORKER_SOURCES for path in node['repository_paths'])
                                for node in system['nodes']))
        descriptors = (
            ("github-public-lifecycle-projection", "CONTRACT-GITHUB-PUBLIC-LIFECYCLE-PROJECTION",
             "NODE-TRUST-CI-API", "json_schema", "consumer", "consumer_accepts_old", "api.py"),
            ("trust-ci-public-profile-selection", "CONTRACT-TRUST-CI-PUBLIC-PROFILE-SELECTION",
             "NODE-TRUST-CI-WORKER", "json_schema", "consumer", "consumer_accepts_old", "public_policy.py"),
            ("trust-ci-public-effective-policy", "CONTRACT-TRUST-CI-PUBLIC-EFFECTIVE-POLICY",
             "NODE-TRUST-CI-WORKER", "json_schema", "bidirectional", "bidirectional", "public_policy.py"),
            ("trust-ci-public-attestation-envelope", "CONTRACT-TRUST-CI-PUBLIC-ATTESTATION-ENVELOPE",
             "NODE-TRUST-CI-WORKER", "signed_payload", "producer", "producer_accepted_by_old", "public_runner.py"),
        )
        nodes = {node["id"]: node for node in system["nodes"]}
        for index in contract_indices:
            name, identity, owner, kind, role, compatibility, filename = descriptors[index]
            path = f"engineering/contracts/schemas/{name}.v1.json"
            system["contracts"].append({
                "id": identity, "path": path, "version": "1", "kind": kind,
                "role": role, "compatibility": compatibility,
            })
            nodes[owner]["public_contracts"].append(identity)
            source = f"trust-ci/src/adaptive_trust_ci/{filename}"
            if source not in nodes[owner]["repository_paths"]:
                nodes[owner]["repository_paths"].append(source)
            repo.write_text(source, "VALUE = 'public fixture'\n")
            repo.write_json(path, _json_schema({}))
        repo.model(system, snapshot.rules)
        return repo, base, system

    def test_change_separation_admits_only_exact_paired_public_contracts(self) -> None:
        baseline = self._public_trust_baseline()
        prepared = []
        for indices in ((0,), (1,), (2,), (3,), (0, 1, 2, 3)):
            with self.subTest(indices=indices):
                repo, base, system = self._public_trust_binding_repo(indices, baseline=baseline)
                head = repo.commit("paired public metadata")
                prepared.append((indices, head, FIT.load_architecture(repo.root)))
        for indices, head, snapshot in prepared:
            with self.subTest(indices=indices):
                diff = self._frozen_fixture_diff(repo, base, head, snapshot)
                result = FIT._change_separation(snapshot, diff)
                self.assertEqual(result.status, "pass", result.findings)
                qualified = FIT._trust_ci_metadata_paths(diff)
                self.assertIn("architecture/system.yaml", qualified)
                introduced = (
                    "CONTRACT-GITHUB-PUBLIC-LIFECYCLE-PROJECTION",
                    "CONTRACT-TRUST-CI-PUBLIC-PROFILE-SELECTION",
                    "CONTRACT-TRUST-CI-PUBLIC-EFFECTIVE-POLICY",
                    "CONTRACT-TRUST-CI-PUBLIC-ATTESTATION-ENVELOPE",
                )
                expected = {introduced[index] for index in indices}
                observed = set()
                for contract in snapshot.system["contracts"]:
                    if contract["id"] in expected:
                        observed.add(contract["id"])
                        self.assertIn(contract["path"], qualified)
                self.assertEqual(observed, expected)

    def test_change_separation_public_contracts_preserve_original_envelope(self) -> None:
        mutations = (
            "path", "identity", "version", "kind", "role", "compatibility", "contract_owner",
            "missing_source", "unrelated_source", "missing_registration", "worker_runtime",
            "worker_secrets", "worker_owner", "worker_domain", "worker_type", "old_binding",
            "old_contract", "edge", "node", "new_node", "worker_prefix", "arbitrary_source",
            "extra_schema", "local", "checker", "rules",
        )
        repo, base, common_system = self._public_trust_binding_repo()
        common_head = repo.commit("paired public metadata before mutations")
        prepared = []
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                repo.git("reset", "--hard", common_head)
                system = copy.deepcopy(common_system)
                nodes = {node["id"]: node for node in system["nodes"]}
                worker = nodes["NODE-TRUST-CI-WORKER"]
                contract = system["contracts"][-1]
                source = "trust-ci/src/adaptive_trust_ci/public_runner.py"
                if mutation in {"path", "identity", "version", "kind", "role", "compatibility"}:
                    field = "id" if mutation == "identity" else mutation
                    value = {"path": "engineering/contracts/schemas/other.v1.json", "identity": "CONTRACT-OTHER",
                             "version": "2", "kind": "json_schema", "role": "consumer", "compatibility": "exact"}[mutation]
                    if field == "id":
                        worker["public_contracts"].remove(contract["id"])
                        worker["public_contracts"].append(value)
                    if field == "path":
                        repo.write_json(value, _json_schema({}))
                    contract[field] = value
                elif mutation == "contract_owner":
                    worker["public_contracts"].remove(contract["id"])
                    nodes["NODE-TRUST-CI-API"]["public_contracts"].append(contract["id"])
                elif mutation in {"missing_source", "unrelated_source"}:
                    (repo.root / source).unlink()
                    if mutation == "unrelated_source":
                        repo.write_text("trust-ci/src/adaptive_trust_ci/policy.py", "VALUE = 2\n")
                elif mutation == "missing_registration":
                    worker["repository_paths"].remove(source)
                elif mutation == "worker_runtime":
                    worker["runtime"]["network"] = "local_only"
                elif mutation == "worker_secrets":
                    worker["secrets"].remove("SECRET-CI-SIGNING")
                elif mutation == "worker_owner":
                    worker["owner"] = "other operators"
                elif mutation == "worker_domain":
                    worker["trust_domain"] = "TD-TRUST-CI-CONTROL"
                elif mutation == "worker_type":
                    worker["type"] = "service"
                elif mutation == "old_binding":
                    worker["repository_paths"].remove("trust-ci/src/adaptive_trust_ci/signing.py")
                    repo.write_text("trust-ci/src/adaptive_trust_ci/signing.py", "VALUE = 2\n")
                elif mutation == "old_contract":
                    system["contracts"][0]["version"] = "2"
                elif mutation == "edge":
                    system["edges"][0]["failure_behavior"]["timeout_ms"] += 1
                elif mutation == "node":
                    nodes["NODE-TRUST-CI-POSTGRES"]["owner"] = "other operators"
                elif mutation == "new_node":
                    added = copy.deepcopy(nodes["NODE-TRUST-CI-API"])
                    added.update(id="NODE-TRUST-CI-EXTRA", repository_paths=["trust-ci/src/adaptive_trust_ci/extra.py"], public_contracts=[])
                    system["nodes"].append(added)
                    repo.write_text("trust-ci/src/adaptive_trust_ci/extra.py", "VALUE = 2\n")
                elif mutation == "worker_prefix":
                    worker["repository_paths"].append("trust-ci/src/adaptive_trust_ci/public")
                    repo.write_text("trust-ci/src/adaptive_trust_ci/public/module.py", "VALUE = 2\n")
                elif mutation == "arbitrary_source":
                    extra = "trust-ci/src/adaptive_trust_ci/public_arbitrary.py"
                    worker["repository_paths"].append(extra)
                    repo.write_text(extra, "VALUE = 2\n")
                elif mutation == "extra_schema":
                    repo.write_json("engineering/contracts/schemas/extra.v1.json", _json_schema({}))
                elif mutation == "local":
                    repo.write_text("factory/src/local.py", "VALUE = 2\n")
                elif mutation == "checker":
                    repo.write_text(".getzilla/getzilla/architecture_fitness.py", "VALUE = 2\n")
                elif mutation == "rules":
                    rules = copy.deepcopy(ARCHITECTURE.load_architecture(ROOT).rules)
                    rules["change_separation_policies"][0]["severity"] = "warning"
                    repo.write_json("architecture/rules.yaml", rules)
                repo.write_json("architecture/system.yaml", system)
                head = repo.commit(mutation)
                prepared.append((mutation, head, FIT.load_architecture(repo.root)))
        for mutation, head, snapshot in prepared:
            with self.subTest(mutation=mutation):
                diff = self._frozen_fixture_diff(repo, base, head, snapshot)
                self.assertEqual(FIT._change_separation(snapshot, diff).status, "fail")

    def test_public_metadata_requires_changed_schema_and_exact_paired_source_bytes(self) -> None:
        for unchanged in ("schema", "source"):
            with self.subTest(unchanged=unchanged):
                repo, _base, system = self._public_trust_binding_repo((3,))
                path = (system["contracts"][-1]["path"] if unchanged == "schema" else
                        "trust-ci/src/adaptive_trust_ci/public_runner.py")
                # Only these bytes enter the comparison base; their later registration
                # must not turn unchanged bytes into evidence of a paired change.
                repo.git("add", path)
                repo.git("commit", "-qm", "unchanged pairing predecessor")
                base = repo.git("rev-parse", "HEAD")
                repo.write_text("trust-ci/src/adaptive_trust_ci/policy.py", "VALUE = 'unrelated legacy edit'\n")
                head = repo.commit("registration without paired byte change")
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                self.assertEqual(FIT._change_separation(FIT.load_architecture(repo.root), diff).status, "fail")

    def test_public_lifecycle_metadata_accepts_existing_api_owned_webhook_pair(self) -> None:
        repo, base, _system = self._public_trust_binding_repo((0,))
        (repo.root / "trust-ci/src/adaptive_trust_ci/api.py").unlink()
        repo.write_text("trust-ci/src/adaptive_trust_ci/webhooks.py", "VALUE = 'public ingestion fixture'\n")
        head = repo.commit("paired lifecycle ingestion")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        self.assertEqual(FIT._change_separation(FIT.load_architecture(repo.root), diff).status, "pass")

    def test_public_membership_fixture_starts_without_a_candidate_owner(self):
        _repo, _base, system = self._public_trust_binding_repo(())
        self.assertFalse([p for n in system['nodes'] for p in n['repository_paths'] if p in FIT._PUBLIC_WORKER_SOURCES])
        actual = ARCHITECTURE.load_architecture(ROOT)
        local = next(n for n in actual.system['nodes'] if n['id'] == 'NODE-LOCAL-SECURITY-BUNDLE')
        self.assertIn('trust-ci/src/adaptive_trust_ci/public_admission.py', local['repository_paths'])

    def test_duplicate_public_source_owner_is_still_rejected(self):
        repo, _base, system = self._public_trust_binding_repo(())
        source = 'trust-ci/src/adaptive_trust_ci/public_admission.py'
        for identity in ('NODE-LOCAL-SECURITY-BUNDLE', 'NODE-TRUST-CI-WORKER'):
            node = next(n for n in system['nodes'] if n['id'] == identity)
            if source not in node['repository_paths']:
                node['repository_paths'].append(source)
        repo.write_json('architecture/system.yaml', system)
        with self.assertRaises(ARCHITECTURE.ArchitectureError) as caught:
            FIT.load_architecture(repo.root)
        self.assertEqual(caught.exception.code, 'path')

    def test_public_worker_source_membership_is_exact_and_envelope_preserving(self) -> None:
        approved = ("public_models.py", "public_policy.py", "source_safety.py",
                    "public_storage.py", "public_checkout.py", "public_runner.py")
        rejected = ("public_admission.py", "public_extra.py")
        repo, base, common_system = self._public_trust_binding_repo(())
        # Freeze first registration, even when the real model already owns a source.
        # Actual API ownership and forbidden transfers are checked separately below.
        sources = {f"trust-ci/src/adaptive_trust_ci/{name}" for name in (*approved, *rejected)}
        for node in common_system["nodes"]:
            node["repository_paths"] = [path for path in node["repository_paths"] if path not in sources]
        repo.write_json("architecture/system.yaml", common_system)
        base = repo.commit("before public worker source registration")
        prepared = []
        for filename in (*approved, *rejected):
            with self.subTest(filename=filename):
                repo.git("reset", "--hard", base)
                system = copy.deepcopy(common_system)
                worker = next(node for node in system["nodes"] if node["id"] == "NODE-TRUST-CI-WORKER")
                source = f"trust-ci/src/adaptive_trust_ci/{filename}"
                worker["repository_paths"].append(source)
                repo.write_json("architecture/system.yaml", system)
                repo.write_text(source, "VALUE = 2\n")
                head = repo.commit("worker membership")
                prepared.append((filename, head, FIT.load_architecture(repo.root)))
        for filename, head, snapshot in prepared:
            with self.subTest(filename=filename):
                diff = self._frozen_fixture_diff(repo, base, head, snapshot)
                self.assertEqual(FIT._change_separation(snapshot, diff).status,
                                 "pass" if filename in approved else "fail")

    def test_public_admission_keeps_api_ownership_and_rejects_worker_transfer(self) -> None:
        source = "trust-ci/src/adaptive_trust_ci/public_admission_legacy.py"
        repo, base, baseline = self._public_trust_baseline()
        self.assertEqual([node["id"] for node in baseline.system["nodes"]
                          if source in node["repository_paths"]], ["NODE-TRUST-CI-API"])
        system = copy.deepcopy(baseline.system)
        nodes = {node["id"]: node for node in system["nodes"]}
        nodes["NODE-TRUST-CI-WORKER"]["repository_paths"].append(source)
        repo.write_json("architecture/system.yaml", system)
        with self.assertRaisesRegex(ARCHITECTURE.ArchitectureError, "repository path ownership tie"):
            FIT.load_architecture(repo.root)
        nodes["NODE-TRUST-CI-API"]["repository_paths"].remove(source)
        repo.write_json("architecture/system.yaml", system)
        repo.write_text(source, "VALUE = 'attempted ownership transfer'\n")
        head = repo.commit("API admission cannot become worker metadata")
        snapshot = FIT.load_architecture(repo.root)
        diff = self._frozen_fixture_diff(repo, base, head, snapshot)
        self.assertEqual(FIT._change_separation(snapshot, diff).status, "fail")

    def test_changed_code_budget_counts_bytes_lines_and_ast_complexity(self) -> None:
        metrics = (
            ("max_changed_bytes", 8, "VALUE = 'too large'\n"),
            ("max_changed_lines", 1, "VALUE = 1\nOTHER = 2\n"),
            ("max_ast_complexity", 1, "if True:\n    VALUE = 1\nif False:\n    VALUE = 2\n"),
        )
        for field, limit, source in metrics:
            with self.subTest(metric=field):
                rules = _rules()
                budget = {
                    "id": "FIT-BUDGET",
                    "path_prefixes": ["src"],
                    "max_changed_bytes": 1000,
                    "max_changed_lines": 100,
                    "max_ast_complexity": 100,
                    "severity": "error",
                }
                budget[field] = limit
                rules["code_budgets"] = [budget]
                repo, base = self._repo(rules=rules)
                repo.write_text("src/app.py", source)
                head = repo.commit(field)
                result = self._results(self._evaluate(repo, base, head))["code_budget"]
                self.assertEqual(result.status, "fail")
                self.assertTrue(any(field in finding for finding in result.findings))

    def test_factory_test_budget_unions_discovery_shim_and_fails_over_800000(self) -> None:
        identity = "FIT-BOUNDED-FACTORY-TEST-CHANGE"
        budget = self._repository_code_budgets(identity)[0]
        self.assertEqual(
            budget["path_prefixes"],
            ["factory/tests", "tests/test_factory_v15_decisions.py"],
        )
        self.assertEqual(budget["max_changed_bytes"], 800_000)
        rules = _rules()
        rules["code_budgets"] = [budget]
        repo, base = self._repo(rules=rules)
        repo.write_text("factory/tests/payload.txt", "f" * 400_001)
        repo.write_text("tests/test_factory_v15_decisions.py", "#" + "s" * 399_999)
        head = repo.commit("factory tests plus root discovery shim")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            (f"{identity}: max_changed_bytes 800001 exceeds 800000",),
        )
        self.assertTrue(
            {"factory/tests/payload.txt", "tests/test_factory_v15_decisions.py"}
            <= set(result.applicability.scanned_scope)
        )

    def test_changed_code_budget_rejects_unknown_non_python_line_metrics(self) -> None:
        for label, content in (
            ("nul", b"line one\0\nline two\n"),
            ("invalid utf8", b"line one\n\xff\n"),
        ):
            with self.subTest(label=label):
                rules = _rules()
                rules["code_budgets"] = [{
                    "id": "FIT-BUDGET",
                    "path_prefixes": ["src"],
                    "max_changed_bytes": 1000,
                    "max_changed_lines": 1,
                    "max_ast_complexity": 100,
                    "severity": "error",
                }]
                repo, base = self._repo(rules=rules)
                repo.write_text("src/readable.js", "const value = 1;\n")
                repo.write_bytes("src/opaque.js", content)
                head = repo.commit("unknown line metric")
                report = self._evaluate(repo, base, head, pre_risk="yellow")
                result = self._results(report)["code_budget"]
                self.assertEqual(result.status, "unsupported")
                self.assertEqual(report.status, "fail")
                self.assertIn("src/opaque.js", result.applicability.scanned_scope)
                self.assertIn("unknown line statistics", " ".join(result.findings))
                self.assertGreaterEqual(
                    FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
                )

    def test_overlapping_code_budgets_report_each_applicable_failure(self) -> None:
        identities = (
            "FIT-BOUNDED-ALL-GOVERNED-CHANGE",
            "FIT-BOUNDED-FACTORY-CHANGE",
            "FIT-BOUNDED-FACTORY-SOURCE-CHANGE",
        )
        rules = _rules()
        rules["code_budgets"] = self._repository_code_budgets(*identities)
        for budget in rules["code_budgets"]:
            budget.update(
                max_changed_bytes=1,
                max_changed_lines=100,
                max_ast_complexity=100,
            )
        repo, base = self._repo(rules=rules)
        repo.write_text("factory/src/app.txt", "two")
        head = repo.commit("overlapping budget failures")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            tuple(
                f"{identity}: max_changed_bytes 3 exceeds 1"
                for identity in identities
            ),
        )

    def test_narrow_budget_can_fail_while_parent_budgets_pass(self) -> None:
        identities = (
            "FIT-BOUNDED-ALL-GOVERNED-CHANGE",
            "FIT-BOUNDED-FACTORY-CHANGE",
            "FIT-BOUNDED-FACTORY-SOURCE-CHANGE",
        )
        rules = _rules()
        rules["code_budgets"] = self._repository_code_budgets(*identities)
        for budget in rules["code_budgets"]:
            budget.update(
                max_changed_bytes=1_000,
                max_changed_lines=100,
                max_ast_complexity=100,
            )
        rules["code_budgets"][2]["max_changed_bytes"] = 10
        repo, base = self._repo(rules=rules)
        repo.write_text("factory/src/app.txt", "01234567890")
        head = repo.commit("source child alone exceeds budget")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            (
                "FIT-BOUNDED-FACTORY-SOURCE-CHANGE: "
                "max_changed_bytes 11 exceeds 10",
            ),
        )

    def test_combined_children_and_scopes_can_fail_parent_and_union_budgets(self) -> None:
        parent_identities = (
            "FIT-BOUNDED-ALL-GOVERNED-CHANGE",
            "FIT-BOUNDED-FACTORY-CHANGE",
            "FIT-BOUNDED-FACTORY-SOURCE-CHANGE",
            "FIT-BOUNDED-FACTORY-TEST-CHANGE",
        )
        rules = _rules()
        rules["code_budgets"] = self._repository_code_budgets(*parent_identities)
        for budget in rules["code_budgets"]:
            budget.update(
                max_changed_bytes=1_000,
                max_changed_lines=100,
                max_ast_complexity=100,
            )
        rules["code_budgets"][1]["max_changed_bytes"] = 15
        rules["code_budgets"][2]["max_changed_bytes"] = 10
        rules["code_budgets"][3]["max_changed_bytes"] = 10
        repo, base = self._repo(rules=rules)
        repo.write_text("factory/src/app.txt", "12345678")
        repo.write_text("factory/tests/test_app.txt", "abcdefgh")
        head = repo.commit("children pass while parent fails")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            ("FIT-BOUNDED-FACTORY-CHANGE: max_changed_bytes 16 exceeds 15",),
        )

        union_identities = (
            "FIT-BOUNDED-ARCHITECTURE-CHANGE",
            "FIT-BOUNDED-ALL-GOVERNED-CHANGE",
            "FIT-BOUNDED-FACTORY-CHANGE",
        )
        rules = _rules()
        rules["code_budgets"] = self._repository_code_budgets(*union_identities)
        for budget in rules["code_budgets"]:
            budget.update(
                max_changed_bytes=10,
                max_changed_lines=100,
                max_ast_complexity=100,
            )
        rules["code_budgets"][1]["max_changed_bytes"] = 15
        repo, base = self._repo(rules=rules)
        repo.write_text("architecture/note.txt", "12345678")
        repo.write_text("factory/note.txt", "abcdefgh")
        head = repo.commit("scope parents pass while union fails")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            ("FIT-BOUNDED-ALL-GOVERNED-CHANGE: max_changed_bytes 16 exceeds 15",),
        )

    def test_code_budget_prefixes_match_only_complete_path_segments(self) -> None:
        identities = (
            "FIT-BOUNDED-ALL-GOVERNED-CHANGE",
            "FIT-BOUNDED-FACTORY-CHANGE",
            "FIT-BOUNDED-FACTORY-SOURCE-CHANGE",
        )
        rules = _rules()
        rules["code_budgets"] = self._repository_code_budgets(*identities)
        for budget in rules["code_budgets"]:
            budget.update(
                max_changed_bytes=1,
                max_changed_lines=100,
                max_ast_complexity=100,
            )
        repo, base = self._repo(rules=rules)
        repo.write_text("factoryish/src/app.txt", "outside")
        head = repo.commit("sibling outside factory")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "not_applicable")

        repo, base = self._repo(rules=rules)
        repo.write_text("factory/srcish/app.txt", "inside parent only")
        head = repo.commit("source sibling inside factory")

        result = self._results(self._evaluate(repo, base, head))["code_budget"]

        self.assertEqual(result.status, "fail")
        self.assertEqual(
            result.findings,
            (
                "FIT-BOUNDED-ALL-GOVERNED-CHANGE: max_changed_bytes 18 exceeds 1",
                "FIT-BOUNDED-FACTORY-CHANGE: max_changed_bytes 18 exceeds 1",
            ),
        )

    def test_unknown_line_metrics_fail_closed_for_every_overlapping_budget(self) -> None:
        identities = (
            "FIT-BOUNDED-ALL-GOVERNED-CHANGE",
            "FIT-BOUNDED-FACTORY-CHANGE",
            "FIT-BOUNDED-FACTORY-SOURCE-CHANGE",
        )
        rules = _rules()
        rules["code_budgets"] = self._repository_code_budgets(*identities)
        for budget in rules["code_budgets"]:
            budget.update(
                max_changed_bytes=1_000,
                max_changed_lines=100,
                max_ast_complexity=100,
            )
        repo, base = self._repo(rules=rules)
        repo.write_bytes("factory/src/opaque.bin", b"line one\0\nline two\n")
        head = repo.commit("unknown nested line metrics")

        report = self._evaluate(repo, base, head, pre_risk="yellow")
        result = self._results(report)["code_budget"]

        self.assertEqual(result.status, "unsupported")
        self.assertEqual(report.status, "fail")
        self.assertEqual(
            result.findings,
            tuple(
                f"{identity}: unknown line statistics for factory/src/opaque.bin"
                for identity in identities
            ),
        )
        self.assertGreaterEqual(
            FIT.RISK_ORDER[report.post_risk], FIT.RISK_ORDER[report.pre_risk]
        )

    def test_contract_compatibility_rejects_directional_break(self) -> None:
        system = _system()
        system["contracts"] = [{
            "id": "CONTRACT-TEST",
            "kind": "json_schema",
            "path": "engineering/contracts/test.json",
            "version": "1",
            "role": "consumer",
            "compatibility": "consumer_accepts_old",
        }]
        system["nodes"][0]["public_contracts"] = ["CONTRACT-TEST"]
        rules = _rules()
        rules["contract_policies"] = [{
            "id": "FIT-CONTRACT",
            "contract_kinds": ["json_schema"],
            "compatibility": "consumer_accepts_old",
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json(
            "engineering/contracts/test.json",
            _json_schema({"id": {"type": "string"}}, ["id"]),
        )
        base = repo.commit("contract base")
        repo.write_json("engineering/contracts/test.json", _json_schema({}))
        head = repo.commit("contract break")
        result = self._results(self._evaluate(repo, base, head))["contract_compatibility"]
        self.assertEqual(result.status, "fail")
        self.assertIn("CONTRACT-TEST", " ".join(result.findings))

    def test_contract_compatibility_rechecks_unchanged_declared_ref_dependents(self) -> None:
        for changed_contract, expected_status in (
            ("CONTRACT-COMMON", "fail"),
            ("CONTRACT-UNRELATED", "pass"),
        ):
            with self.subTest(changed_contract=changed_contract):
                system = _system()
                system["contracts"] = [
                    {
                        "id": "CONTRACT-EVENT",
                        "kind": "event",
                        "path": "engineering/contracts/event.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                    {
                        "id": "CONTRACT-COMMON",
                        "kind": "json_schema",
                        "path": "engineering/contracts/common.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                    {
                        "id": "CONTRACT-UNRELATED",
                        "kind": "json_schema",
                        "path": "engineering/contracts/unrelated.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                ]
                system["nodes"][0]["public_contracts"] = [
                    item["id"] for item in system["contracts"]
                ]
                rules = _rules()
                rules["contract_policies"] = [
                    {
                        "id": "FIT-CONTRACT",
                        "contract_kinds": ["event", "json_schema"],
                        "compatibility": "consumer_accepts_old",
                        "severity": "error",
                    }
                ]
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_json(
                    "engineering/contracts/event.json", {"$ref": "common.json"}
                )
                repo.write_json(
                    "engineering/contracts/common.json",
                    {"type": "integer", "description": "money is cents"},
                )
                repo.write_json(
                    "engineering/contracts/unrelated.json",
                    {"type": "string", "description": "unrelated alpha"},
                )
                base = repo.commit("declared ref baseline")
                path = (
                    "engineering/contracts/common.json"
                    if changed_contract == "CONTRACT-COMMON"
                    else "engineering/contracts/unrelated.json"
                )
                changed = (
                    {"type": "integer", "description": "money is dollars"}
                    if changed_contract == "CONTRACT-COMMON"
                    else {"type": "string", "description": "unrelated beta"}
                )
                repo.write_json(path, changed)
                head = repo.commit("description-only dependency change")
                result = self._results(self._evaluate(repo, base, head))[
                    "contract_compatibility"
                ]
                self.assertEqual(result.status, expected_status)
                if expected_status == "fail":
                    self.assertIn("CONTRACT-EVENT", " ".join(result.findings))

    def test_contract_compatibility_ignores_unrelated_unsupported_contracts(self) -> None:
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-EVENT",
                "kind": "event",
                "path": "engineering/contracts/event.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-COMMON",
                "kind": "json_schema",
                "path": "engineering/contracts/common.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-UNRELATED",
                "kind": "json_schema",
                "path": "engineering/contracts/unrelated.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [{
            "id": "FIT-CONTRACT",
            "contract_kinds": ["event", "json_schema"],
            "compatibility": "consumer_accepts_old",
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/event.json", {"$ref": "common.json"})
        repo.write_json(
            "engineering/contracts/common.json",
            {"type": "integer", "description": "money is cents"},
        )
        repo.write_json(
            "engineering/contracts/unrelated.json",
            {"type": "string", "not": {"const": "unsupported"}},
        )
        base = repo.commit("contract dependency baseline")
        repo.write_json(
            "engineering/contracts/common.json",
            {"type": "integer", "description": "money is dollars"},
        )
        head = repo.commit("referenced contract changed")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(result.status, "fail")
        self.assertIn("CONTRACT-EVENT", result.applicability.scanned_scope)
        self.assertNotIn("CONTRACT-UNRELATED", result.applicability.scanned_scope)

    def _reference_grammar_repo(
        self,
        event_reference: str,
        common_document: dict,
        changed_common_document: dict,
        changed_event_document: dict | None = None,
    ) -> tuple[GitArchitectureRepo, str, str]:
        """Inventory where only ``CONTRACT-EVENT`` points at ``CONTRACT-COMMON``.

        Every reference-grammar case shares this inventory, the same policy and the same
        description-only change to the referenced contract; only the spelling of the
        ``$ref`` differs.  A dependent that drops out of the comparison therefore fails
        because of the grammar and nothing else.
        """
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-EVENT",
                "kind": "event",
                "path": "engineering/contracts/event.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-COMMON",
                "kind": "json_schema",
                "path": "engineering/contracts/common.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-UNRELATED",
                "kind": "json_schema",
                "path": "engineering/contracts/unrelated.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["event", "json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/event.json", {"$ref": event_reference})
        repo.write_json("engineering/contracts/common.json", common_document)
        repo.write_json(
            "engineering/contracts/unrelated.json",
            {"type": "string", "description": "unrelated alpha"},
        )
        base = repo.commit("reference grammar baseline")
        if changed_event_document is not None:
            repo.write_json("engineering/contracts/event.json", changed_event_document)
        repo.write_json("engineering/contracts/common.json", changed_common_document)
        head = repo.commit("referenced contract changed")
        return repo, base, head

    def test_contract_compatibility_rechecks_dependents_of_every_reference_grammar(self) -> None:
        whole_document = {"type": "integer", "description": "money is cents"}
        whole_document_changed = {"type": "integer", "description": "money is dollars"}
        fragment_bearing = {"$defs": {"money": whole_document}}
        fragment_bearing_changed = {"$defs": {"money": whole_document_changed}}
        declared_id = {"$id": "urn:adaptive-grok.test:common", **fragment_bearing}
        declared_id_changed = {"$id": "urn:adaptive-grok.test:common", **fragment_bearing_changed}
        for case in (
            {
                "label": "plain relative path",
                "reference": "common.json",
                "common": whole_document,
                "changed": whole_document_changed,
            },
            {
                "label": "declared $id",
                "reference": "urn:adaptive-grok.test:common",
                "common": {"$id": "urn:adaptive-grok.test:common", **whole_document},
                "changed": {"$id": "urn:adaptive-grok.test:common", **whole_document_changed},
            },
            {
                "label": "path with JSON pointer",
                "reference": "common.json#/$defs/money",
                "common": fragment_bearing,
                "changed": fragment_bearing_changed,
            },
            {
                "label": "declared $id with JSON pointer",
                "reference": "urn:adaptive-grok.test:common#/$defs/money",
                "common": declared_id,
                "changed": declared_id_changed,
            },
        ):
            with self.subTest(grammar=case["label"]):
                repo, base, head = self._reference_grammar_repo(
                    case["reference"], case["common"], case["changed"]
                )
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
                self.assertIn("CONTRACT-EVENT", result.applicability.scanned_scope)
                self.assertNotIn("CONTRACT-UNRELATED", result.applicability.scanned_scope)
                self.assertEqual(result.status, "fail")
                self.assertTrue(
                    any(
                        finding.startswith("CONTRACT-EVENT:")
                        for finding in result.findings
                    ),
                    result.findings,
                )

    def test_contract_compatibility_ignores_reference_without_declared_target(self) -> None:
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-COMMON",
                "kind": "json_schema",
                "path": "engineering/contracts/common.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-ORPHAN",
                "kind": "json_schema",
                "path": "engineering/contracts/orphan.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-ESCAPE",
                "kind": "json_schema",
                "path": "engineering/contracts/escape.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-EXTERNAL",
                "kind": "json_schema",
                "path": "engineering/contracts/external.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json(
            "engineering/contracts/common.json",
            {"type": "integer", "description": "money is cents"},
        )
        repo.write_json(
            "engineering/contracts/orphan.json",
            {"$ref": "urn:adaptive-grok.test:undeclared"},
        )
        repo.write_json(
            "engineering/contracts/escape.json",
            {"$ref": "../../../outside/money.json"},
        )
        repo.write_json(
            "engineering/contracts/external.json",
            {"$ref": "https://example.test/schema.json"},
        )
        base = repo.commit("undeclared reference baseline")
        repo.write_json(
            "engineering/contracts/common.json",
            {"type": "integer", "description": "money is dollars"},
        )
        head = repo.commit("referenced contract changed")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(result.status, "pass")
        self.assertEqual(set(result.applicability.scanned_scope), {"CONTRACT-COMMON"})

    def test_contract_compatibility_still_reports_referrer_with_undeclared_reference(self) -> None:
        for reference in (
            "urn:adaptive-grok.test:undeclared",
            "../../../outside/money.json",
            "https://example.test/schema.json",
        ):
            with self.subTest(reference=reference):
                repo, base, head = self._reference_grammar_repo(
                    reference,
                    {"type": "integer", "description": "money is cents"},
                    {"type": "integer", "description": "money is dollars"},
                    changed_event_document={"$ref": reference, "description": "referrer changed"},
                )
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
                self.assertIn("CONTRACT-EVENT", result.applicability.scanned_scope)
                self.assertIn("CONTRACT-EVENT", " ".join(result.findings))
                self.assertNotEqual(result.status, "pass")

    def test_contract_dependency_closure_uses_declared_path_precedence_issue_146(self) -> None:
        """Issue #146: a reverse edge names every contract a ``$ref`` can point at.

        ``CONTRACT-CLAIMANT`` declares an ``$id`` that is textually identical to the
        referrer's ``$ref`` base, and that same base resolves to ``CONTRACT-TARGET``'s
        declared path.  Reverse identity conservatively retains the union of both tables,
        while the comparator follows the concrete path.  Claimant edits can cause extra
        re-verification, but cannot redirect the referrer's verdict to the claimant.
        """
        shadowed_path = "engineering/contracts/dir/target.json"
        reference_text = "dir/target.json"
        for changed_contract in ("CONTRACT-TARGET", "CONTRACT-CLAIMANT"):
            with self.subTest(changed_contract=changed_contract):
                system = _system()
                system["contracts"] = [
                    {
                        "id": "CONTRACT-REFERRER",
                        "kind": "event",
                        "path": "engineering/contracts/referrer.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                    {
                        "id": "CONTRACT-TARGET",
                        "kind": "json_schema",
                        "path": shadowed_path,
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                    {
                        "id": "CONTRACT-CLAIMANT",
                        "kind": "json_schema",
                        "path": "engineering/contracts/claimant.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                ]
                system["nodes"][0]["public_contracts"] = [
                    item["id"] for item in system["contracts"]
                ]
                rules = _rules()
                rules["contract_policies"] = [
                    {
                        "id": "FIT-CONTRACT",
                        "contract_kinds": ["event", "json_schema"],
                        "compatibility": "consumer_accepts_old",
                        "severity": "error",
                    }
                ]
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_json(
                    "engineering/contracts/referrer.json", {"$ref": reference_text}
                )
                repo.write_json(shadowed_path, {"type": "string", "minLength": 1})
                repo.write_json(
                    "engineering/contracts/claimant.json",
                    {"$id": reference_text, "type": "string", "minLength": 1},
                )
                base = repo.commit("path shadowed by claimant id baseline")
                if changed_contract == "CONTRACT-TARGET":
                    repo.write_json(shadowed_path, {"type": "string", "minLength": 9})
                else:
                    repo.write_json(
                        "engineering/contracts/claimant.json",
                        {"$id": reference_text, "type": "string", "minLength": 9},
                    )
                head = repo.commit("narrowed constraint")
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
                # The dependent is re-verified whichever of the two candidates changed, and
                # nothing else is dragged in: the union is exactly path candidate + $id
                # candidate, so widening cannot degenerate into "compare everything".
                self.assertEqual(
                    set(result.applicability.scanned_scope),
                    {changed_contract, "CONTRACT-REFERRER"},
                )
                self.assertEqual(result.status, "fail")
                self.assertTrue(
                    any(
                        finding.startswith(f"{changed_contract}:")
                        for finding in result.findings
                    ),
                    result.findings,
                )
                if changed_contract == "CONTRACT-CLAIMANT":
                    self.assertFalse(
                        any(
                            finding.startswith("CONTRACT-REFERRER:")
                            for finding in result.findings
                        ),
                        result.findings,
                    )
                else:
                    self.assertIn("CONTRACT-REFERRER: narrowed_constraint", result.findings)

    def test_unsafe_declared_id_alias_keeps_both_dependency_candidates(self) -> None:
        for reference, concrete_path in (
            ("./alias.json", "contracts/alias.json"),
            ("alias+v1.json", "contracts/alias+v1.json"),
        ):
            for fail_closed in (False, True):
                with self.subTest(reference=reference, fail_closed=fail_closed):
                    signals = []
                    candidates = FIT._reference_identity_candidates(
                        "contracts/root.json", reference,
                        {reference: ["contracts/target.json"]},
                        frozenset((concrete_path, "contracts/target.json")),
                        fail_closed=fail_closed, signals=signals,
                    )
                    self.assertEqual(candidates, {concrete_path, "contracts/target.json"})
                    self.assertEqual(signals, [])

    def test_contract_dependency_closure_shares_the_comparator_reference_grammar(self) -> None:
        """Issue #146 guard: the closure interprets ``$ref`` through the comparator's function.

        The two symbols are asserted to be one implementation, then a spy proves an
        ``$id`` reference actually travelled through it under both identity tables, with the
        declared-path look-up among them.  A closure that grows its own grammar again, one
        that is "simplified" into the comparator's ``resolve()`` ordering, or one that
        consults only a single table fails here even while its edges still look plausible.
        """
        self.assertIs(
            FIT.schema_reference_target_path, ARCHITECTURE.schema_reference_target_path
        )
        self.assertIs(FIT.schema_reference_parts, ARCHITECTURE.schema_reference_parts)
        declared_id = "urn:adaptive-grok.test:common"
        repo, base, head = self._reference_grammar_repo(
            f"{declared_id}#/$defs/money",
            {"$id": declared_id, "$defs": {"money": {"type": "integer"}}},
            {"$id": declared_id, "$defs": {"money": {"type": "string"}}},
        )
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        seen: list[tuple[str, str, str]] = []
        real = ARCHITECTURE.schema_reference_target_path

        def spy(referrer_path, reference_base, *arguments, **keywords):
            seen.append((referrer_path, reference_base, keywords.get("precedence", "")))
            return real(referrer_path, reference_base, *arguments, **keywords)

        with patch.object(FIT, "schema_reference_target_path", side_effect=spy):
            result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertIn(
            (
                "engineering/contracts/event.json",
                declared_id,
                ARCHITECTURE.SCHEMA_REFERENCE_PATH_FIRST,
            ),
            seen,
        )
        self.assertIn(
            (
                "engineering/contracts/event.json",
                declared_id,
                ARCHITECTURE.SCHEMA_REFERENCE_ID_FIRST,
            ),
            seen,
        )
        self.assertIn("CONTRACT-EVENT", result.applicability.scanned_scope)

    def test_contract_compatibility_fails_closed_on_duplicate_declared_schema_id(self) -> None:
        for colliding in (False, True):
            with self.subTest(colliding=colliding):
                system = _system()
                system["contracts"] = [
                    {
                        "id": "CONTRACT-COLLIDER-A",
                        "kind": "json_schema",
                        "path": "engineering/contracts/a.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                    {
                        "id": "CONTRACT-COLLIDER-B",
                        "kind": "json_schema",
                        "path": "engineering/contracts/b.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                    {
                        "id": "CONTRACT-DEPENDENT",
                        "kind": "json_schema",
                        "path": "engineering/contracts/dependent.json",
                        "version": "1",
                        "role": "consumer",
                        "compatibility": "consumer_accepts_old",
                    },
                ]
                system["nodes"][0]["public_contracts"] = [
                    item["id"] for item in system["contracts"]
                ]
                rules = _rules()
                rules["contract_policies"] = [
                    {
                        "id": "FIT-CONTRACT",
                        "contract_kinds": ["json_schema"],
                        "compatibility": "consumer_accepts_old",
                        "severity": "error",
                    }
                ]
                referenced_id = "urn:adaptive-grok.test:money"
                collider_id = "urn:adaptive-grok.test:other"
                repo = GitArchitectureRepo(self)
                repo.model(system, rules)
                repo.write_json(
                    "engineering/contracts/a.json",
                    {
                        "$id": referenced_id if colliding else collider_id,
                        "type": "integer",
                        "description": "a base",
                    },
                )
                repo.write_json(
                    "engineering/contracts/b.json",
                    {
                        "$id": referenced_id,
                        "type": "integer",
                        "description": "b base",
                    },
                )
                repo.write_json(
                    "engineering/contracts/dependent.json",
                    {"$ref": referenced_id, "description": "dependent base"},
                )
                base = repo.commit("schema id baseline")
                repo.write_json(
                    "engineering/contracts/b.json",
                    {
                        "$id": referenced_id,
                        "type": "integer",
                        "description": "b head",
                    },
                )
                head = repo.commit("one referenced contract changed")
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                if colliding:
                    with self.assertRaises(FIT.ArchitectureError) as captured:
                        FIT._contract_compatibility(diff._head_state.snapshot, diff)
                    self.assertEqual(captured.exception.code, "contract")
                    self.assertIn("ambiguous declared schema id", str(captured.exception))
                else:
                    result = FIT._contract_compatibility(
                        diff._head_state.snapshot, diff
                    )
                    self.assertIn("CONTRACT-DEPENDENT", result.applicability.scanned_scope)

    def _duplicate_declared_id_repo(
        self, base_a_id: str, head_edits: dict[str, dict]
    ) -> tuple[GitArchitectureRepo, str, str]:
        """Repo where ``CONTRACT-COLLIDER-A`` carries ``base_a_id`` and head applies edits.

        ``CONTRACT-DEPENDENT`` references ``urn:adaptive-grok.test:money``, which
        ``CONTRACT-COLLIDER-B`` declares in both states, so the only thing that decides
        whether the reference is attributable is which state ``CONTRACT-COLLIDER-A`` shares
        that ``$id`` in.  Every arm below differs from another by one inventory only.
        """
        referenced_id = "urn:adaptive-grok.test:money"
        system = _system()
        system["contracts"] = [
            {
                "id": identity,
                "kind": "json_schema",
                "path": path,
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            }
            for identity, path in (
                ("CONTRACT-COLLIDER-A", "engineering/contracts/a.json"),
                ("CONTRACT-COLLIDER-B", "engineering/contracts/b.json"),
                ("CONTRACT-DEPENDENT", "engineering/contracts/dependent.json"),
                ("CONTRACT-UNRELATED", "engineering/contracts/unrelated.json"),
            )
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json(
            "engineering/contracts/a.json",
            {"$id": base_a_id, "type": "integer", "description": "a base"},
        )
        repo.write_json(
            "engineering/contracts/b.json",
            {"$id": referenced_id, "type": "integer", "description": "b base"},
        )
        repo.write_json(
            "engineering/contracts/dependent.json",
            {"$ref": referenced_id, "description": "dependent base"},
        )
        repo.write_json(
            "engineering/contracts/unrelated.json",
            {"type": "string", "description": "unrelated base"},
        )
        base = repo.commit("duplicate declared id baseline")
        for path, document in head_edits.items():
            repo.write_json(path, document)
        head = repo.commit("duplicate declared id change")
        return repo, base, head

    def test_contract_compatibility_bounds_duplicate_declared_id_to_certified_state(
        self
    ) -> None:
        """Review finding A: an ``$id`` collision may only abort the state being certified.

        The closure walks both inventories.  When only the base carries a shared ``$id``, the
        collision is inherited authored state, and aborting on it made every contract pull
        request against that base fail in the gate *and* the request that removes the
        collision too -- its own base is the poisoned one -- so recovery needed a revert of
        the gate change.  These arms pin the bounded rule: a collision in the certified state
        still fails closed naming the offenders, a base-only collision is degraded to an
        attributed row and the dependent is still re-verified, and the cleanup pull request
        completes and reports.
        """
        referenced_id = "urn:adaptive-grok.test:money"
        clean_id = "urn:adaptive-grok.test:other"
        a_path = "engineering/contracts/a.json"
        b_path = "engineering/contracts/b.json"
        collider = {
            "colliding": referenced_id,
            "clean": clean_id,
        }

        def declared(schema_id: str, note: str) -> dict:
            return {"$id": schema_id, "type": "integer", "description": note}

        # Arms where the certified (head) state still carries the collision: fail closed and
        # name the offending id and both declared paths, so no operator has to read the gate.
        for arm, base_id, head_edits in (
            (
                "head-only collision",
                collider["clean"],
                {a_path: declared(collider["colliding"], "a head")},
            ),
            (
                "collision in both states",
                collider["colliding"],
                {a_path: declared(collider["colliding"], "a head")},
            ),
        ):
            with self.subTest(arm=arm):
                repo, base, head = self._duplicate_declared_id_repo(base_id, head_edits)
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                with self.assertRaises(FIT.ArchitectureError) as captured:
                    FIT._contract_compatibility(diff._head_state.snapshot, diff)
                message = str(captured.exception)
                self.assertEqual(captured.exception.code, "contract")
                self.assertIn("ambiguous declared schema id", message)
                self.assertIn(referenced_id, message)
                self.assertIn(a_path, message)
                self.assertIn(b_path, message)

        # Arm: the collision exists only in the base.  The dependent is still pulled in
        # through the head inventory, its own comparison degrades the way the comparator
        # already degrades an ambiguous reference, and the attributed row names the offenders.
        for arm, base_id, head_edits in (
            (
                "base-only collision",
                collider["colliding"],
                {
                    a_path: declared(collider["clean"], "a base"),
                    b_path: declared(collider["colliding"], "b head"),
                },
            ),
            (
                "cleanup pull request with an unrelated contract edited",
                collider["colliding"],
                {
                    a_path: declared(collider["clean"], "a head"),
                    "engineering/contracts/unrelated.json": {
                        "type": "string",
                        "description": "unrelated head",
                    },
                },
            ),
        ):
            with self.subTest(arm=arm):
                repo, base, head = self._duplicate_declared_id_repo(base_id, head_edits)
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                result = FIT._contract_compatibility(
                    diff._head_state.snapshot, diff
                )
                scope = set(result.applicability.scanned_scope)
                self.assertIn("CONTRACT-COLLIDER-A", scope)
                findings = "\n".join(result.findings)
                if arm == "base-only collision":
                    self.assertIn("CONTRACT-DEPENDENT", scope)
                    self.assertIn(
                        "CONTRACT-DEPENDENT: unsupported compatibility semantics",
                        result.findings,
                    )
                    self.assertIn(
                        "CONTRACT-DEPENDENT: unattributed reference: ambiguous declared"
                        f" schema id '{referenced_id}' declared by {a_path}, {b_path}",
                        findings,
                    )
                    self.assertEqual(result.status, "unsupported")
                else:
                    # Nothing the untouched referrer depends on moved, so its inherited
                    # collision is not this change's verdict and must not be charged to it.
                    self.assertNotIn("CONTRACT-DEPENDENT", scope)
                    self.assertNotIn("CONTRACT-DEPENDENT", findings)
                    self.assertIn("CONTRACT-UNRELATED", scope)

    def _one_sided_declared_id_repo(
        self, declare_id_in: str
    ) -> tuple[GitArchitectureRepo, str, str]:
        """Referrer byte-identical across the diff; only a declared ``$id`` moves state.

        ``declare_id_in`` picks which of the two states carries the ``$id`` the referrer
        names.  The reverse edge then exists in exactly one inventory, which is the only
        way to falsify the closure's union over ``before`` and ``after``: a case where both
        states carry the reference cannot tell a two-inventory walk from a one-inventory
        walk, and that is how the base-side half of the union went unpinned once already.
        """
        declared_id = "urn:adaptive-grok.test:transient"
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-REFERRER",
                "kind": "json_schema",
                "path": "engineering/contracts/referrer.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-TARGET",
                "kind": "json_schema",
                "path": "engineering/contracts/target.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/referrer.json", {"$ref": declared_id})
        base_document = {"type": "integer", "description": "base"}
        head_document = {"type": "integer", "description": "head"}
        if declare_id_in in {"base", "both"}:
            base_document = {"$id": declared_id, **base_document}
        if declare_id_in in {"head", "both"}:
            head_document = {"$id": declared_id, **head_document}
        repo.write_json("engineering/contracts/target.json", base_document)
        base = repo.commit("one sided declared id baseline")
        repo.write_json("engineering/contracts/target.json", head_document)
        head = repo.commit("referenced contract changed")
        return repo, base, head

    def test_contract_dependency_closure_keeps_base_only_reference_dependents(self) -> None:
        """The ``before`` inventory is load-bearing: a retracted ``$id`` must not drop the edge.

        The referrer never changes and head no longer declares the ``$id`` its ``$ref``
        names, so only the base table can produce this dependency.  A closure that walked
        ``after`` alone silently loses the dependent's identity and its verdict, which is
        the exact failure class issue #146 was opened for.
        """
        repo, base, head = self._one_sided_declared_id_repo("base")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(
            set(result.applicability.scanned_scope),
            {"CONTRACT-TARGET", "CONTRACT-REFERRER"},
        )
        self.assertTrue(
            any(
                finding.startswith("CONTRACT-REFERRER:") for finding in result.findings
            ),
            result.findings,
        )
        self.assertNotEqual(result.status, "pass")

    def test_contract_dependency_closure_adds_head_only_reference_dependents(self) -> None:
        """The symmetric lock: an edge that exists only in the ``after`` inventory.

        The target *gains* the ``$id`` the byte-identical referrer already named, so a
        closure restricted to the base state keeps every older edge and still misses this
        one; pinning only the base side would leave half of the union unfalsified.
        """
        repo, base, head = self._one_sided_declared_id_repo("head")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(
            set(result.applicability.scanned_scope),
            {"CONTRACT-TARGET", "CONTRACT-REFERRER"},
        )
        self.assertTrue(
            any(
                finding.startswith("CONTRACT-REFERRER:") for finding in result.findings
            ),
            result.findings,
        )
        self.assertNotEqual(result.status, "pass")

    def test_contract_dependency_closure_attaches_named_path_despite_ambiguous_ids(self) -> None:
        """An unattributable ``$id`` candidate must not cost the edge the path table names.

        Two claimants share the ``$id`` that also shadows a declared path.  Attaching one of
        them would be guessing, so neither is attached and nothing raises: the path edge
        stays, and the ambiguity still makes the referrer's fitness row unsupported through
        its unattributed signal. Raising here instead would let a pre-existing ``$id``
        collision break every gate run, including runs that touch neither claimant nor
        referrer.
        """
        shadowed_path = "engineering/contracts/dir/target.json"
        reference_text = "dir/target.json"
        system = _system()
        system["contracts"] = [
            {
                "id": id_,
                "kind": "json_schema",
                "path": path,
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            }
            for id_, path in (
                ("CONTRACT-REFERRER", "engineering/contracts/referrer.json"),
                ("CONTRACT-TARGET", shadowed_path),
                ("CONTRACT-CLAIMANT-A", "engineering/contracts/claimant-a.json"),
                ("CONTRACT-CLAIMANT-B", "engineering/contracts/claimant-b.json"),
            )
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/referrer.json", {"$ref": reference_text})
        repo.write_json(
            shadowed_path, {"type": "string", "description": "target base"}
        )
        for name in ("claimant-a", "claimant-b"):
            repo.write_json(
                f"engineering/contracts/{name}.json",
                {"$id": reference_text, "type": "string", "minLength": 1},
            )
        base = repo.commit("ambiguous claimant ids baseline")
        repo.write_json(
            shadowed_path, {"type": "string", "description": "target head"}
        )
        head = repo.commit("referenced contract changed")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(
            set(result.applicability.scanned_scope),
            {"CONTRACT-TARGET", "CONTRACT-REFERRER"},
        )
        self.assertNotIn("CONTRACT-CLAIMANT-A", result.applicability.scanned_scope)
        self.assertNotIn("CONTRACT-CLAIMANT-B", result.applicability.scanned_scope)
        self.assertTrue(
            any(
                finding.startswith("CONTRACT-REFERRER:") for finding in result.findings
            ),
            result.findings,
        )
        self.assertNotEqual(result.status, "pass")

    def _unattributed_reference_fixture(self, unique_count: int):
        """Real path targets with two ID claimants each; each signal repeats three times."""
        documents = {}
        references = {
            f"signal-{index:02d}-{repeat}": {"$ref": f"target-{index:02d}.json"}
            for index in range(unique_count) for repeat in range(3)
        }
        for identity in ("REFERRER-A", "REFERRER-B"):
            documents[identity] = {"type": "object", "$defs": copy.deepcopy(references)}
        for index in range(unique_count):
            documents[f"TARGET-{index:02d}"] = {"type": "string", "minLength": 1}
            for claimant in ("A", "B"):
                documents[f"CLAIMANT-{index:02d}-{claimant}"] = {
                    "$id": f"target-{index:02d}.json", "type": "string",
                }
        documents["OTHER"] = {"not": {"type": "string"}}
        paths = {identity: f"engineering/contracts/{identity.lower()}.json" for identity in documents}
        system = _system()
        system["contracts"] = [
            {"id": f"CONTRACT-{identity}", "kind": "json_schema", "path": paths[identity],
             "version": "1", "role": "consumer", "compatibility": "consumer_accepts_old"}
            for identity in documents
        ]
        system["nodes"][0]["public_contracts"] = [item["id"] for item in system["contracts"]]
        rules = _rules()
        rules["contract_policies"] = [
            {"id": "FIT-CONTRACT", "contract_kinds": ["json_schema"],
             "compatibility": "consumer_accepts_old", "severity": "error"}
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        for identity, document in documents.items():
            repo.write_json(paths[identity], document)
        base = repo.commit("repeated ambiguous references")
        return repo, base, documents, paths

    def test_unattributed_reference_findings_are_unique_sorted_and_capped_per_referrer(self) -> None:
        for unique_count in (0, 1, 5, 8):
            with self.subTest(unique_count=unique_count):
                repo, base, documents, paths = self._unattributed_reference_fixture(unique_count)
                for identity in ("REFERRER-A", "REFERRER-B", "OTHER"):
                    repo.write_json(paths[identity], {**documents[identity], "description": "changed"})
                head = repo.commit("recheck referrers and separate unsupported contract")
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                with patch.object(FIT, "_result", wraps=FIT._result) as emitted:
                    result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
                self.assertEqual(result.status, "unsupported")
                self.assertIn("CONTRACT-OTHER: unsupported compatibility semantics", result.findings)
                for identity in ("REFERRER-A", "REFERRER-B"):
                    prefix = f"CONTRACT-{identity}: unattributed reference: "
                    group_prefix = f"CONTRACT-{identity}: unattributed reference"
                    actual = [line for line in result.findings if line.startswith(group_prefix)]
                    expected = [
                        prefix + f"ambiguous declared schema id 'target-{index:02d}.json' declared by "
                        + f"{paths[f'CLAIMANT-{index:02d}-A']}, {paths[f'CLAIMANT-{index:02d}-B']}"
                        + f"; referenced by {paths[identity]}"
                        for index in range(min(unique_count, 5))
                    ]
                    if unique_count > 5:
                        expected.append(f"CONTRACT-{identity}: unattributed references: "
                                        f"(+{unique_count - 5} more unattributed references)")
                    self.assertEqual(actual, expected)
                    # The final result helper also deduplicates; bound the expansion before it.
                    raw = [line for line in emitted.call_args.kwargs["findings"]
                           if line.startswith(group_prefix)]
                    self.assertEqual(raw, expected)

    def test_unattributed_reference_cap_keeps_out_of_scope_referrers_silent(self) -> None:
        repo, base, documents, paths = self._unattributed_reference_fixture(8)
        repo.write_json(paths["OTHER"], {**documents["OTHER"], "description": "changed"})
        head = repo.commit("unrelated unsupported contract")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(result.applicability.scanned_scope, ("CONTRACT-OTHER",))
        self.assertEqual(result.findings, ("CONTRACT-OTHER: unsupported compatibility semantics",))

    def test_unattributed_reference_cap_retains_base_only_signals(self) -> None:
        repo, base, documents, paths = self._unattributed_reference_fixture(8)
        for identity, document in documents.items():
            if identity.startswith("CLAIMANT-"):
                repo.write_json(paths[identity], {"type": "string"})
        repo.write_json(paths["REFERRER-A"], {**documents["REFERRER-A"], "description": "changed"})
        head = repo.commit("repair inherited ambiguity")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        lines = [line for line in result.findings if "unattributed reference" in line]
        self.assertEqual(result.status, "unsupported")
        self.assertEqual(len(lines), 6)
        self.assertEqual(lines[-1], "CONTRACT-REFERRER-A: unattributed references: (+3 more unattributed references)")
        self.assertNotIn("CONTRACT-REFERRER-B", result.applicability.scanned_scope)

    def test_unattributed_reference_cap_cannot_hide_late_head_only_ambiguity(self) -> None:
        repo, base, documents, paths = self._unattributed_reference_fixture(8)
        fatal_id = "urn:adaptive-test:late-head-ambiguity"
        for identity in ("CLAIMANT-00-A", "CLAIMANT-00-B"):
            repo.write_json(paths[identity], {"$id": fatal_id, "type": "string"})
        # The walk uses a stack. Sorted JSON visits signal-* entries before a-late.
        referrer = copy.deepcopy(documents["REFERRER-A"])
        referrer["$defs"]["a-late"] = {"$ref": fatal_id}
        repo.write_json(paths["REFERRER-A"], referrer)
        head = repo.commit("late head-only id ambiguity")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        observed = []
        real = FIT._reference_identity_candidates

        def observe(*args, **kwargs):
            observed.append((args[1], kwargs["fail_closed"]))
            return real(*args, **kwargs)

        with patch.object(FIT, "_reference_identity_candidates", side_effect=observe):
            with self.assertRaises(FIT.ArchitectureError) as captured:
                FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(captured.exception.code, "contract")
        self.assertIn(fatal_id, str(captured.exception))
        for identity in ("CLAIMANT-00-A", "CLAIMANT-00-B"):
            self.assertIn(paths[identity], str(captured.exception))
        self.assertEqual(observed[-1], (fatal_id, True))
        preceding_head = {reference for reference, is_head in observed[:-1] if is_head}
        self.assertGreater(len(preceding_head), 5)
        self.assertTrue(any(not is_head for reference, is_head in observed))

    def test_contract_dependency_closure_terminates_on_self_reference(self) -> None:
        """Requirements edge case: a contract whose ``$ref`` names its own ``$id``.

        The real inventory contains three of these.  A self reference must not become a
        dependent (which would loop the BFS) and must not drag any other contract into the
        re-verified set; the closure of a self-referencing contract is that contract alone.
        """
        declared_id = "urn:adaptive-grok.test:self"
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-SELF",
                "kind": "json_schema",
                "path": "engineering/contracts/self.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-UNRELATED",
                "kind": "json_schema",
                "path": "engineering/contracts/unrelated.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json(
            "engineering/contracts/self.json",
            {"$id": declared_id, "$ref": declared_id, "description": "base"},
        )
        repo.write_json("engineering/contracts/unrelated.json", {"type": "string"})
        base = repo.commit("self reference baseline")
        repo.write_json(
            "engineering/contracts/self.json",
            {"$id": declared_id, "$ref": declared_id, "description": "head"},
        )
        head = repo.commit("self referencing contract changed")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        before = {item.id: item for item in diff._base_state.contracts}
        after = {item.id: item for item in diff._head_state.contracts}
        self.assertEqual(
            FIT._contract_dependency_closure({"CONTRACT-SELF"}, before, after),
            {"CONTRACT-SELF"},
        )
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(set(result.applicability.scanned_scope), {"CONTRACT-SELF"})
        self.assertNotIn("CONTRACT-UNRELATED", result.applicability.scanned_scope)

    def _declined_relative_repo(
        self, event_reference: str, common_path: str
    ) -> tuple[GitArchitectureRepo, str, str]:
        """Inventory whose one dependency is a relative path the strict grammar declines.

        The same shape as ``_reference_grammar_repo`` -- only the referenced contract
        changes, only the spelling of the ``$ref`` differs -- except the referenced file
        lives at ``common_path``, the legacy fold of the declined spelling.  A closure that
        treats ``SCHEMA_REFERENCE_UNSAFE`` as an ordinary miss loses the only edge here.
        """
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-EVENT",
                "kind": "event",
                "path": "engineering/contracts/event.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-COMMON",
                "kind": "json_schema",
                "path": common_path,
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-UNRELATED",
                "kind": "json_schema",
                "path": "engineering/contracts/unrelated.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["event", "json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/event.json", {"$ref": event_reference})
        repo.write_json(common_path, {"type": "integer", "description": "money is cents"})
        repo.write_json(
            "engineering/contracts/unrelated.json",
            {"type": "string", "description": "unrelated alpha"},
        )
        base = repo.commit("declined relative-path reference baseline")
        repo.write_json(common_path, {"type": "integer", "description": "money is dollars"})
        head = repo.commit("declined-path dependency changed")
        return repo, base, head

    def test_contract_dependency_closure_reverifies_declined_relative_path_referrers(
        self
    ) -> None:
        """Finding C2, one arm per declined spelling: the referrer must be re-verified.

        ``./common.json``, a segment holding a space and a segment holding a ``+`` are
        relative paths the repository's own path rules accept, so the pre-issue-#146
        closure had already attached the referrer to the contract folded onto.  Each arm
        changes only the referenced contract and requires the byte-identical referrer in
        the closure *and* in the re-verified scanned scope.  Re-collapsing the reasons --
        putting ``SCHEMA_REFERENCE_UNSAFE`` back into ``SCHEMA_REFERENCE_UNRESOLVED`` or
        deleting the ``schema_reference_identity_path`` recovery -- drops the referrer for
        exactly these spellings and fails all three arms.
        """
        for spelling, reference, common_path in (
            ("dot-slash", "./common.json", "engineering/contracts/common.json"),
            ("space", "com mon.json", "engineering/contracts/com mon.json"),
            ("plus", "com+mon.json", "engineering/contracts/com+mon.json"),
        ):
            with self.subTest(spelling=spelling):
                repo, base, head = self._declined_relative_repo(reference, common_path)
                diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
                before = {item.id: item for item in diff._base_state.contracts}
                after = {item.id: item for item in diff._head_state.contracts}
                closure = FIT._contract_dependency_closure({"CONTRACT-COMMON"}, before, after)
                self.assertIn("CONTRACT-EVENT", closure)
                result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
                self.assertIn("CONTRACT-EVENT", result.applicability.scanned_scope)
                self.assertIn("CONTRACT-EVENT", " ".join(result.findings))
                self.assertNotEqual(result.status, "pass")

    def test_reference_reasons_keep_declined_paths_apart_from_non_paths(self) -> None:
        """The C2 root cause was two meanings sharing one reason; pin them apart.

        ``SCHEMA_REFERENCE_UNSAFE`` means "a relative path the grammar declined" and is
        recoverable, so it must never sit in ``SCHEMA_REFERENCE_UNRESOLVED``;
        ``SCHEMA_REFERENCE_NOT_A_PATH`` means "no fold names a repository path" and stays
        droppable, which is what leaves the comparator's IRI/``$id`` semantics untouched.
        Asserted per refused spelling on both the raised reason and the recovered fold, so
        collapsing either direction fails here first.
        """
        self.assertNotIn(
            ARCHITECTURE.SCHEMA_REFERENCE_UNSAFE, ARCHITECTURE.SCHEMA_REFERENCE_UNRESOLVED
        )
        for droppable in (
            ARCHITECTURE.SCHEMA_REFERENCE_NOT_A_PATH,
            ARCHITECTURE.SCHEMA_REFERENCE_ESCAPE,
            ARCHITECTURE.SCHEMA_REFERENCE_UNDECLARED,
        ):
            self.assertIn(droppable, ARCHITECTURE.SCHEMA_REFERENCE_UNRESOLVED)
        for reference in ("./target.json", "ta rget.json", "ta+rget.json"):
            with self.subTest(declined=reference):
                with self.assertRaises(ARCHITECTURE.ArchitectureError) as refused:
                    ARCHITECTURE.schema_reference_relative_path(
                        "dir/referrer.json", reference
                    )
                self.assertEqual(
                    str(refused.exception), ARCHITECTURE.SCHEMA_REFERENCE_UNSAFE
                )
                self.assertEqual(
                    ARCHITECTURE.schema_reference_identity_path(
                        "dir/referrer.json", reference
                    ),
                    (posixpath.normpath(posixpath.join("dir", reference)), ""),
                )
        with self.assertRaises(ARCHITECTURE.ArchitectureError) as refused:
            ARCHITECTURE.schema_reference_relative_path("dir/referrer.json", "urn:x:target")
        self.assertEqual(str(refused.exception), ARCHITECTURE.SCHEMA_REFERENCE_NOT_A_PATH)
        self.assertEqual(
            ARCHITECTURE.schema_reference_identity_path("dir/referrer.json", "/abs/x.json"),
            (None, ARCHITECTURE.SCHEMA_REFERENCE_NOT_A_PATH),
        )
        self.assertEqual(
            ARCHITECTURE.schema_reference_identity_path("referrer.json", "../x.json"),
            (None, ARCHITECTURE.SCHEMA_REFERENCE_ESCAPE),
        )

    def test_real_contract_closure_supersets_legacy_fold_per_target(self) -> None:
        """Structural lock for the release.md No-go line: zero lost closure edges.

        Re-derives the d871ea6 dependency relation inside the test -- normalise
        ``posixpath.join(dirname(referrer.path), $ref)`` over the *whole* reference text
        (no fragment split), keep it only when it names a declared path -- and asserts,
        for every contract declared in this repository, that the legacy transitive
        dependents all sit inside what ``_contract_dependency_closure`` re-verifies on the
        shipped inventory: measured in the review that is 22 -> 27 pairs with zero lost.
        Self-pairs are excluded because the self edge is forbidden outright, locked by
        ``test_contract_dependency_closure_terminates_on_self_reference``.  The gained
        assertion keeps the superset meaningful: zero gained pairs would mean the fleet
        no longer exercises the widened tables and this arm had gone vacuous.
        """
        snapshot = ARCHITECTURE.load_architecture(ROOT)
        records = ARCHITECTURE.contract_inventory(ROOT, snapshot)
        state = {record.id: record for record in records}
        declared = {record.path: record.id for record in records}
        self.assertTrue(
            all("#" not in path for path in declared),
            "a declared contract path holding '#' breaks the fold this arm models",
        )
        reverse: dict[str, set[str]] = {}
        for record in records:
            pending = [record.document]
            while pending:
                value = pending.pop()
                if isinstance(value, dict):
                    reference = value.get("$ref")
                    if isinstance(reference, str) and not reference.startswith("#"):
                        normalized = posixpath.normpath(
                            posixpath.join(posixpath.dirname(record.path), reference)
                        )
                        if normalized != ".." and not normalized.startswith("../"):
                            target_id = declared.get(normalized)
                            if target_id is not None and target_id != record.id:
                                reverse.setdefault(target_id, set()).add(record.id)
                    pending.extend(value.values())
                elif isinstance(value, list):
                    pending.extend(value)

        def legacy_closure(target_id: str) -> set[str]:
            closure = {target_id}
            frontier = [target_id]
            while frontier:
                node = frontier.pop()
                for dependent in reverse.get(node, ()):
                    if dependent not in closure:
                        closure.add(dependent)
                        frontier.append(dependent)
            return closure - {target_id}

        lost = []
        gained = set()
        for target_id in sorted(state):
            legacy = legacy_closure(target_id)
            shipped = FIT._contract_dependency_closure(
                {target_id}, dict(state), dict(state)
            ) - {target_id}
            lost.extend((target_id, dependent) for dependent in sorted(legacy - shipped))
            gained.update((target_id, dependent) for dependent in sorted(shipped - legacy))
        self.assertEqual(
            lost,
            [],
            "lost closure edges (No-go: any lost edge): "
            + ", ".join(f"{target}<-{dependent}" for target, dependent in lost),
        )
        self.assertGreater(
            len(gained),
            0,
            "shipped closure must still attach dependents the legacy fold could not "
            "($id-table references); zero gained pairs mean this arm is vacuous",
        )

    def test_contract_dependency_closure_keeps_parent_segment_references_inside_repository(
        self
    ) -> None:
        """Finding C2's fourth shape: ``../`` that stays inside the repository.

        ``../shared/common.json`` is resolved identically by the strict grammar and by the
        legacy fold, so this arm is the control that says the C2 recovery did not have to
        widen anything for the spelling the shipped inventory already uses (the landing
        openapi contracts reference ``../jsonschema/...``).  The escaped form is the
        contradiction pair: still no edge and still nothing raised, because there is no
        declared contract outside the inventory to attach.  Both readings go through
        ``architecture.schema_reference_identity_path``, asserted to be the one fold the
        closure shares -- a closure that grew its own normalisation would pass both arms
        here and still drift from the comparator.
        """
        self.assertIs(
            FIT.schema_reference_identity_path,
            ARCHITECTURE.schema_reference_identity_path,
        )
        repo, base, head = self._declined_relative_repo(
            "../shared/common.json", "engineering/shared/common.json"
        )
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        before = {item.id: item for item in diff._base_state.contracts}
        after = {item.id: item for item in diff._head_state.contracts}
        self.assertEqual(
            FIT._reverse_contract_dependencies(
                after, fail_closed=True, unattributed={}
            ),
            {"CONTRACT-COMMON": {"CONTRACT-EVENT"}},
        )
        self.assertEqual(
            FIT._contract_dependency_closure({"CONTRACT-COMMON"}, before, after),
            {"CONTRACT-COMMON", "CONTRACT-EVENT"},
        )
        result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertIn("CONTRACT-EVENT", result.applicability.scanned_scope)
        escaped, escaped_base, escaped_head = self._reference_grammar_repo(
            "../../../outside/common.json",
            {"type": "integer", "description": "money is cents"},
            {"type": "integer", "description": "money is dollars"},
        )
        escaped_diff = FIT.diff_architecture(
            escaped.root, base_sha=escaped_base, head_sha=escaped_head
        )
        escaped_result = FIT._contract_compatibility(
            escaped_diff._head_state.snapshot, escaped_diff
        )
        self.assertEqual(
            set(escaped_result.applicability.scanned_scope), {"CONTRACT-COMMON"}
        )
        self.assertEqual(escaped_result.status, "pass", escaped_result.findings)

    def test_contract_dependency_closure_creates_no_self_edge(self) -> None:
        """Finding C3: a ``$ref`` that resolves through the referrer's own identity is no edge.

        ``test_contract_dependency_closure_terminates_on_self_reference`` cannot see a self edge:
        the walk seeds the changed contract, so a dependent that *is* the target is already in the
        returned set and the closure is identical with or without the edge.  The direct edge map is
        the unit that carried three self edges after the ``$id`` widening -- the 17-versus-14 gap
        in the published count -- so it is asserted here, for both self spellings (through the
        referrer's own ``$id`` and through its own path), for the ordinary local pointer
        (``#/$defs/...``, which was never an edge), and for every contract declared in this
        repository.  A genuine dependency on a *different* contract that happens to be referenced
        by the self-referencing file must survive: excluding self edges is not a narrowing.
        """
        system = _system()
        system["contracts"] = [
            {
                "id": "CONTRACT-SELF-ID",
                "kind": "json_schema",
                "path": "engineering/contracts/self-id.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-SELF-PATH",
                "kind": "json_schema",
                "path": "engineering/contracts/self-path.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-LOCAL-POINTER",
                "kind": "json_schema",
                "path": "engineering/contracts/local.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
            {
                "id": "CONTRACT-OTHER",
                "kind": "json_schema",
                "path": "engineering/contracts/other.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            },
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json(
            "engineering/contracts/self-id.json",
            {
                "$id": "urn:adaptive-grok.test:self",
                "$ref": "urn:adaptive-grok.test:self",
                "description": "references its own declared id",
            },
        )
        repo.write_json(
            "engineering/contracts/self-path.json",
            {"$ref": "self-path.json", "description": "references its own file"},
        )
        repo.write_json(
            "engineering/contracts/local.json",
            {
                "$ref": "#/$defs/money",
                "$defs": {"money": {"type": "integer"}},
                "description": "local pointer only",
            },
        )
        repo.write_json(
            "engineering/contracts/other.json",
            {"$ref": "self-id.json", "description": "a real dependency"},
        )
        state = {
            record.id: record
            for record in ARCHITECTURE.contract_inventory(
                repo.root, FIT.load_architecture(repo.root)
            )
        }
        edges = FIT._reverse_contract_dependencies(
            state, fail_closed=True, unattributed={}
        )
        self.assertEqual(edges, {"CONTRACT-SELF-ID": {"CONTRACT-OTHER"}})
        for identity, expected_dependents in (
            ("CONTRACT-SELF-ID", {"CONTRACT-OTHER"}),
            ("CONTRACT-SELF-PATH", set()),
            ("CONTRACT-LOCAL-POINTER", set()),
        ):
            with self.subTest(self_referencer=identity):
                self.assertEqual(
                    FIT._contract_dependency_closure({identity}, dict(state), dict(state))
                    - {identity},
                    expected_dependents,
                )
        fleet = {
            record.id: record
            for record in ARCHITECTURE.contract_inventory(
                ROOT, ARCHITECTURE.load_architecture(ROOT)
            )
        }
        shipped = FIT._reverse_contract_dependencies(
            fleet, fail_closed=True, unattributed={}
        )
        self.assertEqual(
            sorted(target for target, dependents in shipped.items() if target in dependents),
            [],
            "the shipped inventory must not produce a self edge for any contract",
        )
        self.assertGreater(
            sum(len(dependents) for dependents in shipped.values()),
            0,
            "a vacuous fleet-wide edge map would make the self-edge assertion meaningless",
        )

    def test_contract_compatibility_has_one_aggregate_comparison_budget(self) -> None:
        system = _system()
        system["contracts"] = [
            {
                "id": f"CONTRACT-{suffix}",
                "kind": "json_schema",
                "path": f"engineering/contracts/{suffix.lower()}.json",
                "version": "1",
                "role": "consumer",
                "compatibility": "consumer_accepts_old",
            }
            for suffix in ("A", "B", "C")
        ]
        system["nodes"][0]["public_contracts"] = [
            item["id"] for item in system["contracts"]
        ]
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-CONTRACT",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            }
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        for suffix in ("a", "b", "c"):
            repo.write_json(
                f"engineering/contracts/{suffix}.json",
                {"type": "string", "description": f"{suffix} base"},
            )
        base = repo.commit("aggregate comparison baseline")
        repo.write_json(
            "engineering/contracts/c.json",
            {"type": "string", "description": "c head"},
        )
        head = repo.commit("aggregate comparison change")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        with patch.object(ARCHITECTURE, "MAX_PARSED_NODES", 5):
            result = FIT._contract_compatibility(diff._head_state.snapshot, diff)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("unsupported compatibility semantics", " ".join(result.findings))

    def test_added_contract_has_no_nonexistent_baseline_but_change_remains_fail_closed(self) -> None:
        system = _system()
        rules = _rules()
        rules["contract_policies"] = [{
            "id": "FIT-CONTRACT",
            "contract_kinds": ["json_schema"],
            "compatibility": "consumer_accepts_old",
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        base = repo.commit("pre-contract baseline")
        added = copy.deepcopy(system)
        added["contracts"] = [{
            "id": "CONTRACT-UNSUPPORTED",
            "kind": "json_schema",
            "path": "engineering/contracts/unsupported.json",
            "version": "1",
            "role": "consumer",
            "compatibility": "consumer_accepts_old",
        }]
        added["nodes"][0]["public_contracts"] = ["CONTRACT-UNSUPPORTED"]
        repo.model(added, rules)
        document = _json_schema({"value": {"type": "string"}})
        document["properties"]["value"]["dependentRequired"] = {"value": ["other"]}
        repo.write_json("engineering/contracts/unsupported.json", document)
        head = repo.commit("unsupported contract addition")
        report = self._evaluate(repo, base, head, pre_risk="yellow")
        result = self._results(report)["contract_compatibility"]
        self.assertEqual(result.status, "pass", result.findings)
        self.assertEqual(report.status, "pass")

        document["properties"]["value"]["dependentRequired"] = {
            "value": ["changed"]
        }
        repo.write_json("engineering/contracts/unsupported.json", document)
        changed = repo.commit("change unsupported contract")
        changed_report = self._evaluate(repo, head, changed, pre_risk="yellow")
        changed_result = self._results(changed_report)["contract_compatibility"]
        self.assertEqual(changed_result.status, "unsupported")
        self.assertEqual(changed_report.status, "fail")
        self.assertIn("CONTRACT-UNSUPPORTED", " ".join(changed_result.findings))

    def test_added_rich_factory_contracts_resolve_from_head_inventory(self) -> None:
        system = _system()
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-OPENAPI",
                "contract_kinds": ["openapi"],
                "compatibility": "bidirectional",
                "severity": "error",
            },
            {
                "id": "FIT-JSON-PRODUCER",
                "contract_kinds": ["json_schema"],
                "compatibility": "producer_accepted_by_old",
                "severity": "error",
            },
            {
                "id": "FIT-EVENT-CONSUMER",
                "contract_kinds": ["event"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            },
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        base = repo.commit("factory contract predecessor")

        contracts = [
            {
                "compatibility": "bidirectional",
                "id": "CONTRACT-FACTORY-EXECUTION-OPENAPI",
                "kind": "openapi",
                "path": "factory/contracts/openapi/factory-execution.v1.json",
                "role": "bidirectional",
                "version": "1",
            },
            {
                "compatibility": "consumer_accepts_old",
                "id": "CONTRACT-FACTORY-EXECUTION-EVENT",
                "kind": "event",
                "path": "factory/contracts/schemas/execution-event.v1.json",
                "role": "consumer",
                "version": "1",
            },
            {
                "compatibility": "producer_accepted_by_old",
                "id": "CONTRACT-FACTORY-EXECUTION-INVOCATION",
                "kind": "json_schema",
                "path": "factory/contracts/schemas/execution-invocation.v1.json",
                "role": "producer",
                "version": "1",
            },
            {
                "compatibility": "producer_accepted_by_old",
                "id": "CONTRACT-FACTORY-TASK-PACKET",
                "kind": "json_schema",
                "path": "factory/contracts/schemas/task-packet.v1.json",
                "role": "producer",
                "version": "1",
            },
            {
                "compatibility": "producer_accepted_by_old",
                "id": "CONTRACT-FACTORY-WORKSPACE-RESULT",
                "kind": "json_schema",
                "path": "factory/contracts/schemas/workspace-result.v1.json",
                "role": "producer",
                "version": "1",
            },
        ]
        added = copy.deepcopy(system)
        added["contracts"] = contracts
        added["nodes"][0]["public_contracts"] = [contracts[0]["id"]]
        added["nodes"][1]["public_contracts"] = [
            contract["id"] for contract in contracts[1:]
        ]
        repo.model(added, rules)
        for contract in contracts:
            source = ROOT / contract["path"]
            repo.write_json(contract["path"], json.loads(source.read_text()))
        head = repo.commit("add rich factory contracts")

        result = self._results(self._evaluate(repo, base, head))[
            "contract_compatibility"
        ]
        self.assertEqual(result.status, "pass", result.findings)
        self.assertEqual(
            set(result.applicability.scanned_scope),
            {
                *(contract["id"] for contract in contracts),
                "FIT-OPENAPI",
                "FIT-JSON-PRODUCER",
                "FIT-EVENT-CONSUMER",
            },
        )

    def test_added_landing_contracts_have_supported_closed_semantics(self) -> None:
        source = ARCHITECTURE.load_architecture(ROOT)
        contracts = [
            copy.deepcopy(contract)
            for contract in source.system["contracts"]
            if contract["id"].startswith("CONTRACT-FACTORY-LANDING-")
        ]
        self.assertEqual({contract["id"] for contract in contracts}, {
            "CONTRACT-FACTORY-LANDING-ATTEMPT-V1", "CONTRACT-FACTORY-LANDING-EVALUATION-V1",
            "CONTRACT-FACTORY-LANDING-INPUT-V1", "CONTRACT-FACTORY-LANDING-OPENAPI-V1",
            "CONTRACT-FACTORY-LANDING-PROVIDER-EVIDENCE-V1", "CONTRACT-FACTORY-LANDING-PROVIDER-EVIDENCE-V2",
            "CONTRACT-FACTORY-LANDING-SITE-ARTIFACT-V1", "CONTRACT-FACTORY-LANDING-SPEC-V1",
            "CONTRACT-FACTORY-LANDING-PROVIDER-OBSERVATION-V1",
            "CONTRACT-FACTORY-LANDING-BACKEND-CAPABILITY-V1",
            "CONTRACT-FACTORY-LANDING-BACKEND-CAPABILITY-V2",
            "CONTRACT-FACTORY-LANDING-BACKEND-CAPABILITY-V3",
            "CONTRACT-FACTORY-LANDING-BACKEND-CAPABILITY-V4",
            "CONTRACT-FACTORY-LANDING-ATTEMPT-STATUS-V1",
            "CONTRACT-FACTORY-LANDING-FAILOVER-CONFIG-V1",
            "CONTRACT-FACTORY-LANDING-FAILOVER-RESULT-V1",
            "CONTRACT-FACTORY-LANDING-FAILOVER-OPENAPI-V1",
            "CONTRACT-FACTORY-LANDING-FAILOVER-OPENAPI-V2",
            "CONTRACT-FACTORY-LANDING-FAILOVER-OPENAPI-V3",
            "CONTRACT-FACTORY-LANDING-FAILOVER-OPENAPI-V4",
        })
        system = _system()
        rules = _rules()
        rules["contract_policies"] = [
            {
                "id": "FIT-OPENAPI",
                "contract_kinds": ["openapi"],
                "compatibility": "bidirectional",
                "severity": "error",
            },
            {
                "id": "FIT-JSON-CONSUMER",
                "contract_kinds": ["json_schema"],
                "compatibility": "consumer_accepts_old",
                "severity": "error",
            },
            {
                "id": "FIT-JSON-PRODUCER",
                "contract_kinds": ["json_schema"],
                "compatibility": "producer_accepted_by_old",
                "severity": "error",
            },
        ]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        base = repo.commit("landing contract predecessor")
        added = copy.deepcopy(system)
        added["contracts"] = contracts
        added["nodes"][0]["public_contracts"] = [
            contract["id"] for contract in contracts
        ]
        repo.model(added, rules)
        for contract in contracts:
            repo.write_json(
                contract["path"],
                json.loads((ROOT / contract["path"]).read_text(encoding="utf-8")),
            )
        head = repo.commit("add closed landing contracts")

        result = self._results(self._evaluate(repo, base, head))[
            "contract_compatibility"
        ]

        self.assertEqual(result.status, "pass", result.findings)
        self.assertEqual(
            set(result.applicability.scanned_scope),
            {
                *(contract["id"] for contract in contracts),
                "FIT-JSON-CONSUMER",
                "FIT-JSON-PRODUCER",
                "FIT-OPENAPI",
            },
        )

    _public_migration_fixture = (
        b"-- Synthetic fixture only; never reviewed production SQL.\n"
        b"CREATE FUNCTION fixture_public() RETURNS integer LANGUAGE plpgsql AS $$\n"
        b"BEGIN RETURN 1; END; $$;\nGRANT EXECUTE ON FUNCTION fixture_public() TO fixture_role;\n"
    )
    _public_migration_primary = "trust-ci/sql/004_public_admission.sql"
    _public_migration_mirror = "trust-ci/src/adaptive_trust_ci/resources/004_public_admission.sql"

    def test_public_migration_registry_is_only_the_fixed_independently_reviewed_identity(self) -> None:
        # This portable identity guard does not qualify SQL semantics or obtain
        # actual SQL from an ignored cross-clone path. Those bytes were reviewed
        # separately at bacb5346a95d25166e1f7c597b3f91bd5935c234 (004)
        # and 1f48c4ccc84192780395b18957ba8c9779e30f00 (forward 005).
        self.assertEqual(getattr(FIT, "_PUBLIC_MIGRATION_MIRRORS", {}), {
            "trust-ci/sql/004_public_admission.sql":
                "trust-ci/src/adaptive_trust_ci/resources/004_public_admission.sql",
            "trust-ci/sql/005_public_pending_bootstrap.sql":
                "trust-ci/src/adaptive_trust_ci/resources/005_public_pending_bootstrap.sql",
        })
        self.assertEqual(FIT._REVIEWED_TRUST_CI_MIGRATIONS, {
            "trust-ci/sql/004_public_admission.sql":
                "610b8fa6b759c69578bc18b007484db1c4e19cba5f613c7bd482e68badac646e",
            "trust-ci/sql/005_public_pending_bootstrap.sql":
                "19b5aa4a0400ba4fae605a0f0b89d77c448c222a20089d39ebfb86f84958cd03",
        })

    def test_synthetic_forward_registry_keeps_membership_separate_from_digest_keys(self) -> None:
        primary5 = "trust-ci/sql/005_public_pending_bootstrap.sql"
        mirror5 = "trust-ci/src/adaptive_trust_ci/resources/005_public_pending_bootstrap.sql"
        forward = self._public_migration_fixture + b"-- Explicitly synthetic forward fixture.\n"
        repo, base = self._public_migration_repo()
        prepared = []
        for inject_unknown in (False, True):
            with self.subTest(inject_unknown=inject_unknown):
                repo.git("reset", "--hard", base)
                values = {
                    self._public_migration_primary: self._public_migration_fixture,
                    self._public_migration_mirror: self._public_migration_fixture,
                    primary5: forward,
                    mirror5: forward,
                }
                registry = {self._public_migration_primary: hashlib.sha256(self._public_migration_fixture).hexdigest(),
                            primary5: hashlib.sha256(forward).hexdigest()}
                if inject_unknown:
                    unknown = "trust-ci/sql/006_public_pending_bootstrap.sql"
                    values[unknown] = forward
                    values["trust-ci/src/adaptive_trust_ci/resources/006_public_pending_bootstrap.sql"] = forward
                    registry[unknown] = hashlib.sha256(forward).hexdigest()
                for path, value in values.items():
                    repo.write_bytes(path, value)
                head = repo.commit("synthetic forward digest membership control")
                prepared.append((inject_unknown, head, FIT.load_architecture(repo.root), registry))
        for inject_unknown, head, snapshot, registry in prepared:
            with self.subTest(inject_unknown=inject_unknown):
                # Only synthetic hashes are privately patched; fixed path membership
                # must still refuse an injected digest entry for an unknown migration.
                with patch.object(FIT, "_REVIEWED_TRUST_CI_MIGRATIONS", registry):
                    result = self._migration_result(repo, base, head, snapshot=snapshot)
                if inject_unknown:
                    self.assertNotEqual(result.status, "pass", result.findings)
                    self.assertIn("migration phase cannot be derived", " ".join(result.findings))
                else:
                    self.assertEqual(result.status, "pass", result.findings)

    def _public_migration_repo(self):
        snapshot = ARCHITECTURE.load_architecture(ROOT)
        repo = GitArchitectureRepo(self)
        repo.model(snapshot.system, snapshot.rules)
        for contract in snapshot.system["contracts"]:
            repo.write_bytes(contract["path"], (ROOT / contract["path"]).read_bytes())
        for name in ("001_schema.sql", "002_operational_indexes.sql", "003_database_roles.sql"):
            for prefix in ("trust-ci/sql", "trust-ci/src/adaptive_trust_ci/resources"):
                repo.write_bytes(f"{prefix}/{name}", (ROOT / f"{prefix}/{name}").read_bytes())
        return repo, repo.commit("immutable Trust CI SQL baseline")

    def _migration_result(self, repo, base, head, *, snapshot=None):
        if snapshot is None:
            diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
            snapshot = FIT.load_architecture(repo.root)
        else:
            diff = self._frozen_fixture_diff(repo, base, head, snapshot)
        return FIT._migration_safety(repo.root, snapshot, diff)

    def test_reviewed_public_migration_uses_named_byte_compatibility_not_phase_proof(self) -> None:
        repo, base = self._public_migration_repo()
        for path in (self._public_migration_primary, self._public_migration_mirror):
            repo.write_bytes(path, self._public_migration_fixture)
        head = repo.commit("synthetic public migration")
        digest = hashlib.sha256(self._public_migration_fixture).hexdigest()
        # Private fixture patch cannot originate production reviewed authority.
        with patch.object(FIT, "_REVIEWED_TRUST_CI_MIGRATIONS",
                          {self._public_migration_primary: digest}, create=True):
            result = self._migration_result(repo, base, head)
        self.assertEqual(result.status, "pass", result.findings)
        self.assertEqual(result.applicability.reason_code, "reviewed_trust_ci_migration_byte_compatibility")
        self.assertIn(digest, result.applicability.predicate)
        self.assertIn("not semantic phase proof", result.applicability.predicate)

    def test_unreviewed_public_migration_cannot_accept_runtime_digest_authority(self) -> None:
        repo, base = self._public_migration_repo()
        for path in (self._public_migration_primary, self._public_migration_mirror):
            repo.write_bytes(path, self._public_migration_fixture)
        head = repo.commit("unreviewed public migration")
        digest = hashlib.sha256(self._public_migration_fixture).hexdigest()
        with patch.dict(os.environ, {"GROK_REVIEWED_MIGRATION_SHA256": digest,
                                    "GROK_TRUST_CI_MIGRATION_SHA256": digest}):
            result = self._migration_result(repo, base, head)
        self.assertNotEqual(result.status, "pass", result.findings)
        with self.assertRaises(TypeError):
            diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
            FIT._migration_safety(repo.root, FIT.load_architecture(repo.root), diff, expected_digest=digest)
        cli = subprocess.run(
            [sys.executable, str(ROOT / "scripts/getzilla_architecture.py"), "--root", str(repo.root),
             "fitness", "--base", base, "--head", head, "--expected-migration-digest", digest],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(cli.returncode, 0, cli.stdout + cli.stderr)
        self.assertIn("unrecognized arguments", cli.stderr)

    def test_reviewed_public_migration_refuses_drift_and_incomplete_history(self) -> None:
        cases = ("paired_drift", "mirror_drift", "missing_mirror", "mirror_only", "primary_deleted",
                 "history_modified", "history_deleted", "history_gap", "duplicate_version", "other_005",
                 "unknown_sql", "wrong_primary_path", "wrong_mirror_path")
        digest = hashlib.sha256(self._public_migration_fixture).hexdigest()
        repo, common_base = self._public_migration_repo()
        prepared = []
        for mutation in cases:
            with self.subTest(mutation=mutation):
                repo.git("reset", "--hard", common_base)
                base = common_base
                if mutation == "history_gap":
                    for prefix in ("trust-ci/sql", "trust-ci/src/adaptive_trust_ci/resources"):
                        (repo.root / prefix / "002_operational_indexes.sql").unlink()
                    base = repo.commit("gapped historical inventory")
                for path in (self._public_migration_primary, self._public_migration_mirror):
                    repo.write_bytes(path, self._public_migration_fixture)
                if mutation in {"primary_deleted", "mirror_only"}:
                    base = repo.commit("previously admitted fixture bytes")
                if mutation in {"paired_drift", "mirror_drift"}:
                    targets = (self._public_migration_primary, self._public_migration_mirror) if mutation == "paired_drift" else (self._public_migration_mirror,)
                    for path in targets:
                        repo.write_bytes(path, self._public_migration_fixture + b"-- changed\n")
                elif mutation == "missing_mirror":
                    (repo.root / self._public_migration_mirror).unlink()
                elif mutation == "mirror_only":
                    repo.write_bytes(self._public_migration_mirror, self._public_migration_fixture + b"-- changed\n")
                elif mutation == "primary_deleted":
                    (repo.root / self._public_migration_primary).unlink()
                elif mutation == "history_modified":
                    repo.write_text("trust-ci/sql/001_schema.sql", "CREATE TABLE modified(id integer);\n")
                elif mutation == "history_deleted":
                    (repo.root / "trust-ci/sql/001_schema.sql").unlink()
                elif mutation == "duplicate_version":
                    repo.write_text("trust-ci/sql/004_expand.sql", "CREATE TABLE duplicate(id integer);\n")
                elif mutation == "other_005":
                    repo.write_bytes("trust-ci/sql/005_public_admission.sql", self._public_migration_fixture)
                elif mutation == "unknown_sql":
                    repo.write_text("trust-ci/sql/unknown.sql", "CREATE TABLE unknown(id integer);\n")
                elif mutation == "wrong_primary_path":
                    (repo.root / self._public_migration_primary).unlink()
                    repo.write_bytes("trust-ci/sql/nested/004_public_admission.sql", self._public_migration_fixture)
                elif mutation == "wrong_mirror_path":
                    (repo.root / self._public_migration_mirror).unlink()
                    repo.write_bytes("trust-ci/src/adaptive_trust_ci/resources/nested/004_public_admission.sql", self._public_migration_fixture)
                head = repo.commit(mutation)
                prepared.append((mutation, base, head, FIT.load_architecture(repo.root)))
        for mutation, base, head, snapshot in prepared:
            with self.subTest(mutation=mutation):
                with patch.object(FIT, "_REVIEWED_TRUST_CI_MIGRATIONS",
                                  {self._public_migration_primary: digest}, create=True):
                    result = self._migration_result(repo, base, head, snapshot=snapshot)
                self.assertNotEqual(result.status, "pass", result.findings)

    def test_migration_history_and_required_phases_fail_closed(self) -> None:
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": True,
            "severity": "error",
        }]
        repo, base = self._repo(rules=rules)
        repo.write_text("migrations/001_expand.sql", "CREATE TABLE item(id integer);\n")
        head = repo.commit("incomplete migration")
        result = self._results(self._evaluate(repo, base, head))["migration_safety"]
        self.assertEqual(result.status, "fail")
        self.assertIn("missing phases", " ".join(result.findings))

        repo.write_text(
            "migrations/001_migrate.sql",
            "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n",
        )
        repo.write_text("migrations/001_contract.sql", "ALTER TABLE item DROP COLUMN legacy;\n")
        complete = repo.commit("complete migration")
        result = self._results(self._evaluate(repo, head, complete))["migration_safety"]
        self.assertEqual(result.status, "pass")
        repo.write_text("migrations/001_expand.sql", "DROP TABLE item;\n")
        rewritten = repo.commit("rewrite history")
        result = self._results(self._evaluate(repo, complete, rewritten))["migration_safety"]
        self.assertEqual(result.status, "fail")
        self.assertIn("immutable", " ".join(result.findings))

    def test_canonical_migrations_seed_phased_version_history(self) -> None:
        system = _system()
        system["nodes"][0]["repository_paths"] = ["migrations", "package/resources"]
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": True,
            "severity": "error",
        }]
        canonical = (
            "001_schema.sql",
            "002_operational_indexes.sql",
            "003_database_roles.sql",
        )

        def seeded_repo() -> tuple[GitArchitectureRepo, str]:
            repo = GitArchitectureRepo(self)
            repo.model(system, rules)
            for name in canonical:
                for prefix in ("migrations", "package/resources"):
                    repo.write_text(f"{prefix}/{name}", f"-- canonical {name}\n")
            return repo, repo.commit("canonical migration history")

        phased = {
            "expand": "CREATE TABLE item(id integer);\n",
            "migrate": "UPDATE item SET id = id WHERE id BETWEEN 1 AND 100;\n",
            "contract": "ALTER TABLE item DROP COLUMN legacy;\n",
        }
        repo, base = seeded_repo()
        for phase, source in phased.items():
            for prefix in ("migrations", "package/resources"):
                repo.write_text(f"{prefix}/004_{phase}.sql", source)
        successor = repo.commit("phased successor")
        result = self._results(self._evaluate(repo, base, successor))["migration_safety"]
        with self.subTest(successor="004"):
            self.assertEqual(result.status, "pass", result.findings)

        for version in ("001", "002", "003"):
            with self.subTest(duplicate=version):
                repo, base = seeded_repo()
                for phase, source in phased.items():
                    for prefix in ("migrations", "package/resources"):
                        repo.write_text(f"{prefix}/{version}_{phase}.sql", source)
                duplicate = repo.commit(f"duplicate canonical version {version}")
                result = self._results(self._evaluate(repo, base, duplicate))["migration_safety"]
                self.assertEqual(result.status, "fail", result.findings)
                self.assertIn("duplicate migration version", " ".join(result.findings))

        collisions = (
            "001_schema",
            "002_Operational_Indexes",
            "nested/003_DATABASE_ROLES",
        )
        for group in collisions:
            with self.subTest(canonical_group_collision=group):
                repo, base = seeded_repo()
                for phase, source in phased.items():
                    for prefix in ("migrations", "package/resources"):
                        repo.write_text(f"{prefix}/{group}_{phase}.sql", source)
                duplicate = repo.commit(f"reuse canonical group {group}")
                result = self._results(self._evaluate(repo, base, duplicate))["migration_safety"]
                self.assertEqual(result.status, "fail", result.findings)
                self.assertIn("duplicate migration version", " ".join(result.findings))

    def test_migration_history_requires_declared_resource_mirror(self) -> None:
        system = _system()
        system["nodes"][0]["repository_paths"] = ["migrations", "package/resources"]
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": True,
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        repo.write_text("migrations/001_expand.sql", "CREATE TABLE item(id integer);\n")
        repo.write_text("migrations/001_migrate.sql", "UPDATE item SET id = id;\n")
        repo.write_text("migrations/001_contract.sql", "ALTER TABLE item ADD COLUMN done integer;\n")
        head = repo.commit("unmirrored migration")
        result = self._results(self._evaluate(repo, base, head))["migration_safety"]
        self.assertEqual(result.status, "fail")
        self.assertIn("mirror", " ".join(result.findings))

    def test_migration_mirror_only_change_is_applicable_and_fails_drift(self) -> None:
        system = _system()
        system["nodes"][0]["repository_paths"] = ["migrations", "package/resources"]
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": True,
            "severity": "error",
        }]
        repo, _initial = self._repo(system=system, rules=rules)
        sources = {
            "001_expand.sql": "CREATE TABLE item(id integer);\n",
            "001_migrate.sql": "UPDATE item SET id = id WHERE id BETWEEN 1 AND 100;\n",
            "001_contract.sql": "ALTER TABLE item DROP COLUMN legacy;\n",
        }
        for name, source in sources.items():
            repo.write_text(f"migrations/{name}", source)
            repo.write_text(f"package/resources/{name}", source)
        base = repo.commit("mirrored migration base")
        exact_unchanged = self._results(self._evaluate(repo, base, base))["migration_safety"]
        clean_diff = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        worktree_unchanged = self._results(FIT.evaluate_fitness(
            repo.root, FIT.load_architecture(repo.root), clean_diff,
            clean_diff.changed_paths, pre_risk="green",
        ))["migration_safety"]
        for result in (exact_unchanged, worktree_unchanged):
            self.assertEqual(result.status, "not_applicable")
            self.assertEqual(result.applicability.reason_code, "no_matching_sql_change")
            for prefix in ("migrations", "package/resources"):
                for name in sources:
                    self.assertIn(f"{prefix}/{name}", result.applicability.scanned_scope)
        repo.write_text(
            "package/resources/001_expand.sql",
            "CREATE TABLE item(id bigint);\n",
        )
        worktree_diff = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        worktree = self._results(FIT.evaluate_fitness(
            repo.root, FIT.load_architecture(repo.root), worktree_diff,
            worktree_diff.changed_paths, pre_risk="green",
        ))["migration_safety"]
        head = repo.commit("mirror-only drift")
        result = self._results(self._evaluate(repo, base, head))["migration_safety"]
        self.assertEqual((result.status, worktree.status), ("fail", "fail"))
        self.assertIn("package/resources/001_expand.sql", result.applicability.scanned_scope)
        self.assertIn("mirror differs", " ".join(result.findings))

    def test_migration_planning_and_blob_comparison_are_aggregate_bounded(self) -> None:
        system = _system()
        system["nodes"][0]["repository_paths"] = ["migrations", "package/resources"]
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }]
        repo, _initial = self._repo(system=system, rules=rules)
        sources = {
            "001_expand.sql": "CREATE TABLE item(id integer);\n",
            "001_migrate.sql": "UPDATE item SET id = id WHERE id BETWEEN 1 AND 100;\n",
            "001_contract.sql": "ALTER TABLE item DROP COLUMN legacy;\n",
        }
        for name, source in sources.items():
            repo.write_text(f"migrations/{name}", source)
            repo.write_text(f"package/resources/{name}", source)
        base = repo.commit("migration batch base")
        updated = {
            **sources,
            "001_expand.sql": "CREATE TABLE item(id bigint);\n",
        }
        for name, source in updated.items():
            repo.write_text(f"migrations/{name}", source)
            repo.write_text(f"package/resources/{name}", source)
        head = repo.commit("paired migration update")

        with patch.object(FIT, "_migration_roots", wraps=FIT._migration_roots) as roots, \
             patch.object(FIT, "read_diff_file", side_effect=AssertionError("singleton migration read")), \
             patch.object(FIT, "read_diff_files", wraps=FIT.read_diff_files) as batches:
            exact = self._results(self._evaluate(repo, base, head))["migration_safety"]
            worktree_diff = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
            worktree = self._results(FIT.evaluate_fitness(
                repo.root,
                FIT.load_architecture(repo.root),
                worktree_diff,
                worktree_diff.changed_paths,
                pre_risk="green",
            ))["migration_safety"]
            repo.write_text("package/resources/001_expand.sql", "CREATE TABLE item(id numeric);\n")
            mismatch_diff = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
            mismatch = self._results(FIT.evaluate_fitness(
                repo.root, FIT.load_architecture(repo.root), mismatch_diff,
                mismatch_diff.changed_paths, pre_risk="green",
            ))["migration_safety"]
        self.assertEqual((exact.status, worktree.status, mismatch.status), ("pass", "pass", "fail"))
        self.assertIn("mirror differs", " ".join(mismatch.findings))
        self.assertEqual(roots.call_count, 3)
        self.assertEqual(batches.call_count, 3)

    def test_migration_work_and_published_findings_have_explicit_limits(self) -> None:
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }]
        repo, base = self._repo(rules=rules)
        for version in range(1, 7):
            repo.write_text(
                f"migrations/{version:03d}_expand.sql",
                "ALTER TABLE item ADD COLUMN value text NOT NULL;\n",
            )
        head = repo.commit("migration limit stress")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        snapshot = diff._head_state.snapshot
        with patch.object(FIT, "MAX_MIGRATION_WORK", 0), \
             patch.object(FIT, "_migration_roots", side_effect=AssertionError("roots after zero work")), \
             patch.object(FIT, "_matches", side_effect=AssertionError("matching after zero work")), \
             patch.object(FIT, "_repository_paths", side_effect=AssertionError("inventory after zero work")):
            zero = FIT._migration_safety(repo.root, snapshot, diff)
        cheap_work = sum(len(rule["path_prefixes"]) for rule in rules["migration_policies"]) * sum(
            max(1, len(node["repository_paths"])) for node in snapshot.system["nodes"]
        )
        with patch.object(FIT, "MAX_MIGRATION_WORK", cheap_work), \
             patch.object(FIT, "_migration_roots", wraps=FIT._migration_roots) as roots, \
             patch.object(FIT, "_matches", side_effect=AssertionError("matching after root limit")), \
             patch.object(FIT, "_repository_paths", side_effect=AssertionError("inventory after root limit")):
            root_limited = FIT._migration_safety(repo.root, snapshot, diff)
        for result in (zero, root_limited):
            self.assertEqual(result.status, "unsupported")
            self.assertIn("work limit", " ".join(result.findings))
        self.assertEqual(roots.call_count, 1)

        with patch.object(FIT, "MAX_MIGRATION_WORK", 4, create=True), \
             patch.object(FIT, "read_diff_files", side_effect=AssertionError("blob read after work limit")) as reads, \
             patch.object(FIT._MigrationAnalysis, "source", side_effect=AssertionError("SQL analysis after work limit")) as sources:
            limited = self._results(self._evaluate(repo, base, head))["migration_safety"]
        self.assertEqual(limited.status, "unsupported")
        self.assertIn("work limit", " ".join(limited.findings))
        reads.assert_not_called()
        sources.assert_not_called()

        with patch.object(FIT, "MAX_MIGRATION_FINDINGS", 3, create=True):
            capped = self._results(self._evaluate(repo, base, head))["migration_safety"]
        self.assertEqual(capped.status, "unsupported")
        self.assertEqual(len(capped.findings), 3)
        self.assertIn("finding limit", capped.findings[-1])

    def test_migration_shared_root_memberships_are_charged_before_matching(self) -> None:
        rules = _rules()
        template = {
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }
        rules["migration_policies"] = [
            {"id": f"FIT-MIGRATION-{index:03d}", **template} for index in range(256)
        ]
        repo, base = self._repo(rules=rules)
        repo.write_text("migrations/0001_expand.sql", "CREATE TABLE item(id integer);\n")
        head = repo.commit("shared migration policy root")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        sample = diff.artifacts[0]
        paths = tuple(f"migrations/{index:04d}_expand.sql" for index in range(3_328))
        bounded_diff = replace(
            diff,
            changed_paths=paths,
            artifacts=tuple(replace(sample, path=path) for path in paths),
        )
        with patch.object(FIT, "_matches", side_effect=AssertionError("matching after membership limit")), \
             patch.object(FIT, "_repository_paths", side_effect=AssertionError("inventory after membership limit")):
            result = FIT._migration_safety(repo.root, diff._head_state.snapshot, bounded_diff)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("work limit", " ".join(result.findings))

    def test_migration_empty_selector_amplification_is_bounded_after_validation_bypass(self) -> None:
        rules = _rules()
        rooted = {
            "id": "FIT-MIGRATION-ROOTED",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }
        rules["migration_policies"] = [rooted]
        repo, base = self._repo(rules=rules)
        repo.write_text("migrations/0001_expand.sql", "CREATE TABLE item(id integer);\n")
        head = repo.commit("rooted migration policy")
        diff = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        sample = diff.artifacts[0]
        paths = tuple(f"migrations/{index:04d}_expand.sql" for index in range(1_000))
        bypassed_rules = copy.deepcopy(diff._head_state.snapshot.rules)
        bypassed_rules["migration_policies"] = [
            {**rooted, "id": f"FIT-MIGRATION-EMPTY-{index:03d}", "path_prefixes": []}
            for index in range(255)
        ] + [rooted]
        snapshot = replace(diff._head_state.snapshot, rules=bypassed_rules)
        bounded_diff = replace(
            diff,
            changed_paths=paths,
            artifacts=tuple(replace(sample, path=path) for path in paths),
        )
        with patch.object(FIT, "_repository_paths", side_effect=AssertionError("inventory after plan limit")):
            result = FIT._migration_safety(repo.root, snapshot, bounded_diff)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("work limit", " ".join(result.findings))

        bounded_inventory = tuple(f"migrations/{index:04d}_expand.sql" for index in range(16))
        small_diff = replace(diff, changed_paths=(sample.path,), artifacts=(sample,))
        with patch.object(FIT, "_repository_paths", return_value=bounded_inventory), \
             patch.object(FIT, "_MigrationPlan", side_effect=AssertionError("plan after inventory limit")) as plans, \
             patch.object(FIT, "read_diff_files", side_effect=AssertionError("read after inventory limit")) as reads, \
             patch.object(FIT._MigrationAnalysis, "source", side_effect=AssertionError("source after inventory limit")) as sources:
            inventory_limited = FIT._migration_safety(repo.root, snapshot, small_diff)
        self.assertEqual(inventory_limited.status, "unsupported")
        self.assertIn("work limit", " ".join(inventory_limited.findings))
        plans.assert_not_called()
        reads.assert_not_called()
        sources.assert_not_called()

    def test_migration_blob_statement_and_finding_limits_stop_early(self) -> None:
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }]
        repo, base = self._repo(rules=rules)
        sources = {
            "001_expand.sql": "CREATE TABLE item(id integer);\n",
            "001_migrate.sql": "UPDATE item SET id=id WHERE id BETWEEN 1 AND 2;\n",
            "001_contract.sql": "ALTER TABLE item DROP COLUMN legacy;\n",
        }
        for name, source in sources.items():
            repo.write_text(f"migrations/{name}", source)
        head = repo.commit("migration aggregate limits")
        with patch.object(FIT, "MAX_MIGRATION_BATCH_PATHS", 1), \
             patch.object(FIT, "MAX_MIGRATION_BYTES", 8, create=True), \
             patch.object(FIT, "read_diff_files", wraps=FIT.read_diff_files) as reads:
            byte_limited = self._results(self._evaluate(repo, base, head))["migration_safety"]
            byte_calls = reads.call_count

        bounded = "UPDATE item SET id=id WHERE id BETWEEN 1 AND 2;\n" * 6
        repo.write_text("migrations/001_migrate.sql", bounded)
        statement_head = repo.commit("migration statement limit")
        with patch.object(FIT, "MAX_MIGRATION_STATEMENTS", 2, create=True), \
             patch.object(FIT, "_bounded_migrate_predicate", wraps=FIT._bounded_migrate_predicate) as predicates:
            statement_limited = self._results(
                self._evaluate(repo, head, statement_head)
            )["migration_safety"]
            statement_calls = predicates.call_count

        unsafe = "UPDATE item SET id=id WHERE id = 1;\n" * 6
        repo.write_text("migrations/001_migrate.sql", unsafe)
        finding_head = repo.commit("migration finding limit")
        with patch.object(FIT, "MAX_MIGRATION_FINDINGS", 3), \
             patch.object(FIT, "_bounded_migrate_predicate", wraps=FIT._bounded_migrate_predicate) as predicates:
            finding_limited = self._results(
                self._evaluate(repo, statement_head, finding_head)
            )["migration_safety"]
            finding_calls = predicates.call_count
        for label, result, calls, marker in (
            ("bytes", byte_limited, byte_calls, "byte limit"),
            ("statements", statement_limited, statement_calls, "statement work limit"),
            ("findings", finding_limited, finding_calls, "finding limit"),
        ):
            with self.subTest(bound=label):
                self.assertEqual(result.status, "unsupported")
                self.assertIn(marker, " ".join(result.findings))
                self.assertEqual(calls, 1 if label == "bytes" else 2)

        class NoSplit(str):
            def split(self, *args, **kwargs):
                raise AssertionError("eager SQL split")

        bounded_statement = "UPDATE item SET id=id WHERE id BETWEEN 1 AND 2;"
        huge_source = bounded_statement * 3 + ";" * (8 * 1024 * 1024)
        original_sub = FIT.re.sub

        def no_split_sub(*args, **kwargs):
            return NoSplit(original_sub(*args, **kwargs))

        analysis = FIT._MigrationAnalysis()
        with patch.object(FIT, "MAX_MIGRATION_STATEMENTS", 2), \
             patch.object(FIT.re, "sub", side_effect=no_split_sub), \
             patch.object(FIT, "_bounded_migrate_predicate", wraps=FIT._bounded_migrate_predicate) as predicates, \
             self.assertRaisesRegex(FIT.ArchitectureError, "statement work limit"):
            analysis.source("FIT-MIGRATION", "migrations/001_migrate.sql", "migrate", huge_source)
        self.assertEqual((analysis.statements, predicates.call_count), (2, 2))

    def test_migration_content_and_versions_are_conservative_for_every_status(self) -> None:
        cases = (
            (
                "not null expand",
                "migrations/001_expand.sql",
                "ALTER TABLE item ADD COLUMN name text NOT NULL;\n",
                "fail",
            ),
            (
                "unbounded migrate",
                "migrations/001_migrate.sql",
                "DELETE FROM item;\n",
                "fail",
            ),
            (
                "unknown migrate safety",
                "migrations/001_migrate.sql",
                "VACUUM item;\n",
                "unsupported",
            ),
            (
                "tautological marker migrate",
                "migrations/001_migrate.sql",
                "-- getzilla: bounded\n-- getzilla: resumable\n"
                "DELETE FROM item WHERE 1=1;\n",
                "fail",
            ),
            (
                "version gap",
                "migrations/003_expand.sql",
                "CREATE TABLE item(id integer);\n",
                "fail",
            ),
        )
        for label, unsafe_path, unsafe_source, expected in cases:
            with self.subTest(label=label):
                rules = _rules()
                rules["migration_policies"] = [{
                    "id": "FIT-MIGRATION",
                    "path_prefixes": ["migrations"],
                    "required_phases": ["expand", "migrate", "contract"],
                    "immutable_history": False,
                    "severity": "error",
                }]
                repo, base = self._repo(rules=rules)
                version = "003" if "version" in label else "001"
                safe = {
                    f"migrations/{version}_expand.sql": "CREATE TABLE item(id integer);\n",
                    f"migrations/{version}_migrate.sql": (
                        "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n"
                    ),
                    f"migrations/{version}_contract.sql": "ALTER TABLE item DROP COLUMN legacy;\n",
                }
                safe[unsafe_path] = unsafe_source
                for path, source in safe.items():
                    repo.write_text(path, source)
                head = repo.commit(label)
                result = self._results(self._evaluate(repo, base, head))["migration_safety"]
                self.assertEqual(result.status, expected)

        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(_system(), rules)
        for phase, source in (
            ("expand", "CREATE TABLE item(id integer);\n"),
            (
                "migrate",
                "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n",
            ),
            ("contract", "ALTER TABLE item DROP COLUMN legacy;\n"),
        ):
            repo.write_text(f"migrations/001_{phase}.sql", source)
        base = repo.commit("safe migration base")
        repo.write_text("migrations/001_migrate.sql", "UPDATE item SET id = id;\n")
        head = repo.commit("modified unsafe migrate")
        result = self._results(self._evaluate(repo, base, head))["migration_safety"]
        self.assertEqual(result.status, "fail")

        repo = GitArchitectureRepo(self)
        repo.model(_system(), rules)
        duplicate_base = repo.commit("duplicate base")
        for group in ("001_alpha", "001_beta"):
            for phase, source in (
                ("expand", "CREATE TABLE item(id integer);\n"),
                (
                    "migrate",
                    "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n",
                ),
                ("contract", "ALTER TABLE item DROP COLUMN legacy;\n"),
                ):
                repo.write_text(f"migrations/{group}_{phase}.sql", source)
        duplicate_head = repo.commit("duplicate version inventory")
        duplicate = self._results(
            self._evaluate(repo, duplicate_base, duplicate_head)
        )["migration_safety"]
        self.assertEqual(duplicate.status, "fail")
        self.assertIn("duplicate", " ".join(duplicate.findings))

        bounded_repo, bounded_base = self._repo(rules=rules)
        for phase, source in (
            ("expand", "CREATE TABLE item(id integer);\n"),
            (
                "migrate",
                "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n",
            ),
            ("contract", "ALTER TABLE item DROP COLUMN legacy;\n"),
        ):
            bounded_repo.write_text(f"migrations/001_{phase}.sql", source)
        bounded_head = bounded_repo.commit("bounded range migration")
        bounded = self._results(
            self._evaluate(bounded_repo, bounded_base, bounded_head)
        )["migration_safety"]
        self.assertEqual(bounded.status, "pass")

    def test_migration_phase_identity_rejects_duplicate_artifacts(self) -> None:
        rules = _rules()
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": False,
            "severity": "error",
        }]
        cases = (
            (
                "suffix variants",
                {
                    "migrations/001_expand.sql": "CREATE TABLE item(id integer);\n",
                    "migrations/001_expand_copy.sql": "CREATE TABLE other(id integer);\n",
                    "migrations/001_migrate.sql": (
                        "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n"
                    ),
                    "migrations/001_contract.sql": "ALTER TABLE item DROP COLUMN legacy;\n",
                },
            ),
            (
                "duplicate subdirectories",
                {
                    f"migrations/{directory}/001_{phase}.sql": source
                    for directory in ("one", "two")
                    for phase, source in (
                        ("expand", "CREATE TABLE item(id integer);\n"),
                        (
                            "migrate",
                            "UPDATE item SET id = id WHERE id >= 1 AND id <= 100;\n",
                        ),
                        ("contract", "ALTER TABLE item DROP COLUMN legacy;\n"),
                    )
                },
            ),
        )
        for label, files in cases:
            with self.subTest(label=label):
                repo, base = self._repo(rules=rules)
                for path, source in files.items():
                    repo.write_text(path, source)
                head = repo.commit(label)
                result = self._results(self._evaluate(repo, base, head))["migration_safety"]
                self.assertEqual(result.status, "fail")
                self.assertIn("duplicate migration artifact", " ".join(result.findings))

    def test_unsupported_applicable_source_analysis_fails_the_report(self) -> None:
        rules = _rules()
        rules["path_boundaries"] = [{
            "id": "FIT-MODULE",
            "source_prefixes": ["src"],
            "forbidden_dependency_prefixes": ["trust-ci"],
            "severity": "error",
        }]
        repo, base = self._repo(rules=rules)
        repo.write_text("src/broken.py", "if :\n")
        head = repo.commit("unparseable")
        report = self._evaluate(repo, base, head)
        result = self._results(report)["module_boundary"]
        self.assertEqual(result.status, "unsupported")
        self.assertEqual(report.status, "fail")

    def test_not_applicable_has_auditable_inventory_evidence(self) -> None:
        repo, base = self._repo()
        repo.write_text("docs/guide.md", "documentation only\n")
        head = repo.commit("docs")
        report = self._evaluate(repo, base, head)
        for result in report.results:
            if result.status == "not_applicable":
                self.assertTrue(result.applicability.predicate)
                self.assertTrue(result.applicability.reason_code)
                self.assertIsInstance(result.applicability.scanned_scope, tuple)
                self.assertRegex(result.applicability.inventory_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(report.exemption_state, "eligible")

    def test_not_applicable_binds_declared_and_repository_inventory(self) -> None:
        system = _system()
        system["contracts"] = [{
            "id": "CONTRACT-TEST",
            "kind": "json_schema",
            "path": "engineering/contracts/test.json",
            "version": "1",
            "role": "consumer",
            "compatibility": "consumer_accepts_old",
        }]
        rules = _rules()
        rules["contract_policies"] = [{
            "id": "FIT-CONTRACT",
            "contract_kinds": ["json_schema"],
            "compatibility": "consumer_accepts_old",
            "severity": "error",
        }]
        rules["migration_policies"] = [{
            "id": "FIT-MIGRATION",
            "path_prefixes": ["migrations"],
            "required_phases": ["expand", "migrate", "contract"],
            "immutable_history": True,
            "severity": "error",
        }]
        repo = GitArchitectureRepo(self)
        repo.model(system, rules)
        repo.write_json("engineering/contracts/test.json", _json_schema({"id": {"type": "string"}}))
        base = repo.commit("inventory base")
        repo.write_text("docs/one.md", "one\n")
        first_head = repo.commit("first docs")
        first = self._results(self._evaluate(repo, base, first_head))
        repo.write_text("docs/two.md", "two\n")
        second_head = repo.commit("second docs")
        second = self._results(self._evaluate(repo, base, second_head))
        for category, subjects in (
            ("contract_compatibility", {"CONTRACT-TEST", "FIT-CONTRACT"}),
            ("migration_safety", {"migrations", "FIT-MIGRATION"}),
        ):
            self.assertEqual(first[category].status, "not_applicable")
            self.assertTrue(subjects <= set(first[category].applicability.scanned_scope))
            self.assertNotEqual(
                first[category].applicability.inventory_digest,
                second[category].applicability.inventory_digest,
            )

    def test_capped_process_stops_output_and_timeout_producers(self) -> None:
        self.assertTrue(hasattr(DIFF, "_run_capped"), "incremental capped runner is absent")
        for label, code, timeout in (
            (
                "output",
                "import os, pathlib\n"
                "[os.write(1, b'x' * 65536) for _ in range(64)]\n"
                "pathlib.Path(os.environ['SENTINEL']).write_text('completed')\n",
                5.0,
            ),
            (
                "timeout",
                "import os, pathlib, time\n"
                "time.sleep(0.5)\n"
                "pathlib.Path(os.environ['SENTINEL']).write_text('completed')\n",
                0.05,
            ),
        ):
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as directory:
                    sentinel = Path(directory) / "completed"
                    environment = {"SENTINEL": str(sentinel)}
                    started = time.monotonic()
                    with self.assertRaises(FIT.ArchitectureError):
                        DIFF._run_capped(
                            [sys.executable, "-c", code],
                            cwd=Path(directory),
                            env=environment,
                            stdout_limit=1024,
                            stderr_limit=1024,
                            timeout=timeout,
                        )
                    # Process start and pipe-thread shutdown take longer on Windows.
                    self.assertLess(time.monotonic() - started, 0.4 if os.name == "posix" else 2.0)
                    self.assertFalse(sentinel.exists())

    @unittest.skipUnless(os.name == "posix", 'the selector capture path is POSIX; Windows reads pipes with threads')
    def test_capped_process_reaps_children_when_selector_setup_fails(self) -> None:
        real_popen = DIFF.subprocess.Popen
        for stage in ("selector", "set_blocking", "register"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                processes = []

                def capture_popen(*args, **kwargs):
                    process = real_popen(*args, **kwargs)
                    processes.append(process)
                    return process

                selector = DIFF.selectors.DefaultSelector()
                if stage == "selector":
                    setup_patch = patch.object(
                        DIFF.selectors,
                        "DefaultSelector",
                        side_effect=OSError("forced selector failure"),
                    )
                elif stage == "set_blocking":
                    setup_patch = patch.object(
                        DIFF.os,
                        "set_blocking",
                        side_effect=OSError("forced set_blocking failure"),
                    )
                else:
                    setup_patch = patch.object(
                        selector,
                        "register",
                        side_effect=OSError("forced register failure"),
                    )
                selector_patch = (
                    patch.object(DIFF.selectors, "DefaultSelector", return_value=selector)
                    if stage == "register"
                    else None
                )
                caught = None
                try:
                    with patch.object(DIFF.subprocess, "Popen", side_effect=capture_popen):
                        if selector_patch is None:
                            with setup_patch:
                                DIFF._run_capped(
                                    [sys.executable, "-c", "import time; time.sleep(30)"],
                                    cwd=Path(directory),
                                    env={},
                                    stdout_limit=1024,
                                    stderr_limit=1024,
                                    timeout=5.0,
                                )
                        else:
                            with selector_patch, setup_patch:
                                DIFF._run_capped(
                                    [sys.executable, "-c", "import time; time.sleep(30)"],
                                    cwd=Path(directory),
                                    env={},
                                    stdout_limit=1024,
                                    stderr_limit=1024,
                                    timeout=5.0,
                                )
                except Exception as exc:  # asserted after leak cleanup
                    caught = exc
                self.assertEqual(len(processes), 1)
                alive = processes[0].poll() is None
                if alive:
                    os.killpg(processes[0].pid, signal.SIGKILL)
                    processes[0].wait()
                selector.close()
                self.assertIsInstance(caught, FIT.ArchitectureError)
                self.assertFalse(alive, f"{stage} setup failure leaked the process group")

    def test_git_exact_and_worktree_modes_disable_hostile_local_fsmonitor(self) -> None:
        repo, base = self._repo()
        repo.write_text("src/app.py", "VALUE = 1\n")
        head = repo.commit("head")
        sentinel = repo.root / "fsmonitor-ran"
        hook = repo.root / "hostile-fsmonitor"
        hook.write_text(
            f"#!/bin/sh\n: > '{sentinel}'\nexit 0\n",
            encoding="utf-8",
        )
        hook.chmod(0o755)
        repo.git("config", "core.fsmonitor", str(hook))

        FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
        FIT.diff_architecture(repo.root, base_sha=base, worktree=True)
        for arguments in (
            ["ls-files", "-s", "-z"],
            ["diff", "--name-only", "-z", "HEAD"],
            ["ls-files", "--others", "--exclude-standard", "-z"],
        ):
            with self.subTest(arguments=arguments):
                DIFF._git(repo.root, arguments)
        self.assertFalse(sentinel.exists())

    def test_repo_git_commands_trust_only_the_exact_root_under_different_owner(self) -> None:
        repo, base = self._repo()
        repo.write_text("src/app.py", "VALUE = 1\n")
        head = repo.commit("head")
        real_environment = DIFF._git_environment
        real_run_capped = DIFF._run_capped
        commands: list[tuple[tuple[str, ...], Path]] = []

        def different_owner_environment() -> dict[str, str]:
            return {
                **real_environment(),
                "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
            }

        def capture_command(command, **kwargs):
            commands.append((tuple(command), Path(kwargs["cwd"])))
            return real_run_capped(command, **kwargs)

        with (
            patch.object(DIFF, "_git_environment", side_effect=different_owner_environment),
            patch.object(DIFF, "_run_capped", side_effect=capture_command),
        ):
            exact = FIT.diff_architecture(repo.root, base_sha=base, head_sha=head)
            worktree = FIT.diff_architecture(repo.root, base_sha=base, worktree=True)

        canonical_root = repo.root.resolve()
        repo_commands = [command for command, cwd in commands if cwd == canonical_root]
        self.assertTrue(repo_commands)
        for command in repo_commands:
            with self.subTest(command=command):
                trust_entries = [
                    argument for argument in command if argument.startswith("safe.directory=")
                ]
                self.assertEqual(trust_entries, [f"safe.directory={canonical_root}"])
        no_index_commands = [command for command, _cwd in commands if "--no-index" in command]
        self.assertTrue(no_index_commands)
        for command in no_index_commands:
            with self.subTest(command=command):
                self.assertFalse(any(argument.startswith("safe.directory=") for argument in command))
        self.assertEqual(exact.head_sha, head)
        self.assertEqual(worktree.head_kind, "worktree")

    def test_changed_text_line_stats_share_one_git_process_with_single_run_results(self) -> None:
        repo, _architecture_base = self._repo()
        bodies = {
            f"notes/note-{index}.md": "".join(f"line {line}\n" for line in range(40))
            for index in range(5)
        }
        for path, body in bodies.items():
            repo.write_text(path, body)
        repo.write_text("notes/retired.md", "gone\nsoon\n")
        repo.write_bytes("notes/blob.bin", b"\0binary")
        source_base = repo.commit("line-stat base")
        for index, path in enumerate(bodies):
            lines = bodies[path].splitlines(keepends=True)
            lines[index] = f"changed {index}\n"
            lines.extend(f"appended {index}.{extra}\n" for extra in range(index))
            repo.write_text(path, "".join(lines))
        (repo.root / "notes/retired.md").unlink()
        repo.write_text("notes/fresh.md", "new\nfile\nhere\n")
        repo.write_bytes("notes/blob.bin", b"\0binary changed")
        repo.write_bytes("notes/latin1.txt", "caf\xe9\n".encode("latin-1"))
        source_head = repo.commit("line-stat head")
        real_run = DIFF._run_capped
        no_index: list[list[str]] = []

        def observed(command: list[str], **kwargs: object) -> tuple[int, bytes, bytes]:
            if "--no-index" in command:
                no_index.append(command)
            return real_run(command, **kwargs)

        def line_stats() -> tuple[dict[str, tuple[int | None, int | None]], int]:
            DIFF._GIT_BLOB_CACHE.clear()
            DIFF._MATERIALIZED_STATE_CACHE.clear()
            no_index.clear()
            with patch.object(DIFF, "_run_capped", side_effect=observed):
                diff = FIT.diff_architecture(repo.root, base_sha=source_base, head_sha=source_head)
            return {item.path: (item.added_lines, item.deleted_lines) for item in diff.artifacts}, len(no_index)

        stats, processes = line_stats()
        expected = {
            path: DIFF._line_stats(
                DIFF._git_blob(repo.root, source_base, path),
                DIFF._git_blob(repo.root, source_head, path),
            )
            for path in stats
        }
        self.assertEqual(stats, expected)
        self.assertEqual(stats["notes/fresh.md"], (3, 0))
        self.assertEqual(stats["notes/retired.md"], (0, 2))
        self.assertEqual(stats["notes/blob.bin"], (None, None))
        self.assertEqual(stats["notes/latin1.txt"], (None, None))
        # Seven text pairs, one exact diff process instead of seven.
        self.assertEqual(processes, 1)
        with patch.object(DIFF, "MAX_LINE_STAT_BATCH_PATHS", 3):
            # 3 + 3 + 1 pairs: two batches and one single-pair run.
            self.assertEqual(line_stats(), (expected, 3))
        with patch.object(
            DIFF, "_numstat_batch", side_effect=ARCHITECTURE.ArchitectureError("timeout", code="timeout")
        ):
            # A batch that fails for any reason is re-run one pair at a time, as before batching.
            self.assertEqual(line_stats(), (expected, 7))
        self.assertEqual(DIFF._numstat_batch([(b"a\n", b"a\n"), (b"x\n", b"y\nz\n")]), [(0, 0), (2, 1)])
        self.assertEqual(DIFF._numstat_batch([(b"same\n", b"same\n")] * 2), [(0, 0), (0, 0)])

    def test_line_stats_are_linear_and_have_an_explicit_line_ceiling(self) -> None:
        self.assertTrue(hasattr(DIFF, "MAX_LINE_STAT_LINES"), "line-stat ceiling is absent")
        before = (b"x\n" * 6_000) + b"before\n"
        after = (b"x\n" * 6_000) + b"after\n"
        started = time.monotonic()
        self.assertEqual(DIFF._line_stats(before, after), (1, 1))
        self.assertLess(time.monotonic() - started, 0.25)
        disjoint_before = b"first\nunchanged one\nunchanged two\nlast\n"
        disjoint_after = b"changed first\nunchanged one\nunchanged two\nchanged last\n"
        self.assertEqual(DIFF._line_stats(disjoint_before, disjoint_after), (2, 2))

        repo, _architecture_base = self._repo()
        repo.write_text("src/disjoint.py", disjoint_before.decode("utf-8"))
        source_base = repo.commit("source base")
        repo.write_text("src/disjoint.py", disjoint_after.decode("utf-8"))
        source_head = repo.commit("disjoint changes")
        artifact = next(
            item
            for item in FIT.diff_architecture(
                repo.root, base_sha=source_base, head_sha=source_head
            ).artifacts
            if item.path == "src/disjoint.py"
        )
        self.assertEqual((artifact.added_lines, artifact.deleted_lines), (2, 2))
        oversized = b"x\n" * (DIFF.MAX_LINE_STAT_LINES + 1)
        with self.assertRaises(FIT.ArchitectureError):
            DIFF._line_stats(oversized, b"")
        over_bytes = b"x" * (DIFF.MAX_ANALYZED_FILE_BYTES + 1)
        with self.assertRaises(FIT.ArchitectureError):
            DIFF._line_stats(over_bytes, b"")

    def test_risk_is_monotonic_and_architecture_expansion_revokes_exemption(self) -> None:
        system = _system()
        rules = _rules()
        rules["risk_escalations"] = [{
            "id": "FIT-EXPANSION",
            "triggers": ["new_edge", "new_service", "new_trust_crossing"],
            "risk": "red",
            "severity": "error",
        }]
        repo, base = self._repo(system=system, rules=rules)
        changed = copy.deepcopy(system)
        changed["nodes"][0]["type"] = "service"
        changed["edges"].append({
            **copy.deepcopy(changed["edges"][0]),
            "id": "EDGE-B-A",
            "from": "NODE-B",
            "to": "NODE-A",
        })
        repo.model(changed, rules)
        head = repo.commit("expand")
        report = self._evaluate(repo, base, head, pre_risk="red")
        self.assertEqual(report.pre_risk, "red")
        self.assertEqual(report.escalation, "red")
        self.assertEqual(report.post_risk, "red")
        self.assertIn("new_edge", report.triggers)
        self.assertIn("new_service", report.triggers)
        self.assertEqual(report.exemption_state, "revoked")
        self.assertIn("architecture", report.required_scopes)

    def test_evidence_core_and_digest_are_deterministic(self) -> None:
        repo, base = self._repo()
        repo.write_text("README.md", "head\n")
        head = repo.commit("head")
        first = FIT.architecture_evidence(
            repo.root, base_sha=base, head_sha=head, pre_risk="yellow"
        )
        second = FIT.architecture_evidence(
            repo.root, base_sha=base, head_sha=head, pre_risk="yellow"
        )
        self.assertEqual(first, second)
        self.assertEqual(first["architecture_contract_version"], 1)
        self.assertEqual(first["exact_base_sha"], base)
        self.assertEqual(first["exact_head_sha"], head)
        self.assertRegex(first["architecture_evidence_digest"], r"^[0-9a-f]{64}$")
        self.assertNotIn("timestamp", first)

    def test_architecture_cli_is_deterministic_and_labels_worktree_evidence(self) -> None:
        repo, base = self._repo()
        script = ROOT / "scripts/getzilla_architecture.py"

        def invoke(*args: str):
            return subprocess.run(
                [sys.executable, str(script), "--root", str(repo.root), *args],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )

        first = invoke("summary", "--json")
        second = invoke("summary", "--json")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(json.loads(first.stdout)["architecture_id"], "ARCH-TEST")

        repo.write_text("src/app.py", "VALUE = 1\n")
        worktree = invoke("fitness", "--base", base, "--worktree", "--json")
        self.assertEqual(worktree.returncode, 0, worktree.stderr)
        payload = json.loads(worktree.stdout)
        self.assertEqual(payload["head_kind"], "worktree")
        self.assertNotIn("exact_head_sha", payload)

    def test_architecture_cli_exact_diff_and_diagram_check(self) -> None:
        repo, base = self._repo()
        repo.write_text("src/app.py", "VALUE = 1\n")
        head = repo.commit("head")
        script = ROOT / "scripts/getzilla_architecture.py"
        repo.write_text(
            ".getzilla/runtime/active-route.json",
            json.dumps({"base_commit": "0" * 40, "head_commit": "f" * 40}),
        )
        exact = subprocess.run(
            [sys.executable, str(script), "--root", str(repo.root), "diff", "--base", base, "--head", head, "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(exact.returncode, 0, exact.stderr)
        self.assertEqual(json.loads(exact.stdout)["exact_head_sha"], head)
        generated = subprocess.run(
            [sys.executable, str(script), "--root", str(repo.root), "diagram", "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)
        rendered_payload = json.loads(generated.stdout)
        self.assertIn("artifacts", rendered_payload)
        self.assertEqual(rendered_payload["checked"], False)
        self.assertEqual(rendered_payload["mismatches"], [])
        self.assertEqual(
            tuple(rendered_payload["artifacts"]),
            ("container", "context", "data-flow", "deployment", "trust-boundary"),
        )
        generated_dir = repo.root / "architecture/generated"
        generated_dir.mkdir()
        for name, value in rendered_payload["artifacts"].items():
            (generated_dir / f"{name}.mmd").write_text(value, encoding="utf-8")
        checked = subprocess.run(
            [sys.executable, str(script), "--root", str(repo.root), "diagram", "--check", "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)
        (repo.root / "architecture/generated/context.mmd").write_text("stale\n", encoding="utf-8")
        stale = subprocess.run(
            [sys.executable, str(script), "--root", str(repo.root), "diagram", "--check", "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(stale.returncode, 1)
        for child in generated_dir.iterdir():
            child.unlink()
        generated_dir.rmdir()
        with tempfile.TemporaryDirectory() as outside_raw:
            outside = Path(outside_raw)
            generated_dir.symlink_to(outside, target_is_directory=True)
            escaped_write = subprocess.run(
                [sys.executable, str(script), "--root", str(repo.root), "diagram", "--json"],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
            escaped_check = subprocess.run(
                [sys.executable, str(script), "--root", str(repo.root), "diagram", "--check", "--json"],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
            self.assertEqual(escaped_write.returncode, 0)
            self.assertEqual(json.loads(escaped_write.stdout)["checked"], False)
            self.assertEqual(escaped_check.returncode, 2)
            self.assertEqual(tuple(outside.iterdir()), ())

            generated_dir.unlink()
            generated_dir.mkdir()
            outside_file = outside / "outside.mmd"
            outside_file.write_text("outside\n", encoding="utf-8")
            (generated_dir / "context.mmd").symlink_to(outside_file)
            final_link = subprocess.run(
                [sys.executable, str(script), "--root", str(repo.root), "diagram", "--json"],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
            self.assertEqual(final_link.returncode, 0)
            self.assertEqual(outside_file.read_text(encoding="utf-8"), "outside\n")

    def test_architecture_cli_invalid_model_is_nonzero_and_bootstrap_is_explicit(self) -> None:
        repo, base = self._repo()
        repo.write_text("architecture/system.yaml", "{}\n")
        invalid = subprocess.run(
            [sys.executable, str(ROOT / "scripts/getzilla_architecture.py"), "--root", str(repo.root), "validate", "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertNotEqual(invalid.returncode, 0)
        self.assertFalse(json.loads(invalid.stdout)["ok"])

        unavailable = subprocess.run(
            [sys.executable, str(ROOT / "scripts/getzilla_architecture.py"), "--root", str(repo.root), "diff", "--base", "f" * 40, "--head", base, "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertNotEqual(unavailable.returncode, 0)
        self.assertIn("not an available commit object", unavailable.stdout + unavailable.stderr)

        bootstrap_repo, frozen_base, adopted = self._bootstrap_repo()
        with patch.object(DIFF, "ADOPTION_BASE_SHA", frozen_base):
            bootstrap = FIT.diff_architecture(
                bootstrap_repo.root,
                base_sha=frozen_base,
                head_sha=adopted,
            )
        self.assertTrue(bootstrap.baseline_introduced)
        self.assertEqual(bootstrap.base_sha, frozen_base)
        self.assertEqual(bootstrap.head_sha, adopted)

    def test_exact_cli_diff_and_fitness_ignore_mutable_worktree_models(self) -> None:
        repo, base = self._repo()
        repo.write_text("README.md", "exact head\n")
        head = repo.commit("exact head")
        script = ROOT / "scripts/getzilla_architecture.py"

        repo.write_text("architecture/system.yaml", "{}\n")
        exact_diff = subprocess.run(
            [sys.executable, str(script), "--root", str(repo.root), "diff", "--base", base, "--head", head, "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(exact_diff.returncode, 0, exact_diff.stdout + exact_diff.stderr)
        self.assertEqual(json.loads(exact_diff.stdout)["exact_head_sha"], head)

        (repo.root / "architecture/system.yaml").unlink()
        (repo.root / "architecture/rules.yaml").unlink()
        exact_fitness = subprocess.run(
            [sys.executable, str(script), "--root", str(repo.root), "fitness", "--base", base, "--head", head, "--json"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
        self.assertEqual(
            exact_fitness.returncode,
            0,
            exact_fitness.stdout + exact_fitness.stderr,
        )
        payload = json.loads(exact_fitness.stdout)
        self.assertEqual(payload["head_kind"], "commit")
        self.assertEqual(payload["fitness_status"], "pass")


class QueueDiagnosticProvenanceTests(unittest.TestCase):
    def observe(self, signals, *, paths=('src/jobs.py',), reader=None, tree=None):
        snapshot = SimpleNamespace(rules={'background_job_policies': [{'id': 'TOY-JOBS'}]},
                                   system={'nodes': [], 'edges': []})
        python = SimpleNamespace(tree=tree or (lambda path: ast.parse('pass')))
        read = reader or (lambda root, diff, path, side: b'import celery\n')
        with patch.object(FIT, '_python_paths', return_value=paths), \
                patch.object(FIT, '_queue_module_inventory', return_value=FIT._QueueResolutionCache((), (), {}, {})), \
                patch.object(FIT, '_module_package', return_value=''), \
                patch.object(FIT, 'read_diff_file', side_effect=read), \
                patch.object(FIT, '_queue_signals', side_effect=signals), \
                patch.object(FIT, '_model_changed', return_value=False):
            provenance = FIT._new_queue_sources(ROOT, None, python, ())
            result = FIT._background_jobs(ROOT, snapshot, None, python, provenance)
        return provenance, result

    def test_nonlimit_error_preserves_head_and_base_classification_stage(self):
        for side in ('head', 'base'):
            with self.subTest(side=side):
                def classify(*args, **kwargs):
                    if args[3] == side:
                        raise ARCHITECTURE.ArchitectureError('PRIVATE-DIAGNOSTIC-CANARY', code='fitness')
                    return FIT._QueueProvenanceResult('not_queue', 'no_queue_signal', ())
                provenance, result = self.observe(classify)
                self.assertEqual(provenance.state, 'unsupported')
                self.assertTrue(provenance.signals)
                self.assertEqual(result.status, 'unsupported')
                self.assertEqual(result.applicability.reason_code, 'queue_provenance_unresolved')
                self.assertIn(f'queue analysis diagnostic ({side}/classify/architecture_error/fitness): src/jobs.py',
                              result.findings)
                self.assertIn('unsupported changed-source background job semantics: src/jobs.py', result.findings)
                self.assertNotIn('PRIVATE-DIAGNOSTIC-CANARY', json.dumps(FIT._result_payload(result)))

    def test_unknown_error_code_and_message_never_enter_diagnostics(self):
        for side in ('head', 'base'):
            for code in ('PRIVATE-CODE-CANARY', ['PRIVATE-CODE-CANARY'], None):
                with self.subTest(side=side, code_type=type(code).__name__):
                    def classify(*args, **kwargs):
                        if args[3] == side:
                            raise ARCHITECTURE.ArchitectureError('PRIVATE-MESSAGE-CANARY', code=code)
                        return FIT._QueueProvenanceResult('not_queue', 'no_queue_signal', ())
                    provenance, result = self.observe(classify)
                    self.assertEqual(result.status, 'unsupported')
                    self.assertIn(f'queue analysis diagnostic ({side}/classify/architecture_error/unknown): src/jobs.py',
                                  result.findings)
                    self.assertNotIn('PRIVATE-', json.dumps(FIT._result_payload(result)))
                    self.assertNotIn('PRIVATE-', repr(provenance.signals))

    def test_read_parse_and_syntax_failures_keep_their_actual_stage(self):
        def no_queue(*args, **kwargs):
            return FIT._QueueProvenanceResult('not_queue', 'no_queue_signal', ())
        for side in ('head', 'base'):
            with self.subTest(stage='read', side=side):
                def read(root, diff, path, observed_side):
                    if observed_side == side:
                        raise ARCHITECTURE.ArchitectureError('PRIVATE-READ-CANARY', code='io')
                    return b'import celery\n'
                _, result = self.observe(no_queue, reader=read)
                self.assertIn(f'queue analysis diagnostic ({side}/read/architecture_error/io): src/jobs.py',
                              result.findings)
        def parse(path):
            raise ARCHITECTURE.ArchitectureError('PRIVATE-PARSE-CANARY', code='fitness')
        _, result = self.observe(no_queue, tree=parse)
        self.assertIn('queue analysis diagnostic (head/parse/architecture_error/fitness): src/jobs.py', result.findings)
        _, result = self.observe(no_queue,
            reader=lambda root, diff, path, side: b'import celery\n' if side == 'head' else b'import ???')
        self.assertIn('queue analysis diagnostic (base/parse/syntax_error/syntax): src/jobs.py', result.findings)

    def test_returned_queue_signal_is_distinct_from_an_exception(self):
        for state in ('resolved', 'unsupported'):
            with self.subTest(state=state):
                def classify(*args, **kwargs):
                    return (FIT._QueueProvenanceResult(state, 'toy', ('celery:app',)) if args[3] == 'head'
                            else FIT._QueueProvenanceResult('not_queue', 'no_queue_signal', ()))
                provenance, result = self.observe(classify)
                self.assertEqual(provenance.state, state)
                self.assertEqual(result.status, 'unsupported')
                self.assertIn(f'queue analysis diagnostic (head/classify/returned_queue_signal/{state}): src/jobs.py',
                              result.findings)
                self.assertFalse(any('/architecture_error/' in value for value in result.findings))

    def test_earlier_cause_survives_a_later_limit_refusal(self):
        def classify(*args, **kwargs):
            if kwargs['source_path'] == 'src/first.py':
                raise ARCHITECTURE.ArchitectureError('PRIVATE-FIRST-CANARY', code='fitness')
            raise ARCHITECTURE.ArchitectureError('bounded public toy limit', code='limit')
        provenance, result = self.observe(classify, paths=('src/first.py', 'src/second.py'))
        self.assertEqual(provenance.state, 'unsupported')
        self.assertEqual(result.status, 'unsupported')
        self.assertEqual(result.applicability.reason_code, 'analysis_limit_exceeded')
        self.assertIn('analysis limit exceeded (head): src/second.py: bounded public toy limit', result.findings)
        self.assertIn('queue analysis diagnostic (head/classify/architecture_error/fitness): src/first.py',
                      result.findings)
        self.assertNotIn('PRIVATE-', json.dumps(FIT._result_payload(result)))

    def test_equal_signals_and_default_constructor_keep_prior_disposition(self):
        provenance, result = self.observe(
            lambda *args, **kwargs: FIT._QueueProvenanceResult('resolved', 'toy', ('celery:app',)))
        self.assertEqual(provenance.state, 'not_queue')
        self.assertEqual(provenance.paths, ())
        self.assertEqual(result.status, 'not_applicable')
        self.assertEqual(result.findings, ())

    def test_plain_value_error_still_propagates_without_a_synthetic_result(self):
        def classify(*args, **kwargs):
            raise ValueError('closed public exception')
        with self.assertRaisesRegex(ValueError, '^closed public exception$'):
            self.observe(classify)


class QueueCompleteEmptyHeadTests(unittest.TestCase):
    """Closed source fixtures; never inspect the working repository inventory."""

    supplier = b'from celery import Celery\ndef make():\n    return Celery("toy")\n'
    opaque = b'from supplier import make\nopaque(make)\nview = make.__globals__\n'
    advisory = ('queue analysis diagnostic '
                '(base/classify/complete_empty_head/fitness): src/consumer.py')

    def setUp(self):
        canonical = Path(subprocess.check_output(
            ['git', 'rev-parse', '--git-common-dir'], cwd=ROOT, text=True).strip()).resolve().parent
        private = canonical / '.getzilla/runtime/scratch/372-empty-head-tests'
        private.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._temp = tempfile.TemporaryDirectory(dir=private)
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)

    def observe(self, head=b'pass\n', base=None, *, extra=None, status='modified', fault=None):
        sources = {'head': {'src/consumer.py': head, 'src/supplier.py': self.supplier},
                   'base': {'src/consumer.py': self.opaque if base is None else base,
                            'src/supplier.py': self.supplier}}
        if extra:
            for side in sources:
                sources[side].update(extra.get(side, {}))
        diff = SimpleNamespace(artifacts=(SimpleNamespace(path='src/consumer.py', status=status),),
                               base_sha='owned-base', baseline_introduced=False, changes=())

        def read(root, observed_diff, path, side='head'):
            self.assertEqual(root, self.root)
            self.assertIs(observed_diff, diff)
            if fault and fault[:2] == (side, path):
                raise fault[2]
            return sources[side].get(path)

        def paths(root, observed_diff, roots):
            self.assertEqual(root, self.root)
            return tuple(path for path, value in sources['head'].items() if value is not None)

        with patch.object(FIT, 'read_diff_file', side_effect=read), \
                patch.object(FIT, 'read_diff_files', side_effect=lambda root, d, names, side='head':
                             {name: read(root, d, name, side) for name in names}), \
                patch.object(FIT, '_repository_paths', side_effect=paths), \
                patch.object(FIT, 'git_tree_paths', return_value=tuple(sources['base'])):
            python = FIT._PythonInventory(self.root, diff)
            provenance = FIT._new_queue_sources(self.root, diff, python, ('src',))
        return provenance, diff, python

    def background(self, provenance, diff, python, *, rules=True, edge=False, invalid=False, changed=False):
        policy = {'id': 'TOY-JOBS', 'node_types': ['worker'], 'max_retries': 3,
                  'require_idempotency': True, 'require_correlation_id': True,
                  'terminal_actions': ['dead_letter']}
        behavior = {'max_retries': 4 if invalid else 1, 'idempotency': 'required',
                    'correlation_id': 'required', 'terminal_action': 'dead_letter',
                    'observable_signal': 'toy.failure'}
        snapshot = SimpleNamespace(rules={'background_job_policies': [policy] if rules else []},
            system={'nodes': [{'id': 'toy', 'type': 'worker'}],
                    'edges': [{'id': 'toy-edge', 'from': 'toy', 'sync_or_async': 'asynchronous',
                               'failure_behavior': behavior}] if edge else []})
        with patch.object(FIT, '_model_changed', return_value=changed):
            return FIT._background_jobs(self.root, snapshot, diff, python, provenance)

    def test_unsupported_base_accepts_proven_empty_head(self):
        for source in (b'pass\n', b''):
            with self.subTest(source=source):
                provenance, diff, python = self.observe(head=source)
                self.assertEqual(provenance.state, 'not_queue')
                self.assertEqual(provenance.paths, ())
                self.assertEqual(provenance.signals, ())
                result = self.background(provenance, diff, python)
                self.assertEqual(result.status, 'not_applicable')
                self.assertIn(self.advisory, result.findings)
        # The same semantic refusal can arise inside a transitive supplier.
        relay = b'from supplier import make\nopaque(make)\ndef forward():\n    return make()\n'
        provenance, diff, python = self.observe(
            base=b'from relay import forward\nopaque(forward)\n',
            extra={'base': {'src/relay.py': relay}})
        self.assertEqual(provenance.state, 'not_queue')
        self.assertIn(self.advisory, self.background(provenance, diff, python).findings)

    def test_proof_requires_supported_complete_empty_source(self):
        cache = FIT._QueueResolutionCache((), (), {}, {})
        def classify(source=b'pass\n', complete=True, **kwargs):
            with patch.object(FIT, 'read_diff_files', return_value={}):
                return FIT._queue_signals(self.root, None, ast.parse('pass'), 'head', cache, '', (),
                    source_path='toy.py', source=source, complete_module=complete, **kwargs)
        self.assertTrue(getattr(classify(), 'complete_empty', False))
        self.assertTrue(classify(source=b'').complete_empty)
        self.assertFalse(classify(source=None).complete_empty)
        self.assertFalse(classify(complete=False).complete_empty)
        self.assertFalse(FIT._QueueProvenanceResult('not_queue', 'toy', ()).complete_empty)
        with patch.object(FIT, '_queue_adapter_names', return_value=
                          FIT._QueueAdapterNamesResult(frozenset(), True)):
            self.assertFalse(classify().complete_empty)
        for analysis in (
            QUEUE_PROVENANCE.QueueTreeAnalysis((), frozenset(), True),
            QUEUE_PROVENANCE.QueueTreeAnalysis((), frozenset({'job'}), False),
            QUEUE_PROVENANCE.QueueTreeAnalysis((), frozenset(), False, frozenset({'make'})),
            QUEUE_PROVENANCE.QueueTreeAnalysis(('import:celery',), frozenset(), False),
        ):
            with self.subTest(analysis=analysis), patch.object(FIT, 'analyze_queue_tree', return_value=analysis):
                self.assertFalse(classify().complete_empty)
        with patch.object(FIT, '_queue_adapter_names', return_value=
                          FIT._QueueAdapterNamesResult(frozenset(), False, unproved_queue_callback=True)):
            with self.assertRaises(ARCHITECTURE.ArchitectureError):
                classify()

    def test_head_failures_do_not_admit_unknown_base(self):
        for source in (self.opaque, b'import celery\napp = celery.Celery("toy")\n',
                       b'import celery\nif ???\n', b'import celery\n\xff', None):
            with self.subTest(source=source):
                provenance, _, _ = self.observe(head=source)
                self.assertEqual(provenance.state, 'unsupported')
                self.assertNotIn(self.advisory, FIT._queue_diagnostic_findings(provenance))
        with patch.object(FIT, 'MAX_QUEUE_ANALYSIS_BYTES', 4):
            provenance, _, _ = self.observe(head=b'pass\n')
        self.assertEqual(provenance.state, 'unsupported')
        self.assertTrue(provenance.limits)
        # Uncertain/unsupported analysis can have no signals; neither is proof.
        real = FIT.analyze_queue_tree
        def uncertain(tree, names, **kwargs):
            value = real(tree, names, **kwargs)
            return value._replace(uncertain=True) if ast.dump(tree) == ast.dump(ast.parse('pass')) else value
        with patch.object(FIT, 'analyze_queue_tree', side_effect=uncertain):
            provenance, _, _ = self.observe()
        self.assertEqual(provenance.state, 'unsupported')

    def test_only_callback_semantic_error_allows_fallback(self):
        for code in ('io', 'git', 'fitness', 'limit'):
            for path in ('src/consumer.py', 'src/supplier.py'):
                with self.subTest(code=code, path=path):
                    error = ARCHITECTURE.ArchitectureError('closed acquisition failure', code=code)
                    provenance, _, _ = self.observe(fault=('base', path, error))
                    self.assertEqual(provenance.state, 'unsupported')
                    self.assertNotIn(self.advisory, FIT._queue_diagnostic_findings(provenance))
        for source in (b'from celery import ???\n', b'import celery\n\xff'):
            with self.subTest(base=source):
                # Current parser heuristic sees the real queue-bearing HEAD.
                provenance, _, _ = self.observe(head=b'import celery\n', base=source)
                self.assertEqual(provenance.state, 'unsupported')
        for supplier in (b'from celery import ???\n', b'import celery\n\xff'):
            with self.subTest(supplier=supplier):
                provenance, _, _ = self.observe(extra={'base': {'src/supplier.py': supplier}})
                self.assertEqual(provenance.state, 'unsupported')
                self.assertNotIn(self.advisory, FIT._queue_diagnostic_findings(provenance))

    def test_known_base_and_deletions_keep_prior_behavior(self):
        queue = b'import celery\napp = celery.Celery("toy")\n'
        provenance, _, _ = self.observe(head=queue, base=b'pass\n')
        self.assertEqual(provenance.state, 'resolved')
        self.assertEqual(provenance.paths, ('src/consumer.py',))
        self.assertTrue(provenance.signals)
        provenance, _, _ = self.observe(head=queue, base=queue)
        self.assertEqual(provenance.state, 'not_queue')
        self.assertEqual(provenance.signals, ())
        provenance, _, _ = self.observe(head=None, status='deleted')
        self.assertEqual(provenance.state, 'not_queue')
        self.assertEqual(provenance.causes, ())

    def test_disclosure_survives_background_result_branches(self):
        provenance, diff, python = self.observe()
        for options, status in (({'rules': False}, 'not_applicable'), ({}, 'not_applicable'),
            ({'changed': True}, 'not_applicable'), ({'changed': True, 'edge': True}, 'pass'),
            ({'changed': True, 'edge': True, 'invalid': True}, 'fail')):
            with self.subTest(options=options):
                result = self.background(provenance, diff, python, **options)
                self.assertEqual(result.status, status)
                self.assertIn(self.advisory, result.findings)
                self.assertNotIn('src/consumer.py', result.applicability.scanned_scope
                                 if options.get('changed') or not options.get('rules', True) else ())
        refused = provenance._replace(state='unsupported', paths=('src/other.py',),
                                      signals=('src/other.py:unsupported:fitness',))
        result = self.background(refused, diff, python)
        self.assertEqual(result.status, 'unsupported')
        self.assertIn(self.advisory, result.findings)


if __name__ == "__main__":
    unittest.main()
