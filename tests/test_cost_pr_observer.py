"""Inert provider-graph controls; fixtures never establish provider authority."""
import ast
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import FrozenInstanceError, asdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import github_metadata as metadata
from getzilla.closed_loader_source import module_source
from getzilla.verification_plan import policy_binding

HEAD, TREE, BASE, BASE_TREE = ('a' * 40, 'b' * 40, 'c' * 40, 'd' * 40)
REPO = {'id': 622, 'full_name': 'Owner/Repository', 'private': False, 'fork': False,
        'default_branch': 'develop', 'temp_clone_token': 'ARTIFICIAL_NEVER_RETAIN'}
PR = {'number': 7, 'state': 'open', 'merged': False, 'draft': True, 'mergeable': None,
      'merge_commit_sha': 'e' * 40, 'head': {'ref': 'fix/cost-base', 'sha': HEAD, 'repo': dict(REPO)},
      'base': {'ref': 'main', 'sha': BASE, 'repo': dict(REPO)}}
PREFIX = 'https://api.github.com/repos/Owner/Repository'
MISSING = object()
NO_NETWORK = """import sys
def deny_network(event, args):
    if event.startswith('socket.'):
        raise AssertionError('network forbidden in C1 fixture')
sys.addaudithook(deny_network)
"""
HTTP = NO_NETWORK + """import io, json, urllib.request
class Response(io.BytesIO):
    status = 200
    def __init__(self, body):
        super().__init__(body)
        self.headers = {'Content-Length': str(len(body))}
def http_only(self, request, timeout):
    assert request.full_url == expected and request.get_method() == 'GET'
    assert 0 < timeout <= 5
    assert not {'authorization', 'cookie'} & {key.lower() for key, value in request.header_items()}
    if body is None:
        raise OSError('artificial unavailable response')
    return Response(body)
urllib.request.OpenerDirector.open = http_only
"""


def changed(value, path, replacement):
    result = deepcopy(value)
    current = result
    for name in path[:-1]:
        current = current[name]
    if replacement is MISSING:
        del current[path[-1]]
    else:
        current[path[-1]] = replacement
    return result


def responses():
    return [(PREFIX, deepcopy(REPO)), (PREFIX + '/pulls/7', deepcopy(PR)),
            (PREFIX + '/git/commits/' + HEAD, {'sha': HEAD, 'tree': {'sha': TREE}}),
            (PREFIX + '/git/commits/' + BASE, {'sha': BASE, 'tree': {'sha': BASE_TREE}}),
            (PREFIX + '/pulls/7', deepcopy(PR))]


@contextmanager
def http_fixture(rows, after_reply=None, after_create=None):
    command, calls, clients, children, attempts = metadata._command(), [], [], [], []
    create = metadata.AnonymousGitHubMetadata.__init__
    request = metadata.AnonymousGitHubMetadata._request
    popen = metadata.subprocess.Popen
    def created(client, repository):
        create(client, repository)
        clients.append((client, client._deadline))
        if after_create:
            after_create()
    def requested(client, *args):
        attempts.append(args)
        try:
            return request(client, *args)
        finally:
            assert client._deadline == clients[0][1]
            if after_reply:
                after_reply(len(calls))
    def next_command():
        assert len(calls) < len(rows), 'unexpected extra worker'
        url, value = rows[len(calls)]
        calls.append(url)
        body = None if value is None else json.dumps(value).encode()
        prefix = HTTP + f'expected = {url!r}\nbody = {body!r}\n'
        return [*command[:5], prefix + command[5], command[6]]
    def spawn(*args, **kwargs):
        assert all(child.poll() is not None and all(stream.closed for stream in
                   (child.stdin, child.stdout, child.stderr)) for child in children)
        child = popen(*args, **kwargs)
        children.append(child)
        return child
    # The real client, all worker/IPC code and every returned decision remain real.
    with patch.object(metadata, '_command', next_command), \
            patch.object(metadata.AnonymousGitHubMetadata, '__init__', created), \
            patch.object(metadata.AnonymousGitHubMetadata, '_request', requested), \
            patch.object(metadata.subprocess, 'Popen', spawn):
        yield SimpleNamespace(calls=calls, clients=clients, children=children, attempts=attempts)
    assert all(child.poll() is not None and all(stream.closed for stream in
               (child.stdin, child.stdout, child.stderr)) for child in children)


def isolated(mode):
    script = NO_NETWORK + """import json, os
def no_spawn(event, args):
    if event == 'subprocess.Popen':
        raise AssertionError('inert or unsupported observer started a process')
sys.addaudithook(no_spawn)
sys.path.insert(0, sys.argv[1])
from getzilla import github_metadata as metadata
create = metadata.AnonymousGitHubMetadata.__init__
constructor_entries = []
def counted_create(client, *args, **kwargs):
    constructor_entries.append(1)
    create(client, *args, **kwargs)
metadata.AnonymousGitHubMetadata.__init__ = counted_create
from getzilla import cost_pr_observer as observer
intent = observer.CostPRIntent('Owner/Repository', 7, 'main')
if sys.argv[2] == 'windows':
    assert os.name == 'nt'
    try:
        observer._observe_window(intent, head_sha='a' * 40, head_tree='b' * 40)
    except observer.CostPRObservationError as error:
        assert str(error) == 'COST_PR_UNSUPPORTED'
    else:
        raise AssertionError('native Windows returned an observation')
print(json.dumps({'status': 'PASS', 'constructor_entries': len(constructor_entries)}))
"""
    return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', script,
                           str(ROOT / '.getzilla'), mode], capture_output=True, text=True, timeout=15)


class CostPRInterfaceTests(unittest.TestCase):
    def test_closed_observer_interface_exists(self):
        self.assertIsNotNone(importlib.util.find_spec('getzilla.cost_pr_observer'),
                             'the closed inert provider graph interface is absent')


class CostPRPortableTests(unittest.TestCase):
    def setUp(self):
        self.observer = importlib.import_module('getzilla.cost_pr_observer')
        self.intent = self.observer.CostPRIntent('Owner/Repository', 7, 'main')

    def test_intent_and_import_have_no_provider_effects_or_implicit_inputs(self):
        result = isolated('inert')
        details = f'child exit={result.returncode}; stdout={result.stdout!r}; stderr={result.stderr!r}'
        self.assertEqual(result.returncode, 0, details)
        record = json.loads(result.stdout)
        self.assertEqual(record['status'], 'PASS', details)
        self.assertEqual(record['constructor_entries'], 0, details)
        with patch.object(metadata.AnonymousGitHubMetadata, '__init__',
                          side_effect=AssertionError('intent created a metadata session')):
            for repository, number, base in [(True, 7, 'main'), ('../r', 7, 'main'),
                                            ('o/r', True, 'main'), ('o/r', 0, 'main'),
                                            ('o/r', 2**63, 'main'), ('o/r', 7, 'HEAD')]:
                with self.subTest(repository=repository, number=number, base=base):
                    with self.assertRaises(self.observer.CostPRIntentError):
                        self.observer.CostPRIntent(repository, number, base)
            with self.assertRaises(self.observer.CostPRIntentError):
                self.observer._observe_window(asdict(self.intent), head_sha=HEAD, head_tree=TREE)
        for injected in ('client', 'repository_id', 'transport', 'version', 'base_sha'):
            with self.assertRaises(TypeError):
                self.observer.CostPRIntent('o/r', 7, 'main', **{injected: 'foreign'})
        with self.assertRaises(FrozenInstanceError):
            self.intent.repository = 'foreign/repository'

    def test_repository_identity_profile_and_branch_fields_are_strict(self):
        observer = self.observer
        for path, value in [(('id',), True), (('id',), 0), (('id',), 2**63),
                            (('full_name',), 'other/repository'), (('private',), None),
                            (('private',), True), (('fork',), True), (('fork',), MISSING)]:
            with self.subTest(path=path, value=value), self.assertRaises(observer.CostPRObservationError):
                observer._repository(changed(REPO, path, value), self.intent.repository)
        for name in ('', '/main', 'a//b', '.hidden', 'a/.hidden', 'a..b', 'a.',
                     'a.lock', 'a/b.lock', 'é', 'a' * 256, 'a@{b}', 'a\\b'):
            with self.subTest(name=name), self.assertRaises(observer.CostPRObservationError):
                observer._repository(changed(REPO, ('default_branch',), name), self.intent.repository)
        value = observer._repository(changed(REPO, ('default_branch',), 'a' * 255), 'OWNER/repository')
        self.assertEqual((value.identifier, value.name, value.default_branch), (622, 'owner/repository', 'a' * 255))

    def test_complete_pull_projection_and_commit_echo_refuse_bad_inputs(self):
        observer = self.observer
        repo = observer._repository(REPO, self.intent.repository)
        cases = [(('number',), True), (('number',), 8), (('state',), 'closed'),
                 (('merged',), None), (('merged',), True), (('head',), None),
                 (('head', 'repo'), None), (('base', 'repo'), MISSING),
                 (('head', 'repo', 'id'), 999), (('base', 'repo', 'fork'), True),
                 (('head', 'repo', 'private'), True), (('base', 'ref'), 'other'),
                 (('head', 'ref'), 'a//b'), (('head', 'sha'), 'A' * 40)]
        for path, value in cases:
            with self.subTest(path=path, value=value), self.assertRaises(observer.CostPRObservationError):
                observer._pull(changed(PR, path, value), self.intent, repo)
        for value in ({'sha': BASE, 'tree': {'sha': TREE}}, {'sha': HEAD, 'tree': None},
                      {'sha': HEAD, 'tree': {'sha': True}}, {'sha': HEAD, 'tree': {'sha': 'b' * 64}}):
            with self.subTest(value=value), self.assertRaises(observer.CostPRObservationError):
                observer._commit(value, HEAD)
        self.assertEqual(observer._pull(PR, self.intent, repo), ('fix/cost-base', HEAD, 'main', BASE))

    def test_loaded_helper_body_changes_only_its_binding_and_policy_digest(self):
        observer = self.observer
        with tempfile.TemporaryDirectory() as directory:
            before = policy_binding(Path(directory))
            owner = 'cost_pr_observer.py'
            self.assertEqual(before['implementation'][owner], hashlib.sha256(module_source(observer)).hexdigest())
            tree = ast.parse(module_source(observer))
            branch = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_branch')
            branch.body.insert(0, ast.parse("raise ValueError('body mutation')").body[0])
            mutant = (ast.unparse(ast.fix_missing_locations(tree)) + '\n').encode()
            with patch.object(observer.__loader__, 'get_data', return_value=mutant):
                after = policy_binding(Path(directory))
            self.assertEqual({key for key in before['implementation'] if
                              before['implementation'][key] != after['implementation'][key]}, {owner})
            self.assertNotEqual(before['digest'], after['digest'])
            self.assertEqual(policy_binding(Path(directory)), before)

    @unittest.skipUnless(os.name == 'nt', 'native Windows refusal executes in the enrolled Windows job')
    def test_native_windows_refuses_before_process_or_network(self):
        result = isolated('windows')
        details = f'child exit={result.returncode}; stdout={result.stdout!r}; stderr={result.stderr!r}'
        self.assertEqual(result.returncode, 0, details)
        record = json.loads(result.stdout)
        self.assertEqual(record['status'], 'PASS', details)
        self.assertEqual(record['constructor_entries'], 0, details)


@unittest.skipUnless(os.name == 'posix', 'real POSIX A workers; native Windows refuses this boundary')
class CostPRWorkerTests(unittest.TestCase):
    def setUp(self):
        self.observer = importlib.import_module('getzilla.cost_pr_observer')
        self.intent = self.observer.CostPRIntent('Owner/Repository', 7, 'main')
        self.clock = [10.0]
        clock = patch.object(self.observer, 'time', SimpleNamespace(monotonic=lambda: self.clock[0]))
        clock.start()
        self.addCleanup(clock.stop)

    def observe(self):
        return self.observer._observe_window(self.intent, head_sha=HEAD, head_tree=TREE)

    def test_real_five_worker_graph_discards_unselected_data_and_normalizes_names(self):
        rows = responses()
        rows[4] = (rows[4][0], changed(rows[4][1], ('head', 'repo', 'full_name'), 'OWNER/repository'))
        rows[4][1]['merge_commit_sha'] = 'f' * 40
        with http_fixture(rows, after_create=lambda: self.clock.__setitem__(0, 12.0)) as trace:
            graph = self.observe()
        self.assertEqual(asdict(graph), {'repository_id': 622, 'repository': 'owner/repository',
                         'pull_number': 7, 'default_branch': 'develop', 'head_ref': 'fix/cost-base',
                         'head_sha': HEAD, 'base_ref': 'main', 'base_sha': BASE,
                         'head_tree': TREE, 'base_tree': BASE_TREE, 'expires_at': 30.0})
        self.assertEqual(trace.calls, [row[0] for row in responses()])
        self.assertEqual((len(trace.clients), len(trace.children)), (1, 5))
        self.assertNotIn('ARTIFICIAL_NEVER_RETAIN', repr(graph))
        with self.assertRaises(FrozenInstanceError):
            graph.base_sha = HEAD

    def test_equal_head_and_base_still_observe_five_inert_facts(self):
        rows = responses()
        rows[1] = (rows[1][0], changed(rows[1][1], ('base', 'sha'), HEAD))
        rows[4] = (rows[4][0], deepcopy(rows[1][1]))
        rows[3] = (PREFIX + '/git/commits/' + HEAD, {'sha': HEAD, 'tree': {'sha': TREE}})
        with http_fixture(rows) as trace:
            graph = self.observe()
        self.assertEqual((graph.base_sha, graph.base_tree), (HEAD, TREE))
        self.assertEqual(len(trace.children), 5)

    def test_final_read_revalidates_profile_not_only_refs_and_shas(self):
        cases = [(('head', 'repo', 'private'), True), (('base', 'repo', 'private'), True),
                 (('head', 'repo', 'fork'), True), (('base', 'repo', 'fork'), True),
                 (('head', 'repo'), None), (('base', 'repo'), MISSING),
                 (('merged',), 0), (('head', 'repo', 'id'), 999), (('base', 'repo', 'id'), 999),
                 (('head', 'sha'), 'f' * 40), (('base', 'sha'), 'f' * 40)]
        for path, value in cases:
            rows = responses()
            rows[4] = (rows[4][0], changed(PR, path, value))
            with self.subTest(path=path), http_fixture(rows) as trace:
                with self.assertRaises(self.observer.CostPRObservationError) as error:
                    self.observe()
                self.assertEqual(len(trace.children), 5)
                self.assertNotIn('ARTIFICIAL_NEVER_RETAIN', str(error.exception))

    def test_candidate_mismatch_and_each_provider_failure_end_the_attempt(self):
        for index in range(5):
            rows = responses()
            rows[index] = (rows[index][0], None)
            with self.subTest(index=index), http_fixture(rows) as trace:
                with self.assertRaisesRegex(self.observer.CostPRObservationError, '^COST_PR_PROVIDER_UNAVAILABLE$'):
                    self.observe()
                self.assertEqual((len(trace.children), len(trace.clients)), (index + 1, 1))
                self.assertTrue(trace.clients[0][0]._failed)
                self.assertEqual(len(trace.attempts), index + 1)
        for index, path in [(1, ('head', 'sha')), (2, ('tree', 'sha')), (3, ('sha',))]:
            rows = responses()
            rows[index] = (rows[index][0], changed(rows[index][1], path, 'f' * 40))
            with self.subTest(index=index), http_fixture(rows) as trace:
                with self.assertRaises(self.observer.CostPRObservationError):
                    self.observe()
                self.assertEqual(len(trace.children), index + 1)

    def test_original_cutoff_expires_after_reply_or_projection_without_retry(self):
        for stage in ('reply', 'projection'):
            real_pull, projected = self.observer._pull, []
            def project(*args):
                value = real_pull(*args)
                projected.append(value)
                if len(projected) == 2:
                    self.clock[0] = 30.0
                return value
            self.clock[0] = 10.0
            def reply(count):
                if count == 5:
                    self.clock[0] = 30.0
            with self.subTest(stage=stage), http_fixture(responses(), after_reply=reply if stage == 'reply' else None) as trace:
                with patch.object(self.observer, '_pull', project if stage == 'projection' else real_pull):
                    with self.assertRaisesRegex(self.observer.CostPRObservationError, '^COST_PR_EXPIRED$'):
                        self.observe()
                self.assertEqual((len(trace.children), len(trace.clients)), (5, 1))
