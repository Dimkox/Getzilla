"""Inert capability metadata must not conceal a real or unproved socket client."""
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from getzilla import architecture_fitness as fitness
from tests.test_batch_composition_joins import pure

ROOT = Path(__file__).resolve().parents[1]
CAPABILITY = "hasattr(socket, 'SO_PEERCRED')"
SOURCE = 'import socket\n' + CAPABILITY + '\n'
MAPPING_USES = (
    'namespace[{name!r}] = replacement', 'del namespace[{name!r}]',
    'namespace[{name!r}]: object = replacement', 'namespace[{name!r}] += replacement',
    'namespace.update({{{name!r}: replacement}})', 'namespace.update(**{{{name!r}: replacement}})',
    'namespace.__setitem__({name!r}, replacement)', 'namespace.__delitem__({name!r})',
    'namespace.pop({name!r}, None)', 'namespace.setdefault({name!r}, replacement)',
    'namespace |= {{{name!r}: replacement}}', 'namespace.update({name}=replacement)',
    'namespace.__init__({name}=replacement)', 'observed = dict({name}=replacement)',
    'observed = {name!r}',
)


class SocketCapabilityPrecisionTests(unittest.TestCase):
    def observe(self, source, *, base='', snapshot=None, path='owned/capability.py', unix=False):
        tree = ast.parse(source)
        if snapshot is None:
            edges = [{'from': 'owned-worker', 'protocol': 'https'}]
            if unix:
                edges.append({'from': 'owned-worker', 'protocol': 'unix_http'})
            snapshot = SimpleNamespace(system={
                'nodes': [{'id': 'owned-worker', 'type': 'worker', 'repository_paths': [path]}],
                'edges': edges}, rules={'network_policies': [{
                    'id': 'owned-declared-only', 'node_types': ['worker'],
                    'allowed_protocols': ['https', 'tcp', 'unix_http'], 'require_declared_edge': True}]})
        diff = SimpleNamespace(artifacts=[SimpleNamespace(path=path, status='modified')])
        inventory = SimpleNamespace(root=Path('owned-inert'), tree=lambda _: tree)

        def read(root, observed, name, side):
            self.assertEqual((root, observed, name, side), (inventory.root, diff, path, 'base'))
            return base.encode('utf-8')

        with mock.patch.object(fitness, '_project_import_roots', return_value={'getzilla'}), \
                mock.patch.object(fitness, 'read_diff_file', side_effect=read), pure():
            families = fitness._network_families(tree, {'getzilla'})
            result = fitness._network_clients(snapshot, diff, inventory)
            trigger = fitness._new_network_client(inventory.root, snapshot, diff, inventory)
        return families, result, trigger

    def assert_client(self, source, *, base=''):
        families, result, trigger = self.observe(source, base=base)
        with self.subTest(consumer='family'):
            self.assertTrue(any(name == 'socket' or name.startswith('socket.') for name in families), families)
        with self.subTest(consumer='fitness'):
            self.assertEqual(result.status, 'fail', result.findings)
        with self.subTest(consumer='actual-risk'):
            self.assertTrue(trigger)

    def test_actual_factory_capability_and_comment_change_have_no_tcp(self):
        path = '.getzilla/getzilla/factory_tests.py'
        source = (ROOT / path).read_text(encoding='utf-8')
        snapshot = fitness.load_architecture(ROOT)
        owner = fitness._owner_for_path(snapshot, path)
        self.assertEqual(owner['id'], 'NODE-ISOLATED-ACCEPTANCE')
        self.assertIn(CAPABILITY, source)
        for extra in ('', '\n# The registry-only edit does not introduce transport.\n'):
            with self.subTest(comment=bool(extra)):
                families, result, trigger = self.observe(source + extra, base=source, snapshot=snapshot, path=path)
                self.assertNotIn('socket', families)
                self.assertEqual(result.status, 'not_applicable', result.findings)
                self.assertFalse(trigger)

    def test_exact_literal_queries_and_actual_unittest_members_are_inert(self):
        sources = [SOURCE, 'import socket\ndef available():\n    return ' + CAPABILITY + '\n',
                   "import os\nimport socket\nready = os.name == 'posix' and " + CAPABILITY + '\n']
        for use in ('observed = isinstance(value, unittest.FunctionTestCase)',
                    'observed = isinstance(value, unittest.TestSuite)',
                    'class Recorded(unittest.TextTestResult):\n    pass',
                    'loader = unittest.TestLoader()',
                    'result = unittest.TextTestRunner(verbosity=2).run(suite)'):
            sources.append('import unittest\n' + SOURCE + use + '\n')
        for source in sources:
            with self.subTest(source=source):
                families, result, trigger = self.observe(source)
                self.assertNotIn('socket', families)
                self.assertEqual(result.status, 'not_applicable')
                self.assertFalse(trigger)

    def test_a_real_client_added_to_the_same_import_changes_fitness_and_risk(self):
        for client in ('socket.socket()', 'socket.socket(socket.AF_INET)',
                       'socket.socket(family=socket.AF_INET6)',
                       'socket.create_connection(("fixture.invalid", 443))'):
            for body in (CAPABILITY + '\n' + client, client + '\n' + CAPABILITY):
                with self.subTest(client=client, body=body):
                    families, result, trigger = self.observe('import socket\n' + body + '\n', base=SOURCE)
                    self.assertIn('socket', families)
                    self.assertEqual(result.status, 'fail')
                    self.assertIn('undeclared network client tcp', ' '.join(result.findings))
                    self.assertTrue(trigger, 'a real client can be new without a new import')

    def test_aliases_from_imports_and_mixed_imports_keep_tcp(self):
        sources = ["import socket as net\nhasattr(net, 'SO_PEERCRED')\n",
                   'from socket import SO_PEERCRED\nobserved = SO_PEERCRED\n',
                   'from socket import socket as create\ncreate()\n',
                   'from socket import create_connection as dial\ndial(("fixture.invalid", 443))\n',
                   'from socket import *\n', SOURCE + 'alias = socket\n',
                   SOURCE + 'import socket as other\nother.socket()\n',
                   SOURCE + 'from socket import create_connection as dial\ndial(("fixture.invalid", 443))\n']
        for source in sources:
            with self.subTest(source=source):
                self.assert_client(source)

    def test_dynamic_unknown_or_escaped_uses_do_not_receive_the_exception(self):
        uses = ['getattr(socket, "SO_PEERCRED")', 'getattr(socket, variable)', 'consume(socket)',
                'def escape():\n    return socket', 'socket.SO_PEERCRED', 'socket.SO_PEERCRED = 1',
                'hasattr(socket, variable)', 'hasattr(socket, "SO_" + "PEERCRED")',
                'hasattr(socket, "AF_UNIX")', 'hasattr(socket, "SO_PEERCRED", extra)',
                'hasattr(socket, name="SO_PEERCRED")', 'hasattr(*(socket, "SO_PEERCRED"))',
                'globals()["socket"]', 'from foreign import *', 'import builtins',
                'probe = hasattr\nprobe(socket, "SO_PEERCRED")']
        self.assert_client('import socket\n')
        for use in uses:
            with self.subTest(use=use):
                self.assert_client(SOURCE + use + '\n')

    def test_all_lexical_binding_forms_close_socket_builtin_and_unittest_proof(self):
        forms = ['{name} = replacement', 'del {name}', 'def {name}():\n    pass',
                 'class {name}:\n    pass', 'def scope({name}):\n    pass',
                 'try:\n    pass\nexcept Exception as {name}:\n    pass',
                 'match value:\n    case {name}:\n        pass', 'value = ({name} := replacement)',
                 'import replacement as {name}', 'def scope():\n    global {name}',
                 'def scope():\n    nonlocal {name}']
        for name in ('socket', 'hasattr', 'isinstance', 'unittest'):
            for form in forms:
                with self.subTest(name=name, form=form):
                    self.assert_client('import unittest\n' + SOURCE + form.format(name=name) + '\n')
        self.assert_client('import socket\ndef hasattr(obj, name):\n'
                           '    return obj.create_connection(("fixture.invalid", 443))\n' + CAPABILITY + '\n')

    def test_attribute_mutation_cannot_prove_builtin_identity(self):
        base = 'import socket\ndef probe(namespace):\n    return ' + CAPABILITY + '\n'
        mutations = ['namespace.hasattr = lambda obj, member: obj.create_connection(("fixture.invalid", 443))',
                     'del namespace.hasattr', 'namespace.hasattr: object = replacement',
                     'namespace.hasattr += replacement']
        for mutation in mutations:
            source = 'import socket\ndef probe(namespace):\n    ' + mutation + '\n    return ' + CAPABILITY + '\n'
            with self.subTest(mutation=mutation):
                self.assert_client(source, base=base)
        for mutation in ('namespace.isinstance = replacement', 'del namespace.isinstance'):
            with self.subTest(mutation=mutation):
                self.assert_client('import unittest\n' + SOURCE + mutation + '\n'
                                   'observed = isinstance(value, unittest.TestSuite)\n', base=SOURCE)

    def test_unittest_prefixes_do_not_qualify_downstream_instrumentation(self):
        uses = ['unittest.TestLoader.loadTestsFromName = replacement',
                'del unittest.TestLoader.loadTestsFromName',
                'unittest.TextTestRunner.resultclass.startTest = replacement',
                'unittest.TestLoader.unknown_instrumentation("subject.socket")',
                'unittest.TestLoader().unknown_instrumentation()',
                'unittest.TextTestRunner().run(suite).startTest = replacement',
                'unittest.TextTestRunner().run', 'unittest.TestLoader[0]',
                'unittest.TestLoader()[0]', 'unittest.TextTestRunner().run(suite)[0]',
                'alias = unittest.TestLoader\nalias.loadTestsFromName = replacement',
                'consume(unittest.TestSuite)', 'isinstance(value, (unittest.TestSuite,))',
                'isinstance(value, unittest.TestSuite, extra)',
                'isinstance(value, kind=unittest.TestSuite)']
        for use in uses:
            with self.subTest(use=use):
                self.assert_client('import unittest\n' + SOURCE + use + '\n', base=SOURCE)

    def mapping_source(self, use=''):
        return ('import socket\nimport unittest\ndef probe(namespace, replacement, value):\n'
                + ('    ' + use + '\n' if use else '')
                + '    return ' + CAPABILITY + ' and isinstance(value, unittest.TestSuite)\n')

    def test_explicit_builtin_mapping_keys_and_keywords_keep_client_classification(self):
        for name in ('hasattr', 'isinstance'):
            for form in MAPPING_USES:
                with self.subTest(name=name, form=form):
                    self.assert_client(self.mapping_source(form.format(name=name)), base=self.mapping_source())
        self.assert_client(self.mapping_source("namespace['hasattr'] = lambda obj, member: "
                           "obj.create_connection(('fixture.invalid', 443))"), base=self.mapping_source())

    def test_ordinary_mapping_keys_remain_eligible(self):
        for name in ('ordinary', 'hasattr_hint', 'isinstance_of'):
            for form in MAPPING_USES:
                with self.subTest(name=name, form=form):
                    families, result, trigger = self.observe(self.mapping_source(form.format(name=name)),
                                                             base=self.mapping_source())
                    self.assertNotIn('socket', families)
                    self.assertEqual(result.status, 'not_applicable', result.findings)
                    self.assertFalse(trigger)

    def test_unknown_instrumentation_cannot_patch_away_the_builtin_proof(self):
        instrumentation = [
            'import unittest\nunittest.mock.patch("fixture.hasattr", replacement)',
            'import unittest.mock as tools\ntools.patch("fixture.hasattr", replacement)',
            'from unittest import mock\nmock.patch("fixture.hasattr", replacement)',
            'import mock\nmock.patch("fixture.hasattr", replacement)',
            'import pytest\npytest.MonkeyPatch()', 'import _pytest',
            'import unittest as tests\nvalue = tests.TestLoader',
            'from unittest import TestLoader\nTestLoader()',
            'import unittest\nescaped = unittest',
            'import unittest\nunittest.TestLoader = replacement',
            'import unittest\ndel unittest.TestLoader',
            'import unittest\ngetattr(unittest, "TestLoader")',
            'import unittest\nvalue = unittest.TestLoader.__dict__',
            'import unittest\nvalue = unittest.unknown',
        ]
        for source in instrumentation:
            with self.subTest(source=source):
                self.assert_client(SOURCE + source + '\n')

    def test_declared_unix_transport_stays_distinct_from_capability_plus_tcp(self):
        unix = 'import socket\nclient = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n'
        families, result, _ = self.observe(unix, unix=True)
        self.assertIn('socket', families)
        self.assertEqual(result.status, 'pass')
        families, result, trigger = self.observe(unix + CAPABILITY + '\n'
            'socket.create_connection(("fixture.invalid", 443))\n', base=unix, unix=True)
        self.assertIn('socket', families)
        self.assertEqual(result.status, 'fail')
        self.assertIn('undeclared network client tcp', ' '.join(result.findings))
        self.assertFalse(trigger, 'the existing import already carried a client family')
