"""Owned npm archives; all native npm/node effects are recorded, never executed."""
import base64
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import latest_releases, managed_npm


class ManagedNpmTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / '.getzilla/runtime/scratch'
        scratch.mkdir(parents=True, exist_ok=True)
        owned = tempfile.TemporaryDirectory(prefix='owned-managed-npm-', dir=scratch)
        self.addCleanup(owned.cleanup)
        self.root = Path(owned.name)
        self.data = self.archive({'name': 'npm', 'version': '13.0.0', 'bin': {'npm': 'bin/npm-cli.js'}},
                                 {'bin/npm-cli.js': b'inert npm CLI'})
        self.target = latest_releases.Target('npm', '13.0.0', 'https://registry.npmjs.org/npm/-/npm-13.0.0.tgz',
             integrity='sha512-'+base64.b64encode(hashlib.sha512(self.data).digest()).decode(),filename='npm-13.0.0.tgz')

    def archive(self, metadata, files):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            for name, raw in {'package.json': json.dumps(metadata).encode(), **files}.items():
                item = tarfile.TarInfo('package/'+name)
                item.size = len(raw)
                item.mode = 0o644
                archive.addfile(item, io.BytesIO(raw))
        return stream.getvalue()

    def test_npm_uses_exact_independent_target_and_verified_node(self):
        calls = []
        def run(command, cwd=None, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, '13.0.0', '')
        path = managed_npm.install_npm(self.target, self.data, self.root, Path('/owned/node'), run=run)
        self.assertEqual(path.read_bytes(), b'inert npm CLI')
        self.assertEqual(calls[0][0], '/owned/node')
        self.assertEqual(calls[0][1], str(path))

    def test_identity_and_integrity_failure_never_executes(self):
        bad = self.archive({'name': 'other', 'version': '13.0.0'}, {'bin/npm-cli.js': b'inert'})
        with self.assertRaises(ValueError):
            managed_npm.install_npm(self.target, bad, self.root, Path('/owned/node'), run=lambda *a, **kw: self.fail())

    def test_user_command_cas_conflict_preserves_content(self):
        binary = self.root/'bin/qwen'
        binary.parent.mkdir()
        binary.write_text('user command')
        with self.assertRaisesRegex(ValueError, 'conflict'):
            managed_npm.publish_command(self.root, 'qwen', [str(self.root/'node'), str(self.root/'qwen.js')])
        self.assertEqual(binary.read_text(), 'user command')

    def test_agent_exact_lock_tarballs_and_audit_join_never_run_real_npm(self):
        name, version = '@qwen-code/qwen-code', '9.0.0'
        data = self.archive({'name': name, 'version': version, 'bin': {'qwen': 'cli.js'}}, {'cli.js': b'inert owned CLI'})
        integrity = 'sha512-'+base64.b64encode(hashlib.sha512(data).digest()).decode()
        url = 'https://registry.npmjs.org/@qwen-code/qwen-code/-/qwen-code-9.0.0.tgz'
        target = latest_releases.Target(name, version, url, integrity=integrity, filename='qwen-code-9.0.0.tgz')
        output = version
        calls = []
        def run(command, cwd=None, **kwargs):
            calls.append(command)
            self.assertNotIn('OPENROUTER_API_KEY', kwargs.get('env', {}))
            if '--package-lock-only' in command:
                (cwd/'package-lock.json').write_text(json.dumps(dict(lockfileVersion=3, packages={
                    '': dict(dependencies={name: version}), 'node_modules/'+name: dict(version=version, resolved=url, integrity=integrity)})))
            elif 'ci' in command:
                directory = cwd/'node_modules'/name
                directory.mkdir(parents=True)
                (directory/'package.json').write_text(json.dumps({'name': name, 'version': version, 'bin': {'qwen': 'cli.js'}}))
                (directory/'cli.js').write_bytes(b'inert owned CLI')
            return subprocess.CompletedProcess(command, 0, output, '')
        def fetch(request):
            if request == url:
                return data
            self.assertEqual(request, 'https://registry.npmjs.org/@qwen-code%2Fqwen-code/9.0.0')
            return json.dumps(dict(name=name, version=version, dist=dict(tarball=url, integrity=integrity))).encode()
        result = managed_npm.install_agent(target, self.root, self.root/'node', self.root/'npm', command='qwen', fetch=fetch, run=run)
        self.assertEqual(result.name, 'qwen.cmd' if sys.platform == 'win32' else 'qwen')
        self.assertTrue(any('signatures' in c for c in calls))
        self.assertTrue(any('ci' in c and '--offline' in c and '--ignore-scripts' in c for c in calls))
        self.assertFalse(any('rebuild' in c for c in calls))

        previous = result.read_bytes()
        output = '8.0.0\nUpdate available: 9.0.0'
        with self.assertRaisesRegex(ValueError, 'actual=8.0.0'):
            managed_npm.install_agent(target, self.root, self.root/'node', self.root/'npm',
                                      command='qwen', fetch=fetch, run=run)
        self.assertEqual(result.read_bytes(), previous)

    def codex_fixture(self):
        name, version, alias = '@openai/codex', '0.172.0', '@openai/codex-linux-x64'
        wrapper = {'name': name, 'version': version, 'bin': {'codex': 'bin/codex.js'},
                   'optionalDependencies': {alias: 'npm:'+name+'@'+version+'-linux-x64'}}
        bodies = {version: self.archive(wrapper, {'bin/codex.js': b'inert wrapper'}),
                  version+'-linux-x64': self.archive({'name': name, 'version': version+'-linux-x64'},
                                                    {'vendor/codex': b'inert platform binary'})}
        metadata = {v: {'name': name, 'version': v, 'dist': {
            'tarball': 'https://registry.npmjs.org/@openai/codex/-/codex-'+v+'.tgz',
            'integrity': 'sha512-'+base64.b64encode(hashlib.sha512(raw).digest()).decode()}}
            for v, raw in bodies.items()}
        target = latest_releases.Target(name, version, metadata[version]['dist']['tarball'],
                                       integrity=metadata[version]['dist']['integrity'])
        state = {'requests': [], 'commands': [], 'direct': {}, 'alias': {}, 'metadata': {},
                 'audit_code': 0, 'actual': 'codex-cli '+version, 'corrupt': False}

        def run(command, cwd=None, **kwargs):
            state['commands'].append(command)
            if '--package-lock-only' in command:
                direct = {'version': version, 'resolved': target.url, 'integrity': target.integrity, **state['direct']}
                row = {'name': name, 'version': version+'-linux-x64',
                       'resolved': metadata[version+'-linux-x64']['dist']['tarball'],
                       'integrity': metadata[version+'-linux-x64']['dist']['integrity'], **state['alias']}
                (cwd/'package-lock.json').write_text(json.dumps({'lockfileVersion': 3, 'packages': {
                    '': {'dependencies': {name: version}}, 'node_modules/'+name: direct,
                    'node_modules/'+alias: row}}), encoding='utf-8')
            elif 'ci' in command:
                directory = cwd/'node_modules'/name
                (directory/'bin').mkdir(parents=True)
                (directory/'package.json').write_text(json.dumps(wrapper), encoding='utf-8')
                (directory/'bin/codex.js').write_bytes(b'inert wrapper')
            code = state['audit_code'] if 'signatures' in command else 0
            return subprocess.CompletedProcess(command, code, state['actual'], 'fixture audit refusal' if code else '')

        def fetch(url):
            state['requests'].append(url)
            for v, row in metadata.items():
                if url == row['dist']['tarball']:
                    return b'changed archive' if state['corrupt'] else bodies[v]
                if url == 'https://registry.npmjs.org/@openai%2Fcodex/'+v:
                    return json.dumps({**row, **state['metadata']}).encode()
            raise HTTPError(url, 404, 'unknown fixture publication', {}, None)

        def install():
            return managed_npm.install_agent(target, self.root, self.root/'node', self.root/'npm',
                                             command='codex', fetch=fetch, run=run)
        return state, install

    def test_codex_platform_alias_uses_exact_locked_publication(self):
        state, install = self.codex_fixture()
        try:
            result = install()
        except HTTPError as exc:
            self.fail(f'locked platform alias was requested as a separate publication: HTTP {exc.code}')
        self.assertTrue(result.is_file())
        self.assertEqual(state['requests'], [
            'https://registry.npmjs.org/@openai%2Fcodex/0.172.0',
            'https://registry.npmjs.org/@openai/codex/-/codex-0.172.0.tgz',
            'https://registry.npmjs.org/@openai%2Fcodex/0.172.0-linux-x64',
            'https://registry.npmjs.org/@openai/codex/-/codex-0.172.0-linux-x64.tgz'])
        self.assertTrue(any('ci' in cmd and '--offline' in cmd and '--ignore-scripts' in cmd for cmd in state['commands']))
        self.assertTrue(any('signatures' in cmd for cmd in state['commands']))

    def test_codex_direct_target_identity_is_checked_before_dependency_requests(self):
        for field, value in (('name', '@other/codex'), ('resolved', 'https://registry.npmjs.org/other.tgz')):
            with self.subTest(field=field):
                state, install = self.codex_fixture()
                state['direct'][field] = value
                with self.assertRaisesRegex(ValueError, 'direct lock'):
                    install()
                self.assertEqual(state['requests'], [])

    def test_codex_invalid_alias_identity_never_falls_back_or_resolves_latest(self):
        invalid = [('name', value) for value in (None, 42, '', '../codex', '@openai/codex?x')]
        invalid += [('version', value) for value in (None, 42, '', 'latest', '^0.172.0', '0.172')]
        for field, value in invalid:
            with self.subTest(field=field, value=value):
                state, install = self.codex_fixture()
                state['alias'][field] = value
                with self.assertRaises(ValueError):
                    install()
                self.assertFalse(any('codex-linux-x64/' in url or url.endswith('/latest') for url in state['requests']))
                self.assertFalse(any('ci' in cmd for cmd in state['commands']))

    def test_codex_verified_closure_failures_preserve_published_command(self):
        previous = managed_npm.publish_command(self.root, 'codex', [str(self.root/'previous-codex')])
        content = previous.read_bytes()
        cases = [('alias', {'resolved': 'https://registry.npmjs.org/other.tgz'}),
                 ('alias', {'integrity': 'sha512-'+base64.b64encode(b'0'*64).decode()}),
                 ('metadata', {'name': '@other/codex'}), ('metadata', {'version': '0.171.0'}),
                 ('corrupt', True), ('audit_code', 1), ('actual', 'codex-cli 0.171.0')]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                state, install = self.codex_fixture()
                state[field] = value
                with self.assertRaises(ValueError):
                    install()
                self.assertEqual(previous.read_bytes(), content)
