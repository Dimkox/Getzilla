"""Owned npm archives and bounded native platform-helper controls; no real npm installation."""
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock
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

    def codex_fixture(self, *, platforms=('linux-x64',), payload_size=0, declared=True, manifest=None):
        name, version = '@openai/codex', '0.172.0'
        wrapper = {'name': name, 'version': version, 'bin': {'codex': 'bin/codex.js'},
                   'optionalDependencies': {'@openai/codex-'+p: 'npm:'+name+'@'+version+'-'+p for p in platforms} if declared else {}}
        bodies = {version: self.archive(wrapper if manifest is None else manifest, {'bin/codex.js': b'inert wrapper'})}
        for item in platforms:
            raw = self.archive({'name': name, 'version': version+'-'+item}, {'vendor/codex': b'inert binary'})
            bodies[version+'-'+item] = raw + b'\0'*max(0, payload_size-len(raw))
        metadata = {v: {'name': name, 'version': v, 'dist': {
            'tarball': 'https://registry.npmjs.org/@openai/codex/-/codex-'+v+'.tgz',
            'integrity': 'sha512-'+base64.b64encode(hashlib.sha512(raw).digest()).decode()}}
            for v, raw in bodies.items()}
        metadata[version]['optionalDependencies'] = wrapper['optionalDependencies']
        for item in platforms:
            system, arch = item.split('-')
            metadata[version+'-'+item].update(os=[system], cpu=[arch])
        target = latest_releases.npm_release(name, lambda _: json.dumps(metadata[version]).encode(), version=version)
        npm = self.root/'npm-package/bin/npm-cli.js'
        (npm.parent.parent/'node_modules/npm-install-checks').mkdir(parents=True, exist_ok=True)
        state = {'requests': [], 'commands': [], 'direct': {}, 'alias': {}, 'metadata': {},
                 'audit_code': 0, 'actual': 'codex-cli '+version, 'corrupt': False,
                 'probe_code': 0, 'probe_output': None, 'probes': []}

        def run(command, cwd=None, **kwargs):
            state['commands'].append(command)
            if '--package-lock-only' in command:
                direct = {'version': version, 'resolved': target.url, 'integrity': target.integrity, **state['direct']}
                rows = {}
                for item in platforms:
                    published = metadata[version+'-'+item]
                    rows['node_modules/@openai/codex-'+item] = {
                        'name': name, 'version': published['version'], 'optional': True,
                        'os': published['os'], 'cpu': published['cpu'],
                        'resolved': published['dist']['tarball'], 'integrity': published['dist']['integrity'],
                        **state['alias']}
                (cwd/'package-lock.json').write_text(json.dumps({'lockfileVersion': 3, 'packages': {
                    '': {'dependencies': {name: version}}, **rows,
                    'node_modules/'+name: direct}}), encoding='utf-8')
            elif '-e' in command:
                self.assertEqual(Path(command[-2]), npm.parent.parent/'node_modules/npm-install-checks')
                self.assertNotIn('NODE_OPTIONS', kwargs['env'])
                axes = json.loads(command[-1])
                state['probes'].append(axes)
                output = state['probe_output']
                if output is None:
                    output = 'compatible' if axes == {'os': ['linux'], 'cpu': ['x64']} else 'incompatible'
                return subprocess.CompletedProcess(command, state['probe_code'], output, 'fixture probe')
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
            return managed_npm.install_agent(target, self.root, self.root/'node', npm,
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

    def test_codex_foreign_optional_platforms_have_metadata_but_no_body_fetch(self):
        platforms = tuple(system+'-'+cpu for system in ('linux', 'darwin', 'win32') for cpu in ('x64', 'arm64'))
        state, install = self.codex_fixture(platforms=platforms)
        install()
        self.assertEqual(len(state['probes']), 6)
        self.assertEqual([u.rsplit('/', 1)[-1] for u in state['requests'] if u.endswith('.tgz')],
                         ['codex-0.172.0.tgz', 'codex-0.172.0-linux-x64.tgz'])
        self.assertEqual(sum('/@openai%2Fcodex/' in u for u in state['requests']), 7)

    def test_codex_large_declared_native_artifact_fits_existing_closure_budget(self):
        state, install = self.codex_fixture(payload_size=2048)
        with mock.patch.multiple(managed_npm, MAX_AGENT_ARTIFACT_BYTES=1024, MAX_AGENT_CLOSURE_BYTES=4096):
            self.assertTrue(install().is_file())
        self.assertTrue(any('ci' in cmd for cmd in state['commands']))

    def test_codex_platform_refusals_preserve_command_and_do_not_install(self):
        path = managed_npm.publish_command(self.root, 'codex', [str(self.root/'previous')])
        content = path.read_bytes()
        cases = [('alias', {'os': ['win32']}), ('alias', {'libc': ['musl']}),
                 ('probe_code', 1), ('probe_output', 'incompatible\nunexpected'),
                 ('probe_output', ''), ('alias', {'os': 42})]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                state, install = self.codex_fixture()
                state[field] = value
                with self.assertRaises(ValueError):
                    install()
                self.assertFalse(any('ci' in cmd for cmd in state['commands']))
                self.assertEqual(path.read_bytes(), content)

    def test_codex_large_artifact_requires_wrapper_declaration_and_aggregate_room(self):
        for options in ({'payload_size': 2048, 'declared': False}, {'payload_size': 4000}):
            with self.subTest(options=options):
                state, install = self.codex_fixture(**options)
                with mock.patch.multiple(managed_npm, MAX_AGENT_ARTIFACT_BYTES=1024, MAX_AGENT_CLOSURE_BYTES=4096):
                    with self.assertRaisesRegex(ValueError, 'byte bound'):
                        install()
                self.assertFalse(any('ci' in cmd for cmd in state['commands']))

    def test_codex_verified_wrapper_manifest_must_match_publication(self):
        for manifest in ([], {'name': 'other', 'version': '0.172.0'},
                         {'name': '@openai/codex', 'version': '0.172.0', 'optionalDependencies': []}):
            with self.subTest(manifest=manifest):
                state, install = self.codex_fixture(manifest=manifest)
                with self.assertRaisesRegex(ValueError, 'wrapper identity'):
                    install()
                self.assertFalse(any('ci' in cmd for cmd in state['commands']))

    def test_required_package_is_not_skipped_or_given_a_native_size_exception(self):
        state, install = self.codex_fixture()
        state['alias']['optional'] = False
        self.assertTrue(install().is_file())
        self.assertEqual(state['probes'], [])
        self.assertTrue(any(u.endswith('linux-x64.tgz') for u in state['requests']))
        state, install = self.codex_fixture(payload_size=2048)
        state['alias']['optional'] = False
        with mock.patch.multiple(managed_npm, MAX_AGENT_ARTIFACT_BYTES=1024, MAX_AGENT_CLOSURE_BYTES=4096):
            with self.assertRaisesRegex(ValueError, 'byte bound'):
                install()
        self.assertFalse(any('ci' in cmd for cmd in state['commands']))

    def test_codex_foreign_metadata_still_checks_origin_and_integrity(self):
        for override in ({'resolved': 'https://registry.npmjs.org/other.tgz'},
                         {'integrity': 'sha512-'+base64.b64encode(b'0'*64).decode()}):
            state, install = self.codex_fixture(platforms=('win32-x64',))
            state['alias'] = override
            with self.assertRaisesRegex(ValueError, 'origin/integrity'):
                install()
            self.assertEqual(state['probes'], [])
            self.assertFalse(any('win32-x64.tgz' in u for u in state['requests']))

    @unittest.skipUnless(shutil.which('node'), 'native Node is unavailable')
    def test_native_platform_probe_distinguishes_unknown_libc_from_foreign_host(self):
        node = Path(shutil.which('node'))
        npm = self.root/'npm-package/bin/npm-cli.js'
        checks = npm.parent.parent/'node_modules/npm-install-checks'
        checks.mkdir(parents=True)
        helper = '''module.exports={currentEnv:{os:()=>"linux",cpu:()=>"x64",libc:()=>LIBC},
checkPlatform:p=>{if(p.os&&p.os[0]==="error")throw Object.assign(Error(),{code:"EBADENGINE"});
if((p.os&&p.os[0]==="darwin")||(p.libc&&p.libc[0]==="musl"))
throw Object.assign(Error(),{code:"EBADPLATFORM"});}};'''
        env = {k: v for k, v in os.environ.items() if k in ('SystemRoot', 'WINDIR')}
        env.update(HOME=str(self.root), USERPROFILE=str(self.root))
        def run(command, cwd=None, **kwargs):
            return subprocess.run(command, cwd=cwd, env=kwargs['env'], timeout=10,
                                  encoding='utf-8', capture_output=True)
        (checks/'index.js').write_text(helper.replace('LIBC', 'null'), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'inconclusive'):
            managed_npm._platform_applicable({'os': ['linux'], 'libc': ['musl']}, node, npm, self.root, run, env)
        self.assertFalse(managed_npm._platform_applicable({'os': ['darwin'], 'libc': ['musl']},
                                                         node, npm, self.root, run, env))
        with self.assertRaises(ValueError):
            managed_npm._platform_applicable({'os': ['error']}, node, npm, self.root, run, env)
        (checks/'index.js').write_text(helper.replace('LIBC', '"glibc"'), encoding='utf-8')
        self.assertTrue(managed_npm._platform_applicable({'os': ['linux'], 'libc': ['glibc']},
                                                        node, npm, self.root, run, env))

    def test_jscpd_windows_activation_publishes_probed_native_bytes(self):
        name, version = 'jscpd', '5.4.3'
        platform = 'jscpd-windows-x64-msvc'
        manifests = {
            name: {'name': name, 'version': version, 'bin': {name: 'run-jscpd.js'},
                   'optionalDependencies': {platform: version}},
            platform: {'name': platform, 'version': version}}
        files = {name: {'run-jscpd.js': b'inert launcher'}, platform: {'bin/jscpd.exe': b'inert verified Rust binary'}}
        rows, responses = {}, {}
        for pkg, manifest in manifests.items():
            raw = self.archive(manifest, files[pkg])
            url = f'https://registry.npmjs.org/{pkg}/-/{pkg}-{version}.tgz'
            integrity = 'sha512-'+base64.b64encode(hashlib.sha512(raw).digest()).decode()
            rows['node_modules/'+pkg] = dict(version=version, resolved=url, integrity=integrity)
            responses[url] = raw
            responses[f'https://registry.npmjs.org/{pkg}/{version}'] = json.dumps(
                dict(name=pkg, version=version, dist=dict(tarball=url, integrity=integrity))).encode()
        platform_key = 'node_modules/'+platform
        nested_key = 'node_modules/jscpd/'+platform_key
        installed_key = platform_key
        direct = rows['node_modules/jscpd']
        target = latest_releases.Target(name, version, direct['resolved'], integrity=direct['integrity'])
        calls = []
        def run(argv, cwd, **kwargs):
            calls.append(argv)
            if '--package-lock-only' in argv:
                lock = {'': dict(dependencies={name: version}), **rows}
                (cwd/'package-lock.json').write_text(json.dumps(dict(lockfileVersion=3, packages=lock)))
            elif 'ci' in argv:
                for pkg, manifest in manifests.items():
                    directory = cwd/(installed_key if pkg == platform else 'node_modules/'+pkg)
                    for entry, raw in files[pkg].items():
                        (directory/entry).parent.mkdir(parents=True)
                        (directory/entry).write_bytes(raw)
                    (directory/'package.json').write_text(json.dumps(manifest))
            return subprocess.CompletedProcess(argv, 0, 'jscpd '+version, '')
        def install():
            return managed_npm.install_agent(target, self.root, self.root/'node', self.root/'npm',
                command=name, fetch=responses.__getitem__, run=run, jscpd_host=('windows', 'x64'))
        legacy = self.root/'bin/jscpd.cmd'
        legacy.parent.mkdir()
        ledger = self.root/'managed-command-hashes.json'
        original = b'previous verified launcher'
        old_custody = {'jscpd': hashlib.sha256(original).hexdigest()}
        for scenario in ('changed', 'unowned', 'symlink'):
            with self.subTest(scenario=scenario):
                if scenario == 'symlink':
                    try:
                        legacy.symlink_to(self.root/'missing-target')
                    except OSError:
                        continue
                else:
                    legacy.write_bytes(b'user command')
                ledger.write_text(json.dumps({} if scenario == 'unowned' else old_custody))
                before = ledger.read_bytes()
                with self.assertRaisesRegex(ValueError, 'conflict'):
                    install()
                self.assertEqual(ledger.read_bytes(), before)
                self.assertFalse((self.root/'bin/jscpd.exe').exists())
                if scenario != 'symlink':
                    self.assertEqual(legacy.read_bytes(), b'user command')
            legacy.unlink(missing_ok=True)
            (self.root/'bin/jscpd.exe').unlink(missing_ok=True)
        legacy.write_bytes(original)
        ledger.write_text(json.dumps(old_custody))
        binary = install()
        self.assertEqual(binary, self.root/'bin/jscpd.exe')
        self.assertEqual(binary.read_bytes(), files[platform]['bin/jscpd.exe'])
        self.assertEqual(Path(calls[-1][0]).name, 'jscpd.exe')
        self.assertTrue(any('signatures' in call for call in calls))
        self.assertEqual(install(), binary)
        installed_key = nested_key
        with self.assertRaisesRegex(ValueError, 'missing from verified lock'):
            install()
        rows[nested_key] = rows.pop(platform_key)
        self.assertEqual(install(), binary)
        binary.write_bytes(b'user changed file')
        with self.assertRaisesRegex(ValueError, 'conflict'):
            install()
        self.assertEqual(binary.read_bytes(), b'user changed file')
